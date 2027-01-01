// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package secrets finds exposed secrets and checks access keys:
// readable .env files and private keys, cleartext credentials in scripts
// and config files, SSH keys without a passphrase, tokens in shell history
// and the authorized_keys inventory.
package secrets

import (
	"context"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/usrutils/vetctl/internal/finding"
	"github.com/usrutils/vetctl/internal/fswalk"
	"github.com/usrutils/vetctl/internal/rules"
	"github.com/usrutils/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string { return "secrets" }
func (*Module) Description() string {
	return "Readable secrets, unprotected SSH keys, tokens in history"
}

func (m *Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	idx, err := fswalk.Shared(ctx, env)
	if err != nil {
		return fmt.Errorf("filesystem walk: %w", err)
	}
	r.Debug("%d files indexed, %d secret candidates, %d history files", idx.Files, len(idx.Secrets), len(idx.Histories))
	if idx.Capped {
		r.Warn("the filesystem index hit its limit of %d entries per list; some files were not checked (exclude large data trees in [filesystem] exclude)", fswalk.MaxIndexEntries)
	}
	if err := rules.RunFor(ctx, env, r, m.Name()); err != nil {
		r.Error(err)
	}
	acc := newAccess(env)
	checkSecretFiles(env, r, idx, acc)
	checkConfigFile(env, r, acc)
	checkContent(env, r, idx, acc)
	checkSSHKeys(env, r, idx)
	checkHistories(env, r, idx)
	checkAuthorizedKeys(env, r, idx)
	return ctx.Err()
}

// readHead reads up to max bytes of a file.
func readHead(env *scan.Env, p string, max int64) ([]byte, error) {
	f, err := env.FS.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// readTail reads the last max bytes of a file (history files grow at the end).
func readTail(env *scan.Env, p string, max int64) ([]byte, error) {
	f, err := env.FS.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > max {
		if _, err := f.Seek(st.Size()-max, io.SeekStart); err != nil {
			return nil, err
		}
	}
	return io.ReadAll(io.LimitReader(f, max))
}

func maxSize(env *scan.Env) int64 {
	if n := env.Config.Secrets.MaxFileSize; n > 0 {
		return n
	}
	return 1 << 20
}

func isKeyStoreName(name string) bool {
	for _, ext := range []string{".p12", ".pfx", ".jks", ".keystore", ".kdbx"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// isKeyName reports names that only matter when they hold a private key.
func isKeyName(name string) bool {
	return strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".key") || strings.HasPrefix(name, "id_")
}

// checkSecretFiles reports candidate files that other users can read and
// that really hold secrets: a private key header, a key store, or
// credential markers in files named like .env, .npmrc or .netrc.
func checkSecretFiles(env *scan.Env, r *scan.Reporter, idx *fswalk.Index, acc *access) {
	limit := min(maxSize(env), 64<<10)
	exposed := 0
	for _, e := range idx.Secrets {
		if e.Size == 0 || !e.WorldReadable() && !e.GroupReadable() {
			continue
		}
		name := path.Base(e.Path)
		head, err := readHead(env, e.Path, limit)
		if err != nil {
			continue
		}
		kind := ClassifyPrivateKey(head)
		var what string
		var sev, groupSev finding.Severity
		group := false
		switch {
		case kind != NotKey:
			what, sev, groupSev, group = "private key", finding.Critical, finding.High, true
		case isKeyStoreName(name):
			what, sev = "key store", finding.Medium
		case isKeyName(name):
			continue // certificates, public keys and other non-key content
		case hasCredentials(name, head):
			what, sev = "secrets file", finding.High
		default:
			continue // no credentials in it
		}
		x := acc.exposure(e, group)
		if x == exposedNone {
			continue
		}
		exposed++
		r.AddTotal(1)
		r.Find(exposureFinding("secrets.readable", e, x, what, sev, groupSev,
			"Any compromised service account or local user gets the credentials in it."))
	}
	if exposed == 0 {
		r.AddTotal(1)
		r.Pass("secrets.readable", fmt.Sprintf("no world-readable secrets among %d candidate files", len(idx.Secrets)))
	}
}

// sshDirs returns .ssh directories from the walk plus every home directory.
func sshDirs(env *scan.Env, idx *fswalk.Index) []string {
	dirs := slices.Clone(idx.SSHDirs)
	if accts, err := rules.ReadPasswd(env.FS); err == nil {
		for _, a := range accts {
			if a.Home == "" || a.Home == "/" || a.Home == "/nonexistent" {
				continue
			}
			d := path.Join(a.Home, ".ssh")
			if !slices.Contains(dirs, d) && env.FS.Exists(d) {
				dirs = append(dirs, d)
			}
		}
	}
	slices.Sort(dirs)
	return dirs
}

func checkSSHKeys(env *scan.Env, r *scan.Reporter, idx *fswalk.Index) {
	plain := 0
	checked := 0
	for _, dir := range sshDirs(env, idx) {
		entries, err := env.FS.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, de := range entries {
			name := de.Name()
			if !de.Type().IsRegular() || strings.HasSuffix(name, ".pub") || name == "authorized_keys" ||
				name == "authorized_keys2" || name == "known_hosts" || name == "known_hosts.old" || name == "config" {
				continue
			}
			p := path.Join(dir, name)
			head, err := readHead(env, p, 64<<10)
			if err != nil {
				continue
			}
			kind := ClassifyPrivateKey(head)
			if kind == NotKey {
				continue
			}
			checked++
			if kind != KeyPlain {
				continue
			}
			plain++
			r.AddTotal(1)
			r.Find(finding.Finding{
				Check:    "ssh.key_passphrase",
				Subject:  p,
				Severity: finding.Medium,
				Title:    "SSH private key without a passphrase: " + p,
				Detail: "Anyone who can read this file (a backup, a compromised account, root) can use the key " +
					"directly. Keys used by automation often need to stay unencrypted: then restrict them " +
					"on the remote side with from= and command= options in authorized_keys.",
			})
		}
	}
	if plain == 0 {
		r.AddTotal(1)
		r.Pass("ssh.key_passphrase", fmt.Sprintf("all %d SSH private keys have a passphrase", checked))
	}
}

func checkHistories(env *scan.Env, r *scan.Reporter, idx *fswalk.Index) {
	patterns, errs := compilePatterns(env.Config.Secrets.HistoryPatterns)
	for _, err := range errs {
		r.Error(err)
	}
	clean := 0
	for _, e := range idx.Histories {
		data, err := readTail(env, e.Path, maxSize(env))
		if err != nil {
			continue
		}
		hits := ScanHistory(string(data), patterns)
		if len(hits) == 0 {
			clean++
			continue
		}
		for _, h := range hits {
			r.AddTotal(1)
			lines := h.Lines
			if len(lines) > 10 {
				lines = lines[:10]
			}
			r.Find(finding.Finding{
				Check:    "secrets.history",
				Subject:  e.Path + ":" + h.Pattern.Name,
				Severity: h.Pattern.Severity,
				Title:    fmt.Sprintf("%s in %s", h.Pattern.Name, e.Path),
				Detail: fmt.Sprintf("%d line(s) in %s look like they contain a %s (for example %s). "+
					"Shell history keeps every command, including secrets typed on the command line.",
					len(h.Lines), e.Path, h.Pattern.Name, h.Sample),
				Evidence: map[string]any{"lines": lines, "sample": h.Sample},
			})
		}
	}
	if clean == len(idx.Histories) {
		r.AddTotal(1)
		r.Pass("secrets.history", fmt.Sprintf("no secrets found in %d history files", len(idx.Histories)))
	}
}

func checkAuthorizedKeys(env *scan.Env, r *scan.Reporter, idx *fswalk.Index) {
	var inventory []AuthorizedKey
	weak := 0
	for _, dir := range sshDirs(env, idx) {
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			p := path.Join(dir, name)
			st, err := env.FS.Stat(p)
			if err != nil {
				continue
			}
			if perm := st.Mode().Perm(); perm&0o022 != 0 {
				sev := finding.High
				who := "group members"
				if perm&0o002 != 0 {
					sev, who = finding.Critical, "every local user"
				}
				r.AddTotal(1)
				r.Find(finding.Finding{
					Check:    "ssh.authorized_keys_writable",
					Subject:  p,
					Severity: sev,
					Title:    fmt.Sprintf("%s is writable by %s", p, who),
					Detail:   fmt.Sprintf("Mode %04o lets %s add their own key and log in as this account.", perm, who),
				})
			}
			data, err := readHead(env, p, maxSize(env))
			if err != nil {
				continue
			}
			keys := ParseAuthorizedKeys(p, string(data))
			inventory = append(inventory, keys...)
			for _, k := range keys {
				var why string
				switch {
				case k.Type == "ssh-dss":
					why = "DSA keys are limited to 1024 bits and disabled by default since OpenSSH 7.0"
				case k.Type == "ssh-rsa" && k.Bits > 0 && k.Bits < 2048:
					why = fmt.Sprintf("RSA keys with %d bits can be factored with moderate resources", k.Bits)
				default:
					continue
				}
				weak++
				r.AddTotal(1)
				label := k.Fingerprint
				if k.Comment != "" {
					label = k.Comment + " (" + k.Fingerprint + ")"
				}
				r.Find(finding.Finding{
					Check:    "ssh.weak_authorized_key",
					Subject:  p + ":" + k.Fingerprint,
					Severity: finding.High,
					Title:    fmt.Sprintf("weak %s key (%d bits) in %s", k.Type, k.Bits, p),
					Detail:   fmt.Sprintf("Key %s on line %d: %s.", label, k.Line, why),
					Evidence: map[string]any{"fingerprint": k.Fingerprint, "line": k.Line, "bits": k.Bits},
				})
			}
		}
	}
	if weak == 0 {
		r.AddTotal(1)
		r.Pass("ssh.weak_authorized_key", fmt.Sprintf("%d authorized keys, none weak", len(inventory)))
	}
	if inventory == nil {
		inventory = []AuthorizedKey{}
	}
	r.SetState("authorized_keys", inventory)
}
