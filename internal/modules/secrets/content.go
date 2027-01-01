// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package secrets

import (
	"bytes"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/usrutils/vetctl/internal/finding"
	"github.com/usrutils/vetctl/internal/fswalk"
	"github.com/usrutils/vetctl/internal/scan"
)

// Credential markers for files whose name suggests they hold secrets
// (.env, .npmrc, .netrc, .git-credentials, .pypirc and similar).
var (
	markerAssign = regexp.MustCompile(`(?i)((?:^|[^a-z0-9])_auth|password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)[\w.-]*["']?\s*(?:=>|:=|=|:)\s*["']?([^\s"',;]+)`)
	markerDefine = regexp.MustCompile(`(?i)define\s*\(\s*["'][A-Z_]*(PASSWORD|KEY|SALT)["']\s*,\s*["']([^"']+)["']`)
	markerURL    = regexp.MustCompile(`[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s@]+)@`)
	markerNetrc  = regexp.MustCompile(`(?i)(?:^|\s)password\s+([^\s=:]\S*)`)
	markerPgpass = regexp.MustCompile(`^[^:#\s]+:[^:\s]*:[^:\s]*:[^:\s]+:(\S+)$`)
)

// assignRe finds a credential-like name assigned a value in scripts and
// config files. The name must end in the keyword, so password_hash or
// token_url do not match.
var assignRe = regexp.MustCompile(`(?i)(?:^|[^\w.-])([\w.-]*(?:password|passwd|passphrase|secret|token|api_?key|access_?key|private_?key))["']?\s*(?::=|=|:)\s*(?:"([^"]*)"|'([^']*)'|([^\s"'#;,=]+))`)

// envLookups mark lines that read the value from the environment or a
// secret store instead of holding it.
var envLookups = []string{"os.environ", "getenv", "process.env", "env[", "env.fetch", "environ.get", "$env{", "keyring"}

var codeExts = []string{".py", ".rb", ".pl", ".php", ".js", ".mjs", ".cjs", ".ts"}

// constName matches values that name a constant or variable (API_KEY).
var constName = regexp.MustCompile(`^[A-Z0-9]+(_[A-Z0-9]+)+$`)

// minValueLen is the shortest value the content scan reports.
const minValueLen = 6

// maxCodeLine is the longest code line read; longer ones are minified.
const maxCodeLine = 500

// wordValue matches values made only of letters and separators: names of
// variables, keys or constants (publicKey, sts_web_id_token, Passwort), not
// credentials.
var wordValue = regexp.MustCompile(`^[A-Za-z_.:/-]+$`)

// credentialShaped reports whether a value looks like a credential rather
// than a counter, a name or a piece of code.
func credentialShaped(name, v string, code bool) bool {
	if strings.Trim(v, "0123456789.") == "" {
		return false // a number: a counter, port or timeout
	}
	norm := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r == '_' || r == '-' || r == '.' {
				return -1
			}
			return r
		}, strings.ToLower(s))
	}
	if norm(name) == norm(v) {
		return false // the value repeats its own name
	}
	if wordValue.MatchString(v) {
		return false // no digits or symbols: an identifier or a word
	}
	if code && strings.ContainsAny(v, `$\`) {
		return false // interpolation or escapes: built at run time
	}
	return true
}

// isComment reports comment lines. Only code files use // and /* comments:
// in .npmrc a leading // starts a registry URL.
func isComment(line string, code bool) bool {
	prefixes := []string{"#", ";"}
	if code {
		prefixes = append(prefixes, "//", "--", "/*", "*")
	}
	for _, p := range prefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

// isPlaceholder reports values that are empty, examples or references
// rather than real credentials.
func isPlaceholder(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	if l == "" {
		return true
	}
	switch l {
	case "password", "passwd", "secret", "token", "none", "null", "nil", "true", "false",
		"undefined", "empty", "required", "optional", "string", "str":
		return true
	}
	for _, p := range []string{"$", "%", "<", "{", "[", "env:", "file:"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	for _, s := range []string{"changeme", "change_me", "change-me", "xxx", "your_", "your-", "yourpass",
		"example", "placeholder", "dummy", "redacted", "replace", "***", "..."} {
		if strings.Contains(l, s) {
			return true
		}
	}
	return len(l) >= 3 && strings.Trim(l, l[:1]) == "" // one repeated character
}

// hasCredentials reports whether a file that may hold secrets by its name
// actually contains credential markers.
func hasCredentials(name string, data []byte) bool {
	for _, p := range builtinPatterns {
		// The high severity patterns are specific token formats; the
		// generic ones are covered below with placeholder filtering.
		if p.Severity == finding.High && p.Re.Match(data) {
			return true
		}
	}
	code := strings.HasSuffix(name, ".php")
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || isComment(line, code) {
			continue
		}
		res := []*regexp.Regexp{markerAssign, markerDefine, markerURL}
		switch name {
		case ".netrc":
			res = append(res, markerNetrc)
		case ".pgpass":
			res = append(res, markerPgpass)
		}
		for _, re := range res {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				if !isPlaceholder(m[len(m)-1]) {
					return true
				}
			}
		}
	}
	return false
}

// contentHit is a cleartext credential found by the content scan.
type contentHit struct {
	Lines  []int
	Sample string // masked
}

// scanContent finds credential-like names assigned literal values. Code
// files need a quoted literal; shell and config files may be unquoted.
func scanContent(name string, data []byte) *contentHit {
	code := false
	for _, ext := range codeExts {
		if strings.HasSuffix(strings.ToLower(name), ext) {
			code = true
		}
	}
	var hit *contentHit
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || isComment(line, code) || code && len(line) > maxCodeLine {
			continue // minified bundles are built code, not hand written config
		}
		lower := strings.ToLower(line)
		lookup := false
		for _, s := range envLookups {
			if strings.Contains(lower, s) {
				lookup = true
				break
			}
		}
		if lookup {
			continue
		}
		for _, m := range assignRe.FindAllStringSubmatch(line, -1) {
			v := m[2] + m[3]
			if m[4] != "" {
				if code {
					continue
				}
				v = m[4]
			}
			if len(v) < minValueLen || strings.ContainsAny(v, " \t") || constName.MatchString(v) || isPlaceholder(v) ||
				!credentialShaped(m[1], v, code) {
				continue
			}
			if hit == nil {
				hit = &contentHit{Sample: m[1] + "=" + Mask(v)}
			}
			hit.Lines = append(hit.Lines, n+1)
			break
		}
	}
	return hit
}

func checkContent(env *scan.Env, r *scan.Reporter, idx *fswalk.Index, acc *access) {
	if !env.Config.Secrets.ContentScan {
		return
	}
	found := 0
	for _, e := range idx.Texts {
		x := acc.exposure(e, true)
		if x == exposedNone {
			continue
		}
		data, err := readHead(env, e.Path, fswalk.MaxTextSize)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			continue // unreadable or binary
		}
		hit := scanContent(path.Base(e.Path), data)
		if hit == nil {
			continue
		}
		found++
		lines := hit.Lines
		if len(lines) > 10 {
			lines = lines[:10]
		}
		f := exposureFinding("secrets.content", e, x, "cleartext credential in", finding.High, finding.Medium,
			fmt.Sprintf("%d line(s) assign a password, token or key in clear text (for example %s). "+
				"Anyone who can read the file gets the credential.", len(hit.Lines), hit.Sample))
		if x == exposedLoose {
			f.Detail += fmt.Sprintf(" It holds %d cleartext credential line(s) (for example %s).", len(hit.Lines), hit.Sample)
		}
		f.Evidence["lines"] = lines
		f.Evidence["sample"] = hit.Sample
		r.AddTotal(1)
		r.Find(f)
	}
	if found == 0 {
		r.AddTotal(1)
		r.Pass("secrets.content", fmt.Sprintf("no cleartext credentials in %d readable scripts and config files", len(idx.Texts)))
	}
}

// checkConfigFile reports vetctl's own config file when other users can
// read it: it can hold notification passwords, tokens and registry
// credentials.
func checkConfigFile(env *scan.Env, r *scan.Reporter, acc *access) {
	p := env.Config.Path
	if p == "" {
		return // built-in defaults, no file
	}
	if !filepath.IsAbs(p) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	st, err := env.FS.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	e := entryOf(p, st)
	x := acc.exposure(e, false)
	if x == exposedNone {
		r.AddTotal(1)
		r.Pass("secrets.config", fmt.Sprintf("config file %s is not readable by other users", p))
		return
	}
	sev, why := finding.Medium, "It can hold notification passwords, tokens and registry credentials."
	if head, err := readHead(env, p, 64<<10); err == nil && hasCredentials("", head) {
		sev, why = finding.High, "It holds credentials written inline, which any local user can read."
	}
	r.AddTotal(1)
	r.Find(exposureFinding("secrets.config", e, x, "vetctl config file", sev, sev, why))
}
