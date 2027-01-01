// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package secrets

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/usrutils/vetctl/internal/config"
	"github.com/usrutils/vetctl/internal/finding"
	"github.com/usrutils/vetctl/internal/scan"
	"github.com/usrutils/vetctl/internal/sysx"
	"github.com/usrutils/vetctl/packaging"
)

func write(t *testing.T, root, p, data string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func sshStr(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

func opensshKey(cipher string) string {
	raw := append([]byte("openssh-key-v1\x00"), sshStr([]byte(cipher))...)
	raw = append(raw, sshStr([]byte("none"))...)
	return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.StdEncoding.EncodeToString(raw) + "\n-----END OPENSSH PRIVATE KEY-----\n"
}

func rsaPub(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	e := []byte{1, 0, 1}
	blob := append(sshStr([]byte("ssh-rsa")), sshStr(e)...)
	blob = append(blob, sshStr(append([]byte{0}, k.N.Bytes()...))...)
	return "ssh-rsa " + base64.StdEncoding.EncodeToString(blob)
}

func TestClassifyPrivateKey(t *testing.T) {
	cases := map[string]KeyKind{
		opensshKey("none"):       KeyPlain,
		opensshKey("aes256-ctr"): KeyEncrypted,
		"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nabc\n-----END RSA PRIVATE KEY-----": KeyEncrypted,
		"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----":                                 KeyPlain,
		"-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----":             KeyEncrypted,
		"-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----":                                 NotKey,
	}
	for in, want := range cases {
		if got := ClassifyPrivateKey([]byte(in)); got != want {
			t.Errorf("%q: got %d, want %d", in[:30], got, want)
		}
	}
}

func TestParseAuthorizedKeys(t *testing.T) {
	data := `# comment
command="/usr/bin/backup --flag x",no-pty ` + rsaPub(t, 1024) + ` backup@host
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice
garbage line
`
	keys := ParseAuthorizedKeys("/root/.ssh/authorized_keys", data)
	if len(keys) != 2 {
		t.Fatalf("got %d keys: %+v", len(keys), keys)
	}
	if keys[0].Bits != 1024 || keys[0].Comment != "backup@host" || !strings.HasPrefix(keys[0].Options, "command=") {
		t.Errorf("rsa key: %+v", keys[0])
	}
	if keys[1].Type != "ssh-ed25519" || keys[1].Bits != 256 || !strings.HasPrefix(keys[1].Fingerprint, "SHA256:") {
		t.Errorf("ed25519 key: %+v", keys[1])
	}
}

func TestScanHistoryMasks(t *testing.T) {
	ps, _ := compilePatterns([]string{`internal-[0-9]{6}`})
	data := "ls\nexport AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\nmysql -u root --password=hunter2secret\necho internal-123456\n"
	hits := ScanHistory(data, ps)
	names := map[string]historyHit{}
	for _, h := range hits {
		names[h.Pattern.Name] = h
	}
	aws, ok := names["AWS access key"]
	if !ok || aws.Lines[0] != 2 || strings.Contains(aws.Sample, "MNOP") {
		t.Errorf("aws hit: %+v", aws)
	}
	if _, ok := names["password argument"]; !ok {
		t.Error("password argument not found")
	}
	if _, ok := names["custom pattern internal-[0-9]{6}"]; !ok {
		t.Error("custom pattern not found")
	}
}

func TestModule(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n", 0o644)
	write(t, root, "/srv/app/.env", "DB_PASSWORD=x\n", 0o644)
	write(t, root, "/srv/app/.env.example", "DB_PASSWORD=\n", 0o644)
	write(t, root, "/srv/app/tls.key", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n", 0o644)
	write(t, root, "/srv/app/ca.pem", "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n", 0o644)
	write(t, root, "/home/alice/.ssh/id_ed25519", opensshKey("none"), 0o600)
	write(t, root, "/home/alice/.ssh/id_rsa", opensshKey("aes256-ctr"), 0o600)
	write(t, root, "/home/alice/.ssh/authorized_keys", rsaPub(t, 1024)+" old\n", 0o666)
	write(t, root, "/root/.bash_history", "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz' https://x\n", 0o600)

	cfg := config.Default()
	cfg.Filesystem.Paths = []string{"/srv", "/home", "/root"}
	cfg.Rules.Dir = ""
	env := &scan.Env{Config: cfg, FS: sysx.FS{Root: root}, Run: sysx.NewFake()}
	rep := (&scan.Engine{Modules: []scan.Module{New()}}).Run(context.Background(), env)

	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		got[f.Check+" "+f.Subject] = f
	}
	want := map[string]finding.Severity{
		"secrets.readable /srv/app/.env":                                finding.High,
		"secrets.readable /srv/app/tls.key":                             finding.Critical,
		"ssh.key_passphrase /home/alice/.ssh/id_ed25519":                finding.Medium,
		"ssh.authorized_keys_writable /home/alice/.ssh/authorized_keys": finding.Critical,
		"secrets.history /root/.bash_history:bearer token":              finding.Medium,
	}
	for k, sev := range want {
		f, ok := got[k]
		if !ok {
			t.Errorf("missing %s", k)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: severity %s, want %s", k, f.Severity, sev)
		}
	}
	for k := range got {
		if strings.Contains(k, ".env.example") || strings.Contains(k, "ca.pem") || strings.Contains(k, "id_rsa ") {
			t.Errorf("unexpected finding %s", k)
		}
	}
	weak := 0
	for _, f := range rep.Findings {
		if f.Check == "ssh.weak_authorized_key" {
			weak++
		}
	}
	if weak != 1 {
		t.Errorf("weak keys = %d, want 1", weak)
	}
	var inv []AuthorizedKey
	if !rep.GetState("secrets.authorized_keys", &inv) || len(inv) != 1 {
		t.Errorf("authorized_keys state = %+v", inv)
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Detail, "abcdefghijklmnopqrstuvwxyz") {
			t.Errorf("secret leaked into finding: %s", f.Detail)
		}
	}
}

// runScan runs the module on root with the given scan paths and returns
// the findings by "check subject".
func runScan(t *testing.T, root string, paths []string, mod func(*config.Config)) map[string]finding.Finding {
	t.Helper()
	cfg := config.Default()
	cfg.Filesystem.Paths = paths
	cfg.Rules.Dir = ""
	if mod != nil {
		mod(cfg)
	}
	env := &scan.Env{Config: cfg, FS: sysx.FS{Root: root}, Run: sysx.NewFake()}
	rep := (&scan.Engine{Modules: []scan.Module{New()}}).Run(context.Background(), env)
	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		got[f.Check+" "+f.Subject] = f
	}
	return got
}

func chmod(t *testing.T, root, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(filepath.Join(root, p), mode); err != nil {
		t.Fatal(err)
	}
}

func TestUnreachableFileIsDowngraded(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/home/bob/.env", "API_TOKEN=abcdef123456\n", 0o644)
	write(t, root, "/home/bob/tls.key", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n", 0o644)
	write(t, root, "/home/bob/app/deploy.py", "DB_PASSWORD = \"hunter22x\"\n", 0o644)
	chmod(t, root, "/home/bob", 0o700)

	got := runScan(t, root, []string{"/home"}, nil)
	for _, k := range []string{"secrets.readable /home/bob/.env", "secrets.readable /home/bob/tls.key", "secrets.content /home/bob/app/deploy.py"} {
		f, ok := got[k]
		if !ok {
			t.Errorf("missing %s", k)
			continue
		}
		if f.Severity != finding.Low || !strings.Contains(f.Title, "protected by directory permissions") {
			t.Errorf("%s: severity %s, title %q, want low and protected", k, f.Severity, f.Title)
		}
	}
}

func TestDistroKeyGroupAllowed(t *testing.T) {
	root := t.TempDir()
	key := "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"
	write(t, root, "/etc/ssl/private/site.key", key, 0o640)
	chmod(t, root, "/etc/ssl/private", 0o710)
	st, err := os.Stat(filepath.Join(root, "/etc/ssl/private/site.key"))
	if err != nil {
		t.Fatal(err)
	}
	gid := entryOf("/x", st).GID
	if gid == 0 {
		t.Skip("test files are owned by group 0")
	}
	const subject = "secrets.readable /etc/ssl/private/site.key"

	// Without the group known, a group-readable key is reported.
	got := runScan(t, root, []string{"/etc/ssl"}, nil)
	if f, ok := got[subject]; !ok || f.Severity != finding.High {
		t.Fatalf("without ssl-cert group: %+v, want high", f)
	}

	write(t, root, "/etc/group", "root:x:0:\nssl-cert:x:"+strconv.Itoa(int(gid))+":\n", 0o644)
	got = runScan(t, root, []string{"/etc/ssl"}, nil)
	if f, ok := got[subject]; ok {
		t.Errorf("key in ssl-cert group reported: %+v", f)
	}
}

func TestSecretFilesNeedContent(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/srv/a/.npmrc", "# Copyright 2026 Example Corp\n# Licensed under the MIT license\nengine-strict=false\n", 0o644)
	write(t, root, "/srv/b/.npmrc", "//registry.npmjs.org/:_authToken=npm_abcdef1234567890\n", 0o644)
	write(t, root, "/srv/c/.npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n", 0o644)
	write(t, root, "/srv/d/.netrc", "machine example.com\n  login bob\n  password s3cretpw\n", 0o644)
	write(t, root, "/srv/e/server.key", "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n", 0o644)
	write(t, root, "/srv/f/id_rsa", "not a key\n", 0o644)

	got := runScan(t, root, []string{"/srv"}, nil)
	for _, k := range []string{"secrets.readable /srv/b/.npmrc", "secrets.readable /srv/d/.netrc"} {
		if f, ok := got[k]; !ok || f.Severity != finding.High {
			t.Errorf("%s: %+v, want high", k, f)
		}
	}
	for _, k := range []string{"/srv/a/.npmrc", "/srv/c/.npmrc", "/srv/e/server.key", "/srv/f/id_rsa"} {
		if f, ok := got["secrets.readable "+k]; ok {
			t.Errorf("unexpected finding for %s: %s", k, f.Title)
		}
	}
}

func TestContentScan(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/home/alice/tools/sync.py", `import os
DB_PASSWORD = "hunter22x"
api_key = os.environ["API_KEY"]
token = os.getenv("TOKEN")
`, 0o664)
	write(t, root, "/home/alice/tools/env.py", `import os
password = os.environ.get("PASSWORD")
secret = "changeme"
# password = "commented123"
password_hash = "abcdef123456"
`, 0o664)
	write(t, root, "/home/alice/tools/run.sh", "export MYSQL_PASSWORD=Sup3rSecret\n", 0o644)

	got := runScan(t, root, []string{"/home"}, nil)
	f, ok := got["secrets.content /home/alice/tools/sync.py"]
	if !ok {
		t.Fatalf("cleartext password in sync.py not found: %v", got)
	}
	if f.Severity == finding.Low || strings.Contains(f.Detail, "hunter22x") {
		t.Errorf("sync.py finding: %s %s", f.Severity, f.Detail)
	}
	if lines, _ := f.Evidence["lines"].([]int); len(lines) != 1 || lines[0] != 2 {
		t.Errorf("lines = %v, want [2]", f.Evidence["lines"])
	}
	if _, ok := got["secrets.content /home/alice/tools/run.sh"]; !ok {
		t.Error("cleartext password in run.sh not found")
	}
	if f, ok := got["secrets.content /home/alice/tools/env.py"]; ok {
		t.Errorf("environment lookups reported: %s", f.Detail)
	}

	got = runScan(t, root, []string{"/home"}, func(c *config.Config) { c.Secrets.ContentScan = false })
	if _, ok := got["secrets.content /home/alice/tools/sync.py"]; ok {
		t.Error("content scan ran with content_scan = false")
	}
}

// TestContentScanSourceCode covers the false positives from vendored app
// source in issue #11.
func TestContentScanSourceCode(t *testing.T) {
	root := t.TempDir()
	// Vendored dependency trees and translations are never searched.
	write(t, root, "/var/www/nc/3rdparty/aws/Credentials.php", `<?php const X = 1; $token = "aB3dE5fG7hJ9";`, 0o644)
	write(t, root, "/var/www/nc/vendor/x/y.php", `<?php $password = "aB3dE5fG7hJ9";`, 0o644)
	write(t, root, "/var/www/nc/l10n/de.json", `{"password": "Passw0rt!"}`, 0o644)
	// App source outside those trees: no literal shaped like a credential.
	write(t, root, "/var/www/nc/lib/Sources.php", `<?php
class CredentialSources {
    const STS_WEB_ID_TOKEN = 'sts_web_id_token';
}
$secret = "\0" . $s;
$privateKey = 'publicKey';
$token = "$prefix-abc123";
`, 0o644)
	write(t, root, "/var/www/nc/data/state.json", `{"failed_password": 117, "last_token": "1700000000"}`, 0o644)
	write(t, root, "/var/www/nc/js/app.js", "var a={token:\"aB3dE5fG7hJ9\","+strings.Repeat("b:1,", 200)+"};\n", 0o644)
	// What the check is for: a systemd drop-in and a script holding keys.
	write(t, root, "/var/www/nc/deploy/override.conf", "[Service]\nEnvironment=API_KEY=k8Hd7sP2qLx9\n", 0o644)
	write(t, root, "/var/www/nc/deploy/bot.sh", "BOT_TOKEN=123456:AAEhBP0av28f\n", 0o755)

	got := runScan(t, root, []string{"/var/www"}, nil)
	for p := range got {
		if strings.HasPrefix(p, "secrets.content ") && !strings.Contains(p, "/deploy/") {
			t.Errorf("false positive: %s (%s)", p, got[p].Detail)
		}
	}
	for _, p := range []string{"/var/www/nc/deploy/override.conf", "/var/www/nc/deploy/bot.sh"} {
		if _, ok := got["secrets.content "+p]; !ok {
			t.Errorf("real credential in %s not found", p)
		}
	}
}

func TestConfigFileReadable(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/vetctl/config.toml", string(packaging.ExampleConfig), 0o644)
	cfgPath := func(c *config.Config) { c.Path = "/etc/vetctl/config.toml" }
	got := runScan(t, root, []string{"/srv"}, cfgPath)
	if f, ok := got["secrets.config /etc/vetctl/config.toml"]; !ok || f.Severity != finding.Medium {
		t.Errorf("world-readable config: %+v, want medium", f)
	}

	write(t, root, "/etc/vetctl/config.toml", "[notify]\npassword = \"inline-secret\"\n", 0o644)
	got = runScan(t, root, []string{"/srv"}, cfgPath)
	if f, ok := got["secrets.config /etc/vetctl/config.toml"]; !ok || f.Severity != finding.High {
		t.Errorf("config with inline credentials: %+v, want high", f)
	}

	chmod(t, root, "/etc/vetctl/config.toml", 0o600)
	got = runScan(t, root, []string{"/srv"}, cfgPath)
	if f, ok := got["secrets.config /etc/vetctl/config.toml"]; ok {
		t.Errorf("0600 config reported: %s", f.Title)
	}
}
