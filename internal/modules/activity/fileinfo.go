// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package activity

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits for the file contents kept in the drift state.
const (
	maxContentFile  = 64 << 10  // larger files are hashed but not kept
	maxContentTotal = 512 << 10 // all kept contents together
	maxDiffLines    = 40
	maxJournalLines = 5
)

// fileMeta is what the filesystem says about a drifted file.
type fileMeta struct {
	Mtime    time.Time
	Ctime    time.Time // zero when the platform does not expose it
	UID      int
	HasUID   bool
	Mode     fs.FileMode
	Link     string // symlink target, if the path is a link
	Unstated bool   // Lstat failed (file gone or unreadable)
}

// stat collects mtime, ctime, owner and mode of p without following a
// final symlink (enabling a unit creates a link; its time is what matters).
func (d *drift) stat(p string) fileMeta {
	fi, err := d.env.FS.Lstat(p)
	if err != nil {
		return fileMeta{Unstated: true}
	}
	m := fileMeta{Mtime: fi.ModTime(), Mode: fi.Mode()}
	m.Ctime, m.UID, m.HasUID = statExtra(fi)
	if fi.Mode()&fs.ModeSymlink != 0 {
		m.Link, _ = d.env.FS.Readlink(p)
	}
	return m
}

func (d *drift) userName(uid int) string {
	for _, u := range d.passwd() {
		if u.UID == uid {
			return u.Name
		}
	}
	return ""
}

// describe renders m as one sentence and adds it to ev.
func (d *drift) describe(m fileMeta, ev map[string]any) string {
	if m.Unstated {
		return "The file could not be examined (it may be gone already)."
	}
	parts := []string{"modified " + m.Mtime.Format(time.RFC3339)}
	ev["mtime"] = m.Mtime.Format(time.RFC3339)
	if !m.Ctime.IsZero() {
		parts = append(parts, "inode changed "+m.Ctime.Format(time.RFC3339))
		ev["ctime"] = m.Ctime.Format(time.RFC3339)
	}
	if m.HasUID {
		ev["uid"] = m.UID
		owner := fmt.Sprintf("UID %d", m.UID)
		if name := d.userName(m.UID); name != "" {
			ev["owner"] = name
			owner = fmt.Sprintf("%s (UID %d)", name, m.UID)
		}
		parts = append(parts, "owner "+owner)
	}
	parts = append(parts, "mode "+m.Mode.String())
	ev["mode"] = m.Mode.String()
	if m.Link != "" {
		parts = append(parts, "link to "+m.Link)
		ev["link"] = m.Link
	}
	s := strings.Join(parts, ", ")
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// fileDetail builds the shared detail block for a drifted file: metadata,
// journal lines and the change in content. lead is the first paragraph.
func (d *drift) fileDetail(ctx context.Context, p, lead string, changed bool) (string, map[string]any) {
	ev := map[string]any{"path": p}
	m := d.stat(p)
	paras := []string{lead, d.describe(m, ev)}
	if !m.Unstated && isCronSpool(p) {
		if lines := d.cronJournal(ctx, path.Base(p), m.Mtime); len(lines) > 0 {
			ev["journal"] = lines
			paras = append(paras, "Journal:\n"+strings.Join(lines, "\n"))
		}
	}
	if diff, note := d.contentChange(p, changed); diff != "" {
		ev["diff"] = diff
		paras = append(paras, "Changes since the last scan:\n"+diff)
	} else if note != "" {
		paras = append(paras, note)
	}
	return strings.Join(paras, "\n\n"), ev
}

// --- content kept between scans ---

// loadContent reads the contents stored by the previous scan. Reports
// written before contents were kept have none: changes then show no diff.
func (d *drift) loadContent() {
	if d.content != nil {
		return
	}
	d.content = map[string]string{}
	d.prevContent = map[string]string{}
	d.env.PrevState(d.r.StateKey("content"), &d.prevContent)
}

// keep remembers the content of p for the next scan if it is small text
// that does not look like it holds secrets.
func (d *drift) keep(p string, b []byte) {
	d.loadContent()
	if len(b) > maxContentFile || !isText(b) || looksSecret(p, b) || d.contentBytes+len(b) > maxContentTotal {
		return
	}
	d.content[p] = string(b)
	d.contentBytes += len(b)
}

// saveContent stores the kept contents in the report state. It is a map,
// so `vetctl diff` (which compares lists) leaves it alone.
func (d *drift) saveContent() {
	d.loadContent()
	d.r.SetState("content", d.content)
}

// contentChange returns a diff of p against the previous scan, or a note
// saying why there is none. For a new file the diff is its whole content.
func (d *drift) contentChange(p string, changed bool) (diff, note string) {
	d.loadContent()
	b, err := d.env.FS.ReadFile(p)
	if err != nil {
		return "", ""
	}
	switch {
	case len(b) == 0:
		return "", "The file is empty."
	case looksSecret(p, b):
		return "", "Content not shown: the file looks like it holds secrets."
	case !isText(b):
		return "", "Content not shown: not a text file."
	case len(b) > maxContentFile:
		return "", "Content not shown: the file is larger than 64 KiB."
	}
	before := ""
	if changed {
		old, ok := d.prevContent[p]
		if !ok || looksSecret(p, []byte(old)) {
			return "", "No earlier copy stored, so no diff is available."
		}
		before = old
	}
	out, ok := unifiedDiff(splitLines(before), splitLines(string(b)), maxDiffLines)
	if !ok {
		return "", "The change is too large to diff."
	}
	return strings.Join(out, "\n"), ""
}

func isText(b []byte) bool {
	return utf8.Valid(b) && !bytes.ContainsRune(b, 0)
}

var secretName = regexp.MustCompile(`(?i)(shadow|secret|credential|password|passwd-|token|\.key$|\.pem$|\.p12$|\.pfx$|^id_[a-z0-9]+$)`)
var secretLine = regexp.MustCompile(`(?i)(private key-----|(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*\S)`)

// looksSecret reports whether a file should never be stored or printed.
func looksSecret(p string, b []byte) bool {
	return secretName.MatchString(path.Base(p)) || secretLine.Match(b)
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// unifiedDiff returns a line diff of a and b with two lines of context,
// capped at maxLines. It gives up (false) when the inputs are too big.
func unifiedDiff(a, b []string, maxLines int) ([]string, bool) {
	n, m := len(a), len(b)
	if (n+1)*(m+1) > 1<<22 {
		return nil, false
	}
	// lcs[i][j] is the LCS length of a[i:] and b[j:].
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var ops []string
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && a[i] == b[j]:
			ops = append(ops, " "+a[i])
			i++
			j++
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, "-"+a[i])
			i++
		default:
			ops = append(ops, "+"+b[j])
			j++
		}
	}
	const context = 2
	show := make([]bool, len(ops))
	for k, op := range ops {
		if op[0] == ' ' {
			continue
		}
		for c := max(0, k-context); c <= min(len(ops)-1, k+context); c++ {
			show[c] = true
		}
	}
	var out []string
	last := -1
	for k, op := range ops {
		if !show[k] {
			continue
		}
		if last >= 0 && k != last+1 {
			out = append(out, "@@")
		}
		out = append(out, op)
		last = k
	}
	if len(out) > maxLines {
		rest := len(out) - maxLines
		out = append(out[:maxLines], fmt.Sprintf("... (%d more lines)", rest))
	}
	return out, true
}

// --- cron audit lines from the journal ---

func isCronSpool(p string) bool {
	return under(p, "/var/spool/cron") && path.Base(p) != "crontabs"
}

// cronJournal returns crontab(1) audit lines about user's crontab logged
// shortly before or at mtime. Best effort: nothing when there is no
// journal (same test as the logins module: systemd running and journalctl
// installed).
func (d *drift) cronJournal(ctx context.Context, user string, mtime time.Time) []string {
	if !d.env.Host.Systemd {
		return nil
	}
	if _, ok := d.env.Run.LookPath("journalctl"); !ok {
		return nil
	}
	res, err := d.env.Run.Run(ctx, "journalctl", cronJournalArgs(mtime)...)
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	return parseCronJournal(res.Stdout, user, mtime, maxJournalLines)
}

// cronJournalArgs asks for cron and crontab messages from 15 minutes before
// to 2 minutes after mtime (an edit session starts before the write).
func cronJournalArgs(mtime time.Time) []string {
	return []string{"-o", "json", "--no-pager", "-q",
		"--since=@" + strconv.FormatInt(mtime.Add(-15*time.Minute).Unix(), 10),
		"--until=@" + strconv.FormatInt(mtime.Add(2*time.Minute).Unix(), 10),
		"SYSLOG_IDENTIFIER=crontab", "SYSLOG_IDENTIFIER=cron"}
}

// cronAudit matches "(invoker) REPLACE (owner)" and its siblings.
var cronAudit = regexp.MustCompile(`^\((\S+)\) (BEGIN EDIT|END EDIT|REPLACE|DELETE) \((\S+)\)`)

type journalLine struct {
	t    time.Time
	text string
}

// parseCronJournal picks the audit lines about user's crontab from
// `journalctl -o json` output: the limit closest to mtime, in time order.
func parseCronJournal(out []byte, user string, mtime time.Time, limit int) []string {
	var found []journalLine
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var e struct {
			Message  any    `json:"MESSAGE"`
			Realtime string `json:"__REALTIME_TIMESTAMP"`
			Ident    string `json:"SYSLOG_IDENTIFIER"`
		}
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		msg, ok := e.Message.(string)
		if !ok {
			continue
		}
		sub := cronAudit.FindStringSubmatch(strings.TrimSpace(msg))
		if sub == nil || sub[3] != user {
			continue
		}
		us, err := strconv.ParseInt(e.Realtime, 10, 64)
		if err != nil {
			continue
		}
		t := time.UnixMicro(us)
		ident := e.Ident
		if ident == "" {
			ident = "cron"
		}
		found = append(found, journalLine{t, fmt.Sprintf("%s %s: %s", t.Format(time.RFC3339), ident, strings.TrimSpace(msg))})
	}
	dist := func(t time.Time) time.Duration {
		if d := t.Sub(mtime); d >= 0 {
			return d
		}
		return mtime.Sub(t)
	}
	slices.SortStableFunc(found, func(a, b journalLine) int { return cmp.Compare(dist(a.t), dist(b.t)) })
	if len(found) > limit {
		found = found[:limit]
	}
	slices.SortStableFunc(found, func(a, b journalLine) int { return a.t.Compare(b.t) })
	lines := make([]string, len(found))
	for i, l := range found {
		lines[i] = l.text
	}
	return lines
}
