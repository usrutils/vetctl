// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package secrets

import (
	"fmt"
	"io/fs"
	"path"
	"syscall"

	"github.com/usrutils/vetctl/internal/finding"
	"github.com/usrutils/vetctl/internal/fswalk"
	"github.com/usrutils/vetctl/internal/rules"
	"github.com/usrutils/vetctl/internal/scan"
)

// distroKeyGroups are groups that distributions create so services can read
// private keys, e.g. Debian's ssl-cert for 0640 root:ssl-cert keys. Group
// read access for them is intended and not reported.
var distroKeyGroups = []string{"ssl-cert"}

// exposure is how far a file's content is reachable for other local users.
type exposure int

const (
	exposedNone  exposure = iota
	exposedLoose          // mode too permissive, but a parent directory blocks access
	exposedGroup          // readable by members of the file's group
	exposedWorld          // readable by every local user
)

type dirInfo struct {
	perm fs.FileMode
	gid  uint32
	ok   bool
}

// access decides whether files are reachable through their parent
// directories. It caches directory lookups for one scan.
type access struct {
	env     *scan.Env
	dirs    map[string]dirInfo
	allowed map[uint32]bool
}

func newAccess(env *scan.Env) *access {
	a := &access{env: env, dirs: map[string]dirInfo{}, allowed: map[uint32]bool{}}
	if groups, err := rules.ReadGroups(env.FS); err == nil {
		for _, name := range distroKeyGroups {
			if gid, ok := groups[name]; ok {
				a.allowed[uint32(gid)] = true
			}
		}
	}
	return a
}

func (a *access) dir(p string) dirInfo {
	if d, ok := a.dirs[p]; ok {
		return d
	}
	var d dirInfo
	if st, err := a.env.FS.Stat(p); err == nil {
		d = dirInfo{perm: st.Mode().Perm(), ok: true}
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			d.gid = s.Gid
		}
	}
	a.dirs[p] = d
	return d
}

// reach reports whether others, and members of group gid, can traverse
// every parent directory of p. The root directory itself is not checked:
// under a root prefix it is the prefix, not part of the scanned system.
// Directories that cannot be read are assumed to be traversable.
func (a *access) reach(p string, gid uint32) (others, group bool) {
	others, group = true, true
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		info := a.dir(d)
		if !info.ok {
			continue
		}
		if info.perm&0o001 == 0 {
			others = false
			if info.perm&0o010 == 0 || info.gid != gid {
				group = false
			}
		}
	}
	return others, group
}

// exposure returns who can read the file. Group access counts only when
// group is true, the group is not root and not a distribution key group.
func (a *access) exposure(e fswalk.Entry, group bool) exposure {
	world := e.WorldReadable()
	grp := group && e.GroupReadable() && e.GID != 0 && !a.allowed[e.GID]
	if !world && !grp {
		return exposedNone
	}
	others, members := a.reach(e.Path, e.GID)
	switch {
	case world && others:
		return exposedWorld
	case grp && members:
		return exposedGroup
	}
	return exposedLoose
}

// entryOf builds an index entry from a stat result.
func entryOf(p string, st fs.FileInfo) fswalk.Entry {
	e := fswalk.Entry{Path: p, Mode: st.Mode(), Size: st.Size(), ModTime: st.ModTime()}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		e.UID, e.GID = s.Uid, s.Gid
	}
	return e
}

func whoCanRead(e fswalk.Entry, x exposure) string {
	if x == exposedWorld || x == exposedLoose && e.WorldReadable() {
		return "every local user"
	}
	return fmt.Sprintf("members of group %d", e.GID)
}

// exposureFinding builds the finding for an exposed file. sev is used for
// world access, groupSev for group access; loose modes are Low.
func exposureFinding(check string, e fswalk.Entry, x exposure, what string, sev, groupSev finding.Severity, why string) finding.Finding {
	who := whoCanRead(e, x)
	f := finding.Finding{
		Check:    check,
		Subject:  e.Path,
		Evidence: map[string]any{"mode": fmt.Sprintf("%04o", e.Mode.Perm()), "uid": e.UID, "gid": e.GID},
	}
	if x == exposedLoose {
		f.Severity = finding.Low
		f.Title = fmt.Sprintf("%s %s: file mode too permissive, but protected by directory permissions", what, e.Path)
		f.Detail = fmt.Sprintf("%s (mode %04o) would be readable by %s, but a parent directory does not let "+
			"them in, so the file is not reachable today. It becomes readable as soon as that directory "+
			"is opened up or the file is moved.", e.Path, e.Mode.Perm(), who)
		f.Evidence["protected_by_directory"] = true
		return f
	}
	f.Severity = sev
	if x == exposedGroup {
		f.Severity = groupSev
	}
	f.Title = fmt.Sprintf("%s %s is readable by %s", what, e.Path, who)
	f.Detail = fmt.Sprintf("%s (mode %04o) can be read by %s. %s", e.Path, e.Mode.Perm(), who, why)
	return f
}
