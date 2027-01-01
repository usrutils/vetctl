// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/usrutils/vetctl/internal/fswalk"
	"github.com/usrutils/vetctl/internal/scan"
	"github.com/usrutils/vetctl/internal/sysx"
)

// maxLockFile is the largest lock file read.
const maxLockFile = 32 << 20

// lockFileNames are the files AppDependencies parses.
var lockFileNames = map[string]bool{
	"go.sum":            true,
	"go.mod":            true,
	"package-lock.json": true,
	"requirements.txt":  true,
	"Cargo.lock":        true,
}

// skipDirNames are directories never searched for lock files: dependency
// trees of other projects, VCS data, build output and test fixtures.
var skipDirNames = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, "target": true,
	"__pycache__": true, ".cache": true, "testdata": true, "fixtures": true,
	".github": true, ".npm": true, ".nvm": true, ".rustup": true,
	".oh-my-zsh": true, ".vscode-server": true, ".cursor-server": true,
	".m2": true, ".gradle": true, "snap": true,
}

// skipDirPaths are path fragments of tool and package caches. Lock files in
// them belong to tools (an IDE's bundled eslint, an editor plugin, the Go
// module cache), not to software the admin deploys, and cannot be fixed by
// upgrading anything on the server.
var skipDirPaths = []string{
	"/go/pkg/mod", "/.local/share/", "/.cargo/registry", "/.cargo/git",
	"/.local/lib/python", "/.pyenv/", "/.nvm/",
}

func skipDepDir(p, name string) bool {
	if skipDirNames[name] {
		return true
	}
	p += "/"
	for _, frag := range skipDirPaths {
		if strings.Contains(p, frag) {
			return true
		}
	}
	return false
}

// installDirs are the directories that show a lock file's dependencies were
// installed next to it. A lock file without one only describes software
// that is not on the machine (for example an app that ships a prebuilt
// bundle), so upgrading anything here cannot change it.
var installDirs = map[string][]string{
	"package-lock.json": {"node_modules"},
	"go.sum":            {"vendor"},
	"go.mod":            {"vendor"},
	"requirements.txt":  {".venv", "venv", "site-packages"},
	"Cargo.lock":        {"target"},
}

// InstallDirs lists the directories that count as an installation of the
// dependencies in a lock file with the given base name.
func InstallDirs(lockName string) []string { return installDirs[lockName] }

// DependenciesInstalled reports whether the dependencies of a lock file
// were installed: one of its install directories exists next to it.
func DependenciesInstalled(fsys sysx.FS, file string) bool {
	dir := path.Dir(file)
	for _, d := range installDirs[path.Base(file)] {
		if fi, err := fsys.Stat(path.Join(dir, d)); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}

// IsLockFile reports whether a base name is a supported lock file.
func IsLockFile(name string) bool { return lockFileNames[name] }

// AppDeps is the result of the lock file search.
type AppDeps struct {
	Deps []Dependency
	// Excluded are lock files under vulns.app_dependencies_exclude.
	Excluded []string
	// NotInstalled are lock files without an install directory next to
	// them (only with vulns.app_dependencies_installed).
	NotInstalled []string
	// Unread are lock files left out after MaxAppDeps was reached.
	Unread []string
}

// scanAppDependencies finds lock files and parses them one at a time. The
// walk only collects paths; excluded and not installed lock files are never
// opened, and each file's bytes are dropped as soon as it is parsed, so
// memory stays at one lock file however many the filesystem holds.
func scanAppDependencies(ctx context.Context, env *scan.Env) (*AppDeps, error) {
	w, err := fswalk.FromEnv(env)
	if err != nil {
		return nil, err
	}
	var paths []string
	err = w.Walk(ctx, func(p string, d fs.DirEntry) error {
		if d.IsDir() {
			if skipDepDir(p, d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && IsLockFile(d.Name()) {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	cfg := env.Config.Vulns
	res := &AppDeps{}
	var keep []string
	for _, p := range paths {
		switch {
		case DepExcluded(p, cfg.AppDependenciesExclude):
			res.Excluded = append(res.Excluded, p)
		case cfg.AppDependenciesInstalled && !DependenciesInstalled(env.FS, p):
			res.NotInstalled = append(res.NotInstalled, p)
		default:
			keep = append(keep, p)
		}
	}
	res.Deps, err = parseLockPaths(ctx, keep, func(p string) ([]byte, error) {
		f, err := env.FS.Open(p)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, maxLockFile))
	})
	var tooMany *TooManyDepsError
	if errors.As(err, &tooMany) {
		res.Unread = tooMany.Skipped
		err = nil
	}
	return res, err
}

// MaxAppDeps caps the distinct dependencies kept from lock files. Lock files
// after the cap are not read, so memory stays bounded whatever a data or
// backup directory holds. A real host has a few thousand.
const MaxAppDeps = 200_000

// TooManyDepsError reports the lock files left unread at the cap.
type TooManyDepsError struct{ Skipped []string }

func (e *TooManyDepsError) Error() string {
	return fmt.Sprintf("more than %d distinct app dependencies; %d lock files not read", MaxAppDeps, len(e.Skipped))
}

// parseLockPaths reads and parses lock files one at a time. A go.mod next
// to a go.sum takes precedence, because go.sum also lists versions that are
// not in the build.
func parseLockPaths(ctx context.Context, paths []string, read func(string) ([]byte, error)) ([]Dependency, error) {
	sort.Strings(paths)
	has := make(map[string]bool, len(paths))
	for _, p := range paths {
		has[p] = true
	}
	// One entry per ecosystem, name and version, with every lock file it
	// is in: the same package vendored into hundreds of apps is stored
	// once. Strings are copied so no entry keeps a whole file alive.
	var out []Dependency
	idx := map[string]int{}
	for n, p := range paths {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if len(out) >= MaxAppDeps {
			return out, &TooManyDepsError{Skipped: paths[n:]}
		}
		if path.Base(p) == "go.sum" && has[path.Join(path.Dir(p), "go.mod")] {
			continue
		}
		data, err := read(p)
		if err != nil {
			continue
		}
		for _, d := range ParseLockFile(p, data) {
			key := d.Ecosystem + "\x00" + d.Name + "\x00" + d.Version
			if i, ok := idx[key]; ok {
				if fs := out[i].Files; fs[len(fs)-1] != p {
					out[i].Files = append(fs, p)
				}
				continue
			}
			idx[strings.Clone(key)] = len(out)
			out = append(out, Dependency{
				Name:      strings.Clone(d.Name),
				Version:   strings.Clone(d.Version),
				Ecosystem: d.Ecosystem,
				File:      p,
				Files:     []string{p},
			})
		}
	}
	return out, nil
}

// ParseLockFile parses one lock file by its base name.
func ParseLockFile(p string, data []byte) []Dependency {
	switch path.Base(p) {
	case "go.mod":
		return ParseGoMod(string(data), p)
	case "go.sum":
		return ParseGoSum(string(data), p)
	case "package-lock.json":
		return ParsePackageLock(data, p)
	case "requirements.txt":
		return ParseRequirements(string(data), p)
	case "Cargo.lock":
		return ParseCargoLock(data, p)
	}
	return nil
}

// ParseLockFiles parses a set of lock files keyed by path (used for files
// read out of container images).
func ParseLockFiles(files map[string][]byte) []Dependency {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	out, _ := parseLockPaths(context.Background(), paths, func(p string) ([]byte, error) { return files[p], nil })
	return out
}

// DepExcluded reports whether a lock file is under one of the exclude
// patterns: a path prefix (on a directory boundary) or a glob.
func DepExcluded(file string, patterns []string) bool {
	for _, p := range patterns {
		if p == "" {
			continue
		}
		if strings.ContainsAny(p, "*?[") {
			for dir := file; ; dir = path.Dir(dir) {
				if ok, _ := path.Match(p, dir); ok {
					return true
				}
				if dir == "/" || dir == "." {
					break
				}
			}
			continue
		}
		p = strings.TrimSuffix(p, "/")
		if file == p || strings.HasPrefix(file, p+"/") {
			return true
		}
	}
	return false
}

// ParseGoMod returns the require directives of a go.mod file.
func ParseGoMod(data, file string) []Dependency {
	var out []Dependency
	inBlock := false
	for line := range strings.SplitSeq(data, "\n") {
		line, _, _ = strings.Cut(line, "//")
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "require ("):
			inBlock = true
			continue
		case inBlock && line == ")":
			inBlock = false
			continue
		case strings.HasPrefix(line, "require "):
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		case !inBlock:
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasPrefix(f[1], "v") {
			out = append(out, Dependency{Name: f[0], Version: f[1], Ecosystem: "Go", File: file})
		}
	}
	return out
}

// ParseGoSum returns the highest version of each module in a go.sum.
func ParseGoSum(data, file string) []Dependency {
	best := map[string]string{}
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasSuffix(f[1], "/go.mod") {
			continue
		}
		if cur, ok := best[f[0]]; !ok || compareSemver(f[1], cur) > 0 {
			best[f[0]] = f[1]
		}
	}
	out := make([]Dependency, 0, len(best))
	for n, v := range best {
		out = append(out, Dependency{Name: n, Version: v, Ecosystem: "Go", File: file})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ParsePackageLock parses npm package-lock.json (lockfileVersion 1, 2 and 3).
func ParsePackageLock(data []byte, file string) []Dependency {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Name    string `json:"name"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]npmV1Dep `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Dependency
	add := func(name, ver string) {
		if name == "" || ver == "" || strings.ContainsAny(ver, ":/") {
			return // git, file and link dependencies have no registry version
		}
		key := name + "@" + ver
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Dependency{Name: name, Version: ver, Ecosystem: "npm", File: file})
	}
	if len(lock.Packages) > 0 {
		for k, p := range lock.Packages {
			if k == "" || p.Link {
				continue
			}
			i := strings.LastIndex(k, "node_modules/")
			if i < 0 {
				continue // workspace package
			}
			name := k[i+len("node_modules/"):]
			if p.Name != "" {
				name = p.Name
			}
			add(name, p.Version)
		}
	} else {
		var walk func(map[string]npmV1Dep)
		walk = func(deps map[string]npmV1Dep) {
			for n, d := range deps {
				add(n, d.Version)
				walk(d.Dependencies)
			}
		}
		walk(lock.Dependencies)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// ParseRequirements parses pinned (==) entries of a pip requirements file.
func ParseRequirements(data, file string) []Dependency {
	var out []Dependency
	for line := range strings.SplitSeq(data, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line, _, _ = strings.Cut(line, ";") // environment markers
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "\\"))
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		name, ver, ok := strings.Cut(line, "==")
		if !ok {
			continue
		}
		ver = strings.TrimPrefix(ver, "=") // ===
		ver, _, _ = strings.Cut(strings.TrimSpace(ver), " ")
		if i := strings.IndexByte(name, '['); i >= 0 {
			name = name[:i]
		}
		name = normalizePyPI(strings.TrimSpace(name))
		if name == "" || ver == "" || strings.ContainsAny(ver, "*,") {
			continue
		}
		out = append(out, Dependency{Name: name, Version: ver, Ecosystem: "PyPI", File: file})
	}
	return out
}

// normalizePyPI applies PEP 503 name normalization.
func normalizePyPI(n string) string {
	n = strings.ToLower(n)
	var b strings.Builder
	prevSep := false
	for _, c := range n {
		if c == '-' || c == '_' || c == '.' {
			if !prevSep {
				b.WriteByte('-')
			}
			prevSep = true
			continue
		}
		prevSep = false
		b.WriteRune(c)
	}
	return b.String()
}

// ParseCargoLock parses registry packages from a Cargo.lock.
func ParseCargoLock(data []byte, file string) []Dependency {
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  string `toml:"source"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &lock); err != nil {
		return nil
	}
	var out []Dependency
	for _, p := range lock.Package {
		if !strings.HasPrefix(p.Source, "registry+") && !strings.HasPrefix(p.Source, "sparse+") {
			continue // workspace members and git dependencies
		}
		out = append(out, Dependency{Name: p.Name, Version: p.Version, Ecosystem: "crates.io", File: file})
	}
	return out
}
