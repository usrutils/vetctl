// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"context"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/usrutils/vetctl/internal/feeds"
	"github.com/usrutils/vetctl/internal/finding"
	"github.com/usrutils/vetctl/internal/inventory"
	"github.com/usrutils/vetctl/internal/scan"
)

// depManager maps an OSV app ecosystem to the comparison rules used for
// picking the highest fixed version.
func depManager(eco string) string { return "semver:" + eco }

func checkAppDependencies(ctx context.Context, env *scan.Env, r *scan.Reporter, fc *feeds.Client, p *prioritizer) {
	r.AddTotal(1)
	deps, err := inventory.AppDependencies(ctx, env)
	if err != nil {
		r.Error(fmt.Errorf("app dependencies: %w", err))
		r.Done()
		return
	}
	if len(env.Opts.Targets) > 0 {
		deps = slices.DeleteFunc(deps, func(d inventory.Dependency) bool { return !env.Opts.MatchesTarget(d.Name) })
	}
	deps = selectDeps(env, r, deps)
	if len(deps) == 0 {
		r.Debug("no lock files with installed dependencies found")
		r.Done()
		return
	}
	pkgs := groupDeps(deps)
	files := map[string]bool{}
	queries := make([]feeds.Package, len(pkgs))
	for i, d := range pkgs {
		queries[i] = feeds.Package{Ecosystem: d.Ecosystem, Name: d.Name, Version: d.Version}
		for _, f := range d.files {
			files[f] = true
		}
	}
	res, err := fc.OSV(ctx, queries)
	if err != nil {
		r.Error(feedError("OSV.dev lookup for app dependencies", err))
		r.Done()
		return
	}
	r.Info("OSV: %d dependencies in %d lock %s checked", len(pkgs), len(files), plural(len(files), "file", "files"))
	type hit struct {
		dep   depGroup
		vulns []feeds.Vuln
	}
	var hits []hit
	for i, d := range pkgs {
		vs := slices.Clone(res[i])
		settleFixed(vs, d.Version, depManager(d.Ecosystem))
		vs = dedupe(vs, depManager(d.Ecosystem))
		if env.Config.Vulns.IgnoreUnfixed {
			vs = slices.DeleteFunc(vs, func(v feeds.Vuln) bool { return v.Fixed == "" })
		}
		if len(vs) > 0 {
			hits = append(hits, hit{d, vs})
		}
	}
	if len(hits) == 0 {
		r.Pass("deps.vulnerable", fmt.Sprintf("%d app dependencies, no known vulnerabilities", len(pkgs)))
		return
	}
	all := make([][]feeds.Vuln, 0, len(hits))
	for _, h := range hits {
		all = append(all, h.vulns)
	}
	p.loadEPSS(all)
	sort.Slice(hits, func(i, j int) bool { return hits[i].dep.key() < hits[j].dep.key() })
	r.AddTotal(len(hits) - 1)
	for _, h := range hits {
		r.Find(depFinding(p, h.dep, h.vulns))
	}
}

// selectDeps drops dependencies from excluded paths and, unless disabled,
// from lock files whose dependencies were never installed.
func selectDeps(env *scan.Env, r *scan.Reporter, deps []inventory.Dependency) []inventory.Dependency {
	keep, excluded, notInstalled := filterDeps(env, deps)
	if len(excluded) > 0 {
		r.Debug("skipping %d lock %s in vulns.app_dependencies_exclude", len(excluded), plural(len(excluded), "file", "files"))
	}
	if len(notInstalled) > 0 {
		r.Info("skipping %d lock %s without installed dependencies next to them (set vulns.app_dependencies_installed = false to check them)",
			len(notInstalled), plural(len(notInstalled), "file", "files"))
		for _, f := range notInstalled {
			r.Debug("not installed: %s (no %s next to it)", f, strings.Join(inventory.InstallDirs(path.Base(f)), ", "))
		}
	}
	return keep
}

func filterDeps(env *scan.Env, deps []inventory.Dependency) (keep []inventory.Dependency, excluded, notInstalled []string) {
	cfg := env.Config.Vulns
	installed := map[string]bool{}
	for _, d := range deps {
		if depExcluded(d.File, cfg.AppDependenciesExclude) {
			if !slices.Contains(excluded, d.File) {
				excluded = append(excluded, d.File)
			}
			continue
		}
		if cfg.AppDependenciesInstalled {
			ok, seen := installed[d.File]
			if !seen {
				ok = inventory.DependenciesInstalled(env.FS, d.File)
				installed[d.File] = ok
				if !ok {
					notInstalled = append(notInstalled, d.File)
				}
			}
			if !ok {
				continue
			}
		}
		keep = append(keep, d)
	}
	return keep, excluded, notInstalled
}

// locationLines lists the lock files a dependency was found in, at most
// limit of them.
func locationLines(files []string, limit int) string {
	if len(files) == 1 {
		return "Found in " + files[0] + ".\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Found in %d locations:\n", len(files))
	for i, f := range files {
		if i == limit {
			fmt.Fprintf(&b, "  ... and %d more\n", len(files)-limit)
			break
		}
		b.WriteString("  " + f + "\n")
	}
	return b.String()
}

// depExcluded reports whether a lock file is under one of the exclude
// patterns: a path prefix (on a directory boundary) or a glob.
func depExcluded(file string, patterns []string) bool {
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

// depGroup is one dependency (ecosystem, name, version) and every lock
// file it appears in. A package vendored into many apps is one problem,
// reported once.
type depGroup struct {
	inventory.Dependency
	files []string
}

func (d depGroup) key() string { return d.Ecosystem + "\x00" + d.Name + "\x00" + d.Version }

func groupDeps(deps []inventory.Dependency) []depGroup {
	idx := map[string]int{}
	var out []depGroup
	for _, d := range deps {
		g := depGroup{Dependency: d}
		k := g.key()
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, g)
		}
		if !slices.Contains(out[i].files, d.File) {
			out[i].files = append(out[i].files, d.File)
		}
	}
	for i := range out {
		sort.Strings(out[i].files)
		out[i].File = out[i].files[0]
	}
	return out
}

func depFinding(p *prioritizer, d depGroup, vs []feeds.Vuln) finding.Finding {
	a := p.assess(vs, depManager(d.Ecosystem))
	title := titleFor(d.Name, d.Version, a, len(a.ordered))
	if len(a.kev) > 0 {
		title += " (KEV)"
	}
	where := d.File
	if n := len(d.files); n > 1 {
		where = fmt.Sprintf("%d locations", n)
	}
	title += " in " + where

	var b strings.Builder
	fmt.Fprintf(&b, "%s dependency %s %s has %d known %s.\n", d.Ecosystem, d.Name, d.Version,
		len(a.ordered), plural(len(a.ordered), "vulnerability", "vulnerabilities"))
	b.WriteString(locationLines(d.files, 20))
	b.WriteString("\n" + p.vulnLines(a.ordered, 15))

	ids := []string{}
	for _, v := range a.ordered {
		ids = append(ids, displayID(v))
	}
	refs := []string{}
	for i, v := range a.ordered {
		if i == 5 {
			break
		}
		refs = append(refs, "https://osv.dev/vulnerability/"+v.ID)
	}
	ev := map[string]any{"ecosystem": d.Ecosystem, "package": d.Name, "version": d.Version,
		"file": d.File, "locations": d.files, "vulns": ids}
	if a.fixed != "" {
		ev["fixed"] = a.fixed
	}
	if len(a.kev) > 0 {
		ev["kev"] = a.kev
	}
	return finding.Finding{
		Check: "dependency.vulnerable",
		// The subject (and so the ID) names the package, not its lead CVE
		// or one of its locations, so new advisories or another app
		// vendoring the same version do not turn it into a new finding.
		Subject:    d.Ecosystem + ":" + d.Name + "@" + d.Version,
		Severity:   a.sev,
		Title:      title,
		Detail:     b.String(),
		Tags:       a.tags,
		Evidence:   ev,
		References: refs,
	}
}
