// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package vulns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/usrutils/vetctl/internal/config"
	"github.com/usrutils/vetctl/internal/feeds"
	"github.com/usrutils/vetctl/internal/inventory"
	"github.com/usrutils/vetctl/internal/scan"
	"github.com/usrutils/vetctl/internal/sysx"
)

func TestSettleFixed(t *testing.T) {
	vs := []feeds.Vuln{
		{ID: "a", Fixes: []string{"5.7.3", "7.0.8", "7.1.0"}},
		{ID: "b", Fixes: []string{"5.7.3"}},
		{ID: "c", Fixed: "8.0.0"},
		{ID: "d"},
	}
	settleFixed(vs, "7.0.6", "semver:npm")
	want := []string{"7.0.8", "", "8.0.0", ""}
	for i, v := range vs {
		if v.Fixed != want[i] {
			t.Errorf("%s: fixed = %q, want %q", v.ID, v.Fixed, want[i])
		}
	}
}

func TestGroupDeps(t *testing.T) {
	gs := groupDeps([]inventory.Dependency{
		{Ecosystem: "npm", Name: "pkg", Version: "7.0.6", File: "/srv/b/package-lock.json"},
		{Ecosystem: "npm", Name: "pkg", Version: "7.0.6", File: "/srv/a/package-lock.json"},
		{Ecosystem: "npm", Name: "pkg", Version: "7.0.6", File: "/srv/a/package-lock.json"},
		{Ecosystem: "npm", Name: "pkg", Version: "8.0.0", File: "/srv/c/package-lock.json"},
	})
	if len(gs) != 2 || len(gs[0].files) != 2 || gs[0].File != "/srv/a/package-lock.json" || len(gs[1].files) != 1 {
		t.Fatalf("groups = %+v", gs)
	}
	p := testPrioritizer(nil, nil)
	f := depFinding(p, gs[0], []feeds.Vuln{{ID: "CVE-2025-1", Fixed: "7.0.8"}})
	g := depFinding(p, gs[0], []feeds.Vuln{{ID: "CVE-2025-9", Fixed: "7.0.9"}, {ID: "CVE-2025-1", Fixed: "7.0.8"}})
	if f.Subject != g.Subject || f.Subject != "npm:pkg@7.0.6" {
		t.Fatalf("subject must not depend on the lead CVE: %q vs %q", f.Subject, g.Subject)
	}
	if !strings.HasSuffix(f.Title, "in 2 locations") || !strings.Contains(f.Detail, "/srv/b/package-lock.json") {
		t.Fatalf("title = %q detail = %q", f.Title, f.Detail)
	}
}

func TestDepExcluded(t *testing.T) {
	pats := []string{"/var/www/legacy/", "/srv/*/static"}
	for file, want := range map[string]bool{
		"/var/www/legacy/package-lock.json":        true,
		"/var/www/legacyapp/package-lock.json":     false,
		"/srv/app/static/js/package-lock.json":     true,
		"/srv/app/src/package-lock.json":           false,
		"/home/u/project/requirements.txt":         false,
		"/var/www/legacy/sub/dir/requirements.txt": true,
	} {
		if got := depExcluded(file, pats); got != want {
			t.Errorf("%s: excluded = %v, want %v", file, got, want)
		}
	}
}

func TestSelectDepsInstalled(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"srv/bundle", "srv/app/node_modules", "srv/skip/node_modules"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Vulns.AppDependenciesExclude = []string{"/srv/skip"}
	env := &scan.Env{Config: cfg, FS: sysx.FS{Root: root}}
	deps := []inventory.Dependency{
		{Ecosystem: "npm", Name: "a", Version: "1", File: "/srv/bundle/package-lock.json"},
		{Ecosystem: "npm", Name: "b", Version: "1", File: "/srv/app/package-lock.json"},
		{Ecosystem: "npm", Name: "c", Version: "1", File: "/srv/skip/package-lock.json"},
	}
	got, excl, notInst := filterDeps(env, deps)
	if len(got) != 1 || got[0].Name != "b" || len(excl) != 1 || len(notInst) != 1 {
		t.Fatalf("kept = %+v excluded = %v not installed = %v", got, excl, notInst)
	}
	cfg.Vulns.AppDependenciesInstalled = false
	if got, _, _ := filterDeps(env, deps); len(got) != 2 {
		t.Fatalf("with the install check off, kept = %+v", got)
	}
}
