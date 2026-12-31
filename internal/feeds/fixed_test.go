// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package feeds

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestFixedVersions(t *testing.T) {
	const multi = `{"id":"GHSA-1","affected":[{"package":{"ecosystem":"npm","name":"pkg"},
	 "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"5.7.3"}]},
	           {"type":"SEMVER","events":[{"introduced":"7.0.0"},{"fixed":"7.0.8"}]}]}]}`
	var rec osvRecord
	if err := json.Unmarshal([]byte(multi), &rec); err != nil {
		t.Fatal(err)
	}
	v := toVuln(&rec, Package{Ecosystem: "npm", Name: "pkg", Version: "7.0.6"})
	if !slices.Equal(v.Fixes, []string{"5.7.3", "7.0.8"}) || v.OtherFix != "" {
		t.Fatalf("fixes = %v other = %q", v.Fixes, v.OtherFix)
	}

	const other = `{"id":"DEBIAN-CVE-2025-1","affected":[{"package":{"ecosystem":"Debian:13","name":"mariadb"},
	 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:11.8.8-1"}]}]},
	 {"package":{"ecosystem":"Debian:12","name":"mariadb"},
	 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	rec = osvRecord{}
	if err := json.Unmarshal([]byte(other), &rec); err != nil {
		t.Fatal(err)
	}
	v = toVuln(&rec, Package{Ecosystem: "Debian:12", Name: "mariadb", Version: "1:10.11.6-0+deb12u1"})
	if v.Fixed != "" || len(v.Fixes) != 0 {
		t.Fatalf("a Debian 13 fix must not count for Debian 12: fixed = %q fixes = %v", v.Fixed, v.Fixes)
	}
	if v.OtherFix != "1:11.8.8-1" || v.OtherFixEco != "Debian:13" {
		t.Fatalf("other = %q %q", v.OtherFix, v.OtherFixEco)
	}
}
