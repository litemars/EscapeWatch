package advisories

import (
	"sort"
	"strings"
	"testing"

	"github.com/litemars/escapewatch/internal/findings"
)

var validComponents = map[string]bool{
	"runc": true, "containerd": true, "cri-o": true, "buildkit": true, "linux-kernel": true,
}

var validSeverities = map[findings.Severity]bool{
	findings.SevCritical: true, findings.SevHigh: true, findings.SevMedium: true,
	findings.SevLow: true, findings.SevInfo: true,
}

func TestCatalogWellFormed(t *testing.T) {
	ids := map[string]bool{}
	for key, a := range catalog {
		if a.ID != key {
			t.Errorf("catalog key %q != advisory ID %q", key, a.ID)
		}
		if !strings.HasPrefix(a.ID, "CVE-") {
			t.Errorf("%s: ID is not a CVE id", a.ID)
		}
		if !validComponents[a.Component] {
			t.Errorf("%s: unknown component %q", a.ID, a.Component)
		}
		if !validSeverities[a.Severity] {
			t.Errorf("%s: invalid severity %q", a.ID, a.Severity)
		}
		if a.Title == "" || a.Affected == "" {
			t.Errorf("%s: empty title or affected summary", a.ID)
		}
		if len(a.References) == 0 {
			t.Errorf("%s: no references", a.ID)
		}
		for _, ref := range a.References {
			if !strings.HasPrefix(ref, "https://") {
				t.Errorf("%s: non-https reference %q", a.ID, ref)
			}
		}
		ids[a.ID] = true
	}
	// Aliases must be distinct from every canonical id and from each other.
	seenAlias := map[string]string{}
	for _, a := range catalog {
		for _, alias := range a.Aliases {
			if ids[alias] {
				t.Errorf("%s: alias %q is also a canonical id", a.ID, alias)
			}
			if prev, dup := seenAlias[alias]; dup {
				t.Errorf("alias %q claimed by both %s and %s", alias, prev, a.ID)
			}
			seenAlias[alias] = a.ID
		}
	}
}

func TestGetByIDAndAlias(t *testing.T) {
	if _, ok := Get("CVE-2024-21626"); !ok {
		t.Fatal("expected to resolve canonical id")
	}
	// CVE-2023-2640 is an alias of CVE-2023-0386.
	a, ok := Get("CVE-2023-2640")
	if !ok || a.ID != "CVE-2023-0386" {
		t.Fatalf("expected alias to resolve to CVE-2023-0386, got %+v (%v)", a, ok)
	}
	if _, ok := Get("CVE-0000-0000"); ok {
		t.Fatal("unknown id should not resolve")
	}
}

func TestAllSortedAndComplete(t *testing.T) {
	all := All()
	if len(all) != len(catalog) {
		t.Fatalf("All() returned %d, catalog has %d", len(all), len(catalog))
	}
	if !sort.SliceIsSorted(all, func(i, j int) bool { return all[i].ID < all[j].ID }) {
		t.Fatal("All() is not sorted by id")
	}
}

func TestRefsDedupAndOrder(t *testing.T) {
	// Duplicate ids must not duplicate references.
	refs := Refs("CVE-2020-15257", "CVE-2020-15257")
	seen := map[string]bool{}
	for _, r := range refs {
		if seen[r] {
			t.Fatalf("duplicate reference %q", r)
		}
		seen[r] = true
	}
	if len(refs) != 3 {
		t.Fatalf("expected 3 refs for CVE-2020-15257, got %d", len(refs))
	}
	// Unknown ids are skipped, known ids still resolve.
	got := Refs("CVE-0000-0000", "CVE-2019-5736")
	if len(got) == 0 {
		t.Fatal("known id after unknown should still yield refs")
	}
}

func TestByComponent(t *testing.T) {
	runc := ByComponent("runc")
	if len(runc) == 0 {
		t.Fatal("expected runc advisories")
	}
	for _, a := range runc {
		if a.Component != "runc" {
			t.Fatalf("ByComponent returned %s component %q", a.ID, a.Component)
		}
	}
	if len(ByComponent("nonexistent")) != 0 {
		t.Fatal("unknown component should yield none")
	}
}

// TestCitedAdvisoriesResolve guards against a catalog that drops an id the
// checks cite. Every id below is passed to advisories.Refs() somewhere in
// internal/checks; each must resolve to a non-empty reference list.
func TestCitedAdvisoriesResolve(t *testing.T) {
	cited := []string{
		"CVE-2019-5736", "CVE-2020-15257", "CVE-2021-30465", "CVE-2022-0492",
		"CVE-2022-0811", "CVE-2022-0847", "CVE-2023-0386", "CVE-2023-6817",
		"CVE-2024-0582", "CVE-2024-21626", "CVE-2024-23651", "CVE-2025-31133",
	}
	for _, id := range cited {
		if refs := Refs(id); len(refs) == 0 {
			t.Errorf("cited advisory %s resolves to no references", id)
		}
	}
}

func TestTextAndJSONRender(t *testing.T) {
	txt := Text()
	if !strings.Contains(txt, "CVE-2024-21626") || !strings.Contains(txt, "advisory catalog") {
		t.Fatalf("text listing missing expected content:\n%s", txt)
	}
	js, err := JSON()
	if err != nil {
		t.Fatalf("JSON render failed: %v", err)
	}
	if !strings.HasPrefix(js, "[") || !strings.Contains(js, "\"CVE-2019-5736\"") {
		t.Fatalf("JSON listing malformed: %s", js[:min(80, len(js))])
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
