package checks

import (
	"testing"

	"github.com/litemars/escapewatch/internal/advisories"
	"github.com/litemars/escapewatch/internal/evidence"
	"github.com/litemars/escapewatch/internal/findings"
)

func TestSemverParseAndOrder(t *testing.T) {
	if _, ok := parseSemver("not-a-version"); ok {
		t.Fatal("expected parse failure")
	}
	v, ok := parseSemver("1.3.2-rc.1")
	if !ok || v[0] != 1 || v[1] != 3 || v[2] != 2 {
		t.Fatalf("bad parse: %v", v)
	}
	// patch ordering
	if !verLt(verTuple{1, 1, 0, 0}, verTuple{1, 1, 12, 0}) {
		t.Fatal("1.1.0 should be < 1.1.12")
	}
	if verLt(verTuple{1, 1, 12, 0}, verTuple{1, 1, 12, 0}) {
		t.Fatal("equal versions are not <")
	}
	// an -rc release sorts before its stable release
	rc1, _ := parseSemver("1.2.0-rc.1")
	if !verLt(rc1, verTuple{1, 2, 0, 0}) {
		t.Fatal("1.2.0-rc.1 should be < 1.2.0")
	}
	if !verInRange(verTuple{1, 3, 1, 0}, verTuple{1, 3, 0, -2}, verTuple{1, 3, 3, 0}) {
		t.Fatal("1.3.1 should be in [1.3.0-rc.1, 1.3.3)")
	}
}

// runtimeSrc builds a fixture where one host-visible process is the named
// runtime binary, with versionBlob scannable from its exe.
func runtimeSrc(exeTarget, versionBlob string, extraLinks map[string]string) evidence.MapSource {
	links := map[string]string{"/proc/42/exe": exeTarget}
	for k, v := range extraLinks {
		links[k] = v
	}
	return evidence.MapSource{
		Entries: map[string][]string{"/proc": {"1", "2", "42"}},
		Files: map[string]string{
			"/proc/2/comm": "kthreadd\n",
			"/proc/42/exe": versionBlob,
		},
		Links: links,
	}
}

func TestRuncCVE2024VulnerableAndPatched(t *testing.T) {
	vuln := runtimeSrc("/usr/bin/runc", "xx runc version 1.1.0 yy", nil)
	f := findByID(RuncVersionCVE2024Check{}.Evaluate(Context{Src: vuln}), "EW-RT-001")
	if f == nil || f.Severity != findings.SevCritical || f.EffectiveState() != findings.StatePotentialExposure {
		t.Fatalf("runc 1.1.0 should be critical potential-exposure, got %+v", f)
	}
	patched := runtimeSrc("/usr/bin/runc", "xx runc version 1.1.12 yy", nil)
	if got := (RuncVersionCVE2024Check{}).Evaluate(Context{Src: patched}); len(got) != 0 {
		t.Fatalf("runc 1.1.12 should not be flagged, got %+v", got)
	}
}

func TestRuncDetectedButUnreadableIsInconclusive(t *testing.T) {
	src := runtimeSrc("/usr/bin/runc", "no version string here", nil)
	f := findByID(RuncVersionCVE2024Check{}.Evaluate(Context{Src: src}), "EW-RT-001")
	if f == nil || f.EffectiveState() != findings.StateInconclusive {
		t.Fatalf("unreadable runc version should be inconclusive, got %+v", f)
	}
}

func TestRuntimeVersionRequiresHostPID(t *testing.T) {
	// Without the /proc/2 kthreadd gate, the runtime process is not host-visible.
	src := runtimeSrc("/usr/bin/runc", "xx runc version 1.1.0 yy", nil)
	src.Files["/proc/2/comm"] = "bash\n"
	if got := (RuncVersionCVE2024Check{}).Evaluate(Context{Src: src}); len(got) != 0 {
		t.Fatalf("no host-PID visibility should mean no runtime detection, got %+v", got)
	}
}

func TestContainerdHostNetEscalation(t *testing.T) {
	src := runtimeSrc("/usr/bin/containerd", "xx containerd version 1.3.5 yy", map[string]string{
		"/proc/1/ns/net": "net:[4026531992]",
		"/proc/2/ns/net": "net:[4026531992]",
	})
	f := findByID(ContainerdAbstractSocketCheck{}.Evaluate(Context{Src: src}), "EW-RT-003")
	if f == nil || f.Severity != findings.SevCritical {
		t.Fatalf("containerd 1.3.5 + host net should be critical, got %+v", f)
	}

	// Distinct net namespaces -> high, not critical.
	noHostNet := runtimeSrc("/usr/bin/containerd", "xx containerd version 1.3.5 yy", map[string]string{
		"/proc/1/ns/net": "net:[4026531992]",
		"/proc/2/ns/net": "net:[4026531000]",
	})
	f = findByID(ContainerdAbstractSocketCheck{}.Evaluate(Context{Src: noHostNet}), "EW-RT-003")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("containerd 1.3.5 without host net should be high, got %+v", f)
	}
}

func TestBuildKitLeakyVessels(t *testing.T) {
	src := runtimeSrc("/usr/bin/buildkitd", "xx buildkitd version 0.12.0 yy", nil)
	f := findByID(BuildKitVersionCheck{}.Evaluate(Context{Src: src}), "EW-RT-005")
	if f == nil || f.Severity != findings.SevHigh {
		t.Fatalf("buildkit 0.12.0 should be high, got %+v", f)
	}
	patched := runtimeSrc("/usr/bin/buildkitd", "xx buildkitd version 0.12.5 yy", nil)
	if got := (BuildKitVersionCheck{}).Evaluate(Context{Src: patched}); len(got) != 0 {
		t.Fatalf("buildkit 0.12.5 should not be flagged, got %+v", got)
	}
}

// TestRuntimeFindingReferencesComeFromCatalog guards the advisory-catalog
// wiring: a vulnerable runc finding must carry exactly the catalog's references
// for its CVE, so a mistyped Refs() id (which would silently drop references)
// is caught.
func TestRuntimeFindingReferencesComeFromCatalog(t *testing.T) {
	vuln := runtimeSrc("/usr/bin/runc", "xx runc version 1.1.0 yy", nil)
	f := findByID(RuncVersionCVE2024Check{}.Evaluate(Context{Src: vuln}), "EW-RT-001")
	if f == nil {
		t.Fatal("expected EW-RT-001 finding")
	}
	want := advisories.Refs("CVE-2024-21626")
	if len(want) == 0 {
		t.Fatal("catalog has no refs for CVE-2024-21626")
	}
	if len(f.References) != len(want) {
		t.Fatalf("finding references %v != catalog %v", f.References, want)
	}
	for i := range want {
		if f.References[i] != want[i] {
			t.Fatalf("finding references %v != catalog %v", f.References, want)
		}
	}
}
