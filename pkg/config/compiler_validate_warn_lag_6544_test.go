package config

import (
	"strings"
	"testing"
)

// #20932 supersedes #6544: 802.3ad link aggregation and IEEE 802.1AX LACP are
// now wired end-to-end across config/compiler, routing, networkd, and
// userspace-dp. Valid ae* LAG configs must no longer emit the #6544
// accepted-only unimplemented warning, while misconfigured aggregates
// (dangling parent, conflicting active+passive, or minimum-links exceeding
// configured members) still produce targeted operational warnings.

func compileWarnings(t *testing.T, lines []string) []string {
	t.Helper()
	cfg, err := CompileConfig(buildTree(t, lines))
	if err != nil {
		t.Fatalf("commit rejected: %v", err)
	}
	return ValidateConfig(cfg)
}

// warningMatching returns the first warning containing every substring.
func warningMatching(warnings []string, parts ...string) string {
	for _, w := range warnings {
		if stringContainsAll(w, parts...) {
			return w
		}
	}
	return ""
}

// TestValidAEInterfaceEmitsNoAcceptedOnlyAdvisory: a wired ae0 aggregate with
// matching 802.3ad members commits cleanly without the retired #6544 warning.
func TestValidAEInterfaceEmitsNoAcceptedOnlyAdvisory(t *testing.T) {
	warnings := compileWarnings(t, []string{
		"set interfaces ae0 aggregated-ether-options lacp active",
		"set interfaces ae0 aggregated-ether-options lacp periodic fast",
		"set interfaces ae0 aggregated-ether-options lacp system-priority 127",
		"set interfaces ae0 aggregated-ether-options minimum-links 2",
		"set interfaces ae0 unit 0 family inet address 10.0.9.1/24",
		"set interfaces ge-0/0/1 gigether-options 802.3ad ae0",
		"set interfaces ge-0/0/2 gigether-options 802.3ad ae0",
	})
	for _, w := range warnings {
		if strings.Contains(w, "accepted-only") || strings.Contains(w, "#6544") {
			t.Fatalf("wired ae0 aggregate still emitted retired #6544 warning: %q", w)
		}
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings for valid ae0 LAG: %v", warnings)
	}
}

// TestLAGMemberWithNoAEParentStillWarns: a member naming a parent that was
// never configured must warn about the dangling aggregate reference.
func TestLAGMemberWithNoAEParentStillWarns(t *testing.T) {
	warnings := compileWarnings(t, []string{
		"set interfaces ge-0/0/1 gigether-options 802.3ad ae7",
	})
	if warningMatching(warnings, "802.3ad ae7", "unconfigured aggregate interface ae7") == "" {
		t.Fatalf("member bound to unconfigured ae parent produced no warning; warnings = %v", warnings)
	}
}

// TestAEMinimumLinksExceedsMembersWarns: minimum-links > member count warns.
func TestAEMinimumLinksExceedsMembersWarns(t *testing.T) {
	warnings := compileWarnings(t, []string{
		"set interfaces ae0 aggregated-ether-options lacp active",
		"set interfaces ae0 aggregated-ether-options minimum-links 2",
		"set interfaces ge-0/0/1 gigether-options 802.3ad ae0",
	})
	if warningMatching(warnings, "interfaces ae0", "minimum-links 2", "configured member count 1") == "" {
		t.Fatalf("minimum-links > members produced no warning; warnings = %v", warnings)
	}
}

// TestAELACPActiveAndPassiveConflictWarns: configuring both active and passive warns.
func TestAELACPActiveAndPassiveConflictWarns(t *testing.T) {
	warnings := compileWarnings(t, []string{
		"set interfaces ae0 aggregated-ether-options lacp active",
		"set interfaces ae0 aggregated-ether-options lacp passive",
		"set interfaces ge-0/0/1 gigether-options 802.3ad ae0",
	})
	if warningMatching(warnings, "interfaces ae0", "both active and passive") == "" {
		t.Fatalf("conflicting active+passive LACP produced no warning; warnings = %v", warnings)
	}
}

// TestNoLAGConfigEmitsNoLAGAdvisory is the negative control.
func TestNoLAGConfigEmitsNoLAGAdvisory(t *testing.T) {
	warnings := compileWarnings(t, []string{
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/2 unit 0 family inet dhcp",
		"set interfaces fab0 fabric-options member-interfaces ge-0/0/3",
	})
	for _, w := range warnings {
		if strings.Contains(w, "#6544") || strings.Contains(w, "802.3ad") {
			t.Errorf("LAG advisory fired on a config with no ae / 802.3ad statement: %q", w)
		}
	}
}

// TestFabricBondIsNotReportedAsInert verifies multi-member fabric bonds remain warning-free.
func TestFabricBondIsNotReportedAsInert(t *testing.T) {
	warnings := compileWarnings(t, []string{
		"set interfaces fab0 fabric-options member-interfaces ge-0/0/1",
		"set interfaces fab0 fabric-options member-interfaces ge-0/0/2",
	})
	for _, w := range warnings {
		if strings.Contains(w, "#6544") || strings.Contains(w, "802.3ad") {
			t.Errorf("fabric bond misclassified as LAG: %q", w)
		}
	}
}
