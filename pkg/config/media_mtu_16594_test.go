package config

import (
	"strings"
	"testing"
)

// #16594: interface-level `mtu` is a Junos MEDIA MTU (counts the
// 14-byte Ethernet header, +4 tagged); compileInterfaces translates it
// to the L3 MTU stored in ifc.MTU. `mtu 1514` untagged must yield
// netdev 1500; tagged 1496. Family mtu is L3 and never translated.
//
// FAIL-ON-REVERT: drop translateInterfaceMediaMTU16594 from
// compileInterfaces and the untagged/tagged cells compile 1514 verbatim.

func TestMediaMTU1514UntaggedYields1500_16594(t *testing.T) {
	cfg := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/0 mtu 1514",
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
	))
	ifc := cfg.Interfaces.Interfaces["ge-0/0/0"]
	if ifc == nil || ifc.MTU != 1500 {
		t.Fatalf("mtu 1514 untagged: ifc.MTU = %+v, want 1500", ifc)
	}
	if got := ifc.NetdevMTU(); got != 1500 {
		t.Fatalf("NetdevMTU = %d, want 1500", got)
	}
}

func TestMediaMTU1514TaggedYields1496_16594(t *testing.T) {
	cfg := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/0 vlan-tagging",
		"set interfaces ge-0/0/0 mtu 1514",
		"set interfaces ge-0/0/0 unit 50 vlan-id 50",
		"set interfaces ge-0/0/0 unit 50 family inet address 10.0.50.1/24",
	))
	ifc := cfg.Interfaces.Interfaces["ge-0/0/0"]
	if ifc == nil || ifc.MTU != 1496 {
		t.Fatalf("mtu 1514 tagged: ifc.MTU = %+v, want 1496 (1514-18)", ifc)
	}
}

func TestMediaMTUFlexibleTaggingYields1496_16594(t *testing.T) {
	cfg := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/0 flexible-vlan-tagging",
		"set interfaces ge-0/0/0 mtu 1514",
		"set interfaces ge-0/0/0 unit 50 vlan-id 50",
		"set interfaces ge-0/0/0 unit 50 family inet address 10.0.50.1/24",
	))
	ifc := cfg.Interfaces.Interfaces["ge-0/0/0"]
	if ifc == nil || ifc.MTU != 1496 {
		t.Fatalf("mtu 1514 flexible-tagging: ifc.MTU = %+v, want 1496", ifc)
	}
}

func TestMediaMTUFamilyMTUNotTranslated_16594(t *testing.T) {
	// Family (protocol) MTU is already L3: 1500 must stay 1500 while
	// the interface media 1514 becomes 1500; a smaller family value
	// stays exact.
	cfg := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/0 mtu 1514",
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		"set interfaces ge-0/0/0 unit 0 family inet mtu 1400",
	))
	ifc := cfg.Interfaces.Interfaces["ge-0/0/0"]
	if ifc.MTU != 1500 {
		t.Fatalf("interface MTU = %d, want 1500", ifc.MTU)
	}
	if got := ifc.Units[0].MTU; got != 1400 {
		t.Fatalf("family unit MTU = %d, want 1400 untranslated", got)
	}
}

func TestMediaMTUJumboTranslation_16594(t *testing.T) {
	cfg := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/0 mtu 9014",
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
	))
	if got := cfg.Interfaces.Interfaces["ge-0/0/0"].MTU; got != 9000 {
		t.Fatalf("mtu 9014 untagged: MTU = %d, want 9000", got)
	}
	cfg = assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/0 vlan-tagging",
		"set interfaces ge-0/0/0 mtu 9018",
		"set interfaces ge-0/0/0 unit 50 vlan-id 50",
		"set interfaces ge-0/0/0 unit 50 family inet address 10.0.50.1/24",
	))
	if got := cfg.Interfaces.Interfaces["ge-0/0/0"].MTU; got != 9000 {
		t.Fatalf("mtu 9018 tagged: MTU = %d, want 9000", got)
	}
}

func TestMediaMTUHiearchicalAndPacked_16594(t *testing.T) {
	cfg := assertCommitAccepts(t, hierTree(t, `interfaces {
    ge-0/0/0 {
        mtu 1514;
        unit 0 { family inet { address 10.0.0.1/24; } }
    }
}`))
	if got := cfg.Interfaces.Interfaces["ge-0/0/0"].MTU; got != 1500 {
		t.Fatalf("hierarchical mtu 1514: MTU = %d, want 1500", got)
	}
	cfg = compile14436(t, `interfaces { ge-0/0/0 mtu 1514; }`)
	if got := cfg.Interfaces.Interfaces["ge-0/0/0"].MTU; got != 1500 {
		t.Fatalf("packed mtu 1514: MTU = %d, want 1500", got)
	}
}

func TestMediaMTUUnsetStaysUnset_16594(t *testing.T) {
	cfg := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
	))
	if got := cfg.Interfaces.Interfaces["ge-0/0/0"].MTU; got != 0 {
		t.Fatalf("unset mtu: MTU = %d, want 0 (default materialised downstream)", got)
	}
}

func TestMediaMTUTinyClampsToOne_16594(t *testing.T) {
	// A media MTU at/below the header size must not collapse to the
	// 0 "unset" sentinel (which would materialise 1500 downstream).
	for _, authored := range []string{"1", "14"} {
		cfg := assertCommitAccepts(t, flatTreeFromSets(t,
			"set interfaces ge-0/0/0 mtu "+authored,
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		))
		if got := cfg.Interfaces.Interfaces["ge-0/0/0"].MTU; got != 1 {
			t.Fatalf("mtu %s: MTU = %d, want clamped 1", authored, got)
		}
	}
}

func TestMediaMTUExemptDevicesPassThrough_16594(t *testing.T) {
	cases := map[string][]string{
		"gre name": {
			"set interfaces gr-0/0/0 mtu 9000",
			"set interfaces gr-0/0/0 unit 0 family inet address 10.0.0.1/24",
		},
		"loopback": {
			"set interfaces lo0 mtu 9000",
			"set interfaces lo0 unit 0 family inet address 127.0.0.1/8",
		},
		"irb": {
			"set interfaces irb mtu 9000",
			"set interfaces irb unit 0 family inet address 10.0.0.1/24",
		},
	}
	for name, sets := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := CompileConfig(flatTreeFromSets(t, sets...))
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			found := false
			for _, ifc := range cfg.Interfaces.Interfaces {
				if ifc.MTU != 0 {
					found = true
					if ifc.MTU != 9000 {
						t.Fatalf("%s: MTU = %d, want 9000 pass-through", name, ifc.MTU)
					}
				}
			}
			if !found {
				t.Fatalf("%s: no interface carried the authored MTU: %+v", name, cfg.Interfaces.Interfaces)
			}
		})
	}
}

// #17719: aggregated Ethernet still has a media MTU distinct from its
// protocol MTU. ae0 authored `mtu 1514` must compile to L3 1500, the
// same -14 translation as ordinary Ethernet (not pass through at 1514).
// FAIL-ON-REVERT: restore the `ae` term in isMediaMTUExempt16594 and
// this compiles 1514 verbatim.
func TestMediaMTUAggregatedEthernet1514Yields1500_17719(t *testing.T) {
	cfg := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ae0 mtu 1514",
		"set interfaces ae0 unit 0 family inet address 10.0.0.1/24",
	))
	ifc := cfg.Interfaces.Interfaces["ae0"]
	if ifc == nil || ifc.MTU != 1500 {
		t.Fatalf("ae0 mtu 1514: ifc.MTU = %+v, want 1500", ifc)
	}
	if got := ifc.NetdevMTU(); got != 1500 {
		t.Fatalf("ae0 NetdevMTU = %d, want 1500", got)
	}
}

// The #16244 budget is an L3/frame budget: authored media 3580
// (== budget+14) is exactly at budget after translation and accepted;
// 3581 is one over and refused. FAIL-ON-REVERT for the gate ordering:
// without translation 3580 would refuse and 3566 would be the boundary.
func TestMediaMTU16244BoundaryIsAuthored3580_16594(t *testing.T) {
	assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/1 mtu 3580",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
		"set security zones security-zone trust interfaces ge-0/0/1.0",
	))
	assertCommitRejects(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/1 mtu 3581",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
		"set security zones security-zone trust interfaces ge-0/0/1.0",
	), "#16244")
}

// The #9837 gate must judge family (L3) against the translated parent:
// media 1418 tagged == L3 1400, so family 1400 is EQUAL and accepted,
// family 1401 refused. Without translation both would misjudge by 18.
func TestMediaMTU9837JudgesTranslatedParent_16594(t *testing.T) {
	assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0-0-2 vlan-tagging",
		"set interfaces ge-0-0-2 mtu 1418",
		"set interfaces ge-0-0-2 unit 50 vlan-id 50",
		"set interfaces ge-0-0-2 unit 50 family inet address 172.16.50.8/24",
		"set interfaces ge-0-0-2 unit 50 family inet mtu 1400",
	))
	_, err := CompileConfig(flatTreeFromSets(t,
		"set interfaces ge-0-0-2 vlan-tagging",
		"set interfaces ge-0-0-2 mtu 1418",
		"set interfaces ge-0-0-2 unit 50 vlan-id 50",
		"set interfaces ge-0-0-2 unit 50 family inet address 172.16.50.8/24",
		"set interfaces ge-0-0-2 unit 50 family inet mtu 1401",
	))
	if err == nil || !strings.Contains(err.Error(), "#9837") {
		t.Fatalf("family 1401 vs translated parent 1400: err = %v, want #9837 refusal", err)
	}
}

// The #13936 IPv6 floor judges the effective L3 MTU: media 1294
// untagged == L3 1280 exactly (accepted); media 1293 == 1279 refused.
func TestMediaMTU13936JudgesTranslatedMTU_16594(t *testing.T) {
	assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0-0-0 mtu 1294",
		"set interfaces ge-0-0-0 unit 0 family inet6 address 2001:db8::1/64",
	))
	assertCommitRejects(t, flatTreeFromSets(t,
		"set interfaces ge-0-0-0 mtu 1293",
		"set interfaces ge-0-0-0 unit 0 family inet6 address 2001:db8::1/64",
	), "#13936")
}

// #19477: redundant Ethernet (`reth<N>`) carries a Junos media MTU and
// its stanza is the single source of the member netdev MTU. Untagged
// `reth0 mtu 1514` must compile to L3 1500; tagged `reth0 mtu 1518` to
// 1500 (`mtu 1514` tagged to 1496); family MTU stays L3; unset stays 0;
// tiny media MTU clamps to 1.
//
// FAIL-ON-REVERT: restore `ifNameNumericSuffix(base, "reth")` in
// isMediaMTUExempt16594 and these compile verbatim (1514 / 1518).
func TestMediaMTURethUntaggedAndTaggedTranslation_19477(t *testing.T) {
	t.Run("untagged 1514 yields 1500", func(t *testing.T) {
		cfg := assertCommitAccepts(t, flatTreeFromSets(t,
			"set interfaces reth0 mtu 1514",
			"set interfaces reth0 unit 0 family inet address 10.0.0.1/24",
		))
		ifc := cfg.Interfaces.Interfaces["reth0"]
		if ifc == nil || ifc.MTU != 1500 {
			t.Fatalf("reth0 mtu 1514 untagged: ifc = %+v, want MTU 1500", ifc)
		}
		if got := ifc.NetdevMTU(); got != 1500 {
			t.Fatalf("reth0 NetdevMTU = %d, want 1500", got)
		}
	})

	t.Run("tagged 1518 yields 1500 and 1514 yields 1496", func(t *testing.T) {
		cfg := assertCommitAccepts(t, flatTreeFromSets(t,
			"set interfaces reth0 vlan-tagging",
			"set interfaces reth0 mtu 1518",
			"set interfaces reth0 unit 50 vlan-id 50",
			"set interfaces reth0 unit 50 family inet address 10.0.50.1/24",
			"set interfaces reth0 unit 50 family inet mtu 1400",
		))
		ifc := cfg.Interfaces.Interfaces["reth0"]
		if ifc == nil || ifc.MTU != 1500 {
			t.Fatalf("reth0 mtu 1518 tagged: ifc = %+v, want MTU 1500 (1518-18)", ifc)
		}
		if got := ifc.Units[50].MTU; got != 1400 {
			t.Fatalf("reth0 unit 50 family mtu = %d, want 1400 untranslated", got)
		}

		cfg2 := assertCommitAccepts(t, flatTreeFromSets(t,
			"set interfaces reth0 vlan-tagging",
			"set interfaces reth0 mtu 1514",
			"set interfaces reth0 unit 50 vlan-id 50",
			"set interfaces reth0 unit 50 family inet address 10.0.50.1/24",
		))
		if got := cfg2.Interfaces.Interfaces["reth0"].MTU; got != 1496 {
			t.Fatalf("reth0 mtu 1514 tagged: MTU = %d, want 1496 (1514-18)", got)
		}
	})

	t.Run("flexible-vlan-tagging 1518 yields 1500", func(t *testing.T) {
		cfg := assertCommitAccepts(t, flatTreeFromSets(t,
			"set interfaces reth0 flexible-vlan-tagging",
			"set interfaces reth0 mtu 1518",
			"set interfaces reth0 unit 50 vlan-id 50",
			"set interfaces reth0 unit 50 family inet address 10.0.50.1/24",
		))
		if got := cfg.Interfaces.Interfaces["reth0"].MTU; got != 1500 {
			t.Fatalf("reth0 flexible-tagging mtu 1518: MTU = %d, want 1500", got)
		}
	})

	t.Run("unset stays zero and tiny clamps to one", func(t *testing.T) {
		cfg := assertCommitAccepts(t, flatTreeFromSets(t,
			"set interfaces reth0 unit 0 family inet address 10.0.0.1/24",
		))
		if got := cfg.Interfaces.Interfaces["reth0"].MTU; got != 0 {
			t.Fatalf("unset reth0 mtu: MTU = %d, want 0", got)
		}

		cfgTinyUntagged := assertCommitAccepts(t, flatTreeFromSets(t,
			"set interfaces reth0 mtu 14",
			"set interfaces reth0 unit 0 family inet address 10.0.0.1/24",
		))
		if got := cfgTinyUntagged.Interfaces.Interfaces["reth0"].MTU; got != 1 {
			t.Fatalf("reth0 untagged mtu 14: MTU = %d, want clamped 1", got)
		}

		cfgTiny := assertCommitAccepts(t, flatTreeFromSets(t,
			"set interfaces reth0 vlan-tagging",
			"set interfaces reth0 mtu 18",
			"set interfaces reth0 unit 50 vlan-id 50",
			"set interfaces reth0 unit 50 family inet address 10.0.50.1/24",
		))
		if got := cfgTiny.Interfaces.Interfaces["reth0"].MTU; got != 1 {
			t.Fatalf("reth0 tagged mtu 18: MTU = %d, want clamped 1", got)
		}
	})
}

// #19477: strict MTU gates (#16244 userspace budget, #9837 tagged child
// ceiling, #13936 IPv6 floor) judge the translated reth<N> MTU on both
// HA cluster nodes.
//
// FAIL-ON-REVERT: restore `reth` in isMediaMTUExempt16594 and untagged
// 3580 / tagged 3584 trip #16244, tagged 1418 allows family 1401, and
// 1293 passes #13936.
func TestMediaMTURethGatesJudgeTranslatedMTU_19477(t *testing.T) {
	clusterBase := []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/2 gigether-options redundant-parent reth0",
		"set interfaces ge-7/0/2 gigether-options redundant-parent reth0",
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
	}

	// #16244 untagged boundary: 3580 - 14 == 3566 (budget) accepted; 3581 -> 3567 rejected on both nodes.
	untaggedAccept := append(append([]string{}, clusterBase...),
		"set interfaces reth0 mtu 3580",
		"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
		"set security zones security-zone trust interfaces reth0.0",
	)
	for _, nodeID := range []int{0, 1} {
		cfg, err := CompileConfigForNode(flatTreeFromSets(t, untaggedAccept...), nodeID)
		if err != nil {
			t.Fatalf("node %d reth0 mtu 3580 (L3 3566) rejected: %v", nodeID, err)
		}
		if got := cfg.Interfaces.Interfaces["reth0"].MTU; got != 3566 {
			t.Fatalf("node %d reth0 compiled MTU = %d, want 3566", nodeID, got)
		}
	}

	untaggedReject := append(append([]string{}, clusterBase...),
		"set interfaces reth0 mtu 3581",
		"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
		"set security zones security-zone trust interfaces reth0.0",
	)
	for nodeID, wantDev := range map[int]string{0: "ge-0-0-2", 1: "ge-7-0-2"} {
		_, err := CompileConfigForNode(flatTreeFromSets(t, untaggedReject...), nodeID)
		if err == nil {
			t.Fatalf("node %d reth0 mtu 3581 (L3 3567) accepted, want #16244 refusal", nodeID)
		}
		for _, want := range []string{"reth0", wantDev, "3567", "minus 14", "#16244"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("node %d refusal %q missing %q", nodeID, err.Error(), want)
			}
		}
	}

	// #16244 tagged boundary: 3584 - 18 == 3566 accepted; 3585 -> 3567 rejected on both nodes.
	taggedAccept := append(append([]string{}, clusterBase...),
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 mtu 3584",
		"set interfaces reth0 unit 50 vlan-id 50",
		"set interfaces reth0 unit 50 family inet address 10.0.50.1/24",
		"set security zones security-zone trust interfaces reth0.50",
	)
	for _, nodeID := range []int{0, 1} {
		cfg, err := CompileConfigForNode(flatTreeFromSets(t, taggedAccept...), nodeID)
		if err != nil {
			t.Fatalf("node %d tagged reth0 mtu 3584 (L3 3566) rejected: %v", nodeID, err)
		}
		if got := cfg.Interfaces.Interfaces["reth0"].MTU; got != 3566 {
			t.Fatalf("node %d tagged reth0 compiled MTU = %d, want 3566", nodeID, got)
		}
	}
	taggedReject := append(append([]string{}, clusterBase...),
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 mtu 3585",
		"set interfaces reth0 unit 50 vlan-id 50",
		"set interfaces reth0 unit 50 family inet address 10.0.50.1/24",
		"set security zones security-zone trust interfaces reth0.50",
	)
	for nodeID, wantDev := range map[int]string{0: "ge-0-0-2", 1: "ge-7-0-2"} {
		_, err := CompileConfigForNode(flatTreeFromSets(t, taggedReject...), nodeID)
		if err == nil {
			t.Fatalf("node %d tagged reth0 mtu 3585 accepted, want #16244 refusal", nodeID)
		}
		for _, want := range []string{"reth0", wantDev, "3567", "minus 14", "#16244"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("node %d tagged refusal %q missing %q", nodeID, err.Error(), want)
			}
		}
	}

	// Lenient compile warns with translated L3 values (8986 untagged, 8982 tagged).
	lenientUntagged := append(append([]string{}, clusterBase...),
		"set interfaces reth0 mtu 9000",
		"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
		"set security zones security-zone trust interfaces reth0.0",
	)
	for nodeID, wantDev := range map[int]string{0: "ge-0-0-2", 1: "ge-7-0-2"} {
		cfg, err := CompileConfigForNodeLenient(flatTreeFromSets(t, lenientUntagged...), nodeID)
		if err != nil {
			t.Fatalf("node %d lenient untagged reth0 mtu 9000 failed: %v", nodeID, err)
		}
		joined := strings.Join(cfg.Warnings, "\n")
		for _, want := range []string{"reth0", wantDev, "8986", "minus 14", "#16244"} {
			if !strings.Contains(joined, want) {
				t.Errorf("node %d lenient untagged warnings %q missing %q", nodeID, joined, want)
			}
		}
	}
	lenientTagged := append(append([]string{}, clusterBase...),
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 mtu 9000",
		"set interfaces reth0 unit 50 vlan-id 50",
		"set interfaces reth0 unit 50 family inet address 10.0.50.1/24",
		"set security zones security-zone trust interfaces reth0.50",
	)
	cfgLenTagged, err := CompileConfigForNodeLenient(flatTreeFromSets(t, lenientTagged...), 0)
	if err != nil {
		t.Fatalf("node 0 lenient tagged reth0 mtu 9000 failed: %v", err)
	}
	joinedTagged := strings.Join(cfgLenTagged.Warnings, "\n")
	for _, want := range []string{"reth0", "ge-0-0-2", "8982", "minus 14", "#16244"} {
		if !strings.Contains(joinedTagged, want) {
			t.Errorf("node 0 lenient tagged warnings %q missing %q", joinedTagged, want)
		}
	}

	// #9837 on tagged reth0: media 1418 -> L3 1400; family 1400 accepted, 1401 rejected.
	assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 mtu 1418",
		"set interfaces reth0 unit 50 vlan-id 50",
		"set interfaces reth0 unit 50 family inet address 10.0.50.1/24",
		"set interfaces reth0 unit 50 family inet mtu 1400",
	))
	assertCommitRejects(t, flatTreeFromSets(t,
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 mtu 1418",
		"set interfaces reth0 unit 50 vlan-id 50",
		"set interfaces reth0 unit 50 family inet address 10.0.50.1/24",
		"set interfaces reth0 unit 50 family inet mtu 1401",
	), "#9837")

	// #13936 IPv6 floor on reth0: media 1294 -> L3 1280 accepted; 1293 -> 1279 rejected.
	assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces reth0 mtu 1294",
		"set interfaces reth0 unit 0 family inet6 address 2001:db8::1/64",
	))
	assertCommitRejects(t, flatTreeFromSets(t,
		"set interfaces reth0 mtu 1293",
		"set interfaces reth0 unit 0 family inet6 address 2001:db8::1/64",
	), "#13936")
}

// #19477: canonical bare `irb` is an exempt logical SVI (L3/bridge MTU
// passes through untranslated), whereas non-canonical `irb0` is not
// resolved as an IRB by any resolver and translates like ordinary
// Ethernet. Also pins #16244 error text for exempt `irb`.
//
// FAIL-ON-REVERT: restore `ifNameNumericSuffix(base, "irb")` in
// isMediaMTUExempt16594 and bare `irb` shrinks by 14 while `irb0`
// passes through untranslated.
func TestMediaMTUCanonicalIRBExemptAndIRBNTranslated_19477(t *testing.T) {
	cfg := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces irb mtu 1500",
		"set interfaces irb unit 0 family inet address 10.10.0.1/24",
		"set interfaces irb unit 0 family inet mtu 1400",
		"set interfaces irb0 mtu 1514",
		"set interfaces irb0 unit 0 family inet address 10.10.1.1/24",
	))
	if got := cfg.Interfaces.Interfaces["irb"].MTU; got != 1500 {
		t.Fatalf("canonical irb mtu 1500: MTU = %d, want 1500 pass-through", got)
	}
	if got := cfg.Interfaces.Interfaces["irb"].Units[0].MTU; got != 1400 {
		t.Fatalf("canonical irb unit 0 family mtu: MTU = %d, want 1400 untranslated", got)
	}
	if got := cfg.Interfaces.Interfaces["irb0"].MTU; got != 1500 {
		t.Fatalf("non-canonical irb0 mtu 1514: MTU = %d, want 1500 translated (1514-14)", got)
	}

	// Canonical bare `irb` stays exempt even when vlan-tagging is authored.
	cfgTaggedIRB := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces irb vlan-tagging",
		"set interfaces irb mtu 9000",
		"set interfaces irb unit 10 vlan-id 10",
		"set interfaces irb unit 10 family inet address 10.10.10.1/24",
	))
	if got := cfgTaggedIRB.Interfaces.Interfaces["irb"].MTU; got != 9000 {
		t.Fatalf("canonical irb vlan-tagging mtu 9000: MTU = %d, want 9000 pass-through", got)
	}

	// #16244 refusal (and lenient warning) for zoned bare `irb` must report
	// 9000 (untranslated) and state exempt L3 semantics rather than minus 14.
	irbSets := []string{
		"set interfaces irb mtu 9000",
		"set interfaces irb unit 0 family inet address 10.10.0.1/24",
		"set bridge-domains bd0 routing-interface irb.0",
		"set security zones security-zone trust interfaces irb.0",
	}
	_, err := CompileConfig(flatTreeFromSets(t, irbSets...))
	if err == nil {
		t.Fatal("zoned irb mtu 9000 accepted, want #16244 refusal")
	}
	wantExempt := []string{"irb", "br-bd0", "9000", "exempt logical/tunnel", "interface-level mtu is already L3", "#16244"}
	for _, want := range wantExempt {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("irb #16244 refusal %q missing %q", err.Error(), want)
		}
	}
	if strings.Contains(err.Error(), "minus 14") {
		t.Errorf("irb #16244 refusal %q falsely claims minus 14 media subtraction", err.Error())
	}

	cfgLenIRB, err := CompileConfigLenient(flatTreeFromSets(t, irbSets...))
	if err != nil {
		t.Fatalf("lenient zoned irb mtu 9000 failed: %v", err)
	}
	joinedIRB := strings.Join(cfgLenIRB.Warnings, "\n")
	for _, want := range wantExempt {
		if !strings.Contains(joinedIRB, want) {
			t.Errorf("lenient irb #16244 warnings %q missing %q", joinedIRB, want)
		}
	}
	if strings.Contains(joinedIRB, "minus 14") {
		t.Errorf("lenient irb #16244 warnings %q falsely claim minus 14", joinedIRB)
	}
}
