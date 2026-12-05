package frr

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19329: idiomatic Junos BGP import reject filter carrying `from { protocol bgp;
// route-filter 10.0.0.0/8 orlonger; } then reject;` must attach a specialized
// BGP import alias that drops the tautological `match source-protocol bgp`
// (which FRR bgpd's bgp_input_modifier never matches because rmap_path.type == 0)
// and enforces the deny sequence while keeping the trailing BGP default permit.
func TestBGPImportFromProtocolBGPRejectDropsSourceProtocol19329(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PolicyStatements: map[string]*config.PolicyStatement{
			"DROP-BOGONS": {
				Name: "DROP-BOGONS",
				Terms: []*config.PolicyTerm{
					{
						Name:          "block-rfc1918",
						FromProtocols: []string{"bgp"},
						RouteFilters: []*config.RouteFilter{
							{Prefix: "10.0.0.0/8", MatchType: "orlonger"},
						},
						Action: "reject",
					},
				},
			},
		},
	}
	fc := &FullConfig{
		PolicyOptions: po,
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "1.1.1.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.2", PeerAS: 65002, FamilyInet: true, Import: []string{"DROP-BOGONS"}},
				{Address: "2001:db8::2", PeerAS: 65002, FamilyInet6: true, Import: []string{"DROP-BOGONS"}},
			},
		},
	}

	got := New().buildManagedSection(fc)
	alias := bgpImportAliasName19329([]string{"DROP-BOGONS"})

	if !strings.Contains(got, "  neighbor 192.0.2.2 route-map "+alias+" in\n") {
		t.Fatalf("IPv4 peer must attach specialized BGP import alias %s:\n%s", alias, got)
	}
	if !strings.Contains(got, "  neighbor 2001:db8::2 route-map "+alias+" in\n") {
		t.Fatalf("IPv6 peer must attach specialized BGP import alias %s:\n%s", alias, got)
	}

	block := routeMapBlock15157(got, alias)
	if block == "" {
		t.Fatalf("BGP import alias %s definition missing:\n%s", alias, got)
	}
	if strings.Contains(block, "match source-protocol") {
		t.Errorf("BGP import alias must not contain match source-protocol:\n%s", block)
	}
	if !strings.Contains(block, "route-map "+alias+" deny 10\n match ip address prefix-list ") {
		t.Errorf("BGP import alias must render deny 10 matching inline route-filter prefix-list:\n%s", block)
	}
	if !strings.Contains(block, "route-map "+alias+" permit 20\nexit\n") {
		t.Errorf("BGP import alias must preserve trailing BGP default permit 20:\n%s", block)
	}
	wantInlinePL := inlinePrefixListName(alias, alias, "block-rfc1918", "")
	if !strings.Contains(got, "ip prefix-list "+wantInlinePL+" seq 5 permit 10.0.0.0/8 le 32\n") {
		t.Errorf("inline prefix-list %s for BGP import alias missing:\n%s", wantInlinePL, got)
	}
}

// #19329: inbound `from protocol bgp` + `then accept` + explicit `then reject`
// default drops `match source-protocol bgp` so received routes matching the
// prefix actually match permit 10 instead of falling into deny 20.
func TestBGPImportFromProtocolBGPAcceptWithExplicitRejectDefault19329(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PolicyStatements: map[string]*config.PolicyStatement{
			"ALLOW-CUST": {
				Name:          "ALLOW-CUST",
				DefaultAction: "reject",
				Terms: []*config.PolicyTerm{
					{
						Name:          "allow-203",
						FromProtocols: []string{"bgp"},
						RouteFilters: []*config.RouteFilter{
							{Prefix: "203.0.113.0/24", MatchType: "exact"},
						},
						Action: "accept",
					},
				},
			},
		},
	}
	fc := &FullConfig{
		PolicyOptions: po,
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "1.1.1.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.2", PeerAS: 65002, FamilyInet: true, Import: []string{"ALLOW-CUST"}},
			},
		},
	}

	got := New().buildManagedSection(fc)
	alias := bgpImportAliasName19329([]string{"ALLOW-CUST"})
	if !strings.Contains(got, "neighbor 192.0.2.2 route-map "+alias+" in\n") {
		t.Fatalf("peer must attach %s in:\n%s", alias, got)
	}
	block := routeMapBlock15157(got, alias)
	if strings.Contains(block, "match source-protocol") {
		t.Errorf("BGP import alias must not contain match source-protocol:\n%s", block)
	}
	if !strings.Contains(block, "route-map "+alias+" permit 10\n match ip address prefix-list ") {
		t.Errorf("permit 10 missing route-filter match:\n%s", block)
	}
	if !strings.Contains(block, "route-map "+alias+" deny 20\nexit\n") {
		t.Errorf("explicit reject default deny 20 missing:\n%s", block)
	}
}

// #19329: non-bgp `from protocol` terms are omitted on inbound BGP aliases,
// while mixed `[ bgp static ]` terms are kept once without `match source-protocol`.
// Tolerant-loaded unknown-protocol poisoned reject terms (#16577) stay fail-closed.
func TestBGPImportFromProtocolNonBGPMixedAndPoisoned19329(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"pl-keep": {Name: "pl-keep", Prefixes: []string{"198.51.100.0/24"}},
			"pl-drop": {Name: "pl-drop", Prefixes: []string{"192.0.2.0/24"}},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"ONLY-STATIC": {
				Name:          "ONLY-STATIC",
				DefaultAction: "reject",
				Terms: []*config.PolicyTerm{
					{Name: "t-static", FromProtocols: []string{"static", "direct", "ospf3"}, PrefixList: []string{"pl-drop"}, Action: "accept"},
				},
			},
			"MIXED": {
				Name: "MIXED",
				Terms: []*config.PolicyTerm{
					{Name: "t-static", FromProtocols: []string{"static"}, PrefixList: []string{"pl-drop"}, Action: "reject"},
					{Name: "t-both", FromProtocols: []string{"static", "BGP"}, PrefixList: []string{"pl-keep"}, Action: "reject"},
				},
			},
			"POISONED": {
				Name: "POISONED",
				Terms: []*config.PolicyTerm{
					{Name: "t-bad", FromProtocols: []string{"aggregate"}, Action: "reject"},
				},
			},
		},
	}
	fc := &FullConfig{
		PolicyOptions: po,
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "1.1.1.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true, Import: []string{"ONLY-STATIC"}},
				{Address: "192.0.2.2", PeerAS: 65003, FamilyInet: true, Import: []string{"MIXED"}},
				{Address: "192.0.2.3", PeerAS: 65004, FamilyInet: true, Import: []string{"POISONED"}},
			},
		},
	}

	got := New().buildManagedSection(fc)

	// ONLY-STATIC: static term omitted, only explicit reject default remains.
	staticAlias := bgpImportAliasName19329([]string{"ONLY-STATIC"})
	staticBlk := routeMapBlock15157(got, staticAlias)
	if strings.TrimSuffix(staticBlk, "!\n") != "route-map "+staticAlias+" deny 10\nexit\n" {
		t.Errorf("ONLY-STATIC import alias should omit non-bgp term and keep deny 10:\n%s", staticBlk)
	}

	// MIXED: static-only term omitted, [static BGP] kept ONCE without source-protocol.
	mixedAlias := bgpImportAliasName19329([]string{"MIXED"})
	mixedBlk := routeMapBlock15157(got, mixedAlias)
	if strings.Contains(mixedBlk, "pl-drop") || strings.Contains(mixedBlk, "match source-protocol") {
		t.Errorf("MIXED import alias leaked static-only term or source-protocol:\n%s", mixedBlk)
	}
	if n := strings.Count(mixedBlk, "match ip address prefix-list pl-keep"); n != 1 {
		t.Errorf("MIXED [static BGP] term should render exactly once, got %d:\n%s", n, mixedBlk)
	}
	if !strings.Contains(mixedBlk, "route-map "+mixedAlias+" deny 10\n match ip address prefix-list pl-keep\nexit\n") ||
		!strings.Contains(mixedBlk, "route-map "+mixedAlias+" permit 20\nexit\n") {
		t.Errorf("MIXED import alias unexpected body:\n%s", mixedBlk)
	}

	// POISONED (#16577): unknown-protocol reject term stays fail-closed deny 10.
	poisonAlias := bgpImportAliasName19329([]string{"POISONED"})
	poisonBlk := routeMapBlock15157(got, poisonAlias)
	if strings.Contains(poisonBlk, "aggregate") || strings.Contains(poisonBlk, "source-protocol") {
		t.Errorf("POISONED import alias emitted source-protocol:\n%s", poisonBlk)
	}
	if !strings.Contains(poisonBlk, "route-map "+poisonAlias+" deny 10\nexit\n") {
		t.Errorf("POISONED import alias must retain fail-closed deny 10:\n%s", poisonBlk)
	}
}

// #19329: dual-use policies (export + import) keep export byte-identical
// (including `match source-protocol` and #15157 carved tails) while routing
// inbound attachments (same-instance AND cross-VRF) to the non-carved BGP
// import alias. Pure import policies without `from protocol` or export carve
// emit NO alias.
func TestBGPImportDualUseExportUnchangedAndCarvedSplit19329(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"adv":  {Name: "adv", Prefixes: []string{"192.0.2.0/24"}},
			"cust": {Name: "cust", Prefixes: []string{"203.0.113.0/24"}},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"LOCAL": {
				Name: "LOCAL",
				Terms: []*config.PolicyTerm{
					{Name: "t1", FromProtocols: []string{"static"}, PrefixList: []string{"adv"}, Action: "accept"},
				},
			},
			// No FromProtocols, no DefaultAction — carved on export when LOCAL originates.
			"SHARED-NO-PROTO": {
				Name: "SHARED-NO-PROTO",
				Terms: []*config.PolicyTerm{
					{Name: "t1", PrefixList: []string{"cust"}, Action: "accept"},
				},
			},
			// Pure import without FromProtocols and never exported -> no alias.
			"PLAIN-IN": {
				Name: "PLAIN-IN",
				Terms: []*config.PolicyTerm{
					{Name: "t1", PrefixList: []string{"cust"}, Action: "accept"},
				},
			},
			// Composed dual-use members without FromProtocols, carved on export.
			"C1": {
				Name:  "C1",
				Terms: []*config.PolicyTerm{{Name: "t1", LocalPreference: 150, HasLocalPreference: true}},
			},
			"C2": {
				Name:  "C2",
				Terms: []*config.PolicyTerm{{Name: "t1", PrefixList: []string{"cust"}, Action: "accept"}},
			},
		},
	}
	fc := &FullConfig{
		PolicyOptions: po,
		// Default instance has NO origination, but imports SHARED-NO-PROTO
		// (which is carved because VRF cust-a exports it with origination!).
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "1.1.1.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "198.51.100.1", PeerAS: 65002, FamilyInet: true, Import: []string{"SHARED-NO-PROTO"}},
				{Address: "198.51.100.2", PeerAS: 65003, FamilyInet: true, Import: []string{"PLAIN-IN"}},
				{Address: "198.51.100.3", PeerAS: 65004, FamilyInet: true, Import: []string{"C1", "C2"}},
			},
		},
		Instances: []InstanceConfig{{
			Name:    "CUST-A",
			VRFName: "cust-a",
			BGP: &config.BGPConfig{
				LocalAS:  65010,
				RouterID: "2.2.2.2",
				Neighbors: []*config.BGPNeighbor{
					{Address: "10.10.0.1", PeerAS: 65020, FamilyInet: true, Export: []string{"LOCAL"}},
					{Address: "10.10.0.2", PeerAS: 65021, FamilyInet: true, Export: []string{"SHARED-NO-PROTO"}},
					{Address: "10.10.0.3", PeerAS: 65022, FamilyInet: true, Export: []string{"C1", "C2"}},
				},
			},
		}},
	}

	got := New().buildManagedSection(fc)

	// Export in VRF keeps carved SHARED-NO-PROTO out and carved C1-C2-xpf-chain out.
	if !strings.Contains(got, "neighbor 10.10.0.2 route-map SHARED-NO-PROTO out\n") {
		t.Fatalf("export peer must keep SHARED-NO-PROTO out:\n%s", got)
	}
	sharedExportBlk := routeMapBlock15157(got, "SHARED-NO-PROTO")
	if !strings.Contains(sharedExportBlk, "match source-protocol bgp") {
		t.Errorf("exported SHARED-NO-PROTO must stay carved:\n%s", sharedExportBlk)
	}
	composedExport := composedChainName([]string{"C1", "C2"})
	if !strings.Contains(got, "neighbor 10.10.0.3 route-map "+composedExport+" out\n") {
		t.Fatalf("export peer must keep %s out:\n%s", composedExport, got)
	}
	if !strings.Contains(routeMapBlock15157(got, composedExport), "match source-protocol bgp") {
		t.Errorf("exported composed chain %s must stay carved:\n%s", composedExport, got)
	}

	// Cross-instance import in default instance uses non-carved BGP import aliases!
	singleAlias := bgpImportAliasName19329([]string{"SHARED-NO-PROTO"})
	if !strings.Contains(got, "neighbor 198.51.100.1 route-map "+singleAlias+" in\n") {
		t.Fatalf("cross-instance import must attach non-carved alias %s in:\n%s", singleAlias, got)
	}
	singleAliasBlk := routeMapBlock15157(got, singleAlias)
	if strings.Contains(singleAliasBlk, "match source-protocol") || !strings.Contains(singleAliasBlk, "route-map "+singleAlias+" permit 20\nexit\n") {
		t.Errorf("single import alias must have plain permit tail, not carved:\n%s", singleAliasBlk)
	}

	composedAlias := bgpImportAliasName19329([]string{"C1", "C2"})
	if !strings.Contains(got, "neighbor 198.51.100.3 route-map "+composedAlias+" in\n") {
		t.Fatalf("composed import must attach non-carved alias %s in:\n%s", composedAlias, got)
	}
	composedAliasBlk := routeMapBlock15157(got, composedAlias)
	if strings.Contains(composedAliasBlk, "match source-protocol") || !strings.Contains(composedAliasBlk, "route-map "+composedAlias+" permit 30\nexit\n") {
		t.Errorf("composed import alias must have plain permit tail, not carved:\n%s", composedAliasBlk)
	}

	// Control: PLAIN-IN has no FromProtocols and is not carved -> NO alias!
	if !strings.Contains(got, "neighbor 198.51.100.2 route-map PLAIN-IN in\n") {
		t.Errorf("PLAIN-IN control must not alias:\n%s", got)
	}
	if strings.Contains(got, bgpImportAliasName19329([]string{"PLAIN-IN"})) {
		t.Errorf("PLAIN-IN control must not emit an unused BGP import alias:\n%s", got)
	}
}

// #19329: composed multi-policy BGP import chains (including VRF global
// inherited import and next-policy termination after omitting non-bgp terms).
func TestBGPImportComposedChainAndVRFGlobal19329(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		Communities: map[string]*config.CommunityDef{
			"CUST": {Name: "CUST", Members: []string{"65001:100"}},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"BLOCK": {
				Name: "BLOCK",
				Terms: []*config.PolicyTerm{
					{
						Name:          "bogon",
						FromProtocols: []string{"bgp"},
						RouteFilters:  []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "orlonger"}},
						Action:        "reject",
					},
				},
			},
			"ACCEPT-CUST": {
				Name:          "ACCEPT-CUST",
				DefaultAction: "reject",
				Terms: []*config.PolicyTerm{
					{Name: "ignore-static", FromProtocols: []string{"static"}, Action: "accept"},
					{Name: "allow-comm", FromProtocols: []string{"bgp"}, FromCommunity: []string{"CUST"}, Action: "accept"},
				},
			},
			// STATIC-NEXT has `from protocol static; then next policy;` + explicit reject.
			// On BGP import, omitting the static term leaves no next-policy escape,
			// so the chain terminates at STATIC-NEXT's deny 10 and omits AFTER.
			"STATIC-NEXT": {
				Name:          "STATIC-NEXT",
				DefaultAction: "reject",
				Terms: []*config.PolicyTerm{
					{Name: "s-only", FromProtocols: []string{"static"}, NextPolicy: true},
				},
			},
			"AFTER": {
				Name:  "AFTER",
				Terms: []*config.PolicyTerm{{Name: "allow-all", Action: "accept"}},
			},
		},
	}
	fc := &FullConfig{
		PolicyOptions: po,
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "1.1.1.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true, Import: []string{"BLOCK", "ACCEPT-CUST"}},
				{Address: "192.0.2.2", PeerAS: 65003, FamilyInet: true, Import: []string{"STATIC-NEXT", "AFTER"}},
			},
		},
		Instances: []InstanceConfig{{
			Name:    "VRF1",
			VRFName: "vrf1",
			BGP: &config.BGPConfig{
				LocalAS:  65010,
				RouterID: "2.2.2.2",
				Import:   []string{"BLOCK", "ACCEPT-CUST"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "10.20.0.1", PeerAS: 65020, FamilyInet: true},
				},
			},
		}},
	}

	got := New().buildManagedSection(fc)
	alias := bgpImportAliasName19329([]string{"BLOCK", "ACCEPT-CUST"})
	if !strings.Contains(got, "neighbor 192.0.2.1 route-map "+alias+" in\n") {
		t.Fatalf("default-instance composed import must attach %s:\n%s", alias, got)
	}
	if !strings.Contains(got, "neighbor 10.20.0.1 route-map "+alias+" in\n") {
		t.Fatalf("VRF global inherited composed import must attach %s:\n%s", alias, got)
	}
	// Import-only chain with FromProtocols must not emit dead composed map.
	if dead := composedChainName([]string{"BLOCK", "ACCEPT-CUST"}); strings.Contains(got, "route-map "+dead+" ") {
		t.Errorf("import-only chain with FromProtocols must not emit dead composed map %s:\n%s", dead, got)
	}
	blk := routeMapBlock15157(got, alias)
	if strings.Contains(blk, "match source-protocol") {
		t.Errorf("composed BGP import alias must not contain match source-protocol:\n%s", blk)
	}
	if !strings.Contains(blk, "route-map "+alias+" deny 10\n match ip address prefix-list ") ||
		!strings.Contains(blk, "route-map "+alias+" permit 20\n match community CUST\nexit\n") ||
		!strings.Contains(blk, "route-map "+alias+" deny 30\nexit\n") {
		t.Errorf("composed BGP import alias unexpected layout:\n%s", blk)
	}

	// STATIC-NEXT + AFTER: omitting unreachable static next-policy terminates at deny 10.
	termAlias := bgpImportAliasName19329([]string{"STATIC-NEXT", "AFTER"})
	termBlk := routeMapBlock15157(got, termAlias)
	if strings.TrimSuffix(termBlk, "!\n") != "route-map "+termAlias+" deny 10\nexit\n" {
		t.Errorf("STATIC-NEXT + AFTER should terminate at deny 10 once static next-policy is omitted:\n%s", termBlk)
	}
}

// #19329 + #10129: a narrowed BGP import chain whose surviving member has
// `from protocol bgp` attaches a specialized narrowed import alias
// (`<kept>-xpf-bgp-in-narrowed-xpf-chain`) with trailing deny and NO
// `match source-protocol`, while a narrowed export chain on the same member
// keeps `<kept>-xpf-narrowed-xpf-chain` with `match source-protocol bgp`.
func TestBGPImportNarrowedChainAliasDirectionSplit19329(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"cust": {Name: "cust", Prefixes: []string{"203.0.113.0/24"}},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"FILTER": {
				Name: "FILTER",
				Terms: []*config.PolicyTerm{
					{Name: "t1", FromProtocols: []string{"bgp"}, PrefixList: []string{"cust"}, Action: "accept"},
				},
			},
		},
	}
	fc := &FullConfig{
		PolicyOptions: po,
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "1.1.1.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true, Import: []string{"FILTER", "GHOST"}},
				{Address: "192.0.2.2", PeerAS: 65003, FamilyInet: true, Export: []string{"FILTER", "GHOST"}},
			},
		},
	}

	got := New().buildManagedSection(fc)
	inNarrowed := bgpImportNarrowedAliasName19329([]string{"FILTER"})
	outNarrowed := narrowedAliasName10129([]string{"FILTER"})

	if !strings.Contains(got, "neighbor 192.0.2.1 route-map "+inNarrowed+" in\n") {
		t.Fatalf("narrowed import must attach %s in:\n%s", inNarrowed, got)
	}
	if !strings.Contains(got, "neighbor 192.0.2.2 route-map "+outNarrowed+" out\n") {
		t.Fatalf("narrowed export must keep %s out:\n%s", outNarrowed, got)
	}
	inBlk := routeMapBlock15157(got, inNarrowed)
	if strings.Contains(inBlk, "match source-protocol") {
		t.Errorf("narrowed BGP import alias must not contain match source-protocol:\n%s", inBlk)
	}
	if !strings.Contains(inBlk, "route-map "+inNarrowed+" permit 10\n match ip address prefix-list cust\nexit\n") ||
		!strings.Contains(inBlk, "route-map "+inNarrowed+" deny 20\nexit\n") {
		t.Errorf("narrowed BGP import alias unexpected layout:\n%s", inBlk)
	}
	outBlk := routeMapBlock15157(got, outNarrowed)
	if !strings.Contains(outBlk, "match source-protocol bgp\n") {
		t.Errorf("narrowed BGP export alias must retain match source-protocol bgp:\n%s", outBlk)
	}
	// Non-narrowed import alias must not be emitted when only narrowed import exists.
	if strings.Contains(got, bgpImportAliasName19329([]string{"FILTER"})) {
		t.Errorf("unexpected non-narrowed BGP import alias emitted:\n%s", got)
	}
}

// #19329 collision guards: operator policy-statement, distinct import chains,
// and composed-chain collisions all fail ApplyFull closed.
func TestBGPImportAliasCollisionsRefused19329(t *testing.T) {
	apply := func(t *testing.T, fc *FullConfig) error {
		t.Helper()
		confPath := filepath.Join(t.TempDir(), "frr.conf")
		if err := os.WriteFile(confPath, []byte("log syslog informational\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		m := &Manager{frrConf: confPath, exec: &fakeExecutor{}}
		return m.ApplyFull(fc)
	}

	t.Run("operator-policy-collision", func(t *testing.T) {
		alias := bgpImportAliasName19329([]string{"IMP"})
		fc := &FullConfig{
			PolicyOptions: &config.PolicyOptionsConfig{
				PolicyStatements: map[string]*config.PolicyStatement{
					"IMP": {Name: "IMP", Terms: []*config.PolicyTerm{{Name: "t1", FromProtocols: []string{"bgp"}, Action: "reject"}}},
					alias: {Name: alias, Terms: []*config.PolicyTerm{{Name: "t1", Action: "accept"}}},
				},
			},
			BGP: &config.BGPConfig{
				LocalAS:   65001,
				Neighbors: []*config.BGPNeighbor{{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true, Import: []string{"IMP"}}},
			},
		}
		if err := apply(t, fc); err == nil || !strings.Contains(err.Error(), "operator policy-statement") {
			t.Fatalf("expected operator collision error, got: %v", err)
		}
	})

	t.Run("distinct-chains-collision", func(t *testing.T) {
		fc := &FullConfig{
			PolicyOptions: &config.PolicyOptionsConfig{
				PolicyStatements: map[string]*config.PolicyStatement{
					"A-B": {Name: "A-B", Terms: []*config.PolicyTerm{{Name: "t1", FromProtocols: []string{"bgp"}, Action: "reject"}}},
					"C":   {Name: "C", Terms: []*config.PolicyTerm{{Name: "t1", Action: "accept"}}},
					"A":   {Name: "A", Terms: []*config.PolicyTerm{{Name: "t1", FromProtocols: []string{"bgp"}, Action: "accept"}}},
					"B-C": {Name: "B-C", Terms: []*config.PolicyTerm{{Name: "t1", Action: "reject"}}},
				},
			},
			BGP: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true, Import: []string{"A-B", "C"}},
					{Address: "192.0.2.2", PeerAS: 65003, FamilyInet: true, Import: []string{"A", "B-C"}},
				},
			},
		}
		if err := apply(t, fc); err == nil || !strings.Contains(err.Error(), "derive the same import alias") {
			t.Fatalf("expected distinct-chains collision error, got: %v", err)
		}
	})

	t.Run("composed-export-collision", func(t *testing.T) {
		// Composed export [A, B-xpf-bgp-in] -> A-B-xpf-bgp-in-xpf-chain
		// Import alias of [A, B] -> A-B-xpf-bgp-in-xpf-chain
		fc := &FullConfig{
			PolicyOptions: &config.PolicyOptionsConfig{
				PolicyStatements: map[string]*config.PolicyStatement{
					"A":            {Name: "A", Terms: []*config.PolicyTerm{{Name: "t1", FromProtocols: []string{"bgp"}, Action: "accept"}}},
					"B":            {Name: "B", Terms: []*config.PolicyTerm{{Name: "t1", Action: "reject"}}},
					"B-xpf-bgp-in": {Name: "B-xpf-bgp-in", Terms: []*config.PolicyTerm{{Name: "t1", Action: "accept"}}},
				},
			},
			BGP: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true, Import: []string{"A", "B"}},
					{Address: "192.0.2.2", PeerAS: 65003, FamilyInet: true, Export: []string{"A", "B-xpf-bgp-in"}},
				},
			},
		}
		if err := apply(t, fc); err == nil || !strings.Contains(err.Error(), "composed BGP chain") {
			t.Fatalf("expected composed-chain collision error, got: %v", err)
		}
	})
}

// #19329 sequence overflow belt: a tolerant-loaded BGP import policy that
// overflows MaxRouteMapSequences after dropping `from protocol bgp` (via
// #16835 orphan community-chain promotion) quarantines fail-closed to deny 10.
func TestBGPImportAliasOverflowBeltQuarantines19329(t *testing.T) {
	terms := make([]*config.PolicyTerm, 386)
	for i := range terms {
		terms[i] = &config.PolicyTerm{
			Name:          fmt.Sprintf("t%d", i),
			FromProtocols: []string{"bgp"},
			FromCommunity: []string{"SH1", "SH2"},
			Action:        "reject",
		}
	}
	fc := &FullConfig{
		PolicyOptions: &config.PolicyOptionsConfig{
			Communities: map[string]*config.CommunityDef{
				"SH1": {Name: "SH1", Members: []string{"65001:.*", "65002:.*", "65003:.*", "65004:.*"}},
				"SH2": {Name: "SH2", Members: []string{"65011:.*", "65012:.*", "65013:.*", "65014:.*"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"BIGIMP": {Name: "BIGIMP", Terms: terms},
			},
		},
		BGP: &config.BGPConfig{
			LocalAS: 65001,
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true, Import: []string{"BIGIMP"}},
			},
		},
	}

	m := New()
	got := m.buildManagedSection(fc)
	alias := bgpImportAliasName19329([]string{"BIGIMP"})
	headers := routeMapHeaders6807(got, alias)
	if len(headers) != 1 || headers[0] != fmt.Sprintf("route-map %s deny %d", alias, quarantineDenySeq) {
		t.Fatalf("oversized BGP import alias must quarantine to deny %d, got headers=%v", quarantineDenySeq, headers)
	}
	foundQuarantined := false
	for _, q := range m.QuarantinedRouteMaps() {
		if q == alias {
			foundQuarantined = true
			break
		}
	}
	if !foundQuarantined {
		t.Errorf("expected %s in QuarantinedRouteMaps(), got %v", alias, m.QuarantinedRouteMaps())
	}
}

// #19329 R1 (MAJOR): A narrowed suffix BGP import chain whose surviving
// policy/chain exceeds MaxRouteMapSequences unspecialized (via non-BGP terms
// that BGP import specialization omits) while fitting <= MaxRouteMapSequences
// specialized MUST NOT be misclassified as "quarantined" by
// narrowedSurvivorShape10129 — otherwise #10129 drops the narrowed deny alias
// and falls back fail-open to `<kept>-xpf-bgp-in-xpf-chain` with trailing
// permit. Covers both single (`[BIG GHOST]`) and composed (`[A B GHOST]`)
// plus the all-non-BGP empty-after-specialization shape (`[EMPTYBIG GHOST]`).
func TestBGPImportNarrowedOversizedNonBGPDoesNotFailOpen19329(t *testing.T) {
	mkNonBGPTerms := func(proto string, n int, withBGP bool) []*config.PolicyTerm {
		terms := make([]*config.PolicyTerm, 0, n+1)
		for i := 0; i < n; i++ {
			terms = append(terms, &config.PolicyTerm{
				Name:          fmt.Sprintf("%s%d", proto, i),
				FromProtocols: []string{proto},
				Action:        "accept",
			})
		}
		if withBGP {
			terms = append(terms, &config.PolicyTerm{
				Name:          "bgp-cust",
				FromProtocols: []string{"bgp"},
				PrefixList:    []string{"cust"},
				Action:        "accept",
			})
		}
		return terms
	}
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"cust": {Name: "cust", Prefixes: []string{"203.0.113.0/24"}},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"BIG":      {Name: "BIG", Terms: mkNonBGPTerms("static", 6600, true)},
			"EMPTYBIG": {Name: "EMPTYBIG", Terms: mkNonBGPTerms("static", 6600, false)},
			"A":        {Name: "A", Terms: mkNonBGPTerms("static", 3500, true)},
			"B":        {Name: "B", Terms: mkNonBGPTerms("ospf", 3500, false)},
		},
	}
	fc := &FullConfig{
		PolicyOptions: po,
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "1.1.1.1",
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true, Import: []string{"BIG", "GHOST"}},
				{Address: "192.0.2.2", PeerAS: 65003, FamilyInet: true, Import: []string{"A", "B", "GHOST"}},
				{Address: "192.0.2.3", PeerAS: 65004, FamilyInet: true, Import: []string{"EMPTYBIG", "GHOST"}},
			},
		},
	}

	// Verify prerequisites: unspecialized counts exceed MaxRouteMapSequences.
	if got := config.RouteMapSequenceCount(po, po.PolicyStatements["BIG"]); got <= config.MaxRouteMapSequences {
		t.Fatalf("prerequisite: BIG unspecialized count=%d must exceed %d", got, config.MaxRouteMapSequences)
	}
	if got := config.ComposedChainSequenceCount(po, po.PolicyStatements, []string{"A", "B"}); got <= config.MaxRouteMapSequences {
		t.Fatalf("prerequisite: [A B] unspecialized count=%d must exceed %d", got, config.MaxRouteMapSequences)
	}

	got := New().buildManagedSection(fc)

	// 1. Single [BIG GHOST]: narrowed BGP import alias with cust permit 10 + trailing deny 20.
	bigNarrowed := bgpImportNarrowedAliasName19329([]string{"BIG"})
	if !strings.Contains(got, "neighbor 192.0.2.1 route-map "+bigNarrowed+" in\n") {
		t.Fatalf("single [BIG GHOST] must attach narrowed import alias %s (not fail-open import alias):\n%s", bigNarrowed, got)
	}
	if strings.Contains(got, bgpImportAliasName19329([]string{"BIG"})) {
		t.Errorf("single [BIG GHOST] must not emit fail-open permit-tail alias:\n%s", got)
	}
	bigBlk := routeMapBlock15157(got, bigNarrowed)
	if !strings.Contains(bigBlk, "route-map "+bigNarrowed+" permit 10\n match ip address prefix-list cust\nexit\n") ||
		!strings.Contains(bigBlk, "route-map "+bigNarrowed+" deny 20\nexit\n") {
		t.Errorf("single narrowed import alias %s unexpected body:\n%s", bigNarrowed, bigBlk)
	}

	// 2. Composed [A B GHOST]: narrowed BGP import alias with cust permit 10 + trailing deny 20.
	abNarrowed := bgpImportNarrowedAliasName19329([]string{"A", "B"})
	if !strings.Contains(got, "neighbor 192.0.2.2 route-map "+abNarrowed+" in\n") {
		t.Fatalf("composed [A B GHOST] must attach narrowed import alias %s:\n%s", abNarrowed, got)
	}
	if strings.Contains(got, bgpImportAliasName19329([]string{"A", "B"})) {
		t.Errorf("composed [A B GHOST] must not emit fail-open permit-tail alias:\n%s", got)
	}
	abBlk := routeMapBlock15157(got, abNarrowed)
	if !strings.Contains(abBlk, "route-map "+abNarrowed+" permit 10\n match ip address prefix-list cust\nexit\n") ||
		!strings.Contains(abBlk, "route-map "+abNarrowed+" deny 20\nexit\n") {
		t.Errorf("composed narrowed import alias %s unexpected body:\n%s", abNarrowed, abBlk)
	}

	// 3. All-non-BGP [EMPTYBIG GHOST]: specialized shape is "empty" -> lone deny 10.
	emptyNarrowed := bgpImportNarrowedAliasName19329([]string{"EMPTYBIG"})
	if !strings.Contains(got, "neighbor 192.0.2.3 route-map "+emptyNarrowed+" in\n") {
		t.Fatalf("all-non-BGP [EMPTYBIG GHOST] must attach narrowed import alias %s:\n%s", emptyNarrowed, got)
	}
	emptyBlk := routeMapBlock15157(got, emptyNarrowed)
	if !strings.Contains(emptyBlk, "route-map "+emptyNarrowed+" deny 10\nexit\n") ||
		strings.Contains(emptyBlk, "permit") {
		t.Errorf("all-non-BGP narrowed import alias %s must render lone deny 10:\n%s", emptyNarrowed, emptyBlk)
	}
}
