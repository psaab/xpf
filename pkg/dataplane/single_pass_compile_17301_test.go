package dataplane

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// stubEmptyHostInterfaces17301 prevents compileZones' stripUnmanagedInterfaces
// tail from enumerating or touching live host interfaces during unit tests.
func stubEmptyHostInterfaces17301(t *testing.T) {
	t.Helper()
	oldLister := interfaceLister
	interfaceLister = func() ([]net.Interface, error) { return nil, nil }
	t.Cleanup(func() { interfaceLister = oldLister })
}

// TestCompileConfigPassesReturnedResultPointerToBeforeMutation17301 verifies
// the core #17301 single-pass invariants:
//   - beforeMutation receives the exact *CompileResult pointer that
//     CompileConfig returns, already populated with ZoneIDs, AppIDs,
//     PolicyNames, and finalized NATCounterIDs;
//   - pre-Phase-2 link/interface caches are cleared (resetLinkCaches) before
//     Phase 2 runs;
//   - persistent-NAT staging is NOT committed when beforeMutation or Phase 2
//     fails, and IS committed atomically once all phases succeed;
//   - the 11 pre-Phase-2 table phases never invoke live dp table writers
//     (#6894 r3 F4).
func TestCompileConfigPassesReturnedResultPointerToBeforeMutation17301(t *testing.T) {
	stubEmptyHostInterfaces17301(t)

	newCfg := func() *config.Config {
		cfg := &config.Config{}
		cfg.Security.Zones = map[string]*config.ZoneConfig{
			"trust":   {Name: "trust"},
			"untrust": {Name: "untrust"},
		}
		cfg.Security.AddressBook = &config.AddressBook{
			Addresses: map[string]*config.Address{
				"srv": {Name: "srv", Value: "10.0.0.10/32"},
			},
		}
		cfg.Security.Screen = map[string]*config.ScreenProfile{
			"sp1": {Name: "sp1"},
		}
		cfg.Security.Flow.UDPSessionTimeout = 60
		cfg.Security.Policies = []*config.ZonePairPolicies{{
			FromZone: "trust",
			ToZone:   "untrust",
			Policies: []*config.Policy{{
				Name:   "allow-web",
				Action: config.PolicyPermit,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"srv"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"junos-http"},
				},
			}},
		}}
		cfg.Security.NAT.SourcePools = map[string]*config.NATPool{
			"p-persist": {
				Name:      "p-persist",
				Addresses: []string{"198.51.100.42/32"},
				PersistentNAT: &config.PersistentNATConfig{
					Permit:            config.PersistentNATPermitAnyRemoteHost,
					InactivityTimeout: 600,
				},
			},
		}
		cfg.Security.NAT.Source = []*config.NATRuleSet{{
			Name:     "rs-snat",
			FromZone: "trust",
			ToZone:   "untrust",
			Rules: []*config.NATRule{{
				Name:  "r1",
				Match: config.NATMatch{SourceAddress: "10.0.0.0/24"},
				Then:  config.NATThen{Type: config.NATSource, PoolName: "p-persist"},
			}},
		}}
		return cfg
	}

	t.Run("same-result-pointer-cache-reset-and-atomic-pnat-commit", func(t *testing.T) {
		m := New()
		m.loaded.Store(true)
		buf := captureSlog(t)

		var gotPreflight *CompileResult
		result, err := CompileConfig(userspaceShimCompileDataplane{Manager: m}, newCfg(), false, func(r *CompileResult) error {
			gotPreflight = r
			if r == nil {
				t.Fatal("beforeMutation received nil *CompileResult")
			}
			if _, ok := r.ZoneIDs["trust"]; !ok {
				t.Fatalf("beforeMutation result missing ZoneIDs[trust]: %v", r.ZoneIDs)
			}
			if _, ok := r.AppIDs["junos-http"]; !ok {
				t.Fatalf("beforeMutation result missing AppIDs[junos-http]: %v", r.AppIDs)
			}
			ctrKey := NATCounterKey(NATCounterTypeSource, "rs-snat", "r1")
			if r.NATCounterIDs[ctrKey] == 0 {
				t.Fatalf("beforeMutation result missing finalized NATCounterIDs[%q]: %v", ctrKey, r.NATCounterIDs)
			}
			// Persistent NAT must NOT be committed yet while beforeMutation runs.
			if pool, _, ok := m.GetPersistentNAT().LookupPool(netip.MustParseAddr("198.51.100.42")); ok {
				t.Fatalf("persistent NAT pool %q was committed BEFORE beforeMutation/Phase 2", pool)
			}
			// Seed pre-Phase-2 link caches (modeling interface-mode SNAT lookups);
			// CompileConfig must clear them before Phase 2 runs.
			r.ifCache["xpf17301-prephase2"] = &net.Interface{Index: 17301, Name: "xpf17301-prephase2"}
			r.linkCache["xpf17301-prephase2"] = nil
			r.linkIdxMap[17301] = nil
			return nil
		})
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		if result == nil {
			t.Fatal("CompileConfig returned nil result")
		}
		if gotPreflight != result {
			t.Fatalf("beforeMutation received %p, but CompileConfig returned %p — must be the exact same *CompileResult pointer (#17301)",
				gotPreflight, result)
		}
		if _, stale := result.ifCache["xpf17301-prephase2"]; stale {
			t.Fatal("pre-Phase-2 ifCache entry survived into post-Phase-2 result (resetLinkCaches did not clear it)")
		}
		if _, stale := result.linkCache["xpf17301-prephase2"]; stale {
			t.Fatal("pre-Phase-2 linkCache entry survived into post-Phase-2 result (resetLinkCaches did not clear it)")
		}
		if _, stale := result.linkIdxMap[17301]; stale {
			t.Fatal("pre-Phase-2 linkIdxMap entry survived into post-Phase-2 result (resetLinkCaches did not clear it)")
		}
		// After full success, persistent NAT MUST be committed and logged once.
		if pool, _, ok := m.GetPersistentNAT().LookupPool(netip.MustParseAddr("198.51.100.42")); !ok || pool != "p-persist" {
			t.Fatalf("post-compile LookupPool(198.51.100.42) = %q, %v; want p-persist, true", pool, ok)
		}
		if n := strings.Count(buf.String(), `msg="persistent NAT pool registered"`); n != 1 {
			t.Fatalf(`"persistent NAT pool registered" logged %d times, want 1`, n)
		}
	})

	t.Run("beforeMutation-abort-does-not-commit-pnat", func(t *testing.T) {
		m := New()
		m.loaded.Store(true)
		priorAddr := netip.MustParseAddr("198.51.100.1")
		m.GetPersistentNAT().ReplacePoolConfigs(
			map[string]PersistentNATPoolInfo{"prior": {}},
			map[netip.Addr]string{priorAddr: "prior"},
		)
		buf := captureSlog(t)

		wantErr := errors.New("staged beforeMutation refusal")
		res, err := CompileConfig(userspaceShimCompileDataplane{Manager: m}, newCfg(), false, func(*CompileResult) error {
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("CompileConfig err = %v, want %v", err, wantErr)
		}
		if res != nil {
			t.Fatalf("pre-Phase-2 abort returned non-nil result: %v", res)
		}
		if pool, _, ok := m.GetPersistentNAT().LookupPool(priorAddr); !ok || pool != "prior" {
			t.Fatalf("prior persistent NAT pool lost on beforeMutation abort: %q, %v", pool, ok)
		}
		if pool, _, ok := m.GetPersistentNAT().LookupPool(netip.MustParseAddr("198.51.100.42")); ok {
			t.Fatalf("new persistent NAT pool %q committed despite beforeMutation abort", pool)
		}
		if strings.Contains(buf.String(), `msg="persistent NAT pool registered"`) {
			t.Fatalf("aborted compile logged persistent NAT registration:\n%s", buf.String())
		}
	})

	t.Run("phase2-abort-does-not-commit-pnat", func(t *testing.T) {
		pnat := NewPersistentNATTable()
		priorAddr := netip.MustParseAddr("198.51.100.1")
		pnat.ReplacePoolConfigs(
			map[string]PersistentNATPoolInfo{"prior": {}},
			map[netip.Addr]string{priorAddr: "prior"},
		)
		dp := &pnatPhase2AbortDP17301{pnat: pnat}
		buf := captureSlog(t)

		res, err := CompileConfig(dp, newCfg(), false)
		if !errors.Is(err, errStopBeforeHostReconcile) {
			t.Fatalf("CompileConfig err = %v, want %v", err, errStopBeforeHostReconcile)
		}
		if res == nil {
			t.Fatal("Phase-2 abort returned nil result; #14680/#15943 require partial result")
		}
		if pool, _, ok := pnat.LookupPool(priorAddr); !ok || pool != "prior" {
			t.Fatalf("prior persistent NAT pool lost on Phase-2 abort: %q, %v", pool, ok)
		}
		if pool, _, ok := pnat.LookupPool(netip.MustParseAddr("198.51.100.42")); ok {
			t.Fatalf("new persistent NAT pool %q committed despite Phase-2 abort", pool)
		}
		if strings.Contains(buf.String(), `msg="persistent NAT pool registered"`) {
			t.Fatalf("Phase-2 aborted compile logged persistent NAT registration:\n%s", buf.String())
		}
	})

	t.Run("live-dp-never-written-before-phase2", func(t *testing.T) {
		dp := &liveDPTableWriteTripwire17301{}
		res, err := CompileConfig(dp, newCfg(), false)
		if err != nil {
			t.Fatalf("CompileConfig invoked live dp table writer during pre-Phase-2 pass (#6894 r3 F4): %v", err)
		}
		if res == nil {
			t.Fatal("CompileConfig returned nil result")
		}
		if dp.tableWriteCalls != 0 {
			t.Fatalf("live dp table writers called %d times, want 0 (calls: %v)", dp.tableWriteCalls, dp.called)
		}
		if dp.phase2Calls == 0 || dp.flowConfigCalls != 1 {
			t.Fatalf("expected post-Phase-2 phases to run against live dp: phase2=%d flowConfig=%d",
				dp.phase2Calls, dp.flowConfigCalls)
		}
	})
}

type pnatPhase2AbortDP17301 struct {
	recordingDP
	pnat *PersistentNATTable
}

func (d *pnatPhase2AbortDP17301) GetPersistentNAT() *PersistentNATTable { return d.pnat }

// liveDPTableWriteTripwire17301 fails if CompileConfig passes the live dp into
// any pre-Phase-2 table phase instead of discardingDataPlane{}, while allowing
// Phase 2 and post-Phase-2 phases to succeed (#6894 r3 F4, #17301).
type liveDPTableWriteTripwire17301 struct {
	discardingDataPlane
	tableWriteCalls int
	called          []string
	phase2Calls     int
	flowConfigCalls int
}

func (d *liveDPTableWriteTripwire17301) trip(method string) error {
	d.tableWriteCalls++
	d.called = append(d.called, method)
	return fmt.Errorf("live dp table writer %s called by CompileConfig", method)
}

func (d *liveDPTableWriteTripwire17301) ClearAddressBookV4() error {
	return d.trip("ClearAddressBookV4")
}
func (d *liveDPTableWriteTripwire17301) SetAddressBookEntry(string, uint32) error {
	return d.trip("SetAddressBookEntry")
}
func (d *liveDPTableWriteTripwire17301) SetAddressMembership(uint32, uint32) error {
	return d.trip("SetAddressMembership")
}
func (d *liveDPTableWriteTripwire17301) SetApplication(uint8, uint16, uint32, uint32, uint8, uint16, uint16) error {
	return d.trip("SetApplication")
}
func (d *liveDPTableWriteTripwire17301) SetZonePairPolicy(uint32, uint32, PolicySet) error {
	return d.trip("SetZonePairPolicy")
}
func (d *liveDPTableWriteTripwire17301) SetPolicyRule(uint32, uint32, PolicyRule) error {
	return d.trip("SetPolicyRule")
}
func (d *liveDPTableWriteTripwire17301) SetScreenConfig(uint32, ScreenConfig) error {
	return d.trip("SetScreenConfig")
}
func (d *liveDPTableWriteTripwire17301) SetDefaultPolicy(uint8) error {
	return d.trip("SetDefaultPolicy")
}
func (d *liveDPTableWriteTripwire17301) SetFlowTimeout(uint32, uint32) error {
	return d.trip("SetFlowTimeout")
}
func (d *liveDPTableWriteTripwire17301) SetZoneConfig(uint32, ZoneConfig) error {
	d.phase2Calls++
	return nil
}
func (d *liveDPTableWriteTripwire17301) DeleteStaleIfaceZone(map[IfaceZoneKey]bool)     {}
func (d *liveDPTableWriteTripwire17301) DeleteStaleVlanIface(map[uint32]bool)           {}
func (d *liveDPTableWriteTripwire17301) DeleteStaleIfaceFilter(map[IfaceFilterKey]bool) {}
func (d *liveDPTableWriteTripwire17301) ZeroStaleFilterConfigs(uint32)                  {}
func (d *liveDPTableWriteTripwire17301) SetFlowConfig(FlowConfigValue) error {
	d.flowConfigCalls++
	return nil
}
func (d *liveDPTableWriteTripwire17301) ClearMirrorConfigs() error { return nil }

// TestCompileConfigTolerantShapesSinglePassNoDuplicateWarns17301 drives all 10
// #15002/#16422 tolerant warn-skip shapes AND the S1 NAT-counter-exhaustion
// probe through CompileConfig and asserts:
//   - CompileConfig returns (non-nil, nil) with no post-Phase-2 abort;
//   - each expected WARN is emitted EXACTLY ONCE (zero duplicates).
func TestCompileConfigTolerantShapesSinglePassNoDuplicateWarns17301(t *testing.T) {
	stubEmptyHostInterfaces17301(t)

	cases := []struct {
		name     string
		body     string
		wantWarn string
	}{
		{
			name: "snat-missing-pool",
			body: `
security {
` + zones15002 + `
    nat {
        source {
            rule-set rs1 {
                from zone trust;
                to zone untrust;
                rule r1 {
                    match { source-address 10.0.0.0/8; }
                    then { source-nat { pool no-such-pool; } }
                }
            }
        }
    }
}
`,
			wantWarn: "source NAT pool not found, skipping rule",
		},
		{
			name: "dnat-missing-pool",
			body: `
security {
` + zones15002 + `
    nat {
        destination {
            rule-set rd1 {
                from zone untrust;
                rule r1 {
                    match { destination-address 203.0.113.10/32; }
                    then { destination-nat { pool no-such-pool; } }
                }
            }
        }
    }
}
`,
			wantWarn: "DNAT pool not found, skipping rule",
		},
		{
			name: "dnat-network-pool",
			body: `
security {
` + zones15002 + `
    nat {
        destination {
            pool dp1 { address 10.0.0.0/24; }
            rule-set rd1 {
                from zone untrust;
                rule r1 {
                    match { destination-address 203.0.113.10/32; }
                    then { destination-nat { pool dp1; } }
                }
            }
        }
    }
}
`,
			wantWarn: "DNAT pool address is a network prefix, skipping rule",
		},
		{
			name: "static-mixed-family",
			body: `
security {
` + zones15002 + `
    nat {
        static {
            rule-set ss1 {
                from zone untrust;
                rule r1 {
                    match { destination-address 203.0.113.5/32; }
                    then { static-nat { prefix 2001:db8::5/128; } }
                }
            }
        }
    }
}
`,
			wantWarn: "static NAT rule has mixed address families, skipping rule",
		},
		{
			name: "nat64-bad-prefix",
			body: `
security {
` + zones15002 + `
    nat {
        source { pool p64 { address 198.51.100.1/32; } }
        nat64 {
            rule-set rs64 {
                prefix 64:ff9b::/64;
                source-pool p64;
            }
        }
    }
}
`,
			wantWarn: "NAT64 rule-set prefix is not an IPv6 /96, skipping rule-set",
		},
		{
			name: "nat64-unparseable-prefix",
			body: `
security {
` + zones15002 + `
    nat {
        source { pool p64 { address 198.51.100.1/32; } }
        nat64 {
            rule-set rs64 {
                prefix not-a-cidr;
                source-pool p64;
            }
        }
    }
}
`,
			wantWarn: "NAT64 rule-set has invalid prefix, skipping rule-set",
		},
		{
			name: "nat64-missing-pool",
			body: `
security {
` + zones15002 + `
    nat {
        nat64 {
            rule-set rs64 {
                prefix 64:ff9b::/96;
                source-pool no-such-pool;
            }
        }
    }
}
`,
			wantWarn: "NAT64 rule-set source pool not found, skipping rule-set",
		},
		{
			name: "nat64-unusable-pool",
			body: `
security {
` + zones15002 + `
    nat {
        source { pool p64 { address 2001:db8::1/128; } }
        nat64 {
            rule-set rs64 {
                prefix 64:ff9b::/96;
                source-pool p64;
            }
        }
    }
}
`,
			wantWarn: "NAT64 rule-set source pool has no valid addresses, skipping rule-set",
		},
		{
			name: "policy-undefined-from-zone",
			body: `
security {
` + zones15002 + `
    policies {
        from-zone no-such-from to-zone untrust {
            policy p1 {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
    }
}
`,
			wantWarn: "policy from-zone not found, skipping zone-pair",
		},
		{
			name: "policy-undefined-to-zone",
			body: `
security {
` + zones15002 + `
    policies {
        from-zone trust to-zone no-such-zone {
            policy p1 {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
    }
}
`,
			wantWarn: "policy to-zone not found, skipping zone-pair",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			strictRejects15002(t, tc.body)
			cfg := tolerantCfg15002(t, tc.body)
			m := New()
			m.loaded.Store(true)
			buf := captureSlog(t)

			res, err := CompileConfig(userspaceShimCompileDataplane{Manager: m}, cfg, false)
			if err != nil {
				t.Fatalf("CompileConfig(%s) returned error (post-Phase-2 abort): %v", tc.name, err)
			}
			if res == nil {
				t.Fatalf("CompileConfig(%s) returned nil result", tc.name)
			}

			matches := 0
			for _, line := range warnLogLines(buf) {
				if strings.Contains(line, `msg="`+tc.wantWarn+`"`) {
					matches++
				}
			}
			if matches != 1 {
				t.Fatalf("CompileConfig(%s) emitted warn %q %d times, want exactly 1 (no duplicate pre-pass/real-pass warns):\n%s",
					tc.name, tc.wantWarn, matches, buf.String())
			}
		})
	}

	// S1 probe from #17301 updated for #20240: compiling > MaxNATRuleCounters
	// rules assigns unique non-zero sparse counter IDs to every rule with zero
	// legacy-256 exhaustion warns.
	t.Run("s1-nat-counter-sparse-beyond-legacy-cap", func(t *testing.T) {
		const overCap = 3
		rules := make([]*config.NATRule, 0, MaxNATRuleCounters+overCap)
		for i := 0; i < MaxNATRuleCounters+overCap; i++ {
			rules = append(rules, &config.NATRule{
				Name:  fmt.Sprintf("r-%03d", i),
				Match: config.NATMatch{SourceAddress: "10.0.0.0/24"},
				Then:  config.NATThen{Type: config.NATSource, Off: true},
			})
		}
		cfg := &config.Config{}
		cfg.Security.Zones = map[string]*config.ZoneConfig{
			"trust":   {Name: "trust"},
			"untrust": {Name: "untrust"},
		}
		cfg.Security.NAT.Source = []*config.NATRuleSet{{
			Name:     "rs-cap",
			FromZone: "trust",
			ToZone:   "untrust",
			Rules:    rules,
		}}

		m := New()
		m.loaded.Store(true)
		buf := captureSlog(t)
		res, err := CompileConfig(userspaceShimCompileDataplane{Manager: m}, cfg, false)
		if err != nil || res == nil {
			t.Fatalf("CompileConfig(over-cap) = (%v, %v), want (non-nil, nil)", res, err)
		}
		const oldMsg = "NAT rule counter IDs exhausted, reusing counter 0"
		for _, line := range warnLogLines(buf) {
			if strings.Contains(line, `msg="`+oldMsg+`"`) {
				t.Fatalf("unexpected legacy 256-cap exhaustion WARN after #20240: %s", line)
			}
		}
		if len(res.NATCounterIDs) != MaxNATRuleCounters+overCap {
			t.Fatalf("NATCounterIDs len = %d, want %d", len(res.NATCounterIDs), MaxNATRuleCounters+overCap)
		}
		for k, id := range res.NATCounterIDs {
			if id == 0 {
				t.Fatalf("rule %s received counter ID 0 after #20240", k)
			}
		}
	})
}

// d5404DP models a DataPlane whose Phase 2 completes (flipping vlanReady so
// the new VLAN interface now has an IP) and whose SetAddressBookEntry errors if
// compileNATWithStaging ever runs a second time after Phase 2.
type d5404DP struct {
	discardingDataPlane
	onPhase2           func()
	setAddrBookCalls   int
	setZoneConfigCalls int
}

func (d *d5404DP) SetZoneConfig(uint32, ZoneConfig) error {
	d.setZoneConfigCalls++
	if d.onPhase2 != nil {
		d.onPhase2()
	}
	return nil
}
func (d *d5404DP) SetZone(int, uint16, uint32, uint32, uint8, uint8, uint32) error { return nil }
func (d *d5404DP) AddTxPort(int) error                                             { return nil }
func (d *d5404DP) SetVlanIfaceInfo(int, int, uint16) error                         { return nil }
func (d *d5404DP) DeleteStaleIfaceZone(map[IfaceZoneKey]bool)                      {}
func (d *d5404DP) DeleteStaleVlanIface(map[uint32]bool)                            {}
func (d *d5404DP) DeleteStaleIfaceFilter(map[IfaceFilterKey]bool)                  {}
func (d *d5404DP) ZeroStaleFilterConfigs(uint32)                                   {}
func (d *d5404DP) ClearMirrorConfigs() error                                       { return nil }
func (d *d5404DP) SetAddressBookEntry(string, uint32) error {
	d.setAddrBookCalls++
	return errors.New("D54-04 regression: compileNATWithStaging re-ran after Phase 2 and entered resolveSNATMatchAddr")
}

// TestCompileConfigInterfaceSNATOnNewVLAND5404_17301 covers the gemini D54-04
// interface-SNAT-on-new-VLAN shape AND the pre-Phase-2 static-address fallback
// for new non-RETH VLANs:
//   - dynamic-unaddressed-new-vlan: the physical parent resolves via
//     interfaceByNameFn pre-Phase-2, getInterfaceIPFn("xpf17301.100") is
//     reached and misses pre-Phase-2, resetLinkCaches() evicts ifCache before
//     Phase 2 (interfaceByNameCalls >= 2), Phase 2 flips vlanReady=true, and
//     CompileConfig returns nil with zero post-Phase-2 SetAddressBookEntry
//     calls and the rule's NATCounterID preserved. A positive control then
//     proves calling compileNATWithStaging(dp, ...) once vlanReady==true DOES
//     trip d5404DP.SetAddressBookEntry.
//   - static-configured-new-non-reth-vlan: when a commit configures a static
//     address on a new non-RETH VLAN unit that does not yet exist before
//     Phase 2, compileNATWithStaging falls back to the configured unit address
//     and emits "SNAT egress IP resolved" with zero spurious no-IP warnings,
//     while an unaddressed zone still warns.
func TestCompileConfigInterfaceSNATOnNewVLAND5404_17301(t *testing.T) {
	stubEmptyHostInterfaces17301(t)

	t.Run("dynamic-unaddressed-new-vlan-no-post-phase2-abort", func(t *testing.T) {
		inPhase2 := false
		vlanReady := false
		interfaceByNameCalls := 0
		getInterfaceIPCalls := 0

		oldByName := interfaceByNameFn
		oldV4 := getInterfaceIPFn
		oldV6 := getInterfaceIPv6Fn
		interfaceByNameFn = func(name string) (*net.Interface, error) {
			if name == "xpf17301" {
				interfaceByNameCalls++
				if inPhase2 {
					// Return not-found inside Phase 2 so mapZoneInterface
					// soft-skips without touching host netlink, while still
					// proving resetLinkCaches evicted the pre-Phase-2 cache.
					return nil, errors.New("synthetic link absent in unit-test Phase 2")
				}
				return &net.Interface{Index: 17301, Name: "xpf17301"}, nil
			}
			return nil, fmt.Errorf("unexpected interface lookup %q", name)
		}
		getInterfaceIPFn = func(name string, _ *CompileResult) (net.IP, error) {
			getInterfaceIPCalls++
			if vlanReady && name == "xpf17301.100" {
				return net.ParseIP("203.0.113.100").To4(), nil
			}
			return nil, errors.New("vlan not created before Phase 2")
		}
		getInterfaceIPv6Fn = func(name string, _ *CompileResult) (net.IP, error) {
			return nil, errors.New("no ipv6")
		}
		t.Cleanup(func() {
			interfaceByNameFn = oldByName
			getInterfaceIPFn = oldV4
			getInterfaceIPv6Fn = oldV6
		})

		cfg := &config.Config{}
		cfg.Security.Zones = map[string]*config.ZoneConfig{
			"trust":   {Name: "trust"},
			"untrust": {Name: "untrust", Interfaces: []string{"xpf17301.100"}},
		}
		cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
			"xpf17301": {
				Name: "xpf17301",
				Units: map[int]*config.InterfaceUnit{
					// Dynamic/DHCP new VLAN: no static configured addresses;
					// its live IP only appears after Phase 2 creates it.
					100: {Number: 100, VlanID: 100},
				},
			},
		}
		cfg.Security.NAT.Source = []*config.NATRuleSet{{
			Name:     "rs-d5404",
			FromZone: "trust",
			ToZone:   "untrust",
			Rules: []*config.NATRule{{
				Name:  "r-iface-vlan",
				Match: config.NATMatch{SourceAddress: "10.173.0.0/24"},
				Then:  config.NATThen{Type: config.NATSource, Interface: true},
			}},
		}}

		dp := &d5404DP{
			onPhase2: func() {
				inPhase2 = true
				vlanReady = true
			},
		}
		var preflightPtr *CompileResult
		var sawCachedBeforeReset bool
		res, err := CompileConfig(dp, cfg, false, func(r *CompileResult) error {
			preflightPtr = r
			_, sawCachedBeforeReset = r.ifCache["xpf17301"]
			return nil
		})
		if err != nil {
			t.Fatalf("D54-04 interface-SNAT-on-new-VLAN aborted post-Phase-2: %v", err)
		}
		if res == nil {
			t.Fatal("CompileConfig returned nil result")
		}
		if preflightPtr != res {
			t.Fatalf("beforeMutation received %p, CompileConfig returned %p", preflightPtr, res)
		}
		if !sawCachedBeforeReset {
			t.Fatal("precondition failed: pre-Phase-2 compileNATWithStaging did not populate ifCache[\"xpf17301\"]")
		}
		if getInterfaceIPCalls != 1 {
			t.Fatalf("getInterfaceIPFn called %d times, want exactly 1 (non-vacuous pre-Phase-2 lookup only)", getInterfaceIPCalls)
		}
		if interfaceByNameCalls < 2 {
			t.Fatalf("interfaceByNameFn called %d times, want >= 2 (pre-Phase-2 lookup + fresh Phase-2 lookup after resetLinkCaches)",
				interfaceByNameCalls)
		}
		if dp.setZoneConfigCalls == 0 || !vlanReady {
			t.Fatalf("precondition failed: Phase 2 did not run (zoneConfigCalls=%d vlanReady=%v)",
				dp.setZoneConfigCalls, vlanReady)
		}
		if dp.setAddrBookCalls != 0 {
			t.Fatalf("SetAddressBookEntry called %d times on real dp after Phase 2; want 0", dp.setAddrBookCalls)
		}
		ctrKey := NATCounterKey(NATCounterTypeSource, "rs-d5404", "r-iface-vlan")
		if res.NATCounterIDs[ctrKey] == 0 {
			t.Fatalf("interface-SNAT rule counter ID missing for %q: %v", ctrKey, res.NATCounterIDs)
		}

		// Positive control: driving compileNATWithStaging a second time after
		// vlanReady==true against d5404DP MUST resolve the new VLAN IP, enter
		// resolveSNATMatchAddr, and trip SetAddressBookEntry (proving the
		// tripwire above was live, not vacuous).
		inPhase2 = false
		if err := compileNATWithStaging(dp, cfg, res, newNATPersistentStaging(dp)); err == nil {
			t.Fatal("positive control: second compileNATWithStaging after vlanReady==true did not trip d5404DP.SetAddressBookEntry")
		}
		if dp.setAddrBookCalls != 1 {
			t.Fatalf("positive control: SetAddressBookEntry calls = %d, want 1", dp.setAddrBookCalls)
		}
	})

	t.Run("static-configured-new-non-reth-vlan-no-spurious-warn", func(t *testing.T) {
		inPhase2 := false
		oldByName := interfaceByNameFn
		oldV4 := getInterfaceIPFn
		oldV6 := getInterfaceIPv6Fn
		interfaceByNameFn = func(name string) (*net.Interface, error) {
			if name == "xpf17301" && !inPhase2 {
				return &net.Interface{Index: 17301, Name: "xpf17301"}, nil
			}
			return nil, errors.New("absent in unit-test Phase 2")
		}
		getInterfaceIPFn = func(string, *CompileResult) (net.IP, error) {
			return nil, errors.New("vlan not created before Phase 2")
		}
		getInterfaceIPv6Fn = func(string, *CompileResult) (net.IP, error) {
			return nil, errors.New("no ipv6")
		}
		t.Cleanup(func() {
			interfaceByNameFn = oldByName
			getInterfaceIPFn = oldV4
			getInterfaceIPv6Fn = oldV6
		})

		cfg := &config.Config{}
		cfg.Security.Zones = map[string]*config.ZoneConfig{
			"trust":   {Name: "trust"},
			"untrust": {Name: "untrust", Interfaces: []string{"xpf17301.100"}},
		}
		cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
			"xpf17301": {
				Name: "xpf17301",
				Units: map[int]*config.InterfaceUnit{
					100: {Number: 100, VlanID: 100, Addresses: []string{"203.0.113.100/24"}},
				},
			},
		}
		cfg.Security.NAT.Source = []*config.NATRuleSet{{
			Name:     "rs-static-vlan",
			FromZone: "trust",
			ToZone:   "untrust",
			Rules: []*config.NATRule{{
				Name:  "r-iface",
				Match: config.NATMatch{SourceAddress: "10.173.1.0/24"},
				Then:  config.NATThen{Type: config.NATSource, Interface: true},
			}},
		}}

		dp := &d5404DP{onPhase2: func() { inPhase2 = true }}
		buf := captureSlog(t)
		res, err := CompileConfig(dp, cfg, false)
		if err != nil || res == nil {
			t.Fatalf("CompileConfig(static new non-RETH VLAN) = (%v, %v), want (non-nil, nil)", res, err)
		}
		if strings.Contains(buf.String(), `msg="no IP addresses for interface SNAT"`) {
			t.Fatalf("static-configured new non-RETH VLAN emitted spurious no-IP warning:\n%s", buf.String())
		}
		if n := strings.Count(buf.String(), `msg="SNAT egress IP resolved"`); n != 1 {
			t.Fatalf(`"SNAT egress IP resolved" logged %d times, want 1:\n%s`, n, buf.String())
		}
	})
}

// TestSinglePassCompileASTGuards17301 pins the #17301 structural acceptance
// criteria across every non-test Go file in pkg/dataplane:
//   - zero declarations or references to isValidationPass, xpfValidationPass,
//     compileInfo, or compileWarn;
//   - exactly one non-declaration identifier reference (blocking both duplicate
//     calls and function-value indirection) for compileTablePhasesBeforeMutation,
//     validationPhases, finalizeNATCounterIDs, the 7 fallible table phases, and
//     the remaining single-pass table/flow phases;
//   - CompileConfig executes compileTablePhasesBeforeMutation(discardingDataPlane{}, ...)
//     -> beforeMutation[0](result) -> resetLinkCaches -> compileZones ->
//     compileFirewallFilters -> compileFlowConfig -> compilePortMirroring ->
//     natStaging.commit in that exact order;
//   - no table-phase function type-asserts/type-switches on dp or references
//     discardingDataPlane (blocking renamed pass-marker smuggling).
func TestSinglePassCompileASTGuards17301(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}

	forbidden := map[string]bool{
		"isValidationPass":  true,
		"xpfValidationPass": true,
		"compileInfo":       true,
		"compileWarn":       true,
	}

	// Single non-declaration identifier reference across all non-test files.
	singleRefSymbols := []string{
		"compileTablePhasesBeforeMutation",
		"validationPhases",
		"finalizeNATCounterIDs",
		"compileAddressBook",
		"compileApplications",
		"compilePolicies",
		"compileNATWithStaging",
		"compileStaticNAT",
		"compileNAT64WithStaging",
		"compileNPTv6",
		"compileScreenProfiles",
		"compileDefaultPolicy",
		"compileFlowTimeouts",
		"compileFlowConfig",
	}
	refCounts := make(map[string]int, len(singleRefSymbols))
	for _, name := range singleRefSymbols {
		refCounts[name] = 0
	}

	// Table-phase bodies that must never inspect dp's concrete type or name
	// discardingDataPlane (blocks any renamed marker).
	markerFreeFuncs := map[string]bool{
		"compileAddressBook":      true,
		"compileApplications":     true,
		"compilePolicies":         true,
		"compileNATWithStaging":   true,
		"compileStaticNAT":        true,
		"compileNAT64WithStaging": true,
		"compileNPTv6":            true,
		"compileScreenProfiles":   true,
		"compileDefaultPolicy":    true,
		"compileFlowTimeouts":     true,
		"validateFilterProtocols": true,
		"compileFlowConfig":       true,
		"resolveSNATMatchAddr":    true,
		"resolveAddrList":         true,
	}
	seenMarkerFree := make(map[string]bool, len(markerFreeFuncs))

	fset := token.NewFileSet()
	nonTestCount := 0
	var compileConfigBody *ast.BlockStmt

	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		nonTestCount++
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}

		// Record FuncDecl.Name pointers so declaration sites are not counted as
		// references while every expression/call/value reference is counted.
		declNames := make(map[*ast.Ident]bool)
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			declNames[fn.Name] = true
			if fn.Recv == nil && fn.Name.Name == "CompileConfig" && path == "compiler.go" {
				compileConfigBody = fn.Body
			}
			if fn.Recv == nil && markerFreeFuncs[fn.Name.Name] {
				seenMarkerFree[fn.Name.Name] = true
				checkNoDPMarkerSmuggling17301(t, fset, path, fn)
			}
		}

		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if forbidden[id.Name] {
				pos := fset.Position(id.Pos())
				t.Errorf("%s:%d references forbidden dual-pass symbol %q (#17301)", path, pos.Line, id.Name)
			}
			if !declNames[id] {
				if _, tracked := refCounts[id.Name]; tracked {
					refCounts[id.Name]++
				}
			}
			return true
		})
	}

	if nonTestCount == 0 {
		t.Fatal("scanned 0 non-test Go files — AST guard is blind")
	}
	for _, name := range singleRefSymbols {
		if refCounts[name] != 1 {
			t.Errorf("non-test identifier references to %s = %d, want exactly 1 (#17301 single-pass invariant)",
				name, refCounts[name])
		}
	}
	for name := range markerFreeFuncs {
		if !seenMarkerFree[name] {
			t.Errorf("marker-free AST guard did not find function %s — guard is blind", name)
		}
	}

	if compileConfigBody == nil {
		t.Fatal("CompileConfig not found in compiler.go")
	}

	// Verify CompileConfig phase order, discardingDataPlane{} arg 0, and
	// beforeMutation[0](result) argument identity.
	wantOrder := []string{
		"compileTablePhasesBeforeMutation",
		"beforeMutation",
		"resetLinkCaches",
		"compileZones",
		"compileFirewallFilters",
		"compileFlowConfig",
		"compilePortMirroring",
		"commit",
	}
	wanted := make(map[string]bool, len(wantOrder))
	for _, w := range wantOrder {
		wanted[w] = true
	}
	var gotOrder []string
	checkedDiscardingArg := false
	checkedBeforeMutationArg := false
	ast.Inspect(compileConfigBody, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if wanted[fn.Name] {
				gotOrder = append(gotOrder, fn.Name)
			}
			if fn.Name == "compileTablePhasesBeforeMutation" {
				if len(call.Args) < 1 {
					t.Error("compileTablePhasesBeforeMutation call has no arguments")
				} else {
					lit, isLit := call.Args[0].(*ast.CompositeLit)
					litType, isIdent := func() (*ast.Ident, bool) {
						if !isLit {
							return nil, false
						}
						id, ok := lit.Type.(*ast.Ident)
						return id, ok
					}()
					if !isLit || !isIdent || litType.Name != "discardingDataPlane" || len(lit.Elts) != 0 {
						t.Errorf("compileTablePhasesBeforeMutation arg 0 must be discardingDataPlane{} (#6894 r3 F4), got %T",
							call.Args[0])
					}
					checkedDiscardingArg = true
				}
			}
		case *ast.SelectorExpr:
			if wanted[fn.Sel.Name] {
				gotOrder = append(gotOrder, fn.Sel.Name)
			}
		case *ast.IndexExpr:
			if id, ok := fn.X.(*ast.Ident); ok && wanted[id.Name] {
				gotOrder = append(gotOrder, id.Name)
				if id.Name == "beforeMutation" {
					if len(call.Args) != 1 {
						t.Errorf("beforeMutation call has %d args, want 1 (result)", len(call.Args))
					} else if argID, ok := call.Args[0].(*ast.Ident); !ok || argID.Name != "result" {
						t.Errorf("beforeMutation arg 0 must be CompileConfig's returned `result`, got %T", call.Args[0])
					}
					checkedBeforeMutationArg = true
				}
			}
		}
		return true
	})
	if !checkedDiscardingArg {
		t.Error("CompileConfig did not inspect compileTablePhasesBeforeMutation arg 0")
	}
	if !checkedBeforeMutationArg {
		t.Error("CompileConfig did not inspect beforeMutation[0](result) call")
	}
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("CompileConfig phase sequence = %v, want %v", gotOrder, wantOrder)
	}
}

func checkNoDPMarkerSmuggling17301(t *testing.T, fset *token.FileSet, path string, fn *ast.FuncDecl) {
	t.Helper()
	if fn.Body == nil {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.TypeAssertExpr:
			if id, ok := x.X.(*ast.Ident); ok && id.Name == "dp" {
				pos := fset.Position(x.Pos())
				t.Errorf("%s:%d in %s type-asserts dp (forbidden pass-marker smuggling, #17301)",
					path, pos.Line, fn.Name.Name)
			}
		case *ast.Ident:
			if x.Name == "discardingDataPlane" {
				pos := fset.Position(x.Pos())
				t.Errorf("%s:%d in %s references discardingDataPlane (forbidden pass-marker smuggling, #17301)",
					path, pos.Line, fn.Name.Name)
			}
		}
		return true
	})
}
