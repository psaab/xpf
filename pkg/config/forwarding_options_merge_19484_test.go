package config

import (
	"reflect"
	"strings"
	"testing"
)

// #19484 (#15650 residual): repeated forwarding-options roots and repeated
// sibling dhcp-relay / dhcp-relay dhcpv6 / sampling / input / output / family
// blocks must merge deterministically rather than overwriting or silently
// dropping earlier relay groups, v6 relays, sampling InputRate, or family
// outputs.

func strictCompile19484(t *testing.T, text string) *Config {
	t.Helper()
	tree := parseHierText(t, text)
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate: %v", err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig strict: %v", err)
	}
	return cfg
}

func TestForwardingOptionsDHCPRelayV4RootsAndSiblingsMerge19484(t *testing.T) {
	// Two sibling dhcp-relay blocks in root 1 plus a second forwarding-options
	// root adding a third group, extending group g1's interfaces/overrides,
	// and overriding a scalar override leaf.
	split := `forwarding-options {
    dhcp-relay {
        server-group sg1 { 10.0.0.1; }
        group g1 {
            active-server-group sg1;
            interface ge-0/0/0.0;
            overrides {
                always-broadcast;
                maximum-hop-count 6;
            }
        }
    }
    dhcp-relay {
        server-group sg2 { 10.0.0.2; }
        group g2 {
            active-server-group sg2;
            interface ge-0/0/1.0;
        }
    }
}
forwarding-options {
    dhcp-relay {
        server-group sg1 { 10.0.0.11; }
        group g1 {
            interface ge-0/0/2.0;
            overrides {
                trust-option-82;
                maximum-hop-count 8;
                maximum-packet-rate 250;
            }
        }
        group g3 {
            active-server-group sg2;
            interface ge-0/0/3.0;
        }
    }
}`
	merged := `forwarding-options {
    dhcp-relay {
        server-group sg1 { 10.0.0.1; 10.0.0.11; }
        server-group sg2 { 10.0.0.2; }
        group g1 {
            active-server-group sg1;
            interface ge-0/0/0.0;
            interface ge-0/0/2.0;
            overrides {
                always-broadcast;
                trust-option-82;
                maximum-hop-count 8;
                maximum-packet-rate 250;
            }
        }
        group g2 {
            active-server-group sg2;
            interface ge-0/0/1.0;
        }
        group g3 {
            active-server-group sg2;
            interface ge-0/0/3.0;
        }
    }
}`
	got := strictCompile19484(t, split)
	want := strictCompile19484(t, merged)
	if !reflect.DeepEqual(got.ForwardingOptions.DHCPRelay, want.ForwardingOptions.DHCPRelay) {
		t.Fatalf("merged v4 DHCPRelay mismatch:\ngot:  %+v\nwant: %+v",
			got.ForwardingOptions.DHCPRelay, want.ForwardingOptions.DHCPRelay)
	}
	r := got.ForwardingOptions.DHCPRelay
	if len(r.Groups) != 3 {
		t.Fatalf("v4 groups=%d want 3: %+v", len(r.Groups), r.Groups)
	}
	g1 := r.Groups["g1"]
	if g1 == nil || !g1.AlwaysBroadcast || !g1.TrustOption82 ||
		g1.MaximumHopCount != 8 || g1.MaximumPacketRate != 250 ||
		!reflect.DeepEqual(g1.Interfaces, []string{"ge-0/0/0.0", "ge-0/0/2.0"}) {
		t.Fatalf("g1=%+v want merged interfaces+overrides", g1)
	}
	if sg1 := r.ServerGroups["sg1"]; sg1 == nil || !reflect.DeepEqual(sg1.Servers, []string{"10.0.0.1", "10.0.0.11"}) {
		t.Fatalf("sg1=%+v want [10.0.0.1 10.0.0.11]", sg1)
	}
}

func TestForwardingOptionsDHCPRelayV4SplitDefaultAcrossRoots19484(t *testing.T) {
	// Root 1 references relay-level default sg1 (server-group not yet defined)
	// and declares inheriting group g1; root 2 overrides relay-level default
	// to sg2 and defines sg2. Validation and inheritance must run after merge.
	text := `forwarding-options {
    dhcp-relay {
        active-server-group sg1;
        group g1 { interface ge-0/0/0.0; }
    }
}
forwarding-options {
    dhcp-relay {
        active-server-group sg2;
        server-group sg2 { 10.0.0.2; }
    }
}`
	cfg := strictCompile19484(t, text)
	r := cfg.ForwardingOptions.DHCPRelay
	if r == nil || r.ActiveServerGroup != "sg2" {
		t.Fatalf("relay=%+v want ActiveServerGroup=sg2", r)
	}
	if g1 := r.Groups["g1"]; g1 == nil || g1.ActiveServerGroup != "sg2" {
		t.Fatalf("g1=%+v want inherited sg2", g1)
	}
}

func TestForwardingOptionsDHCPRelayV4AndV6PreservedAcrossRoots19484(t *testing.T) {
	// Root 1 configures DHCPv6 only; root 2 configures DHCPv4 only; root 3
	// adds another DHCPv6 group and server-group; root 4 adds another DHCPv4
	// group. Neither family may wipe the other.
	text := `forwarding-options {
    dhcp-relay dhcpv6 {
        active-server-group sg6a;
        relay-agent-interface-id family-iid;
        server-group sg6a { 2001:db8::1; }
        group g6a { interface ge-0/0/0.0; }
    }
}
forwarding-options {
    dhcp-relay {
        server-group sg4a { 10.0.0.1; }
        group g4a { active-server-group sg4a; interface ge-0/0/1.0; }
    }
}
forwarding-options {
    dhcp-relay {
        dhcpv6 {
            server-group sg6b { 2001:db8::2; }
            group g6b {
                active-server-group sg6b;
                interface ge-0/0/2.0;
                relay-agent-interface-id group-iid;
            }
            group g6a { interface ge-0/0/3.0; }
        }
    }
}
forwarding-options {
    dhcp-relay {
        server-group sg4b { 10.0.0.2; }
        group g4b { active-server-group sg4b; interface ge-0/0/4.0; }
    }
}`
	cfg := strictCompile19484(t, text)
	r := cfg.ForwardingOptions.DHCPRelay
	if r == nil || r.V6 == nil {
		t.Fatalf("expected both v4 and v6 relay configs, got %+v", r)
	}
	if len(r.ServerGroups) != 2 || len(r.Groups) != 2 {
		t.Fatalf("v4 server-groups=%d groups=%d want 2/2: %+v", len(r.ServerGroups), len(r.Groups), r)
	}
	if r.Groups["g4a"] == nil || r.Groups["g4b"] == nil {
		t.Fatalf("v4 groups missing: %+v", r.Groups)
	}
	v6 := r.V6
	if v6.ActiveServerGroup != "sg6a" || v6.InterfaceIDOverride != "family-iid" {
		t.Fatalf("v6 scalars = active=%q iid=%q want sg6a/family-iid", v6.ActiveServerGroup, v6.InterfaceIDOverride)
	}
	if len(v6.ServerGroups) != 2 || len(v6.Groups) != 2 {
		t.Fatalf("v6 server-groups=%d groups=%d want 2/2: %+v", len(v6.ServerGroups), len(v6.Groups), v6)
	}
	if g6a := v6.Groups["g6a"]; g6a == nil || !reflect.DeepEqual(g6a.Interfaces, []string{"ge-0/0/0.0", "ge-0/0/3.0"}) {
		t.Fatalf("g6a=%+v want [ge-0/0/0.0 ge-0/0/3.0]", g6a)
	}
	if g6b := v6.Groups["g6b"]; g6b == nil || g6b.ActiveServerGroup != "sg6b" || g6b.InterfaceIDOverride != "group-iid" {
		t.Fatalf("g6b=%+v want active=sg6b iid=group-iid", g6b)
	}
}

func TestForwardingOptionsDHCPRelaySiblingV6BeforeV4InOneRoot19484(t *testing.T) {
	// Braced `dhcp-relay { dhcpv6 { ... } }` BEFORE a sibling v4 `dhcp-relay`
	// inside the same forwarding-options block previously made
	// dhcpRelayV4Node9411 return the first dhcp-relay (containing only dhcpv6)
	// and silently drop the second v4 dhcp-relay block.
	text := `forwarding-options {
    dhcp-relay {
        dhcpv6 {
            server-group sg6 { 2001:db8::5; }
            group g6 { active-server-group sg6; interface ge-0/0/1.0; }
        }
    }
    dhcp-relay {
        server-group sg4 { 10.0.0.5; }
        group g4 { active-server-group sg4; interface ge-0/0/0.0; }
    }
    dhcp-relay dhcpv6 {
        server-group sg6b { 2001:db8::6; }
        group g6b { active-server-group sg6b; interface ge-0/0/2.0; }
    }
}`
	cfg := strictCompile19484(t, text)
	r := cfg.ForwardingOptions.DHCPRelay
	if r == nil || r.V6 == nil {
		t.Fatalf("expected v4+v6 relay, got %+v", r)
	}
	if r.Groups["g4"] == nil || r.ServerGroups["sg4"] == nil {
		t.Fatalf("v4 relay dropped behind braced dhcpv6 sibling: %+v", r)
	}
	if len(r.V6.Groups) != 2 || r.V6.Groups["g6"] == nil || r.V6.Groups["g6b"] == nil {
		t.Fatalf("v6 sibling blocks did not merge: %+v", r.V6.Groups)
	}
}

func TestForwardingOptionsDHCPRelayV6SplitAcrossRootsAndLenientDrop19484(t *testing.T) {
	// Root 1 has only v6 server-group (zero groups yet), root 2 supplies the
	// group. Strict validation must wait until after merge.
	splitV6 := `forwarding-options {
    dhcp-relay dhcpv6 {
        relay-agent-interface-id old-iid;
        server-group sg6 { 2001:db8::5; }
    }
}
forwarding-options {
    dhcp-relay dhcpv6 {
        relay-agent-interface-id;
        group g6 { active-server-group sg6; interface ge-0/0/0.0; }
    }
}`
	cfg := strictCompile19484(t, splitV6)
	v6 := cfg.ForwardingOptions.DHCPRelay.V6
	if v6 == nil || v6.Groups["g6"] == nil || v6.ServerGroups["sg6"] == nil {
		t.Fatalf("split v6 relay failed to merge: %+v", cfg.ForwardingOptions.DHCPRelay)
	}
	if v6.InterfaceIDOverride != "" {
		t.Fatalf("later bare relay-agent-interface-id must clear family override, got %q", v6.InterfaceIDOverride)
	}

	// On lenient load, an invalid v6 relay in root 2 warns and drops V6 while
	// preserving a valid v4 relay from root 1.
	mixedLenient := `forwarding-options {
    dhcp-relay {
        server-group sg4 { 10.0.0.5; }
        group g4 { active-server-group sg4; interface ge-0/0/0.0; }
    }
}
forwarding-options {
    dhcp-relay {
        dhcpv6 {
            server-group sg6 { 2001:db8::5; }
        }
    }
}`
	// Strict compile must reject the incomplete v6 half (#9553).
	if _, err := CompileConfig(parseHierText(t, mixedLenient)); err == nil || !strings.Contains(err.Error(), "#9553") {
		t.Fatalf("strict compile must reject invalid v6 in mixed config (#9553), got: %v", err)
	}
	lcfg, err := CompileConfigLenient(parseHierText(t, mixedLenient))
	if err != nil {
		t.Fatalf("lenient mixed v4 + invalid v6 failed: %v", err)
	}
	if lcfg.ForwardingOptions.DHCPRelay == nil || lcfg.ForwardingOptions.DHCPRelay.Groups["g4"] == nil {
		t.Fatalf("lenient invalid v6 wiped valid v4 relay: %+v", lcfg.ForwardingOptions.DHCPRelay)
	}
	if lcfg.ForwardingOptions.DHCPRelay.V6 != nil {
		t.Fatalf("invalid v6 must remain nil on lenient load, got %+v", lcfg.ForwardingOptions.DHCPRelay.V6)
	}
	found9553 := false
	for _, w := range lcfg.Warnings {
		if strings.Contains(w, "#9553") {
			found9553 = true
			break
		}
	}
	if !found9553 {
		t.Fatalf("expected #9553 warning on lenient invalid v6, warnings=%v", lcfg.Warnings)
	}

	// Tolerant invalid v6-only config must not leave an empty non-nil
	// DHCPRelay shell (show surfaces check DHCPRelay == nil).
	v6OnlyInvalid := `forwarding-options {
    dhcp-relay dhcpv6 {
        server-group sg6 { 2001:db8::5; }
    }
}`
	lcfgOnly, err := CompileConfigLenient(parseHierText(t, v6OnlyInvalid))
	if err != nil {
		t.Fatalf("lenient invalid v6-only failed: %v", err)
	}
	if lcfgOnly.ForwardingOptions.DHCPRelay != nil {
		t.Fatalf("lenient invalid v6-only left non-nil DHCPRelay shell: %+v", lcfgOnly.ForwardingOptions.DHCPRelay)
	}
	foundOnly9553 := false
	for _, w := range lcfgOnly.Warnings {
		if strings.Contains(w, "#9553") {
			foundOnly9553 = true
			break
		}
	}
	if !foundOnly9553 {
		t.Fatalf("expected #9553 warning on lenient invalid v6-only, warnings=%v", lcfgOnly.Warnings)
	}

	// Mirror: split-root invalid v4 + valid v6 must reject #11693 strictly
	// and warn #11693 leniently while preserving valid V6.
	invalidV4ValidV6 := `forwarding-options {
    dhcp-relay {
        group g4 { active-server-group missing; interface ge-0/0/0.0; }
    }
}
forwarding-options {
    dhcp-relay dhcpv6 {
        server-group sg6 { 2001:db8::5; }
        group g6 { active-server-group sg6; interface ge-0/0/1.0; }
    }
}`
	if _, err := CompileConfig(parseHierText(t, invalidV4ValidV6)); err == nil || !strings.Contains(err.Error(), "#11693") {
		t.Fatalf("strict compile must reject invalid v4 in mixed config (#11693), got: %v", err)
	}
	lcfgMix2, err := CompileConfigLenient(parseHierText(t, invalidV4ValidV6))
	if err != nil {
		t.Fatalf("lenient invalid v4 + valid v6 failed: %v", err)
	}
	if lcfgMix2.ForwardingOptions.DHCPRelay == nil || lcfgMix2.ForwardingOptions.DHCPRelay.V6 == nil ||
		lcfgMix2.ForwardingOptions.DHCPRelay.V6.Groups["g6"] == nil {
		t.Fatalf("lenient invalid v4 lost valid v6 relay: %+v", lcfgMix2.ForwardingOptions.DHCPRelay)
	}
	found11693 := false
	for _, w := range lcfgMix2.Warnings {
		if strings.Contains(w, "#11693") {
			found11693 = true
			break
		}
	}
	if !found11693 {
		t.Fatalf("expected #11693 warning on lenient invalid v4, warnings=%v", lcfgMix2.Warnings)
	}
}

func TestForwardingOptionsDHCPRelayOverlappingServersAndInterfacesDedup19484(t *testing.T) {
	// Overlapping server IPs and interfaces across repeated blocks/roots must
	// deduplicate in author order for both v4 and v6 so merged configs never
	// double-transmit relayed UDP packets or duplicate show/warning rows.
	text := `forwarding-options {
    dhcp-relay {
        server-group sg4 { 10.0.0.1; 10.0.0.2; }
        group g4 { active-server-group sg4; interface ge-0/0/0.0; interface ge-0/0/1.0; }
        dhcpv6 {
            server-group sg6 { 2001:db8::1; 2001:db8::2; }
            group g6 { active-server-group sg6; interface ge-0/0/2.0; }
        }
    }
}
forwarding-options {
    dhcp-relay {
        server-group sg4 { 10.0.0.2; 10.0.0.3; 10.0.0.1; }
        group g4 { interface ge-0/0/1.0; interface ge-0/0/3.0; interface ge-0/0/0.0; }
    }
    dhcp-relay dhcpv6 {
        server-group sg6 { 2001:db8::1; 2001:db8::3; }
        group g6 { interface ge-0/0/2.0; interface ge-0/0/4.0; }
    }
}`
	cfg := strictCompile19484(t, text)
	r := cfg.ForwardingOptions.DHCPRelay
	if r == nil || r.V6 == nil {
		t.Fatalf("expected both v4 and v6 relays, got %+v", r)
	}
	if got := r.ServerGroups["sg4"].Servers; !reflect.DeepEqual(got, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}) {
		t.Fatalf("v4 sg4.Servers = %v, want deduped [10.0.0.1 10.0.0.2 10.0.0.3]", got)
	}
	if got := r.Groups["g4"].Interfaces; !reflect.DeepEqual(got, []string{"ge-0/0/0.0", "ge-0/0/1.0", "ge-0/0/3.0"}) {
		t.Fatalf("v4 g4.Interfaces = %v, want deduped [ge-0/0/0.0 ge-0/0/1.0 ge-0/0/3.0]", got)
	}
	if got := r.V6.ServerGroups["sg6"].Servers; !reflect.DeepEqual(got, []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"}) {
		t.Fatalf("v6 sg6.Servers = %v, want deduped [2001:db8::1 2001:db8::2 2001:db8::3]", got)
	}
	if got := r.V6.Groups["g6"].Interfaces; !reflect.DeepEqual(got, []string{"ge-0/0/2.0", "ge-0/0/4.0"}) {
		t.Fatalf("v6 g6.Interfaces = %v, want deduped [ge-0/0/2.0 ge-0/0/4.0]", got)
	}
}

func TestForwardingOptionsSamplingRootsSiblingsInputOutputMerge19484(t *testing.T) {
	// Exercises:
	// - repeated forwarding-options roots
	// - repeated sibling sampling blocks in one root
	// - repeated input blocks (empty first + explicit second, and rate override)
	// - repeated output blocks + flow-server merge by address + second flow-server
	// - family inet + family inet6 split across blocks
	// - cross-root output source-address inheritance onto inline-jflow
	split := `services {
    flow-monitoring {
        version9 { template v9t { flow-active-timeout 60; } }
        version-ipfix { template ipfixt { flow-active-timeout 60; } }
    }
}
forwarding-options {
    sampling {
        instance i1 {
            input { }
            input { rate 100; }
            family inet {
                output { source-address 10.0.0.1; }
                output { flow-server 192.0.2.10 { port 2055; } }
            }
        }
    }
    sampling {
        instance i1 {
            family inet {
                output {
                    inline-jflow;
                    flow-server 192.0.2.10 { version9 { template { v9t; } } }
                    flow-server 192.0.2.20 {
                        port 4739;
                        source-address 10.0.0.9;
                        version-ipfix { template { ipfixt; } }
                    }
                }
            }
        }
    }
}
forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output { source-address 10.0.0.2; }
            }
            family inet6 {
                output {
                    source-address 2001:db8::1;
                    inline-jflow;
                    flow-server 2001:db8::10 {
                        port 4739;
                        version-ipfix { template { ipfixt; } }
                    }
                }
            }
        }
    }
}`
	merged := `services {
    flow-monitoring {
        version9 { template v9t { flow-active-timeout 60; } }
        version-ipfix { template ipfixt { flow-active-timeout 60; } }
    }
}
forwarding-options {
    sampling {
        instance i1 {
            input { rate 100; }
            family inet {
                output {
                    source-address 10.0.0.2;
                    inline-jflow;
                    flow-server 192.0.2.10 {
                        port 2055;
                        version9 { template { v9t; } }
                    }
                    flow-server 192.0.2.20 {
                        port 4739;
                        source-address 10.0.0.9;
                        version-ipfix { template { ipfixt; } }
                    }
                }
            }
            family inet6 {
                output {
                    source-address 2001:db8::1;
                    inline-jflow;
                    flow-server 2001:db8::10 {
                        port 4739;
                        version-ipfix { template { ipfixt; } }
                    }
                }
            }
        }
    }
}`
	got := strictCompile19484(t, split)
	want := strictCompile19484(t, merged)
	if !reflect.DeepEqual(got.ForwardingOptions.Sampling, want.ForwardingOptions.Sampling) {
		t.Fatalf("merged Sampling mismatch:\ngot:  %+v\nwant: %+v",
			got.ForwardingOptions.Sampling, want.ForwardingOptions.Sampling)
	}
	inst := got.ForwardingOptions.Sampling.Instances["i1"]
	if inst == nil || inst.InputRate != 100 {
		t.Fatalf("i1=%+v want InputRate=100 (must not drop to 0 = export-all)", inst)
	}
	if inst.FamilyInet == nil || inst.FamilyInet.SourceAddress != "10.0.0.2" ||
		!inst.FamilyInet.InlineJflow || inst.FamilyInet.InlineJflowSourceAddress != "10.0.0.2" {
		t.Fatalf("i1.FamilyInet=%+v want SourceAddress=InlineJflowSourceAddress=10.0.0.2", inst.FamilyInet)
	}
	if len(inst.FamilyInet.FlowServers) != 2 {
		t.Fatalf("i1.FamilyInet.FlowServers=%+v want 2 collectors", inst.FamilyInet.FlowServers)
	}
	if fs0 := inst.FamilyInet.FlowServers[0]; fs0.Address != "192.0.2.10" || fs0.Port != 2055 ||
		fs0.Version != FlowServerVersion9 || fs0.Version9Template != "v9t" {
		t.Fatalf("flow-server[0]=%+v want 192.0.2.10:2055 version9/v9t", fs0)
	}
	if fs1 := inst.FamilyInet.FlowServers[1]; fs1.Address != "192.0.2.20" || fs1.Port != 4739 ||
		fs1.SourceAddress != "10.0.0.9" || fs1.Version != FlowServerVersionIPFIX || fs1.VersionIPFIXTemplate != "ipfixt" {
		t.Fatalf("flow-server[1]=%+v want 192.0.2.20:4739 ipfix/ipfixt", fs1)
	}
	if inst.FamilyInet6 == nil || len(inst.FamilyInet6.FlowServers) != 1 ||
		inst.FamilyInet6.InlineJflowSourceAddress != "2001:db8::1" {
		t.Fatalf("i1.FamilyInet6=%+v want 1 collector + inline source 2001:db8::1", inst.FamilyInet6)
	}
}

func TestForwardingOptionsSamplingNegativeRatePreservedAcrossSplit19484(t *testing.T) {
	// A negative rate in an earlier root must NOT be erased to 0 by a later
	// root adding family output — validateSamplingInputRateStrict must still
	// reject it.
	text := `forwarding-options {
    sampling {
        instance i1 { input { rate -5; } }
    }
}
forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output { flow-server 192.0.2.10 { port 2055; } }
            }
        }
    }
}`
	_, err := CompileConfig(parseHierText(t, text))
	if err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("expected negative sampling rate rejection across split roots, got: %v", err)
	}
}

func TestForwardingOptionsFamilyInet6ModeAndSleepAcrossRoots19484(t *testing.T) {
	text := `forwarding-options {
    allow-dataplane-sleep;
    family inet6 {
        mode packet-based;
        mode flow-based;
    }
}
forwarding-options {
    family inet6 { }
}`
	cfg := strictCompile19484(t, text)
	if !cfg.ForwardingOptions.AllowDataplaneSleep {
		t.Fatal("AllowDataplaneSleep lost across repeated forwarding-options roots")
	}
	if cfg.ForwardingOptions.FamilyInet6Mode != "flow-based" {
		t.Fatalf("FamilyInet6Mode=%q want flow-based", cfg.ForwardingOptions.FamilyInet6Mode)
	}
}

func TestForwardingOptionsSamplingCrossRootInlineJflowSourceAndVersionSwitch19484(t *testing.T) {
	// 1. Root 1 sets source-address 10.0.0.1 + inline-jflow; root 2 overrides
	// output source-address to 10.0.0.2. Deferred finalization must resolve
	// InlineJflowSourceAddress to 10.0.0.2 (not stale 10.0.0.1).
	overrideSrc := `forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output {
                    source-address 10.0.0.1;
                    inline-jflow;
                }
            }
        }
    }
}
forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output {
                    source-address 10.0.0.2;
                }
            }
        }
    }
}`
	cfg1 := strictCompile19484(t, overrideSrc)
	fam1 := cfg1.ForwardingOptions.Sampling.Instances["i1"].FamilyInet
	if fam1 == nil || fam1.SourceAddress != "10.0.0.2" || fam1.InlineJflowSourceAddress != "10.0.0.2" {
		t.Fatalf("override cross-root inline-jflow source = %+v, want SourceAddress=InlineJflowSourceAddress=10.0.0.2", fam1)
	}

	// 2. Root 1 sets source-address 10.0.0.1 only; root 2 enables inline-jflow
	// only. Deferred finalization must still inherit 10.0.0.1 onto inline-jflow.
	splitSrc := `forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output { source-address 10.0.0.1; }
            }
        }
    }
}
forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output { inline-jflow; }
            }
        }
    }
}`
	cfg2 := strictCompile19484(t, splitSrc)
	fam2 := cfg2.ForwardingOptions.Sampling.Instances["i1"].FamilyInet
	if fam2 == nil || !fam2.InlineJflow || fam2.SourceAddress != "10.0.0.1" || fam2.InlineJflowSourceAddress != "10.0.0.1" {
		t.Fatalf("split cross-root inline-jflow source = %+v, want 10.0.0.1", fam2)
	}

	// 3. Per-collector flow-server source-address in root 1 is preserved when
	// root 2 overrides the output-level default source-address.
	perCollectorPreserved := `forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output {
                    source-address 10.0.0.1;
                    inline-jflow;
                    flow-server 192.0.2.30 { port 2055; source-address 10.0.0.9; }
                }
            }
        }
    }
}
forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output { source-address 10.0.0.2; }
            }
        }
    }
}`
	cfg3 := strictCompile19484(t, perCollectorPreserved)
	fam3 := cfg3.ForwardingOptions.Sampling.Instances["i1"].FamilyInet
	if fam3 == nil || fam3.SourceAddress != "10.0.0.2" || fam3.InlineJflowSourceAddress != "10.0.0.2" ||
		len(fam3.FlowServers) != 1 || fam3.FlowServers[0].SourceAddress != "10.0.0.9" {
		t.Fatalf("per-collector source across root override = %+v, want family/inline=10.0.0.2 collector=10.0.0.9", fam3)
	}

	// 4. Merged flow-server switching from version9 -> version-ipfix must
	// clear the stale Version9Template (and vice versa).
	versionSwitch := `services {
    flow-monitoring {
        version9 { template v9t { flow-active-timeout 60; } }
        version-ipfix { template ipfixt { flow-active-timeout 60; } }
    }
}
forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output {
                    flow-server 192.0.2.10 { port 2055; version9 { template { v9t; } } }
                    flow-server 192.0.2.20 { port 4739; version-ipfix { template { ipfixt; } } }
                }
            }
        }
    }
}
forwarding-options {
    sampling {
        instance i1 {
            family inet {
                output {
                    flow-server 192.0.2.10 { version-ipfix { template { ipfixt; } } }
                    flow-server 192.0.2.20 { version9 { template { v9t; } } }
                }
            }
        }
    }
}`
	cfg4 := strictCompile19484(t, versionSwitch)
	servers := cfg4.ForwardingOptions.Sampling.Instances["i1"].FamilyInet.FlowServers
	if len(servers) != 2 {
		t.Fatalf("expected 2 merged flow-servers, got %+v", servers)
	}
	if servers[0].Version != FlowServerVersionIPFIX || servers[0].VersionIPFIXTemplate != "ipfixt" || servers[0].Version9Template != "" {
		t.Fatalf("flow-server[0] version9->ipfix switch kept stale template: %+v", servers[0])
	}
	if servers[1].Version != FlowServerVersion9 || servers[1].Version9Template != "v9t" || servers[1].VersionIPFIXTemplate != "" {
		t.Fatalf("flow-server[1] ipfix->version9 switch kept stale template: %+v", servers[1])
	}
}

func TestForwardingOptionsApplyGroupsAndInactiveMerge19484(t *testing.T) {
	// apply-groups injects a forwarding-options root (v4 relay + sampling
	// input rate); main config contributes v6 relay + sampling output, while
	// an inactive forwarding-options root must be ignored completely.
	text := `groups {
    base-fo {
        forwarding-options {
            dhcp-relay {
                server-group sg4 { 10.0.0.1; }
                group g4 { active-server-group sg4; interface ge-0/0/0.0; }
            }
            sampling {
                instance i1 { input { rate 250; } }
            }
        }
    }
}
apply-groups base-fo;
forwarding-options {
    dhcp-relay dhcpv6 {
        server-group sg6 { 2001:db8::5; }
        group g6 { active-server-group sg6; interface ge-0/0/1.0; }
    }
    sampling {
        instance i1 {
            family inet {
                output { flow-server 192.0.2.10 { port 2055; } }
            }
        }
    }
}
inactive: forwarding-options {
    dhcp-relay {
        group g4 { active-server-group bogus; interface ge-0/0/9.0; }
    }
    sampling {
        instance i1 { input { rate 999; } }
    }
}`
	cfg := strictCompile19484(t, text)
	r := cfg.ForwardingOptions.DHCPRelay
	if r == nil || r.Groups["g4"] == nil || r.V6 == nil || r.V6.Groups["g6"] == nil {
		t.Fatalf("apply-groups + main forwarding-options relay merge failed: %+v", r)
	}
	if got := r.Groups["g4"].Interfaces; !reflect.DeepEqual(got, []string{"ge-0/0/0.0"}) {
		t.Fatalf("inactive root leaked into g4.Interfaces: %v", got)
	}
	inst := cfg.ForwardingOptions.Sampling.Instances["i1"]
	if inst == nil || inst.InputRate != 250 || inst.FamilyInet == nil || len(inst.FamilyInet.FlowServers) != 1 {
		t.Fatalf("apply-groups + main sampling merge wrong (or inactive leaked): %+v", inst)
	}
}
