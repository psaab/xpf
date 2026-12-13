package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestStaticWCMPWeights19587(t *testing.T) {
	src := `
routing-options {
    static {
        route 10.20.0.0/16 {
            next-hop 192.0.2.1 weight 3;
            next-hop 192.0.2.2 weight 1;
        }
        route 10.30.0.0/16 {
            qualified-next-hop 192.0.2.10 {
                preference 10;
                weight 5;
            }
            qualified-next-hop 192.0.2.11 {
                preference 10;
                weight 2;
            }
        }
    }
}
`
	tree, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	if len(cfg.RoutingOptions.StaticRoutes) != 2 {
		t.Fatalf("got %d static routes, want 2", len(cfg.RoutingOptions.StaticRoutes))
	}
	r0 := cfg.RoutingOptions.StaticRoutes[0]
	if len(r0.NextHops) != 2 || r0.NextHops[0].Weight != 3 || r0.NextHops[1].Weight != 1 {
		t.Fatalf("route 0 next-hops = %+v, want weights 3 and 1", r0.NextHops)
	}
	r1 := cfg.RoutingOptions.StaticRoutes[1]
	if len(r1.NextHops) != 2 || r1.NextHops[0].Weight != 5 || r1.NextHops[1].Weight != 2 {
		t.Fatalf("route 1 next-hops = %+v, want weights 5 and 2", r1.NextHops)
	}

	// Flat set syntax with out-of-range weight must fail strict commit.
	bad := &ConfigTree{}
	if err := bad.SetPath([]string{"routing-options", "static", "route", "10.99.0.0/24", "next-hop", "192.0.2.1", "weight", "256"}); err != nil {
		t.Fatalf("SetPath: %v", err)
	}
	if _, err := CompileConfig(bad); err == nil {
		t.Fatalf("expected weight 256 to be rejected by strict commit")
	}
}

func TestPerInstanceNextTableOver100PairsAndCycleDetection19587(t *testing.T) {
	// 120 VRF pairs (240 routing instances, 240 bidirectional disjoint next-table leaks)
	// must commit cleanly with zero errors — lifting the legacy 100-pair cap.
	var b strings.Builder
	b.WriteString("interfaces {\n")
	b.WriteString("    ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } }\n")
	b.WriteString("}\nrouting-instances {\n")
	const pairs = 120
	for i := 0; i < pairs; i++ {
		a := fmt.Sprintf("vrf-a-%d", i)
		c := fmt.Sprintf("vrf-b-%d", i)
		fmt.Fprintf(&b, `
    %s {
        instance-type virtual-router;
        routing-options {
            static {
                route 10.%d.2.0/24 next-table %s.inet.0;
            }
        }
    }
    %s {
        instance-type virtual-router;
        routing-options {
            static {
                route 10.%d.1.0/24 next-table %s.inet.0;
            }
        }
    }
`, a, i, c, c, i, a)
	}
	b.WriteString("}\n")

	tree, errs := NewParser(b.String()).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse 120 VRF pairs: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig 120 VRF pairs failed: %v", err)
	}
	exclusions := StaticRouteExclusions(cfg)
	if len(exclusions) != 0 {
		t.Fatalf("expected 0 excluded per-instance next-table routes, got %d", len(exclusions))
	}

	// Self-loop must be rejected at commit time.
	selfLoop := `
routing-instances {
    vrf-a {
        instance-type virtual-router;
        routing-options {
            static {
                route 10.1.0.0/24 next-table vrf-a.inet.0;
            }
        }
    }
}
`
	tSelf, errs := NewParser(selfLoop).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse self-loop: %v", errs)
	}
	if _, err := CompileConfig(tSelf); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected commit-time cycle error for self-loop, got: %v", err)
	}

	// Overlapping 2-hop cycle (10.0.0.0/8 -> vrf-b, 10.1.0.0/16 -> vrf-a) must fail commit.
	twoHopCycle := `
routing-instances {
    vrf-a {
        instance-type virtual-router;
        routing-options {
            static {
                route 10.0.0.0/8 next-table vrf-b.inet.0;
            }
        }
    }
    vrf-b {
        instance-type virtual-router;
        routing-options {
            static {
                route 10.1.0.0/16 next-table vrf-a.inet.0;
            }
        }
    }
}
`
	tCycle, errs := NewParser(twoHopCycle).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse 2-hop cycle: %v", errs)
	}
	if _, err := CompileConfig(tCycle); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected commit-time cycle error for overlapping 2-hop loop, got: %v", err)
	}
}

func TestStaticARPAndNDConfig19587(t *testing.T) {
	src := `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.1.1/24 {
                    arp 10.0.1.2 {
                        mac 00:11:22:33:44:55;
                    }
                }
            }
            family inet6 {
                address 2001:db8:1::1/64 {
                    neighbor 2001:db8:1::2 {
                        mac 00:11:22:33:44:66;
                    }
                }
            }
        }
    }
}
`
	tree, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse static ARP/ND: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig static ARP/ND: %v", err)
	}
	unit := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]
	if len(unit.StaticNeighbors) != 2 {
		t.Fatalf("got %d static neighbors, want 2: %+v", len(unit.StaticNeighbors), unit.StaticNeighbors)
	}
	if unit.StaticNeighbors[0] != (StaticNeighborEntry{Family: "inet", IP: "10.0.1.2", MAC: "00:11:22:33:44:55"}) {
		t.Fatalf("unexpected v4 static neighbor: %+v", unit.StaticNeighbors[0])
	}
	if unit.StaticNeighbors[1] != (StaticNeighborEntry{Family: "inet6", IP: "2001:db8:1::2", MAC: "00:11:22:33:44:66"}) {
		t.Fatalf("unexpected v6 static neighbor: %+v", unit.StaticNeighbors[1])
	}

	// Broadcast MAC must fail strict validation.
	if err := ValidateStaticNeighborMAC("ff:ff:ff:ff:ff:ff"); err == nil {
		t.Fatalf("expected broadcast MAC to be rejected")
	}
	if err := ValidateStaticNeighborMAC("00:00:00:00:00:00"); err == nil {
		t.Fatalf("expected all-zero MAC to be rejected")
	}
}

func TestGRESequenceNumbersConfig19587(t *testing.T) {
	src := `
interfaces {
    gr-0/0/0 {
        unit 0 {
            tunnel {
                source 192.0.2.1;
                destination 192.0.2.2;
                key 42;
                sequence-numbers;
            }
            family inet {
                address 10.255.0.1/30;
            }
        }
    }
}
`
	tree, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse GRE sequence-numbers: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig GRE sequence-numbers: %v", err)
	}
	tun := cfg.Interfaces.Interfaces["gr-0/0/0"].Units[0].Tunnel
	if tun == nil || !tun.SequenceNumbers || tun.Key != 42 {
		t.Fatalf("unexpected GRE tunnel config: %+v", tun)
	}
}

func TestQinQStackedTagsConfig19587(t *testing.T) {
	src := `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            vlan-tags outer 0x88a8.100 inner 0x8100.200;
            family inet {
                address 10.100.200.1/24;
            }
        }
        unit 101 {
            vlan-id 100;
            inner-vlan-id 201;
            family inet {
                address 10.100.201.1/24;
            }
        }
    }
}
`
	tree, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse QinQ: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig QinQ: %v", err)
	}
	u100 := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[100]
	if u100.VlanID != 100 || u100.InnerVlanID != 200 || u100.OuterTPID != EtherType8021ad {
		t.Fatalf("unit 100 QinQ mismatch: vlan=%d inner=%d tpid=0x%04x", u100.VlanID, u100.InnerVlanID, u100.OuterTPID)
	}
	u101 := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[101]
	if u101.VlanID != 100 || u101.InnerVlanID != 201 || u101.OuterTPID != EtherType8021ad {
		t.Fatalf("unit 101 QinQ mismatch: vlan=%d inner=%d tpid=0x%04x", u101.VlanID, u101.InnerVlanID, u101.OuterTPID)
	}
}

func TestLogicalTunnelPeerUnitConfig19587(t *testing.T) {
	src := `
interfaces {
    lt-0/0/0 {
        unit 1 {
            encapsulation ethernet;
            peer-unit 2;
            family inet {
                address 10.100.0.1/30;
            }
        }
        unit 2 {
            encapsulation ethernet;
            peer-unit 1;
            family inet {
                address 10.100.0.2/30;
            }
        }
    }
}
`
	tree, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse lt-0/0/0 pair: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig lt-0/0/0 pair: %v", err)
	}
	u1 := cfg.Interfaces.Interfaces["lt-0/0/0"].Units[1]
	u2 := cfg.Interfaces.Interfaces["lt-0/0/0"].Units[2]
	if !u1.HasPeerUnit || u1.PeerUnit != 2 || !u2.HasPeerUnit || u2.PeerUnit != 1 {
		t.Fatalf("unexpected lt pair units: u1=%+v u2=%+v", u1, u2)
	}

	// Non-reciprocal peer-unit must fail commit.
	badSrc := `
interfaces {
    lt-0/0/0 {
        unit 1 {
            encapsulation ethernet;
            peer-unit 2;
        }
        unit 2 {
            encapsulation ethernet;
        }
    }
}
`
	badTree, errs := NewParser(badSrc).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse bad lt pair: %v", errs)
	}
	if _, err := CompileConfig(badTree); err == nil {
		t.Fatalf("expected non-reciprocal peer-unit to fail commit")
	}
}
