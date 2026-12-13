package userspace

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

func TestBuildSnapshotParityFeatures19587(t *testing.T) {
	origLinkByName := neighborLinkByNameFn
	origNeighList := neighborListFn
	origRuleList := ruleListFn
	t.Cleanup(func() {
		neighborLinkByNameFn = origLinkByName
		neighborListFn = origNeighList
		ruleListFn = origRuleList
	})
	defer stubLinkSnapshot5619(t, map[string]int{"ge-0-0-0": 11, "ge-0-0-0.102": 12, "gr-0-0-0": 50})()

	fakeLink := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-0", MTU: 1500}}
	neighborLinkByNameFn = func(name string) (netlink.Link, error) {
		if name == "ge-0-0-0" {
			return fakeLink, nil
		}
		return nil, fmt.Errorf("not found: %s", name)
	}
	neighborListFn = func(linkIndex, family int) ([]netlink.Neigh, error) {
		// Dynamic kernel entry with a different MAC must be overridden by static ARP.
		if linkIndex == 11 && family == netlink.FAMILY_V4 {
			mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
			return []netlink.Neigh{{
				LinkIndex:    11,
				IP:           net.ParseIP("10.0.1.2"),
				HardwareAddr: mac,
				State:        netlink.NUD_REACHABLE,
			}}, nil
		}
		return nil, nil
	}
	ruleListFn = func(family int) ([]netlink.Rule, error) { return nil, nil }

	src := `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 0 {
            family inet {
                address 10.0.1.1/24 {
                    arp 10.0.1.2 mac 00:11:22:33:44:55;
                }
            }
            family inet6 {
                address 2001:db8:1::1/64 {
                    neighbor 2001:db8:1::2 mac 00:11:22:33:44:66;
                }
            }
        }
        unit 100 {
            vlan-tags outer 0x88a8.100 inner 0x8100.200;
            family inet {
                address 10.100.200.1/24 {
                    arp 10.100.200.2 mac 00:11:22:33:44:77;
                }
            }
        }
        unit 101 {
            vlan-tags outer 0x88a8.100 inner 0x8100.201;
            family inet {
                address 10.100.201.1/24;
            }
        }
        unit 102 {
            disable;
            vlan-id 102;
            family inet {
                address 10.102.0.1/24 {
                    arp 10.102.0.2 mac 00:11:22:33:44:88;
                }
            }
        }
    }
    gr-0/0/0 {
        unit 0 {
            tunnel {
                source 10.0.1.1;
                destination 10.0.1.2;
                key 7;
                sequence-numbers;
            }
            family inet {
                address 10.255.0.1/30;
            }
        }
    }
    lt-0/0/0 {
        unit 1 {
            encapsulation ethernet;
            peer-unit 2;
            family inet {
                address 10.200.0.1/30;
            }
        }
        unit 2 {
            encapsulation ethernet;
            peer-unit 1;
            family inet {
                address 10.200.0.2/30;
            }
        }
    }
}
routing-options {
    static {
        route 10.50.0.0/16 {
            next-hop 10.0.1.2 weight 3;
            next-hop 10.0.1.3 weight 1;
        }
    }
}
routing-instances {
    vrf-a {
        instance-type virtual-router;
        interface lt-0/0/0.1;
        routing-options {
            static {
                route 10.99.0.0/24 next-table vrf-b.inet.0;
            }
        }
    }
    vrf-b {
        instance-type virtual-router;
        interface lt-0/0/0.2;
        routing-options {
            static {
                route 10.98.0.0/24 next-table vrf-a.inet.0;
            }
        }
    }
}
`
	tree, errs := config.NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse: %v", errs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	// 1. Static ARP/ND permanent snapshots override kernel entries, skip
	// disabled units, and bind QinQ static ARP to the QinQ synthetic ifindex.
	ifaces := buildInterfaceSnapshots(cfg)
	var qinqRow, qinqRow2, ltBaseRow, lt1Row, lt2Row *InterfaceSnapshot
	for i := range ifaces {
		switch ifaces[i].Name {
		case "ge-0/0/0.100":
			qinqRow = &ifaces[i]
		case "ge-0/0/0.101":
			qinqRow2 = &ifaces[i]
		case "lt-0/0/0":
			ltBaseRow = &ifaces[i]
		case "lt-0/0/0.1":
			lt1Row = &ifaces[i]
		case "lt-0/0/0.2":
			lt2Row = &ifaces[i]
		}
	}
	if qinqRow == nil || qinqRow.VLANID != 100 || qinqRow.InnerVLANID != 200 || qinqRow.OuterTPID != 0x88a8 || !qinqRow.LogicalOnly || qinqRow.Ifindex <= 0 {
		t.Fatalf("QinQ InterfaceSnapshot mismatch: %+v", qinqRow)
	}
	if qinqRow2 == nil || !qinqRow2.LogicalOnly || qinqRow2.Ifindex <= 0 || qinqRow2.Ifindex == qinqRow.Ifindex {
		t.Fatalf("second QinQ unit sharing outer S-VLAN must get distinct synthetic ifindex: u100=%+v u101=%+v", qinqRow, qinqRow2)
	}
	if ltBaseRow == nil || lt1Row == nil || lt2Row == nil {
		t.Fatalf("missing lt-* InterfaceSnapshot rows: base=%+v lt1=%+v lt2=%+v", ltBaseRow, lt1Row, lt2Row)
	}
	if lt1Row.Ifindex <= 0 || lt2Row.Ifindex <= 0 || lt1Row.PeerIfindex != lt2Row.Ifindex || lt2Row.PeerIfindex != lt1Row.Ifindex {
		t.Fatalf("lt-* reciprocal PeerIfindex mismatch: lt1=%+v lt2=%+v", lt1Row, lt2Row)
	}
	if lt1Row.PeerInterface != "lt-0/0/0.2" || lt2Row.PeerInterface != "lt-0/0/0.1" {
		t.Fatalf("lt-* PeerInterface mismatch: lt1=%+v lt2=%+v", lt1Row, lt2Row)
	}
	if lt1Row.LinkUp == nil || !*lt1Row.LinkUp || lt2Row.LinkUp == nil || !*lt2Row.LinkUp {
		t.Fatalf("lt-* LinkUp must remain true after snapshotLinkUp loop: lt1=%v lt2=%v", lt1Row.LinkUp, lt2Row.LinkUp)
	}
	if !userspaceSkipsIngressInterface(*lt1Row) || !userspaceSkipsIngressInterface(*ltBaseRow) || userspaceOwnsItsNetdev(*lt1Row) {
		t.Fatalf("lt-* must be excluded from physical AF_XDP ingress/ownership: base=%+v lt1=%+v", ltBaseRow, lt1Row)
	}
	// Revalidation must retain pure-userspace lt-* base and unit rows.
	revalSnap := &ConfigSnapshot{Interfaces: append([]InterfaceSnapshot(nil), ifaces...)}
	_, dropped := revalidateSnapshotIfindexesInPlace(revalSnap)
	if dropped != 0 {
		t.Fatalf("revalidateSnapshotIfindexesInPlace dropped %d rows; want 0 (rows=%+v)", dropped, revalSnap.Interfaces)
	}
	var sawLTBase, sawLT1, sawLT2 bool
	for _, r := range revalSnap.Interfaces {
		switch r.Name {
		case "lt-0/0/0":
			sawLTBase = true
		case "lt-0/0/0.1":
			sawLT1 = r.LinkUp != nil && *r.LinkUp
		case "lt-0/0/0.2":
			sawLT2 = r.LinkUp != nil && *r.LinkUp
		}
	}
	if !sawLTBase || !sawLT1 || !sawLT2 {
		t.Fatalf("lt-* rows did not survive revalidation: base=%v lt1=%v lt2=%v", sawLTBase, sawLT1, sawLT2)
	}

	neighs := buildNeighborSnapshotsWithInterfaces(cfg, ifaces)
	var foundV4, foundV6, foundQinQ bool
	for _, n := range neighs {
		if n.IP == "10.0.1.2" {
			foundV4 = true
			if n.MAC != "00:11:22:33:44:55" || n.State != "permanent" {
				t.Fatalf("static v4 ARP snapshot mismatch: %+v", n)
			}
		}
		if n.IP == "2001:db8:1::2" {
			foundV6 = true
			if n.MAC != "00:11:22:33:44:66" || n.State != "permanent" {
				t.Fatalf("static v6 ND snapshot mismatch: %+v", n)
			}
		}
		if n.IP == "10.100.200.2" {
			foundQinQ = true
			if n.Ifindex != qinqRow.Ifindex || n.State != "permanent" {
				t.Fatalf("QinQ static ARP must bind to QinQ synthetic ifindex %d, got %+v", qinqRow.Ifindex, n)
			}
		}
		if n.IP == "10.102.0.2" {
			t.Fatalf("disabled unit static ARP must not be exported: %+v", n)
		}
	}
	if !foundV4 || !foundV6 || !foundQinQ {
		t.Fatalf("missing static neighbors (v4=%v v6=%v qinq=%v): %+v", foundV4, foundV6, foundQinQ, neighs)
	}

	// 3. Static WCMP weights + per-instance next-table route snapshots.
	// Simulate kernel-assigned ifindexes on ge-0/0/0(.0) and gr-0/0/0(.0) so
	// connected subnet 10.0.1.0/24 and GRE tunnel endpoint resolve in the
	// isolated netns without creating kernel netdevs.
	for i := range ifaces {
		if ifaces[i].LinuxName == "ge-0-0-0" && ifaces[i].Ifindex == 0 {
			ifaces[i].Ifindex = 11
		}
		if ifaces[i].LinuxName == "gr-0-0-0" && ifaces[i].Ifindex == 0 {
			ifaces[i].Ifindex = 50
		}
	}
	routes, _, err := buildRouteSnapshots(cfg, ifaces, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}
	var foundWCMP, foundVrfALeak, foundVrfBLeak bool
	for _, r := range routes {
		if r.Destination == "10.50.0.0/16" {
			foundWCMP = true
			if len(r.NextHopWeights) != 2 || r.NextHopWeights[0] != 3 || r.NextHopWeights[1] != 1 {
				t.Fatalf("WCMP NextHopWeights mismatch: %+v", r)
			}
		}
		if r.Table == "vrf-a.inet.0" && r.Destination == "10.99.0.0/24" && r.NextTable == "vrf-b" && r.NextTableRoute {
			foundVrfALeak = true
		}
		if r.Table == "vrf-b.inet.0" && r.Destination == "10.98.0.0/24" && r.NextTable == "vrf-a" && r.NextTableRoute {
			foundVrfBLeak = true
		}
	}
	if !foundWCMP || !foundVrfALeak || !foundVrfBLeak {
		t.Fatalf("missing route snapshots: wcmp=%v vrfA=%v vrfB=%v routes=%+v", foundWCMP, foundVrfALeak, foundVrfBLeak, routes)
	}

	// 4. GRE sequence-numbers tunnel snapshot.
	tunnels := buildTunnelEndpointSnapshots(cfg, ifaces)
	foundGRE := false
	for _, tun := range tunnels {
		if strings.HasPrefix(tun.Interface, "gr-0/0/0") {
			foundGRE = true
			if !tun.SequenceNumbers || tun.Key != 7 {
				t.Fatalf("GRE SequenceNumbers snapshot mismatch: %+v", tun)
			}
		}
	}
	if !foundGRE {
		t.Fatalf("missing GRE tunnel snapshot: %+v", tunnels)
	}
	qinqIngress := buildUserspaceQinQIngressIfindexes(&ConfigSnapshot{Interfaces: ifaces})
	if _, ok := qinqIngress[11]; !ok {
		t.Fatalf("expected parent ifindex 11 in buildUserspaceQinQIngressIfindexes, got %v", qinqIngress)
	}
}

func TestUserspaceXDPQinQEnabledSteersToAFXDP_19587(t *testing.T) {
	// Double-tagged 802.1ad (0x88a8 + 0x8100) on an ingress interface marked
	// with userspaceIngressIfaceFlagQinQEnabled must unwrap to L3 and steer
	// into AF_XDP (hitting redirect_err on empty XSK map rather than qinq_drop
	// or stag_drop), while single S-TAG still drops with stag_drop (#10655).
	t.Run("double-tag-steers-when-enabled", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
			Enabled:            1,
			MetadataVersion:    userspaceMetadataVersion,
			Workers:            1,
			QueueCount:         1,
			HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
		})
		ifindex := userspaceXDPTestRunIfindex(t)
		updateUserspaceXDPTestIngress(t, coll, ifindex)
		updateUserspaceXDPTestMap(t, coll, "userspace_ingress_ifaces", ifindex,
			uint8(userspaceIngressIfaceFlagAdjudicated|userspaceIngressIfaceFlagQinQEnabled))
		updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{
			Slot:  0,
			Flags: userspaceBindingReady,
		})
		updateUserspaceXDPTestHeartbeat(t, coll, 0)

		pkt := qinqTestPacket(0x88a8, 0x8100, 0x0800)
		ip := pkt[22:42]
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)+8))
		ip[8] = 64
		ip[9] = 17
		copy(ip[12:16], []byte{10, 1, 0, 10})
		copy(ip[16:20], []byte{10, 2, 0, 20})
		udp := pkt[42:]
		binary.BigEndian.PutUint16(udp[0:2], 12345)
		binary.BigEndian.PutUint16(udp[2:4], 443)
		binary.BigEndian.PutUint16(udp[4:6], 8)

		_ = runUserspaceXDPTestPacket(t, coll, pkt)
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "qinq_drop")
		assertStagDropAbsentTolerant(t, coll, "qinq-enabled double tag")
		assertUserspaceXDPDegradedPathStat(t, coll, "redirect_err")
	})

	t.Run("single-stag-still-drops-even-when-qinq-enabled", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
			Enabled:            1,
			MetadataVersion:    userspaceMetadataVersion,
			Workers:            1,
			QueueCount:         1,
			HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
		})
		ifindex := userspaceXDPTestRunIfindex(t)
		updateUserspaceXDPTestIngress(t, coll, ifindex)
		updateUserspaceXDPTestMap(t, coll, "userspace_ingress_ifaces", ifindex,
			uint8(userspaceIngressIfaceFlagAdjudicated|userspaceIngressIfaceFlagQinQEnabled))

		ret := runUserspaceXDPTestPacket(t, coll, singleTagTestPacket(0x88a8, 0x0800))
		if ret != xdpActionDrop {
			t.Fatalf("single-S-tag on QinQ-enabled iface: action = %d, want XDP_DROP(%d)", ret, xdpActionDrop)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "stag_drop")
	})
}
