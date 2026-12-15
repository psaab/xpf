package userspace

import (
	"fmt"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// #19852: parent interface + untagged unit 0 map to the same Linux netdev and
// must perform exactly one LinkByName lookup and one NeighList per family,
// while a genuinely distinct tagged VLAN unit still gets its own reads.
func TestNeighborObservationDedupsUntaggedUnitZeroAndKeepsDistinctTagged19852(t *testing.T) {
	origLink := neighborLinkByNameFn
	origList := neighborListFn
	t.Cleanup(func() {
		neighborLinkByNameFn = origLink
		neighborListFn = origList
	})

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Units: map[int]*config.InterfaceUnit{
						0:   {Number: 0},
						100: {Number: 100, VlanID: 100},
					},
				},
			},
		},
	}

	baseLinux := config.LinuxIfName("ge-0/0/0")
	taggedLinux := fmt.Sprintf("%s.100", baseLinux)

	linkCounts := make(map[string]int)
	listCounts := make(map[string]int)

	neighborLinkByNameFn = func(name string) (netlink.Link, error) {
		linkCounts[name]++
		switch name {
		case baseLinux:
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: baseLinux, Index: 10}}, nil
		case taggedLinux:
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: taggedLinux, Index: 11}}, nil
		default:
			return nil, netlink.LinkNotFoundError{}
		}
	}
	neighborListFn = func(linkIndex, family int) ([]netlink.Neigh, error) {
		key := fmt.Sprintf("%d:%d", linkIndex, family)
		listCounts[key]++
		if linkIndex == 10 && family == netlink.FAMILY_V4 {
			return []netlink.Neigh{{
				LinkIndex:    10,
				IP:           net.ParseIP("192.0.2.1"),
				HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
				State:        netlink.NUD_REACHABLE,
			}}, nil
		}
		if linkIndex == 11 && family == netlink.FAMILY_V4 {
			return []netlink.Neigh{{
				LinkIndex:    11,
				IP:           net.ParseIP("198.51.100.1"),
				HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
				State:        netlink.NUD_REACHABLE,
			}}, nil
		}
		return nil, nil
	}

	gotMonitored := MonitoredInterfaceLinkIndexes(cfg)
	if len(gotMonitored) != 2 {
		t.Fatalf("MonitoredInterfaceLinkIndexes = %v, want 2 indexes", gotMonitored)
	}
	if linkCounts[baseLinux] != 1 {
		t.Fatalf("monitor LinkByName(%q) count = %d, want 1 (parent+unit0 must dedup)", baseLinux, linkCounts[baseLinux])
	}
	if linkCounts[taggedLinux] != 1 {
		t.Fatalf("monitor LinkByName(%q) count = %d, want 1", taggedLinux, linkCounts[taggedLinux])
	}

	clear(linkCounts)
	snaps := buildNeighborSnapshots(cfg)
	if len(snaps) != 2 {
		t.Fatalf("buildNeighborSnapshots returned %d rows, want 2: %+v", len(snaps), snaps)
	}
	if linkCounts[baseLinux] != 1 {
		t.Fatalf("snapshot LinkByName(%q) count = %d, want 1", baseLinux, linkCounts[baseLinux])
	}
	if linkCounts[taggedLinux] != 1 {
		t.Fatalf("snapshot LinkByName(%q) count = %d, want 1", taggedLinux, linkCounts[taggedLinux])
	}
	for _, wantKey := range []string{
		fmt.Sprintf("10:%d", netlink.FAMILY_V4),
		fmt.Sprintf("10:%d", netlink.FAMILY_V6),
		fmt.Sprintf("11:%d", netlink.FAMILY_V4),
		fmt.Sprintf("11:%d", netlink.FAMILY_V6),
	} {
		if listCounts[wantKey] != 1 {
			t.Fatalf("NeighList(%s) count = %d, want 1 (counts=%v)", wantKey, listCounts[wantKey], listCounts)
		}
	}
}
