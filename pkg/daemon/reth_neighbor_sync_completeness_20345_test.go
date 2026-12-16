package daemon

import (
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/cluster"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func makeSyntheticV4Neighs20345(count int, baseA, baseB byte) []netlink.Neigh {
	out := make([]netlink.Neigh, 0, count)
	for i := 0; i < count; i++ {
		hi := byte((i + 1) / 250)
		lo := byte((i+1)%250) + 2
		out = append(out, netlink.Neigh{
			IP:           net.IPv4(baseA, baseB, hi, lo).To4(),
			HardwareAddr: net.HardwareAddr{0x02, 0xaa, 0xbb, baseB, hi, lo},
			State:        netlink.NUD_REACHABLE,
		})
	}
	return out
}

// TestBuildOwnedRethNeighborSnapshotOmitsIncompleteAndTruncatedRGs20345
// verifies that buildOwnedRethNeighborSnapshot never places an RG in
// OwnerRGIDs when any of its units failed LinkByName/NeighList or when its
// entries would be truncated past MaxSyncedRethNeighbors, while completely
// collected RGs (including genuinely empty RGs) remain authoritative.
func TestBuildOwnedRethNeighborSnapshotOmitsIncompleteAndTruncatedRGs20345(t *testing.T) {
	_, cfg := testRethNeighborStore(t, true)
	links := map[string]netlink.Link{
		"ge-0-0-1":     &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-1"}},
		"ge-0-0-1.100": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ge-0-0-1.100"}},
		"ge-0-0-2":     &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 21, Name: "ge-0-0-2"}},
	}

	makeDaemon := func(
		linkByName func(string) (netlink.Link, error),
		neighList func(int, int) ([]netlink.Neigh, error),
	) *Daemon {
		return &Daemon{
			linkByNameFn: linkByName,
			neighListFn:  neighList,
			neighborWarmPlanInputs: neighborWarmPlanInputs{
				rgPrimary:  func(rg int) bool { return rg == 1 || rg == 2 },
				localAddrs: func(string) []netip.Prefix { return nil },
			},
			rethNeighSync: rethNeighborSyncState{
				rgPrimaryFn: func(rg int) bool { return rg == 1 || rg == 2 },
			},
		}
	}

	t.Run("one-family NeighList failure omits RG1 while complete empty RG2 still prunes", func(t *testing.T) {
		d := makeDaemon(
			func(name string) (netlink.Link, error) {
				if l, ok := links[name]; ok {
					return l, nil
				}
				return nil, errors.New("missing link " + name)
			},
			func(ifindex, family int) ([]netlink.Neigh, error) {
				if ifindex == 11 && family == netlink.FAMILY_V6 {
					return nil, errors.New("injected v6 neigh dump failure")
				}
				if ifindex == 11 && family == netlink.FAMILY_V4 {
					return makeSyntheticV4Neighs20345(2, 10, 61), nil
				}
				return nil, nil
			},
		)

		snap := d.buildOwnedRethNeighborSnapshot(cfg)
		if snap.Flags&cluster.RethNeighborFlagIncomplete == 0 {
			t.Fatalf("expected RethNeighborFlagIncomplete, got flags=%#x", snap.Flags)
		}
		if !reflect.DeepEqual(snap.OwnerRGIDs, []int{2}) {
			t.Fatalf("OwnerRGIDs = %v, want [2] (RG1 failed v6 dump, RG2 complete empty)", snap.OwnerRGIDs)
		}
		if len(snap.Entries) != 0 {
			t.Fatalf("Entries = %d, want 0 (must not emit partial RG1 entries)", len(snap.Entries))
		}
	})

	t.Run("LinkByName failure on one unit omits RG1 while RG2 stays complete", func(t *testing.T) {
		d := makeDaemon(
			func(name string) (netlink.Link, error) {
				if name == "ge-0-0-1.100" {
					return nil, errors.New("transient missing VLAN unit")
				}
				if l, ok := links[name]; ok {
					return l, nil
				}
				return nil, errors.New("missing link " + name)
			},
			func(ifindex, family int) ([]netlink.Neigh, error) {
				if ifindex == 21 && family == netlink.FAMILY_V4 {
					return makeSyntheticV4Neighs20345(1, 172, 16), nil
				}
				return nil, nil
			},
		)

		snap := d.buildOwnedRethNeighborSnapshot(cfg)
		if snap.Flags&cluster.RethNeighborFlagIncomplete == 0 {
			t.Fatalf("expected RethNeighborFlagIncomplete, got flags=%#x", snap.Flags)
		}
		if !reflect.DeepEqual(snap.OwnerRGIDs, []int{2}) {
			t.Fatalf("OwnerRGIDs = %v, want [2]", snap.OwnerRGIDs)
		}
		if len(snap.Entries) != 1 || snap.Entries[0].RGID != 2 {
			t.Fatalf("Entries = %+v, want 1 entry for RG2", snap.Entries)
		}
	})

	t.Run("two RGs exceeding 4096 pack whole RG1 and omit truncated RG2", func(t *testing.T) {
		rg1Neighs := makeSyntheticV4Neighs20345(3000, 10, 61)
		rg2Neighs := makeSyntheticV4Neighs20345(2000, 172, 16)
		d := makeDaemon(
			func(name string) (netlink.Link, error) { return links[name], nil },
			func(ifindex, family int) ([]netlink.Neigh, error) {
				if family != netlink.FAMILY_V4 {
					return nil, nil
				}
				switch ifindex {
				case 11:
					return rg1Neighs, nil
				case 21:
					return rg2Neighs, nil
				default:
					return nil, nil
				}
			},
		)

		snap := d.buildOwnedRethNeighborSnapshot(cfg)
		if snap.Flags&cluster.RethNeighborFlagIncomplete == 0 {
			t.Fatalf("expected RethNeighborFlagIncomplete, got flags=%#x", snap.Flags)
		}
		if !reflect.DeepEqual(snap.OwnerRGIDs, []int{1}) {
			t.Fatalf("OwnerRGIDs = %v, want [1] (RG2 exceeds remaining cap and must not prune)", snap.OwnerRGIDs)
		}
		if len(snap.Entries) != 3000 {
			t.Fatalf("len(Entries) = %d, want 3000 (whole RG1)", len(snap.Entries))
		}
	})

	t.Run("single overflowing RG1 is omitted while smaller complete RG2 still syncs", func(t *testing.T) {
		rg1Neighs := makeSyntheticV4Neighs20345(cluster.MaxSyncedRethNeighbors+50, 10, 61)
		rg2Neighs := makeSyntheticV4Neighs20345(5, 172, 16)
		d := makeDaemon(
			func(name string) (netlink.Link, error) { return links[name], nil },
			func(ifindex, family int) ([]netlink.Neigh, error) {
				if family != netlink.FAMILY_V4 {
					return nil, nil
				}
				switch ifindex {
				case 11:
					return rg1Neighs, nil
				case 21:
					return rg2Neighs, nil
				default:
					return nil, nil
				}
			},
		)

		snap := d.buildOwnedRethNeighborSnapshot(cfg)
		if snap.Flags&cluster.RethNeighborFlagIncomplete == 0 {
			t.Fatalf("expected RethNeighborFlagIncomplete, got flags=%#x", snap.Flags)
		}
		if !reflect.DeepEqual(snap.OwnerRGIDs, []int{2}) {
			t.Fatalf("OwnerRGIDs = %v, want [2] (RG1 exceeded cap)", snap.OwnerRGIDs)
		}
		if len(snap.Entries) != 5 {
			t.Fatalf("len(Entries) = %d, want 5 (RG2 only)", len(snap.Entries))
		}
	})

	t.Run("exact 4096 boundary succeeds cleanly without incomplete flag", func(t *testing.T) {
		rg1Neighs := makeSyntheticV4Neighs20345(cluster.MaxSyncedRethNeighbors, 10, 61)
		d := makeDaemon(
			func(name string) (netlink.Link, error) { return links[name], nil },
			func(ifindex, family int) ([]netlink.Neigh, error) {
				if ifindex == 11 && family == netlink.FAMILY_V4 {
					return rg1Neighs, nil
				}
				return nil, nil
			},
		)

		snap := d.buildOwnedRethNeighborSnapshot(cfg)
		if snap.Flags != 0 {
			t.Fatalf("exact cap boundary set unexpected flags=%#x", snap.Flags)
		}
		if !reflect.DeepEqual(snap.OwnerRGIDs, []int{1, 2}) {
			t.Fatalf("OwnerRGIDs = %v, want [1 2]", snap.OwnerRGIDs)
		}
		if len(snap.Entries) != cluster.MaxSyncedRethNeighbors {
			t.Fatalf("len(Entries) = %d, want %d", len(snap.Entries), cluster.MaxSyncedRethNeighbors)
		}
	})
}

// TestApplyReceivedRethNeighborsRejectsUnownedEntryRG20345 verifies that the
// standby receiver only accepts entries whose RGID is explicitly present in
// snap.OwnerRGIDs and never expands standbyRGSet from an unowned entry to
// authorize pruning an omitted RG.
func TestApplyReceivedRethNeighborsRejectsUnownedEntryRG20345(t *testing.T) {
	store, _ := testRethNeighborStore(t, false)
	var gotRGs []int
	var gotEntries []dpuserspace.NeighborSnapshot

	d := &Daemon{
		store: store,
		linkByNameFn: func(name string) (netlink.Link, error) {
			switch name {
			case "ge-7-0-1":
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 71, Name: name}}, nil
			case "ge-7-0-2":
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 72, Name: name}}, nil
			default:
				return nil, errors.New("missing " + name)
			}
		},
		neighborWarmPlanInputs: neighborWarmPlanInputs{
			rgPrimary:  func(int) bool { return false },
			localAddrs: func(string) []netip.Prefix { return nil },
		},
		rethNeighSync: rethNeighborSyncState{
			rgPrimaryFn: func(int) bool { return false },
			syncStandbyNeighborsFn: func(rgs []int, entries []dpuserspace.NeighborSnapshot) error {
				gotRGs = append([]int(nil), rgs...)
				gotEntries = append([]dpuserspace.NeighborSnapshot(nil), entries...)
				return nil
			},
		},
	}

	goodMAC := net.HardwareAddr{0x02, 0xde, 0xad, 0xbe, 0xef, 0x01}
	// OwnerRGIDs authorizes ONLY RG 1; the RG 2 entry must be dropped rather
	// than expanding standbyRGs to include RG 2 and pruning RG 2's warm hints.
	d.applyReceivedRethNeighbors(cluster.RethNeighborSnapshot{
		Flags:      cluster.RethNeighborFlagIncomplete,
		OwnerRGIDs: []int{1},
		Entries: []cluster.SyncedRethNeighbor{
			{RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 4, IP: net.IPv4(10, 0, 61, 102).To4(), MAC: goodMAC},
			{RethName: "reth1", Unit: 0, VlanID: 0, RGID: 2, Family: 4, IP: net.IPv4(172, 16, 80, 10).To4(), MAC: goodMAC},
		},
	})

	if !reflect.DeepEqual(gotRGs, []int{1}) {
		t.Fatalf("standbyRGs = %v, want [1] (must not expand from unowned RG2 entry)", gotRGs)
	}
	if len(gotEntries) != 1 || gotEntries[0].IP != "10.0.61.102" {
		t.Fatalf("entries = %+v, want only RG1 entry 10.0.61.102", gotEntries)
	}
}
