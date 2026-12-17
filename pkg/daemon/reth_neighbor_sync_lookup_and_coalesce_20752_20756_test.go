package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/cluster"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestStandbyRethNeighborTransientLinkLookupExcludesOnlyAffectedRG20752(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 1",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set chassis cluster redundancy-group 2 node 0 priority 200",
		"set chassis cluster redundancy-group 2 node 1 priority 100",
		"set interfaces ge-7/0/0 gigether-options redundant-parent reth0",
		"set interfaces ge-7/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 unit 10 vlan-id 10",
		"set interfaces reth0 unit 10 family inet address 10.10.0.1/24",
		"set interfaces reth0 unit 20 vlan-id 20",
		"set interfaces reth0 unit 20 family inet address 10.20.0.1/24",
		"set interfaces reth1 redundant-ether-options redundancy-group 2",
		"set interfaces reth1 unit 0 family inet address 10.30.0.1/24",
	})

	var failUnit20 atomic.Bool
	failUnit20.Store(true)

	type syncCall struct {
		rgs  []int
		rows []dpuserspace.NeighborSnapshot
	}
	var calls []syncCall

	d := &Daemon{
		store: store,
		linkByNameFn: func(name string) (netlink.Link, error) {
			switch name {
			case "ge-7-0-0.10":
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 101}}, nil
			case "ge-7-0-0.20":
				if failUnit20.Load() {
					return nil, errors.New("transient netlink lookup failure")
				}
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 102}}, nil
			case "ge-7-0-1":
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 201}}, nil
			default:
				return nil, netlink.LinkNotFoundError{}
			}
		},
		rethNeighSync: rethNeighborSyncState{
			rgPrimaryFn: func(int) bool { return false },
			syncStandbyNeighborsFn: func(rgIDs []int, neighbors []dpuserspace.NeighborSnapshot) error {
				calls = append(calls, syncCall{
					rgs:  append([]int(nil), rgIDs...),
					rows: append([]dpuserspace.NeighborSnapshot(nil), neighbors...),
				})
				return nil
			},
		},
		neighborWarmPlanInputs: neighborWarmPlanInputs{
			rgPrimary:  func(int) bool { return false },
			localAddrs: func(string) []netip.Prefix { return nil },
		},
	}

	mac1 := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x01}
	mac2 := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x02}
	mac3 := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x02, 0x01}

	// Complete frame covering RG1 (two units: 10 & 20) and RG2 (unit 0).
	// Unit 20 lookup fails transiently: RG1 MUST be excluded from replacement
	// (preserving prior RG1 hints), while healthy RG2 replaces normally.
	d.applyReceivedRethNeighbors(cluster.RethNeighborSnapshot{
		OwnerRGIDs: []int{1, 2},
		Entries: []cluster.SyncedRethNeighbor{
			{RethName: "reth0", Unit: 10, VlanID: 10, RGID: 1, Family: 4, IP: net.IPv4(10, 10, 0, 50).To4(), MAC: mac1},
			{RethName: "reth0", Unit: 20, VlanID: 20, RGID: 1, Family: 4, IP: net.IPv4(10, 20, 0, 50).To4(), MAC: mac2},
			{RethName: "reth1", Unit: 0, VlanID: 0, RGID: 2, Family: 4, IP: net.IPv4(10, 30, 0, 50).To4(), MAC: mac3},
		},
	})
	if len(calls) != 1 {
		t.Fatalf("sync calls = %d, want 1", len(calls))
	}
	if !reflect.DeepEqual(calls[0].rgs, []int{2}) {
		t.Fatalf("submitted RGs during RG1 lookup error = %v, want [2] (RG1 must be excluded)", calls[0].rgs)
	}
	if len(calls[0].rows) != 1 || calls[0].rows[0].IP != "10.30.0.50" {
		t.Fatalf("submitted rows during RG1 lookup error = %+v, want only RG2 10.30.0.50", calls[0].rows)
	}

	// Intentional VLAN mismatch on RG1 is NOT a transient lookup error: RG1 must
	// still be replaced (filtering only the mismatched row).
	failUnit20.Store(false)
	d.applyReceivedRethNeighbors(cluster.RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
		Entries: []cluster.SyncedRethNeighbor{
			{RethName: "reth0", Unit: 10, VlanID: 10, RGID: 1, Family: 4, IP: net.IPv4(10, 10, 0, 50).To4(), MAC: mac1},
			{RethName: "reth0", Unit: 20, VlanID: 999, RGID: 1, Family: 4, IP: net.IPv4(10, 20, 0, 50).To4(), MAC: mac2},
		},
	})
	if len(calls) != 2 || !reflect.DeepEqual(calls[1].rgs, []int{1}) || len(calls[1].rows) != 1 || calls[1].rows[0].IP != "10.10.0.50" {
		t.Fatalf("VLAN-mismatch filter call = %+v, want RG [1] with 10.10.0.50 only", calls[1])
	}

	// After recovery, a genuinely complete empty RG1 clears RG1 hints.
	d.applyReceivedRethNeighbors(cluster.RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
	})
	if len(calls) != 3 || !reflect.DeepEqual(calls[2].rgs, []int{1}) || len(calls[2].rows) != 0 {
		t.Fatalf("empty RG1 clear call = %+v, want RG [1] with 0 rows", calls[2])
	}
}

func TestStandbyRethNeighborPendingCoalescesPerRG20756(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 1",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set chassis cluster redundancy-group 2 node 0 priority 200",
		"set chassis cluster redundancy-group 2 node 1 priority 100",
		"set interfaces ge-7/0/0 gigether-options redundant-parent reth0",
		"set interfaces ge-7/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
		"set interfaces reth0 unit 0 family inet address 10.10.0.1/24",
		"set interfaces reth1 redundant-ether-options redundancy-group 2",
		"set interfaces reth1 unit 0 family inet address 10.20.0.1/24",
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondDone := make(chan struct{})
	var callNum atomic.Int32
	var recMu sync.Mutex
	type syncCall struct {
		rgs []int
		ips []string
	}
	var calls []syncCall

	d := &Daemon{
		store: store,
		linkByNameFn: func(name string) (netlink.Link, error) {
			switch name {
			case "ge-7-0-0":
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 101}}, nil
			case "ge-7-0-1":
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 201}}, nil
			default:
				return nil, netlink.LinkNotFoundError{}
			}
		},
		rethNeighSync: rethNeighborSyncState{
			recvCh:                  make(chan struct{}, 1),
			rgPrimaryFn:             func(int) bool { return false },
			clearStandbyNeighborsFn: func() {},
		},
		neighborWarmPlanInputs: neighborWarmPlanInputs{
			rgPrimary:  func(int) bool { return false },
			localAddrs: func(string) []netip.Prefix { return nil },
		},
	}
	d.rethNeighSync.syncStandbyNeighborsFn = func(rgIDs []int, neighbors []dpuserspace.NeighborSnapshot) error {
		n := callNum.Add(1)
		ips := make([]string, 0, len(neighbors))
		for _, nb := range neighbors {
			ips = append(ips, nb.IP)
		}
		recMu.Lock()
		calls = append(calls, syncCall{rgs: append([]int(nil), rgIDs...), ips: ips})
		recMu.Unlock()
		if n == 1 {
			close(firstStarted)
			<-releaseFirst
		} else if n == 2 {
			close(secondDone)
		}
		return nil
	}
	go d.runRethNeighborApplyLoop(ctx)

	mac := net.HardwareAddr{0x02, 0xde, 0xad, 0xbe, 0xef, 0x01}

	// Block worker in apply #1 (RG1 initial row).
	d.enqueueReceivedRethNeighbors(cluster.RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
		Entries: []cluster.SyncedRethNeighbor{
			{RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 4, IP: net.IPv4(10, 10, 0, 10).To4(), MAC: mac},
		},
	})
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start first apply")
	}

	// While worker is blocked:
	// 1. Complete-empty RG1 withdrawal arrives.
	// 2. Complete RG2-only snapshot arrives (omitting RG1).
	// 3. Newer RG2 update arrives (must supersede earlier RG2 while preserving RG1 empty withdrawal).
	d.enqueueReceivedRethNeighbors(cluster.RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
	})
	d.enqueueReceivedRethNeighbors(cluster.RethNeighborSnapshot{
		OwnerRGIDs: []int{2},
		Entries: []cluster.SyncedRethNeighbor{
			{RethName: "reth1", Unit: 0, VlanID: 0, RGID: 2, Family: 4, IP: net.IPv4(10, 20, 0, 10).To4(), MAC: mac},
		},
	})
	d.enqueueReceivedRethNeighbors(cluster.RethNeighborSnapshot{
		OwnerRGIDs: []int{2},
		Entries: []cluster.SyncedRethNeighbor{
			{RethName: "reth1", Unit: 0, VlanID: 0, RGID: 2, Family: 4, IP: net.IPv4(10, 20, 0, 20).To4(), MAC: mac},
		},
	})

	close(releaseFirst)
	select {
	case <-secondDone:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not apply coalesced per-RG state")
	}

	recMu.Lock()
	defer recMu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("sync call count = %d, want 2", len(calls))
	}
	if !reflect.DeepEqual(calls[1].rgs, []int{1, 2}) {
		t.Fatalf("coalesced RGs = %v, want [1 2] (RG1 explicit empty withdrawal preserved)", calls[1].rgs)
	}
	if !reflect.DeepEqual(calls[1].ips, []string{"10.20.0.20"}) {
		t.Fatalf("coalesced IPs = %v, want [10.20.0.20] (newest RG2, empty RG1)", calls[1].ips)
	}

	// Disconnect clears all pending groups cleanly.
	d.rethNeighSync.recvMu.Lock()
	d.rethNeighSync.pendingByRG = map[int][]cluster.SyncedRethNeighbor{
		1: nil,
		2: {{RethName: "reth1", RGID: 2}},
	}
	d.rethNeighSync.recvMu.Unlock()
	d.clearStandbyNeighborsCache()
	d.rethNeighSync.recvMu.Lock()
	rem := len(d.rethNeighSync.pendingByRG)
	d.rethNeighSync.recvMu.Unlock()
	if rem != 0 {
		t.Fatalf("expected clearStandbyNeighborsCache to drop all pending RGs, got %d", rem)
	}
}
