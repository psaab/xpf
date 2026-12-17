package routing

import (
	"errors"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

func TestBondAdoptFailedMemberCensusRetriesNextPassWithoutLinkDel20740(t *testing.T) {
	ops := newFakeBondLinkOps()
	bond := netlink.NewLinkBond(netlink.LinkAttrs{Name: "ae0", Index: 42})
	bond.Mode = netlink.BOND_MODE_802_3AD
	bond.Miimon = defaultBondMiimonMS
	ops.links["ae0"] = bond
	// 1 of 2 members already enslaved on restart; ge-0-0-1 is unenslaved.
	ops.links["ge-0-0-0"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 101, MasterIndex: 42}}
	ops.links["ge-0-0-1"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 102, MasterIndex: 0}}

	desired := []*config.InterfaceConfig{
		{
			Name:          "ae0",
			BondMode:      "802.3ad",
			FabricMembers: []string{"ge-0/0/0", "ge-0/0/1"},
		},
	}

	bm := &bondManager{ops: ops}

	// Pass 1: transient LinkList census failure during restart adoption.
	ops.failLinkList = errors.New("transient netlink dump interrupted")
	err := bm.Apply(desired)
	if err == nil {
		t.Fatalf("first Apply with LinkList failure returned nil error, want census error")
	}
	if len(ops.delCalls) != 0 {
		t.Fatalf("pass 1 issued LinkDel %v, want none", ops.delCalls)
	}
	if len(ops.masterCalls) != 0 {
		t.Fatalf("pass 1 issued LinkSetMaster %v while census failed, want none", ops.masterCalls)
	}

	// Pass 2: LinkList recovers; identical unchanged desired config must retry
	// observation and enslave ONLY missing ge-0-0-1 without LinkDel or touching ge-0-0-0.
	ops.reset()
	ops.failLinkList = nil
	if err := bm.Apply(desired); err != nil {
		t.Fatalf("second Apply after census recovery: %v", err)
	}
	if len(ops.delCalls) != 0 {
		t.Fatalf("pass 2 issued LinkDel %v, want none", ops.delCalls)
	}
	if len(ops.masterCalls) != 1 || ops.masterCalls[0] != "ge-0-0-1" {
		t.Fatalf("pass 2 LinkSetMaster calls = %v, want [ge-0-0-1]", ops.masterCalls)
	}
	if got := ops.links["ge-0-0-1"].Attrs().MasterIndex; got != 42 {
		t.Fatalf("ge-0-0-1 MasterIndex = %d, want 42", got)
	}

	// Pass 3: bond is now verified complete -> KEEP fast path with zero mutations.
	ops.reset()
	if err := bm.Apply(desired); err != nil {
		t.Fatalf("third Apply on converged bond: %v", err)
	}
	if len(ops.delCalls) != 0 || len(ops.masterCalls) != 0 || len(ops.addCalls) != 0 {
		t.Fatalf("pass 3 performed unnecessary work: del=%v master=%v add=%v",
			ops.delCalls, ops.masterCalls, ops.addCalls)
	}
}

func TestBondAdoptCompleteBondFailedCensusRecoversWithNoWork20740(t *testing.T) {
	ops := newFakeBondLinkOps()
	bond := netlink.NewLinkBond(netlink.LinkAttrs{Name: "ae1", Index: 43})
	bond.Mode = netlink.BOND_MODE_802_3AD
	bond.Miimon = defaultBondMiimonMS
	ops.links["ae1"] = bond
	ops.links["ge-0-0-2"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-2", Index: 201, MasterIndex: 43}}
	ops.links["ge-0-0-3"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-3", Index: 202, MasterIndex: 43}}

	desired := []*config.InterfaceConfig{
		{
			Name:          "ae1",
			BondMode:      "802.3ad",
			FabricMembers: []string{"ge-0/0/2", "ge-0/0/3"},
		},
	}

	bm := &bondManager{ops: ops}
	ops.failLinkList = errors.New("temporary dump failure")
	if err := bm.Apply(desired); err == nil {
		t.Fatalf("expected error on LinkList failure")
	}

	ops.reset()
	ops.failLinkList = nil
	if err := bm.Apply(desired); err != nil {
		t.Fatalf("second Apply on complete bond: %v", err)
	}
	if len(ops.delCalls) != 0 || len(ops.masterCalls) != 0 || len(ops.addCalls) != 0 {
		t.Fatalf("complete bond recovery issued unexpected netlink writes: del=%v master=%v add=%v",
			ops.delCalls, ops.masterCalls, ops.addCalls)
	}
}
