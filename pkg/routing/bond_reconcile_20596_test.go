package routing

import (
	"errors"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// #20596: unreadable member census during upgrade ghost reap must NOT authorize
// LinkDel of an occupied bond, must surface an error, and must retain a
// candidate-identity-scoped retry until census succeeds.
func TestBondGhostReapLinkListFailureProtectsOccupiedBond_20596(t *testing.T) {
	ops := newFakeBondLinkOps()
	ops.seedBond("fab1", 42)
	ops.seedEnslavedMember("ge-7-0-0", 42)
	ops.failLinkList = errors.New("injected: transient LinkList EAGAIN")
	b := &bondManager{ops: ops}

	if err := b.ApplyCluster(peerFabricIfaces(0), true, 0, true); err == nil {
		t.Fatal("ApplyCluster with failing LinkList = nil, want error")
	}
	if len(ops.delCalls) != 0 {
		t.Fatalf("failed LinkList authorized LinkDel(%v) on occupied bond", ops.delCalls)
	}
	if _, ok := ops.links["fab1"]; !ok {
		t.Fatal("occupied bond fab1 was deleted despite failed census")
	}

	// Recover LinkList on a follow-up non-reap reconcile: occupied bond stays
	// intact and pending retry clears cleanly.
	ops.failLinkList = nil
	if err := b.ApplyCluster(peerFabricIfaces(0), true, 0, false); err != nil {
		t.Fatalf("follow-up ApplyCluster after LinkList recovery = %v, want nil", err)
	}
	if len(ops.delCalls) != 0 {
		t.Fatalf("occupied bond deleted after census recovered: delCalls=%v", ops.delCalls)
	}
	if len(b.pendingGhostReap) != 0 {
		t.Fatalf("pendingGhostReap = %v, want empty after confirmed-occupied retry", b.pendingGhostReap)
	}

	// Confirmed empty ghost whose initial census failed is reaped once census
	// recovers on the same candidate identity (same ifindex).
	opsEmpty := newFakeBondLinkOps()
	opsEmpty.seedBond("fab1", 55)
	opsEmpty.failLinkList = errors.New("injected: EAGAIN")
	bEmpty := &bondManager{ops: opsEmpty}
	if err := bEmpty.ApplyCluster(peerFabricIfaces(0), true, 0, true); err == nil {
		t.Fatal("empty ghost with failing LinkList = nil, want error")
	}
	if len(opsEmpty.delCalls) != 0 {
		t.Fatalf("empty ghost deleted before census succeeded: delCalls=%v", opsEmpty.delCalls)
	}
	opsEmpty.failLinkList = nil
	if err := bEmpty.ApplyCluster(peerFabricIfaces(0), true, 0, false); err != nil {
		t.Fatalf("retry ApplyCluster for empty ghost = %v, want nil", err)
	}
	if _, ok := opsEmpty.links["fab1"]; ok {
		t.Fatal("confirmed empty ghost was not reaped on bounded retry")
	}

	// Identity guard: if the original candidate is replaced by a new ifindex
	// before retry, do not reap the replacement.
	opsReplaced := newFakeBondLinkOps()
	opsReplaced.seedBond("fab1", 70)
	opsReplaced.failLinkList = errors.New("injected: EAGAIN")
	bReplaced := &bondManager{ops: opsReplaced}
	if err := bReplaced.ApplyCluster(peerFabricIfaces(0), true, 0, true); err == nil {
		t.Fatal("first ApplyCluster = nil, want error")
	}
	opsReplaced.failLinkList = nil
	opsReplaced.seedBond("fab1", 71) // new identity
	if err := bReplaced.ApplyCluster(peerFabricIfaces(0), true, 0, false); err != nil {
		t.Fatalf("retry after replacement = %v, want nil", err)
	}
	if len(opsReplaced.delCalls) != 0 {
		t.Fatalf("replacement bond with new ifindex was reaped: delCalls=%v", opsReplaced.delCalls)
	}
}

// #20770: failed member LinkSetUp must propagate an error, exclude that member
// from the realized signature, and retry only LinkSetUp on the next unchanged
// reconcile without recreating the master or flapping healthy siblings.
func TestBondMemberLinkSetUpFailureRetriedWithoutFlap_20770(t *testing.T) {
	ops := newFakeBondLinkOps()
	ops.seedMember("ge-0-0-1")
	ops.seedMember("ge-0-0-2")
	ops.failLinkSetUp["ge-0-0-2"] = errors.New("injected: ENETDOWN")
	b := &bondManager{ops: ops}

	cfg := []*config.InterfaceConfig{bondFabricConfig("bond0", "ge-0-0-1", "ge-0-0-2")}
	full := bondSigOf(cfg[0])

	if err := b.Apply(cfg); err == nil {
		t.Fatal("first Apply() = nil, want member LinkSetUp error")
	}
	got := b.bonds["bond0"]
	if got == full {
		t.Fatalf("failed member bring-up recorded full signature %+v", got)
	}
	if got.members != "ge-0-0-1" {
		t.Fatalf("tracked members = %q, want %q", got.members, "ge-0-0-1")
	}

	// Clear the fault and reconcile unchanged config: only ge-0-0-2 LinkSetUp
	// should run; master must not be recreated and ge-0-0-1 must not flap.
	delete(ops.failLinkSetUp, "ge-0-0-2")
	ops.reset()
	if err := b.Apply(cfg); err != nil {
		t.Fatalf("second Apply() after recovery = %v, want nil", err)
	}
	if len(ops.delCalls) != 0 || len(ops.addCalls) != 0 {
		t.Fatalf("recovery recreated master: delCalls=%v addCalls=%v", ops.delCalls, ops.addCalls)
	}
	if len(ops.masterCalls) != 0 || len(ops.setDownCalls) != 0 {
		t.Fatalf("recovery re-enslaved or downed members: masterCalls=%v setDownCalls=%v",
			ops.masterCalls, ops.setDownCalls)
	}
	if !contains(ops.setUpCalls, "ge-0-0-2") {
		t.Fatalf("recovery did not raise ge-0-0-2: setUpCalls=%v", ops.setUpCalls)
	}
	if contains(ops.setUpCalls, "ge-0-0-1") {
		t.Fatalf("recovery touched healthy sibling ge-0-0-1: setUpCalls=%v", ops.setUpCalls)
	}
	if b.bonds["bond0"] != full {
		t.Fatalf("after recovery b.bonds[bond0] = %+v, want full %+v", b.bonds["bond0"], full)
	}
}

// #20770: removing a member that is physically enslaved with pendingMemberUp
// debt must delete+recreate the bond (releasing the removed slave from Linux)
// and clear pendingMemberUp rather than taking the KEEP fast-path.
func TestBondRemovingPendingUpMemberDeletesBondAndClearsDebt_20770(t *testing.T) {
	ops := newFakeBondLinkOps()
	ops.seedMember("ge-0-0-1")
	ops.seedMember("ge-0-0-2")
	ops.failLinkSetUp["ge-0-0-2"] = errors.New("injected: ENETDOWN")
	b := &bondManager{ops: ops}

	cfgTwo := []*config.InterfaceConfig{bondFabricConfig("bond0", "ge-0-0-1", "ge-0-0-2")}
	if err := b.Apply(cfgTwo); err == nil {
		t.Fatal("first Apply() = nil, want member LinkSetUp error")
	}
	if !b.pendingMemberUp["bond0"]["ge-0-0-2"] {
		t.Fatalf("expected pendingMemberUp[bond0][ge-0-0-2], got %+v", b.pendingMemberUp)
	}

	// Remove faulty ge-0-0-2 from config: bond0 must be deleted+recreated so
	// Linux releases ge-0-0-2 and pendingMemberUp debt clears.
	ops.reset()
	cfgOne := []*config.InterfaceConfig{bondFabricConfig("bond0", "ge-0-0-1")}
	if err := b.Apply(cfgOne); err != nil {
		t.Fatalf("Apply(cfgOne) after removing pending-up member = %v, want nil", err)
	}
	if !contains(ops.delCalls, "bond0") || !contains(ops.addCalls, "bond0") {
		t.Fatalf("removing pending-up member took KEEP path instead of recreate: delCalls=%v addCalls=%v (#20770)",
			ops.delCalls, ops.addCalls)
	}
	if len(b.pendingMemberUp["bond0"]) != 0 {
		t.Fatalf("pendingMemberUp[bond0] leaked after removal: %+v", b.pendingMemberUp["bond0"])
	}
}

// #20770: a transient LinkList error during pendingMemberUp retry must NOT
// promote the tracked signature to full or return nil; the next healthy
// reconcile must still retry LinkSetUp and converge cleanly.
func TestBondPendingUpRetryLinkListFailureDoesNotPromoteSig_20770(t *testing.T) {
	ops := newFakeBondLinkOps()
	ops.seedMember("ge-0-0-1")
	ops.seedMember("ge-0-0-2")
	ops.failLinkSetUp["ge-0-0-2"] = errors.New("injected: ENETDOWN")
	b := &bondManager{ops: ops}

	cfg := []*config.InterfaceConfig{bondFabricConfig("bond0", "ge-0-0-1", "ge-0-0-2")}
	full := bondSigOf(cfg[0])
	if err := b.Apply(cfg); err == nil {
		t.Fatal("first Apply() = nil, want member LinkSetUp error")
	}

	// LinkSetUp recovers, but LinkList transiently fails during retry.
	delete(ops.failLinkSetUp, "ge-0-0-2")
	ops.failLinkList = errors.New("injected: transient LinkList EAGAIN")
	ops.reset()
	if err := b.Apply(cfg); err == nil {
		t.Fatal("Apply() during transient LinkList failure = nil, want error (#20770)")
	}
	if b.bonds["bond0"] == full {
		t.Fatalf("transient LinkList failure promoted b.bonds[bond0] to full %+v (#20770)", full)
	}
	if !b.pendingMemberUp["bond0"]["ge-0-0-2"] {
		t.Fatalf("pendingMemberUp cleared despite failed LinkList: %+v", b.pendingMemberUp)
	}

	// LinkList recovers: retry raises ONLY ge-0-0-2 without flapping ge-0-0-1.
	ops.failLinkList = nil
	ops.reset()
	if err := b.Apply(cfg); err != nil {
		t.Fatalf("Apply() after LinkList recovery = %v, want nil", err)
	}
	if !contains(ops.setUpCalls, "ge-0-0-2") || contains(ops.setUpCalls, "ge-0-0-1") {
		t.Fatalf("unexpected setUpCalls after recovery: %v", ops.setUpCalls)
	}
	if len(ops.masterCalls) != 0 || len(ops.setDownCalls) != 0 || len(ops.delCalls) != 0 {
		t.Fatalf("recovery flapped bond/siblings: del=%v down=%v master=%v",
			ops.delCalls, ops.setDownCalls, ops.masterCalls)
	}
	if b.bonds["bond0"] != full || len(b.pendingMemberUp["bond0"]) != 0 {
		t.Fatalf("post-recovery state not converged: sig=%+v pending=%+v", b.bonds["bond0"], b.pendingMemberUp)
	}
}

// #20771: adopting or keeping an existing Linux bond must compare the actual
// kernel bond mode instead of blindly recording the requested mode.
func TestBondAdoptAndKeepVerifyKernelMode_20771(t *testing.T) {
	cases := []struct {
		name     string
		haveMode netlink.BondMode
		wantCfg  string
		wantMode netlink.BondMode
	}{
		{
			name:     "802.3ad_to_active_backup",
			haveMode: netlink.BOND_MODE_802_3AD,
			wantCfg:  "active-backup",
			wantMode: netlink.BOND_MODE_ACTIVE_BACKUP,
		},
		{
			name:     "active_backup_to_802.3ad",
			haveMode: netlink.BOND_MODE_ACTIVE_BACKUP,
			wantCfg:  "802.3ad",
			wantMode: netlink.BOND_MODE_802_3AD,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ops := newFakeBondLinkOps()
			ops.links["bond0"] = &netlink.Bond{
				LinkAttrs: netlink.LinkAttrs{Name: "bond0", Index: 33},
				Mode:      tc.haveMode,
			}
			ops.seedEnslavedMember("ge-0-0-1", 33)
			ops.seedEnslavedMember("ge-0-0-2", 33)
			b := &bondManager{ops: ops}

			cfg := []*config.InterfaceConfig{{
				Name:          "bond0",
				BondMode:      tc.wantCfg,
				FabricMembers: []string{"ge-0-0-1", "ge-0-0-2"},
			}}
			if err := b.Apply(cfg); err != nil {
				t.Fatalf("Apply() with opposite-mode bond = %v, want convergence via replace", err)
			}
			if !contains(ops.delCalls, "bond0") || !contains(ops.addCalls, "bond0") {
				t.Fatalf("opposite-mode bond was not replaced: delCalls=%v addCalls=%v", ops.delCalls, ops.addCalls)
			}
			bl, ok := ops.links["bond0"].(*netlink.Bond)
			if !ok || bl.Mode != tc.wantMode {
				t.Fatalf("post-Apply kernel bond mode = %v, want %v", bl, tc.wantMode)
			}

			// Fail-closed control: if delete fails during mode mismatch, never
			// record a false complete signature.
			opsFail := newFakeBondLinkOps()
			opsFail.links["bond0"] = &netlink.Bond{
				LinkAttrs: netlink.LinkAttrs{Name: "bond0", Index: 44},
				Mode:      tc.haveMode,
			}
			opsFail.seedEnslavedMember("ge-0-0-1", 44)
			opsFail.seedEnslavedMember("ge-0-0-2", 44)
			opsFail.failLinkDel["bond0"] = errors.New("injected: EBUSY")
			bFail := &bondManager{ops: opsFail}
			if err := bFail.Apply(cfg); err == nil {
				t.Fatal("Apply() with blocked opposite-mode delete = nil, want error")
			}
			if _, tracked := bFail.bonds["bond0"]; tracked {
				t.Fatalf("blocked opposite-mode bond recorded tracked sig %+v", bFail.bonds["bond0"])
			}
		})
	}

	// Matching-mode restart adoption must still retain ifindex with zero flap.
	opsMatch := newFakeBondLinkOps()
	opsMatch.links["bond0"] = &netlink.Bond{
		LinkAttrs: netlink.LinkAttrs{Name: "bond0", Index: 88},
		Mode:      netlink.BOND_MODE_802_3AD,
	}
	opsMatch.seedEnslavedMember("ge-0-0-1", 88)
	bMatch := &bondManager{ops: opsMatch}
	cfgMatch := []*config.InterfaceConfig{{
		Name:          "bond0",
		BondMode:      "802.3ad",
		FabricMembers: []string{"ge-0-0-1"},
	}}
	if err := bMatch.Apply(cfgMatch); err != nil {
		t.Fatalf("matching-mode adopt = %v, want nil", err)
	}
	if len(opsMatch.delCalls) != 0 || len(opsMatch.addCalls) != 0 {
		t.Fatalf("matching-mode adopt flapped: delCalls=%v addCalls=%v", opsMatch.delCalls, opsMatch.addCalls)
	}
	if opsMatch.links["bond0"].Attrs().Index != 88 {
		t.Fatalf("matching-mode adopt changed ifindex to %d, want 88", opsMatch.links["bond0"].Attrs().Index)
	}
}
