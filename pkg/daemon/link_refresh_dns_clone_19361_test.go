package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

const dnsLinkRefreshCfg19361 = `
interfaces {
    x19361 {
        unit 0 {
            family inet {
                address 192.0.2.1/24;
            }
        }
    }
}
security {
    address-book {
        global {
            address svc { dns-name svc19361.example.com; }
        }
    }
    zones {
        security-zone trust {
            interfaces { x19361.0; }
        }
    }
}
`

type dnsLinkRefreshDP19361 struct {
	*policyInvalTestDP
	manager *dpuserspace.Manager
}

func (d *dnsLinkRefreshDP19361) Manager() *dpuserspace.Manager { return d.manager }

func assertPublishedRow19361(t *testing.T, snap *dpuserspace.ConfigSnapshot, wantIfindex, wantMTU int) {
	t.Helper()
	if snap == nil {
		t.Fatal("no published snapshot observed")
	}
	for _, row := range snap.Interfaces {
		if row.LinuxName == "x19361" && row.Ifindex == wantIfindex && row.MTU == wantMTU &&
			row.Zone == "trust" && row.EgressZone == "trust" {
			return
		}
	}
	t.Fatalf("published snapshot rows = %+v, want x19361 ifindex=%d MTU=%d trust/trust",
		snap.Interfaces, wantIfindex, wantMTU)
}

// TestBackgroundUnchangedDNSApplyThenLinkRefreshPublishesAndAttachesXDP19361
// pins the full #19361 daemon lifecycle without mutating published configs
// (#16687) or sharing DNS cache FQDNs across tests:
//
//	(a) Initial unresolved SyncApply -> first applyActiveConfig resolves and
//	    promotes C0 via PublishRefreshedDNS; link refresh works on pointer
//	    fast path (C0 == C0).
//	(b) Second unchanged-DNS applyActiveConfig leaves store.ActiveConfig on C0
//	    while the manager holds distinct clone C1 != C0; recreating x19361 and
//	    running refreshInterfaceRowsForLink publishes the rebuilt row, invokes
//	    XDP attach for the new ifindex, and realigns the manager to C0.
//	(c) Changed-DNS refresh promotes C2 (10.9.9.9/32); stale C0 is refused
//	    fail-closed, and link refresh on C2 publishes MTU changes while
//	    preserving the refreshed DNS answer.
//
// FAIL-ON-REVERT: restoring the pointer-identity check in
// Manager.RefreshInterfaceRowsForLink makes phase (b)'s
// refreshInterfaceRowsForLink silently return (false, nil) with zero snapshot
// publishes and zero attaches.
func TestBackgroundUnchangedDNSApplyThenLinkRefreshPublishesAndAttachesXDP19361(t *testing.T) {
	if _, err := testguard.EnterNewNetns(t); err != nil {
		t.Fatalf("enter private network namespace: %v", err)
	}
	t.Cleanup(dataplane.SetRunEthtoolForTest(func(...string) ([]byte, error) {
		return []byte("rx-vlan-offload: off [fixed]\nrx-vlan-stag-hw-parse: off [fixed]\n"), nil
	}))

	var attachMu sync.Mutex
	var xdpAttaches []int
	resetAttaches := func() {
		attachMu.Lock()
		xdpAttaches = nil
		attachMu.Unlock()
	}
	snapshotAttaches := func() []int {
		attachMu.Lock()
		defer attachMu.Unlock()
		return append([]int(nil), xdpAttaches...)
	}
	t.Cleanup(dataplane.SetXDPTransitionSeamForTest(func(op string, ifindex int, _ bool) (bool, error) {
		if op == "attach" {
			attachMu.Lock()
			xdpAttaches = append(xdpAttaches, ifindex)
			attachMu.Unlock()
		}
		return true, nil
	}))

	setDNS := stubDNS15933(t, map[string][]string{
		"svc19361.example.com": {"10.0.0.1"},
	})

	s := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := s.SyncApply(dnsLinkRefreshCfg19361, nil); err != nil {
		t.Fatalf("SyncApply premise config: %v", err)
	}
	unresolvedBase := s.ActiveConfig()
	if unresolvedBase == nil {
		t.Fatal("premise: store ActiveConfig is nil")
	}

	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    s,
		opts:     Options{NoDataplane: true},
	}

	var publishedMu sync.Mutex
	var publishedSnap *dpuserspace.ConfigSnapshot
	takePublishedSnap := func() *dpuserspace.ConfigSnapshot {
		publishedMu.Lock()
		defer publishedMu.Unlock()
		return publishedSnap
	}

	var fixture *dpuserspace.PolicySnapshotRecoveryFixtureForTest
	runBackgroundApply := func() *config.Config {
		t.Helper()
		var applied *config.Config
		d.applyBodyForTest = func(cfg *config.Config) {
			applied = cfg
			fixture = dpuserspace.NewPolicySnapshotRecoveryFixtureForTest(cfg, cfg, filepath.Join(t.TempDir(), "ctrl.sock"))
			mgr := fixture.ManagerForTest()
			mgr.SetCaptureAuthorityCommitter(func(_ uint64, snap *dpuserspace.ConfigSnapshot) {
				if snap == nil {
					return
				}
				cp := *snap
				cp.Interfaces = append([]dpuserspace.InterfaceSnapshot(nil), snap.Interfaces...)
				publishedMu.Lock()
				publishedSnap = &cp
				publishedMu.Unlock()
			})
			d.setDataplane(&dnsLinkRefreshDP19361{
				policyInvalTestDP: &policyInvalTestDP{appliedConfig: cfg},
				manager:           mgr,
			})
			d.applyBodyForTest = nil
		}
		d.applyActiveConfig()
		return applied
	}

	createDummy := func(mtu int) netlink.Link {
		t.Helper()
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "x19361", MTU: mtu}}
		if err := netlink.LinkAdd(dummy); err != nil {
			t.Fatalf("create dummy netdev x19361: %v", err)
		}
		live, err := netlink.LinkByName("x19361")
		if err != nil {
			t.Fatalf("lookup dummy netdev x19361: %v", err)
		}
		if err := netlink.LinkSetUp(live); err != nil {
			t.Fatalf("bring dummy netdev x19361 up: %v", err)
		}
		return live
	}

	// Phase (a): initial unresolved SyncApply -> first applyActiveConfig resolves
	// svc19361.example.com to 10.0.0.1/32 and promotes C0 via PublishRefreshedDNS.
	c0 := runBackgroundApply()
	if c0 == nil || c0 == unresolvedBase {
		t.Fatalf("phase (a): initial apply did not resolve into a new clone: unresolved=%p applied=%p", unresolvedBase, c0)
	}
	if s.ActiveConfig() != c0 {
		t.Fatalf("phase (a): initial resolved apply did not promote C0: active=%p want=%p", s.ActiveConfig(), c0)
	}
	if got := globalSvc15933(t, c0); !reflect.DeepEqual(got, []string{"10.0.0.1/32"}) {
		t.Fatalf("phase (a): promoted C0 DNS answer = %v, want [10.0.0.1/32]", got)
	}
	liveA := createDummy(1400)
	idxA := liveA.Attrs().Index
	resetAttaches()
	published, err := d.refreshInterfaceRowsForLink(context.Background(), "x19361")
	if err != nil && !errors.Is(err, dataplane.ErrDataplaneNotArmed) {
		t.Fatalf("phase (a): refreshInterfaceRowsForLink unexpected error: %v", err)
	}
	if err == nil && !published {
		t.Fatal("phase (a): pointer-equal link refresh did not publish")
	}
	if state := fixture.StateForTest(); state.Sends != 1 {
		t.Fatalf("phase (a): helper apply_snapshot sends = %d, want 1", state.Sends)
	}
	assertPublishedRow19361(t, takePublishedSnap(), idxA, 1400)
	if got := snapshotAttaches(); !slices.Contains(got, idxA) {
		t.Fatalf("phase (a): XDP attaches = %v, want %d", got, idxA)
	}

	// Phase (b): delete x19361, run a second background applyActiveConfig with
	// unchanged DNS answers (10.0.0.1). Store stays on C0 while manager holds
	// distinct clone C1 != C0. Recreating x19361 must publish and attach XDP.
	if err := netlink.LinkDel(liveA); err != nil {
		t.Fatalf("phase (b): delete dummy netdev x19361: %v", err)
	}
	publishedMu.Lock()
	publishedSnap = nil
	publishedMu.Unlock()
	c1 := runBackgroundApply()
	if c1 == nil || c1 == c0 {
		t.Fatalf("phase (b): unchanged-DNS apply did not produce distinct clone C1: c0=%p c1=%p", c0, c1)
	}
	if s.ActiveConfig() != c0 {
		t.Fatalf("phase (b): unchanged-DNS apply churned store.ActiveConfig: got=%p want=%p", s.ActiveConfig(), c0)
	}
	mgr := fixture.ManagerForTest()
	if mgr.AppliedConfig() != c1 {
		t.Fatalf("phase (b): manager applied config = %p, want C1 %p", mgr.AppliedConfig(), c1)
	}
	liveB := createDummy(1500)
	idxB := liveB.Attrs().Index
	if idxB == idxA {
		t.Fatalf("phase (b): recreated netdev reused old ifindex %d", idxA)
	}
	resetAttaches()
	published, err = d.refreshInterfaceRowsForLink(context.Background(), "x19361")
	if err != nil && !errors.Is(err, dataplane.ErrDataplaneNotArmed) {
		t.Fatalf("phase (b): refreshInterfaceRowsForLink unexpected error: %v", err)
	}
	if err == nil && !published {
		t.Fatal("refreshInterfaceRowsForLink returned (false, nil); silently refused unchanged-DNS clone (#19361)")
	}
	if state := fixture.StateForTest(); state.Sends != 1 {
		t.Fatalf("phase (b): helper apply_snapshot sends = %d, want 1", state.Sends)
	}
	assertPublishedRow19361(t, takePublishedSnap(), idxB, 1500)
	if got := snapshotAttaches(); !slices.Contains(got, idxB) {
		t.Fatalf("phase (b): XDP attaches = %v, want recreated ifindex %d (#19361)", got, idxB)
	}
	if mgr.AppliedConfig() != c0 {
		t.Fatalf("phase (b): post-refresh manager applied config = %p, want realigned C0 %p", mgr.AppliedConfig(), c0)
	}

	// Phase (c): DNS answer changes to 10.9.9.9 -> applyActiveConfig promotes C2.
	// A stale C0 refresh must fail closed, while the live C2 refresh publishes
	// an MTU change and preserves 10.9.9.9/32.
	setDNS(map[string][]string{
		"svc19361.example.com": {"10.9.9.9"},
	})
	publishedMu.Lock()
	publishedSnap = nil
	publishedMu.Unlock()
	c2 := runBackgroundApply()
	if c2 == nil || c2 == c0 || c2 == c1 {
		t.Fatalf("phase (c): changed-DNS apply did not produce distinct clone C2: c0=%p c1=%p c2=%p", c0, c1, c2)
	}
	if s.ActiveConfig() != c2 {
		t.Fatalf("phase (c): changed-DNS apply did not promote C2: active=%p want=%p", s.ActiveConfig(), c2)
	}
	if got := globalSvc15933(t, c2); !reflect.DeepEqual(got, []string{"10.9.9.9/32"}) {
		t.Fatalf("phase (c): promoted C2 DNS answer = %v, want [10.9.9.9/32]", got)
	}
	if err := netlink.LinkSetMTU(liveB, 1600); err != nil {
		t.Fatalf("phase (c): set dummy MTU 1600: %v", err)
	}
	mgrC2 := fixture.ManagerForTest()
	stalePub, staleErr := mgrC2.RefreshInterfaceRowsForLink(c0, "x19361")
	if staleErr != nil || stalePub || fixture.StateForTest().Sends != 0 || mgrC2.AppliedConfig() != c2 {
		t.Fatalf("phase (c): stale C0 refresh against C2 = (%t, %v), sends=%d applied=%p; want refused no-op",
			stalePub, staleErr, fixture.StateForTest().Sends, mgrC2.AppliedConfig())
	}
	published, err = d.refreshInterfaceRowsForLink(context.Background(), "x19361")
	if err != nil && !errors.Is(err, dataplane.ErrDataplaneNotArmed) {
		t.Fatalf("phase (c): refreshInterfaceRowsForLink unexpected error: %v", err)
	}
	if err == nil && !published {
		t.Fatal("phase (c): C2 link refresh did not publish MTU update")
	}
	if state := fixture.StateForTest(); state.Sends != 1 {
		t.Fatalf("phase (c): helper apply_snapshot sends = %d, want 1", state.Sends)
	}
	snapC2 := takePublishedSnap()
	assertPublishedRow19361(t, snapC2, idxB, 1600)
	if got := globalSvc15933(t, snapC2.Config); !reflect.DeepEqual(got, []string{"10.9.9.9/32"}) {
		t.Fatalf("phase (c): published snapshot DNS answer = %v, want preserved [10.9.9.9/32]", got)
	}
}
