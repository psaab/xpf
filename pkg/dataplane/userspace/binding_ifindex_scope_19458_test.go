package userspace

import (
	"sync"
	"testing"
	"time"
)

// #19458: BindingIfindexScope exposes a lock-free snapshot of AF_XDP-bound
// physical parents (from retained ConfigSnapshot + live BindingStatus) and
// logical child -> parent mappings so SNMP ifTable/ifXTable fails closed on
// logical children without contending with Manager.mu.
func TestBindingIfindexScopeLockFreeAndPublished19458(t *testing.T) {
	m := New()
	adapter := NewLegacyDataPlaneAdapter(m)

	snap := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{Name: "ge-0/0/1", LinuxName: "ge-0-0-1", Ifindex: 6, Zone: "trust"},
			// Unit-0 collapsed onto parent: NOT a distinct logical child.
			{Name: "ge-0/0/1.0", LinuxName: "ge-0-0-1", Ifindex: 6, ParentIfindex: 6, Zone: "trust", IsUnit: true},
			// Zoned VLAN child on ge-0-0-2 -> binds parent ifindex 5.
			{Name: "ge-0/0/2.80", LinuxName: "ge-0-0-2.80", ParentLinuxName: "ge-0-0-2", Ifindex: 10, ParentIfindex: 5, VLANID: 80, Zone: "wan", IsUnit: true},
			// Disabled/unzoned sibling child on ge-0-0-2 -> still mapped to parent 5.
			{Name: "ge-0/0/2.90", LinuxName: "ge-0-0-2.90", ParentLinuxName: "ge-0-0-2", Ifindex: 11, ParentIfindex: 5, VLANID: 90, AdminDisabled: true, IsUnit: true},
			// Logical-only synthetic row must not populate ChildParentByIfindex.
			{Name: "reth0.80", LinuxName: "ge-0-0-2.80", ParentLinuxName: "ge-0-0-2", Ifindex: 15, ParentIfindex: 5, VLANID: 80, Zone: "wan", LogicalOnly: true},
			// Management NIC + management VLAN (unzoned / non-AF_XDP): NOT bound.
			{Name: "fxp0", LinuxName: "fxp0", Ifindex: 2},
			{Name: "fxp0.100", LinuxName: "fxp0.100", ParentLinuxName: "fxp0", Ifindex: 20, ParentIfindex: 2, VLANID: 100, IsUnit: true},
		},
		Fabrics: []FabricSnapshot{
			{Name: "fab0", ParentInterface: "ge-0/0/0", ParentLinuxName: "ge-0-0-0", ParentIfindex: 4, OverlayLinux: "fab0", OverlayIfindex: 14},
		},
	}
	status := &ProcessStatus{
		PID: 4321,
		Bindings: []BindingStatus{
			{Ifindex: 5},
			{Ifindex: 7}, // extra live binding not in snapshot -> unioned via CoW
		},
	}
	m.SeedInterfaceCountersStateForTest(status, snap)

	// Hold m.mu to prove BindingIfindexScope is strictly lock-free (never stalls
	// SNMP polls behind a helper control-socket round trip holding m.mu).
	m.mu.Lock()
	done := make(chan BindingIfindexScope, 1)
	go func() {
		done <- adapter.BindingIfindexScope()
	}()
	var scope BindingIfindexScope
	select {
	case scope = <-done:
	case <-time.After(time.Second):
		m.mu.Unlock()
		t.Fatal("BindingIfindexScope blocked while Manager.mu was held")
	}
	m.mu.Unlock()

	for _, wantParent := range []int{4, 5, 6, 7} {
		if _, ok := scope.BoundParents[wantParent]; !ok {
			t.Errorf("BoundParents missing expected ifindex %d: %v", wantParent, scope.BoundParents)
		}
	}
	for _, notParent := range []int{2, 10, 11, 14, 15, 20} {
		if _, ok := scope.BoundParents[notParent]; ok {
			t.Errorf("BoundParents unexpectedly contains non-parent ifindex %d: %v", notParent, scope.BoundParents)
		}
	}
	wantChildren := map[int]int{10: 5, 11: 5, 14: 4, 20: 2}
	for childIdx, wantParent := range wantChildren {
		if got := scope.ChildParentByIfindex[childIdx]; got != wantParent {
			t.Errorf("ChildParentByIfindex[%d] = %d, want %d", childIdx, got, wantParent)
		}
	}
	if _, ok := scope.ChildParentByIfindex[6]; ok {
		t.Errorf("collapsed unit-0 ifindex 6 must not appear in ChildParentByIfindex: %v", scope.ChildParentByIfindex)
	}
	if _, ok := scope.ChildParentByIfindex[15]; ok {
		t.Errorf("LogicalOnly row ifindex 15 must not appear in ChildParentByIfindex: %v", scope.ChildParentByIfindex)
	}

	// Pin CoW immutability: clearing ONLY helper status must drop live binding 7
	// from BoundParents (proving the prior merge did not mutate snapView.BoundParents)
	// while retaining snapshot parents 4, 5, 6.
	m.SeedInterfaceCountersStateForTest(nil, snap)
	afterStatusClear := adapter.BindingIfindexScope()
	if _, ok := afterStatusClear.BoundParents[7]; ok {
		t.Fatalf("live binding 7 leaked into immutable snapshot BoundParents: %v", afterStatusClear.BoundParents)
	}
	for _, wantParent := range []int{4, 5, 6} {
		if _, ok := afterStatusClear.BoundParents[wantParent]; !ok {
			t.Errorf("after clearing status, BoundParents missing %d: %v", wantParent, afterStatusClear.BoundParents)
		}
	}

	// Clearing state via SeedInterfaceCountersStateForTest(nil, nil) clears the scope.
	m.SeedInterfaceCountersStateForTest(nil, nil)
	cleared := adapter.BindingIfindexScope()
	if len(cleared.BoundParents) != 0 || len(cleared.ChildParentByIfindex) != 0 {
		t.Fatalf("cleared BindingIfindexScope = %+v, want empty", cleared)
	}
}

// #19458: Close() and Teardown() must clear BindingIfindexScope and latch it
// off so subsequent retained-only folds (m.proc == nil) cannot resurrect
// torn-down AF_XDP parent bindings, while a later live publish re-arms it.
func TestBindingIfindexScopeCloseAndTeardownClearAndLatch19458(t *testing.T) {
	snap := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{Name: "ge-0/0/2.80", LinuxName: "ge-0-0-2.80", ParentLinuxName: "ge-0-0-2", Ifindex: 10, ParentIfindex: 5, VLANID: 80, Zone: "wan", IsUnit: true},
		},
		Fabrics: []FabricSnapshot{
			{Name: "fab0", ParentInterface: "ge-0/0/0", ParentLinuxName: "ge-0-0-0", ParentIfindex: 4, OverlayLinux: "fab0", OverlayIfindex: 14},
		},
	}
	status := &ProcessStatus{PID: 4321, Bindings: []BindingStatus{{Ifindex: 5}}}

	t.Run("Close clears and blocks retained-only resurrection", func(t *testing.T) {
		m := New()
		adapter := NewLegacyDataPlaneAdapter(m)
		m.SeedInterfaceCountersStateForTest(status, snap)
		if got := adapter.BindingIfindexScope(); len(got.BoundParents) == 0 {
			t.Fatalf("pre-Close scope unexpectedly empty: %+v", got)
		}
		if err := m.Close(); err != nil {
			t.Fatalf("Close(): %v", err)
		}
		if got := adapter.BindingIfindexScope(); len(got.BoundParents) != 0 || len(got.ChildParentByIfindex) != 0 {
			t.Fatalf("post-Close scope = %+v, want empty", got)
		}
		// Retained-only fold (m.proc == nil) must NOT resurrect torn-down bindings.
		m.mu.Lock()
		m.publishBindingIfindexViewIfActiveLocked()
		m.persistResolvedFabricsLocked([]FabricSnapshot{
			{Name: "fab0", ParentInterface: "ge-0/0/0", ParentLinuxName: "ge-0-0-0", ParentIfindex: 8, OverlayLinux: "fab0", OverlayIfindex: 18},
		})
		m.mu.Unlock()
		if got := adapter.BindingIfindexScope(); len(got.BoundParents) != 0 || len(got.ChildParentByIfindex) != 0 {
			t.Fatalf("retained-only fold after Close resurrected scope: %+v", got)
		}
		// A live publish re-arms the view.
		m.mu.Lock()
		m.publishBindingIfindexViewLocked()
		m.mu.Unlock()
		if got := adapter.BindingIfindexScope(); len(got.BoundParents) == 0 {
			t.Fatalf("live publish after Close did not re-arm scope: %+v", got)
		}
	})

	t.Run("Teardown clears and blocks retained-only resurrection", func(t *testing.T) {
		// Construct Manager without bpfShim so Teardown() exercises Manager's
		// own clear/latch path without touching host /sys/fs/bpf.
		m := &Manager{expectedPolicyCount: -1}
		adapter := NewLegacyDataPlaneAdapter(m)
		m.SeedInterfaceCountersStateForTest(status, snap)
		if got := adapter.BindingIfindexScope(); len(got.BoundParents) == 0 {
			t.Fatalf("pre-Teardown scope unexpectedly empty: %+v", got)
		}
		if err := m.Teardown(); err != nil {
			t.Fatalf("Teardown(): %v", err)
		}
		if got := adapter.BindingIfindexScope(); len(got.BoundParents) != 0 || len(got.ChildParentByIfindex) != 0 {
			t.Fatalf("post-Teardown scope = %+v, want empty", got)
		}
		m.mu.Lock()
		m.publishBindingIfindexViewIfActiveLocked()
		m.mu.Unlock()
		if got := adapter.BindingIfindexScope(); len(got.BoundParents) != 0 || len(got.ChildParentByIfindex) != 0 {
			t.Fatalf("retained-only fold after Teardown resurrected scope: %+v", got)
		}
	})
}

// #19458: nil receivers and nil-manager adapters return an empty scope safely.
func TestBindingIfindexScopeNilReceivers19458(t *testing.T) {
	var nilMgr *Manager
	if got := nilMgr.BindingIfindexScope(); len(got.BoundParents) != 0 || len(got.ChildParentByIfindex) != 0 {
		t.Fatalf("(*Manager)(nil).BindingIfindexScope() = %+v, want empty", got)
	}
	var nilAdapter *LegacyDataPlaneAdapter
	if got := nilAdapter.BindingIfindexScope(); len(got.BoundParents) != 0 || len(got.ChildParentByIfindex) != 0 {
		t.Fatalf("(*LegacyDataPlaneAdapter)(nil).BindingIfindexScope() = %+v, want empty", got)
	}
	emptyAdapter := NewLegacyDataPlaneAdapter(nil)
	if got := emptyAdapter.BindingIfindexScope(); len(got.BoundParents) != 0 || len(got.ChildParentByIfindex) != 0 {
		t.Fatalf("NewLegacyDataPlaneAdapter(nil).BindingIfindexScope() = %+v, want empty", got)
	}
}

// #19458: concurrent -race reader/writer stress test across snapshot updates,
// fabric writebacks, helper status publications/clears, and CoW binding merges.
func TestBindingIfindexScopeConcurrentRace19458(t *testing.T) {
	m := New()
	adapter := NewLegacyDataPlaneAdapter(m)

	snapA := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{Name: "ge-0/0/2.80", LinuxName: "ge-0-0-2.80", ParentLinuxName: "ge-0-0-2", Ifindex: 10, ParentIfindex: 5, VLANID: 80, Zone: "wan", IsUnit: true},
		},
		Fabrics: []FabricSnapshot{
			{Name: "fab0", ParentInterface: "ge-0/0/0", ParentLinuxName: "ge-0-0-0", ParentIfindex: 4, OverlayLinux: "fab0", OverlayIfindex: 14},
		},
	}
	snapB := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{Name: "ge-0/0/3.50", LinuxName: "ge-0-0-3.50", ParentLinuxName: "ge-0-0-3", Ifindex: 20, ParentIfindex: 6, VLANID: 50, Zone: "trust", IsUnit: true},
		},
	}

	stop := make(chan struct{})
	var readerWg, writerWg sync.WaitGroup

	// Multiple concurrent readers iterating every returned map entry.
	for r := 0; r < 4; r++ {
		readerWg.Add(1)
		go func() {
			defer readerWg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				sc := adapter.BindingIfindexScope()
				for k := range sc.BoundParents {
					_ = k
				}
				for child, parent := range sc.ChildParentByIfindex {
					_ = child + parent
				}
			}
		}()
	}

	// Writer 1: snapshot publishes + persistResolvedFabricsLocked updates.
	writerWg.Add(1)
	go func() {
		defer writerWg.Done()
		for i := 0; i < 200; i++ {
			m.mu.Lock()
			if i%2 == 0 {
				cp := *snapA
				m.lastSnapshot = &cp
				m.publishBindingIfindexViewLocked()
				m.persistResolvedFabricsLocked([]FabricSnapshot{
					{Name: "fab0", ParentInterface: "ge-0/0/0", ParentLinuxName: "ge-0-0-0", ParentIfindex: 4 + (i % 2), OverlayLinux: "fab0", OverlayIfindex: 14},
				})
			} else {
				cp := *snapB
				m.lastSnapshot = &cp
				m.publishBindingIfindexViewLocked()
			}
			m.mu.Unlock()
		}
	}()

	// Writer 2: concurrent helperStatusView publish/clear with extra live bindings.
	writerWg.Add(1)
	go func() {
		defer writerWg.Done()
		for i := 0; i < 200; i++ {
			if i%3 == 0 {
				m.helperStatusView.Store(nil)
			} else {
				st := ProcessStatus{
					PID:      4321,
					Bindings: []BindingStatus{{Ifindex: 5}, {Ifindex: 7 + (i % 3)}},
				}
				m.helperStatusView.Store(&st)
			}
		}
	}()

	writerWg.Wait()
	close(stop)
	readerWg.Wait()
}
