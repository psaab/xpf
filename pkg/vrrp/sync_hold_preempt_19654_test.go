package vrrp

import (
	"net"
	"testing"
	"time"
)

func TestSyncHoldDisablePreemptOnlyDoesNotTakeoverOnRelease19654(t *testing.T) {
	m := NewManager()
	t.Cleanup(func() {
		_ = m.UpdateInstances(nil)
		m.Stop()
	})
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Index: 7, Name: name, MTU: 1500}, nil
	}
	m.openInstanceSocket = func(vi *vrrpInstance) error {
		vi.setLocalIP(net.IPv4(10, 0, 0, 1))
		vi.suppressGARP.Store(true)
		installFakeVIPNetlink(vi)
		return nil
	}
	m.runInstance = func(vi *vrrpInstance) {
		vi.setState(StateBackup)
		close(vi.stopped)
	}
	m.stopInstance = func(*vrrpInstance) {}

	m.SetSyncHold(30 * time.Second)
	defer m.ReleaseSyncHold()

	base := Instance{
		Interface:         "reth0.0",
		GroupID:           1,
		Priority:          200,
		Preempt:           true,
		AdvertiseInterval: 1000,
		VirtualAddresses:  []string{"10.0.0.254/24"},
	}
	if err := m.UpdateInstances([]*Instance{&base}); err != nil {
		t.Fatalf("initial UpdateInstances: %v", err)
	}

	key := instanceKey{iface: base.Interface, groupID: base.GroupID}
	m.mu.RLock()
	vi := m.instances[key]
	m.mu.RUnlock()
	if vi == nil {
		t.Fatal("instance was not created")
	}

	eff, des := vi.preemptSnapshot()
	if eff || !des {
		t.Fatalf("during initial hold: effective=%t desired=%t, want false/true", eff, des)
	}

	// Simulate observing a live lower-priority MASTER (100 < 200).
	vi.mu.Lock()
	vi.lastMasterPriority = 100
	vi.lastMasterSeen = time.Now()
	vi.mu.Unlock()

	// Commit ONLY disabling preemption while interface, VIPs, and priority stay identical.
	disabled := base
	disabled.Preempt = false
	if err := m.UpdateInstances([]*Instance{&disabled}); err != nil {
		t.Fatalf("preempt-only UpdateInstances: %v", err)
	}

	eff, des = vi.preemptSnapshot()
	if eff || des {
		t.Fatalf("after preempt-only disable during hold: effective=%t desired=%t, want false/false", eff, des)
	}

	masterDown, advert, preemptHold := longTimers(t)
	// Drain configUpdatedCh posted by UpdateInstances so the post-release
	// stepBackup deterministically selects preemptNowCh.
	if stop := vi.stepBackup(masterDown, advert, preemptHold); stop {
		t.Fatal("stepBackup (config update) returned stop=true unexpectedly")
	}

	// Release sync hold: must NOT restore stale true and must NOT promote over live master.
	if !m.ReleaseSyncHoldWithReason("bulk-sync-complete") {
		t.Fatal("ReleaseSyncHoldWithReason returned false, want true")
	}

	eff, des = vi.preemptSnapshot()
	if eff || des {
		t.Fatalf("after hold release: effective=%t desired=%t, want false/false", eff, des)
	}

	if stop := vi.stepBackup(masterDown, advert, preemptHold); stop {
		t.Fatal("stepBackup (hold release) returned stop=true unexpectedly")
	}
	if got := vi.getState(); got != StateBackup {
		t.Fatalf("state after hold release with preempt disabled = %s, want BACKUP", got)
	}
}

func TestSyncHoldEnablePreemptOnlyTakesEffectOnRelease19654(t *testing.T) {
	m := NewManager()
	t.Cleanup(func() {
		_ = m.UpdateInstances(nil)
		m.Stop()
	})
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Index: 7, Name: name, MTU: 1500}, nil
	}
	m.openInstanceSocket = func(vi *vrrpInstance) error {
		vi.setLocalIP(net.IPv4(10, 0, 0, 1))
		vi.suppressGARP.Store(true)
		installFakeVIPNetlink(vi)
		return nil
	}
	m.runInstance = func(vi *vrrpInstance) {
		vi.setState(StateBackup)
		close(vi.stopped)
	}
	m.stopInstance = func(*vrrpInstance) {}

	m.SetSyncHold(30 * time.Second)
	defer m.ReleaseSyncHold()

	base := Instance{
		Interface:         "reth0.0",
		GroupID:           2,
		Priority:          200,
		Preempt:           false,
		AdvertiseInterval: 1000,
		VirtualAddresses:  []string{"10.0.0.253/24"},
	}
	if err := m.UpdateInstances([]*Instance{&base}); err != nil {
		t.Fatalf("initial UpdateInstances: %v", err)
	}

	key := instanceKey{iface: base.Interface, groupID: base.GroupID}
	m.mu.RLock()
	vi := m.instances[key]
	m.mu.RUnlock()
	if vi == nil {
		t.Fatal("instance was not created")
	}

	vi.mu.Lock()
	vi.lastMasterPriority = 100
	vi.lastMasterSeen = time.Now()
	vi.mu.Unlock()

	// Enable preemption alone while still under sync hold: effective stays suppressed
	// until release, desired becomes true.
	enabled := base
	enabled.Preempt = true
	if err := m.UpdateInstances([]*Instance{&enabled}); err != nil {
		t.Fatalf("preempt-only enable UpdateInstances: %v", err)
	}

	eff, des := vi.preemptSnapshot()
	if eff || !des {
		t.Fatalf("after preempt-only enable during hold: effective=%t desired=%t, want false/true", eff, des)
	}

	masterDown, advert, preemptHold := longTimers(t)
	if stop := vi.stepBackup(masterDown, advert, preemptHold); stop {
		t.Fatal("stepBackup (config update) returned stop=true unexpectedly")
	}

	if !m.ReleaseSyncHoldWithReason("bulk-sync-complete") {
		t.Fatal("ReleaseSyncHoldWithReason returned false, want true")
	}

	eff, des = vi.preemptSnapshot()
	if !eff || !des {
		t.Fatalf("after hold release: effective=%t desired=%t, want true/true", eff, des)
	}

	if stop := vi.stepBackup(masterDown, advert, preemptHold); stop {
		t.Fatal("stepBackup (hold release) returned stop=true unexpectedly")
	}
	if got := vi.getState(); got != StateMaster {
		t.Fatalf("state after hold release with preempt enabled = %s, want MASTER", got)
	}
}
