package dhcp

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestDHCPv6ClientStopAndReconcileDeprecatePD20382(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	clk := pinDHCPClock19266(t, t0)

	m := NewManagerForTesting(nil)
	m.nowForTest = clk.now
	m.removeAddressForTest = func(string, *Lease) {}

	key := clientKey{iface: "wan0", family: AFInet6}
	prefix := netip.MustParsePrefix("2001:db8:5000::/56")
	opts := &DHCPv6Options{
		IATypes:  []string{"ia-pd"},
		RAIface:  "lan0",
		PDSubLen: 64,
	}
	m.SetDHCPv6Options("wan0", opts)

	pd := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            prefix,
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          t0,
	}
	lease := &Lease{Interface: "wan0", Family: AFInet6, LeaseTime: time.Hour, Obtained: t0}
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("commitLease: %v", err)
	}
	disarmRecompile(m)

	// 1. Reconcile removes the DHCPv6-PD client stanza completely (PD-only LAN):
	// live PDs clear, departed PD transitions into DeprecatedDelegatedPrefixesForRA
	// with PreferredLifetime=0 and prior RAIface/SubPrefLen intact even after
	// m.v6opts["wan0"] is deleted.
	clk.set(t0.Add(60 * time.Second))
	done := make(chan struct{})
	dc := &dhcpClient{
		cancel: func() { close(done) },
		done:   done,
	}
	m.mu.Lock()
	m.clients[key] = dc
	m.mu.Unlock()

	m.Reconcile(nil) // removes wan0 DHCPv6 client

	live, dep := m.DelegatedAndDeprecatedPrefixesForRA()
	if len(live) != 0 {
		t.Fatalf("live PDs after Reconcile removal = %+v, want empty", live)
	}
	if len(dep) != 1 {
		t.Fatalf("deprecated PDs after Reconcile removal = %+v, want 1", dep)
	}
	if dep[0].Prefix != prefix || dep[0].RAIface != "lan0" || dep[0].SubPrefLen != 64 || dep[0].PreferredLifetime != 0 || dep[0].ValidLifetime != 3540*time.Second {
		t.Fatalf("deprecated PD = %+v, want prefix=%s ra=lan0 sub=64 pref=0 valid=3540s", dep[0], prefix)
	}
	if !recompileArmed(m) {
		t.Fatal("Reconcile stopping DHCPv6-PD client did not arm recompile")
	}
	disarmRecompile(m)

	// 2. Re-delegating the exact same prefix on restart immediately cancels
	// deprecation (no spurious PreferredLifetime=0 for a live prefix).
	m.SetDHCPv6Options("wan0", opts)
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("re-commitLease: %v", err)
	}
	live, dep = m.DelegatedAndDeprecatedPrefixesForRA()
	if len(live) != 1 || len(dep) != 0 {
		t.Fatalf("after re-delegation: live=%+v dep=%+v, want 1 live and 0 deprecated", live, dep)
	}

	// 3. Client cancel via finishClient (e.g. Renew restart) deprecates live PD
	// instead of silently wiping it.
	disarmRecompile(m)
	dc2 := &dhcpClient{cancel: func() {}, done: make(chan struct{})}
	m.mu.Lock()
	m.clients[key] = dc2
	m.mu.Unlock()
	m.finishClient(key, dc2)

	live, dep = m.DelegatedAndDeprecatedPrefixesForRA()
	if len(live) != 0 || len(dep) != 1 || dep[0].Prefix != prefix || dep[0].PreferredLifetime != 0 {
		t.Fatalf("after finishClient: live=%+v dep=%+v, want 0 live and 1 deprecated pref=0", live, dep)
	}
	if !recompileArmed(m) {
		t.Fatal("finishClient deprecating live PD did not arm recompile")
	}

	// Clean up timers via StopAll.
	m.StopAll()
	if got := m.DeprecatedDelegatedPrefixesForRA(); len(got) != 0 {
		t.Fatalf("deprecated PDs after StopAll = %+v, want empty", got)
	}
}

func TestDeprecatedPDPruneTimerDelayZeroAndQuiesce20382(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	clk := pinDHCPClock19266(t, t0)

	var recompileFired atomic.Bool
	m := NewManagerForTesting(nil)
	m.onAddressChange = func() { recompileFired.Store(true) }
	defer func() {
		m.QuiesceWithTimeout(time.Second)
		m.StopAll()
	}()

	prefix := netip.MustParsePrefix("2001:db8:5001::/56")
	m.mu.Lock()
	m.deprecatedPDs["wan0"] = []deprecatedPD{{
		dp: DelegatedPrefix{
			Interface:         "wan0",
			Prefix:            prefix,
			PreferredLifetime: 0,
			ValidLifetime:     60 * time.Second,
			Obtained:          t0,
		},
		raIface:    "lan0",
		subPrefLen: 64,
	}}
	// Advance clock to exact expiry so scheduleDeprecatedPDPruneLocked arms a
	// delay==0 timer (exercises concurrent AfterFunc fire vs map store under -race).
	clk.set(t0.Add(60 * time.Second))
	m.scheduleDeprecatedPDPruneLocked("wan0")
	m.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		remaining := len(m.deprecatedPDs["wan0"])
		m.mu.Unlock()
		if remaining == 0 && (recompileArmed(m) || recompileFired.Load()) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	m.mu.Lock()
	remaining := len(m.deprecatedPDs["wan0"])
	m.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("delay==0 prune timer left %d expired deprecated PD(s), want 0", remaining)
	}
	if !recompileArmed(m) && !recompileFired.Load() {
		t.Fatal("delay==0 prune timer pruned deprecated PD without arming recompile")
	}

	// QuiesceBegin must stop pending prune timers and prevent new ones from arming.
	clk.set(t0)
	m.mu.Lock()
	m.deprecatedPDs["wan0"] = []deprecatedPD{{
		dp: DelegatedPrefix{
			Interface:         "wan0",
			Prefix:            prefix,
			PreferredLifetime: 0,
			ValidLifetime:     300 * time.Second,
			Obtained:          t0,
		},
		raIface:    "lan0",
		subPrefLen: 64,
	}}
	m.scheduleDeprecatedPDPruneLocked("wan0")
	if len(m.deprecatedPruneTimers) != 1 {
		m.mu.Unlock()
		t.Fatalf("expected 1 armed prune timer before QuiesceBegin, got %d", len(m.deprecatedPruneTimers))
	}
	m.mu.Unlock()

	m.QuiesceBegin()

	m.mu.Lock()
	if got := len(m.deprecatedPruneTimers); got != 0 {
		m.mu.Unlock()
		t.Fatalf("QuiesceBegin left %d deprecated prune timer(s) armed, want 0", got)
	}
	m.scheduleDeprecatedPDPruneLocked("wan0")
	if got := len(m.deprecatedPruneTimers); got != 0 {
		m.mu.Unlock()
		t.Fatalf("scheduleDeprecatedPDPruneLocked armed %d timer(s) while quiesced, want 0", got)
	}
	m.mu.Unlock()
}
