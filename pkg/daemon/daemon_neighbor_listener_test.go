// Tests for the #1197 neighbor listener filter and force-probe
// tier classification logic. These cover the pure logic; the
// netlink subscription itself requires a live kernel and is
// covered by manual repro + smoke matrix.
package daemon

import (
	"net"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/vishvananda/netlink"
)

func TestProbeTierClassification(t *testing.T) {
	tests := []struct {
		name        string
		state       uint16
		criticality int
		want        int
	}{
		{"NUD_NONE (state==0) is tier 1", 0, criticalityNormal, 1},
		{"NUD_NONE fabric still tier 1", 0, criticalityFabric, 1},
		{"STALE is tier 1", uint16(netlink.NUD_STALE), criticalityNormal, 1},
		{"PROBE is tier 1", uint16(netlink.NUD_PROBE), criticalityNormal, 1},
		{"DELAY is tier 1", uint16(netlink.NUD_DELAY), criticalityNormal, 1},
		{"FAILED is tier 1", uint16(netlink.NUD_FAILED), criticalityNormal, 1},
		{"INCOMPLETE is tier 1", uint16(netlink.NUD_INCOMPLETE), criticalityNormal, 1},
		{"REACHABLE+fabric is tier 2", uint16(netlink.NUD_REACHABLE), criticalityFabric, 2},
		{"REACHABLE+next-hop is tier 2", uint16(netlink.NUD_REACHABLE), criticalityNextHop, 2},
		{"REACHABLE+normal is tier 3", uint16(netlink.NUD_REACHABLE), criticalityNormal, 3},
		{"PERMANENT+normal is tier 3", uint16(netlink.NUD_PERMANENT), criticalityNormal, 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := probeTier(tc.state, tc.criticality)
			if got != tc.want {
				t.Errorf("probeTier(%v, %v) = %d, want %d",
					tc.state, tc.criticality, got, tc.want)
			}
		})
	}
}
func TestForceProbeRoundRobinReachesGatewayWithinBoundedTicks(t *testing.T) {
	const (
		neighborCount = 1001
		probeCap      = 256
		maxTicks      = 5
	)
	targets := make([]probeTarget, neighborCount)
	for i := range targets {
		targets[i] = probeTarget{
			ip:          net.IPv4(10, byte(i>>8), byte(i), 1),
			linkIndex:   1,
			state:       uint16(netlink.NUD_STALE),
			criticality: criticalityNormal,
		}
	}
	gateway := net.ParseIP("192.0.2.1")
	targets[neighborCount-1].ip = gateway
	sortProbeTargets(targets)

	d := &Daemon{}
	for range maxTicks {
		start, count := d.forceProbeWindow(len(targets), probeCap)
		for i := range count {
			index := start + i
			if index >= len(targets) {
				index -= len(targets)
			}
			if targets[index].ip.Equal(gateway) {
				return
			}
		}
	}
	t.Fatalf("gateway was not selected within %d probe ticks", maxTicks)
}

func TestForceProbeTargetsSortDeterministically(t *testing.T) {
	makeTarget := func(ip string, linkIndex int) probeTarget {
		return probeTarget{
			ip:          net.ParseIP(ip),
			linkIndex:   linkIndex,
			state:       uint16(netlink.NUD_STALE),
			criticality: criticalityNormal,
		}
	}
	first := []probeTarget{
		makeTarget("192.0.2.3", 2),
		makeTarget("192.0.2.2", 1),
		makeTarget("192.0.2.1", 1),
	}
	second := []probeTarget{
		first[2],
		first[0],
		first[1],
	}

	sortProbeTargets(first)
	sortProbeTargets(second)
	for i := range first {
		if first[i].linkIndex != second[i].linkIndex ||
			!first[i].ip.Equal(second[i].ip) {
			t.Fatalf("different source orders produced different probe targets at %d: %v vs %v",
				i, first[i], second[i])
		}
	}
	if got, want := first[0].ip.String(), "192.0.2.1"; got != want {
		t.Fatalf("first sorted target IP = %s, want %s", got, want)
	}
	if got, want := first[1].ip.String(), "192.0.2.2"; got != want {
		t.Fatalf("second sorted target IP = %s, want %s", got, want)
	}
	if got, want := first[2].linkIndex, 2; got != want {
		t.Fatalf("third sorted target link index = %d, want %d", got, want)
	}
}

func TestUsableNUDMask(t *testing.T) {
	cases := []struct {
		name   string
		state  int
		usable bool
	}{
		{"REACHABLE usable", netlink.NUD_REACHABLE, true},
		{"STALE usable", netlink.NUD_STALE, true},
		{"DELAY usable", netlink.NUD_DELAY, true},
		{"PROBE usable", netlink.NUD_PROBE, true},
		{"PERMANENT usable", netlink.NUD_PERMANENT, true},
		{"NOARP NOT usable", netlink.NUD_NOARP, false},
		{"FAILED NOT usable", netlink.NUD_FAILED, false},
		{"INCOMPLETE NOT usable", netlink.NUD_INCOMPLETE, false},
		{"NUD_NONE (0) NOT in mask", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.state&usableNUD != 0
			if got != tc.usable {
				t.Errorf("state=%v: usableNUD bit = %v, want %v",
					tc.state, got, tc.usable)
			}
		})
	}
}

// (Older stub types removed; superseded by stubProviderForListener
// below which implements the real neighborSnapshotProvider interface
// and supports the TestShouldTriggerRegen suite.)

func TestNeighborListenerNUDStateBitmaskCoverage(t *testing.T) {
	// Sanity: documented learnedMask in the plan must match
	// usableNUD constant. NOARP is excluded because it is not a resolved
	// unicast neighbor suitable for forwarding.
	expected := netlink.NUD_REACHABLE | netlink.NUD_STALE |
		netlink.NUD_DELAY | netlink.NUD_PROBE | netlink.NUD_PERMANENT
	if usableNUD != expected {
		t.Errorf("usableNUD = %x, want %x", usableNUD, expected)
	}
	// NUD_NONE must NOT be in mask
	if usableNUD&0 != 0 {
		t.Error("usableNUD must not include NUD_NONE")
	}
	// FAILED, INCOMPLETE must NOT be in mask
	if usableNUD&netlink.NUD_FAILED != 0 {
		t.Error("usableNUD must not include NUD_FAILED")
	}
	if usableNUD&netlink.NUD_INCOMPLETE != 0 {
		t.Error("usableNUD must not include NUD_INCOMPLETE")
	}
	if usableNUD&netlink.NUD_NOARP != 0 {
		t.Error("usableNUD must not include NUD_NOARP")
	}
}

func TestNeighborListenerEventTypes(t *testing.T) {
	// Sanity: confirm the syscall constants we depend on.
	if syscall.RTM_NEWNEIGH == 0 || syscall.RTM_DELNEIGH == 0 {
		t.Skip("RTM_NEWNEIGH/RTM_DELNEIGH constants unavailable on this platform")
	}
	if syscall.RTM_NEWNEIGH == syscall.RTM_DELNEIGH {
		t.Error("RTM_NEWNEIGH and RTM_DELNEIGH must differ")
	}
}

// stubProviderForListener implements neighborSnapshotProvider for
// shouldTriggerRegen tests. Wraps a small in-memory map.
type stubProviderForListener struct {
	regenCount int
	entries    map[neighborProbeKey]*userspace.NeighborSnapshot
}

type neighborProbeKey struct {
	ifindex int
	ip      string
}

func (s *stubProviderForListener) RegenerateNeighborSnapshot() { s.regenCount++ }
func (s *stubProviderForListener) SnapshotHasIfindex(int) bool { return true }
func (s *stubProviderForListener) IsMonitoredIfindex(int) bool { return true }
func (s *stubProviderForListener) LookupSnapshotNeighbor(ifindex int, ip net.IP) *userspace.NeighborSnapshot {
	if s.entries == nil {
		return nil
	}
	return s.entries[neighborProbeKey{ifindex, ip.String()}]
}

// withStubProvider runs body with a fresh stub provider. Tests
// invoke shouldTriggerRegenWithProvider directly with the stub
// rather than going through the published dataplane (which expects the full
// dataplane.DataPlane interface).
func withStubProvider(t *testing.T, fn func(p *stubProviderForListener)) {
	t.Helper()
	p := &stubProviderForListener{
		entries: make(map[neighborProbeKey]*userspace.NeighborSnapshot),
	}
	fn(p)
}

// TestShouldTriggerRegen exercises the full forwarding-effective
// diff decision tree per Copilot review #4. Covers MAC change,
// RTM_DELNEIGH, same-MAC same-state churn (ignored), transition
// to FAILED/INCOMPLETE, NEW publishable entry, NEW unusable entry.
func TestShouldTriggerRegen(t *testing.T) {
	mkUpdate := func(ev uint16, ifindex int, ip net.IP, mac net.HardwareAddr, state int) netlink.NeighUpdate {
		return netlink.NeighUpdate{
			Type: ev,
			Neigh: netlink.Neigh{
				LinkIndex:    ifindex,
				IP:           ip,
				HardwareAddr: mac,
				State:        state,
			},
		}
	}
	parseMAC := func(s string) net.HardwareAddr {
		m, _ := net.ParseMAC(s)
		return m
	}

	t.Run("RTM_DELNEIGH always triggers", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			u := mkUpdate(syscall.RTM_DELNEIGH, 5, net.ParseIP("10.0.0.1"), nil, 0)
			if !shouldTriggerRegenWithProvider(u, p) {
				t.Error("RTM_DELNEIGH should always trigger")
			}
		})
	})

	t.Run("MAC change triggers", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			ip := net.ParseIP("10.0.0.1")
			p.entries[neighborProbeKey{5, "10.0.0.1"}] = &userspace.NeighborSnapshot{
				Ifindex: 5, IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:aa",
			}
			u := mkUpdate(syscall.RTM_NEWNEIGH, 5, ip, parseMAC("bb:bb:bb:bb:bb:bb"), netlink.NUD_REACHABLE)
			if !shouldTriggerRegenWithProvider(u, p) {
				t.Error("MAC change should trigger")
			}
		})
	})

	t.Run("same-MAC REACHABLE→STALE churn ignored", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			ip := net.ParseIP("10.0.0.1")
			mac := parseMAC("aa:aa:aa:aa:aa:aa")
			p.entries[neighborProbeKey{5, "10.0.0.1"}] = &userspace.NeighborSnapshot{
				Ifindex: 5, IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:aa",
			}
			u := mkUpdate(syscall.RTM_NEWNEIGH, 5, ip, mac, netlink.NUD_STALE)
			if shouldTriggerRegenWithProvider(u, p) {
				t.Error("same-MAC REACHABLE→STALE should NOT trigger (aging churn)")
			}
		})
	})

	t.Run("transition to FAILED triggers", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			ip := net.ParseIP("10.0.0.1")
			mac := parseMAC("aa:aa:aa:aa:aa:aa")
			p.entries[neighborProbeKey{5, "10.0.0.1"}] = &userspace.NeighborSnapshot{
				Ifindex: 5, IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:aa",
			}
			u := mkUpdate(syscall.RTM_NEWNEIGH, 5, ip, mac, netlink.NUD_FAILED)
			if !shouldTriggerRegenWithProvider(u, p) {
				t.Error("transition to FAILED should trigger (entry becomes unusable)")
			}
		})
	})
	t.Run("transition to NOARP triggers", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			ip := net.ParseIP("10.0.0.1")
			mac := parseMAC("aa:aa:aa:aa:aa:aa")
			p.entries[neighborProbeKey{5, "10.0.0.1"}] = &userspace.NeighborSnapshot{
				Ifindex: 5, IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:aa",
			}
			u := mkUpdate(syscall.RTM_NEWNEIGH, 5, ip, mac, netlink.NUD_NOARP)
			if !shouldTriggerRegenWithProvider(u, p) {
				t.Error("transition to NOARP should trigger snapshot removal")
			}
		})
	})

	t.Run("transition to INCOMPLETE triggers", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			ip := net.ParseIP("10.0.0.1")
			mac := parseMAC("aa:aa:aa:aa:aa:aa")
			p.entries[neighborProbeKey{5, "10.0.0.1"}] = &userspace.NeighborSnapshot{
				Ifindex: 5, IP: "10.0.0.1", MAC: "aa:aa:aa:aa:aa:aa",
			}
			u := mkUpdate(syscall.RTM_NEWNEIGH, 5, ip, mac, netlink.NUD_INCOMPLETE)
			if !shouldTriggerRegenWithProvider(u, p) {
				t.Error("transition to INCOMPLETE should trigger")
			}
		})
	})

	t.Run("new entry with usable state and MAC triggers", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			ip := net.ParseIP("10.0.0.99")
			mac := parseMAC("aa:aa:aa:aa:aa:aa")
			u := mkUpdate(syscall.RTM_NEWNEIGH, 5, ip, mac, netlink.NUD_REACHABLE)
			if !shouldTriggerRegenWithProvider(u, p) {
				t.Error("new publishable entry should trigger")
			}
		})
	})

	t.Run("new entry without MAC does not trigger", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			ip := net.ParseIP("10.0.0.99")
			u := mkUpdate(syscall.RTM_NEWNEIGH, 5, ip, nil, netlink.NUD_INCOMPLETE)
			if shouldTriggerRegenWithProvider(u, p) {
				t.Error("new INCOMPLETE entry without MAC should NOT trigger")
			}
		})
	})

	t.Run("composite REACHABLE|FAILED for new entry does not trigger", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			ip := net.ParseIP("10.0.0.99")
			mac := parseMAC("aa:aa:aa:aa:aa:aa")
			u := mkUpdate(syscall.RTM_NEWNEIGH, 5, ip, mac, netlink.NUD_REACHABLE|netlink.NUD_FAILED)
			if shouldTriggerRegenWithProvider(u, p) {
				t.Error("composite REACHABLE|FAILED should NOT trigger as usable new entry")
			}
		})
	})
	t.Run("composite REACHABLE|NOARP for new entry does not trigger", func(t *testing.T) {
		withStubProvider(t, func(p *stubProviderForListener) {
			ip := net.ParseIP("10.0.0.99")
			mac := parseMAC("aa:aa:aa:aa:aa:aa")
			u := mkUpdate(syscall.RTM_NEWNEIGH, 5, ip, mac, netlink.NUD_REACHABLE|netlink.NUD_NOARP)
			if shouldTriggerRegenWithProvider(u, p) {
				t.Error("composite REACHABLE|NOARP must not publish as usable")
			}
		})
	})
}

// TestCompositeNUDStateUnusable verifies that usable bits combined with any
// known-unusable bit are rejected by the listener.
func TestCompositeNUDStateUnusable(t *testing.T) {
	tests := []struct {
		name   string
		state  int
		usable bool
	}{
		{
			"REACHABLE alone is usable",
			netlink.NUD_REACHABLE,
			true,
		},
		{
			"REACHABLE|FAILED composite is NOT usable",
			netlink.NUD_REACHABLE | netlink.NUD_FAILED,
			false,
		},
		{
			"STALE|INCOMPLETE composite is NOT usable",
			netlink.NUD_STALE | netlink.NUD_INCOMPLETE,
			false,
		},
		{
			"PERMANENT alone is usable",
			netlink.NUD_PERMANENT,
			true,
		},
		{
			"PERMANENT|FAILED is NOT usable",
			netlink.NUD_PERMANENT | netlink.NUD_FAILED,
			false,
		},
		{
			"NOARP alone is NOT usable",
			netlink.NUD_NOARP,
			false,
		},
		{
			"REACHABLE|NOARP composite is NOT usable",
			netlink.NUD_REACHABLE | netlink.NUD_NOARP,
			false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Mirror the logic in shouldTriggerRegen.
			usable := tc.state&usableNUD != 0 &&
				tc.state&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE|netlink.NUD_NOARP) == 0
			if usable != tc.usable {
				t.Errorf("state=%v: composite usable check = %v, want %v",
					tc.state, usable, tc.usable)
			}
		})
	}
}

func TestNeighborProbeMaxTargetsValidation_17330(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"900", 900},
		{"1", 1},
		{"65536", 65536},
		{"65537", neighborProbeMaxTargetsDefault},
		{"15m", neighborProbeMaxTargetsDefault},
		{"900s", neighborProbeMaxTargetsDefault},
		{"10 minutes", neighborProbeMaxTargetsDefault},
		{"4294967297", neighborProbeMaxTargetsDefault},
		{"2147483648", neighborProbeMaxTargetsDefault},
		{"-1", neighborProbeMaxTargetsDefault},
		{"0", neighborProbeMaxTargetsDefault},
		{"", neighborProbeMaxTargetsDefault},
	}

	for _, tc := range cases {
		t.Run("raw="+tc.raw, func(t *testing.T) {
			t.Setenv(neighborProbeMaxTargetsEnv, tc.raw)
			t.Setenv(neighborProbeMaxTargetsLegacyEnv, "")
			if got := readNeighborProbeMaxTargets(); got != tc.want {
				t.Fatalf("readNeighborProbeMaxTargets() with %s=%q = %d, want %d", neighborProbeMaxTargetsEnv, tc.raw, got, tc.want)
			}
		})
	}
}

func TestNeighborProbeMaxTargetsAliasPrecedence_17331(t *testing.T) {
	t.Run("deprecated alias accepted when canonical unset", func(t *testing.T) {
		t.Setenv(neighborProbeMaxTargetsEnv, "")
		t.Setenv(neighborProbeMaxTargetsLegacyEnv, "900")
		if got := readNeighborProbeMaxTargets(); got != 900 {
			t.Fatalf("readNeighborProbeMaxTargets() with alias=900 = %d, want 900", got)
		}
	})

	t.Run("deprecated alias rejects malformed values", func(t *testing.T) {
		for _, bad := range []string{"65537", "15m", "900s", "10 minutes", "4294967297", "2147483648", "-1", "0"} {
			t.Setenv(neighborProbeMaxTargetsEnv, "")
			t.Setenv(neighborProbeMaxTargetsLegacyEnv, bad)
			if got := readNeighborProbeMaxTargets(); got != neighborProbeMaxTargetsDefault {
				t.Fatalf("readNeighborProbeMaxTargets() with alias=%q = %d, want %d", bad, got, neighborProbeMaxTargetsDefault)
			}
		}
	})

	t.Run("canonical takes precedence over deprecated alias", func(t *testing.T) {
		t.Setenv(neighborProbeMaxTargetsEnv, "512")
		t.Setenv(neighborProbeMaxTargetsLegacyEnv, "1024")
		if got := readNeighborProbeMaxTargets(); got != 512 {
			t.Fatalf("readNeighborProbeMaxTargets() with canonical=512 alias=1024 = %d, want 512", got)
		}
	})
}

func TestNeighborProbeMaxTargetsReadOnceAtConstruction_17330(t *testing.T) {
	// Zero-value and nil Daemon structs must fall back to the default cap.
	if got := (&Daemon{}).neighborProbeMaxTargetsCap(); got != neighborProbeMaxTargetsDefault {
		t.Fatalf("(&Daemon{}).neighborProbeMaxTargetsCap() = %d, want %d", got, neighborProbeMaxTargetsDefault)
	}
	var nilDaemon *Daemon
	if got := nilDaemon.neighborProbeMaxTargetsCap(); got != neighborProbeMaxTargetsDefault {
		t.Fatalf("(*Daemon)(nil).neighborProbeMaxTargetsCap() = %d, want %d", got, neighborProbeMaxTargetsDefault)
	}

	origLockPath := DaemonLockPath
	t.Cleanup(func() { DaemonLockPath = origLockPath })
	DaemonLockPath = filepath.Join(t.TempDir(), "xpfd.lock")

	t.Setenv(neighborProbeMaxTargetsEnv, "512")
	t.Setenv(neighborProbeMaxTargetsLegacyEnv, "")
	d, err := New(Options{
		ConfigFile:  filepath.Join(t.TempDir(), "xpf.conf"),
		NoDataplane: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		if d.daemonLockLease != nil {
			d.daemonLockLease.release()
		}
	})

	if got := d.neighborProbeMaxTargetsCap(); got != 512 {
		t.Fatalf("initial cap = %d, want 512", got)
	}

	// Mutating the env after daemon construction must not change the cached cap.
	t.Setenv(neighborProbeMaxTargetsEnv, "1024")
	if got := d.neighborProbeMaxTargetsCap(); got != 512 {
		t.Fatalf("cap after env mutation = %d, want frozen 512", got)
	}
}

type forceProbeCapDP17330 struct {
	warmNeighborTestDP
	neighbors []net.IP
}

func (f *forceProbeCapDP17330) RegenerateNeighborSnapshot() {}
func (f *forceProbeCapDP17330) LookupSnapshotNeighbor(int, net.IP) *userspace.NeighborSnapshot {
	return nil
}
func (f *forceProbeCapDP17330) SnapshotHasIfindex(int) bool { return true }
func (f *forceProbeCapDP17330) IsMonitoredIfindex(int) bool { return true }
func (f *forceProbeCapDP17330) ForEachSnapshotNeighbor(fn func(int, net.IP)) {
	for _, ip := range f.neighbors {
		// Non-existent ifindex so netlink.LinkByIndex errors cleanly and no
		// live ARP/ICMP probe goroutine is spawned.
		fn(999999, ip)
	}
}

func TestForceProbeNeighborsUsesCachedCap_17330(t *testing.T) {
	origLockPath := DaemonLockPath
	t.Cleanup(func() { DaemonLockPath = origLockPath })
	DaemonLockPath = filepath.Join(t.TempDir(), "xpfd.lock")

	t.Setenv(neighborProbeMaxTargetsEnv, "2")
	t.Setenv(neighborProbeMaxTargetsLegacyEnv, "")
	d, err := New(Options{
		ConfigFile:  filepath.Join(t.TempDir(), "xpf.conf"),
		NoDataplane: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		if d.daemonLockLease != nil {
			d.daemonLockLease.release()
		}
	})

	// Mutate env to a larger cap after construction; forceProbeNeighbors must
	// still enforce the frozen construction cap of 2 rather than re-reading env.
	t.Setenv(neighborProbeMaxTargetsEnv, "100")

	d.setDataplane(&forceProbeCapDP17330{
		neighbors: []net.IP{
			net.ParseIP("192.0.2.1"),
			net.ParseIP("192.0.2.2"),
			net.ParseIP("192.0.2.3"),
			net.ParseIP("192.0.2.4"),
			net.ParseIP("192.0.2.5"),
		},
	})

	d.forceProbeNeighbors(&config.Config{})

	// With 5 targets and frozen cap=2, forceProbeWindow truncates and advances
	// the cursor by 2. Had forceProbeNeighbors re-read env=100, 5 <= 100 would
	// not truncate and cursor would remain 0.
	if got := d.neighborGuards.forceProbeCursor.Load(); got != 2 {
		t.Fatalf("forceProbeCursor = %d, want 2 (frozen cap must be used by forceProbeNeighbors)", got)
	}
}
