package daemon

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/vrrp"
)

const primaryNotHeldWarnMsg19011 = "neighbor warm-up probes nothing on a prefix of an RG this node is primary for"

func warmSyncHoldFixture19011(t *testing.T, cc *config.ClusterConfig, hold bool) (*Daemon, *config.Config, *bool, *time.Time) {
	t.Helper()
	cfg := splitWarmConfig18617()
	cfg.Chassis.Cluster = cc

	vipHeld := false
	now := time.Unix(1000, 0)
	base := splitWarmInputs18617(map[int]bool{1: true})
	in := neighborWarmPlanInputs{
		rgPrimary: base.rgPrimary,
		localAddrs: func(ifname string) []netip.Prefix {
			if ifname == "ge-0-0-2.80" && !vipHeld {
				return nil
			}
			return base.localAddrs(ifname)
		},
		now: func() time.Time { return now },
	}

	mgr := vrrp.NewManager()
	t.Cleanup(mgr.ReleaseSyncHold)
	if hold {
		mgr.SetSyncHold(time.Hour)
	}

	d := &Daemon{
		vrrpMgr:                mgr,
		neighborWarmDialer:     newCountingWarmDialer(),
		neighborWarmPlanInputs: in,
	}
	d.setDataplane(&warmNeighborTestDP{store: &warmEndpointStore18617{
		v4: [][2]netip.Addr{{lanHost4, wanTarget4}},
	}})
	return d, cfg, &vipHeld, &now
}

// #19011: under legacy RETH VRRP startup sync-hold, VRRP intentionally
// suppresses VIP installation for up to 30 s even when cluster election
// considers this node primary. The 5 s primary-not-held Warn grace must stay
// unarmed while sync-hold is active, start fresh after release, warn after 5 s
// if the VIP is still missing, and recover/re-arm cleanly once the VIP lands.
func TestWarmPrimaryNotHeldSuppressedDuringLegacyVRRPSyncHold19011(t *testing.T) {
	logs, restore := captureSlog(t)
	t.Cleanup(restore)

	d, cfg, vipHeld, now := warmSyncHoldFixture19011(t, &config.ClusterConfig{ClusterID: 1, NodeID: 0}, true)
	if !cfg.Chassis.Cluster.UsesRethVRRP() {
		t.Fatal("fixture: legacy cluster config must have UsesRethVRRP() == true")
	}

	t0 := *now
	for _, off := range []time.Duration{0, 3 * time.Second, 6 * time.Second, 15 * time.Second, 25 * time.Second} {
		*now = t0.Add(off)
		d.warmNeighborCacheFor(cfg)
		if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 0 {
			t.Fatalf("at hold+%s: got %d primary-not-held Warns during VRRP sync-hold, want 0:\n%s", off, n, logs.String())
		}
		if c := d.lastNeighborWarmCounts.Load(); c == nil || c.primaryNotHeld != 2 {
			t.Fatalf("at hold+%s: counts primaryNotHeld=%v, want 2 (truthful kernel state)", off, c)
		}
	}
	d.neighborWarmHealth.mu.Lock()
	armedDuringHold := len(d.neighborWarmHealth.notHeldSince)
	d.neighborWarmHealth.mu.Unlock()
	if armedDuringHold != 0 {
		t.Fatalf("notHeldSince has %d entries during VRRP sync-hold, want 0", armedDuringHold)
	}

	// Release sync-hold at t0+26s with the VIP still missing: the 5 s grace
	// must start fresh from the first post-release pass (no immediate Warn).
	d.vrrpMgr.ReleaseSyncHold()
	releaseAt := t0.Add(26 * time.Second)
	for _, off := range []time.Duration{0, 1 * time.Second, 4 * time.Second} {
		*now = releaseAt.Add(off)
		d.warmNeighborCacheFor(cfg)
		if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 0 {
			t.Fatalf("at release+%s: warned before fresh 5s grace elapsed (%d warns):\n%s", off, n, logs.String())
		}
	}

	// Past the fresh 5 s grace with the VIP still missing: must warn once per
	// missing prefix (v4 + v6 of reth0.80).
	*now = releaseAt.Add(6 * time.Second)
	d.warmNeighborCacheFor(cfg)
	if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 2 {
		t.Fatalf("at release+6s: got %d primary-not-held Warns, want 2:\n%s", n, logs.String())
	}

	// Persisting past release+6s stays edge-triggered (no repeat).
	*now = releaseAt.Add(14 * time.Second)
	d.warmNeighborCacheFor(cfg)
	if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 2 {
		t.Fatalf("at release+14s: got %d Warns, want still 2:\n%s", n, logs.String())
	}

	// VIP arrives: clears counts and logs recovery at Debug.
	*vipHeld = true
	*now = releaseAt.Add(15 * time.Second)
	d.warmNeighborCacheFor(cfg)
	if c := d.lastNeighborWarmCounts.Load(); c == nil || c.primaryNotHeld != 0 {
		t.Fatalf("after VIP arrival: counts primaryNotHeld=%v, want 0", c)
	}
	if n := strings.Count(logs.String(), "neighbor warm-up prefix is held again"); n != 2 {
		t.Fatalf("after VIP arrival: got %d recovery Debug lines, want 2:\n%s", n, logs.String())
	}

	// A genuine recurrence after recovery warns again after a fresh 5 s grace.
	*vipHeld = false
	*now = releaseAt.Add(16 * time.Second)
	d.warmNeighborCacheFor(cfg)
	*now = releaseAt.Add(22 * time.Second)
	d.warmNeighborCacheFor(cfg)
	if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 4 {
		t.Fatalf("after recurrence past grace: got %d Warns total, want 4:\n%s", n, logs.String())
	}
}

// #19011: when sync-hold releases and the VIP lands within the 5 s post-release
// grace window, zero primary-not-held Warns are ever emitted.
func TestWarmPrimaryNotHeldNoWarnWhenVIPLandsAfterSyncHoldRelease19011(t *testing.T) {
	logs, restore := captureSlog(t)
	t.Cleanup(restore)

	d, cfg, vipHeld, now := warmSyncHoldFixture19011(t, &config.ClusterConfig{ClusterID: 1, NodeID: 0}, true)
	t0 := *now

	for _, off := range []time.Duration{0, 10 * time.Second, 25 * time.Second} {
		*now = t0.Add(off)
		d.warmNeighborCacheFor(cfg)
	}

	d.vrrpMgr.ReleaseSyncHold()
	releaseAt := t0.Add(26 * time.Second)
	*now = releaseAt
	d.warmNeighborCacheFor(cfg)
	*now = releaseAt.Add(2 * time.Second)
	d.warmNeighborCacheFor(cfg)

	*vipHeld = true
	*now = releaseAt.Add(3 * time.Second)
	d.warmNeighborCacheFor(cfg)
	*now = releaseAt.Add(10 * time.Second)
	d.warmNeighborCacheFor(cfg)

	if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 0 {
		t.Fatalf("got %d primary-not-held Warns when VIP landed 3s after release, want 0:\n%s", n, logs.String())
	}
	if c := d.lastNeighborWarmCounts.Load(); c == nil || c.primaryNotHeld != 0 {
		t.Fatalf("after VIP arrival: counts primaryNotHeld=%v, want 0", c)
	}
}

// #19011: direct-VIP modes (no-reth-vrrp, private-rg-election) and legacy VRRP
// outside sync-hold keep the exact 5 s primary-not-held Warn grace. Even if
// vrrpMgr happens to report InSyncHold() in a direct-VIP mode, UsesRethVRRP()
// gates suppression so direct VIPs are never masked.
func TestWarmPrimaryNotHeldNotSuppressedInNoRethModes19011(t *testing.T) {
	cases := []struct {
		name string
		cc   *config.ClusterConfig
		hold bool
	}{
		{
			name: "no-reth-vrrp-no-hold",
			cc:   &config.ClusterConfig{ClusterID: 1, NodeID: 0, NoRethVRRP: true},
			hold: false,
		},
		{
			name: "no-reth-vrrp-even-if-vrrp-mgr-held",
			cc:   &config.ClusterConfig{ClusterID: 1, NodeID: 0, NoRethVRRP: true},
			hold: true,
		},
		{
			name: "private-rg-election-no-hold",
			cc:   &config.ClusterConfig{ClusterID: 1, NodeID: 0, PrivateRGElection: true},
			hold: false,
		},
		{
			name: "private-rg-election-even-if-vrrp-mgr-held",
			cc:   &config.ClusterConfig{ClusterID: 1, NodeID: 0, PrivateRGElection: true},
			hold: true,
		},
		{
			name: "legacy-vrrp-no-hold",
			cc:   &config.ClusterConfig{ClusterID: 1, NodeID: 0},
			hold: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs, restore := captureSlog(t)
			t.Cleanup(restore)

			d, cfg, _, now := warmSyncHoldFixture19011(t, tc.cc, tc.hold)
			t0 := *now

			*now = t0
			d.warmNeighborCacheFor(cfg)
			*now = t0.Add(4 * time.Second)
			d.warmNeighborCacheFor(cfg)
			if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 0 {
				t.Fatalf("warned inside 5s grace (%d warns):\n%s", n, logs.String())
			}

			*now = t0.Add(6 * time.Second)
			d.warmNeighborCacheFor(cfg)
			if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 2 {
				t.Fatalf("past 5s grace got %d Warns, want 2:\n%s", n, logs.String())
			}
		})
	}
}

// #19011: entering sync-hold resets any pre-existing grace or warned state
// without emitting a false "prefix is held again" recovery log, and release
// starts a fresh 5 s grace rather than firing from a pre-hold timestamp.
func TestWarmPrimaryNotHeldResetClearsPreexistingGraceWithoutFalseRecovery19011(t *testing.T) {
	logs, restore := captureSlog(t)
	t.Cleanup(restore)

	d, cfg, _, now := warmSyncHoldFixture19011(t, &config.ClusterConfig{ClusterID: 1, NodeID: 0}, false)
	t0 := *now

	// Arm and fire before sync-hold.
	*now = t0
	d.warmNeighborCacheFor(cfg)
	*now = t0.Add(6 * time.Second)
	d.warmNeighborCacheFor(cfg)
	if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 2 {
		t.Fatalf("setup: expected 2 initial Warns, got %d:\n%s", n, logs.String())
	}

	// Sync-hold active: clears state without claiming the prefix is held again.
	d.vrrpMgr.SetSyncHold(time.Hour)
	*now = t0.Add(7 * time.Second)
	d.warmNeighborCacheFor(cfg)
	if n := strings.Count(logs.String(), "neighbor warm-up prefix is held again"); n != 0 {
		t.Fatalf("sync-hold reset emitted false recovery log (%d):\n%s", n, logs.String())
	}

	// Release: fresh 5 s grace, no immediate Warn at release+1s, warns at release+6s.
	d.vrrpMgr.ReleaseSyncHold()
	*now = t0.Add(20 * time.Second)
	d.warmNeighborCacheFor(cfg)
	*now = t0.Add(21 * time.Second)
	d.warmNeighborCacheFor(cfg)
	if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 2 {
		t.Fatalf("at release+1s: got %d Warns total, want still 2:\n%s", n, logs.String())
	}
	*now = t0.Add(26 * time.Second)
	d.warmNeighborCacheFor(cfg)
	if n := strings.Count(logs.String(), primaryNotHeldWarnMsg19011); n != 4 {
		t.Fatalf("at release+6s: got %d Warns total, want 4:\n%s", n, logs.String())
	}
}
