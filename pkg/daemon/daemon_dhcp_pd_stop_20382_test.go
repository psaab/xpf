package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
)

// TestPDOnlyStopBuildsZeroPreferredDeprecationRA20382 verifies end-to-end that
// stopping/removing a PD-only DHCPv6 client produces a RouterLifetime=0,
// PreferredLifetime=0 deprecation RA config in buildRAConfigs instead of
// dropping the interface from desired (which would trigger a positive-lifetime
// goodbye RA re-affirming the departed prefix).
func TestPDOnlyStopBuildsZeroPreferredDeprecationRA20382(t *testing.T) {
	t0 := time.Now().Truncate(time.Second)
	origNow := timeNowForRA
	timeNowForRA = func() time.Time { return t0.Add(10 * time.Second) }
	defer func() { timeNowForRA = origNow }()

	mgr := dhcp.NewManagerForTesting(nil)
	defer mgr.StopAll()
	mgr.SetDHCPv6Options("wan0", &dhcp.DHCPv6Options{
		IATypes:  []string{"ia-pd"},
		RAIface:  "ge-0/0/1.0",
		PDSubLen: 64,
	})
	mgr.SeedDelegatedPrefixesForRATesting("wan0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2001:db8:7000::/56"),
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          t0,
	}})

	d := &Daemon{dhcp: mgr}
	cfg := &config.Config{}

	// Before stop: live PD-only RA with positive preferred lifetime.
	before := d.buildRAConfigs(cfg)
	if len(before) != 1 || len(before[0].Prefixes) != 1 || before[0].Prefixes[0].PreferredLife <= 0 {
		t.Fatalf("before stop buildRAConfigs = %+v, want 1 live positive-preferred PIO", before)
	}

	// Reconcile removes the PD-only client stanza.
	mgr.Reconcile(nil)

	// After stop: buildRAConfigs MUST retain the PD-only interface with
	// DefaultLifetime=0 (DefaultLifetimeSet=true) and a PreferredLife=0
	// (PreferredLifeSet=true) PIO for the departed prefix instead of dropping it
	// into a positive-lifetime goodbye.
	after := d.buildRAConfigs(cfg)
	if len(after) != 1 {
		t.Fatalf("after stop buildRAConfigs len = %d, want 1 deprecation RA config", len(after))
	}
	raCfg := after[0]
	if !raCfg.DefaultLifetimeSet || raCfg.DefaultLifetime != 0 {
		t.Fatalf("after stop DefaultLifetime = (%d, set=%v), want (0, true)", raCfg.DefaultLifetime, raCfg.DefaultLifetimeSet)
	}
	if len(raCfg.Prefixes) != 1 {
		t.Fatalf("after stop prefixes = %+v, want 1 deprecated PIO", raCfg.Prefixes)
	}
	pio := raCfg.Prefixes[0]
	if pio.Prefix != "2001:db8:7000::/64" || !pio.PreferredLifeSet || pio.PreferredLife != 0 || pio.ValidLifetime <= 0 {
		t.Fatalf("after stop PIO = %+v, want prefix=2001:db8:7000::/64 PreferredLife=0 (set=true) ValidLifetime>0", pio)
	}
}
