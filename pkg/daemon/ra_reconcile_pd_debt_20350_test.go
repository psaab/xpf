package daemon

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/vipstamp"
)

// TestClusterRAReconcileDoesNotChurnOrSpamInfoOnPersistentPDDebt20350 pins that
// a successful cluster RA apply latches lastRAReconcileHash even while
// pdAddrDirty remains true, so subsequent 2s ticks retry PD without re-applying
// RA or repeating the "cluster RA reconciled" Info log.
func TestClusterRAReconcileDoesNotChurnOrSpamInfoOnPersistentPDDebt20350(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	oldPDNow := pdAddrTimeNowFn
	pdAddrTimeNowFn = func() time.Time { return now }
	t.Cleanup(func() { pdAddrTimeNowFn = oldPDNow })
	oldTimeNowRA := timeNowForRA
	timeNowForRA = func() time.Time { return now }
	t.Cleanup(func() { timeNowForRA = oldTimeNowRA })

	var buf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(origLogger) })

	store := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 0",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 unit 0 family inet6",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface reth1.0",
	})
	fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 20})
	fk.addErr = errors.New("simulated persistent PD AddrAdd failure")

	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})

	raApplies := 0
	d := &Daemon{
		store:    store,
		dhcp:     mgr,
		rgStates: make(map[int]*rgStateMachine),
		raApplyFn: func(_ []*config.RAInterfaceConfig) error {
			raApplies++
			return nil
		},
	}
	d.getOrCreateRGState(1).SetVRRP("reth1", true)

	// Drive 5 reconcile ticks while PD AddrAdd persistently fails.
	for i := 0; i < 5; i++ {
		d.reconcileClusterRAServices("periodic-reconcile")
	}
	if raApplies != 1 {
		t.Fatalf("RA apply count during persistent PD debt = %d, want 1", raApplies)
	}
	if got := strings.Count(buf.String(), "ra: cluster RA reconciled to current active owners"); got != 1 {
		t.Fatalf("reconciled Info log count = %d, want 1:\n%s", got, buf.String())
	}
	if !d.pdAddrDirty.Load() {
		t.Fatal("pdAddrDirty must remain true while PD AddrAdd fails")
	}

	// Clearing the PD fault lets the next tick converge PD without re-applying RA.
	fk.addErr = nil
	d.reconcileClusterRAServices("periodic-reconcile")
	if d.pdAddrDirty.Load() {
		t.Fatal("pdAddrDirty must clear once PD AddrAdd succeeds")
	}
	if !fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatal("PD LAN address was not installed after fault cleared")
	}
	if raApplies != 1 {
		t.Fatalf("PD convergence must not re-apply unchanged RA (raApplies=%d, want 1)", raApplies)
	}
}
