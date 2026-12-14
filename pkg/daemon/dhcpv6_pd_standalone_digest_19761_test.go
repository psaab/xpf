package daemon

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/vipstamp"
)

func TestStandaloneFullApplyDoesNotLatchRADigestOnFailedPDAdd19761(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	oldPDNow := pdAddrTimeNowFn
	pdAddrTimeNowFn = func() time.Time { return now }
	t.Cleanup(func() { pdAddrTimeNowFn = oldPDNow })
	oldTimeNowRA := timeNowForRA
	timeNowForRA = func() time.Time { return now }
	t.Cleanup(func() { timeNowForRA = oldTimeNowRA })

	for _, tc := range []struct {
		name    string
		failAdd bool
	}{
		{name: "initial_dump_failure", failAdd: false},
		{name: "initial_add_failure", failAdd: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := testStoreWithSetConfig(t, []string{
				"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
				"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
				"set interfaces ge-0/0/1 unit 0 family inet6",
			})
			cfg := store.ActiveConfig()
			fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 10})
			if tc.failAdd {
				fk.addErr = errors.New("simulated transient AddrAdd failure")
			} else {
				fk.dumpErr = errors.New("simulated transient NLM_F_DUMP_INTR")
			}

			mgr := dhcp.NewManagerForTesting(nil)
			mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{
				IATypes:  []string{"ia-pd"},
				PDSubLen: 64,
				RAIface:  "ge-0/0/1.0",
			})
			mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{
				{
					Interface:         "ge-0-0-0",
					Prefix:            netip.MustParsePrefix("2600:1234:1000::/56"),
					PreferredLifetime: 1800 * time.Second,
					ValidLifetime:     3600 * time.Second,
					Obtained:          now,
				},
			})

			raApplies := 0
			d := &Daemon{
				store:         store,
				dhcp:          mgr,
				raRenewWakeCh: make(chan struct{}, 1),
				raApplyFn: func(_ []*config.RAInterfaceConfig) error {
					raApplies++
					return nil
				},
			}

			// Simulate full standalone apply ordering:
			// 1. reconcileDHCPv6PDAddresses(cfg) fails transiently.
			if d.reconcileDHCPv6PDAddresses(cfg) {
				t.Fatal("expected initial reconcileDHCPv6PDAddresses to return false")
			}
			// 2. applyServicesReconcile succeeds RA apply and calls syncStandaloneRAHash.
			raConfigs := d.buildRAConfigs(cfg)
			if len(raConfigs) == 0 {
				t.Fatal("expected non-empty RA configs")
			}
			d.syncStandaloneRAHash(raConfigs)

			if d.lastStandaloneRAHash != "" {
				t.Fatalf("lastStandaloneRAHash latched %q despite failed PD LAN reconcile", d.lastStandaloneRAHash)
			}
			if !d.pdAddrDirty.Load() {
				t.Fatal("pdAddrDirty is false after failed PD LAN reconcile")
			}
			select {
			case <-d.raRenewWakeCh:
			default:
				t.Fatal("standaloneRARenewLoop was not nudged after failed full-apply PD reconcile")
			}

			// 3. Restore netlink and run standalone reconcile with UNCHANGED config/PD.
			fk.dumpErr = nil
			fk.addErr = nil
			if !d.reconcileStandaloneRAServices("pd-retry") {
				t.Fatal("reconcileStandaloneRAServices returned false after netlink recovered")
			}
			if !fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
				t.Fatalf("PD LAN address not installed after retry; rows=%+v", fk.rows)
			}
			if d.pdAddrDirty.Load() {
				t.Fatal("pdAddrDirty remained true after convergence")
			}
			if d.lastStandaloneRAHash == "" {
				t.Fatal("lastStandaloneRAHash remained empty after convergence")
			}

			// 4. Subsequent unchanged reconcile must remain idempotent (no RA churn).
			before := raApplies
			if !d.reconcileStandaloneRAServices("idempotent-check") {
				t.Fatal("idempotent reconcileStandaloneRAServices returned false")
			}
			if raApplies != before {
				t.Fatalf("idempotent reconcile triggered extra RA apply: before=%d after=%d", before, raApplies)
			}
		})
	}
}
