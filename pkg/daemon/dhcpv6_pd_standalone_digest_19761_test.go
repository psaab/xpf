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

	t.Run("post_latch_second_pass_pd_failure_unlatches_and_nudges", func(t *testing.T) {
		store := testStoreWithSetConfig(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
			"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
			"set interfaces ge-0/0/1 unit 0 family inet6",
		})
		cfg := store.ActiveConfig()
		fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 10})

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

		d := &Daemon{
			store:         store,
			dhcp:          mgr,
			raRenewWakeCh: make(chan struct{}, 1),
			raApplyFn:     func(_ []*config.RAInterfaceConfig) error { return nil },
		}

		// Pass 1 succeeds and latches lastStandaloneRAHash.
		if !d.reconcileDHCPv6PDAddresses(cfg) {
			t.Fatal("initial reconcileDHCPv6PDAddresses should succeed")
		}
		d.syncStandaloneRAHash(d.buildRAConfigs(cfg))
		if d.lastStandaloneRAHash == "" {
			t.Fatal("expected lastStandaloneRAHash latched after initial success")
		}

		// Pass 2 (post-applyServicesReconcile check in daemon_apply.go:844-852)
		// fails transiently after PD prefix withdrawal/refresh: must clear
		// lastStandaloneRAHash and nudge standaloneRARenewLoop.
		fk.rows = nil
		fk.addErr = errors.New("post-latch transient AddrAdd failure")
		pdConverged := d.reconcileDHCPv6PDAddresses(cfg)
		if pdConverged {
			t.Fatal("expected second-pass reconcileDHCPv6PDAddresses to return false")
		}
		if cfg.Chassis.Cluster == nil && !pdConverged {
			d.clearStandaloneRAHash()
			d.nudgeStandaloneRARenew()
		}
		if d.lastStandaloneRAHash != "" {
			t.Fatalf("lastStandaloneRAHash = %q, want empty after post-latch PD failure", d.lastStandaloneRAHash)
		}
		if !d.pdAddrDirty.Load() {
			t.Fatal("pdAddrDirty is false after post-latch PD failure")
		}
		select {
		case <-d.raRenewWakeCh:
		default:
			t.Fatal("standaloneRARenewLoop was not nudged on post-latch PD failure")
		}

		// Recovery retry installs the missing address and re-latches digest.
		fk.addErr = nil
		if !d.reconcileStandaloneRAServices("post-latch-retry") {
			t.Fatal("reconcileStandaloneRAServices failed after netlink recovery")
		}
		if !fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
			t.Fatalf("PD LAN address missing after post-latch retry; rows=%+v", fk.rows)
		}
		if d.pdAddrDirty.Load() || d.lastStandaloneRAHash == "" {
			t.Fatalf("expected converged state: dirty=%v hash=%q", d.pdAddrDirty.Load(), d.lastStandaloneRAHash)
		}
	})
}

func TestClusterRAReconcileRetriesDirtyPDWhenDigestUnchanged19761(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	oldPDNow := pdAddrTimeNowFn
	pdAddrTimeNowFn = func() time.Time { return now }
	t.Cleanup(func() { pdAddrTimeNowFn = oldPDNow })
	oldTimeNowRA := timeNowForRA
	timeNowForRA = func() time.Time { return now }
	t.Cleanup(func() { timeNowForRA = oldTimeNowRA })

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
	cfg := store.ActiveConfig()
	fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 20})

	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})

	raApplies := 0
	d := &Daemon{
		store:     store,
		dhcp:      mgr,
		rgStates:  make(map[int]*rgStateMachine),
		raApplyFn: func(_ []*config.RAInterfaceConfig) error { raApplies++; return nil },
	}
	d.getOrCreateRGState(1).SetVRRP("reth1", true)

	// Converge initial cluster RA + PD so lastRAReconcileHash is latched.
	d.reconcileClusterRAServices("initial-converge")
	if d.lastRAReconcileHash == "" {
		t.Fatal("expected lastRAReconcileHash latched after initial converge")
	}
	if raApplies != 1 {
		t.Fatalf("initial raApplies = %d, want 1", raApplies)
	}

	// Simulate an out-of-band PD reconcile failure (e.g. full config apply or
	// unresolved link-name lookup) that left pdAddrDirty=true while the cluster
	// RA desired-set digest stayed unchanged.
	fk.rows = nil
	fk.addErr = errors.New("transient cluster PD add failure")
	if d.reconcileDHCPv6PDAddresses(cfg) {
		t.Fatal("expected reconcileDHCPv6PDAddresses to fail")
	}
	if !d.pdAddrDirty.Load() {
		t.Fatal("expected pdAddrDirty=true after failed PD reconcile")
	}

	// Netlink recovers; periodic cluster RA reconcile must retry PD address
	// installation despite unchanged lastRAReconcileHash and without churning
	// healthy RA senders.
	fk.addErr = nil
	d.reconcileClusterRAServices("periodic-pd-dirty-retry")
	if !fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("PD LAN address not restored when pdAddrDirty=true with unchanged RA digest; rows=%+v", fk.rows)
	}
	if d.pdAddrDirty.Load() {
		t.Fatal("pdAddrDirty remained true after cluster retry converged")
	}
	if raApplies != 1 {
		t.Fatalf("unchanged RA digest triggered gratuitous RA apply: got %d, want 1", raApplies)
	}
}
