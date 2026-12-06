package daemon

import (
	"context"
	"fmt"
	"net"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/l2announce"
)

// #19475: compileNAT always compiles proxy-arp stanzas before proxy-ndp
// stanzas into cfg.Security.NAT.ProxyARP, so cluster.PoolAnnounceTargets
// places every AnnouncePoolV4 ahead of every AnnouncePoolV6. Before #19475,
// a single shared 64-address cap in config order meant an RG with >=64 IPv4
// proxy-arp addresses (e.g. one legal /25 or /26+2 block) sent ZERO
// unsolicited NAs for its IPv6 proxy-ndp pool addresses on takeover, while
// reconcileProxyARP redundantly re-GARPed every newly added IPv4 entry.

func dualStackLargePoolSetLines19475(direct bool, natLines string) string {
	mode := "set chassis cluster no-private-rg-election\n"
	if direct {
		mode = ""
	}
	return "" +
		"set chassis cluster cluster-id 1\n" +
		"set chassis cluster authentication-key test-cluster-psk-19475\n" +
		"set chassis cluster control-interface em0\n" +
		"set chassis cluster peer-address 10.99.0.2\n" +
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24\n" +
		mode +
		"set chassis cluster redundancy-group 1 node 0 priority 200\n" +
		"set chassis cluster redundancy-group 1 node 1 priority 100\n" +
		"set interfaces reth0 redundant-ether-options redundancy-group 1\n" +
		"set interfaces ge-0/0/0 gigether-options redundant-parent reth0\n" +
		"set interfaces ge-7/0/0 gigether-options redundant-parent reth0\n" +
		"set interfaces reth0 unit 0 family inet address 10.0.0.1/24\n" +
		"set interfaces reth0 unit 0 family inet6 address 2001:db8::1/64\n" +
		natLines
}

func TestCompiledConfigProxyARPBlockDoesNotStarveProxyNDP19475(t *testing.T) {
	cases := []struct {
		name       string
		natLines   string
		wantMinV4  int
		wantV6IPs  []string
		wantV4Sent int
		wantV6Sent int
	}{
		{
			name: "/25 proxy-arp block + 1 proxy-ndp host (proxy-ndp authored first)",
			// Author proxy-ndp BEFORE proxy-arp to verify the compiler
			// still orders all proxy-arp entries ahead of proxy-ndp, and
			// SendAnnounceTargets still announces the IPv6 host.
			natLines: "" +
				"set security nat proxy-ndp interface reth0 address 2001:db8::50/128\n" +
				"set security nat proxy-arp interface reth0 address 198.51.100.0/25\n",
			wantMinV4:  128,
			wantV6IPs:  []string{"2001:db8::50"},
			wantV4Sent: l2announce.PoolAnnounceMaxAddresses - 1,
			wantV6Sent: 1,
		},
		{
			name: "/26+2 proxy-arp block + 4 proxy-ndp hosts",
			natLines: "" +
				"set security nat proxy-arp interface reth0 address 198.51.100.0/26\n" +
				"set security nat proxy-arp interface reth0 address 198.51.100.200/32\n" +
				"set security nat proxy-arp interface reth0 address 198.51.100.201/32\n" +
				"set security nat proxy-ndp interface reth0 address 2001:db8::51/128\n" +
				"set security nat proxy-ndp interface reth0 address 2001:db8::52/128\n" +
				"set security nat proxy-ndp interface reth0 address 2001:db8::53/128\n" +
				"set security nat proxy-ndp interface reth0 address 2001:db8::54/128\n",
			wantMinV4:  66,
			wantV6IPs:  []string{"2001:db8::51", "2001:db8::52", "2001:db8::53", "2001:db8::54"},
			wantV4Sent: l2announce.PoolAnnounceMaxAddresses - 4,
			wantV6Sent: 4,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := fenceTestStore(t, dualStackLargePoolSetLines19475(true, tc.natLines))
			cfg := store.ActiveConfig()
			poolTargets := cluster.PoolAnnounceTargets(cfg, 1)

			// Verify compiler precondition: >=64 v4 targets precede the v6 targets.
			var v4Count, v6Count int
			seenV6 := false
			for _, tg := range poolTargets {
				switch tg.Kind {
				case l2announce.AnnouncePoolV4:
					if seenV6 {
						t.Fatalf("expected compiled proxy-arp v4 targets before proxy-ndp v6 targets")
					}
					v4Count++
				case l2announce.AnnouncePoolV6:
					seenV6 = true
					v6Count++
				}
			}
			if v4Count < tc.wantMinV4 || v6Count != len(tc.wantV6IPs) {
				t.Fatalf("PoolAnnounceTargets produced (v4=%d, v6=%d), want (>=[%d], %d)",
					v4Count, v6Count, tc.wantMinV4, len(tc.wantV6IPs))
			}

			var garpIPs, proxyNAIPs []string
			sender := l2announce.AnnounceSender{
				GARP: func(_ string, ip net.IP, _ int, _ l2announce.BurstStillValid) error {
					garpIPs = append(garpIPs, ip.String())
					return nil
				},
				ProxyNA: func(_ string, ip net.IP, _ int, _ l2announce.BurstStillValid) error {
					proxyNAIPs = append(proxyNAIPs, ip.String())
					return nil
				},
			}
			res := l2announce.SendAnnounceTargets(poolTargets, func() bool { return true }, sender)
			if len(proxyNAIPs) != tc.wantV6Sent {
				t.Fatalf("ProxyNA invoked %d times (%v), want %d (%v)",
					len(proxyNAIPs), proxyNAIPs, tc.wantV6Sent, tc.wantV6IPs)
			}
			for i, wantIP := range tc.wantV6IPs {
				if proxyNAIPs[i] != wantIP {
					t.Errorf("proxyNAIPs[%d] = %s, want %s", i, proxyNAIPs[i], wantIP)
				}
			}
			if len(garpIPs) != tc.wantV4Sent {
				t.Fatalf("GARP invoked %d times, want %d", len(garpIPs), tc.wantV4Sent)
			}
			if total := len(garpIPs) + len(proxyNAIPs); total != l2announce.PoolAnnounceMaxAddresses {
				t.Fatalf("total synchronous pool sends = %d, want bounded cap %d",
					total, l2announce.PoolAnnounceMaxAddresses)
			}
			if !res.PoolTruncated || !res.PoolV4Truncated || res.PoolV6Truncated ||
				res.PoolAttempted != l2announce.PoolAnnounceMaxAddresses ||
				res.PoolV4Attempted != tc.wantV4Sent ||
				res.PoolV6Attempted != tc.wantV6Sent {
				t.Fatalf("unexpected AnnounceResult: %+v", res)
			}
		})
	}
}

func TestFailoverModesAnnounceProxyNDPUnderLargeV4Pool19475(t *testing.T) {
	const natLines = "" +
		"set security nat proxy-arp interface reth0 address 198.51.100.0/25\n" +
		"set security nat proxy-ndp interface reth0 address 2001:db8::50/128\n"

	t.Run("direct mode directSendGARPs", func(t *testing.T) {
		store := fenceTestStore(t, dualStackLargePoolSetLines19475(true, natLines))
		var calls []announceCall17052
		installAnnounceCapture17052(t, &calls)
		state := newRGStateMachine()
		state.SetCluster(true)
		dd := &Daemon{
			store:             store,
			rgStates:          map[int]*rgStateMachine{1: state},
			directVIPOwned:    map[int]bool{1: true},
			directAnnounceSeq: map[int]uint64{1: 1},
		}
		dd.directSendGARPs(1)

		var vipGARP, vipNA, poolV4, poolV6 int
		var gotV6IP string
		for _, c := range calls {
			switch {
			case c.Kind == "pool-v6":
				poolV6++
				gotV6IP = c.IP
			case c.Kind == "garp" && c.Count == 1:
				poolV4++
			case c.Kind == "garp":
				vipGARP++
			case c.Kind == "na":
				vipNA++
			}
		}
		if vipGARP == 0 || vipNA == 0 {
			t.Fatalf("RETH VIP/router-LL announces must remain uncapped: vipGARP=%d vipNA=%d", vipGARP, vipNA)
		}
		if poolV6 != 1 || gotV6IP != "2001:db8::50" {
			t.Fatalf("direct mode ProxyNA = (%d, %q), want (1, 2001:db8::50)", poolV6, gotV6IP)
		}
		if poolV4 != l2announce.PoolAnnounceMaxAddresses-1 {
			t.Fatalf("direct mode pool GARP = %d, want %d", poolV4, l2announce.PoolAnnounceMaxAddresses-1)
		}
	})

	t.Run("legacy VRRP mode convergeLegacyNonVIPAnnounce", func(t *testing.T) {
		store := fenceTestStore(t, dualStackLargePoolSetLines19475(false, natLines))
		vd := clusterFirstDaemon17052(t, store)
		var calls []announceCall17052
		installAnnounceCapture17052(t, &calls)

		vd.handleClusterEvent(context.Background(), cluster.ClusterEvent{
			GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary,
		}, nil)

		var routerLLNA, poolV4, poolV6 int
		var gotV6IP string
		for _, c := range calls {
			switch {
			case c.Kind == "pool-v6":
				poolV6++
				gotV6IP = c.IP
			case c.Kind == "garp" && c.Count == 1:
				poolV4++
			case c.Kind == "na":
				routerLLNA++
			}
		}
		if routerLLNA == 0 {
			t.Fatalf("legacy VRRP router-LL NA must remain uncapped: got 0")
		}
		if poolV6 != 1 || gotV6IP != "2001:db8::50" {
			t.Fatalf("legacy VRRP mode ProxyNA = (%d, %q), want (1, 2001:db8::50)", poolV6, gotV6IP)
		}
		if poolV4 != l2announce.PoolAnnounceMaxAddresses-1 {
			t.Fatalf("legacy VRRP mode pool GARP = %d, want %d", poolV4, l2announce.PoolAnnounceMaxAddresses-1)
		}
	})
}

func TestReconcileProxyARPDoesNotDoubleGARPRGOwnedIfaces19475(t *testing.T) {
	const natLines = "" +
		"set security nat proxy-arp interface reth0 address 198.51.100.0/25\n" +
		"set security nat proxy-ndp interface reth0 address 2001:db8::50/128\n"

	buildRGAdded := func(linuxIf string, ifIdx int) []dataplane.ProxyARPAdded {
		added := make([]dataplane.ProxyARPAdded, 0, 129)
		added = append(added, dataplane.ProxyARPAdded{
			Ifindex: ifIdx,
			IP:      net.ParseIP("2001:db8::50"),
			Iface:   linuxIf,
			Family:  unix.AF_INET6,
		})
		for i := 127; i >= 0; i-- {
			added = append(added, dataplane.ProxyARPAdded{
				Ifindex: ifIdx,
				IP:      net.IPv4(198, 51, 100, byte(i)),
				Iface:   linuxIf,
				Family:  unix.AF_INET,
			})
		}
		return added
	}

	t.Run("takeover/periodic nudge skips RG-owned RETH GARPs even when primary", func(t *testing.T) {
		store := fenceTestStore(t, dualStackLargePoolSetLines19475(true, natLines))
		cfg := store.ActiveConfig()
		linuxIf := cfg.ResolveKernelIfName("reth0")
		if linuxIf == "" {
			t.Fatal("setup: failed to resolve reth0 linux name")
		}
		const ifIdx = 42
		withFakeIfaceResolver(t, map[string]int{linuxIf: ifIdx})

		added := buildRGAdded(linuxIf, ifIdx)
		prevApply := proxyARPApplyFn
		proxyARPApplyFn = func(_ *config.Config, _, _ map[string]int, _ map[int]string) ([]dataplane.ProxyARPAdded, map[string]map[int]struct{}, error) {
			return added, map[string]map[int]struct{}{
				linuxIf: {unix.AF_INET: {}, unix.AF_INET6: {}},
			}, nil
		}
		t.Cleanup(func() { proxyARPApplyFn = prevApply })

		var garpCalls int
		prevGARP := proxyARPSendGARPFn
		proxyARPSendGARPFn = func(string, net.IP, int, l2announce.BurstStillValid) error {
			garpCalls++
			return nil
		}
		t.Cleanup(func() { proxyARPSendGARPFn = prevGARP })

		cm := cluster.NewManager(0, 1)
		cm.UpdateConfig(cfg.Chassis.Cluster)
		cm.SetGroupStateForTesting(1, cluster.StatePrimary)

		d := &Daemon{cluster: cm}
		// reconcileProxyARP defaults allowRGCommitGARP=false (periodic/nudge path).
		d.reconcileProxyARP(cfg)
		if garpCalls != 0 {
			t.Fatalf("takeover/periodic reconcileProxyARP emitted %d redundant GARPs on RG-owned interface %s; want 0",
				garpCalls, linuxIf)
		}
	})

	t.Run("unsettled-election boot commit skips RG-owned RETH GARPs", func(t *testing.T) {
		store := fenceTestStore(t, dualStackLargePoolSetLines19475(true, natLines))
		cfg := store.ActiveConfig()
		linuxIf := cfg.ResolveKernelIfName("reth0")
		const ifIdx = 42
		withFakeIfaceResolver(t, map[string]int{linuxIf: ifIdx})

		added := buildRGAdded(linuxIf, ifIdx)
		prevApply := proxyARPApplyFn
		proxyARPApplyFn = func(_ *config.Config, _, _ map[string]int, _ map[int]string) ([]dataplane.ProxyARPAdded, map[string]map[int]struct{}, error) {
			return added, map[string]map[int]struct{}{
				linuxIf: {unix.AF_INET: {}, unix.AF_INET6: {}},
			}, nil
		}
		t.Cleanup(func() { proxyARPApplyFn = prevApply })

		var garpCalls int
		prevGARP := proxyARPSendGARPFn
		proxyARPSendGARPFn = func(string, net.IP, int, l2announce.BurstStillValid) error {
			garpCalls++
			return nil
		}
		t.Cleanup(func() { proxyARPSendGARPFn = prevGARP })

		// Unsettled boot: cluster manager absent and no VRRP instances -> rgOwnershipUnknown.
		d := &Daemon{}
		d.reconcileProxyARPWithCommitGARP(cfg, true)
		if garpCalls != 0 {
			t.Fatalf("unsettled-boot commit emitted %d GARPs on RG-owned interface %s (rgOwnershipUnknown); want 0",
				garpCalls, linuxIf)
		}
	})

	t.Run("live commit on affirmatively primary RG sends fenced bounded deterministic GARPs", func(t *testing.T) {
		store := fenceTestStore(t, dualStackLargePoolSetLines19475(true, natLines))
		cfg := store.ActiveConfig()
		linuxIf := cfg.ResolveKernelIfName("reth0")
		const ifIdx = 42
		withFakeIfaceResolver(t, map[string]int{linuxIf: ifIdx})

		added := buildRGAdded(linuxIf, ifIdx)
		prevApply := proxyARPApplyFn
		proxyARPApplyFn = func(_ *config.Config, _, _ map[string]int, _ map[int]string) ([]dataplane.ProxyARPAdded, map[string]map[int]struct{}, error) {
			return added, map[string]map[int]struct{}{
				linuxIf: {unix.AF_INET: {}, unix.AF_INET6: {}},
			}, nil
		}
		t.Cleanup(func() { proxyARPApplyFn = prevApply })

		cm := cluster.NewManager(0, 1)
		cm.UpdateConfig(cfg.Chassis.Cluster)
		cm.SetGroupStateForTesting(1, cluster.StatePrimary)

		var gotIPs []string
		var capturedPred l2announce.BurstStillValid
		prevGARP := proxyARPSendGARPFn
		proxyARPSendGARPFn = func(_ string, ip net.IP, count int, stillValid l2announce.BurstStillValid) error {
			if ip.To4() == nil {
				t.Errorf("unexpected non-IPv4 GARP for %v", ip)
			}
			if count != 1 {
				t.Errorf("reconcile GARP count = %d, want 1", count)
			}
			if stillValid == nil {
				t.Fatal("live commit RG GARP must pass a non-nil stillValid ownership fence")
			}
			if !stillValid() {
				t.Fatal("stillValid returned false while RG 1 is primary")
			}
			capturedPred = stillValid
			gotIPs = append(gotIPs, ip.String())
			return nil
		}
		t.Cleanup(func() { proxyARPSendGARPFn = prevGARP })

		d := &Daemon{cluster: cm}
		d.reconcileProxyARPWithCommitGARP(cfg, true)
		if len(gotIPs) != l2announce.PoolAnnounceMaxAddresses {
			t.Fatalf("live-commit primary RG emitted %d GARPs, want bounded cap %d",
				len(gotIPs), l2announce.PoolAnnounceMaxAddresses)
		}
		for i := 0; i < l2announce.PoolAnnounceMaxAddresses; i++ {
			want := fmt.Sprintf("198.51.100.%d", i)
			if gotIPs[i] != want {
				t.Fatalf("gotIPs[%d] = %s, want deterministic sorted %s", i, gotIPs[i], want)
			}
		}
		// Demoting RG 1 must immediately invalidate the captured stillValid fence.
		cm.SetGroupStateForTesting(1, cluster.StateSecondary)
		if capturedPred() {
			t.Fatal("captured stillValid fence stayed true after RG 1 demoted to secondary")
		}
	})

	t.Run("mixed RG-owned and standalone interfaces skip only RG-owned on nudge", func(t *testing.T) {
		const mixedLines = "" +
			"set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24\n" +
			"set security nat proxy-arp interface reth0 address 198.51.100.10/32\n" +
			"set security nat proxy-arp interface ge-0/0/1 address 198.51.100.20/32\n"
		store := fenceTestStore(t, dualStackLargePoolSetLines19475(true, mixedLines))
		cfg := store.ActiveConfig()
		rethLinux := cfg.ResolveKernelIfName("reth0")
		standaloneLinux := cfg.ResolveKernelIfName("ge-0/0/1")
		withFakeIfaceResolver(t, map[string]int{
			rethLinux:       42,
			standaloneLinux: 43,
		})

		added := []dataplane.ProxyARPAdded{
			{Ifindex: 42, IP: net.IPv4(198, 51, 100, 10), Iface: rethLinux, Family: unix.AF_INET},
			{Ifindex: 43, IP: net.IPv4(198, 51, 100, 20), Iface: standaloneLinux, Family: unix.AF_INET},
		}
		prevApply := proxyARPApplyFn
		proxyARPApplyFn = func(_ *config.Config, _, _ map[string]int, _ map[int]string) ([]dataplane.ProxyARPAdded, map[string]map[int]struct{}, error) {
			return added, map[string]map[int]struct{}{
				rethLinux:       {unix.AF_INET: {}},
				standaloneLinux: {unix.AF_INET: {}},
			}, nil
		}
		t.Cleanup(func() { proxyARPApplyFn = prevApply })

		var got []string
		prevGARP := proxyARPSendGARPFn
		proxyARPSendGARPFn = func(iface string, ip net.IP, _ int, stillValid l2announce.BurstStillValid) error {
			if stillValid == nil || !stillValid() {
				t.Errorf("standalone GARP received invalid stillValid predicate")
			}
			got = append(got, iface+":"+ip.String())
			return nil
		}
		t.Cleanup(func() { proxyARPSendGARPFn = prevGARP })

		cm := cluster.NewManager(0, 1)
		cm.UpdateConfig(cfg.Chassis.Cluster)
		cm.SetGroupStateForTesting(1, cluster.StatePrimary)

		d := &Daemon{cluster: cm}
		d.reconcileProxyARP(cfg)
		want := standaloneLinux + ":198.51.100.20"
		if len(got) != 1 || got[0] != want {
			t.Fatalf("mixed pass GARPs = %v, want [%s] (RG-owned skipped, standalone kept)", got, want)
		}
	})

	t.Run("standalone non-RG interface skips leading IPv6 and emits deterministic sorted first 64 IPv4", func(t *testing.T) {
		cfg := &config.Config{}
		// Include an inert RETH stanza with Chassis.Cluster == nil to verify
		// standalone configs are never misclassified as HA-owned.
		cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
			"ge-0/0/1": {Name: "ge-0/0/1"},
			"reth0":    {Name: "reth0", RedundancyGroup: 1},
		}
		addrs := make([]string, 0, 82)
		addrs = append(addrs, "2001:db8::1/128", "2001:db8::2/128")
		for i := 0; i < 80; i++ {
			addrs = append(addrs, fmt.Sprintf("198.51.100.%d/32", i+1))
		}
		cfg.Security.NAT.ProxyARP = []*config.ProxyARPEntry{
			{Interface: "ge-0/0/1", Addresses: addrs},
		}
		linuxIf := cfg.ResolveKernelIfName("ge-0/0/1")
		const ifIdx = 7
		withFakeIfaceResolver(t, map[string]int{linuxIf: ifIdx})

		// Prepend the 2 AF_INET6 entries BEFORE the 80 reverse-ordered AF_INET
		// entries so the loop exercises skipping AF_INET6 before the 64-entry
		// cap AND deterministically sorts IPv4 before truncation.
		added := make([]dataplane.ProxyARPAdded, 0, 82)
		added = append(added,
			dataplane.ProxyARPAdded{Ifindex: ifIdx, IP: net.ParseIP("2001:db8::1"), Iface: linuxIf, Family: unix.AF_INET6},
			dataplane.ProxyARPAdded{Ifindex: ifIdx, IP: net.ParseIP("2001:db8::2"), Iface: linuxIf, Family: unix.AF_INET6},
		)
		for i := 80; i >= 1; i-- {
			added = append(added, dataplane.ProxyARPAdded{
				Ifindex: ifIdx,
				IP:      net.IPv4(198, 51, 100, byte(i)),
				Iface:   linuxIf,
				Family:  unix.AF_INET,
			})
		}

		prevApply := proxyARPApplyFn
		proxyARPApplyFn = func(_ *config.Config, _, _ map[string]int, _ map[int]string) ([]dataplane.ProxyARPAdded, map[string]map[int]struct{}, error) {
			return added, map[string]map[int]struct{}{
				linuxIf: {unix.AF_INET: {}, unix.AF_INET6: {}},
			}, nil
		}
		t.Cleanup(func() { proxyARPApplyFn = prevApply })

		var gotIPs []string
		prevGARP := proxyARPSendGARPFn
		proxyARPSendGARPFn = func(_ string, ip net.IP, _ int, stillValid l2announce.BurstStillValid) error {
			if ip.To4() == nil {
				t.Errorf("unexpected non-IPv4 GARP for %v", ip)
			}
			if stillValid == nil || !stillValid() {
				t.Errorf("standalone GARP received invalid stillValid predicate")
			}
			gotIPs = append(gotIPs, ip.String())
			return nil
		}
		t.Cleanup(func() { proxyARPSendGARPFn = prevGARP })

		d := &Daemon{}
		d.reconcileProxyARP(cfg)
		if len(gotIPs) != l2announce.PoolAnnounceMaxAddresses {
			t.Fatalf("standalone reconcileProxyARP emitted %d GARPs, want bounded cap %d",
				len(gotIPs), l2announce.PoolAnnounceMaxAddresses)
		}
		for i := 0; i < l2announce.PoolAnnounceMaxAddresses; i++ {
			want := fmt.Sprintf("198.51.100.%d", i+1)
			if gotIPs[i] != want {
				t.Fatalf("gotIPs[%d] = %s, want deterministic sorted %s", i, gotIPs[i], want)
			}
		}
	})
}

func TestWarnPoolTruncOncePerFamily19475(t *testing.T) {
	d := &Daemon{}
	if !d.warnPoolTruncOnce(1, true, false) {
		t.Fatal("first v4 truncation on RG 1 must warn")
	}
	if d.warnPoolTruncOnce(1, true, false) {
		t.Fatal("repeated v4-only truncation on RG 1 must be suppressed")
	}
	if !d.warnPoolTruncOnce(1, true, true) {
		t.Fatal("newly added v6 truncation on RG 1 must warn once")
	}
	if d.warnPoolTruncOnce(1, true, true) {
		t.Fatal("repeated v4+v6 truncation on RG 1 must be suppressed")
	}
	if d.warnPoolTruncOnce(1, false, true) {
		t.Fatal("already-warned v6 truncation on RG 1 must stay suppressed")
	}
	if !d.warnPoolTruncOnce(2, false, true) {
		t.Fatal("first v6 truncation on distinct RG 2 must warn")
	}
}
