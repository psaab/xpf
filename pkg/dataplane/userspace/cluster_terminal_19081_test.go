package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func withRealImportAndKernelDefaults19081(t *testing.T, v4Confirmed, v6Confirmed bool) {
	t.Helper()
	prevImport := learnedRouteImportFn
	t.Cleanup(func() { learnedRouteImportFn = prevImport })
	learnedRouteImportFn = routing.ImportLearnedRoutes

	prevRules := ruleListFn
	t.Cleanup(func() { ruleListFn = prevRules })
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }

	t.Cleanup(routing.SetLearnedRouteListFnForTest(func(family int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
		if filter == nil || filter.Table != learnedRouteMainTableID {
			return nil, nil
		}
		return []netlink.Route{{
			Dst:      nil,
			Type:     unix.RTN_BLACKHOLE,
			Priority: 20,
			Protocol: netlink.RouteProtocol(196), // RTPROT_ZSTATIC
		}}, nil
	}))

	t.Cleanup(routing.SetClusterNull0VerifierForTest(func(family int) (bool, error) {
		switch family {
		case netlink.FAMILY_V4:
			return v4Confirmed, nil
		case netlink.FAMILY_V6:
			return v6Confirmed, nil
		default:
			return false, nil
		}
	}))
}

func assertDefaultLearnedRows19081(t *testing.T, routes []RouteSnapshot, wantV4CT, wantV6CT bool) {
	t.Helper()
	var sawV4, sawV6 bool
	for _, r := range routes {
		if r.Table == "inet.0" && r.Family == "inet" && r.Destination == "0.0.0.0/0" && r.Discard && r.Preference == routing.LearnedRouteImportPreference {
			sawV4 = true
			if r.ClusterTerminal != wantV4CT {
				t.Errorf("v4 learned default = %+v, want ClusterTerminal=%v", r, wantV4CT)
			}
		}
		if r.Table == "inet6.0" && r.Family == "inet6" && r.Destination == "::/0" && r.Discard && r.Preference == routing.LearnedRouteImportPreference {
			sawV6 = true
			if r.ClusterTerminal != wantV6CT {
				t.Errorf("v6 learned default = %+v, want ClusterTerminal=%v", r, wantV6CT)
			}
		}
		if !wantV4CT && r.Family == "inet" && r.ClusterTerminal {
			t.Errorf("unexpected inet ClusterTerminal=true row: %+v", r)
		}
		if !wantV6CT && r.Family == "inet6" && r.ClusterTerminal {
			t.Errorf("unexpected inet6 ClusterTerminal=true row: %+v", r)
		}
	}
	if !sawV4 || !sawV6 {
		t.Fatalf("missing learned default rows: sawV4=%v sawV6=%v (routes=%+v)", sawV4, sawV6, routes)
	}
}

func TestSnapshotClusterNull0EndToEnd19081(t *testing.T) {
	t.Run("genuine cluster Null0 v4 and v6 tagged ClusterTerminal", func(t *testing.T) {
		withRealImportAndKernelDefaults19081(t, true, true)
		cfg := &config.Config{
			Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{ClusterID: 1}},
		}
		cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{{
			Destination: "0.0.0.0/0", Preference: 5,
			NextHops: []config.NextHopEntry{{Address: "172.16.50.1"}},
		}}
		cfg.RoutingOptions.Inet6StaticRoutes = []*config.StaticRoute{{
			Destination: "::/0", Preference: 5,
			NextHops: []config.NextHopEntry{{Address: "2001:db8:50::1"}},
		}}

		routes, _, err := buildRouteSnapshots(cfg, nil, nil)
		if err != nil {
			t.Fatalf("buildRouteSnapshots: %v", err)
		}
		assertDefaultLearnedRows19081(t, routes, true, true)
	})

	t.Run("standalone blackhole defaults never tagged ClusterTerminal without operator discard", func(t *testing.T) {
		// Unconfounded standalone test: NO operator discard in cfg. Even when
		// fibimport's verifier returns true, cfg.Chassis.Cluster == nil MUST
		// strip ClusterTerminal while preserving both learned Discard rows.
		withRealImportAndKernelDefaults19081(t, true, true)
		cfg := &config.Config{}
		cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{{
			Destination: "0.0.0.0/0", Preference: 5,
			NextHops: []config.NextHopEntry{{Address: "172.16.50.1"}},
		}}
		cfg.RoutingOptions.Inet6StaticRoutes = []*config.StaticRoute{{
			Destination: "::/0", Preference: 5,
			NextHops: []config.NextHopEntry{{Address: "2001:db8:50::1"}},
		}}

		routes, _, err := buildRouteSnapshots(cfg, nil, nil)
		if err != nil {
			t.Fatalf("buildRouteSnapshots: %v", err)
		}
		assertDefaultLearnedRows19081(t, routes, false, false)
	})

	t.Run("cluster operator discard and reject at pref 5, 210, and exact AD-250 tie never tagged ClusterTerminal", func(t *testing.T) {
		for _, isReject := range []bool{false, true} {
			for _, pref := range []int{5, 210, 250} {
				// Even when zebra reports true (exact AD-250 YANG key collision
				// in FRR staticd), config-side guard must keep ClusterTerminal=false.
				withRealImportAndKernelDefaults19081(t, true, true)
				cfg := &config.Config{
					Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{ClusterID: 1}},
				}
				cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{{
					Destination: "0.0.0.0/0", Preference: pref, Discard: !isReject, Reject: isReject,
				}}
				cfg.RoutingOptions.Inet6StaticRoutes = []*config.StaticRoute{{
					Destination: "::/0", Preference: pref, Discard: !isReject, Reject: isReject,
				}}

				routes, _, err := buildRouteSnapshots(cfg, nil, nil)
				if err != nil {
					t.Fatalf("reject=%v pref=%d buildRouteSnapshots: %v", isReject, pref, err)
				}
				assertDefaultLearnedRows19081(t, routes, false, false)
			}
		}
	})

	t.Run("cluster operator discard or reject worse than AD 250 preserves genuine ClusterTerminal", func(t *testing.T) {
		withRealImportAndKernelDefaults19081(t, true, true)
		cfg := &config.Config{
			Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{ClusterID: 1}},
		}
		cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{{
			Destination: "0.0.0.0/0", Preference: 254, Discard: true,
		}}
		cfg.RoutingOptions.Inet6StaticRoutes = []*config.StaticRoute{{
			Destination: "::/0", Preference: 254, Reject: true,
		}}

		routes, _, err := buildRouteSnapshots(cfg, nil, nil)
		if err != nil {
			t.Fatalf("buildRouteSnapshots: %v", err)
		}
		assertDefaultLearnedRows19081(t, routes, true, true)
	})

	t.Run("no-install, next-table, and zero-padded non-FIB operator defaults do not strip genuine ClusterTerminal", func(t *testing.T) {
		withRealImportAndKernelDefaults19081(t, true, true)
		cfg := &config.Config{
			Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{ClusterID: 1}},
		}
		cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{
			{Destination: "0.0.0.0/0", Preference: 5, Discard: true, NoInstall: true},
			{Destination: "0.0.0.0/0", Preference: 5, Discard: true, NextTable: "vrf-a.inet.0"},
			{Destination: "0.0.0.0/00", Preference: 5, Discard: true},
		}
		cfg.RoutingOptions.Inet6StaticRoutes = []*config.StaticRoute{
			{Destination: "::/0", Preference: 5, Reject: true, NoInstall: true},
			{Destination: "::/00", Preference: 5, Discard: true},
		}

		routes, _, err := buildRouteSnapshots(cfg, nil, nil)
		if err != nil {
			t.Fatalf("buildRouteSnapshots: %v", err)
		}
		assertDefaultLearnedRows19081(t, routes, true, true)
	})

	t.Run("generate-route default strips ClusterTerminal only when FRR renders it at pref <= 250", func(t *testing.T) {
		// Unconditional generate default (default pref 130 <= 250) -> strips ClusterTerminal.
		withRealImportAndKernelDefaults19081(t, true, true)
		cfg := &config.Config{
			Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{ClusterID: 1}},
		}
		cfg.RoutingOptions.GenerateRoutes = []*config.GenerateRoute{
			{Prefix: "0.0.0.0/0"},
			{Prefix: "::/0"},
		}
		routes, _, err := buildRouteSnapshots(cfg, nil, nil)
		if err != nil {
			t.Fatalf("unconditional generate buildRouteSnapshots: %v", err)
		}
		assertDefaultLearnedRows19081(t, routes, false, false)

		// Policy-bearing, IS-IS-withheld (pref 50 with active IS-IS), and pref 254
		// generate defaults do NOT render at <= 250 -> genuine ClusterTerminal stays true.
		withRealImportAndKernelDefaults19081(t, true, true)
		cfg2 := &config.Config{
			Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{ClusterID: 1}},
			Protocols: config.ProtocolsConfig{
				ISIS: &config.ISISConfig{
					NET:        "49.0001.1921.6800.1001.00",
					Interfaces: []*config.ISISInterface{{Name: "ge-0/0/0.0"}},
				},
			},
		}
		cfg2.RoutingOptions.GenerateRoutes = []*config.GenerateRoute{
			{Prefix: "0.0.0.0/0", Policy: "contributors"},
			{Prefix: "0.0.0.0/0", Preference: 50},
			{Prefix: "::/0", Preference: 254},
		}
		routes2, _, err := buildRouteSnapshots(cfg2, nil, nil)
		if err != nil {
			t.Fatalf("non-winning generate buildRouteSnapshots: %v", err)
		}
		assertDefaultLearnedRows19081(t, routes2, true, true)
	})

	t.Run("covering discard resolving default static stays unmarked when FRR RIB rejects tag 2500", func(t *testing.T) {
		withRealImportAndKernelDefaults19081(t, false, false)
		cfg := &config.Config{
			Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{ClusterID: 1}},
		}
		cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{
			{Destination: "0.0.0.0/0", Preference: 5, NextHops: []config.NextHopEntry{{Address: "192.0.2.1"}}},
			{Destination: "192.0.2.0/23", Preference: 5, Discard: true},
		}

		routes, _, err := buildRouteSnapshots(cfg, nil, nil)
		if err != nil {
			t.Fatalf("buildRouteSnapshots: %v", err)
		}
		assertDefaultLearnedRows19081(t, routes, false, false)
	})
}
