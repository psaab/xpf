package userspace

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/vishvananda/netlink"
)

// #19464: RouteSnapshot.Preference crosses the control-socket snapshot wire as
// a Go signed int into Rust i32 (userspace-dp/src/protocol/snapshot.rs) and
// must be non-negative for populate_routes (fib.rs RoutePreferenceOutOfRange).
// On tolerant-load / HA sync paths (#1960), an out-of-range preference (>254,
// >i32::MAX, or negative) must be coerced to match FRR's installable bounds
// (1..254, defaulting non-positive authored values to 5) so the userspace
// helper never rejects the whole apply_snapshot while FRR clamps and succeeds.
//
// FAIL-ON-REVERT: reverting coerceWireStaticRoutePreference lets values like
// math.MaxInt32+1 / math.MaxUint32 / math.MaxInt64 or negative integers reach
// RouteSnapshot.Preference verbatim (causing Rust serde_json i32 overflow or
// RoutePreferenceOutOfRange) and diverge from FRR's clamped distance 254 / 5.
func TestRouteSnapshotPreferenceCoercionMatchesFRR_19464(t *testing.T) {
	origRuleList := ruleListFn
	t.Cleanup(func() { ruleListFn = origRuleList })
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }
	withLearnedRoutes(t, fixedLearned())

	ifaces := []InterfaceSnapshot{
		{
			Name:    "ge-0-0-0",
			Ifindex: 10,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "192.0.2.10/24", Scope: int(netlink.SCOPE_UNIVERSE)},
				{Family: "inet6", Address: "2001:db8::10/64", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
		{
			Name:    "ge-0/0/1.0",
			Ifindex: 11,
			Addresses: []InterfaceAddressSnapshot{
				{Family: "inet", Address: "198.51.100.10/24", Scope: int(netlink.SCOPE_UNIVERSE)},
				{Family: "inet6", Address: "2001:db8:1::10/64", Scope: int(netlink.SCOPE_UNIVERSE)},
			},
		},
	}

	cases := []struct {
		name     string
		rawPref  int64
		wantPref int
	}{
		{"min_int64", math.MinInt64, config.DefaultStaticRoutePreference},
		{"below_i32_min", math.MinInt32 - 1, config.DefaultStaticRoutePreference},
		{"i32_min", math.MinInt32, config.DefaultStaticRoutePreference},
		{"negative_five", -5, config.DefaultStaticRoutePreference},
		{"explicit_zero", 0, config.DefaultStaticRoutePreference},
		{"min_valid", 1, 1},
		{"default_valid", 5, 5},
		{"mid_valid", 200, 200},
		{"max_valid", 254, 254},
		{"frr_distance_infinity", 255, 254},
		{"above_frr_max", 256, 254},
		{"i32_max", math.MaxInt32, 254},
		{"above_i32_max", math.MaxInt32 + 1, 254},
		{"u32_max", math.MaxUint32, 254},
		{"above_u32_max", math.MaxUint32 + 1, 254},
		{"max_int64", math.MaxInt64, 254},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			val := strconv.FormatInt(tc.rawPref, 10)
			lines := []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.10/24",
				"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::10/64",
				"set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.10/24",
				"set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:1::10/64",
				// Global IPv4 static unicast, discard, reject, next-table, and QNH.
				"set routing-options static route 10.1.0.0/16 next-hop 192.0.2.1 preference " + val,
				"set routing-options static route 10.2.0.0/16 discard preference " + val,
				"set routing-options static route 10.3.0.0/16 reject preference " + val,
				"set routing-options static route 10.4.0.0/16 next-table blue.inet.0 preference " + val,
				"set routing-options static route 10.5.0.0/16 next-hop 192.0.2.1",
				"set routing-options static route 10.5.0.0/16 qualified-next-hop 192.0.2.2 preference " + val,
				// Global rib inet6.0 static + QNH.
				"set routing-options rib inet6.0 static route 2001:db8:10::/48 next-hop 2001:db8::1 preference " + val,
				"set routing-options rib inet6.0 static route 2001:db8:11::/48 next-hop 2001:db8::1",
				"set routing-options rib inet6.0 static route 2001:db8:11::/48 qualified-next-hop 2001:db8::2 preference " + val,
				// Routing-instance v4 and v6 statics.
				"set routing-instances blue instance-type virtual-router",
				"set routing-instances blue interface ge-0/0/1.0",
				"set routing-instances blue routing-options static route 10.20.0.0/16 next-hop 198.51.100.1 preference " + val,
				"set routing-instances blue routing-options rib blue.inet6.0 static route 2001:db8:20::/48 next-hop 2001:db8:1::1 preference " + val,
				// Generate route (preference 1..254; <=0 -> 130, >254 -> 254).
				"set routing-options generate route 10.99.0.0/16 discard preference " + val,
			}

			tree := treeFromSet6722(t, lines)
			// Strict commit schema gate must reject out-of-range values and
			// accept [1..254].
			schemaErr := config.SchemaValidate(tree)
			if tc.rawPref >= config.MinStaticRoutePreference && tc.rawPref <= config.MaxStaticRoutePreference {
				if schemaErr != nil {
					t.Fatalf("strict SchemaValidate unexpectedly rejected valid preference %d: %v", tc.rawPref, schemaErr)
				}
			} else if schemaErr == nil {
				t.Fatalf("strict SchemaValidate unexpectedly accepted out-of-range preference %d", tc.rawPref)
			}

			cfg, err := config.CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient(%d): %v", tc.rawPref, err)
			}

			var logs bytes.Buffer
			prevLog := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			routes, _, err := buildRouteSnapshots(cfg, ifaces, nil)
			slog.SetDefault(prevLog)
			if err != nil {
				t.Fatalf("buildRouteSnapshots(%d): %v", tc.rawPref, err)
			}

			// Every single RouteSnapshot in the snapshot must fit Rust i32 and
			// be non-negative (preventing both serde_json decode abort and
			// fib.rs RoutePreferenceOutOfRange).
			for _, r := range routes {
				if r.Preference < 0 || int64(r.Preference) > math.MaxInt32 {
					t.Fatalf("route %+v carries out-of-i32/negative preference %d", r, r.Preference)
				}
			}

			findOne := func(table, family, dest, nh string) RouteSnapshot {
				t.Helper()
				for _, r := range routes {
					if r.Table != table || r.Family != family || r.Destination != dest {
						continue
					}
					if nh != "" && !slices.Contains(r.NextHops, nh) {
						continue
					}
					return r
				}
				t.Fatalf("route (%s, %s, %s, nh=%q) not found in %+v", table, family, dest, nh, routes)
				return RouteSnapshot{}
			}

			checks := []struct {
				label  string
				table  string
				family string
				dest   string
				nh     string
				want   int
			}{
				{"global-v4-unicast", "inet.0", "inet", "10.1.0.0/16", "192.0.2.1", tc.wantPref},
				{"global-v4-discard", "inet.0", "inet", "10.2.0.0/16", "", tc.wantPref},
				{"global-v4-reject", "inet.0", "inet", "10.3.0.0/16", "", tc.wantPref},
				{"global-v4-next-table", "inet.0", "inet", "10.4.0.0/16", "", tc.wantPref},
				{"global-v4-qnh", "inet.0", "inet", "10.5.0.0/16", "192.0.2.2", tc.wantPref},
				{"global-v6-unicast", "inet6.0", "inet6", "2001:db8:10::/48", "2001:db8::1", tc.wantPref},
				{"global-v6-qnh", "inet6.0", "inet6", "2001:db8:11::/48", "2001:db8::2", tc.wantPref},
				{"ri-v4-unicast", "blue.inet.0", "inet", "10.20.0.0/16", "198.51.100.1", tc.wantPref},
				{"ri-v6-unicast", "blue.inet6.0", "inet6", "2001:db8:20::/48", "2001:db8:1::1", tc.wantPref},
				{"generate-route", "inet.0", "inet", "10.99.0.0/16", "", config.EffectiveGenerateRoutePreference(int(tc.rawPref))},
			}
			for _, chk := range checks {
				got := findOne(chk.table, chk.family, chk.dest, chk.nh)
				if got.Preference != chk.want {
					t.Errorf("%s (raw=%d): Preference = %d, want %d (row=%+v)",
						chk.label, tc.rawPref, got.Preference, chk.want, got)
				}
			}

			// Verify 1:1 agreement with FRR's rendered static route distances.
			frrLines := frr.New().RenderStaticLines(&frr.FullConfig{
				StaticRoutes:      cfg.RoutingOptions.StaticRoutes,
				Inet6StaticRoutes: cfg.RoutingOptions.Inet6StaticRoutes,
				Instances: []frr.InstanceConfig{{
					Name:              "blue",
					VRFName:           "vrf-blue",
					StaticRoutes:      cfg.RoutingInstances[0].StaticRoutes,
					Inet6StaticRoutes: cfg.RoutingInstances[0].Inet6StaticRoutes,
				}},
			})
			joinedFRR := strings.Join(frrLines, "\n")
			wantFRRLines := []string{
				fmt.Sprintf("ip route 10.1.0.0/16 192.0.2.1 %d", tc.wantPref),
				fmt.Sprintf("ip route 10.2.0.0/16 Null0 %d", tc.wantPref),
				fmt.Sprintf("ip route 10.3.0.0/16 reject %d", tc.wantPref),
				fmt.Sprintf("ip route 10.5.0.0/16 192.0.2.2 %d", tc.wantPref),
				fmt.Sprintf("ipv6 route 2001:db8:10::/48 2001:db8::1 %d", tc.wantPref),
				fmt.Sprintf("ipv6 route 2001:db8:11::/48 2001:db8::2 %d", tc.wantPref),
				fmt.Sprintf("ip route 10.20.0.0/16 198.51.100.1 %d vrf vrf-blue", tc.wantPref),
				fmt.Sprintf("ipv6 route 2001:db8:20::/48 2001:db8:1::1 %d vrf vrf-blue", tc.wantPref),
			}
			for _, wantLine := range wantFRRLines {
				if !strings.Contains(joinedFRR, wantLine) {
					t.Errorf("raw=%d: FRR rendered static lines missing %q\ngot:\n%s", tc.rawPref, wantLine, joinedFRR)
				}
			}

			// Out-of-range values must log a coercion warning; in-range values must not.
			outOfRange := tc.rawPref < config.MinStaticRoutePreference || tc.rawPref > config.MaxStaticRoutePreference
			hasWarn := strings.Contains(logs.String(), "(#19464)")
			if outOfRange && !hasWarn {
				t.Errorf("raw=%d: expected coercion warning (#19464), got logs=%q", tc.rawPref, logs.String())
			}
			if !outOfRange && hasWarn {
				t.Errorf("raw=%d: unexpected coercion warning for in-range value, logs=%q", tc.rawPref, logs.String())
			}

			// Full apply_snapshot wire JSON must decode every route preference
			// strictly inside Rust i32 [0..254].
			snap := mustBuildSnapshot(t, cfg, config.UserspaceConfig{}, 1, 0)
			rawJSON, err := json.Marshal(&ControlRequest{Type: "apply_snapshot", Snapshot: snap})
			if err != nil {
				t.Fatalf("marshal ControlRequest: %v", err)
			}
			var decoded struct {
				Snapshot struct {
					Routes []struct {
						Destination string `json:"destination"`
						Preference  int64  `json:"preference"`
					} `json:"routes"`
				} `json:"snapshot"`
			}
			if err := json.Unmarshal(rawJSON, &decoded); err != nil {
				t.Fatalf("unmarshal ControlRequest JSON: %v", err)
			}
			for _, r := range decoded.Snapshot.Routes {
				if r.Preference < 0 || r.Preference > config.MaxStaticRoutePreference {
					t.Fatalf("wire JSON route %s preference %d out of Rust i32/FRR range [0,%d]",
						r.Destination, r.Preference, config.MaxStaticRoutePreference)
				}
			}
		})
	}
}

// TestRouteSnapshotClampedQNHCollapsesToECMP_19464 pins that two tolerant-path
// qualified-next-hops whose preferences both exceed FRR's installable ceiling
// 254 (e.g. 255 and math.MaxInt32+1) clamp to 254 and group into a single ECMP
// tier — matching FRR's rendering of both at distance 254.
func TestRouteSnapshotClampedQNHCollapsesToECMP_19464(t *testing.T) {
	origRuleList := ruleListFn
	t.Cleanup(func() { ruleListFn = origRuleList })
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }
	withLearnedRoutes(t, fixedLearned())

	cfg := &config.Config{}
	cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{{
		Destination: "10.77.0.0/16",
		Preference:  5,
		NextHops: []config.NextHopEntry{
			{Address: "192.0.2.1", Preference: 255, HasPreference: true},
			{Address: "192.0.2.2", Preference: math.MaxInt32 + 1, HasPreference: true},
		},
	}}
	ifaces := []InterfaceSnapshot{{
		Name:    "ge-0-0-0",
		Ifindex: 10,
		Addresses: []InterfaceAddressSnapshot{
			{Family: "inet", Address: "192.0.2.10/24", Scope: int(netlink.SCOPE_UNIVERSE)},
		},
	}}
	routes, _, err := buildRouteSnapshots(cfg, ifaces, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}
	var hits []RouteSnapshot
	for _, r := range routes {
		if r.Destination == "10.77.0.0/16" {
			hits = append(hits, r)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("expected 1 clamped ECMP row at preference 254, got %d: %+v", len(hits), hits)
	}
	if hits[0].Preference != config.MaxStaticRoutePreference {
		t.Fatalf("clamped ECMP preference = %d, want %d", hits[0].Preference, config.MaxStaticRoutePreference)
	}
	if len(hits[0].NextHops) != 2 {
		t.Fatalf("clamped ECMP next-hops = %v, want 2 members", hits[0].NextHops)
	}
}

// TestValidateRouteSnapshotForWireCoercesPreference_19464 pins the defense-in-depth
// wire guard in validateRouteSnapshotForWire: even a synthetic RouteSnapshot
// constructed outside addRoutes cannot cross into the helper with a negative or
// >254 (>i32::MAX) preference, while 0 (connected/direct) and 1..254 pass through.
func TestValidateRouteSnapshotForWireCoercesPreference_19464(t *testing.T) {
	for _, tc := range []struct {
		in   int
		want int
	}{
		{math.MinInt64, config.DefaultStaticRoutePreference},
		{math.MinInt32 - 1, config.DefaultStaticRoutePreference},
		{-1, config.DefaultStaticRoutePreference},
		{0, 0},
		{1, 1},
		{254, 254},
		{255, 254},
		{math.MaxInt32 + 1, 254},
		{math.MaxInt64, 254},
	} {
		got, ok := validateRouteSnapshotForWire(RouteSnapshot{
			Table:       "inet.0",
			Family:      "inet",
			Destination: "10.0.0.0/8",
			Preference:  tc.in,
		})
		if !ok {
			t.Fatalf("validateRouteSnapshotForWire(%d) unexpectedly dropped route", tc.in)
		}
		if got.Preference != tc.want {
			t.Errorf("validateRouteSnapshotForWire(%d).Preference = %d, want %d", tc.in, got.Preference, tc.want)
		}
	}
}
