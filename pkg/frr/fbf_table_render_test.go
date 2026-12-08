package frr

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #1827 PR-2 — forwarding-instance table ownership and real FRR validation.
//
// Before PR-2, forwarding-instance statics rendered with vrfName == ""
// and therefore landed in the DEFAULT kernel table, while the userspace
// dataplane filed the same routes under `<ri>.inet.0` and the FBF/PBR
// `ip rule`s pointed at the instance's TableID (which stayed empty):
// kernel vs dataplane divergence, and main-table pollution. PR-2
// renders them with a trailing `table <id>`.

// TestRenderedRoutingConfigAcceptedByFRR11417 uses FRR's integrated command
// parser, not a second copy of the renderer's expected strings. Dry-run mode
// neither connects to routing daemons nor changes the host routing tables.
func TestRenderedRoutingConfigAcceptedByFRR11417(t *testing.T) {
	vtysh := os.Getenv("FRR_VTYSH_BINARY")
	if vtysh == "" {
		var err error
		vtysh, err = exec.LookPath("vtysh")
		if errors.Is(err, exec.ErrNotFound) {
			// LookPath also returns ErrNotFound when every candidate is
			// unusable. Only a genuinely absent installation may skip.
			for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
				candidate := filepath.Join(dir, "vtysh")
				_, statErr := os.Lstat(candidate)
				if statErr == nil {
					t.Fatalf("FRR vtysh exists on PATH but is unusable: %s", candidate)
				}
				if !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("inspect FRR vtysh candidate %s: %v", candidate, statErr)
				}
			}
			t.Skip("FRR vtysh is absent from PATH; real routing-config validation cannot run")
		}
		if err != nil {
			t.Fatalf("resolve FRR vtysh executable: %v", err)
		}
	}
	tests := []struct {
		name        string
		config      FullConfig
		keyword     string
		mustContain []string
	}{
		{
			name: "forwarding IPv4 IPv6 and preferred route",
			config: FullConfig{
				Instances: []InstanceConfig{{
					Name: "ISP-B", TableID: 100,
					StaticRoutes: []*config.StaticRoute{
						{Destination: "0.0.0.0/0", NextHops: []config.NextHopEntry{{Address: "172.16.80.1"}}, Preference: 5},
						{Destination: "10.66.0.0/16", Discard: true},
					},
					Inet6StaticRoutes: []*config.StaticRoute{
						{Destination: "::/0", NextHops: []config.NextHopEntry{{Address: "2001:db8:80::1"}}},
					},
				}},
				PreferredRoutes: []config.RouteOverlayEntry{
					{RoutingInstance: "ISP-B", Destination: "0.0.0.0/0", NextHop: "172.16.50.1", Policy: "wan-failover"},
				},
			},
			keyword: "ip route ",
		},
		{
			name: "virtual router IPv4 and IPv6",
			config: FullConfig{
				Instances: []InstanceConfig{{
					Name: "BLUE", VRFName: "vrf-BLUE", TableID: 101,
					StaticRoutes: []*config.StaticRoute{
						{Destination: "10.9.0.0/16", NextHops: []config.NextHopEntry{{Address: "192.0.2.1"}}},
					},
					Inet6StaticRoutes: []*config.StaticRoute{
						{Destination: "2001:db8:9::/48", NextHops: []config.NextHopEntry{{Address: "2001:db8::1"}}},
					},
				}},
			},
			keyword: "ip route ",
		},
		{
			name: "BGP IPv4 and familyless IPv6 peers",
			config: FullConfig{BGP: &config.BGPConfig{
				LocalAS: 65000,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65001},
					{Address: "2001:db8::1", PeerAS: 65002},
				},
			}},
			keyword: "router bgp ",
		},
		{
			name: "interface bandwidths 100m 10g 400g 2000g and OSPF auto-cost",
			config: FullConfig{
				InterfaceBandwidths: map[string]uint64{
					"ge-0-0-0": 500_000,           // 500k -> floor 1 Mbps
					"ge-0-0-1": 100_000_000,       // 100m -> 100 Mbps
					"ge-0-0-2": 10_000_000_000,    // 10g -> 10000 Mbps
					"ge-0-0-3": 400_000_000_000,   // 400g -> 400000 Mbps
					"ge-0-0-4": 2_000_000_000_000, // 2000g -> clamped 1000000 Mbps
				},
				OSPF: &config.OSPFConfig{
					RouterID:               "10.0.0.1",
					ReferenceBandwidthMbps: 100000,
					Areas: []*config.OSPFArea{{
						ID: "0.0.0.0",
						Interfaces: []*config.OSPFInterface{
							{Name: "ge-0-0-1"},
							{Name: "ge-0-0-2"},
							{Name: "ge-0-0-3"},
						},
					}},
				},
			},
			keyword: " bandwidth ",
		},
		{
			name: "IS-IS boundary NETs 8-octet and 20-octet canonical (#19497)",
			config: FullConfig{
				ISIS: &config.ISISConfig{
					NET:        "49.0123.6452.1972.00",
					Level:      "level-2",
					Interfaces: []*config.ISISInterface{{Name: "ge-0-0-0"}},
				},
				Instances: []InstanceConfig{{
					Name: "ISIS20", VRFName: "vrf-ISIS20", TableID: 102,
					ISIS: &config.ISISConfig{
						NET:        "49.0001.0002.0003.0004.0005.0006.0007.0008.0009.00",
						Level:      "level-1-2",
						Interfaces: []*config.ISISInterface{{Name: "ge-0-0-1"}},
					},
				}},
			},
			keyword: "router isis ",
			mustContain: []string{
				" net 49.0123.6452.1972.00\n",
				" net 49.0001.0002.0003.0004.0005.0006.0007.0008.0009.00\n",
			},
		},
		{
			name: "IS-IS protocol auth SNP validate and IIH inheritance across levels and VRF (#19364)",
			config: FullConfig{
				ISIS: &config.ISISConfig{
					NET:      "49.0001.0100.0000.0001.00",
					Level:    "level-1",
					AuthType: "md5",
					AuthKey:  config.NewSecret("global-md5"),
					Interfaces: []*config.ISISInterface{
						{Name: "ge-0-0-0"},
						{Name: "ge-0-0-1", AuthType: "simple", AuthKey: config.NewSecret("iface-clr")},
						{Name: "lo0", Passive: true},
					},
				},
				Instances: []InstanceConfig{{
					Name: "ISISAUTH", VRFName: "vrf-ISISAUTH", TableID: 103,
					ISIS: &config.ISISConfig{
						NET:      "49.0001.0100.0000.0002.00",
						Level:    "level-2",
						AuthType: "simple",
						AuthKey:  config.NewSecret("vrf-clear"),
						Interfaces: []*config.ISISInterface{
							{Name: "ge-0-0-2"},
						},
					},
				}},
			},
			keyword: "router isis ",
			mustContain: []string{
				" area-password md5 global-md5 authenticate snp validate\n",
				" domain-password md5 global-md5 authenticate snp validate\n",
				" isis password md5 global-md5\n",
				" isis password clear iface-clr\n",
				" area-password clear vrf-clear authenticate snp validate\n",
				" domain-password clear vrf-clear authenticate snp validate\n",
				" isis password clear vrf-clear\n",
			},
		},
		{
			name: "OSPFv3 and IS-IS point-to-point unit fallback explicit types and VRF (#19365)",
			config: FullConfig{
				InterfacePointToPoint: map[string]bool{
					"ge-0-0-0":    true,
					"ge-0-0-1":    true,
					"ge-0-0-4.40": true,
					"lo0":         true,
				},
				OSPFv3: &config.OSPFv3Config{
					RouterID: "10.0.0.1",
					Areas: []*config.OSPFv3Area{{
						ID: "0.0.0.0",
						Interfaces: []*config.OSPFv3Interface{
							{Name: "ge-0-0-0"},
							{Name: "ge-0-0-1", NetworkType: "broadcast"},
							{Name: "ge-0-0-2", NetworkType: "point-to-multipoint"},
						},
					}},
				},
				ISIS: &config.ISISConfig{
					NET:   "49.0001.0100.0000.0001.00",
					Level: "level-2",
					Interfaces: []*config.ISISInterface{
						{Name: "ge-0-0-0"},
						{Name: "ge-0-0-3", PointToPoint: true},
						{Name: "lo0", PointToPoint: true, Passive: true},
					},
				},
				Instances: []InstanceConfig{{
					Name: "P2PVRF", VRFName: "vrf-P2PVRF", TableID: 104,
					OSPFv3: &config.OSPFv3Config{
						RouterID: "10.0.0.2",
						Areas: []*config.OSPFv3Area{{
							ID:         "0.0.0.0",
							Interfaces: []*config.OSPFv3Interface{{Name: "ge-0-0-4.40"}},
						}},
					},
					ISIS: &config.ISISConfig{
						NET:        "49.0001.0100.0000.0002.00",
						Level:      "level-1-2",
						Interfaces: []*config.ISISInterface{{Name: "ge-0-0-4.40"}},
					},
				}},
			},
			keyword: "router ospf6",
			mustContain: []string{
				" ipv6 ospf6 network point-to-point\n",
				" ipv6 ospf6 network broadcast\n",
				" ipv6 ospf6 network point-to-multipoint\n",
				" isis network point-to-point\n",
			},
		},
	}
	// #16125 / W1.12 (#16206): the per-protocol golden corpus is also
	// the real-FRR oracle corpus. Each golden fixture that renders a
	// top-level routing stanza is validated by vtysh below with the
	// same sentinel + invalid-keyword controls as the hand-authored
	// cases, so the grown table cannot silently stop at an early exit
	// or accept a malformed renderer. Fixtures without a keyword
	// (denied-malformed-auth renders that deliberately omit a stanza,
	// cluster-mode and QNH renders) stay golden-only.
	oracleRuns16125, oracleTotal16125 := 0, 0
	for _, gf := range goldenFixtures16125() {
		oracleTotal16125++
		if gf.keyword == "" {
			continue
		}
		oracleRuns16125++
		cfg := gf.config
		tests = append(tests, struct {
			name        string
			config      FullConfig
			keyword     string
			mustContain []string
		}{name: "golden16125 " + gf.name, config: *cfg, keyword: gf.keyword})
	}
	t.Logf("W1.12 vtysh oracle denominator (#16125): %d/%d golden fixtures carry a vtysh-validated stanza; %d hand-authored cases; vtysh present so none skip in this run", oracleRuns16125, oracleTotal16125, len(tests)-oracleRuns16125)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rendered := New().buildManagedSection(&tc.config)
			for _, want := range tc.mustContain {
				if !strings.Contains(rendered, want) {
					t.Fatalf("rendered config missing %q:\n%s", want, rendered)
				}
			}
			if output, err := validateRenderedRouting11417(t, vtysh, rendered); err != nil {
				t.Fatalf("FRR validation failed: %v\n%s\nconfig:\n%s", err, output, rendered)
			}
			// Appending an invalid top-level line verifies vtysh parsed the
			// whole config, not just a prefix ending in an early exit.
			const sentinel = "xpf-end-of-config-sentinel"
			sentinelOutput, sentinelErr := validateRenderedRouting11417(t, vtysh, rendered+sentinel+"\n")
			if sentinelErr == nil {
				t.Fatalf("FRR accepted end-of-config sentinel; validation may have stopped at an early exit:\n%s", rendered)
			}
			if !bytes.Contains(sentinelOutput, []byte(sentinel)) {
				t.Fatalf("FRR sentinel failure did not identify the end-of-config line: %v\n%s", sentinelErr, sentinelOutput)
			}
			mutated := strings.Replace(rendered, tc.keyword, "xpf-invalid-routing-keyword ", 1)
			if mutated == rendered {
				t.Fatalf("fixture did not render the routing command needed for its invalid-keyword control")
			}
			output, err := validateRenderedRouting11417(t, vtysh, mutated)
			if err == nil {
				t.Fatalf("FRR accepted an invalid routing keyword; validation cannot detect a malformed renderer:\n%s", mutated)
			}
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() <= 0 {
				t.Fatalf("invalid-keyword control did not return a normal parser error: %v\n%s", err, output)
			}
			if !bytes.Contains(output, []byte("xpf-invalid-routing-keyword")) {
				t.Fatalf("FRR failure did not identify the invalid command: %v\n%s", err, output)
			}
			t.Logf("real FRR accepted rendered config and rejected its invalid-keyword mutation")
		})
	}
}

func validateRenderedRouting11417(t *testing.T, vtysh, rendered string) ([]byte, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "frr.conf")
	if err := os.WriteFile(path, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, vtysh, "-C", "-f", path,
		"--config_dir", dir, "--vty_socket", dir).CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("FRR validation did not finish: %v\n%s", ctx.Err(), output)
	}
	return output, err
}

// #12036: the braced interface-only FBF member must match FRR's table-N
// device route. Preserve the declared secure-tunnel unit spelling.
func TestGenerateInterfaceOnlyTunnelRouteInTable12036(t *testing.T) {
	sr := &config.StaticRoute{
		Destination: "0.0.0.0/0",
		NextHops:    []config.NextHopEntry{{Interface: "st0.0"}},
	}
	got := New().generateStaticRouteInTable(
		sr, "", 100, nil, nil, map[string]string{"st0.0": "st0.0"}, nil)
	if want := "ip route 0.0.0.0/0 st0.0 5 table 100\n"; got != want {
		t.Fatalf("interface-only forwarding-instance route = %q, want %q", got, want)
	}
}

// The scalar `next-hop <ifname>` and braced `next-hop { interface <ifname>; }`
// forms must compile to the same gateway-less FRR route.
func TestGenerateInlineAndBracedInterfaceOnlyRouteInTable12036(t *testing.T) {
	src := `routing-instances {
		VPN {
			instance-type forwarding;
			routing-options {
				static {
					route 0.0.0.0/0 {
						next-hop {
							interface st0.0;
						}
					}
					route 198.51.100.0/24 {
						next-hop st0.0;
					}
				}
			}
		}
	}`
	tree, parseErrors := config.NewParser(src).Parse()
	if len(parseErrors) != 0 {
		t.Fatalf("parse static routes: %v", parseErrors)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile static routes: %v", err)
	}
	if len(cfg.RoutingInstances) != 1 {
		t.Fatalf("routing instances = %d, want 1", len(cfg.RoutingInstances))
	}
	routes := cfg.RoutingInstances[0].StaticRoutes
	for _, destination := range []string{"0.0.0.0/0", "198.51.100.0/24"} {
		var route *config.StaticRoute
		for _, candidate := range routes {
			if candidate.Destination == destination {
				route = candidate
				break
			}
		}
		if route == nil {
			t.Fatalf("compiled route %s missing", destination)
		}
		got := New().generateStaticRouteInTable(
			route, "", 100, nil, nil, map[string]string{"st0.0": "st0.0"}, nil)
		want := "ip route " + destination + " st0.0 5 table 100\n"
		if got != want {
			t.Errorf("route %s = %q, want %q", destination, got, want)
		}
	}
}

// TestApplyFullForwardingInstanceTable: ApplyFull renders forwarding
// instances (VRFName == "", TableID > 0) into their kernel table and
// keeps virtual-router instances on `vrf <name>`.
func TestApplyFullForwardingInstanceTable(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "frr.conf")
	os.WriteFile(confPath, []byte("log syslog informational\n"), 0644)

	m := &Manager{frrConf: confPath, exec: &fakeExecutor{}}
	fc := &FullConfig{
		StaticRoutes: []*config.StaticRoute{
			{Destination: "0.0.0.0/0", NextHops: []config.NextHopEntry{{Address: "172.16.50.1"}}},
		},
		Instances: []InstanceConfig{
			{
				Name:    "ISP-B",
				TableID: 100, // forwarding: no VRF device
				StaticRoutes: []*config.StaticRoute{
					{Destination: "0.0.0.0/0", NextHops: []config.NextHopEntry{{Address: "172.16.80.1"}}},
					{Destination: "10.66.0.0/16", Discard: true},
				},
				Inet6StaticRoutes: []*config.StaticRoute{
					{Destination: "::/0", NextHops: []config.NextHopEntry{{Address: "2001:db8:80::1"}}},
				},
			},
			{
				Name:    "BLUE",
				VRFName: "vrf-BLUE",
				TableID: 101, // an explicit VRF takes precedence over a table ID
				StaticRoutes: []*config.StaticRoute{
					{Destination: "10.9.0.0/16", NextHops: []config.NextHopEntry{{Address: "10.9.0.1"}}},
				},
			},
		},
	}
	if err := m.ApplyFull(fc); err != nil {
		t.Fatalf("ApplyFull: %v", err)
	}

	data, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	wants := []string{
		"ip route 0.0.0.0/0 172.16.50.1 5\n",             // master untouched
		"ip route 0.0.0.0/0 172.16.80.1 5 table 100\n",   // forwarding v4
		"ip route 10.66.0.0/16 Null0 5 table 100\n",      // forwarding discard stays out of main
		"ipv6 route ::/0 2001:db8:80::1 5 table 100\n",   // forwarding v6
		"ip route 10.9.0.0/16 10.9.0.1 5 vrf vrf-BLUE\n", // VRF takes precedence
	}
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in rendered config:\n%s", want, got)
		}
	}
	// The forwarding-instance default must NOT also appear as a
	// default-table route (the pre-PR-2 divergence/pollution).
	if strings.Contains(got, "ip route 0.0.0.0/0 172.16.80.1\n") {
		t.Errorf("forwarding-instance static leaked into the default table:\n%s", got)
	}
}

// TestApplyFullPreferredRouteForwardingInstance: an ip-monitoring
// overlay entry targeting a forwarding instance renders as a
// distance-1 static in the instance's kernel table (PR-2 lifts the
// PR-1b commit-rejection that made this unreachable).
func TestApplyFullPreferredRouteForwardingInstance(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "frr.conf")
	os.WriteFile(confPath, []byte("log syslog informational\n"), 0644)

	m := &Manager{frrConf: confPath, exec: &fakeExecutor{}}
	fc := &FullConfig{
		Instances: []InstanceConfig{
			{
				Name:    "ISP-B",
				TableID: 100,
				StaticRoutes: []*config.StaticRoute{
					{Destination: "0.0.0.0/0", NextHops: []config.NextHopEntry{{Address: "172.16.80.1"}}},
				},
			},
		},
		PreferredRoutes: []config.RouteOverlayEntry{
			{RoutingInstance: "ISP-B", Destination: "0.0.0.0/0", NextHop: "172.16.80.254", Policy: "wan-failover"},
		},
	}
	if err := m.ApplyFull(fc); err != nil {
		t.Fatalf("ApplyFull: %v", err)
	}
	data, _ := os.ReadFile(confPath)
	got := string(data)
	if !strings.Contains(got, "ip route 0.0.0.0/0 172.16.80.254 1 table 100\n") {
		t.Errorf("forwarding-instance preferred route not rendered into table 100:\n%s", got)
	}
	if strings.Contains(got, "vrf vrf-ISP-B") {
		t.Errorf("forwarding-instance preferred route rendered into a nonexistent VRF:\n%s", got)
	}
}
