package dhcpserver

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// keaReservationView mirrors the JSON shape generateKea4Config emits for a
// per-subnet `reservations` entry, used to read back the rendered config.
type keaReservationView struct {
	HWAddress string `json:"hw-address"`
	IPAddress string `json:"ip-address"`
	Hostname  string `json:"hostname"`
}

type keaSubnet4View struct {
	Subnet       string               `json:"subnet"`
	Reservations []keaReservationView `json:"reservations"`
}

type keaReservation6View struct {
	HWAddress   string   `json:"hw-address"`
	IPAddresses []string `json:"ip-addresses"`
	Hostname    string   `json:"hostname"`
}

type keaSubnet6View struct {
	Subnet       string                `json:"subnet"`
	Reservations []keaReservation6View `json:"reservations"`
}

func readSubnet4(t *testing.T, path string) []keaSubnet4View {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out struct {
		Dhcp4 struct {
			Subnet4 []keaSubnet4View `json:"subnet4"`
		} `json:"Dhcp4"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal kea4: %v", err)
	}
	return out.Dhcp4.Subnet4
}

func readSubnet6(t *testing.T, path string) []keaSubnet6View {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out struct {
		Dhcp6 struct {
			Subnet6 []keaSubnet6View `json:"subnet6"`
		} `json:"Dhcp6"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal kea6: %v", err)
	}
	return out.Dhcp6.Subnet6
}

// TestKea4StaticBindingRendersReservation is the FAIL-ON-REVERT proof for
// the v4 half of #2243: a pool carrying a static-binding must render a Kea
// per-subnet `reservations` entry mapping hw-address -> ip-address (+
// hostname). Deleting the render loop drops the entry and fails this test.
func TestKea4StaticBindingRendersReservation(t *testing.T) {
	m, _ := testManager(t, map[string]bool{}, "")
	cfg := &config.DHCPServerConfig{
		DHCPLocalServer: &config.DHCPLocalServerConfig{
			Groups: map[string]*config.DHCPServerGroup{
				"g0": {
					Name:       "g0",
					Interfaces: []string{"ge-0-0-0"},
					Pools: []*config.DHCPPool{{
						Name:     "p0",
						Subnet:   "10.0.1.0/24",
						RangeLow: "10.0.1.100", RangeHigh: "10.0.1.200",
						StaticBindings: []*config.DHCPStaticBinding{
							{MACAddress: "00:11:22:33:44:55", FixedAddress: "10.0.1.50", HostName: "printer"},
						},
					}},
				},
			},
		},
	}
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	subs := readSubnet4(t, m.confPath4)
	if len(subs) != 1 {
		t.Fatalf("want 1 subnet, got %d", len(subs))
	}
	res := subs[0].Reservations
	if len(res) != 1 {
		t.Fatalf("want 1 reservation, got %d (%+v)", len(res), res)
	}
	if res[0].HWAddress != "00:11:22:33:44:55" {
		t.Errorf("hw-address: got %q, want 00:11:22:33:44:55", res[0].HWAddress)
	}
	if res[0].IPAddress != "10.0.1.50" {
		t.Errorf("ip-address: got %q, want 10.0.1.50", res[0].IPAddress)
	}
	if res[0].Hostname != "printer" {
		t.Errorf("hostname: got %q, want printer", res[0].Hostname)
	}
}

// TestKea4NoStaticBindingOmitsReservations is the no-regression guard: a
// pool without static-bindings must emit NO `reservations` key (omitempty),
// matching pre-#2243 output byte-for-byte.
func TestKea4NoStaticBindingOmitsReservations(t *testing.T) {
	m, _ := testManager(t, map[string]bool{}, "")
	if err := m.Apply(v4Config("ge-0-0-0")); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	subs := readSubnet4(t, m.confPath4)
	if len(subs) != 1 {
		t.Fatalf("want 1 subnet, got %d", len(subs))
	}
	if subs[0].Reservations != nil {
		t.Errorf("config without static-bindings must omit reservations, got %+v", subs[0].Reservations)
	}
}

// TestKea6StaticBindingRendersReservation is the FAIL-ON-REVERT proof for
// the v6 half: hw-address -> ip-addresses[] (Kea v6 uses an address array).
func TestKea6StaticBindingRendersReservation(t *testing.T) {
	m, _ := testManager(t, map[string]bool{}, "")
	cfg := &config.DHCPServerConfig{
		DHCPv6LocalServer: &config.DHCPLocalServerConfig{
			Groups: map[string]*config.DHCPServerGroup{
				"g0": {
					Name:       "g0",
					Interfaces: []string{"ge-0-0-0"},
					Pools: []*config.DHCPPool{{
						Name:     "p0",
						Subnet:   "2001:db8::/64",
						RangeLow: "2001:db8::100", RangeHigh: "2001:db8::200",
						StaticBindings: []*config.DHCPStaticBinding{
							{MACAddress: "00:11:22:33:44:66", FixedAddress: "2001:db8::50", HostName: "nas"},
						},
					}},
				},
			},
		},
	}
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	subs := readSubnet6(t, m.confPath6)
	if len(subs) != 1 {
		t.Fatalf("want 1 subnet, got %d", len(subs))
	}
	res := subs[0].Reservations
	if len(res) != 1 {
		t.Fatalf("want 1 reservation, got %d (%+v)", len(res), res)
	}
	if res[0].HWAddress != "00:11:22:33:44:66" {
		t.Errorf("hw-address: got %q", res[0].HWAddress)
	}
	if len(res[0].IPAddresses) != 1 || res[0].IPAddresses[0] != "2001:db8::50" {
		t.Errorf("ip-addresses: got %+v, want [2001:db8::50]", res[0].IPAddresses)
	}
	if res[0].Hostname != "nas" {
		t.Errorf("hostname: got %q, want nas", res[0].Hostname)
	}
}

// TestKeaStaticBindingMACCanonicalized is the FAIL-ON-REVERT proof for the
// MAC-canonicalization fix (#2243 review): ValidateMAC/net.ParseMAC accept
// the Cisco dotted-triplet form (0011.2233.4455) and uppercase, but Kea's
// hw-address parser REJECTS the dotted form. Render MUST normalize to
// canonical colon-lowercase (aa:bb:cc:dd:ee:ff) for BOTH v4 and v6 so a
// config that commits clean cannot break the Kea reconfigure. Pre-fix the
// MAC rendered verbatim (dotted / upper), so this test fails on revert.
func TestKeaStaticBindingMACCanonicalized(t *testing.T) {
	t.Run("v4 dotted-triplet + uppercase", func(t *testing.T) {
		m, _ := testManager(t, map[string]bool{}, "")
		cfg := &config.DHCPServerConfig{
			DHCPLocalServer: &config.DHCPLocalServerConfig{
				Groups: map[string]*config.DHCPServerGroup{
					"g0": {
						Name:       "g0",
						Interfaces: []string{"ge-0-0-0"},
						Pools: []*config.DHCPPool{{
							Name:   "p0",
							Subnet: "10.0.1.0/24",
							StaticBindings: []*config.DHCPStaticBinding{
								// Cisco dotted-triplet form.
								{MACAddress: "0011.2233.4455", FixedAddress: "10.0.1.50"},
								// Uppercase colon form.
								{MACAddress: "AA:BB:CC:DD:EE:FF", FixedAddress: "10.0.1.51"},
							},
						}},
					},
				},
			},
		}
		if err := m.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		subs := readSubnet4(t, m.confPath4)
		if len(subs) != 1 {
			t.Fatalf("want 1 subnet, got %d", len(subs))
		}
		res := subs[0].Reservations
		if len(res) != 2 {
			t.Fatalf("want 2 reservations, got %d (%+v)", len(res), res)
		}
		if res[0].HWAddress != "00:11:22:33:44:55" {
			t.Errorf("dotted MAC not canonicalized: got %q, want 00:11:22:33:44:55", res[0].HWAddress)
		}
		if res[1].HWAddress != "aa:bb:cc:dd:ee:ff" {
			t.Errorf("uppercase MAC not lowercased: got %q, want aa:bb:cc:dd:ee:ff", res[1].HWAddress)
		}
	})

	t.Run("v6 dotted-triplet + uppercase", func(t *testing.T) {
		m, _ := testManager(t, map[string]bool{}, "")
		cfg := &config.DHCPServerConfig{
			DHCPv6LocalServer: &config.DHCPLocalServerConfig{
				Groups: map[string]*config.DHCPServerGroup{
					"g0": {
						Name:       "g0",
						Interfaces: []string{"ge-0-0-0"},
						Pools: []*config.DHCPPool{{
							Name:   "p0",
							Subnet: "2001:db8::/64",
							StaticBindings: []*config.DHCPStaticBinding{
								{MACAddress: "0011.2233.4466", FixedAddress: "2001:db8::50"},
								{MACAddress: "AA:BB:CC:DD:EE:F0", FixedAddress: "2001:db8::51"},
							},
						}},
					},
				},
			},
		}
		if err := m.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		subs := readSubnet6(t, m.confPath6)
		if len(subs) != 1 {
			t.Fatalf("want 1 subnet, got %d", len(subs))
		}
		res := subs[0].Reservations
		if len(res) != 2 {
			t.Fatalf("want 2 reservations, got %d (%+v)", len(res), res)
		}
		if res[0].HWAddress != "00:11:22:33:44:66" {
			t.Errorf("dotted MAC not canonicalized: got %q, want 00:11:22:33:44:66", res[0].HWAddress)
		}
		if res[1].HWAddress != "aa:bb:cc:dd:ee:f0" {
			t.Errorf("uppercase MAC not lowercased: got %q, want aa:bb:cc:dd:ee:f0", res[1].HWAddress)
		}
	})
}

// TestKeaStaticBindingDedupsCanonicalMACPerSubnet19386 is the FAIL-ON-REVERT
// proof for the #19386 renderer belt: if a config carrying the same MAC in
// multiple accepted spellings (colon, Cisco dotted-triplet, hyphen, mixed case)
// reaches generateKea4Config / generateKea6Config (e.g. via tolerant load or
// peer-sync), walkKeaSubnets must emit at most ONE reservation per canonical
// hw-address per subnet (keeping the first valid binding in pool order) and
// warn on every dropped duplicate so Kea never rejects the whole family config
// with DuplicateHost.
func TestKeaStaticBindingDedupsCanonicalMACPerSubnet19386(t *testing.T) {
	compileLenient := func(t *testing.T, cmds []string) *config.Config {
		t.Helper()
		tree := &config.ConfigTree{}
		for _, cmd := range cmds {
			path, err := config.ParseSetCommand(cmd)
			if err != nil {
				t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
			}
			if err := tree.SetPath(path); err != nil {
				t.Fatalf("SetPath(%q): %v", cmd, err)
			}
		}
		cfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		return cfg
	}

	t.Run("v4 lenient-compiled duplicate spellings emit once", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set system services dhcp-local-server group lan interface ge-0-0-0",
			"set system services dhcp-local-server group lan pool office subnet 10.0.1.0/24",
			"set system services dhcp-local-server group lan pool office static-binding 00:11:22:33:44:55 fixed-address 10.0.1.50",
			"set system services dhcp-local-server group lan pool office static-binding 00:11:22:33:44:55 host-name printer",
			"set system services dhcp-local-server group lan pool office static-binding 0011.2233.4455 fixed-address 10.0.1.51",
			"set system services dhcp-local-server group lan pool office static-binding 00-11-22-33-44-55 fixed-address 10.0.1.52",
			"set system services dhcp-local-server group lan pool office static-binding AA-BB-CC-DD-EE-FF fixed-address 10.0.1.53",
		})
		m, _ := testManager(t, map[string]bool{}, "")
		warned := recordWarnings9785(m)
		if err := m.generateKea4Config(&cfg.System.DHCPServer); err != nil {
			t.Fatalf("generateKea4Config: %v", err)
		}
		subs := readSubnet4(t, m.confPath4)
		if len(subs) != 1 {
			t.Fatalf("want 1 subnet4, got %d", len(subs))
		}
		res := subs[0].Reservations
		if len(res) != 2 {
			t.Fatalf("want 2 deduplicated reservations, got %d (%+v)", len(res), res)
		}
		if res[0].HWAddress != "00:11:22:33:44:55" || res[0].IPAddress != "10.0.1.50" || res[0].Hostname != "printer" {
			t.Errorf("reservation 0: got %+v, want 00:11:22:33:44:55 -> 10.0.1.50 (printer)", res[0])
		}
		if res[1].HWAddress != "aa:bb:cc:dd:ee:ff" || res[1].IPAddress != "10.0.1.53" {
			t.Errorf("reservation 1: got %+v, want aa:bb:cc:dd:ee:ff -> 10.0.1.53", res[1])
		}
		var dupWarns []string
		for _, w := range *warned {
			if strings.Contains(w, "duplicate DHCP static binding") {
				dupWarns = append(dupWarns, w)
			}
		}
		if len(dupWarns) != 2 {
			t.Fatalf("want 2 duplicate-MAC warnings, got %d (%v)", len(dupWarns), *warned)
		}
		if !strings.Contains(dupWarns[0], "0011.2233.4455") || !strings.Contains(dupWarns[0], "00:11:22:33:44:55") {
			t.Errorf("warning 0 missing expected spellings: %q", dupWarns[0])
		}
		if !strings.Contains(dupWarns[1], "00-11-22-33-44-55") || !strings.Contains(dupWarns[1], "00:11:22:33:44:55") {
			t.Errorf("warning 1 missing expected spellings: %q", dupWarns[1])
		}
	})

	t.Run("v6 lenient-compiled duplicate spellings emit once", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set system services dhcpv6-local-server group lan6 interface ge-0-0-0",
			"set system services dhcpv6-local-server group lan6 pool office6 subnet 2001:db8::/64",
			"set system services dhcpv6-local-server group lan6 pool office6 static-binding 00:11:22:33:44:66 fixed-address 2001:db8::50",
			"set system services dhcpv6-local-server group lan6 pool office6 static-binding 00:11:22:33:44:66 host-name nas",
			"set system services dhcpv6-local-server group lan6 pool office6 static-binding 0011.2233.4466 fixed-address 2001:db8::51",
			"set system services dhcpv6-local-server group lan6 pool office6 static-binding 00-11-22-33-44-66 fixed-address 2001:db8::52",
			"set system services dhcpv6-local-server group lan6 pool office6 static-binding AA-BB-CC-DD-EE-01 fixed-address 2001:db8::53",
		})
		m, _ := testManager(t, map[string]bool{}, "")
		warned := recordWarnings9785(m)
		if err := m.generateKea6Config(&cfg.System.DHCPServer); err != nil {
			t.Fatalf("generateKea6Config: %v", err)
		}
		subs := readSubnet6(t, m.confPath6)
		if len(subs) != 1 {
			t.Fatalf("want 1 subnet6, got %d", len(subs))
		}
		res := subs[0].Reservations
		if len(res) != 2 {
			t.Fatalf("want 2 deduplicated v6 reservations, got %d (%+v)", len(res), res)
		}
		if res[0].HWAddress != "00:11:22:33:44:66" || len(res[0].IPAddresses) != 1 || res[0].IPAddresses[0] != "2001:db8::50" || res[0].Hostname != "nas" {
			t.Errorf("v6 reservation 0: got %+v", res[0])
		}
		if res[1].HWAddress != "aa:bb:cc:dd:ee:01" || len(res[1].IPAddresses) != 1 || res[1].IPAddresses[0] != "2001:db8::53" {
			t.Errorf("v6 reservation 1: got %+v", res[1])
		}
		var dupWarns []string
		for _, w := range *warned {
			if strings.Contains(w, "duplicate DHCPv6 static binding") {
				dupWarns = append(dupWarns, w)
			}
		}
		if len(dupWarns) != 2 {
			t.Fatalf("want 2 v6 duplicate-MAC warnings, got %d (%v)", len(dupWarns), *warned)
		}
	})

	t.Run("control same MAC in distinct subnets renders in both with zero warnings", func(t *testing.T) {
		cfg := &config.DHCPServerConfig{
			DHCPLocalServer: &config.DHCPLocalServerConfig{
				Groups: map[string]*config.DHCPServerGroup{
					"lan": {
						Name:       "lan",
						Interfaces: []string{"ge-0-0-0"},
						Pools: []*config.DHCPPool{
							{
								Name:   "p1",
								Subnet: "10.0.1.0/24",
								StaticBindings: []*config.DHCPStaticBinding{
									{MACAddress: "00:11:22:33:44:55", FixedAddress: "10.0.1.50"},
								},
							},
							{
								Name:   "p2",
								Subnet: "10.0.2.0/24",
								StaticBindings: []*config.DHCPStaticBinding{
									{MACAddress: "0011.2233.4455", FixedAddress: "10.0.2.50"},
								},
							},
						},
					},
				},
			},
		}
		m, _ := testManager(t, map[string]bool{}, "")
		warned := recordWarnings9785(m)
		if err := m.generateKea4Config(cfg); err != nil {
			t.Fatalf("generateKea4Config: %v", err)
		}
		subs := readSubnet4(t, m.confPath4)
		if len(subs) != 2 {
			t.Fatalf("want 2 subnets, got %d", len(subs))
		}
		for i, sub := range subs {
			if len(sub.Reservations) != 1 || sub.Reservations[0].HWAddress != "00:11:22:33:44:55" {
				t.Errorf("subnet %d (%s): want 1 reservation for 00:11:22:33:44:55, got %+v", i, sub.Subnet, sub.Reservations)
			}
		}
		if len(*warned) != 0 {
			t.Errorf("CONTROL BROKE: want no warnings across distinct subnets, got %v", *warned)
		}
	})
}
