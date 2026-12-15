package grpcapi

import (
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func mustIPNetAddr19926(t *testing.T, cidr string) net.Addr {
	t.Helper()
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", cidr, err)
	}
	ipNet.IP = ip
	return ipNet
}

func findTerseRow(out, ifName string) string {
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(ln, ifName+" ") {
			return ln
		}
	}
	return ""
}

func TestGRPCTerseVLANMissingChildDoesNotBorrowParent19926(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name:        "ge-0/0/0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:   {Number: 0, Addresses: []string{"192.0.2.1/24"}},
						100: {Number: 100, VlanID: 100, Addresses: []string{"10.100.0.1/24"}},
					},
				},
			},
		},
	}

	parentAddrs := []net.Addr{mustIPNetAddr19926(t, "192.0.2.1/24")}
	childAddrs := []net.Addr{mustIPNetAddr19926(t, "10.100.0.1/24")}
	childPresent := false

	prev := terseLookupIface
	terseLookupIface = func(name string) (net.Flags, []net.Addr, bool) {
		switch name {
		case "ge-0-0-0":
			return net.FlagUp, parentAddrs, true
		case "ge-0-0-0.100":
			if childPresent {
				return net.FlagUp, childAddrs, true
			}
			return 0, nil, false
		default:
			return 0, nil, false
		}
	}
	t.Cleanup(func() { terseLookupIface = prev })

	resp, err := (&Server{}).showInterfacesTerse(cfg, "")
	if err != nil {
		t.Fatalf("showInterfacesTerse(absent): %v", err)
	}
	u0 := findTerseRow(resp.Output, "ge-0/0/0.0")
	u100 := findTerseRow(resp.Output, "ge-0/0/0.100")
	if !strings.Contains(u0, "192.0.2.1/24") {
		t.Fatalf("untagged unit 0 lost parent address: %q\n%s", u0, resp.Output)
	}
	if strings.Contains(u100, "192.0.2.1/24") {
		t.Fatalf("absent tagged child borrowed parent address: %q\n%s", u100, resp.Output)
	}
	fields := strings.Fields(u100)
	if len(fields) < 3 || fields[1] != "up" || fields[2] != "down" {
		t.Fatalf("absent tagged child should be admin=up link=down, got %q", u100)
	}

	childPresent = true
	resp2, err := (&Server{}).showInterfacesTerse(cfg, "")
	if err != nil {
		t.Fatalf("showInterfacesTerse(restored): %v", err)
	}
	u0 = findTerseRow(resp2.Output, "ge-0/0/0.0")
	u100 = findTerseRow(resp2.Output, "ge-0/0/0.100")
	if !strings.Contains(u0, "192.0.2.1/24") || strings.Contains(u0, "10.100.0.1/24") {
		t.Fatalf("unit 0 wrong addresses after restore: %q", u0)
	}
	if !strings.Contains(u100, "10.100.0.1/24") || strings.Contains(u100, "192.0.2.1/24") {
		t.Fatalf("unit 100 wrong addresses after restore: %q", u100)
	}
}

func TestGRPCTersePhysicalAdminDisableHonored19927(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				// Disabled physical with missing kernel device.
				"ge-0/0/1": {
					Name:    "ge-0/0/1",
					Disable: true,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.1.0.1/24"}},
					},
				},
				// Disabled physical whose kernel device is still FlagUp mid-apply.
				"ge-0/0/2": {
					Name:    "ge-0/0/2",
					Disable: true,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.2.0.1/24"}},
					},
				},
				// Control: enabled physical whose kernel device is down (FlagUp clear).
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
			},
		},
	}

	upAddr := []net.Addr{mustIPNetAddr19926(t, "10.2.0.1/24")}
	prev := terseLookupIface
	terseLookupIface = func(name string) (net.Flags, []net.Addr, bool) {
		switch name {
		case "ge-0-0-2":
			return net.FlagUp, upAddr, true
		case "ge-0-0-3":
			return 0, nil, true // kernel admin-down
		default:
			return 0, nil, false
		}
	}
	t.Cleanup(func() { terseLookupIface = prev })

	resp, err := (&Server{}).showInterfacesTerse(cfg, "")
	if err != nil {
		t.Fatalf("showInterfacesTerse: %v", err)
	}

	checkAdmin := func(rowName, wantAdmin string) string {
		t.Helper()
		row := findTerseRow(resp.Output, rowName)
		fields := strings.Fields(row)
		if len(fields) < 3 {
			t.Fatalf("row %q missing or malformed: %q\n%s", rowName, row, resp.Output)
		}
		if fields[1] != wantAdmin {
			t.Errorf("row %q Admin = %q, want %q (row=%q)", rowName, fields[1], wantAdmin, row)
		}
		return row
	}

	checkAdmin("ge-0/0/1", "down")
	checkAdmin("ge-0/0/1.0", "down")
	checkAdmin("ge-0/0/2", "down")
	u2 := checkAdmin("ge-0/0/2.0", "down")
	if strings.Contains(u2, "10.2.0.1/24") {
		t.Errorf("disabled parent's unit ge-0/0/2.0 leaked address: %q", u2)
	}
	// Control: enabled physical with kernel FlagUp clear stays Admin=down.
	checkAdmin("ge-0/0/3", "down")
	checkAdmin("ge-0/0/3.0", "down")
}
