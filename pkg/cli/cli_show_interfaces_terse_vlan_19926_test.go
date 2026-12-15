package cli

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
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

func TestCLITerseVLANMissingChildDoesNotBorrowParent19926(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"interfaces ge-0/0/0 vlan-tagging",
		"interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
		"interfaces ge-0/0/0 unit 100 vlan-id 100",
		"interfaces ge-0/0/0 unit 100 family inet address 10.100.0.1/24",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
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

	c := &CLI{store: store}
	findLine := func(out, prefix string) string {
		for _, ln := range strings.Split(out, "\n") {
			if strings.HasPrefix(ln, prefix+" ") {
				return ln
			}
		}
		return ""
	}

	// Phase 1: child absent — must NOT borrow parent address or link-up.
	outAbsent := captureStdout(t, func() {
		if err := c.showInterfacesTerse(); err != nil {
			t.Fatalf("showInterfacesTerse(absent): %v", err)
		}
	})
	u0 := findLine(outAbsent, "ge-0/0/0.0")
	u100 := findLine(outAbsent, "ge-0/0/0.100")
	if !strings.Contains(u0, "192.0.2.1/24") {
		t.Fatalf("untagged unit 0 lost parent address: %q\n%s", u0, outAbsent)
	}
	if strings.Contains(u100, "192.0.2.1/24") {
		t.Fatalf("absent tagged child borrowed parent address: %q\n%s", u100, outAbsent)
	}
	fields := strings.Fields(u100)
	if len(fields) < 3 || fields[1] != "up" || fields[2] != "down" {
		t.Fatalf("absent tagged child should be admin=up link=down, got %q", u100)
	}

	// Phase 2: child restored — each unit shows strictly its own address.
	childPresent = true
	outRestored := captureStdout(t, func() {
		if err := c.showInterfacesTerse(); err != nil {
			t.Fatalf("showInterfacesTerse(restored): %v", err)
		}
	})
	u0 = findLine(outRestored, "ge-0/0/0.0")
	u100 = findLine(outRestored, "ge-0/0/0.100")
	if !strings.Contains(u0, "192.0.2.1/24") || strings.Contains(u0, "10.100.0.1/24") {
		t.Fatalf("unit 0 wrong addresses after restore: %q", u0)
	}
	if !strings.Contains(u100, "10.100.0.1/24") || strings.Contains(u100, "192.0.2.1/24") {
		t.Fatalf("unit 100 wrong addresses after restore: %q", u100)
	}
}
