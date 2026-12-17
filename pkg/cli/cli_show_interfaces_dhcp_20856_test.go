package cli

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dhcp"
)

func TestCLIShowInterfacesAddresslessDHCPv620856(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"set interfaces lo unit 0 family inet dhcp",
		"set interfaces lo unit 0 family inet6 dhcpv6",
		"set security zones security-zone untrust interfaces lo.0",
	} {
		if _, err := store.LoadSet(cmd); err != nil {
			t.Fatalf("LoadSet(%q): %v", cmd, err)
		}
	}
	cfg, err := store.Commit()
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	key, ok := cfg.DHCPLeaseKey("lo", 0)
	if !ok {
		t.Fatalf("DHCPLeaseKey(lo, 0) = false")
	}

	dm := dhcp.NewManagerForTesting(nil)
	dm.SeedLeaseForTesting(key, dhcp.AFInet, &dhcp.Lease{
		Interface: key,
		Family:    dhcp.AFInet,
		Address:   netip.MustParsePrefix("198.51.100.10/24"),
		Gateway:   netip.MustParseAddr("198.51.100.1"),
	})
	dm.SeedLeaseForTesting(key, dhcp.AFInet6, &dhcp.Lease{
		Interface: key,
		Family:    dhcp.AFInet6,
	})

	c := &CLI{store: store, dhcp: dm}
	out := captureStdout(t, func() {
		if err := c.showInterfaces([]string{"lo"}); err != nil {
			t.Fatalf("showInterfaces(lo): %v", err)
		}
	})
	if !strings.Contains(out, "DHCPv6: enabled") {
		t.Fatalf("missing DHCPv6 enabled line:\n%s", out)
	}
	if !strings.Contains(out, "Address: 198.51.100.10/24, Gateway: 198.51.100.1") {
		t.Fatalf("missing populated DHCPv4 line:\n%s", out)
	}
	if strings.Contains(out, "invalid Prefix") || strings.Contains(out, "invalid IP") {
		t.Fatalf("CLI showInterfaces leaked zero netip text:\n%s", out)
	}

	// Gateway-only DHCPv6 lease renders Gateway without invalid Prefix.
	dm.SeedLeaseForTesting(key, dhcp.AFInet6, &dhcp.Lease{
		Interface: key,
		Family:    dhcp.AFInet6,
		Gateway:   netip.MustParseAddr("fe80::1"),
	})
	out2 := captureStdout(t, func() {
		if err := c.showInterfaces([]string{"lo"}); err != nil {
			t.Fatalf("showInterfaces(lo) gateway-only: %v", err)
		}
	})
	if !strings.Contains(out2, "Gateway: fe80::1") {
		t.Fatalf("missing gateway-only DHCPv6 line:\n%s", out2)
	}
	if strings.Contains(out2, "invalid Prefix") || strings.Contains(out2, "invalid IP") {
		t.Fatalf("CLI showInterfaces leaked zero netip text for gateway-only lease:\n%s", out2)
	}
}
