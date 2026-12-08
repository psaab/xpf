package config

import (
	"fmt"
	"net"
	"testing"
)

// TestResolveSyslogSourceKernelIfNameAndGlobalIPv619375 pins Seat 2 #1
// (#19375): when a DHCP/DHCPv6 source-interface unit has no static config
// addresses, ResolveSyslogSourceAddr / ResolveSyslogSourceAddrForCollector must
// resolve Junos unit refs through ResolveKernelIfName ("fxp0.0" -> "fxp0",
// "ge-0/0/0.0" -> "ge-0-0-0", "fxp0.10" -> "fxp0.10") before querying kernel
// addresses, and prefer global unicast IPv6 over unzoned link-local fe80::.
func TestResolveSyslogSourceKernelIfNameAndGlobalIPv619375(t *testing.T) {
	cfg := &Config{}
	cfg.Interfaces.Interfaces = map[string]*InterfaceConfig{
		"fxp0": {
			Name: "fxp0",
			Units: map[int]*InterfaceUnit{
				0:  {Number: 0, DHCP: true, DHCPv6: true},
				10: {Number: 10, VlanID: 10, DHCP: true},
			},
		},
		"ge-0/0/0": {
			Name: "ge-0/0/0",
			Units: map[int]*InterfaceUnit{
				0: {Number: 0, DHCP: true, DHCPv6: true},
			},
		},
	}

	mustCIDR := func(s string) *net.IPNet {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", s, err)
		}
		return &net.IPNet{IP: ip, Mask: n.Mask}
	}

	kernelTable := map[string][]net.Addr{
		"fxp0": {
			mustCIDR("fe80::1/64"),        // link-local FIRST — must NOT beat global unicast
			mustCIDR("fd00:193:10::1/64"), // ULA/global IPv6
			mustCIDR("10.193.10.1/24"),
		},
		"fxp0.10": {
			mustCIDR("10.193.20.1/24"),
		},
		"ge-0-0-0": {
			mustCIDR("fe80::2/64"),
			mustCIDR("2001:db8:193::5/64"),
			mustCIDR("198.51.100.5/24"),
		},
	}

	prev := syslogKernelIfaceAddrsFn
	t.Cleanup(func() { syslogKernelIfaceAddrsFn = prev })
	var queried []string
	syslogKernelIfaceAddrsFn = func(name string) ([]net.Addr, error) {
		queried = append(queried, name)
		addrs, ok := kernelTable[name]
		if !ok {
			return nil, fmt.Errorf("no such interface %q", name)
		}
		return addrs, nil
	}

	if got := ResolveSyslogSourceAddrForCollector(cfg, "fxp0.0", "10.193.10.99"); got != "10.193.10.1" {
		t.Fatalf("fxp0.0 IPv4 = %q, want 10.193.10.1 (queried=%v)", got, queried)
	}
	if got := ResolveSyslogSourceAddrForCollector(cfg, "fxp0.0", "fd00:193:10::99"); got != "fd00:193:10::1" {
		t.Fatalf("fxp0.0 IPv6 = %q, want fd00:193:10::1 (must prefer global over fe80::1)", got)
	}
	if got := ResolveSyslogSourceAddrForCollector(cfg, "ge-0/0/0.0", "198.51.100.99"); got != "198.51.100.5" {
		t.Fatalf("ge-0/0/0.0 IPv4 = %q, want 198.51.100.5", got)
	}
	if got := ResolveSyslogSourceAddrForCollector(cfg, "ge-0/0/0.0", "2001:db8:193::99"); got != "2001:db8:193::5" {
		t.Fatalf("ge-0/0/0.0 IPv6 = %q, want 2001:db8:193::5", got)
	}
	if got := ResolveSyslogSourceAddr(cfg, "fxp0.10"); got != "10.193.20.1" {
		t.Fatalf("fxp0.10 IPv4 = %q, want 10.193.20.1", got)
	}
	// #6942 preserved: malformed unit must NOT resolve to unit 0 ("fxp0").
	if got := ResolveSyslogSourceAddr(cfg, "fxp0.abc"); got != "" {
		t.Fatalf("fxp0.abc = %q, want empty (#6942)", got)
	}
}
