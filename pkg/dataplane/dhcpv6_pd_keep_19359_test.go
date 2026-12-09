package dataplane

import (
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
	"github.com/psaab/xpf/pkg/vipstamp"
)

func TestBuildInterfaceNetworkdModels_DHCPv6PDTarget19359(t *testing.T) {
	tree := &config.ConfigTree{}
	for _, l := range []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-ia-type ia-pd",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating sub-prefix-length 64",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
		"set interfaces ge-0/0/1 unit 0 family inet address 192.168.10.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet6",
		// Tagged LAN target (unit 50 vlan-id 150 -> ge-0-0-2.150)
		"set interfaces ge-0/0/3 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/3 unit 0 family inet6 dhcpv6-client client-ia-type ia-pd",
		"set interfaces ge-0/0/3 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/2.50",
		"set interfaces ge-0/0/2 vlan-tagging",
		"set interfaces ge-0/0/2 unit 50 vlan-id 150",
		"set interfaces ge-0/0/2 unit 50 family inet6",
		// Control: unrelated LAN interface
		"set interfaces ge-0/0/4 unit 0 family inet address 192.168.40.1/24",
		// Control: disabled LAN target must NOT get DHCPv6PDTarget
		"set interfaces ge-0/0/5 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/5 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/6.0",
		"set interfaces ge-0/0/6 unit 0 disable",
		"set interfaces ge-0/0/6 unit 0 family inet6",
	} {
		path, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", l, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", l, err)
		}
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}

	result := &CompileResult{ifCache: map[string]*net.Interface{}}
	for i, name := range []string{"ge-0-0-0", "ge-0-0-1", "ge-0-0-2", "ge-0-0-3", "ge-0-0-4", "ge-0-0-5", "ge-0-0-6"} {
		result.ifCache[name] = &net.Interface{
			Index:        90 + i,
			Name:         name,
			HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x19, byte(i)},
		}
	}
	buildInterfaceNetworkdModels(cfg, result, map[string]bool{})

	models := map[string]networkd.InterfaceConfig{}
	for _, m := range result.ManagedInterfaces {
		models[m.Name] = m
	}

	for _, wantTrue := range []string{"ge-0-0-1", "ge-0-0-2.150"} {
		m, ok := models[wantTrue]
		if !ok {
			t.Fatalf("missing networkd model for %s", wantTrue)
		}
		if !m.DHCPv6PDTarget {
			t.Errorf("%s DHCPv6PDTarget=false, want true so networkctl reconfigure preserves PD LAN address", wantTrue)
		}
	}
	for _, wantFalse := range []string{"ge-0-0-0", "ge-0-0-2", "ge-0-0-4", "ge-0-0-6"} {
		if m, ok := models[wantFalse]; ok && m.DHCPv6PDTarget {
			t.Errorf("%s DHCPv6PDTarget=true, want false", wantFalse)
		}
	}
}

func TestDHCPv6PDKeepAddrsPreservedInPlanAddressReconcile19359(t *testing.T) {
	oldDump, oldByIdx := pdAddrStampDumpFn, pdAddrLinkByIndexFn
	t.Cleanup(func() {
		pdAddrStampDumpFn = oldDump
		pdAddrLinkByIndexFn = oldByIdx
	})

	dumpCalls := 0
	pdAddrStampDumpFn = func() ([]vipstamp.Row, error) {
		dumpCalls++
		return []vipstamp.Row{
			{LinkIndex: 11, Prefix: netip.MustParsePrefix("2600:1234:1000::1/64"), Proto: vipstamp.ProtoDHCPv6PD},
			{LinkIndex: 11, Prefix: netip.MustParsePrefix("2600:9999::1/64"), Proto: vipstamp.Proto}, // direct VIP, not PD
			{LinkIndex: 11, Prefix: netip.MustParsePrefix("2600:8888::1/64"), Proto: 0},              // stale unstamped static
			{LinkIndex: 12, Prefix: netip.MustParsePrefix("2600:1234:2000::1/64"), Proto: vipstamp.ProtoDHCPv6PD},
		}, nil
	}
	// Non-PD configs (nil/empty targets) must incur zero netlink dumps.
	if gotNil := dhcpv6PDKeepAddrsByNetdev(nil); gotNil != nil || dumpCalls != 0 {
		t.Fatalf("dhcpv6PDKeepAddrsByNetdev(nil) = %v, dumpCalls=%d, want nil with 0 dumps", gotNil, dumpCalls)
	}
	if gotEmpty := dhcpv6PDKeepAddrsByNetdev(map[string]bool{}); gotEmpty != nil || dumpCalls != 0 {
		t.Fatalf("dhcpv6PDKeepAddrsByNetdev(empty) = %v, dumpCalls=%d, want nil with 0 dumps", gotEmpty, dumpCalls)
	}
	pdAddrLinkByIndexFn = func(idx int) (netlink.Link, error) {
		switch idx {
		case 11:
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-1"}}, nil
		case 12:
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ge-0-0-4"}}, nil
		default:
			return nil, netlink.LinkNotFoundError{}
		}
	}

	targets := map[string]bool{"ge-0-0-1": true}
	keepByNetdev := dhcpv6PDKeepAddrsByNetdev(targets)
	if len(keepByNetdev["ge-0-0-1"]) != 1 || keepByNetdev["ge-0-0-1"][0] != "2600:1234:1000::1/64" {
		t.Fatalf("keepByNetdev[ge-0-0-1] = %v, want [2600:1234:1000::1/64]", keepByNetdev["ge-0-0-1"])
	}
	if len(keepByNetdev["ge-0-0-4"]) != 0 {
		t.Fatalf("non-target ge-0-0-4 unexpectedly kept: %v", keepByNetdev["ge-0-0-4"])
	}

	mustAddr := func(s string) netlink.Addr {
		a, err := netlink.ParseAddr(s)
		if err != nil {
			t.Fatal(err)
		}
		return *a
	}
	existing := []netlink.Addr{
		mustAddr("192.168.10.1/24"),
		mustAddr("2600:1234:1000::1/64"),
		mustAddr("2600:8888::1/64"),
	}
	del, add, _ := planAddressReconcile(existing, []string{"192.168.10.1/24"}, keepByNetdev["ge-0-0-1"], "ge-0-0-1")
	if len(add) != 0 {
		t.Fatalf("unexpected adds: %v", add)
	}
	if len(del) != 1 || del[0].IPNet.String() != "2600:8888::1/64" {
		t.Fatalf("del = %v, want ONLY stale unstamped 2600:8888::1/64 (PD address must survive)", del)
	}
}
