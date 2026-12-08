//go:build linux

package daemon

import (
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

const mgmtDHCPNetnsChildEnv19375 = "XPF_DAEMON_SYSLOG_MGMT_DHCP_NETNS_19375"

// TestSyslogUsesDHCPInterfaceGate19375 pins Seat 2 #3: global source-interface
// counts only when global source-address is unset and at least one stream
// inherits it (no per-stream source-address or source-interface override).
func TestSyslogUsesDHCPInterfaceGate19375(t *testing.T) {
	ifaces := map[string]*config.InterfaceConfig{
		"fxp0": {Name: "fxp0", Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, DHCP: true, DHCPv6: true},
		}},
		"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, Addresses: []string{"192.0.2.1/24"}},
		}},
	}

	// Stream inheriting DHCP-managed global source-interface -> true.
	globalInherit := &config.Config{}
	globalInherit.Interfaces.Interfaces = ifaces
	globalInherit.Security.Log.SourceInterface = "fxp0.0"
	globalInherit.Security.Log.Streams = map[string]*config.SyslogStream{
		"siem": {Name: "siem", Host: "10.193.10.99", Port: 5140},
	}
	if !syslogUsesDHCPInterface(globalInherit) {
		t.Fatal("syslogUsesDHCPInterface = false when stream inherits DHCP global source-interface")
	}

	// Global source-interface is DHCP, but ALL streams override with explicit
	// source-address -> false (no churn!).
	allStaticOverride := &config.Config{}
	allStaticOverride.Interfaces.Interfaces = ifaces
	allStaticOverride.Security.Log.SourceInterface = "fxp0.0"
	allStaticOverride.Security.Log.Streams = map[string]*config.SyslogStream{
		"siem": {Name: "siem", Host: "127.0.0.1", Port: 5140, SourceAddress: "127.0.0.1"},
	}
	if syslogUsesDHCPInterface(allStaticOverride) {
		t.Fatal("syslogUsesDHCPInterface = true when every stream overrides with explicit source-address")
	}

	// Global source-interface is DHCP, but ALL streams override with a static
	// source-interface -> false.
	allStaticIfaceOverride := &config.Config{}
	allStaticIfaceOverride.Interfaces.Interfaces = ifaces
	allStaticIfaceOverride.Security.Log.SourceInterface = "fxp0.0"
	allStaticIfaceOverride.Security.Log.Streams = map[string]*config.SyslogStream{
		"siem": {Name: "siem", Host: "192.0.2.99", Port: 5140, SourceInterface: "ge-0/0/1.0"},
	}
	if syslogUsesDHCPInterface(allStaticIfaceOverride) {
		t.Fatal("syslogUsesDHCPInterface = true when every stream overrides with static source-interface")
	}

	// Global source-address takes precedence over global source-interface -> false.
	globalAddrWins := &config.Config{}
	globalAddrWins.Interfaces.Interfaces = ifaces
	globalAddrWins.Security.Log.SourceAddress = "127.0.0.1"
	globalAddrWins.Security.Log.SourceInterface = "fxp0.0"
	globalAddrWins.Security.Log.Streams = map[string]*config.SyslogStream{
		"siem": {Name: "siem", Host: "127.0.0.1", Port: 5140},
	}
	if syslogUsesDHCPInterface(globalAddrWins) {
		t.Fatal("syslogUsesDHCPInterface = true when global source-address shadows global source-interface")
	}

	// Event mode must never be churned on management DHCP renewal.
	eventCfg := &config.Config{}
	eventCfg.Interfaces.Interfaces = ifaces
	eventCfg.Security.Log.Mode = "event"
	eventCfg.Security.Log.SourceInterface = "fxp0.0"
	eventCfg.Security.Log.Streams = globalInherit.Security.Log.Streams
	if syslogUsesDHCPInterface(eventCfg) {
		t.Fatal("syslogUsesDHCPInterface = true for event-mode config")
	}
}

// TestManagementOnlyLeaseRefreshRebindsSyslogSourceInterface19375 proves all
// three Seat 2 fixes against a real Linux kernel dummy interface (`fxp0`) in an
// isolated network namespace with a DHCP/DHCPv6-only config (ZERO static
// `unit.Addresses`):
//
//  1. `fxp0.0` resolves through `ResolveKernelIfName` -> kernel device `fxp0`,
//     picking IPv4 `10.193.10.1` and preferring IPv6 global `fd00:193:10::1`
//     over link-local `fe80::1`.
//  2. A DHCPv6-only lease change (`fd00:193:10::1` -> `fd00:193:10::2`, IPv4
//     unchanged) invalidates `syslogClientFingerprint` for the IPv6 stream
//     inheriting global `source-interface fxp0.0`, rebinding ONLY `v6stream`
//     while preserving the exact `*logging.SyslogClient` pointers for
//     `v4stream` and `staticoverride` (zero churn!).
//  3. An IPv4 lease change (`10.193.10.1` -> `10.193.10.2`) rebinds ONLY
//     `v4stream` while preserving `v6stream` and `staticoverride`!
func TestManagementOnlyLeaseRefreshRebindsSyslogSourceInterface19375(t *testing.T) {
	if os.Getenv(mgmtDHCPNetnsChildEnv19375) == "1" {
		runMgmtDHCPSyslogRebindChild19375(t)
		return
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-rn"), os.Args[0],
		"-test.run", "^TestManagementOnlyLeaseRefreshRebindsSyslogSourceInterface19375$", "-test.count=1", "-test.v")...)
	cmd.Env = append(os.Environ(), mgmtDHCPNetnsChildEnv19375+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "DAEMON-SYSLOG-MGMT-DHCP-PASSED-19375") {
		t.Fatalf("netns child failed (%v):\n%s", err, out)
	}
}

func addDummyAddr19375(t *testing.T, link netlink.Link, cidr string) {
	t.Helper()
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("ParseAddr(%s): %v", cidr, err)
	}
	if addr.IP.To4() == nil {
		addr.Flags |= unix.IFA_F_NODAD
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("AddrAdd(%s, %s): %v", link.Attrs().Name, cidr, err)
	}
}

func delDummyAddr19375(t *testing.T, link netlink.Link, cidr string) {
	t.Helper()
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("ParseAddr(%s): %v", cidr, err)
	}
	if err := netlink.AddrDel(link, addr); err != nil {
		t.Fatalf("AddrDel(%s, %s): %v", link.Attrs().Name, cidr, err)
	}
}

func clientByRemote19375(clients []*logging.SyslogClient, remote string) *logging.SyslogClient {
	for _, c := range clients {
		if c != nil && c.RemoteAddr() == remote {
			return c
		}
	}
	return nil
}

func runMgmtDHCPSyslogRebindChild19375(t *testing.T) {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("LinkByName(lo): %v", err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatalf("LinkSetUp(lo): %v", err)
	}

	// Real kernel dummy interface `fxp0` carrying DHCP/DHCPv6 addresses only
	// (no static addresses in config).
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "fxp0"}}); err != nil {
		t.Fatalf("LinkAdd(fxp0): %v", err)
	}
	fxp0, err := netlink.LinkByName("fxp0")
	if err != nil {
		t.Fatalf("LinkByName(fxp0): %v", err)
	}
	if err := netlink.LinkSetUp(fxp0); err != nil {
		t.Fatalf("LinkSetUp(fxp0): %v", err)
	}
	addDummyAddr19375(t, fxp0, "10.193.10.1/24")
	addDummyAddr19375(t, fxp0, "fe80::1/64")
	addDummyAddr19375(t, fxp0, "fd00:193:10::1/64")

	prevRoute := mgmtRouteRefreshFn
	t.Cleanup(func() { mgmtRouteRefreshFn = prevRoute })
	mgmtRouteRefreshFn = func(*Daemon) error { return nil }

	var builds atomic.Int64
	prevBuilder := newSecuritySyslogUDPClientFn
	t.Cleanup(func() { newSecuritySyslogUDPClientFn = prevBuilder })
	newSecuritySyslogUDPClientFn = func(host string, port int, sourceAddr, protocol string, tlsCfg *tls.Config) (*logging.SyslogClient, error) {
		builds.Add(1)
		return logging.NewSyslogClientTransport(host, port, sourceAddr, protocol, tlsCfg)
	}

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cfgText := "" +
		"set interfaces fxp0 unit 0 family inet dhcp\n" +
		"set interfaces fxp0 unit 0 family inet6 dhcpv6-client client-type stateful\n" +
		"set security log source-interface fxp0.0\n" +
		"set security log stream v4stream host 10.193.10.99\n" +
		"set security log stream v4stream port 5140\n" +
		"set security log stream v4stream source-interface fxp0.0\n" +
		"set security log stream v6stream host fd00:193:10::99\n" +
		"set security log stream v6stream port 5141\n" +
		"set security log stream staticoverride host 127.0.0.1\n" +
		"set security log stream staticoverride port 5142\n" +
		"set security log stream staticoverride source-address 127.0.0.1\n"
	if _, err := store.LoadSet(cfgText); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Verify fixture has NO static addresses on fxp0.0 (pure kernel DHCP/DHCPv6).
	u0 := store.ActiveConfig().Interfaces.Interfaces["fxp0"].Units[0]
	if len(u0.Addresses) != 0 || u0.PrimaryAddress != "" || u0.PrimaryAddressV6 != "" {
		t.Fatalf("fixture must have zero static addresses on fxp0.0: %+v", u0)
	}

	er := logging.NewEventReader(nil, nil)
	t.Cleanup(func() { er.ReplaceSyslogClients(nil) })
	d := &Daemon{
		store:          store,
		eventReader:    er,
		applySem:       semaphore.NewWeighted(1),
		reconcileDNSFn: func(*config.Config, bool) error { return nil },
	}
	d.applySyslogConfig(er, store.ActiveConfig())

	clients0 := er.SyslogClients()
	v4c0 := clientByRemote19375(clients0, "10.193.10.99:5140")
	v6c0 := clientByRemote19375(clients0, "[fd00:193:10::99]:5141")
	stc0 := clientByRemote19375(clients0, "127.0.0.1:5142")
	if v4c0 == nil || v4c0.SourceAddr() != "10.193.10.1" {
		t.Fatalf("initial v4stream = %+v, want source 10.193.10.1 via kernel fxp0", v4c0)
	}
	if v6c0 == nil || v6c0.SourceAddr() != "fd00:193:10::1" {
		t.Fatalf("initial v6stream = %+v, want source fd00:193:10::1 (global over fe80::1)", v6c0)
	}
	if stc0 == nil || stc0.SourceAddr() != "127.0.0.1" {
		t.Fatalf("initial staticoverride = %+v, want source 127.0.0.1", stc0)
	}
	if builds.Load() != 3 {
		t.Fatalf("initial builds = %d, want 3", builds.Load())
	}

	// Unchanged lease refresh: fingerprint holds, zero rebuilds.
	d.managementOnlyLeaseRefresh()
	if builds.Load() != 3 {
		t.Fatalf("unchanged refresh rebuilt clients: builds=%d, want 3", builds.Load())
	}

	// 1) DHCPv6-ONLY renewal (IPv4 unchanged!): must invalidate fingerprint for
	// v6stream (inheriting global source-interface fxp0.0) and rebuild ONLY
	// v6stream — preserving v4stream and staticoverride with zero churn!
	delDummyAddr19375(t, fxp0, "fd00:193:10::1/64")
	addDummyAddr19375(t, fxp0, "fd00:193:10::2/64")
	d.managementOnlyLeaseRefresh()

	clients1 := er.SyslogClients()
	v4c1 := clientByRemote19375(clients1, "10.193.10.99:5140")
	v6c1 := clientByRemote19375(clients1, "[fd00:193:10::99]:5141")
	stc1 := clientByRemote19375(clients1, "127.0.0.1:5142")
	if v6c1 == nil || v6c1.SourceAddr() != "fd00:193:10::2" {
		t.Fatalf("after DHCPv6 renewal: v6stream = %+v, want source fd00:193:10::2", v6c1)
	}
	if v4c1 != v4c0 {
		t.Fatal("DHCPv6-only renewal churned unaffected v4stream")
	}
	if stc1 != stc0 {
		t.Fatal("DHCPv6 renewal churned static-override stream")
	}
	if builds.Load() != 4 {
		t.Fatalf("builds after DHCPv6 renewal = %d, want 4 (only v6stream rebuilt)", builds.Load())
	}

	// 2) DHCPv4 renewal: must rebuild ONLY v4stream — preserving v6stream and
	// staticoverride with zero churn!
	delDummyAddr19375(t, fxp0, "10.193.10.1/24")
	addDummyAddr19375(t, fxp0, "10.193.10.2/24")
	d.managementOnlyLeaseRefresh()

	clients2 := er.SyslogClients()
	v4c2 := clientByRemote19375(clients2, "10.193.10.99:5140")
	v6c2 := clientByRemote19375(clients2, "[fd00:193:10::99]:5141")
	stc2 := clientByRemote19375(clients2, "127.0.0.1:5142")
	if v4c2 == nil || v4c2.SourceAddr() != "10.193.10.2" {
		t.Fatalf("after DHCPv4 renewal: v4stream = %+v, want source 10.193.10.2", v4c2)
	}
	if v6c2 != v6c1 {
		t.Fatal("DHCPv4 renewal churned unaffected v6stream")
	}
	if stc2 != stc0 {
		t.Fatal("DHCPv4 renewal churned static-override stream")
	}
	if builds.Load() != 5 {
		t.Fatalf("builds after DHCPv4 renewal = %d, want 5 (only v4stream rebuilt)", builds.Load())
	}

	fmt.Println("DAEMON-SYSLOG-MGMT-DHCP-PASSED-19375")
}
