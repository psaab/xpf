package routing

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// addrFlushLinkOps wraps fakeLinkOps to model Linux kernel addrconf_ifdown
// semantics: when LinkSetDown runs on a link whose keep_addr_on_down sysctl is
// not enabled (<= 0), ALL IPv6 addresses on that link are flushed while IPv4
// addresses persist. It also supports optional AddrAdd transient error
// injection and tracks LinkSetUp/LinkSetDown/AddrAdd counts cleanly under a
// mutex so -race tests stay deterministic.
type addrFlushLinkOps struct {
	mu sync.Mutex

	base *fakeLinkOps

	keepAddrOnDown map[string]bool // dev name -> net.ipv6.conf.<dev>.keep_addr_on_down > 0
	sysctlWrites   map[string][]string
	sysctlErr      error

	downCount   int
	upCount     int
	addrAddOnce map[string]error // "dev|cidr" -> one-shot error, cleared after firing
	addrAdds    []string         // recorded "dev|cidr" adds
	onAddrDel   func(dev, cidr string)
}

func newAddrFlushLinkOps() *addrFlushLinkOps {
	return &addrFlushLinkOps{
		base:           newFakeLinkOps(),
		keepAddrOnDown: map[string]bool{},
		sysctlWrites:   map[string][]string{},
		addrAddOnce:    map[string]error{},
	}
}

func (f *addrFlushLinkOps) writeSysctl(path, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sysctlWrites[path] = append(f.sysctlWrites[path], value)
	if f.sysctlErr != nil {
		return f.sysctlErr
	}
	const prefix = "/proc/sys/net/ipv6/conf/"
	const suffix = "/keep_addr_on_down"
	if strings.HasPrefix(path, prefix) && strings.HasSuffix(path, suffix) {
		dev := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
		f.keepAddrOnDown[dev] = strings.TrimSpace(value) == "1"
	}
	return nil
}

func (f *addrFlushLinkOps) flushIPv6Locked(name string) {
	if f.keepAddrOnDown[name] {
		return
	}
	kept := make([]netlink.Addr, 0, len(f.base.addrs[name]))
	for _, a := range f.base.addrs[name] {
		if a.IP != nil && a.IP.To4() != nil {
			kept = append(kept, a)
		}
	}
	f.base.addrs[name] = kept
}

func (f *addrFlushLinkOps) LinkByName(name string) (netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base.LinkByName(name)
}

func (f *addrFlushLinkOps) LinkAdd(l netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base.LinkAdd(l)
}

func (f *addrFlushLinkOps) LinkDel(l netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base.LinkDel(l)
}

func (f *addrFlushLinkOps) LinkSetUp(l netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.base.LinkSetUp(l); err != nil {
		return err
	}
	f.upCount++
	l.Attrs().Flags |= net.FlagUp
	return nil
}

func (f *addrFlushLinkOps) LinkSetDown(l netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.downCount++
	l.Attrs().Flags &^= net.FlagUp
	f.flushIPv6Locked(l.Attrs().Name)
	return nil
}

func (f *addrFlushLinkOps) LinkSetMaster(l, m netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	l.Attrs().MasterIndex = m.Attrs().Index
	f.flushIPv6Locked(l.Attrs().Name)
	return nil
}

func (f *addrFlushLinkOps) LinkSetNoMaster(l netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base.LinkSetNoMaster(l)
}

func (f *addrFlushLinkOps) LinkSetMTU(l netlink.Link, mtu int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base.LinkSetMTU(l, mtu)
}

func (f *addrFlushLinkOps) LinkList() ([]netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base.LinkList()
}

func (f *addrFlushLinkOps) AddrAdd(l netlink.Link, a *netlink.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := l.Attrs().Name
	key := a.IPNet.String()
	if err, ok := f.addrAddOnce[name+"|"+key]; ok {
		delete(f.addrAddOnce, name+"|"+key)
		return err
	}
	for _, existing := range f.base.addrs[name] {
		if existing.IPNet != nil && existing.IPNet.String() == key {
			return unix.EEXIST
		}
	}
	f.addrAdds = append(f.addrAdds, name+"|"+key)
	return f.base.AddrAdd(l, a)
}

func (f *addrFlushLinkOps) AddrDel(l netlink.Link, a *netlink.Addr) error {
	f.mu.Lock()
	cb := f.onAddrDel
	name := l.Attrs().Name
	key := a.IPNet.String()
	err := f.base.AddrDel(l, a)
	f.mu.Unlock()
	if cb != nil {
		cb(name, key)
	}
	return err
}

func (f *addrFlushLinkOps) AddrList(l netlink.Link, family int) ([]netlink.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base.AddrList(l, family)
}

func (f *addrFlushLinkOps) hasAddr(name, cidr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base.hasAddr(name, cidr)
}

// flushingVRFBinder models Linux vrf_add_slave NETDEV_CHANGEUPPER flushing
// IPv6 addresses when keep_addr_on_down is 0.
type flushingVRFBinder struct {
	ops       *addrFlushLinkOps
	onBindVRF func(ifaceName, instanceName string)
}

func (b *flushingVRFBinder) BindInterfaceToVRF(ifaceName, instanceName string) error {
	b.ops.mu.Lock()
	cb := b.onBindVRF
	iface, ok := b.ops.base.links[ifaceName]
	if !ok {
		b.ops.mu.Unlock()
		return errors.New("interface not found")
	}
	vrf, ok := b.ops.base.links["vrf-"+instanceName]
	if !ok {
		b.ops.mu.Unlock()
		return errors.New("vrf not found")
	}
	iface.Attrs().MasterIndex = vrf.Attrs().Index
	b.ops.flushIPv6Locked(ifaceName)
	b.ops.mu.Unlock()
	if cb != nil {
		cb(ifaceName, instanceName)
	}
	return nil
}

func TestValidSysctlDevName19367(t *testing.T) {
	valid := []string{"gr-0-0-0", "gr-0-0-0.0", "wg0", "ip-0-0-0"}
	for _, name := range valid {
		if !validSysctlDevName(name) {
			t.Errorf("validSysctlDevName(%q) = false, want true", name)
		}
	}
	invalid := []string{"", ".", "..", "all", "default", "gr-0/0/0.0", "../default", "gr\\0", "gr\x000"}
	for _, name := range invalid {
		if validSysctlDevName(name) {
			t.Errorf("validSysctlDevName(%q) = true, want false", name)
		}
	}
}

// TestTunnelKeepaliveIPv6PersistKeepAddrOnDown19367 verifies Belt 1 (#19367):
// Apply writes net.ipv6.conf.<dev>.keep_addr_on_down=1 so Linux's
// addrconf_ifdown preserves IPv6 addresses across a keepalive down->up cycle
// without any commit or extra AddrAdd churn.
func TestTunnelKeepaliveIPv6PersistKeepAddrOnDown19367(t *testing.T) {
	ops := newAddrFlushLinkOps()
	seedAnchor(ops.base, "gr-0-0-0", 10, 1476)
	tm := &tunnelManager{
		ops:         ops,
		vrfBinder:   noopVRFBinder{},
		prober:      &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}},
		writeSysctl: ops.writeSysctl,
		keepalives:  map[string]*keepaliveRunner{},
	}
	defer tm.stopAll()

	tc := &config.TunnelConfig{
		Name:           "gr-0-0-0",
		AnchorOnly:     true,
		Source:         "198.51.100.1",
		Destination:    "203.0.113.1",
		Addresses:      []string{"10.99.0.1/30", "2001:db8:99::1/64"},
		Keepalive:      3600,
		KeepaliveRetry: 3,
	}
	if err := tm.Apply([]*config.TunnelConfig{tc}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	const sysctlPath = "/proc/sys/net/ipv6/conf/gr-0-0-0/keep_addr_on_down"
	ops.mu.Lock()
	writes := append([]string(nil), ops.sysctlWrites[sysctlPath]...)
	addsAfterApply := len(ops.addrAdds)
	ops.mu.Unlock()
	if len(writes) == 0 || writes[0] != "1" {
		t.Fatalf("keep_addr_on_down writes for %s = %v, want [1]", sysctlPath, writes)
	}

	// Capture runner state and stop background goroutine for deterministic ticks.
	tm.mu.Lock()
	runner := tm.keepalives["gr-0-0-0"]
	state, gen, startGen := runner.state, runner.linkGen, runner.startGen
	tm.stopKeepaliveLocked("gr-0-0-0")
	tm.mu.Unlock()

	dead := &fakeProber{results: []probeOutcome{{result: ProbeDead, kind: UnsupportedNone}}}
	alive := &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}}

	// Keepalive down.
	tickN(tm, "gr-0-0-0", state, dead, gen, startGen, 3)
	if state.Up {
		t.Fatal("expected state.Up=false after MaxRetries dead probes")
	}
	if !ops.hasAddr("gr-0-0-0", "2001:db8:99::1/64") {
		t.Fatal("IPv6 global address must survive LinkSetDown when keep_addr_on_down=1")
	}

	// Keepalive up WITHOUT calling Apply.
	tm.keepaliveTick("gr-0-0-0", state, alive, gen, startGen)
	if !state.Up {
		t.Fatal("expected state.Up=true after recovery")
	}
	if !ops.hasAddr("gr-0-0-0", "10.99.0.1/30") || !ops.hasAddr("gr-0-0-0", "2001:db8:99::1/64") {
		t.Fatal("IPv4 and IPv6 addresses must both remain present after recovery without Apply")
	}
	ops.mu.Lock()
	addsAfterRecovery := len(ops.addrAdds)
	ops.mu.Unlock()
	if addsAfterRecovery != addsAfterApply {
		t.Fatalf("expected zero extra AddrAdds when keep_addr_on_down=1 preserved addresses; got %d -> %d", addsAfterApply, addsAfterRecovery)
	}
}

// TestTunnelKeepaliveIPv6RestoreWhenSysctlUnavailable19367 verifies Belt 2
// (#19367): even when keep_addr_on_down cannot be written (read-only procfs /
// EACCES) and Linux's addrconf_ifdown flushes all IPv6 addresses on
// LinkSetDown, keepalive recovery restores the IPv6 global address BEFORE
// firing the liveness-change callback — without any operator commit.
func TestTunnelKeepaliveIPv6RestoreWhenSysctlUnavailable19367(t *testing.T) {
	ops := newAddrFlushLinkOps()
	ops.sysctlErr = unix.EACCES // simulate read-only / denied procfs
	seedAnchor(ops.base, "gr-0-0-0", 10, 1476)
	tm := &tunnelManager{
		ops:         ops,
		vrfBinder:   noopVRFBinder{},
		prober:      &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}},
		writeSysctl: ops.writeSysctl,
		keepalives:  map[string]*keepaliveRunner{},
	}
	defer tm.stopAll()

	tc := &config.TunnelConfig{
		Name:           "gr-0-0-0",
		AnchorOnly:     true,
		Source:         "198.51.100.1",
		Destination:    "203.0.113.1",
		Addresses:      []string{"10.99.0.1/30", "2001:db8:99::1/64"},
		Keepalive:      3600,
		KeepaliveRetry: 3,
	}
	if err := tm.Apply([]*config.TunnelConfig{tc}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	tm.mu.Lock()
	runner := tm.keepalives["gr-0-0-0"]
	state, gen, startGen := runner.state, runner.linkGen, runner.startGen
	tm.stopKeepaliveLocked("gr-0-0-0")
	tm.mu.Unlock()

	var callbackObservedV6 bool
	var callbackEvents []bool
	tm.setLivenessChangeCallback(func(name string, up bool) {
		callbackEvents = append(callbackEvents, up)
		if up {
			callbackObservedV6 = ops.hasAddr(name, "2001:db8:99::1/64")
		}
	})

	dead := &fakeProber{results: []probeOutcome{{result: ProbeDead, kind: UnsupportedNone}}}
	alive := &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}}

	// Keepalive down: with keep_addr_on_down=0, addrconf_ifdown flushes IPv6.
	tickN(tm, "gr-0-0-0", state, dead, gen, startGen, 3)
	if ops.hasAddr("gr-0-0-0", "2001:db8:99::1/64") {
		t.Fatal("test precondition failed: fake LinkSetDown must flush IPv6 when keep_addr_on_down=0")
	}
	if !ops.hasAddr("gr-0-0-0", "10.99.0.1/30") {
		t.Fatal("test precondition failed: IPv4 must survive LinkSetDown")
	}

	// Keepalive up WITHOUT calling Apply: Belt 2 restores IPv6 before callback.
	tm.keepaliveTick("gr-0-0-0", state, alive, gen, startGen)
	if !state.Up {
		t.Fatal("expected state.Up=true after recovery")
	}
	if !ops.hasAddr("gr-0-0-0", "2001:db8:99::1/64") {
		t.Fatal("Belt 2 failed to restore flushed IPv6 global address on keepalive recovery")
	}
	if !callbackObservedV6 {
		t.Fatal("livenessChange(true) must fire AFTER IPv6 address restoration so routes-only republish sees the restored address")
	}
	if len(callbackEvents) != 2 || callbackEvents[0] != false || callbackEvents[1] != true {
		t.Fatalf("livenessChange events = %v, want [false true]", callbackEvents)
	}
}

// TestTunnelKeepaliveIPv6RestoreTransientRetryAndAddrChange19367 covers two
// edge cases on the Belt 2 recovery path:
//  1. A transient AddrAdd error during recovery commits state.Up=true (link is
//     up) and retries the missing address on the next alive tick without
//     issuing a second LinkSetUp, notifying livenessChange once restored.
//  2. An Apply during a #16582 held-down outage preserves skipUp=true AND
//     updates the retained runner's configuredAddrs so recovery restores ONLY
//     the new address and never resurrects a removed address.
func TestTunnelKeepaliveIPv6RestoreTransientRetryAndAddrChange19367(t *testing.T) {
	ops := newAddrFlushLinkOps()
	ops.sysctlErr = unix.EACCES
	seedAnchor(ops.base, "gr-0-0-0", 10, 1476)
	tm := &tunnelManager{
		ops:         ops,
		vrfBinder:   noopVRFBinder{},
		prober:      &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}},
		writeSysctl: ops.writeSysctl,
		keepalives:  map[string]*keepaliveRunner{},
	}
	defer tm.stopAll()

	tc := &config.TunnelConfig{
		Name:           "gr-0-0-0",
		AnchorOnly:     true,
		Source:         "198.51.100.1",
		Destination:    "203.0.113.1",
		Addresses:      []string{"2001:db8:1::1/64"},
		Keepalive:      3600,
		KeepaliveRetry: 3,
	}
	if err := tm.Apply([]*config.TunnelConfig{tc}); err != nil {
		t.Fatalf("Apply 1: %v", err)
	}

	tm.mu.Lock()
	r1 := tm.keepalives["gr-0-0-0"]
	state, gen, startGen := r1.state, r1.linkGen, r1.startGen
	tm.mu.Unlock()

	dead := &fakeProber{results: []probeOutcome{{result: ProbeDead, kind: UnsupportedNone}}}
	alive := &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}}

	// Take tunnel down via keepalive; IPv6 is flushed.
	tickN(tm, "gr-0-0-0", state, dead, gen, startGen, 3)
	if state.Up || ops.hasAddr("gr-0-0-0", "2001:db8:1::1/64") {
		t.Fatalf("precondition: up=%v hasV6=%v, want false/false", state.Up, ops.hasAddr("gr-0-0-0", "2001:db8:1::1/64"))
	}

	// Commit while held down: replace 2001:db8:1::1/64 with 2001:db8:2::1/64.
	// Must keep #16582 invariant (no LinkSetUp) and retain the runner.
	ops.mu.Lock()
	upsBeforeCommit := ops.upCount
	ops.mu.Unlock()
	tc2 := *tc
	tc2.Addresses = []string{"2001:db8:2::1/64"}
	if err := tm.Apply([]*config.TunnelConfig{&tc2}); err != nil {
		t.Fatalf("Apply 2 while held down: %v", err)
	}
	ops.mu.Lock()
	upsAfterCommit := ops.upCount
	ops.mu.Unlock()
	if upsAfterCommit != upsBeforeCommit {
		t.Fatalf("#16582 regression: Apply while held down issued LinkSetUp (%d -> %d)", upsBeforeCommit, upsAfterCommit)
	}
	tm.mu.Lock()
	r2 := tm.keepalives["gr-0-0-0"]
	tm.mu.Unlock()
	if r2 != r1 {
		t.Fatal("Apply with identical keepalive identity must retain the runner")
	}

	// Simulate an external flush of the new address before recovery, AND inject
	// a one-shot transient AddrAdd failure on recovery.
	ops.mu.Lock()
	ops.flushIPv6Locked("gr-0-0-0")
	ops.addrAddOnce["gr-0-0-0|2001:db8:2::1/64"] = unix.ENOBUFS
	ops.mu.Unlock()

	var notifyEvents []bool
	tm.setLivenessChangeCallback(func(_ string, up bool) { notifyEvents = append(notifyEvents, up) })

	// Recovery tick 1: LinkSetUp succeeds, AddrAdd fails transiently -> Up=true,
	// addrsNeedRestore=true, callback fires once for Up.
	tm.keepaliveTick("gr-0-0-0", state, alive, gen, startGen)
	if !state.Up {
		t.Fatal("transient AddrAdd error must not hold state.Up=false after LinkSetUp succeeded")
	}
	if ops.hasAddr("gr-0-0-0", "2001:db8:2::1/64") {
		t.Fatal("expected injected one-shot ENOBUFS to defer restore to next alive tick")
	}
	if ops.hasAddr("gr-0-0-0", "2001:db8:1::1/64") {
		t.Fatal("recovery must never resurrect removed address 2001:db8:1::1/64")
	}
	ops.mu.Lock()
	upsAfterRecovery := ops.upCount
	ops.mu.Unlock()

	// Alive tick 2: retries missing address WITHOUT a second LinkSetUp, restores
	// ONLY the new address, and fires livenessChange(true) to nudge routes.
	tm.keepaliveTick("gr-0-0-0", state, alive, gen, startGen)
	ops.mu.Lock()
	upsAfterRetry := ops.upCount
	ops.mu.Unlock()
	if upsAfterRetry != upsAfterRecovery {
		t.Fatalf("delayed address retry must not re-flap LinkSetUp: %d -> %d", upsAfterRecovery, upsAfterRetry)
	}
	if !ops.hasAddr("gr-0-0-0", "2001:db8:2::1/64") {
		t.Fatal("delayed retry failed to restore 2001:db8:2::1/64")
	}
	if ops.hasAddr("gr-0-0-0", "2001:db8:1::1/64") {
		t.Fatal("delayed retry must never resurrect removed address 2001:db8:1::1/64")
	}
	if len(notifyEvents) != 2 || !notifyEvents[0] || !notifyEvents[1] {
		t.Fatalf("notifyEvents = %v, want [true true]", notifyEvents)
	}

	// Alive tick 3: steady state — no further callbacks or AddrAdds.
	tm.keepaliveTick("gr-0-0-0", state, alive, gen, startGen)
	if len(notifyEvents) != 2 {
		t.Fatalf("steady alive tick fired spurious callback: %v", notifyEvents)
	}
}

// TestTunnelApplyVRFBeforeAddrsPreservesIPv619367 verifies the secondary
// ordering fix (#19367): reconcileVRFClaimLocked runs BEFORE
// reconcileLinkAddrsLocked in both finishTunnelLocked and
// applyWireguardTunLocked, so VRF enslavement (vrf_add_slave) never flushes
// newly added IPv6 addresses even if keep_addr_on_down could not be set.
func TestTunnelApplyVRFBeforeAddrsPreservesIPv619367(t *testing.T) {
	cases := []struct {
		name string
		tc   *config.TunnelConfig
	}{
		{
			name: "gre-anchor",
			tc: &config.TunnelConfig{
				Name:            "gr-0-0-0",
				AnchorOnly:      true,
				RoutingInstance: "red",
				Addresses:       []string{"10.99.0.1/30", "2001:db8:99::1/64"},
			},
		},
		{
			name: "wireguard-tun",
			tc: &config.TunnelConfig{
				Name:            "wg0",
				Mode:            config.TunnelModeWireGuard,
				RoutingInstance: "red",
				Addresses:       []string{"10.99.1.1/30", "2001:db8:99:1::1/64"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ops := newAddrFlushLinkOps()
			ops.sysctlErr = unix.EACCES // keep_addr_on_down stays 0 so BindInterfaceToVRF flushes any pre-existing IPv6
			seedVRF(ops.base, "red", 100)
			tm := &tunnelManager{
				ops:         ops,
				vrfBinder:   &flushingVRFBinder{ops: ops},
				writeSysctl: ops.writeSysctl,
				keepalives:  map[string]*keepaliveRunner{},
			}
			if err := tm.Apply([]*config.TunnelConfig{tc.tc}); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			link, err := ops.LinkByName(tc.tc.Name)
			if err != nil {
				t.Fatalf("LinkByName(%s): %v", tc.tc.Name, err)
			}
			if link.Attrs().MasterIndex != 100 {
				t.Fatalf("MasterIndex = %d, want 100 (vrf-red)", link.Attrs().MasterIndex)
			}
			for _, addr := range tc.tc.Addresses {
				if !ops.hasAddr(tc.tc.Name, addr) {
					t.Errorf("address %s missing after VRF-enslaved Apply (reconcileVRFClaimLocked must precede reconcileLinkAddrsLocked)", addr)
				}
				if !tm.appliedAddrs[tc.tc.Name][addr] {
					t.Errorf("appliedAddrs[%s] missing %s", tc.tc.Name, addr)
				}
			}
		})
	}
}

// TestTunnelKeepaliveDoomedRunnerStoppedBeforeFinish19367 proves
// deterministically that when a tunnel's keepalive is disabled or restarted
// (VRF/transport-instance move or keepalive parameter change), the doomed
// runner is stopped and drained BEFORE finishTunnelLocked mutates VRF binding
// or deletes removed addresses — so the old runner can never concurrently
// recover and resurrect stale addresses (#19367).
func TestTunnelKeepaliveDoomedRunnerStoppedBeforeFinish19367(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(tc *config.TunnelConfig)
		expect bool // expect a fresh runner after Apply
	}{
		{
			name: "keepalive-disabled",
			mutate: func(tc *config.TunnelConfig) {
				tc.Keepalive = 0
				tc.Addresses = []string{"2001:db8:2::1/64"}
			},
			expect: false,
		},
		{
			name: "vrf-move-restarts-runner",
			mutate: func(tc *config.TunnelConfig) {
				tc.RoutingInstance = "red"
				tc.Addresses = []string{"2001:db8:2::1/64"}
			},
			expect: true,
		},
		{
			name: "interval-change-restarts-runner",
			mutate: func(tc *config.TunnelConfig) {
				tc.Keepalive = 1800
				tc.Addresses = []string{"2001:db8:2::1/64"}
			},
			expect: true,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ops := newAddrFlushLinkOps()
			seedVRF(ops.base, "red", 100)
			seedAnchor(ops.base, "gr-0-0-0", 10, 1476)
			binder := &flushingVRFBinder{ops: ops}
			tm := &tunnelManager{
				ops:         ops,
				vrfBinder:   binder,
				prober:      &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}},
				writeSysctl: ops.writeSysctl,
				keepalives:  map[string]*keepaliveRunner{},
			}
			defer tm.stopAll()

			tc := &config.TunnelConfig{
				Name:           "gr-0-0-0",
				AnchorOnly:     true,
				Source:         "198.51.100.1",
				Destination:    "203.0.113.1",
				Addresses:      []string{"2001:db8:1::1/64"},
				Keepalive:      3600,
				KeepaliveRetry: 3,
			}
			if err := tm.Apply([]*config.TunnelConfig{tc}); err != nil {
				t.Fatalf("Apply 1: %v", err)
			}

			tm.mu.Lock()
			oldRunner := tm.keepalives["gr-0-0-0"]
			tm.mu.Unlock()
			if oldRunner == nil {
				t.Fatal("expected initial keepalive runner")
			}

			var sawAddrDel, sawVRFBind bool
			assertDrained := func(phase string) {
				select {
				case <-oldRunner.done:
				default:
					t.Errorf("%s: doomed keepalive runner was still live during finishTunnelLocked", phase)
				}
			}
			ops.mu.Lock()
			ops.onAddrDel = func(dev, cidr string) {
				if dev == "gr-0-0-0" && cidr == "2001:db8:1::1/64" {
					sawAddrDel = true
					assertDrained("AddrDel")
				}
			}
			binder.onBindVRF = func(ifaceName, instanceName string) {
				if ifaceName == "gr-0-0-0" && instanceName == "red" {
					sawVRFBind = true
					assertDrained("BindInterfaceToVRF")
				}
			}
			ops.mu.Unlock()

			tc2 := *tc
			c.mutate(&tc2)
			if err := tm.Apply([]*config.TunnelConfig{&tc2}); err != nil {
				t.Fatalf("Apply 2: %v", err)
			}

			if !sawAddrDel {
				t.Fatal("expected AddrDel of removed 2001:db8:1::1/64 during Apply 2")
			}
			if tc2.RoutingInstance != "" && !sawVRFBind {
				t.Fatal("expected BindInterfaceToVRF during VRF-move Apply 2")
			}
			if ops.hasAddr("gr-0-0-0", "2001:db8:1::1/64") || !ops.hasAddr("gr-0-0-0", "2001:db8:2::1/64") {
				t.Fatalf("post-Apply addresses wrong: hasOld=%v hasNew=%v",
					ops.hasAddr("gr-0-0-0", "2001:db8:1::1/64"), ops.hasAddr("gr-0-0-0", "2001:db8:2::1/64"))
			}

			tm.mu.Lock()
			cur := tm.keepalives["gr-0-0-0"]
			tm.mu.Unlock()
			if c.expect {
				if cur == nil || cur == oldRunner {
					t.Fatalf("expected a new restarted keepalive runner; got %p (old %p)", cur, oldRunner)
				}
			} else if cur != nil {
				t.Fatalf("expected no keepalive runner after disable; got %p", cur)
			}
		})
	}
}

// TestTunnelKeepaliveRestoreAddrListErrorAndEEXIST19367 covers the AddrList
// failure fallback, unix.EEXIST idempotency, and preservation of a queued
// addrsNeedRestore retry across non-empty setConfiguredAddrs updates (#19367).
func TestTunnelKeepaliveRestoreAddrListErrorAndEEXIST19367(t *testing.T) {
	ops := newAddrFlushLinkOps()
	ops.sysctlErr = unix.EACCES
	seedAnchor(ops.base, "gr-0-0-0", 10, 1476)
	tm := &tunnelManager{
		ops:         ops,
		vrfBinder:   noopVRFBinder{},
		prober:      &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}},
		writeSysctl: ops.writeSysctl,
		keepalives:  map[string]*keepaliveRunner{},
	}
	defer tm.stopAll()

	tc := &config.TunnelConfig{
		Name:           "gr-0-0-0",
		AnchorOnly:     true,
		Source:         "198.51.100.1",
		Destination:    "203.0.113.1",
		Addresses:      []string{"10.99.0.1/30", "2001:db8:99::1/64"},
		Keepalive:      3600,
		KeepaliveRetry: 3,
	}
	if err := tm.Apply([]*config.TunnelConfig{tc}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	tm.mu.Lock()
	r := tm.keepalives["gr-0-0-0"]
	state, gen, startGen := r.state, r.linkGen, r.startGen
	tm.stopKeepaliveLocked("gr-0-0-0")
	tm.mu.Unlock()

	dead := &fakeProber{results: []probeOutcome{{result: ProbeDead, kind: UnsupportedNone}}}
	alive := &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}}

	// Take down: IPv4 stays, IPv6 is flushed.
	tickN(tm, "gr-0-0-0", state, dead, gen, startGen, 3)

	// Fail AddrList AND inject one-shot ENOBUFS on the flushed IPv6 address:
	// IPv4 hits EEXIST (idempotent success, NOT an error!), IPv6 hits ENOBUFS
	// (transient error -> arms addrsNeedRestore).
	ops.mu.Lock()
	ops.base.addrListFail["gr-0-0-0"] = unix.EAGAIN
	ops.addrAddOnce["gr-0-0-0|2001:db8:99::1/64"] = unix.ENOBUFS
	ops.mu.Unlock()

	tm.keepaliveTick("gr-0-0-0", state, alive, gen, startGen)
	state.mu.Lock()
	needRestore := state.addrsNeedRestore
	state.mu.Unlock()
	if !state.Up || !needRestore {
		t.Fatalf("expected Up=true and addrsNeedRestore=true after AddrList+ENOBUFS; got Up=%v addrsNeedRestore=%v", state.Up, needRestore)
	}

	// Non-empty setConfiguredAddrs update must NOT drop a queued retry.
	state.setConfiguredAddrs([]string{"10.99.0.1/30", "2001:db8:99::1/64", "2001:db8:99:2::1/64"})
	state.mu.Lock()
	stillNeedRestore := state.addrsNeedRestore
	state.mu.Unlock()
	if !stillNeedRestore {
		t.Fatal("non-empty setConfiguredAddrs must preserve addrsNeedRestore=true")
	}

	// Next alive tick with AddrList STILL failing: IPv4 hits unix.EEXIST
	// (treated as idempotent success), both IPv6 addresses are restored cleanly,
	// and addrsNeedRestore clears to false.
	tm.keepaliveTick("gr-0-0-0", state, alive, gen, startGen)
	state.mu.Lock()
	needAfterRetry := state.addrsNeedRestore
	state.mu.Unlock()
	if needAfterRetry {
		t.Fatal("expected addrsNeedRestore=false once EEXIST + AddrAdd succeeded")
	}
	if !ops.hasAddr("gr-0-0-0", "10.99.0.1/30") ||
		!ops.hasAddr("gr-0-0-0", "2001:db8:99::1/64") ||
		!ops.hasAddr("gr-0-0-0", "2001:db8:99:2::1/64") {
		t.Fatal("AddrList-error fallback failed to restore IPv6 addresses while tolerating IPv4 EEXIST")
	}

	// Empty setConfiguredAddrs clears addrsNeedRestore.
	state.mu.Lock()
	state.addrsNeedRestore = true
	state.mu.Unlock()
	state.setConfiguredAddrs(nil)
	state.mu.Lock()
	cleared := !state.addrsNeedRestore
	state.mu.Unlock()
	if !cleared {
		t.Fatal("empty setConfiguredAddrs must clear addrsNeedRestore")
	}
}

const keepalive19367NetnsChild = "XPF_19367_NETNS_CHILD"

// TestTunnelKeepaliveIPv6PersistRealKernel19367 is the real-kernel netns
// acceptance test for #19367. It creates a real kernel GRE AnchorOnly TUN with
// IPv4 + IPv6 global addresses and keepalive in an isolated network namespace,
// drives keepalive down -> up WITHOUT calling Apply, and verifies:
//   - Case A (Belt 1): net.ipv6.conf.<dev>.keep_addr_on_down=1 preserves the
//     IPv6 global address and connected IPv6 route across LinkSetDown/LinkSetUp.
//   - Case B (Belt 2): forcing keep_addr_on_down=0 causes the real Linux kernel
//     to flush the IPv6 address on LinkSetDown (positive control), and keepalive
//     recovery restores BOTH the IPv6 global address and the connected IPv6
//     route without Apply, while re-asserting keep_addr_on_down=1.
//   - Case C (VRF-bound anchor): VRF enslavement + keepalive down -> up keeps
//     the IPv6 global address and connected IPv6 route in the VRF's table.
func TestTunnelKeepaliveIPv6PersistRealKernel19367(t *testing.T) {
	if os.Getenv(keepalive19367NetnsChild) == "1" {
		runTunnelKeepaliveIPv6PersistRealKernelChild19367(t)
		return
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(
		testguard.UnshareFlags("-rn"),
		os.Args[0],
		"-test.run=^TestTunnelKeepaliveIPv6PersistRealKernel19367$",
		"-test.count=1",
		"-test.v",
	)...)
	cmd.Env = append(os.Environ(), keepalive19367NetnsChild+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "NETNS-CHILD-PASSED-19367") {
		t.Fatalf("real-kernel GRE keepalive IPv6 persistence cell failed (%v):\n%s", err, out)
	}
}

func runTunnelKeepaliveIPv6PersistRealKernelChild19367(t *testing.T) {
	t.Helper()
	h, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("netlink.NewHandle in private netns: %v", err)
	}
	defer h.Close()

	vm := &vrfManager{ops: h, term: dscpRuleOps{h}}
	tm := &tunnelManager{
		ops:        h,
		vrfBinder:  vm,
		prober:     &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}},
		keepalives: map[string]*keepaliveRunner{},
	}
	defer tm.stopAll()

	hasKernelAddr := func(dev string, family int, wantCIDR string) bool {
		t.Helper()
		l, err := h.LinkByName(dev)
		if err != nil {
			t.Fatalf("LinkByName(%s): %v", dev, err)
		}
		addrs, err := h.AddrList(l, family)
		if err != nil {
			t.Fatalf("AddrList(%s): %v", dev, err)
		}
		for _, a := range addrs {
			if a.IPNet != nil && a.IPNet.String() == wantCIDR {
				return true
			}
		}
		return false
	}

	hasKernelV6ConnectedRoute := func(dev string, table int, wantPrefix string) bool {
		t.Helper()
		l, err := h.LinkByName(dev)
		if err != nil {
			t.Fatalf("LinkByName(%s): %v", dev, err)
		}
		filter := &netlink.Route{LinkIndex: l.Attrs().Index, Table: table}
		mask := netlink.RT_FILTER_OIF | netlink.RT_FILTER_TABLE
		routes, err := h.RouteListFiltered(netlink.FAMILY_V6, filter, mask)
		if err != nil {
			t.Fatalf("RouteListFiltered(%s, table=%d): %v", dev, table, err)
		}
		for _, r := range routes {
			if r.Dst != nil && r.Dst.String() == wantPrefix && r.Gw == nil {
				return true
			}
		}
		return false
	}

	readKeepAddrOnDown := func(dev string) string {
		t.Helper()
		raw, err := os.ReadFile(fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/keep_addr_on_down", dev))
		if err != nil {
			t.Fatalf("read keep_addr_on_down for %s: %v", dev, err)
		}
		return strings.TrimSpace(string(raw))
	}

	// Positive control for #19367 fake-linkOps guard: a tunnelManager backed by
	// a non-*netlink.Handle fake with writeSysctl==nil must NEVER write to real
	// /proc/sys even for a real interface name ("lo") that exists in this netns.
	if got := readKeepAddrOnDown("lo"); got != "0" {
		t.Fatalf("fresh netns lo keep_addr_on_down = %q, want \"0\"", got)
	}
	fakeTM := &tunnelManager{ops: newFakeLinkOps()}
	fakeTM.ensureKeepAddrOnDown("lo", "tunnel anchor")
	if got := readKeepAddrOnDown("lo"); got != "0" {
		t.Fatalf("fake-linkOps tunnelManager leaked write to real /proc/sys/net/ipv6/conf/lo/keep_addr_on_down (got %q, want \"0\")", got)
	}

	dead := &fakeProber{results: []probeOutcome{{result: ProbeDead, kind: UnsupportedNone}}}
	alive := &fakeProber{results: []probeOutcome{{result: ProbeAlive, kind: UnsupportedNone}}}

	// ---- Case A: Belt 1 (per-anchor keep_addr_on_down=1) ----
	const (
		tunDev    = "gr-0-0-0"
		v4CIDR    = "10.193.67.1/30"
		v6CIDR    = "2001:db8:1936:7::1/64"
		v6Prefix  = "2001:db8:1936:7::/64"
		mainTable = unix.RT_TABLE_MAIN
	)
	tc := &config.TunnelConfig{
		Name:           tunDev,
		AnchorOnly:     true,
		Source:         "198.51.100.1",
		Destination:    "203.0.113.1",
		Addresses:      []string{v4CIDR, v6CIDR},
		Keepalive:      3600,
		KeepaliveRetry: 3,
	}
	if err := tm.Apply([]*config.TunnelConfig{tc}); err != nil {
		t.Fatalf("Apply(%s): %v", tunDev, err)
	}
	if got := readKeepAddrOnDown(tunDev); got != "1" {
		t.Fatalf("keep_addr_on_down on %s = %q, want \"1\"", tunDev, got)
	}
	if !hasKernelAddr(tunDev, netlink.FAMILY_V4, v4CIDR) || !hasKernelAddr(tunDev, netlink.FAMILY_V6, v6CIDR) {
		t.Fatalf("initial Apply did not install IPv4+IPv6 addresses on %s", tunDev)
	}
	if !hasKernelV6ConnectedRoute(tunDev, mainTable, v6Prefix) {
		t.Fatalf("initial Apply missing connected IPv6 route %s on %s", v6Prefix, tunDev)
	}

	tm.mu.Lock()
	r := tm.keepalives[tunDev]
	state, gen, startGen := r.state, r.linkGen, r.startGen
	tm.stopKeepaliveLocked(tunDev)
	tm.mu.Unlock()

	// Keepalive down -> link is admin DOWN, IPv6 address preserved by keep_addr_on_down=1.
	tickN(tm, tunDev, state, dead, gen, startGen, 3)
	l, err := h.LinkByName(tunDev)
	if err != nil {
		t.Fatalf("LinkByName after down: %v", err)
	}
	if l.Attrs().Flags&net.FlagUp != 0 || state.Up {
		t.Fatalf("expected %s admin DOWN after keepalive failure; flags=%v state.Up=%v", tunDev, l.Attrs().Flags, state.Up)
	}
	if !hasKernelAddr(tunDev, netlink.FAMILY_V6, v6CIDR) {
		t.Fatalf("Case A: IPv6 address %s was flushed on LinkSetDown despite keep_addr_on_down=1", v6CIDR)
	}

	// Keepalive recovery WITHOUT calling Apply.
	tm.keepaliveTick(tunDev, state, alive, gen, startGen)
	l, err = h.LinkByName(tunDev)
	if err != nil {
		t.Fatalf("LinkByName after recovery: %v", err)
	}
	if l.Attrs().Flags&net.FlagUp == 0 || !state.Up {
		t.Fatalf("expected %s admin UP after keepalive recovery; flags=%v state.Up=%v", tunDev, l.Attrs().Flags, state.Up)
	}
	if !hasKernelAddr(tunDev, netlink.FAMILY_V4, v4CIDR) {
		t.Fatalf("Case A: IPv4 address %s missing after keepalive recovery", v4CIDR)
	}
	if !hasKernelAddr(tunDev, netlink.FAMILY_V6, v6CIDR) {
		t.Fatalf("Case A: IPv6 global address %s missing after keepalive recovery without Apply", v6CIDR)
	}
	if !hasKernelV6ConnectedRoute(tunDev, mainTable, v6Prefix) {
		t.Fatalf("Case A: connected IPv6 route %s missing after keepalive recovery without Apply", v6Prefix)
	}

	// ---- Case B: Belt 2 (forced keep_addr_on_down=0, real addrconf_ifdown flush) ----
	if err := os.WriteFile(fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/keep_addr_on_down", tunDev), []byte("0\n"), 0o644); err != nil {
		t.Fatalf("reset keep_addr_on_down=0: %v", err)
	}
	tickN(tm, tunDev, state, dead, gen, startGen, 3)
	if hasKernelAddr(tunDev, netlink.FAMILY_V6, v6CIDR) {
		t.Fatalf("Case B positive control failed: expected real Linux addrconf_ifdown to flush %s when keep_addr_on_down=0", v6CIDR)
	}
	tm.keepaliveTick(tunDev, state, alive, gen, startGen)
	if !hasKernelAddr(tunDev, netlink.FAMILY_V6, v6CIDR) {
		t.Fatalf("Case B: Belt 2 failed to restore IPv6 global address %s after real kernel flush without Apply", v6CIDR)
	}
	if !hasKernelV6ConnectedRoute(tunDev, mainTable, v6Prefix) {
		t.Fatalf("Case B: connected IPv6 route %s missing after Belt 2 recovery without Apply", v6Prefix)
	}
	if got := readKeepAddrOnDown(tunDev); got != "1" {
		t.Fatalf("Case B: expected recovery restore to re-assert keep_addr_on_down=\"1\", got %q", got)
	}

	// ---- Case C: VRF-bound anchor TUN (VRF bind precedes AddrAdd + down/up) ----
	const (
		vrfName     = "red"
		vrfTable    = 193
		vrfTunDev   = "gr-0-0-1"
		vrfV6CIDR   = "2001:db8:1936:8::1/64"
		vrfV6Prefix = "2001:db8:1936:8::/64"
	)
	if err := vm.Create(vrfName, vrfTable); err != nil {
		t.Fatalf("CreateVRF(%s): %v", vrfName, err)
	}
	tcVRF := &config.TunnelConfig{
		Name:            vrfTunDev,
		AnchorOnly:      true,
		RoutingInstance: vrfName,
		Source:          "198.51.100.2",
		Destination:     "203.0.113.2",
		Addresses:       []string{"10.193.68.1/30", vrfV6CIDR},
		Keepalive:       3600,
		KeepaliveRetry:  3,
	}
	if err := tm.Apply([]*config.TunnelConfig{tc, tcVRF}); err != nil {
		t.Fatalf("Apply with VRF tunnel: %v", err)
	}
	vrfLink, err := h.LinkByName(VRFDeviceName(vrfName))
	if err != nil {
		t.Fatalf("LinkByName(%s): %v", VRFDeviceName(vrfName), err)
	}
	tunVRFLink, err := h.LinkByName(vrfTunDev)
	if err != nil {
		t.Fatalf("LinkByName(%s): %v", vrfTunDev, err)
	}
	if tunVRFLink.Attrs().MasterIndex != vrfLink.Attrs().Index {
		t.Fatalf("%s MasterIndex=%d, want %d (%s)", vrfTunDev, tunVRFLink.Attrs().MasterIndex, vrfLink.Attrs().Index, VRFDeviceName(vrfName))
	}
	if !hasKernelAddr(vrfTunDev, netlink.FAMILY_V6, vrfV6CIDR) {
		t.Fatalf("Case C: IPv6 address %s missing after VRF-enslaved Apply", vrfV6CIDR)
	}
	if !hasKernelV6ConnectedRoute(vrfTunDev, vrfTable, vrfV6Prefix) {
		t.Fatalf("Case C: connected IPv6 route %s missing in VRF table %d after Apply", vrfV6Prefix, vrfTable)
	}

	tm.mu.Lock()
	rVRF := tm.keepalives[vrfTunDev]
	vrfState, vrfGen, vrfStartGen := rVRF.state, rVRF.linkGen, rVRF.startGen
	tm.stopKeepaliveLocked(vrfTunDev)
	tm.mu.Unlock()

	tickN(tm, vrfTunDev, vrfState, dead, vrfGen, vrfStartGen, 3)
	tm.keepaliveTick(vrfTunDev, vrfState, alive, vrfGen, vrfStartGen)
	if !hasKernelAddr(vrfTunDev, netlink.FAMILY_V6, vrfV6CIDR) {
		t.Fatalf("Case C: VRF tunnel IPv6 address %s missing after keepalive down->up without Apply", vrfV6CIDR)
	}
	if !hasKernelV6ConnectedRoute(vrfTunDev, vrfTable, vrfV6Prefix) {
		t.Fatalf("Case C: VRF tunnel connected IPv6 route %s missing in table %d after keepalive down->up without Apply", vrfV6Prefix, vrfTable)
	}

	fmt.Println("NETNS-CHILD-PASSED-19367")
}
