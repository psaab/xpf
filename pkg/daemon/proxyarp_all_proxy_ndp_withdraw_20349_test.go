package daemon

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
)

// TestProxyARPShutdownClearsAllProxyNDPBeforeNeighDel20349 verifies that
// shutdown withdrawal of IPv6 proxy-NDP clears net.ipv6.conf.all.proxy_ndp=0
// alongside per-interface proxy_ndp=0 strictly before the first NeighDel so
// Linux's OR-gated ndisc.c check (all.proxy_ndp || idev.proxy_ndp) silences
// replies immediately even if the 250ms Tier-2 budget expires mid-sweep.
func TestProxyARPShutdownClearsAllProxyNDPBeforeNeighDel20349(t *testing.T) {
	const (
		ifName = "ge-0-0-1"
		ifIdx  = 11
	)
	rec := installProxySeams19324(t, map[string]int{ifName: ifIdx}, []netlink.Neigh{
		{
			LinkIndex: ifIdx,
			IP:        net.ParseIP("2001:db8::50"),
			Flags:     unix.NTF_PROXY,
			Family:    unix.AF_INET6,
		},
	})
	d := &Daemon{}
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
		},
	}
	cfg.Security.NAT.ProxyARP = []*config.ProxyARPEntry{
		{Interface: "ge-0/0/1.0", Addresses: []string{"2001:db8::50/128"}},
	}

	d.reconcileProxyARP(cfg)
	if !rec.hasSysctl("all", unix.AF_INET6, true) {
		t.Fatalf("precondition: enable did not set all.proxy_ndp=1: writes=%+v", rec.snapshotSysctlWrites())
	}

	d.withdrawKernelProxyARPOnShutdown(cfg)

	if !rec.hasSysctl("all", unix.AF_INET6, false) {
		t.Fatalf("shutdown withdrawal did not clear all.proxy_ndp=0: writes=%+v", rec.snapshotSysctlWrites())
	}
	if !rec.hasSysctl(ifName, unix.AF_INET6, false) {
		t.Fatalf("shutdown withdrawal did not clear %s.proxy_ndp=0: writes=%+v", ifName, rec.snapshotSysctlWrites())
	}

	events := rec.snapshotEvents()
	allDisableIdx, ifDisableIdx, firstDelIdx := -1, -1, -1
	wantAllEv := fmt.Sprintf("sysctl:disable:all:%d", unix.AF_INET6)
	wantIfEv := fmt.Sprintf("sysctl:disable:%s:%d", ifName, unix.AF_INET6)
	for i, ev := range events {
		if ev == wantAllEv && allDisableIdx < 0 {
			allDisableIdx = i
		}
		if ev == wantIfEv && ifDisableIdx < 0 {
			ifDisableIdx = i
		}
		if len(ev) >= 4 && ev[:4] == "del:" && firstDelIdx < 0 {
			firstDelIdx = i
		}
	}
	if allDisableIdx < 0 || ifDisableIdx < 0 || firstDelIdx < 0 {
		t.Fatalf("missing expected shutdown events: all=%d if=%d del=%d events=%v",
			allDisableIdx, ifDisableIdx, firstDelIdx, events)
	}
	if allDisableIdx >= firstDelIdx || ifDisableIdx >= firstDelIdx {
		t.Fatalf("all.proxy_ndp=0 (%d) and %s.proxy_ndp=0 (%d) must precede first NeighDel (%d): events=%v",
			allDisableIdx, ifName, ifDisableIdx, firstDelIdx, events)
	}
}

// TestProxyARPAllProxyNDPRefcountedAcrossPartialAndFullTeardown20349 verifies
// that removing one of two IPv6 proxy-NDP interfaces keeps all.proxy_ndp=1
// for the surviving interface, while removing the last IPv6 proxy-NDP
// interface (even if NeighDel fails) clears all.proxy_ndp=0.
func TestProxyARPAllProxyNDPRefcountedAcrossPartialAndFullTeardown20349(t *testing.T) {
	const (
		if1    = "ge-0-0-1"
		if2    = "ge-0-0-2"
		if1Idx = 21
		if2Idx = 22
	)
	var failDel bool
	rec := installProxySeamsWithOpts19324(t, map[string]int{if1: if1Idx, if2: if2Idx}, nil, proxySeamsOpts19324{
		delErrFn: func(*netlink.Neigh) error {
			if failDel {
				return errors.New("injected NeighDel failure")
			}
			return nil
		},
	})

	d := &Daemon{}
	ifacesCfg := config.InterfacesConfig{
		Interfaces: map[string]*config.InterfaceConfig{
			"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			"ge-0/0/2": {Name: "ge-0/0/2", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
		},
	}
	cfgTwo := &config.Config{Interfaces: ifacesCfg}
	cfgTwo.Security.NAT.ProxyARP = []*config.ProxyARPEntry{
		{Interface: "ge-0/0/1.0", Addresses: []string{"2001:db8:1::50/128"}},
		{Interface: "ge-0/0/2.0", Addresses: []string{"2001:db8:2::50/128"}},
	}
	d.reconcileProxyARP(cfgTwo)

	// Partial teardown: remove ge-0/0/2 while ge-0/0/1 stays active.
	cfgOne := &config.Config{Interfaces: ifacesCfg}
	cfgOne.Security.NAT.ProxyARP = []*config.ProxyARPEntry{
		{Interface: "ge-0/0/1.0", Addresses: []string{"2001:db8:1::50/128"}},
	}
	d.reconcileProxyARP(cfgOne)

	if !rec.hasSysctl(if2, unix.AF_INET6, false) {
		t.Fatalf("partial teardown did not disable %s.proxy_ndp=0: writes=%+v", if2, rec.snapshotSysctlWrites())
	}
	if rec.hasSysctl("all", unix.AF_INET6, false) {
		t.Fatalf("partial teardown must NOT clear all.proxy_ndp while %s stays active: writes=%+v", if1, rec.snapshotSysctlWrites())
	}

	// Full teardown with NeighDel failing: must still clear both ge-0-0-1 and
	// all.proxy_ndp so surviving NTF_PROXY entries are silenced immediately.
	failDel = true
	d.reconcileProxyARP(&config.Config{})

	if !rec.hasSysctl(if1, unix.AF_INET6, false) {
		t.Fatalf("full teardown did not disable %s.proxy_ndp=0: writes=%+v", if1, rec.snapshotSysctlWrites())
	}
	if !rec.hasSysctl("all", unix.AF_INET6, false) {
		t.Fatalf("full teardown did not clear all.proxy_ndp=0 when last v6 interface left: writes=%+v", rec.snapshotSysctlWrites())
	}
}

// TestProxyARPV4OnlyWithdrawalNeverTouchesAllProxyNDP20349 verifies that
// IPv4-only proxy-ARP removal and shutdown never touch all.proxy_ndp.
func TestProxyARPV4OnlyWithdrawalNeverTouchesAllProxyNDP20349(t *testing.T) {
	const (
		ifName = "ge-0-0-1"
		ifIdx  = 31
	)
	rec := installProxySeams19324(t, map[string]int{ifName: ifIdx}, nil)
	d := &Daemon{}
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
		},
	}
	cfg.Security.NAT.ProxyARP = []*config.ProxyARPEntry{
		{Interface: "ge-0/0/1.0", Addresses: []string{"192.0.2.50/32"}},
	}
	d.reconcileProxyARP(cfg)
	d.withdrawKernelProxyARPOnShutdown(cfg)

	if rec.hasSysctl("all", unix.AF_INET6, false) || rec.hasSysctl("all", unix.AF_INET6, true) {
		t.Fatalf("IPv4-only proxy-ARP touched all.proxy_ndp: writes=%+v", rec.snapshotSysctlWrites())
	}
}
