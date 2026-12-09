package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/l2announce"
	"github.com/psaab/xpf/pkg/linuxsock"
)

type proxySysctlWrite19324 struct {
	iface  string
	family int
	enable bool
}

type neighKey19324 struct {
	ifindex int
	family  int
	ip      netip.Addr
}

func canonicalNeighKey19324(n netlink.Neigh) (neighKey19324, bool) {
	if n.IP == nil {
		return neighKey19324{}, false
	}
	var addr netip.Addr
	var ok bool
	if n.Family == unix.AF_INET6 {
		addr, ok = netip.AddrFromSlice(n.IP.To16())
	} else {
		addr, ok = netip.AddrFromSlice(n.IP.To4())
	}
	if !ok {
		return neighKey19324{}, false
	}
	return neighKey19324{ifindex: n.LinkIndex, family: n.Family, ip: addr.Unmap()}, true
}

type proxySeamsOpts19324 struct {
	delErrFn    func(n *netlink.Neigh) error
	sysctlErrFn func(iface string, family int, enable bool) error
	onList      func(linkIndex, family int)
	onSet       func(n *netlink.Neigh)
	onDel       func(n *netlink.Neigh)
}

type proxySeamsRecorder19324 struct {
	mu           sync.Mutex
	existing     map[neighKey19324]netlink.Neigh
	listed       map[int]int
	sets         []netlink.Neigh
	dels         []netlink.Neigh
	sysctlWrites []proxySysctlWrite19324
	events       []string
	garps        []net.IP
}

func installProxySeams19324(
	t *testing.T,
	ifaces map[string]int,
	existing []netlink.Neigh,
) *proxySeamsRecorder19324 {
	return installProxySeamsWithOpts19324(t, ifaces, existing, proxySeamsOpts19324{})
}

func installProxySeamsWithOpts19324(
	t *testing.T,
	ifaces map[string]int,
	existing []netlink.Neigh,
	opts proxySeamsOpts19324,
) *proxySeamsRecorder19324 {
	t.Helper()
	withFakeIfaceResolver(t, ifaces)

	byIdx := make(map[int]string, len(ifaces))
	for name, idx := range ifaces {
		byIdx[idx] = name
	}

	existingMap := make(map[neighKey19324]netlink.Neigh, len(existing))
	for _, n := range existing {
		if k, ok := canonicalNeighKey19324(n); ok {
			existingMap[k] = n
		}
	}

	rec := &proxySeamsRecorder19324{
		existing: existingMap,
		listed:   make(map[int]int),
	}

	prevGARP := proxyARPSendGARPFn
	proxyARPSendGARPFn = func(_ string, ip net.IP, _ int, stillValid l2announce.BurstStillValid) error {
		if stillValid != nil && !stillValid() {
			return nil
		}
		rec.mu.Lock()
		rec.garps = append(rec.garps, append(net.IP(nil), ip...))
		rec.mu.Unlock()
		return nil
	}
	t.Cleanup(func() { proxyARPSendGARPFn = prevGARP })

	restore := dataplane.SetProxyARPSeamsForTesting(
		func(linkIndex, family int) ([]netlink.Neigh, error) {
			if opts.onList != nil {
				opts.onList(linkIndex, family)
			}
			rec.mu.Lock()
			rec.listed[linkIndex]++
			var out []netlink.Neigh
			for _, n := range rec.existing {
				if n.LinkIndex == linkIndex && n.Family == family {
					out = append(out, n)
				}
			}
			rec.mu.Unlock()
			return out, nil
		},
		func(n *netlink.Neigh) error {
			if opts.onSet != nil {
				opts.onSet(n)
			}
			rec.mu.Lock()
			if k, ok := canonicalNeighKey19324(*n); ok {
				rec.existing[k] = *n
			}
			rec.sets = append(rec.sets, *n)
			rec.events = append(rec.events, fmt.Sprintf("set:%d:%d:%s", n.LinkIndex, n.Family, n.IP.String()))
			rec.mu.Unlock()
			return nil
		},
		func(n *netlink.Neigh) error {
			if opts.onDel != nil {
				opts.onDel(n)
			}
			rec.mu.Lock()
			rec.dels = append(rec.dels, *n)
			rec.events = append(rec.events, fmt.Sprintf("del:%d:%d:%s", n.LinkIndex, n.Family, n.IP.String()))
			var err error
			if opts.delErrFn != nil {
				err = opts.delErrFn(n)
			}
			if err == nil {
				if k, ok := canonicalNeighKey19324(*n); ok {
					delete(rec.existing, k)
				}
			}
			rec.mu.Unlock()
			return err
		},
		func(idx int) (netlink.Link, error) {
			if name, ok := byIdx[idx]; ok {
				return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: name, Index: idx}}, nil
			}
			return nil, errors.New("no such link")
		},
		func(iface string, family int, enable bool) error {
			rec.mu.Lock()
			rec.sysctlWrites = append(rec.sysctlWrites, proxySysctlWrite19324{
				iface:  iface,
				family: family,
				enable: enable,
			})
			verb := "disable"
			if enable {
				verb = "enable"
			}
			rec.events = append(rec.events, fmt.Sprintf("sysctl:%s:%s:%d", verb, iface, family))
			var err error
			if opts.sysctlErrFn != nil {
				err = opts.sysctlErrFn(iface, family, enable)
			}
			rec.mu.Unlock()
			return err
		},
	)
	t.Cleanup(restore)
	return rec
}

func (r *proxySeamsRecorder19324) snapshotDels() []netlink.Neigh {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]netlink.Neigh(nil), r.dels...)
}

func (r *proxySeamsRecorder19324) snapshotSets() []netlink.Neigh {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]netlink.Neigh(nil), r.sets...)
}

func (r *proxySeamsRecorder19324) snapshotSysctlWrites() []proxySysctlWrite19324 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]proxySysctlWrite19324(nil), r.sysctlWrites...)
}

func (r *proxySeamsRecorder19324) snapshotEvents() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

func (r *proxySeamsRecorder19324) existingCountFor(ifindex int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for k := range r.existing {
		if k.ifindex == ifindex {
			count++
		}
	}
	return count
}

func (r *proxySeamsRecorder19324) hasExisting(ifindex, family int, ipStr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	want := net.ParseIP(ipStr)
	for _, n := range r.existing {
		if n.LinkIndex == ifindex && n.Family == family && n.IP.Equal(want) {
			return true
		}
	}
	return false
}

func (r *proxySeamsRecorder19324) hasDel(ifindex, family int, ipStr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	want := net.ParseIP(ipStr)
	for _, n := range r.dels {
		if n.LinkIndex == ifindex && n.Family == family && n.Flags&unix.NTF_PROXY != 0 && n.IP.Equal(want) {
			return true
		}
	}
	return false
}

func (r *proxySeamsRecorder19324) hasSysctl(iface string, family int, enable bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, w := range r.sysctlWrites {
		if w.iface == iface && w.family == family && w.enable == enable {
			return true
		}
	}
	return false
}

func (r *proxySeamsRecorder19324) listedCount(ifindex int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.listed[ifindex]
}

func (r *proxySeamsRecorder19324) delCountFor(ifindex int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, n := range r.dels {
		if n.LinkIndex == ifindex {
			count++
		}
	}
	return count
}

func (r *proxySeamsRecorder19324) setCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sets)
}

func (r *proxySeamsRecorder19324) garpCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.garps)
}

func haProxyARPCfg19324() *config.Config {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						80: {Number: 80, VlanID: 80},
					},
				},
				"ge-0/0/2": {Name: "ge-0/0/2", RedundantParent: "reth0"},
				"ge-7/0/2": {Name: "ge-7/0/2", RedundantParent: "reth0"},
			},
		},
	}
	cfg.Chassis.Cluster = &config.ClusterConfig{
		ClusterID:        1,
		NodeID:           0,
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	}
	cfg.Security.NAT.ProxyARP = []*config.ProxyARPEntry{
		{
			Interface: "reth0.80",
			Addresses: []string{"2001:db8::50/128", "172.16.80.7/32"},
		},
	}
	return cfg
}

// #19324: when xpfd restarts into a secondary role, in-process
// d.proxyARPEnabled is empty, while the kernel still holds surviving NTF_PROXY
// entries and net.ipv6.conf.<if>.proxy_ndp=1 from the previous primary run.
// The very first reconcileProxyARP pass must sweep those lingering NTF_PROXY
// entries via NeighDel and drive proxy_ndp=0 (and proxy_arp=0), while leaving
// unrelated non-xpf interfaces untouched.
//
// Fail-on-revert: on pre-fix code, empty d.proxyARPEnabled yields an empty
// priorIfaceMap, proxyARPIfaceMapFiltered drops suppressed reth0.80,
// ReconcileProxyARP never lists ifindex 42, neighDelSeam is never called, and
// proxyARPDisableFn is never invoked.
func TestRestartedSecondarySweepsLingeringKernelProxyNDP19324(t *testing.T) {
	const (
		rethIdx      = 42
		unrelatedIdx = 99
		rethLinux    = "ge-0-0-2.80"
		unrelatedIf  = "eth9"
	)

	cfg := haProxyARPCfg19324()
	if got := cfg.ResolveKernelIfName("reth0.80"); got != rethLinux {
		t.Fatalf("fixture: ResolveKernelIfName(reth0.80) = %q, want %q", got, rethLinux)
	}

	// Simulate boot-time cluster manager initialization (daemon_run_bringup.go:238):
	// UpdateConfigFromBoot creates every RG in StateSecondary so
	// LocalGroupPrimary(1) returns (false, true) immediately.
	cm := cluster.NewManager(0, 1)
	t.Cleanup(cm.Stop)
	cm.UpdateConfigFromBoot(cfg.Chassis.Cluster)
	if primary, known := cm.LocalGroupPrimary(1); !known || primary {
		t.Fatalf("fixture: LocalGroupPrimary(1) = (%v, %v), want (false, true)", primary, known)
	}

	existing := []netlink.Neigh{
		{
			LinkIndex: rethIdx,
			IP:        net.ParseIP("2001:db8::50"),
			Flags:     unix.NTF_PROXY,
			Family:    unix.AF_INET6,
		},
		{
			LinkIndex: rethIdx,
			IP:        net.ParseIP("172.16.80.7").To4(),
			Flags:     unix.NTF_PROXY,
			Family:    unix.AF_INET,
		},
		{
			LinkIndex: unrelatedIdx,
			IP:        net.ParseIP("2001:db8:99::1"),
			Flags:     unix.NTF_PROXY,
			Family:    unix.AF_INET6,
		},
	}
	rec := installProxySeams19324(t, map[string]int{
		rethLinux:   rethIdx,
		unrelatedIf: unrelatedIdx,
	}, existing)

	// Fresh Daemon with EMPTY d.proxyARPEnabled (post-restart state).
	d := &Daemon{cluster: cm}

	d.reconcileProxyARP(cfg)

	if !rec.hasDel(rethIdx, unix.AF_INET6, "2001:db8::50") {
		t.Fatalf("#19324: restarted secondary with empty d.proxyARPEnabled did not NeighDel "+
			"lingering IPv6 NTF_PROXY entry 2001:db8::50 on %s (idx %d); dels=%+v",
			rethLinux, rethIdx, rec.snapshotDels())
	}
	if !rec.hasDel(rethIdx, unix.AF_INET, "172.16.80.7") {
		t.Fatalf("#19324: restarted secondary with empty d.proxyARPEnabled did not NeighDel "+
			"lingering IPv4 NTF_PROXY entry 172.16.80.7 on %s (idx %d); dels=%+v",
			rethLinux, rethIdx, rec.snapshotDels())
	}
	if rec.existingCountFor(rethIdx) != 0 {
		t.Fatalf("#19324: lingering entries remained on %s after sweep", rethLinux)
	}
	if rec.setCount() != 0 {
		t.Fatalf("#19324: suppressed secondary unexpectedly called NeighSet: %+v", rec.snapshotSets())
	}
	if !rec.hasSysctl(rethLinux, unix.AF_INET6, false) {
		t.Fatalf("#19324: restarted secondary did not disable proxy_ndp (0) on %s; writes=%+v",
			rethLinux, rec.snapshotSysctlWrites())
	}
	if !rec.hasSysctl(rethLinux, unix.AF_INET, false) {
		t.Fatalf("#19324: restarted secondary did not disable proxy_arp (0) on %s; writes=%+v",
			rethLinux, rec.snapshotSysctlWrites())
	}

	// Negative control: unrelated / non-xpf interface must never be listed,
	// deleted, or have its sysctl modified.
	if rec.listedCount(unrelatedIdx) != 0 {
		t.Fatalf("#19324: unrelated non-xpf interface %s (idx %d) was listed %d times, want 0",
			unrelatedIf, unrelatedIdx, rec.listedCount(unrelatedIdx))
	}
	if rec.delCountFor(unrelatedIdx) != 0 || !rec.hasExisting(unrelatedIdx, unix.AF_INET6, "2001:db8:99::1") {
		t.Fatalf("#19324: unrelated non-xpf NTF_PROXY entry on %s was deleted: %+v",
			unrelatedIf, rec.snapshotDels())
	}
	if rec.hasSysctl(unrelatedIf, unix.AF_INET6, false) || rec.hasSysctl(unrelatedIf, unix.AF_INET, false) {
		t.Fatalf("#19324: unrelated non-xpf interface %s had its sysctl modified: %+v",
			unrelatedIf, rec.snapshotSysctlWrites())
	}
}

// Negative control (#19324): an active primary must keep all its owned
// NTF_PROXY entries intact and keep proxy_ndp enabled (never swept or disabled).
func TestActivePrimaryKeepsOwnedProxyEntriesIntact19324(t *testing.T) {
	const (
		rethIdx      = 42
		unrelatedIdx = 99
		rethLinux    = "ge-0-0-2.80"
		unrelatedIf  = "eth9"
	)

	cfg := haProxyARPCfg19324()
	cm := cluster.NewManager(0, 1)
	t.Cleanup(cm.Stop)
	// Lone-node UpdateConfig promotes node0 to StatePrimary for RG1.
	cm.UpdateConfig(&config.ClusterConfig{
		RedundancyGroups: cfg.Chassis.Cluster.RedundancyGroups,
	})
	if primary, known := cm.LocalGroupPrimary(1); !known || !primary {
		t.Fatalf("fixture: LocalGroupPrimary(1) = (%v, %v), want (true, true)", primary, known)
	}

	existing := []netlink.Neigh{
		{
			LinkIndex: rethIdx,
			IP:        net.ParseIP("2001:db8::50"),
			Flags:     unix.NTF_PROXY,
			Family:    unix.AF_INET6,
		},
		{
			LinkIndex: rethIdx,
			IP:        net.ParseIP("172.16.80.7").To4(),
			Flags:     unix.NTF_PROXY,
			Family:    unix.AF_INET,
		},
		{
			LinkIndex: unrelatedIdx,
			IP:        net.ParseIP("2001:db8:99::1"),
			Flags:     unix.NTF_PROXY,
			Family:    unix.AF_INET6,
		},
	}
	rec := installProxySeams19324(t, map[string]int{
		rethLinux:   rethIdx,
		unrelatedIf: unrelatedIdx,
	}, existing)

	d := &Daemon{cluster: cm}
	d.reconcileProxyARP(cfg)

	if rec.delCountFor(rethIdx) != 0 {
		t.Fatalf("#19324: active primary deleted its own NTF_PROXY entries: %+v", rec.snapshotDels())
	}
	if rec.delCountFor(unrelatedIdx) != 0 || rec.listedCount(unrelatedIdx) != 0 {
		t.Fatalf("#19324: active primary touched unrelated interface %s", unrelatedIf)
	}
	if !rec.hasSysctl(rethLinux, unix.AF_INET6, true) {
		t.Fatalf("#19324: active primary did not enable proxy_ndp on %s: %+v",
			rethLinux, rec.snapshotSysctlWrites())
	}
	if rec.hasSysctl(rethLinux, unix.AF_INET6, false) {
		t.Fatalf("#19324: active primary disabled proxy_ndp on %s: %+v",
			rethLinux, rec.snapshotSysctlWrites())
	}
	d.proxyARPEnabledMu.Lock()
	fams := d.proxyARPEnabled[rethLinux]
	d.proxyARPEnabledMu.Unlock()
	if _, ok := fams[unix.AF_INET6]; !ok {
		t.Fatalf("#19324: active primary did not retain %s/AF_INET6 in proxyARPEnabled: %v",
			rethLinux, fams)
	}
}

// #19324: live demotion (primary -> secondary in the same process) must ALSO
// drive proxy_ndp=0 in addition to NeighDel'ing NTF_PROXY entries. Before this
// fix, retainSuppressedProxySweepTargets ran BEFORE diffProxyResponders, so
// diffProxyResponders saw the interface in both prev and cur and never called
// proxyARPDisableFn on demotion.
func TestLiveDemotionDisablesProxyNDPSysctlAndSweeps19324(t *testing.T) {
	const (
		rethIdx   = 42
		rethLinux = "ge-0-0-2.80"
	)

	cfg := haProxyARPCfg19324()
	cm := cluster.NewManager(0, 1)
	t.Cleanup(cm.Stop)
	cm.UpdateConfig(&config.ClusterConfig{
		RedundancyGroups: cfg.Chassis.Cluster.RedundancyGroups,
	})
	if primary, known := cm.LocalGroupPrimary(1); !known || !primary {
		t.Fatalf("fixture: LocalGroupPrimary(1) = (%v, %v), want (true, true)", primary, known)
	}

	existing := []netlink.Neigh{
		{
			LinkIndex: rethIdx,
			IP:        net.ParseIP("2001:db8::50"),
			Flags:     unix.NTF_PROXY,
			Family:    unix.AF_INET6,
		},
	}
	rec := installProxySeams19324(t, map[string]int{rethLinux: rethIdx}, existing)

	d := &Daemon{cluster: cm}

	// Pass 1: primary installs/retains state.
	d.reconcileProxyARP(cfg)
	if rec.hasSysctl(rethLinux, unix.AF_INET6, false) {
		t.Fatalf("pass 1 (primary) unexpectedly disabled proxy_ndp: %+v", rec.snapshotSysctlWrites())
	}

	// Demote RG1 to secondary via full monitor weight debt.
	cm.SetMonitorWeight(1, "ge-0/0/9", true, 255)
	if primary, known := cm.LocalGroupPrimary(1); !known || primary {
		t.Fatalf("fixture: after demotion LocalGroupPrimary(1) = (%v, %v), want (false, true)", primary, known)
	}

	// Pass 2: demoted secondary must sweep NTF_PROXY AND write proxy_ndp=0.
	d.reconcileProxyARP(cfg)

	if !rec.hasDel(rethIdx, unix.AF_INET6, "2001:db8::50") {
		t.Fatalf("#19324: demoted secondary did not NeighDel 2001:db8::50; dels=%+v", rec.snapshotDels())
	}
	if !rec.hasSysctl(rethLinux, unix.AF_INET6, false) {
		t.Fatalf("#19324: live demotion did not write proxy_ndp=0 on %s; writes=%+v",
			rethLinux, rec.snapshotSysctlWrites())
	}
}

// #19324: when two Junos refs alias the same Linux netdev and one is owned
// while the other is suppressed, the suppressed alias must NOT disable an
// address family that is still actively enabled on that netdev.
func TestMixedAliasSameNetdevDoesNotDisableActiveFamily19324(t *testing.T) {
	const (
		idx   = 42
		linux = "ge-0-0-2"
	)

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					Units:           map[int]*config.InterfaceUnit{0: {Number: 0}},
				},
				"ge-0/0/2": {
					Name:            "ge-0/0/2",
					RedundantParent: "reth0",
					Units:           map[int]*config.InterfaceUnit{0: {Number: 0}},
				},
				// Standalone interface alias resolving to the same Linux netdev
				// (not in any RG, so not suppressed).
				"ge-0-0-2": {Name: "ge-0-0-2"},
			},
		},
	}
	cfg.Chassis.Cluster = &config.ClusterConfig{
		ClusterID:        1,
		NodeID:           0,
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	}
	cfg.Security.NAT.ProxyARP = []*config.ProxyARPEntry{
		{Interface: "reth0.0", Addresses: []string{"2001:db8::50/128"}},  // suppressed (RG1 secondary)
		{Interface: "ge-0-0-2", Addresses: []string{"2001:db8::60/128"}}, // owned (no RG)
	}

	cm := cluster.NewManager(0, 1)
	t.Cleanup(cm.Stop)
	cm.UpdateConfigFromBoot(cfg.Chassis.Cluster)

	existing := []netlink.Neigh{
		{LinkIndex: idx, IP: net.ParseIP("2001:db8::50"), Flags: unix.NTF_PROXY, Family: unix.AF_INET6},
		{LinkIndex: idx, IP: net.ParseIP("2001:db8::60"), Flags: unix.NTF_PROXY, Family: unix.AF_INET6},
	}
	rec := installProxySeams19324(t, map[string]int{linux: idx}, existing)

	d := &Daemon{cluster: cm}
	d.reconcileProxyARP(cfg)

	if !rec.hasDel(idx, unix.AF_INET6, "2001:db8::50") {
		t.Fatalf("#19324: suppressed alias entry 2001:db8::50 was not swept: dels=%+v", rec.snapshotDels())
	}
	if rec.hasDel(idx, unix.AF_INET6, "2001:db8::60") {
		t.Fatalf("#19324: active alias entry 2001:db8::60 was wrongly deleted: dels=%+v", rec.snapshotDels())
	}
	if rec.hasSysctl(linux, unix.AF_INET6, false) {
		t.Fatalf("#19324: suppressed alias disabled AF_INET6 proxy_ndp on %s while another alias "+
			"on the same netdev is actively enabled: writes=%+v", linux, rec.snapshotSysctlWrites())
	}
}

// #19324: asymmetric mixed-family coverage across separate interfaces,
// same-netdev cross-family aliases, and dual-family suppressed interfaces.
func TestAsymmetricMixedFamilyAlias19324(t *testing.T) {
	t.Run("v4 suppressed on one iface and v6 owned on another", func(t *testing.T) {
		const (
			v4Idx   = 42
			v6Idx   = 43
			v4Linux = "ge-0-0-2.80"
			v6Linux = "ge-0-0-3.90"
		)
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"reth0": {
						Name:            "reth0",
						RedundancyGroup: 1,
						Units:           map[int]*config.InterfaceUnit{80: {Number: 80, VlanID: 80}},
					},
					"ge-0/0/2": {Name: "ge-0/0/2", RedundantParent: "reth0"},
					"reth1": {
						Name:            "reth1",
						RedundancyGroup: 2,
						Units:           map[int]*config.InterfaceUnit{90: {Number: 90, VlanID: 90}},
					},
					"ge-0/0/3": {Name: "ge-0/0/3", RedundantParent: "reth1"},
				},
			},
		}
		cfg.Chassis.Cluster = &config.ClusterConfig{
			ClusterID: 1,
			NodeID:    0,
			RedundancyGroups: []*config.RedundancyGroup{
				{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
				{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
			},
		}
		cfg.Security.NAT.ProxyARP = []*config.ProxyARPEntry{
			{Interface: "reth0.80", Addresses: []string{"172.16.80.7/32"}},
			{Interface: "reth1.90", Addresses: []string{"2001:db8:90::50/128"}},
		}

		// RG1 secondary (demoted via monitor weight), RG2 primary.
		cm := cluster.NewManager(0, 1)
		t.Cleanup(cm.Stop)
		cm.UpdateConfig(&config.ClusterConfig{
			RedundancyGroups: cfg.Chassis.Cluster.RedundancyGroups,
		})
		cm.SetMonitorWeight(1, "ge-0/0/9", true, 255)
		if p1, k1 := cm.LocalGroupPrimary(1); !k1 || p1 {
			t.Fatalf("fixture: RG1 = (%v,%v), want (false,true)", p1, k1)
		}
		if p2, k2 := cm.LocalGroupPrimary(2); !k2 || !p2 {
			t.Fatalf("fixture: RG2 = (%v,%v), want (true,true)", p2, k2)
		}

		existing := []netlink.Neigh{
			{LinkIndex: v4Idx, IP: net.ParseIP("172.16.80.7").To4(), Flags: unix.NTF_PROXY, Family: unix.AF_INET},
			{LinkIndex: v6Idx, IP: net.ParseIP("2001:db8:90::50"), Flags: unix.NTF_PROXY, Family: unix.AF_INET6},
		}
		rec := installProxySeams19324(t, map[string]int{v4Linux: v4Idx, v6Linux: v6Idx}, existing)

		d := &Daemon{cluster: cm}
		d.reconcileProxyARP(cfg)

		if !rec.hasDel(v4Idx, unix.AF_INET, "172.16.80.7") {
			t.Fatalf("suppressed IPv4 entry not deleted: dels=%+v", rec.snapshotDels())
		}
		if !rec.hasSysctl(v4Linux, unix.AF_INET, false) {
			t.Fatalf("suppressed IPv4 iface did not write proxy_arp=0: writes=%+v", rec.snapshotSysctlWrites())
		}
		if rec.hasSysctl(v4Linux, unix.AF_INET6, false) {
			t.Fatalf("v4-only suppressed iface unexpectedly wrote proxy_ndp=0: writes=%+v", rec.snapshotSysctlWrites())
		}
		if rec.delCountFor(v6Idx) != 0 || !rec.hasExisting(v6Idx, unix.AF_INET6, "2001:db8:90::50") {
			t.Fatalf("owned IPv6 entry on %s was modified: dels=%+v", v6Linux, rec.snapshotDels())
		}
		if !rec.hasSysctl(v6Linux, unix.AF_INET6, true) || rec.hasSysctl(v6Linux, unix.AF_INET6, false) {
			t.Fatalf("owned IPv6 iface %s did not keep proxy_ndp=1: writes=%+v", v6Linux, rec.snapshotSysctlWrites())
		}
	})

	t.Run("same netdev owned v4 alias and suppressed v6 alias", func(t *testing.T) {
		const (
			idx   = 42
			linux = "ge-0-0-2"
		)
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"reth0": {
						Name:            "reth0",
						RedundancyGroup: 1,
						Units:           map[int]*config.InterfaceUnit{0: {Number: 0}},
					},
					"ge-0/0/2": {
						Name:            "ge-0/0/2",
						RedundantParent: "reth0",
						Units:           map[int]*config.InterfaceUnit{0: {Number: 0}},
					},
					"ge-0-0-2": {Name: "ge-0-0-2"},
				},
			},
		}
		cfg.Chassis.Cluster = &config.ClusterConfig{
			ClusterID:        1,
			NodeID:           0,
			ControlInterface: "em0",
			RedundancyGroups: []*config.RedundancyGroup{
				{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
			},
		}
		cfg.Security.NAT.ProxyARP = []*config.ProxyARPEntry{
			{Interface: "reth0.0", Addresses: []string{"2001:db8::50/128"}}, // suppressed v6
			{Interface: "ge-0-0-2", Addresses: []string{"172.16.80.8/32"}},  // owned v4
		}

		cm := cluster.NewManager(0, 1)
		t.Cleanup(cm.Stop)
		cm.UpdateConfigFromBoot(cfg.Chassis.Cluster)

		existing := []netlink.Neigh{
			{LinkIndex: idx, IP: net.ParseIP("2001:db8::50"), Flags: unix.NTF_PROXY, Family: unix.AF_INET6},
			{LinkIndex: idx, IP: net.ParseIP("172.16.80.8").To4(), Flags: unix.NTF_PROXY, Family: unix.AF_INET},
		}
		rec := installProxySeams19324(t, map[string]int{linux: idx}, existing)

		d := &Daemon{cluster: cm}
		d.reconcileProxyARP(cfg)

		if !rec.hasDel(idx, unix.AF_INET6, "2001:db8::50") {
			t.Fatalf("suppressed v6 alias entry not deleted: dels=%+v", rec.snapshotDels())
		}
		if rec.hasDel(idx, unix.AF_INET, "172.16.80.8") || !rec.hasExisting(idx, unix.AF_INET, "172.16.80.8") {
			t.Fatalf("owned v4 alias entry wrongly deleted: dels=%+v", rec.snapshotDels())
		}
		if !rec.hasSysctl(linux, unix.AF_INET6, false) {
			t.Fatalf("suppressed v6 alias did not disable proxy_ndp=0: writes=%+v", rec.snapshotSysctlWrites())
		}
	})
}

// #19324: xpfd shutdown must withdraw kernel NTF_PROXY entries (both v6 and
// v4) and drive per-interface proxy_ndp / proxy_arp back to 0 (with sysctl
// disable strictly BEFORE NeighDel so IPv6 proxy-NDP is silenced immediately
// even if the 250ms budget expires mid-sweep) — across HA fail-closed stop,
// HA hitless-restart stop (which still resigns every RG to the peer),
// standalone stop, and even when d.proxyARPEnabled was empty — without
// touching unrelated non-xpf interfaces, and strictly BEFORE cluster-resign in
// HA mode.
//
// Fail-on-revert: on pre-fix code, runShutdownSequence calls only
// d.stopProxyARPResponders() (IPv4 userspace AF_PACKET responder); no
// NeighDel and no proxy_ndp=0 write occur.
func TestShutdownWithdrawsKernelProxyARPAndNDP19324(t *testing.T) {
	const (
		rethIdx      = 42
		unrelatedIdx = 99
		rethLinux    = "ge-0-0-2.80"
		standaloneIf = "ge-0-0-1"
		unrelatedIf  = "eth9"
	)

	haConfigBody := func(hitless bool) string {
		hitlessLine := ""
		if hitless {
			hitlessLine = "hitless-restart;"
		}
		return `
chassis {
    cluster {
        cluster-id 1;
        control-interface em0;
        peer-address 10.99.0.2;
        node 0;
        authentication-key "cyaLE6jUXcHqZBB6xSJP7CVc5S9dHRBAtF5vTBqFEss=";
        ` + hitlessLine + `
        redundancy-group 0 {
            node 0 priority 200;
            node 1 priority 100;
        }
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
interfaces {
    ge-0/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    ge-7/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    reth0 {
        vlan-tagging;
        redundant-ether-options {
            redundancy-group 1;
        }
        unit 80 {
            vlan-id 80;
            family inet {
                address 172.16.80.1/24;
            }
            family inet6 {
                address 2001:db8::1/64;
            }
        }
    }
}
security {
    nat {
        proxy-arp {
            interface reth0.80 {
                address {
                    2001:db8::50/128;
                    172.16.80.7/32;
                }
            }
        }
    }
}
`
	}

	standaloneConfigBody := `
interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 172.16.80.1/24;
            }
            family inet6 {
                address 2001:db8::1/64;
            }
        }
    }
}
security {
    nat {
        proxy-arp {
            interface ge-0/0/1.0 {
                address {
                    2001:db8::50/128;
                    172.16.80.7/32;
                }
            }
        }
    }
}
`

	cases := []struct {
		name           string
		configBody     string
		ha             bool
		seedRemembered bool
		linuxName      string
	}{
		{
			name:           "HA fail-closed stop",
			configBody:     haConfigBody(false),
			ha:             true,
			seedRemembered: true,
			linuxName:      rethLinux,
		},
		{
			name:           "HA hitless-restart stop",
			configBody:     haConfigBody(true),
			ha:             true,
			seedRemembered: true,
			linuxName:      rethLinux,
		},
		{
			name:           "HA stop with empty remembered state",
			configBody:     haConfigBody(false),
			ha:             true,
			seedRemembered: false,
			linuxName:      rethLinux,
		},
		{
			name:           "standalone stop",
			configBody:     standaloneConfigBody,
			ha:             false,
			seedRemembered: true,
			linuxName:      standaloneIf,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seamTransitClose9686(t)
			store := commitShutdownFixture9686(t, tc.configBody)

			existing := []netlink.Neigh{
				{
					LinkIndex: rethIdx,
					IP:        net.ParseIP("2001:db8::50"),
					Flags:     unix.NTF_PROXY,
					Family:    unix.AF_INET6,
				},
				{
					LinkIndex: rethIdx,
					IP:        net.ParseIP("172.16.80.7").To4(),
					Flags:     unix.NTF_PROXY,
					Family:    unix.AF_INET,
				},
				{
					LinkIndex: unrelatedIdx,
					IP:        net.ParseIP("2001:db8:99::1"),
					Flags:     unix.NTF_PROXY,
					Family:    unix.AF_INET6,
				},
			}
			rec := installProxySeams19324(t, map[string]int{
				tc.linuxName: rethIdx,
				unrelatedIf:  unrelatedIdx,
			}, existing)

			var (
				orderMu   sync.Mutex
				stepOrder []string
			)
			daemonCtx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			d := &Daemon{
				store:     store,
				applySem:  semaphore.NewWeighted(1),
				daemonCtx: daemonCtx,
				shutdownStepObserver: func(step string, _ bool) {
					orderMu.Lock()
					stepOrder = append(stepOrder, step)
					orderMu.Unlock()
				},
			}
			if tc.seedRemembered {
				d.proxyARPEnabled = map[string]map[int]struct{}{
					tc.linuxName: {unix.AF_INET: {}, unix.AF_INET6: {}},
				}
			}
			if tc.ha {
				cm := cluster.NewManager(0, 1)
				t.Cleanup(cm.Stop)
				cm.UpdateConfig(store.ActiveConfig().Chassis.Cluster)
				alivePeer18540(cm)
				d.cluster = cm
			}
			dp := &budgetTestDP19108{ha: &budgetTestHA19108{}}
			d.setDataplane(dp)
			d.dataplaneArmed.Store(true)

			runShutdownFor6787(t, d)

			if !rec.hasDel(rethIdx, unix.AF_INET6, "2001:db8::50") {
				t.Fatalf("#19324 (%s): shutdown did not NeighDel IPv6 NTF_PROXY 2001:db8::50 on %s; dels=%+v",
					tc.name, tc.linuxName, rec.snapshotDels())
			}
			if !rec.hasDel(rethIdx, unix.AF_INET, "172.16.80.7") {
				t.Fatalf("#19324 (%s): shutdown did not NeighDel IPv4 NTF_PROXY 172.16.80.7 on %s; dels=%+v",
					tc.name, tc.linuxName, rec.snapshotDels())
			}
			if rec.existingCountFor(rethIdx) != 0 {
				t.Fatalf("#19324 (%s): entries still present in fake kernel after shutdown", tc.name)
			}
			if !rec.hasSysctl(tc.linuxName, unix.AF_INET6, false) {
				t.Fatalf("#19324 (%s): shutdown did not write proxy_ndp=0 on %s; writes=%+v",
					tc.name, tc.linuxName, rec.snapshotSysctlWrites())
			}
			if !rec.hasSysctl(tc.linuxName, unix.AF_INET, false) {
				t.Fatalf("#19324 (%s): shutdown did not write proxy_arp=0 on %s; writes=%+v",
					tc.name, tc.linuxName, rec.snapshotSysctlWrites())
			}

			// Verify proxy_ndp=0 sysctl disable occurred strictly BEFORE the
			// first NeighDel so IPv6 proxy-NDP is silenced immediately even if
			// the 250ms Tier-2 budget expires mid-sweep.
			events := rec.snapshotEvents()
			wantSysctlEv := fmt.Sprintf("sysctl:disable:%s:%d", tc.linuxName, unix.AF_INET6)
			sysctlIdx, firstDelIdx := -1, -1
			for i, ev := range events {
				if sysctlIdx < 0 && ev == wantSysctlEv {
					sysctlIdx = i
				}
				if firstDelIdx < 0 && len(ev) >= 4 && ev[:4] == "del:" {
					firstDelIdx = i
				}
			}
			if sysctlIdx < 0 || firstDelIdx < 0 || sysctlIdx >= firstDelIdx {
				t.Fatalf("#19324 (%s): proxy_ndp=0 (%d) must precede first NeighDel (%d); events=%v",
					tc.name, sysctlIdx, firstDelIdx, events)
			}

			// Negative control: unrelated non-xpf interface must stay untouched.
			if rec.listedCount(unrelatedIdx) != 0 || rec.delCountFor(unrelatedIdx) != 0 ||
				!rec.hasExisting(unrelatedIdx, unix.AF_INET6, "2001:db8:99::1") {
				t.Fatalf("#19324 (%s): shutdown touched unrelated non-xpf interface %s (listed=%d, dels=%+v)",
					tc.name, unrelatedIf, rec.listedCount(unrelatedIdx), rec.snapshotDels())
			}

			// In HA mode, kernel proxy-ARP/NDP withdrawal must run strictly
			// BEFORE cluster-resign so the node stops answering before the peer
			// takes ownership.
			if tc.ha {
				orderMu.Lock()
				order := append([]string(nil), stepOrder...)
				orderMu.Unlock()
				withdrawIdx, resignIdx := -1, -1
				for i, step := range order {
					switch step {
					case "proxy-arp-withdraw":
						withdrawIdx = i
					case "cluster-resign":
						resignIdx = i
					}
				}
				if withdrawIdx < 0 {
					t.Fatalf("#19324 (%s): shutdown never ran proxy-arp-withdraw step; order=%v",
						tc.name, order)
				}
				if resignIdx < 0 || withdrawIdx >= resignIdx {
					t.Fatalf("#19324 (%s): proxy-arp-withdraw (idx %d) must precede cluster-resign "+
						"(idx %d); order=%v", tc.name, withdrawIdx, resignIdx, order)
				}
			}

			// Post-shutdown latch (non-vacuous: rec.existing is now EMPTY for
			// rethIdx, so an unlatched reconcileProxyARP WOULD call NeighSet
			// and re-insert entries into rec.existing).
			setsBefore := rec.setCount()
			d.reconcileProxyARP(store.ActiveConfig())
			if rec.setCount() != setsBefore || rec.existingCountFor(rethIdx) != 0 {
				t.Fatalf("#19324 (%s): late reconcileProxyARP after shutdown re-installed NTF_PROXY entries: %+v",
					tc.name, rec.snapshotSets())
			}
			if rec.hasSysctl(tc.linuxName, unix.AF_INET6, true) {
				t.Fatalf("#19324 (%s): late reconcileProxyARP after shutdown re-enabled proxy_ndp=1: %+v",
					tc.name, rec.snapshotSysctlWrites())
			}
		})
	}
}

// #19324: concurrency and TOCTOU race tests under -race for:
//  1. In-flight reconcileProxyARPWithCommitGARP racing runShutdownSequence
//     (verifying proxyARPOpMu + proxyARPShuttingDown prevent post-withdrawal
//     NTF_PROXY re-installs and GARP emissions);
//  2. Concurrent syncProxyARPResponders vs stopProxyARPResponders (verifying
//     the latch under arpResponders.mu prevents a respawned responder after
//     Tier-0 stop).
func TestConcurrentReconcileAndShutdownRace19324(t *testing.T) {
	t.Run("in-flight reconcile racing shutdown", func(t *testing.T) {
		const (
			idx   = 42
			linux = "ge-0-0-1"
		)
		seamTransitClose9686(t)
		store := commitShutdownFixture9686(t, `
interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 172.16.80.1/24;
            }
            family inet6 {
                address 2001:db8::1/64;
            }
        }
    }
}
security {
    nat {
        proxy-arp {
            interface ge-0/0/1.0 {
                address {
                    2001:db8::50/128;
                    172.16.80.7/32;
                }
            }
        }
    }
}
`)

		inFlightEntered := make(chan struct{})
		releaseReconcile := make(chan struct{})
		var enteredOnce sync.Once

		rec := installProxySeamsWithOpts19324(t, map[string]int{linux: idx}, nil, proxySeamsOpts19324{
			onList: func(linkIndex, family int) {
				if linkIndex == idx && family == unix.AF_INET {
					enteredOnce.Do(func() {
						close(inFlightEntered)
						<-releaseReconcile
					})
				}
			},
		})

		daemonCtx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		d := &Daemon{
			store:     store,
			applySem:  semaphore.NewWeighted(1),
			daemonCtx: daemonCtx,
		}
		d.setDataplane(&budgetTestDP19108{ha: &budgetTestHA19108{}})
		d.dataplaneArmed.Store(true)

		// Start reconcileProxyARPWithCommitGARP so it is mid-flight inside
		// proxyARPOpMu / proxyARPApplyFn when shutdown begins.
		reconcileDone := make(chan struct{})
		go func() {
			defer close(reconcileDone)
			d.reconcileProxyARPWithCommitGARP(store.ActiveConfig(), true)
		}()
		<-inFlightEntered

		// Start shutdown concurrently; release the in-flight reconcile once
		// Tier-0 has latched proxyARPShuttingDown.
		shutdownDone := make(chan struct{})
		go func() {
			defer close(shutdownDone)
			runShutdownFor6787(t, d)
		}()
		for !d.proxyARPShuttingDown.Load() {
			// Spin-yield until Tier-0 latches proxyARPShuttingDown.
		}
		close(releaseReconcile)

		<-reconcileDone
		<-shutdownDone

		if rec.existingCountFor(idx) != 0 {
			t.Fatalf("#19324: in-flight reconcile left %d NTF_PROXY entries after shutdown completed",
				rec.existingCountFor(idx))
		}
		if rec.garpCount() != 0 {
			t.Fatalf("#19324: in-flight reconcile emitted %d GARP(s) after shutdown latched", rec.garpCount())
		}
		if !rec.hasSysctl(linux, unix.AF_INET6, false) {
			t.Fatalf("#19324: shutdown did not write proxy_ndp=0 after concurrent reconcile: writes=%+v",
				rec.snapshotSysctlWrites())
		}
	})

	t.Run("syncProxyARPResponders racing stopProxyARPResponders", func(t *testing.T) {
		var openCount atomic.Int32
		prevOpen := openARPReceiverFn
		openARPReceiverFn = func(_ string) (*linuxsock.PpollRecv, int, net.HardwareAddr, error) {
			openCount.Add(1)
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
			if err != nil {
				return nil, 0, nil, err
			}
			_ = unix.Close(fds[1])
			wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
			if err != nil {
				_ = unix.Close(fds[0])
				return nil, 0, nil, err
			}
			return linuxsock.NewPpollRecvForTest(fds[0], wakeFD), 42,
				net.HardwareAddr{0x02, 0xbf, 0x72, 0x16, 0x01, 0x00}, nil
		}
		t.Cleanup(func() { openARPReceiverFn = prevOpen })

		prevIfByName := proxyARPInterfaceByName
		proxyARPInterfaceByName = func(name string) (*net.Interface, error) {
			return &net.Interface{
				Index:        42,
				Name:         name,
				HardwareAddr: net.HardwareAddr{0x02, 0xbf, 0x72, 0x16, 0x01, 0x00},
			}, nil
		}
		t.Cleanup(func() { proxyARPInterfaceByName = prevIfByName })

		cfg := haProxyARPCfg19324()
		want := map[string][]string{"ge-0-0-2.80": {"reth0.80"}}

		for iter := 0; iter < 16; iter++ {
			d := &Daemon{arpResponders: newProxyARPResponders()}
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				d.syncProxyARPResponders(cfg, want)
			}()
			go func() {
				defer wg.Done()
				<-start
				d.stopProxyARPResponders()
			}()
			close(start)
			wg.Wait()

			d.arpResponders.mu.Lock()
			leaked := len(d.arpResponders.running)
			d.arpResponders.mu.Unlock()
			if leaked != 0 {
				t.Fatalf("#19324 iter %d: syncProxyARPResponders respawned %d responder(s) after stopProxyARPResponders",
					iter, leaked)
			}
		}
	})
}

// #19324: ENODEV error tolerance during NeighDel/sysctl disable, cfg == nil
// shutdown withdrawal with remembered state, and nil ProxyARPEntry safety.
func TestShutdownWithdrawENODEVToleranceAndNilCfg19324(t *testing.T) {
	t.Run("ENODEV on first iface does not abort withdrawal of second iface", func(t *testing.T) {
		const (
			goneIdx   = 41
			liveIdx   = 42
			goneLinux = "ge-0-0-1.80"
			liveLinux = "ge-0-0-2.80"
		)
		existing := []netlink.Neigh{
			{LinkIndex: goneIdx, IP: net.ParseIP("2001:db8:1::50"), Flags: unix.NTF_PROXY, Family: unix.AF_INET6},
			{LinkIndex: liveIdx, IP: net.ParseIP("2001:db8:2::50"), Flags: unix.NTF_PROXY, Family: unix.AF_INET6},
		}
		rec := installProxySeamsWithOpts19324(t, map[string]int{
			goneLinux: goneIdx,
			liveLinux: liveIdx,
		}, existing, proxySeamsOpts19324{
			delErrFn: func(n *netlink.Neigh) error {
				if n.LinkIndex == goneIdx {
					return unix.ENODEV
				}
				return nil
			},
			sysctlErrFn: func(iface string, _ int, _ bool) error {
				if iface == goneLinux {
					return unix.ENODEV
				}
				return nil
			},
		})

		d := &Daemon{
			proxyARPEnabled: map[string]map[int]struct{}{
				goneLinux: {unix.AF_INET6: {}},
				liveLinux: {unix.AF_INET6: {}},
			},
		}
		d.withdrawKernelProxyARPOnShutdown(nil)

		if !rec.hasSysctl(liveLinux, unix.AF_INET6, false) {
			t.Fatalf("#19324: ENODEV on %s aborted sysctl disable on %s; writes=%+v",
				goneLinux, liveLinux, rec.snapshotSysctlWrites())
		}
		if !rec.hasDel(liveIdx, unix.AF_INET6, "2001:db8:2::50") || rec.existingCountFor(liveIdx) != 0 {
			t.Fatalf("#19324: ENODEV on %s aborted NeighDel on %s; dels=%+v",
				goneLinux, liveLinux, rec.snapshotDels())
		}
		d.proxyARPEnabledMu.Lock()
		rem := len(d.proxyARPEnabled)
		d.proxyARPEnabledMu.Unlock()
		if rem != 0 {
			t.Fatalf("#19324: proxyARPEnabled not cleared after ENODEV shutdown withdrawal: %d", rem)
		}
	})

	t.Run("cfg nil withdraws remembered interfaces and preserves unrelated", func(t *testing.T) {
		const (
			memIdx       = 42
			unrelatedIdx = 99
			memLinux     = "ge-0-0-2.80"
			unrelatedIf  = "eth9"
		)
		existing := []netlink.Neigh{
			{LinkIndex: memIdx, IP: net.ParseIP("2001:db8::50"), Flags: unix.NTF_PROXY, Family: unix.AF_INET6},
			{LinkIndex: unrelatedIdx, IP: net.ParseIP("2001:db8:99::1"), Flags: unix.NTF_PROXY, Family: unix.AF_INET6},
		}
		rec := installProxySeams19324(t, map[string]int{
			memLinux:    memIdx,
			unrelatedIf: unrelatedIdx,
		}, existing)

		d := &Daemon{
			proxyARPEnabled: map[string]map[int]struct{}{
				memLinux: {unix.AF_INET6: {}},
			},
		}
		if !d.hasKernelProxyARPToWithdraw(nil) {
			t.Fatal("hasKernelProxyARPToWithdraw(nil) = false with populated proxyARPEnabled")
		}
		d.withdrawKernelProxyARPOnShutdown(nil)

		if !rec.hasSysctl(memLinux, unix.AF_INET6, false) {
			t.Fatalf("#19324: cfg==nil shutdown did not disable proxy_ndp on %s", memLinux)
		}
		if !rec.hasDel(memIdx, unix.AF_INET6, "2001:db8::50") || rec.existingCountFor(memIdx) != 0 {
			t.Fatalf("#19324: cfg==nil shutdown did not NeighDel %s", memLinux)
		}
		if rec.listedCount(unrelatedIdx) != 0 || !rec.hasExisting(unrelatedIdx, unix.AF_INET6, "2001:db8:99::1") {
			t.Fatalf("#19324: cfg==nil shutdown touched unrelated interface %s", unrelatedIf)
		}
	})

	t.Run("nil entry in ProxyARP slice does not panic", func(t *testing.T) {
		const (
			rethIdx   = 42
			rethLinux = "ge-0-0-2.80"
		)
		cfg := haProxyARPCfg19324()
		cfg.Security.NAT.ProxyARP = append([]*config.ProxyARPEntry{nil}, cfg.Security.NAT.ProxyARP...)

		cm := cluster.NewManager(0, 1)
		t.Cleanup(cm.Stop)
		cm.UpdateConfigFromBoot(cfg.Chassis.Cluster)

		existing := []netlink.Neigh{
			{LinkIndex: rethIdx, IP: net.ParseIP("2001:db8::50"), Flags: unix.NTF_PROXY, Family: unix.AF_INET6},
		}
		rec := installProxySeams19324(t, map[string]int{rethLinux: rethIdx}, existing)

		d := &Daemon{cluster: cm}
		d.reconcileProxyARP(cfg)
		if !rec.hasDel(rethIdx, unix.AF_INET6, "2001:db8::50") {
			t.Fatalf("reconcileProxyARP with nil entry skipped valid entry: dels=%+v", rec.snapshotDels())
		}

		// Re-seed existing and verify shutdown withdrawal also tolerates nil entry.
		rec.mu.Lock()
		k, _ := canonicalNeighKey19324(existing[0])
		rec.existing[k] = existing[0]
		rec.mu.Unlock()
		d.withdrawKernelProxyARPOnShutdown(cfg)
		if rec.existingCountFor(rethIdx) != 0 {
			t.Fatalf("withdrawKernelProxyARPOnShutdown with nil entry did not sweep valid entry")
		}
	})
}
