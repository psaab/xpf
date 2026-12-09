package daemon

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/vishvananda/netlink"
)

// #19232 FAIL-ON-REVERT: under a NUD_FAILED flood (e.g. a /64 scan),
// cleanFailedNeighborsOnIfindexes must still delete EVERY NUD_FAILED entry to
// reclaim kernel neighbor table slots, ALWAYS reprobe priority gateways first,
// strictly cap non-priority reprobes per 5s pass, and honor the per-key
// cooldown so dead scan hosts do not amplify probe churn every 5 seconds.
func TestCleanFailedNeighborsOnIfindexesBoundsFloodAndPrioritizesGateways19232(t *testing.T) {
	const ifindex = 7
	gw4 := net.ParseIP("192.0.2.1").To4()
	gw6 := net.ParseIP("2001:db8::1")

	v4Neighs := []netlink.Neigh{{LinkIndex: ifindex, IP: gw4, State: netlink.NUD_FAILED}}
	for i := 10; i < 134; i++ {
		v4Neighs = append(v4Neighs, netlink.Neigh{
			LinkIndex: ifindex,
			IP:        net.IPv4(192, 0, 2, byte(i)).To4(),
			State:     netlink.NUD_FAILED,
		})
	}
	v6Neighs := []netlink.Neigh{{LinkIndex: ifindex, IP: gw6, State: netlink.NUD_FAILED}}
	for i := 10; i < 134; i++ {
		v6Neighs = append(v6Neighs, netlink.Neigh{
			LinkIndex: ifindex,
			IP:        net.ParseIP(fmt.Sprintf("2001:db8::%x", i)),
			State:     netlink.NUD_FAILED,
		})
	}
	totalFailed := len(v4Neighs) + len(v6Neighs)

	priorityKeys := map[failedNeighborCleanupKey]struct{}{
		{ifindex: ifindex, ip: gw4.String()}: {},
		{ifindex: ifindex, ip: gw6.String()}: {},
	}
	guards := &neighborPeriodicGuards{}
	now := time.Unix(1_700_000_000, 0)

	runPass := func(at time.Time) (int, int, map[string]int) {
		deleted := 0
		probed := make(map[string]int)
		ops := failedNeighborCleanupOps{
			listNeigh: func(idx, family int) ([]netlink.Neigh, error) {
				if idx != ifindex {
					return nil, nil
				}
				if family == netlink.FAMILY_V4 {
					return v4Neighs, nil
				}
				return v6Neighs, nil
			},
			linkByIndex: func(idx int) (netlink.Link, error) {
				return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: idx, Name: "ge-0-0-1"}}, nil
			},
			deleteNeigh: func(*netlink.Neigh) error {
				deleted++
				return nil
			},
			probe: func(ip net.IP, _ string) {
				probed[ip.String()]++
			},
			maxReprobes:  defaultFailedNeighborReprobeCap,
			priorityKeys: priorityKeys,
			shouldReprobeNonPriority: func(k failedNeighborCleanupKey) bool {
				return guards.allowFailedReprobe(k, at)
			},
		}
		cleaned := cleanFailedNeighborsOnIfindexes(map[int]struct{}{ifindex: {}}, ops)
		return cleaned, deleted, probed
	}

	cleaned1, deleted1, probed1 := runPass(now)
	if cleaned1 != totalFailed || deleted1 != totalFailed {
		t.Fatalf("pass 1: cleaned=%d deleted=%d, want all %d NUD_FAILED rows deleted", cleaned1, deleted1, totalFailed)
	}
	if probed1[gw4.String()] != 1 || probed1[gw6.String()] != 1 {
		t.Fatalf("pass 1: priority gateways must both be reprobed; got gw4=%d gw6=%d",
			probed1[gw4.String()], probed1[gw6.String()])
	}
	wantPass1 := len(priorityKeys) + defaultFailedNeighborReprobeCap
	if len(probed1) != wantPass1 {
		t.Fatalf("pass 1: reprobed %d hosts, want %d (2 priority + %d cap)",
			len(probed1), wantPass1, defaultFailedNeighborReprobeCap)
	}

	// Pass 2 (+5s): priority gateways still reprobe; previously reprobed
	// non-priority scan targets are suppressed by the 60s cooldown.
	_, _, probed2 := runPass(now.Add(5 * time.Second))
	if probed2[gw4.String()] != 1 || probed2[gw6.String()] != 1 {
		t.Fatalf("pass 2: priority gateways must still be reprobed; got gw4=%d gw6=%d",
			probed2[gw4.String()], probed2[gw6.String()])
	}
	for ip := range probed1 {
		if ip == gw4.String() || ip == gw6.String() {
			continue
		}
		if probed2[ip] != 0 {
			t.Fatalf("pass 2 (+5s): non-priority dead host %s was reprobed again inside cooldown", ip)
		}
	}

	// Single non-priority host cooldown expiry test: allowed at t0, suppressed
	// at t0+5s, allowed again at t0+61s.
	g2 := &neighborPeriodicGuards{}
	k := failedNeighborCleanupKey{ifindex: ifindex, ip: "192.0.2.200"}
	if !g2.allowFailedReprobe(k, now) {
		t.Fatal("first reprobe must be allowed")
	}
	if g2.allowFailedReprobe(k, now.Add(5*time.Second)) {
		t.Fatal("reprobe inside 60s cooldown must be suppressed")
	}
	if !g2.allowFailedReprobe(k, now.Add(failedNeighborReprobeCooldown+time.Second)) {
		t.Fatal("reprobe after 60s cooldown must be allowed again")
	}
}

func neighGCThreshFakeFS(v4t1, v4t2, v4t3, v6t1, v6t2, v6t3 int) *fakeHostFS {
	f := newFakeHostFS()
	f.files[sysctlNeighV4Dir+"/default/gc_thresh1"] = []byte(strconv.Itoa(v4t1) + "\n")
	f.files[sysctlNeighV4Dir+"/default/gc_thresh2"] = []byte(strconv.Itoa(v4t2) + "\n")
	f.files[sysctlNeighV4Dir+"/default/gc_thresh3"] = []byte(strconv.Itoa(v4t3) + "\n")
	f.files[sysctlNeighV6Dir+"/default/gc_thresh1"] = []byte(strconv.Itoa(v6t1) + "\n")
	f.files[sysctlNeighV6Dir+"/default/gc_thresh2"] = []byte(strconv.Itoa(v6t2) + "\n")
	f.files[sysctlNeighV6Dir+"/default/gc_thresh3"] = []byte(strconv.Itoa(v6t3) + "\n")
	return f
}

// #19232 FAIL-ON-REVERT: applyNeighGCThresholds raises Linux default 128/512/1024
// to 1024/4096/8192 in safe 3->2->1 order, never lowers higher operator values,
// restores in safe 1->2->3 order on disable/shutdown, and retains #5114 debt on
// write failure.
func TestApplyAndRestoreNeighGCThresholds19232(t *testing.T) {
	f := neighGCThreshFakeFS(128, 512, 1024, 128, 512, 1024)
	cap := newPriorHostTunables()

	applyNeighGCThresholds(f, cap)
	wantApplyOrder := []string{
		sysctlNeighV4Dir + "/default/gc_thresh3",
		sysctlNeighV4Dir + "/default/gc_thresh2",
		sysctlNeighV4Dir + "/default/gc_thresh1",
		sysctlNeighV6Dir + "/default/gc_thresh3",
		sysctlNeighV6Dir + "/default/gc_thresh2",
		sysctlNeighV6Dir + "/default/gc_thresh1",
	}
	if !reflect.DeepEqual(f.writeOrder, wantApplyOrder) {
		t.Fatalf("apply write order = %v, want %v", f.writeOrder, wantApplyOrder)
	}
	if f.writes[sysctlNeighV4Dir+"/default/gc_thresh1"] != "1024" ||
		f.writes[sysctlNeighV4Dir+"/default/gc_thresh2"] != "4096" ||
		f.writes[sysctlNeighV4Dir+"/default/gc_thresh3"] != "8192" ||
		f.writes[sysctlNeighV6Dir+"/default/gc_thresh1"] != "1024" ||
		f.writes[sysctlNeighV6Dir+"/default/gc_thresh2"] != "4096" ||
		f.writes[sysctlNeighV6Dir+"/default/gc_thresh3"] != "8192" {
		t.Fatalf("unexpected applied gc_thresh writes: %v", f.writes)
	}

	// Second apply is idempotent and preserves first-captured prior values.
	f.writes = map[string]string{}
	f.writeOrder = nil
	applyNeighGCThresholds(f, cap)
	if len(f.writes) != 0 {
		t.Fatalf("idempotent apply wrote %v", f.writes)
	}
	if cap.neighGCThresh[sysctlNeighV6Dir+"/default/gc_thresh3"] != "1024" {
		t.Fatalf("prior capture overwritten: got %q", cap.neighGCThresh[sysctlNeighV6Dir+"/default/gc_thresh3"])
	}

	// Restore runs in ascending order (1 -> 2 -> 3) per family.
	f.writes = map[string]string{}
	f.writeOrder = nil
	retained := restoreNeighGCThresholds(cap, f)
	if len(retained) != 0 {
		t.Fatalf("unexpected restore debt: %v", retained)
	}
	wantRestoreOrder := []string{
		sysctlNeighV6Dir + "/default/gc_thresh1",
		sysctlNeighV6Dir + "/default/gc_thresh2",
		sysctlNeighV6Dir + "/default/gc_thresh3",
		sysctlNeighV4Dir + "/default/gc_thresh1",
		sysctlNeighV4Dir + "/default/gc_thresh2",
		sysctlNeighV4Dir + "/default/gc_thresh3",
	}
	if !reflect.DeepEqual(f.writeOrder, wantRestoreOrder) {
		t.Fatalf("restore write order = %v, want %v", f.writeOrder, wantRestoreOrder)
	}
	if strings.TrimSpace(string(f.files[sysctlNeighV6Dir+"/default/gc_thresh3"])) != "1024" {
		t.Fatalf("v6 gc_thresh3 not restored to 1024, got %q", string(f.files[sysctlNeighV6Dir+"/default/gc_thresh3"]))
	}

	// Raise-only invariant: operator-higher thresholds (2048/8192/16384) must NEVER be lowered.
	fHigh := neighGCThreshFakeFS(2048, 8192, 16384, 2048, 8192, 16384)
	capHigh := newPriorHostTunables()
	applyNeighGCThresholds(fHigh, capHigh)
	if len(fHigh.writes) != 0 || len(capHigh.neighGCThresh) != 0 {
		t.Fatalf("raise-only violated: wrote=%v captured=%v", fHigh.writes, capHigh.neighGCThresh)
	}

	// Daemon runtime-disable wiring + #5114 retry debt retention.
	d := &Daemon{}
	fStep := neighGCThreshFakeFS(128, 512, 1024, 128, 512, 1024)
	execer := &fakeRSSExecutor{}
	d.applyStep0TunablesWith(true, false, "", 0, false, false, 0, 0, nil, fStep, execer)
	if fStep.writes[sysctlNeighV6Dir+"/default/gc_thresh3"] != "8192" {
		t.Fatalf("step0 apply did not raise v6 gc_thresh3: %v", fStep.writes)
	}
	v6t3 := sysctlNeighV6Dir + "/default/gc_thresh3"
	fStep.writes = map[string]string{}
	fStep.writeErrs[v6t3] = errWriteDenied
	d.applyStep0TunablesWith(false, false, "", 0, false, false, 0, 0, nil, fStep, execer)
	if got := d.priorTunables.neighGCThresh[v6t3]; got != "1024" {
		t.Fatalf("#5114: failed gc_thresh restore must retain capture, got %q", got)
	}
	delete(fStep.writeErrs, v6t3)
	d.applyStep0TunablesWith(false, false, "", 0, false, false, 0, 0, nil, fStep, execer)
	if len(d.priorTunables.neighGCThresh) != 0 {
		t.Fatalf("retry restore did not clear neighGCThresh debt: %v", d.priorTunables.neighGCThresh)
	}
}

// #19232: pin etc/sysctl.d/99-xpf-neighbor.conf so gc_thresh{1,2,3} persist
// across reboots in safe descending order alongside retrans_time_ms=250.
func TestSysctlDropin99XpfNeighborGCThresholds19232(t *testing.T) {
	path := filepath.Join("..", "..", "etc", "sysctl.d", "99-xpf-neighbor.conf")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	got := map[string]string{}
	order := map[string]int{}
	idx := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("malformed sysctl line %q", line)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		got[k] = v
		order[k] = idx
		idx++
	}
	want := map[string]string{
		"net.ipv4.neigh.default.retrans_time_ms": "250",
		"net.ipv6.neigh.default.retrans_time_ms": "250",
		"net.ipv4.neigh.default.gc_thresh3":      "8192",
		"net.ipv4.neigh.default.gc_thresh2":      "4096",
		"net.ipv4.neigh.default.gc_thresh1":      "1024",
		"net.ipv6.neigh.default.gc_thresh3":      "8192",
		"net.ipv6.neigh.default.gc_thresh2":      "4096",
		"net.ipv6.neigh.default.gc_thresh1":      "1024",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %s = %q, want %q", path, k, got[k], w)
		}
	}
	for _, fam := range []string{"ipv4", "ipv6"} {
		k3 := "net." + fam + ".neigh.default.gc_thresh3"
		k2 := "net." + fam + ".neigh.default.gc_thresh2"
		k1 := "net." + fam + ".neigh.default.gc_thresh1"
		if !(order[k3] < order[k2] && order[k2] < order[k1]) {
			t.Errorf("%s: %s gc_thresh must be written 3->2->1, got indices %d,%d,%d",
				path, fam, order[k3], order[k2], order[k1])
		}
	}
}

func makeSplitRGConfig19232() *config.Config {
	return &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				RedundancyGroups: []*config.RedundancyGroup{
					{ID: 1},
					{ID: 2},
				},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name:            "ge-0/0/1",
					RedundantParent: "reth0",
				},
				"ge-0/0/2": {
					Name:            "ge-0/0/2",
					RedundantParent: "reth1",
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						0: {Addresses: []string{"172.30.1.2/24"}},
					},
				},
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					VlanTagging:     true,
					Units: map[int]*config.InterfaceUnit{
						// Intentionally vlan-id (80) != unitNum (5) to pin ResolveKernelIfName!
						5: {VlanID: 80, Addresses: []string{"10.1.0.2/24", "2001:db8:1::2/64"}},
					},
				},
				"reth1": {
					Name:            "reth1",
					RedundancyGroup: 2,
					Units: map[int]*config.InterfaceUnit{
						0: {Addresses: []string{"10.2.0.2/24", "2001:db8:2::2/64"}},
					},
				},
			},
		},
		RoutingOptions: config.RoutingOptionsConfig{
			StaticRoutes: []*config.StaticRoute{
				// Explicit primary RG1 unit with vlan-id != unitNum -> MUST resolve via ge-0-0-1.80.
				{
					Destination: "0.0.0.0/0",
					NextHops:    []config.NextHopEntry{{Address: "10.1.0.1", Interface: "reth0.5"}},
				},
				// Explicit standby RG2 unit -> MUST be skipped.
				{
					Destination: "198.51.100.0/24",
					NextHops:    []config.NextHopEntry{{Address: "10.2.0.1", Interface: "reth1.0"}},
				},
				// Unqualified standby RG2 prefix -> MUST be skipped without calling RouteGet.
				{
					Destination: "203.0.113.0/24",
					NextHops:    []config.NextHopEntry{{Address: "10.2.0.254"}},
				},
				// Unqualified routed IP whose RouteGet resolves onto a standby RETH link -> MUST be skipped.
				{
					Destination: "192.0.2.0/24",
					NextHops:    []config.NextHopEntry{{Address: "198.18.0.1"}},
				},
			},
			Inet6StaticRoutes: []*config.StaticRoute{
				// Explicit link-local gateway on standby RG2 -> MUST be skipped!
				{
					Destination: "::/0",
					NextHops:    []config.NextHopEntry{{Address: "fe80::1", Interface: "reth1.0"}},
				},
				// Explicit link-local gateway on primary RG1 VLAN unit -> MUST resolve via ge-0-0-1.80!
				{
					Destination: "2606:4700::/32",
					NextHops:    []config.NextHopEntry{{Address: "fe80::2", Interface: "reth0.5"}},
				},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{
				Name:         "vrf-blue",
				InstanceType: "virtual-router",
				Interfaces:   []string{"ge-0/0/3.0", "reth1.0"},
				StaticRoutes: []*config.StaticRoute{
					// Unqualified VRF route on plain VRF iface -> resolved via ri.Interfaces, NEVER main RouteGet!
					{
						Destination: "0.0.0.0/0",
						NextHops:    []config.NextHopEntry{{Address: "172.30.1.1"}},
					},
					// Unqualified VRF route on standby RETH -> MUST be skipped!
					{
						Destination: "10.99.0.0/16",
						NextHops:    []config.NextHopEntry{{Address: "10.2.0.99"}},
					},
				},
			},
		},
	}
}

// #19232 / #18617 FAIL-ON-REVERT: collectCriticalGatewayTargetsWith must:
//   - gate every target on local HA RG primaryship (split-RG: RG1 primary probed,
//     RG2 standby skipped, including link-local IPv6 gateways and RouteGet hits),
//   - resolve VLAN units via cfg.ResolveKernelIfName (vlan-id != unitNum),
//   - resolve VRF routes strictly within ri.Interfaces without calling main-table RouteGet,
//   - cap targets & bound concurrency in refreshCriticalNeighborsWith.
func TestCollectCriticalGatewayTargetsHAGatingAndVRFSafety19232(t *testing.T) {
	cfg := makeSplitRGConfig19232()
	linksByName := map[string]netlink.Link{
		"ge-0-0-1.80": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-1.80"}},
		"ge-0-0-2":    &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ge-0-0-2"}},
		"ge-0-0-3":    &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 13, Name: "ge-0-0-3"}},
	}
	linksByIdx := map[int]netlink.Link{}
	for _, l := range linksByName {
		linksByIdx[l.Attrs().Index] = l
	}

	var routeGetCalls []string
	ops := criticalGatewayResolveOps{
		linkByName: func(name string) (netlink.Link, error) {
			if l, ok := linksByName[name]; ok {
				return l, nil
			}
			return nil, errors.New("not found: " + name)
		},
		linkByIndex: func(idx int) (netlink.Link, error) {
			if l, ok := linksByIdx[idx]; ok {
				return l, nil
			}
			return nil, fmt.Errorf("idx %d not found", idx)
		},
		routeGet: func(ip net.IP) ([]netlink.Route, error) {
			routeGetCalls = append(routeGetCalls, ip.String())
			if ip.String() == "198.18.0.1" {
				// Simulate a main-table route pointing out standby RETH ge-0-0-2!
				return []netlink.Route{{LinkIndex: 12}}, nil
			}
			return nil, errors.New("unexpected routeGet for " + ip.String())
		},
	}

	d := &Daemon{
		neighborWarmPlanInputs: neighborWarmPlanInputs{
			rgPrimary: func(rg int) bool { return rg == 1 },
			localAddrs: func(ifname string) []netip.Prefix {
				switch ifname {
				case "ge-0-0-1.80":
					return []netip.Prefix{
						netip.MustParsePrefix("10.1.0.2/24"),
						netip.MustParsePrefix("2001:db8:1::2/64"),
					}
				case "ge-0-0-3":
					return []netip.Prefix{netip.MustParsePrefix("172.30.1.2/24")}
				default:
					return nil
				}
			},
		},
	}

	targets := d.collectCriticalGatewayTargetsWith(cfg, ops)
	got := map[string]int{}
	for _, tgt := range targets {
		got[tgt.neighborIP.String()] = tgt.linkIndex
	}

	want := map[string]int{
		"10.1.0.1":   11, // RG1 primary via ge-0-0-1.80 (vlan-id=80 != unit=5)
		"fe80::2":    11, // RG1 primary link-local via ge-0-0-1.80
		"172.30.1.1": 13, // VRF-scoped plain interface ge-0-0-3
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collectCriticalGatewayTargetsWith = %v, want %v", got, want)
	}
	// Verify VRF route 172.30.1.1 and standby prefix 10.2.0.254 NEVER called main RouteGet!
	if !reflect.DeepEqual(routeGetCalls, []string{"198.18.0.1"}) {
		t.Fatalf("routeGetCalls = %v, want only [198.18.0.1] (VRF and standby prefixes must never hit main RouteGet)", routeGetCalls)
	}

	// Verify refreshCriticalNeighborsWith honors neighborProbeMaxTargetsCap and
	// invokes ops.probe strictly within bounded concurrency.
	d.neighborProbeMaxTargets = 2
	var probedMu sync.Mutex
	var probed []string
	var inFlight, maxInFlight atomic.Int32
	ops.probe = func(iface string, ip net.IP) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		probedMu.Lock()
		probed = append(probed, iface+":"+ip.String())
		probedMu.Unlock()
	}
	d.refreshCriticalNeighborsWith(cfg, ops)
	if len(probed) != 2 {
		t.Fatalf("refreshCriticalNeighborsWith probed %d targets (%v), want cap 2", len(probed), probed)
	}
	if maxInFlight.Load() > criticalNeighborRefreshConcurrency {
		t.Fatalf("maxInFlight = %d > %d", maxInFlight.Load(), criticalNeighborRefreshConcurrency)
	}
}

type snapshotMonitorDP19232 struct {
	warmNeighborTestDP
	entries []struct {
		ifindex int
		ip      net.IP
	}
}

func (s *snapshotMonitorDP19232) RegenerateNeighborSnapshot() {}
func (s *snapshotMonitorDP19232) LookupSnapshotNeighbor(int, net.IP) *userspace.NeighborSnapshot {
	return nil
}
func (s *snapshotMonitorDP19232) SnapshotHasIfindex(int) bool { return true }
func (s *snapshotMonitorDP19232) IsMonitoredIfindex(int) bool { return true }
func (s *snapshotMonitorDP19232) ForEachSnapshotNeighbor(fn func(int, net.IP)) {
	for _, e := range s.entries {
		fn(e.ifindex, e.ip)
	}
}

// #19232 FAIL-ON-REVERT: collectMonitoredNeighborsWith Source 2 must elevate
// configured primary gateways already in the snapshot from criticalityNormal
// to criticalityNextHop, include GC-evicted primary gateways absent from the
// snapshot, and never include standby-RG gateways.
func TestCollectMonitoredNeighborsSource2Elevation19232(t *testing.T) {
	cfg := makeSplitRGConfig19232()
	linksByName := map[string]netlink.Link{
		"ge-0-0-1.80": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, Name: "ge-0-0-1.80"}},
		"ge-0-0-2":    &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ge-0-0-2"}},
		"ge-0-0-3":    &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 13, Name: "ge-0-0-3"}},
	}
	ops := criticalGatewayResolveOps{
		linkByName: func(name string) (netlink.Link, error) {
			if l, ok := linksByName[name]; ok {
				return l, nil
			}
			return nil, errors.New("not found")
		},
		linkByIndex: func(idx int) (netlink.Link, error) {
			for _, l := range linksByName {
				if l.Attrs().Index == idx {
					return l, nil
				}
			}
			return nil, errors.New("not found")
		},
		routeGet: func(net.IP) ([]netlink.Route, error) { return nil, errors.New("no route") },
	}
	d := &Daemon{
		neighListFn: func(int, int) ([]netlink.Neigh, error) { return nil, nil },
		neighborWarmPlanInputs: neighborWarmPlanInputs{
			rgPrimary: func(rg int) bool { return rg == 1 },
			localAddrs: func(ifname string) []netip.Prefix {
				if ifname == "ge-0-0-1.80" {
					return []netip.Prefix{netip.MustParsePrefix("10.1.0.2/24")}
				}
				return nil
			},
		},
	}
	d.setDataplane(&snapshotMonitorDP19232{
		entries: []struct {
			ifindex int
			ip      net.IP
		}{
			{ifindex: 11, ip: net.ParseIP("10.1.0.50")}, // normal host
			{ifindex: 11, ip: net.ParseIP("10.1.0.1")},  // configured GW already in snapshot -> elevated!
		},
	})

	targets := d.collectMonitoredNeighborsWith(cfg, ops)
	critByIP := map[string]int{}
	for _, tgt := range targets {
		critByIP[tgt.ip.String()] = tgt.criticality
	}
	if critByIP["10.1.0.1"] != criticalityNextHop {
		t.Fatalf("snapshot gateway 10.1.0.1 criticality = %d, want criticalityNextHop (%d)",
			critByIP["10.1.0.1"], criticalityNextHop)
	}
	if critByIP["fe80::2"] != criticalityNextHop {
		t.Fatalf("GC-evicted gateway fe80::2 criticality = %d, want criticalityNextHop (%d)",
			critByIP["fe80::2"], criticalityNextHop)
	}
	if critByIP["10.1.0.50"] != criticalityNormal {
		t.Fatalf("normal snapshot host 10.1.0.50 criticality = %d, want criticalityNormal (%d)",
			critByIP["10.1.0.50"], criticalityNormal)
	}
	if _, leaked := critByIP["10.2.0.1"]; leaked {
		t.Fatalf("standby RG2 gateway 10.2.0.1 must not appear in monitored targets")
	}
	if _, leaked := critByIP["fe80::1"]; leaked {
		t.Fatalf("standby RG2 link-local gateway fe80::1 must not appear in monitored targets")
	}
	// Deterministic priority ordering: criticalityNextHop targets precede criticalityNormal.
	if targets[len(targets)-1].ip.String() != "10.1.0.50" {
		t.Fatalf("normal host 10.1.0.50 must sort after criticalityNextHop gateways, got order %+v", targets)
	}
}

// #19232: write failure during applyNeighGCThresholds must NOT capture a bogus
// prior value, AND daemon shutdown (step0RestoreHasCaptures / restoreStep0Captures)
// must restore neighGCThresh even when no other step0 tunables were captured.
func TestApplyNeighGCThreshWriteFailureDoesNotCaptureAndShutdownRestores19232(t *testing.T) {
	fFail := neighGCThreshFakeFS(128, 512, 1024, 128, 512, 1024)
	v6t3 := sysctlNeighV6Dir + "/default/gc_thresh3"
	fFail.writeErrs[v6t3] = errWriteDenied
	capFail := newPriorHostTunables()
	applyNeighGCThresholds(fFail, capFail)
	if _, captured := capFail.neighGCThresh[v6t3]; captured {
		t.Fatalf("failed write to %s must not record a prior capture", v6t3)
	}
	if len(capFail.neighGCThresh) != 5 {
		t.Fatalf("expected 5 successful captures, got %d (%v)", len(capFail.neighGCThresh), capFail.neighGCThresh)
	}

	// Shutdown path with ONLY neighGCThresh captured.
	if step0RestoreHasCaptures(newPriorHostTunables(), false) {
		t.Fatal("step0RestoreHasCaptures must return false when captures are empty")
	}
	fShut := neighGCThreshFakeFS(128, 512, 1024, 128, 512, 1024)
	capShut := newPriorHostTunables()
	applyNeighGCThresholds(fShut, capShut)
	if !step0RestoreHasCaptures(capShut, false) {
		t.Fatal("step0RestoreHasCaptures must return true when only neighGCThresh is populated")
	}
	execer := &fakeRSSExecutor{}
	restoreStep0Captures(capShut, false, fShut, execer)
	for _, tc := range []struct {
		path string
		want string
	}{
		{sysctlNeighV4Dir + "/default/gc_thresh1", "128"},
		{sysctlNeighV4Dir + "/default/gc_thresh2", "512"},
		{sysctlNeighV4Dir + "/default/gc_thresh3", "1024"},
		{sysctlNeighV6Dir + "/default/gc_thresh1", "128"},
		{sysctlNeighV6Dir + "/default/gc_thresh2", "512"},
		{sysctlNeighV6Dir + "/default/gc_thresh3", "1024"},
	} {
		if got := strings.TrimSpace(string(fShut.files[tc.path])); got != tc.want {
			t.Fatalf("restoreStep0Captures did not restore %s to %s, got %q", tc.path, tc.want, got)
		}
	}
}
