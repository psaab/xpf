package daemon

import (
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/routing"
)

// maxFlowRoutingSnapshotRoutes bounds the number of forwarding prefixes kept
// in the in-memory IPFIX metadata enrichment snapshot (#19701) so per-flow
// lookup remains bounded and allocation-free on the export hot path.
const maxFlowRoutingSnapshotRoutes = 4096

type flowRoutePrefix struct {
	prefix     netip.Prefix
	nextHop    net.IP
	preference int
	isStatic   bool
}

type flowRoutingTable struct {
	v4Routes          []flowRoutePrefix
	v6Routes          []flowRoutePrefix
	v4Local           []netip.Prefix
	v6Local           []netip.Prefix
	localAS           uint32
	hasDynamicRouting bool
	dynamicIncomplete bool
}

type flowRoutingSnapshot struct {
	unitToVRF           map[string]uint32
	bareToVRF           map[string]uint32
	tables              map[uint32]*flowRoutingTable
	dynamicImportFailed bool
}

// flowLearnedRouteImport indirection allows deterministic dynamic-RIB snapshot
// tests without touching host kernel routing tables (#20347).
var flowLearnedRouteImport = routing.ImportLearnedRoutes

func dynamicProtocolPreference(proto string) (int, bool) {
	switch proto {
	case "ospf":
		return 10, true
	case "isis":
		return 15, true
	case "rip":
		return 100, true
	case "bgp":
		return 170, true
	default:
		return 0, false
	}
}

func protocolsHaveDynamicRouting(p config.ProtocolsConfig) bool {
	return p.BGP != nil || p.OSPF != nil || p.OSPFv3 != nil || p.ISIS != nil || p.RIP != nil
}

func instanceHasDynamicRouting(ri *config.RoutingInstanceConfig) bool {
	if ri == nil {
		return false
	}
	return ri.BGP != nil || ri.OSPF != nil || ri.OSPFv3 != nil || ri.ISIS != nil || ri.RIP != nil
}

// configHasFlowExport reports whether cfg configures any flow-monitoring or
// sampling flow-server stanza that consumes flowRoutingSnap (#20277, #20347).
// Used to skip learned-route snapshot dumps when flow export is unconfigured.
func configHasFlowExport(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if fm := cfg.Services.FlowMonitoring; fm != nil && (fm.Version9 != nil || fm.VersionIPFIX != nil) {
		return true
	}
	if cfg.ForwardingOptions.Sampling != nil {
		for _, inst := range cfg.ForwardingOptions.Sampling.Instances {
			if inst == nil {
				continue
			}
			if (inst.FamilyInet != nil && len(inst.FamilyInet.FlowServers) > 0) ||
				(inst.FamilyInet6 != nil && len(inst.FamilyInet6.FlowServers) > 0) {
				return true
			}
		}
	}
	return false
}

func (d *Daemon) updateFlowRoutingSnapshot(cfg *config.Config) {
	if d == nil || cfg == nil {
		return
	}
	d.flowRoutingSnap.Store(d.buildFlowRoutingSnapshot(cfg))
}

func (d *Daemon) buildFlowRoutingSnapshot(cfg *config.Config) *flowRoutingSnapshot {
	snap := &flowRoutingSnapshot{
		unitToVRF: make(map[string]uint32),
		bareToVRF: make(map[string]uint32),
		tables:    make(map[uint32]*flowRoutingTable),
	}
	tunMap := cfg.TunnelNameMap()
	ensureTable := func(vrfID uint32) *flowRoutingTable {
		if t := snap.tables[vrfID]; t != nil {
			return t
		}
		t := &flowRoutingTable{}
		snap.tables[vrfID] = t
		return t
	}
	totalRoutes := 0
	addStaticRoutes := func(t *flowRoutingTable, routes []*config.StaticRoute, isV6 bool) {
		for _, sr := range routes {
			if totalRoutes >= maxFlowRoutingSnapshotRoutes {
				return
			}
			if sr == nil || sr.Discard || sr.Reject || sr.NoInstall {
				continue
			}
			pfx, err := netip.ParsePrefix(strings.TrimSpace(sr.Destination))
			if err != nil {
				continue
			}
			pfx = pfx.Masked()
			if pfx.Addr().Is6() != isV6 {
				continue
			}
			routePref := sr.Preference
			if !sr.HasPreference && routePref <= 0 {
				routePref = config.DefaultStaticRoutePreference
			}
			nh, nhPref := selectStaticNextHop(sr.NextHops, isV6, routePref)
			if nh == nil {
				continue
			}
			entry := flowRoutePrefix{prefix: pfx, nextHop: nh, preference: nhPref, isStatic: true}
			if isV6 {
				t.v6Routes = append(t.v6Routes, entry)
			} else {
				t.v4Routes = append(t.v4Routes, entry)
			}
			totalRoutes++
		}
	}

	// Default routing table (VRF ID 0).
	defTable := ensureTable(0)
	defTable.localAS = cfg.RoutingOptions.AutonomousSystem
	defTable.hasDynamicRouting = protocolsHaveDynamicRouting(cfg.Protocols)
	addStaticRoutes(defTable, cfg.RoutingOptions.StaticRoutes, false)
	addStaticRoutes(defTable, cfg.RoutingOptions.Inet6StaticRoutes, true)

	// Per-routing-instance VRF tables.
	var instanceTables []int
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		vrfID := uint32(ri.TableID)
		if vrfID == 0 && ri.Name != "" {
			vrfID = uint32(config.StableRoutingInstanceTableID(ri.Name))
		}
		if vrfID == 0 {
			continue
		}
		instanceTables = append(instanceTables, int(vrfID))
		t := ensureTable(vrfID)
		if instanceHasDynamicRouting(ri) {
			t.hasDynamicRouting = true
		}
		if ri.AutonomousSystem > 0 {
			t.localAS = ri.AutonomousSystem
		} else {
			t.localAS = cfg.RoutingOptions.AutonomousSystem
		}
		for _, ifc := range ri.Interfaces {
			registerIfaceVRF(cfg, tunMap, snap.unitToVRF, snap.bareToVRF, ifc, vrfID)
		}
		addStaticRoutes(t, ri.StaticRoutes, false)
		addStaticRoutes(t, ri.Inet6StaticRoutes, true)
	}

	// Map configured interface subnets to their owning VRF table for local AS
	// attribution and connected-subnet LPM precedence (#19701).
	for ifName, ifCfg := range cfg.Interfaces.Interfaces {
		if ifCfg == nil {
			continue
		}
		for _, u := range ifCfg.Units {
			if u == nil {
				continue
			}
			unitName := ifName + "." + itoaSmall(u.Number)
			vrfID := snap.lookupIfaceVRF(unitName)
			if vrfID == 0 {
				if k := cfg.ResolveKernelIfNameWith(unitName, tunMap); k != "" {
					vrfID = snap.lookupIfaceVRF(k)
				}
			}
			t := ensureTable(vrfID)
			for _, addr := range u.Addresses {
				pfx, err := netip.ParsePrefix(strings.TrimSpace(addr))
				if err != nil {
					continue
				}
				pfx = pfx.Masked()
				if pfx.Addr().Is6() {
					t.v6Local = append(t.v6Local, pfx)
				} else {
					t.v4Local = append(t.v4Local, pfx)
				}
			}
		}
	}

	// Incorporate active ephemeral/learned routes from in-memory RIB (zero syscalls).
	if d != nil && d.routing != nil {
		if erib := d.routing.EphemeralRIB(); erib != nil {
			for _, er := range erib.ActiveRoutes("") {
				if totalRoutes >= maxFlowRoutingSnapshotRoutes {
					break
				}
				if !er.Prefix.IsValid() {
					continue
				}
				pfx := er.Prefix.Masked()
				var nh net.IP
				if !er.Discard {
					if len(er.NextHops) == 0 {
						continue
					}
					for _, hop := range er.NextHops {
						if !hop.Address.IsValid() {
							continue
						}
						if hop.Address.Is6() != pfx.Addr().Is6() {
							continue
						}
						nh = net.IP(hop.Address.AsSlice())
						break
					}
					if nh == nil {
						continue
					}
				}
				var vrfID uint32
				if er.TableID > 0 && er.TableID != 254 && er.TableID != 255 {
					vrfID = uint32(er.TableID)
				}
				pref := er.Preference
				if pref <= 0 {
					pref = routing.DefaultEphemeralPreference
				}
				t := ensureTable(vrfID)
				entry := flowRoutePrefix{prefix: pfx, nextHop: nh, preference: pref}
				if pfx.Addr().Is6() {
					t.v6Routes = append(t.v6Routes, entry)
				} else {
					t.v4Routes = append(t.v4Routes, entry)
				}
				totalRoutes++
			}
		}
	}

	// #20347: incorporate kernel-selected dynamic routing protocol entries
	// (BGP/OSPF/IS-IS/RIP) into the snapshot so cold-cache lookups never emit
	// a shadowed static gateway over a more-specific dynamic route. On import
	// failure or route-cap truncation, mark the dynamic snapshot incomplete so
	// cache-miss lookups fail closed (omit NextHopIP) instead of asserting an
	// unverified static route.
	if flowLearnedRouteImport != nil {
		learned, err := flowLearnedRouteImport(routing.LearnedRouteTableIDs(instanceTables))
		if err != nil {
			snap.dynamicImportFailed = true
		} else {
			for _, lr := range learned {
				pref, ok := dynamicProtocolPreference(lr.Protocol)
				if !ok {
					continue
				}
				var vrfID uint32
				if lr.TableID > 0 && lr.TableID != 254 && lr.TableID != 255 {
					vrfID = uint32(lr.TableID)
				}
				t := ensureTable(vrfID)
				t.hasDynamicRouting = true
				if totalRoutes >= maxFlowRoutingSnapshotRoutes {
					t.dynamicIncomplete = true
					continue
				}
				pfx, err := netip.ParsePrefix(strings.TrimSpace(lr.Destination))
				if err != nil {
					continue
				}
				pfx = pfx.Masked()
				isV6 := pfx.Addr().Is6()
				var nh net.IP
				if !lr.Discard && !lr.Reject {
					for _, rawNH := range lr.NextHops {
						if ip := parseFamilyIP(rawNH, isV6); ip != nil {
							nh = ip
							break
						}
					}
					if nh == nil {
						continue
					}
				}
				entry := flowRoutePrefix{prefix: pfx, nextHop: nh, preference: pref, isStatic: false}
				if isV6 {
					t.v6Routes = append(t.v6Routes, entry)
				} else {
					t.v4Routes = append(t.v4Routes, entry)
				}
				totalRoutes++
			}
		}
	}

	// Sort each table's prefixes longest-first, breaking same-prefix ties by
	// lowest route preference (best administrative distance, #20277).
	for _, t := range snap.tables {
		sort.SliceStable(t.v4Routes, func(i, j int) bool {
			if t.v4Routes[i].prefix.Bits() != t.v4Routes[j].prefix.Bits() {
				return t.v4Routes[i].prefix.Bits() > t.v4Routes[j].prefix.Bits()
			}
			return t.v4Routes[i].preference < t.v4Routes[j].preference
		})
		sort.SliceStable(t.v6Routes, func(i, j int) bool {
			if t.v6Routes[i].prefix.Bits() != t.v6Routes[j].prefix.Bits() {
				return t.v6Routes[i].prefix.Bits() > t.v6Routes[j].prefix.Bits()
			}
			return t.v6Routes[i].preference < t.v6Routes[j].preference
		})
	}
	return snap
}

func selectStaticNextHop(nhs []config.NextHopEntry, isV6 bool, routePref int) (net.IP, int) {
	var best net.IP
	bestPref := int(^uint(0) >> 1)
	for _, nh := range nhs {
		ip := parseFamilyIP(nh.Address, isV6)
		if ip == nil {
			continue
		}
		pref := routePref
		if nh.HasPreference {
			pref = nh.Preference
		}
		if best == nil || pref < bestPref {
			best = ip
			bestPref = pref
		}
	}
	return best, bestPref
}

func parseFamilyIP(raw string, isV6 bool) net.IP {
	// Kernel-learned next-hops from routing.ImportLearnedRoutes carry an
	// egress-device scope suffix ("<gw>@<netdev>", e.g. "198.51.100.1@ge-0-0-0"
	// or "fe80::1@ge-0-0-0"); strip the suffix before parsing (#20347).
	raw, _, _ = strings.Cut(strings.TrimSpace(raw), "@")
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return nil
	}
	if isV6 {
		if ip.To4() != nil {
			return nil
		}
		return ip.To16()
	}
	return ip.To4()
}

func registerIfaceVRF(cfg *config.Config, tunMap map[string]string, unitMap, bareMap map[string]uint32, raw string, vrfID uint32) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	s := cfg.SplitInterfaceUnitRef(raw)
	unitMap[raw] = vrfID
	if s.Literal != "" {
		unitMap[s.Literal] = vrfID
	}
	if linux := config.LinuxIfName(raw); linux != "" {
		unitMap[linux] = vrfID
	}
	if k := cfg.ResolveKernelIfNameWith(raw, tunMap); k != "" {
		unitMap[k] = vrfID
	}
	// Match config.DefaultInstanceIngressIfaces: only an explicit bare stanza
	// claim (!s.HasUnit) owns sibling units. A unit claim such as ge-0/0/0.100
	// must never populate bareMap and bleed onto default-VRF sibling ge-0/0/0.200.
	if !s.HasUnit {
		bareMap[s.Base] = vrfID
		if linux := config.LinuxIfName(s.Base); linux != "" {
			bareMap[linux] = vrfID
		}
		if k := cfg.ResolveKernelIfNameWith(s.Base, tunMap); k != "" {
			bareMap[k] = vrfID
		}
	}
}

func (s *flowRoutingSnapshot) lookupIfaceVRF(name string) uint32 {
	if s == nil || name == "" {
		return 0
	}
	if id, ok := s.unitToVRF[name]; ok {
		return id
	}
	if linux := config.LinuxIfName(name); linux != "" {
		if id, ok := s.unitToVRF[linux]; ok {
			return id
		}
	}
	if id, ok := s.bareToVRF[name]; ok {
		return id
	}
	if linux := config.LinuxIfName(name); linux != "" {
		if id, ok := s.bareToVRF[linux]; ok {
			return id
		}
	}
	if base, _, ok := strings.Cut(name, "."); ok && base != "" {
		if id, ok := s.bareToVRF[base]; ok {
			return id
		}
		if linux := config.LinuxIfName(base); linux != "" {
			if id, ok := s.bareToVRF[linux]; ok {
				return id
			}
		}
	}
	return 0
}

func (s *flowRoutingSnapshot) lookupNextHop(vrfID uint32, dst net.IP, isV6 bool) net.IP {
	if s == nil || len(dst) == 0 {
		return nil
	}
	addr, ok := netipAddrFromIP(dst, isV6)
	if !ok {
		return nil
	}
	t := s.tables[vrfID]
	if t == nil {
		return nil
	}
	routes := t.v4Routes
	locals := t.v4Local
	if isV6 {
		routes = t.v6Routes
		locals = t.v6Local
	}
	bestLocalBits := -1
	for _, pfx := range locals {
		if pfx.Contains(addr) && pfx.Bits() > bestLocalBits {
			bestLocalBits = pfx.Bits()
		}
	}
	for _, r := range routes {
		if r.prefix.Contains(addr) {
			// Connected local subnet beats an equal-or-less-specific static
			// route (e.g. directly-connected /24 or /64 beats static /0).
			if bestLocalBits >= r.prefix.Bits() {
				return nil
			}
			// #20347: do not assert an unverified static-route gateway as
			// authoritative on a FIB-cache miss when dynamic routing is active
			// or the dynamic RIB snapshot is incomplete; leave NextHopIP unset
			// until the asynchronous FIB lookup populates the cache.
			if r.isStatic && (t.hasDynamicRouting || t.dynamicIncomplete || s.dynamicImportFailed) {
				return nil
			}
			if !r.isStatic && (t.dynamicIncomplete || s.dynamicImportFailed) {
				return nil
			}
			return r.nextHop
		}
	}
	return nil
}

func (s *flowRoutingSnapshot) lookupLocalAS(vrfID uint32, ip net.IP, isV6 bool) uint32 {
	if s == nil || len(ip) == 0 {
		return 0
	}
	t := s.tables[vrfID]
	if t == nil || t.localAS == 0 {
		return 0
	}
	addr, ok := netipAddrFromIP(ip, isV6)
	if !ok {
		return 0
	}
	locals := t.v4Local
	if isV6 {
		locals = t.v6Local
	}
	for _, pfx := range locals {
		if pfx.Contains(addr) {
			return t.localAS
		}
	}
	return 0
}

func netipAddrFromIP(ip net.IP, isV6 bool) (netip.Addr, bool) {
	if isV6 {
		ip16 := ip.To16()
		if ip16 == nil {
			return netip.Addr{}, false
		}
		var b [16]byte
		copy(b[:], ip16)
		return netip.AddrFrom16(b), true
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return netip.Addr{}, false
	}
	var b [4]byte
	copy(b[:], ip4)
	return netip.AddrFrom4(b), true
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// flowRouteMetaLookup indirection allows deterministic cached-FIB unit tests
// without touching host routing state (#19701).
var flowRouteMetaLookup = flowexport.RouteMetaLookup

// flowNextHopDstIP returns the post-NAT destination IP when valid and matching
// the record's address family (inbound DNAT, static NAT, NPTv6), falling back
// to the original DstIP when untranslated (#20378). Forwarding selects the
// egress route after destination translation, so IE 15/62 must key on this IP.
func flowNextHopDstIP(fr *flowexport.FlowRecord) net.IP {
	if fr == nil {
		return nil
	}
	if len(fr.NATDstIP) > 0 && !fr.NATDstIP.IsUnspecified() {
		if fr.IsIPv6 {
			if fr.NATDstIP.To4() == nil {
				return fr.NATDstIP.To16()
			}
		} else if ip4 := fr.NATDstIP.To4(); ip4 != nil {
			return ip4
		}
	}
	return fr.DstIP
}

// enrichFlowRoutingMetadata populates IPFIX routing metadata (IngressVRFID,
// NextHopIP, SrcAS, DstAS) from the daemon's bounded forwarding snapshot,
// cached non-blocking FIB metadata, and in-memory GeoIP ASN tables without
// issuing per-flow netlink syscalls on the export hot path (#19701).
func (d *Daemon) enrichFlowRoutingMetadata(fr *flowexport.FlowRecord) {
	if d == nil || fr == nil {
		return
	}
	snap := d.flowRoutingSnap.Load()
	scopeIf := int(fr.InIf)
	if scopeIf == 0 && fr.InIface == "" {
		scopeIf = int(fr.OutIf)
	}
	nhDst := flowNextHopDstIP(fr)

	var cachedNH net.IP
	var cachedVRF uint32
	var cachedOK bool
	var cachedQueried bool
	queryCached := func() {
		if cachedQueried {
			return
		}
		cachedQueried = true
		if len(nhDst) > 0 {
			cachedNH, cachedVRF, cachedOK = flowRouteMetaLookup(nhDst, scopeIf)
		}
	}

	// 1. IngressVRFID (IE 234): explicit -> snapshot iface mapping -> cached FIB VRF.
	// Gate the OutIface fallback on InIface == "" so default-VRF ingress flows
	// exiting a non-default VRF never inherit the egress VRF ID (#19701).
	if fr.IngressVRFID == 0 {
		if snap != nil {
			if fr.InIface != "" {
				fr.IngressVRFID = snap.lookupIfaceVRF(fr.InIface)
			} else if fr.OutIface != "" {
				fr.IngressVRFID = snap.lookupIfaceVRF(fr.OutIface)
			}
		}
		if fr.IngressVRFID == 0 && scopeIf > 0 {
			queryCached()
			if cachedVRF != 0 {
				fr.IngressVRFID = cachedVRF
			}
		}
	}

	// 2. NextHopIP (IE 15 / IE 62): explicit -> authoritative cached FIB lookup
	// (even when cachedNH == nil for connected routes) -> snapshot LPM fallback.
	// Keyed on post-NAT destination nhDst for inbound DNAT/static-NAT/NPTv6 (#20378).
	if len(fr.NextHopIP) == 0 || fr.NextHopIP.IsUnspecified() {
		queryCached()
		if cachedOK {
			if len(cachedNH) > 0 {
				if fr.IsIPv6 {
					if cachedNH.To4() == nil {
						fr.NextHopIP = cachedNH.To16()
					}
				} else if nh4 := cachedNH.To4(); nh4 != nil {
					fr.NextHopIP = nh4
				}
			}
		} else if snap != nil {
			if nh := snap.lookupNextHop(fr.IngressVRFID, nhDst, fr.IsIPv6); nh != nil {
				fr.NextHopIP = nh
			}
		}
	}

	// 3. SrcAS / DstAS (IE 16 / IE 17): GeoIP ASN table (in-memory) and local VRF AS.
	if d.geoip != nil {
		if fr.SrcAS == 0 {
			if addr, ok := netipAddrFromIP(fr.SrcIP, fr.IsIPv6); ok {
				if res := d.geoip.Lookup(addr); res.ASN != 0 {
					fr.SrcAS = res.ASN
				}
			}
		}
		if fr.DstAS == 0 {
			if addr, ok := netipAddrFromIP(fr.DstIP, fr.IsIPv6); ok {
				if res := d.geoip.Lookup(addr); res.ASN != 0 {
					fr.DstAS = res.ASN
				}
			}
		}
	}
	if snap != nil {
		if fr.SrcAS == 0 {
			fr.SrcAS = snap.lookupLocalAS(fr.IngressVRFID, fr.SrcIP, fr.IsIPv6)
		}
		if fr.DstAS == 0 {
			fr.DstAS = snap.lookupLocalAS(fr.IngressVRFID, fr.DstIP, fr.IsIPv6)
		}
	}
}
