package daemon

import (
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/flowexport"
)

// maxFlowRoutingSnapshotRoutes bounds the number of forwarding prefixes kept
// in the in-memory IPFIX metadata enrichment snapshot (#19701) so per-flow
// lookup remains bounded and allocation-free on the export hot path.
const maxFlowRoutingSnapshotRoutes = 4096

type flowRoutePrefix struct {
	prefix  netip.Prefix
	nextHop net.IP
}

type flowRoutingTable struct {
	v4Routes []flowRoutePrefix
	v6Routes []flowRoutePrefix
	v4Local  []netip.Prefix
	v6Local  []netip.Prefix
	localAS  uint32
}

type flowRoutingSnapshot struct {
	unitToVRF map[string]uint32
	bareToVRF map[string]uint32
	tables    map[uint32]*flowRoutingTable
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
			nh := selectStaticNextHop(sr.NextHops, isV6)
			if nh == nil {
				continue
			}
			entry := flowRoutePrefix{prefix: pfx, nextHop: nh}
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
	addStaticRoutes(defTable, cfg.RoutingOptions.StaticRoutes, false)
	addStaticRoutes(defTable, cfg.RoutingOptions.Inet6StaticRoutes, true)

	// Per-routing-instance VRF tables.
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
		t := ensureTable(vrfID)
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
				if er.Discard || !er.Prefix.IsValid() || len(er.NextHops) == 0 {
					continue
				}
				pfx := er.Prefix.Masked()
				var nh net.IP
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
				var vrfID uint32
				if er.TableID > 0 && er.TableID != 254 && er.TableID != 255 {
					vrfID = uint32(er.TableID)
				}
				t := ensureTable(vrfID)
				entry := flowRoutePrefix{prefix: pfx, nextHop: nh}
				if pfx.Addr().Is6() {
					t.v6Routes = append(t.v6Routes, entry)
				} else {
					t.v4Routes = append(t.v4Routes, entry)
				}
				totalRoutes++
			}
		}
	}

	// Sort each table's prefixes longest-first for deterministic LPM.
	for _, t := range snap.tables {
		sort.SliceStable(t.v4Routes, func(i, j int) bool {
			return t.v4Routes[i].prefix.Bits() > t.v4Routes[j].prefix.Bits()
		})
		sort.SliceStable(t.v6Routes, func(i, j int) bool {
			return t.v6Routes[i].prefix.Bits() > t.v6Routes[j].prefix.Bits()
		})
	}
	return snap
}

func selectStaticNextHop(nhs []config.NextHopEntry, isV6 bool) net.IP {
	var best net.IP
	bestPref := int(^uint(0) >> 1)
	bestHasPref := true
	for _, nh := range nhs {
		ip := parseFamilyIP(nh.Address, isV6)
		if ip == nil {
			continue
		}
		if !nh.HasPreference {
			if best == nil || bestHasPref {
				best = ip
				bestHasPref = false
			}
			continue
		}
		if best == nil || (bestHasPref && nh.Preference < bestPref) {
			best = ip
			bestPref = nh.Preference
			bestHasPref = true
		}
	}
	return best
}

func parseFamilyIP(raw string, isV6 bool) net.IP {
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

	var cachedNH net.IP
	var cachedVRF uint32
	var cachedOK bool
	var cachedQueried bool
	queryCached := func() {
		if cachedQueried {
			return
		}
		cachedQueried = true
		if len(fr.DstIP) > 0 {
			cachedNH, cachedVRF, cachedOK = flowRouteMetaLookup(fr.DstIP, scopeIf)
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
			if nh := snap.lookupNextHop(fr.IngressVRFID, fr.DstIP, fr.IsIPv6); nh != nil {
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
