package tailscale

import (
	"net/netip"
	"sort"
	"strings"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// ts2021PortRange matches tailcfg.PortRange in MapResponse PacketFilter rules.
type ts2021PortRange struct {
	First uint16 `json:"First"`
	Last  uint16 `json:"Last"`
}

// ts2021NetPortRange matches tailcfg.NetPortRange in MapResponse PacketFilter rules.
type ts2021NetPortRange struct {
	IP    string          `json:"IP"`
	Ports ts2021PortRange `json:"Ports"`
}

// ts2021FilterRule matches tailcfg.FilterRule in MapResponse PacketFilter / PacketFilters.
type ts2021FilterRule struct {
	SrcIPs   []string             `json:"SrcIPs,omitempty"`
	DstPorts []ts2021NetPortRange `json:"DstPorts,omitempty"`
	IPProto  []int                `json:"IPProto,omitempty"`
}

func ts2021FilterRulesToDomain(in []ts2021FilterRule) []FilterRule {
	if in == nil {
		return nil
	}
	out := make([]FilterRule, 0, len(in))
	for _, r := range in {
		fr := FilterRule{
			SrcIPs: make([]string, 0, len(r.SrcIPs)),
		}
		for _, s := range r.SrcIPs {
			fr.SrcIPs = append(fr.SrcIPs, strings.TrimSpace(s))
		}
		if len(r.DstPorts) > 0 {
			fr.DstPorts = make([]NetPortRange, 0, len(r.DstPorts))
			for _, dp := range r.DstPorts {
				fr.DstPorts = append(fr.DstPorts, NetPortRange{
					IP: strings.TrimSpace(dp.IP),
					Ports: PortRange{
						First: dp.Ports.First,
						Last:  dp.Ports.Last,
					},
				})
			}
		}
		if len(r.IPProto) > 0 {
			fr.IPProto = make([]uint16, 0, len(r.IPProto))
			for _, p := range r.IPProto {
				if p >= 0 && p <= 255 {
					fr.IPProto = append(fr.IPProto, uint16(p))
				}
			}
			// Fail closed: never widen a rule whose explicit IPProto entries
			// were all out of range into an empty slice (default TCP/UDP/ICMP).
			if len(fr.IPProto) == 0 {
				continue
			}
		}
		out = append(out, fr)
	}
	return out
}

func cloneFilterRules(in []FilterRule) []FilterRule {
	if in == nil {
		return nil
	}
	out := make([]FilterRule, len(in))
	for i, r := range in {
		out[i] = FilterRule{
			SrcIPs:   append([]string(nil), r.SrcIPs...),
			DstPorts: append([]NetPortRange(nil), r.DstPorts...),
			IPProto:  append([]uint16(nil), r.IPProto...),
		}
	}
	return out
}

func filterRulesToWire(in []FilterRule) []dpuserspace.TailscaleFilterRuleWire {
	if len(in) == 0 {
		return nil
	}
	out := make([]dpuserspace.TailscaleFilterRuleWire, len(in))
	for i, r := range in {
		w := dpuserspace.TailscaleFilterRuleWire{
			SrcIPs:  append([]string(nil), r.SrcIPs...),
			IPProto: append([]uint16(nil), r.IPProto...),
		}
		if len(r.DstPorts) > 0 {
			w.DstPorts = make([]dpuserspace.TailscaleNetPortRangeWire, len(r.DstPorts))
			for j, dp := range r.DstPorts {
				w.DstPorts[j] = dpuserspace.TailscaleNetPortRangeWire{
					IP:        dp.IP,
					PortFirst: dp.Ports.First,
					PortLast:  dp.Ports.Last,
				}
			}
		}
		out[i] = w
	}
	return out
}

// combinePacketFilters builds the deterministic effective PacketFilter slice
// from legacy PacketFilter and/or incremental named PacketFilters (#19966).
func combinePacketFilters(legacy []FilterRule, named map[string][]FilterRule) []FilterRule {
	if len(named) == 0 {
		if legacy == nil {
			return []FilterRule{}
		}
		return cloneFilterRules(legacy)
	}
	keys := make([]string, 0, len(named))
	for k := range named {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]FilterRule, 0, len(legacy))
	out = append(out, cloneFilterRules(legacy)...)
	for _, k := range keys {
		out = append(out, cloneFilterRules(named[k])...)
	}
	return out
}

// sanitizeEndpoint validates an endpoint for userspace-dp compatibility (#20163):
// valid, non-zero port, non-unspecified IP, unmapped IPv4-in-IPv6, and no IPv6 zone.
func sanitizeEndpoint(ep netip.AddrPort) (netip.AddrPort, bool) {
	if !ep.IsValid() || ep.Port() == 0 {
		return netip.AddrPort{}, false
	}
	addr := ep.Addr()
	if addr.Zone() != "" {
		return netip.AddrPort{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, ep.Port()), true
}

func ts2021DERPMapToRegions(dm *ts2021DERPMap) []DERPRegion {
	if dm == nil || len(dm.Regions) == 0 {
		return nil
	}
	ids := make([]int, 0, len(dm.Regions))
	for id := range dm.Regions {
		ids = append(ids, id)
	}
	sort.Ints(ids)

	out := make([]DERPRegion, 0, len(ids))
	for _, id := range ids {
		reg := dm.Regions[id]
		if reg == nil || reg.RegionID <= 0 || reg.RegionID > 65535 {
			continue
		}
		dr := DERPRegion{
			RegionID:   uint16(reg.RegionID),
			RegionCode: reg.RegionCode,
			RegionName: reg.RegionName,
			Avoid:      reg.Avoid,
		}
		var chosen *ts2021DERPNode
		for _, n := range reg.Nodes {
			if n == nil {
				continue
			}
			if !n.STUNOnly {
				chosen = n
				break
			}
			if chosen == nil {
				chosen = n
			}
		}
		if chosen != nil {
			dr.HostName = strings.TrimSpace(chosen.HostName)
			if ip4, err := netip.ParseAddr(strings.TrimSpace(chosen.IPv4)); err == nil && ip4.Is4() {
				dr.IPv4 = ip4.String()
			}
			if ip6, err := netip.ParseAddr(strings.TrimSpace(chosen.IPv6)); err == nil && ip6.Is6() && !ip6.Is4In6() {
				dr.IPv6 = ip6.String()
			}
			if !chosen.STUNOnly {
				if chosen.DERPPort > 0 && chosen.DERPPort <= 65535 {
					dr.DERPPort = uint16(chosen.DERPPort)
				} else {
					dr.DERPPort = 443
				}
			}
			if chosen.STUNPort == 0 {
				dr.STUNPort = 3478
			} else if chosen.STUNPort > 0 && chosen.STUNPort <= 65535 {
				dr.STUNPort = uint16(chosen.STUNPort)
			}
		}
		out = append(out, dr)
	}
	return out
}
