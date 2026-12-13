package userspace

import (
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/termsafe"
)

// FormatBridgeMACTable renders live userspace L2 MAC table entries in Junos style (#19575).
// All rendered strings are sanitized with `termsafe.SanitizeForDisplay`.
func FormatBridgeMACTable(entries []L2MacEntryStatus, bdFilter string) string {
	var b strings.Builder
	b.WriteString("Ethernet switching table:\n")
	if bdFilter != "" {
		fmt.Fprintf(&b, "Bridge domain filter: %s\n", termsafe.SanitizeForDisplay(bdFilter))
	}
	if len(entries) == 0 {
		b.WriteString("  (no MAC entries learned)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "%-20s %-19s %-10s %-8s %-6s %-22s %s\n",
		"Bridge Domain", "MAC Address", "Type", "Age(s)", "VLAN", "Logical Interface", "VTEP/VNI")
	for _, e := range entries {
		kind := "Learn"
		if e.IsStatic {
			kind = "Static"
		}
		vtep := "-"
		if e.RemoteVtep != "" {
			vtep = fmt.Sprintf("%s (vni %d)", termsafe.SanitizeForDisplay(e.RemoteVtep), e.VNI)
		}
		fmt.Fprintf(&b, "%-20s %-19s %-10s %-8d %-6d %-22s %s\n",
			termsafe.SanitizeForDisplay(e.BridgeDomain),
			termsafe.SanitizeForDisplay(e.MAC),
			kind,
			e.AgeSeconds,
			e.VlanID,
			termsafe.SanitizeForDisplay(e.Interface),
			vtep)
	}
	fmt.Fprintf(&b, "\nTotal MAC entries: %d\n", len(entries))
	return b.String()
}

// FormatBridgeDomains renders operational bridge-domain summaries (#19575).
// All rendered strings are sanitized with `termsafe.SanitizeForDisplay`.
func FormatBridgeDomains(domains []L2BridgeDomainStatus, stats *L2StatsStatus, bdFilter string) string {
	var b strings.Builder
	if len(domains) == 0 {
		if bdFilter != "" {
			fmt.Fprintf(&b, "Bridge domain %q not found\n", termsafe.SanitizeForDisplay(bdFilter))
		} else {
			b.WriteString("No bridge domains configured\n")
		}
		return b.String()
	}
	for _, d := range domains {
		fmt.Fprintf(&b, "Bridge domain: %s\n", termsafe.SanitizeForDisplay(d.Name))
		if len(d.VlanIDs) > 0 {
			vids := make([]string, 0, len(d.VlanIDs))
			for _, v := range d.VlanIDs {
				vids = append(vids, fmt.Sprintf("%d", v))
			}
			fmt.Fprintf(&b, "  VLAN IDs:          %s\n", strings.Join(vids, ", "))
		}
		if d.RoutingInterface != "" {
			fmt.Fprintf(&b, "  Routing interface: %s (ifindex %d, BVI MAC %s)\n",
				termsafe.SanitizeForDisplay(d.RoutingInterface),
				d.IRBIfindex,
				termsafe.SanitizeForDisplay(d.BviMAC))
		}
		fmt.Fprintf(&b, "  MAC entries:       %d / %d (aging %ds)\n",
			d.MACCount, d.MacTableSize, d.MacAgingSeconds)
		if d.FilterInput != "" {
			fmt.Fprintf(&b, "  Input L2 filter:   %s\n", termsafe.SanitizeForDisplay(d.FilterInput))
		}
		if d.FilterOutput != "" {
			fmt.Fprintf(&b, "  Output L2 filter:  %s\n", termsafe.SanitizeForDisplay(d.FilterOutput))
		}
		if d.VNI > 0 {
			evpnTag := ""
			if d.EVPNEnabled {
				evpnTag = ", EVPN"
			}
			fmt.Fprintf(&b, "  VXLAN:             VNI %d, local VTEP %s%s\n",
				d.VNI, termsafe.SanitizeForDisplay(d.LocalVtep), evpnTag)
			if len(d.RemoteVteps) > 0 {
				cleanRem := make([]string, len(d.RemoteVteps))
				for i, r := range d.RemoteVteps {
					cleanRem[i] = termsafe.SanitizeForDisplay(r)
				}
				fmt.Fprintf(&b, "  Remote VTEPs:      %s\n", strings.Join(cleanRem, ", "))
			}
		}
		if len(d.Members) > 0 {
			clean := make([]string, len(d.Members))
			for i, m := range d.Members {
				clean[i] = termsafe.SanitizeForDisplay(m)
			}
			fmt.Fprintf(&b, "  Member interfaces: %s\n", strings.Join(clean, ", "))
		} else {
			b.WriteString("  Member interfaces: (none)\n")
		}
	}
	if stats != nil {
		b.WriteString("\nUserspace L2 forwarding statistics:\n")
		fmt.Fprintf(&b, "  Known unicast: %d, Flooded: %d (copies: %d, capped: %d)\n",
			stats.KnownUnicast, stats.Flooded, stats.FloodCopies, stats.FloodCapped)
		fmt.Fprintf(&b, "  MAC learned: %d, Moved: %d, Aged: %d, Table-full drops: %d\n",
			stats.Learned, stats.Moved, stats.Aged, stats.LearnFull)
		fmt.Fprintf(&b, "  IRB/BVI: punt=%d, inject=%d, arp-replied=%d\n",
			stats.BviPunt, stats.BviInject, stats.BviArpReplied)
		fmt.Fprintf(&b, "  Drops: acl=%d, policed=%d, hairpin=%d, split-horizon=%d, mtu=%d, ha-inactive=%d\n",
			stats.ACLDropped, stats.ACLPolicedDropped, stats.HairpinDropped,
			stats.SplitHorizonDropped, stats.MTUDropped, stats.HAInactiveDropped)
	}
	return b.String()
}

// BuildConfigFallbackBridgeDomains constructs read-only L2BridgeDomainStatus rows from
// active config when the userspace helper is not running (e.g. offline/config-only mode).
func BuildConfigFallbackBridgeDomains(cfg *config.Config, bdFilter string) []L2BridgeDomainStatus {
	if cfg == nil || len(cfg.BridgeDomains) == 0 {
		return nil
	}
	out := make([]L2BridgeDomainStatus, 0, len(cfg.BridgeDomains))
	for i, bd := range cfg.BridgeDomains {
		if bd == nil || bd.Name == "" {
			continue
		}
		if bdFilter != "" && bd.Name != bdFilter {
			continue
		}
		vids := make([]uint16, 0, len(bd.VlanIDs))
		bdVlanSet := make(map[int]bool, len(bd.VlanIDs))
		for _, v := range bd.VlanIDs {
			if v > 0 && v <= 4094 {
				vids = append(vids, uint16(v))
				bdVlanSet[v] = true
			}
		}
		members := collectConfigFallbackBDMembers19575(cfg, bd, bdVlanSet)
		aging := uint64(bd.MacAgingSeconds)
		if aging == 0 {
			aging = 300
		}
		maxMacs := uint64(bd.MacTableSize)
		if maxMacs == 0 {
			maxMacs = 4096
		}
		bviMac := bd.BviMAC
		if bviMac == "" && bd.RoutingInterface != "" {
			bviMac = deriveBVIMAC19575(bd.Name, i)
		}
		irbIfx := 0
		if bd.RoutingInterface != "" {
			irbIfx = virtualIRBIfindex19575(bd.RoutingInterface, i)
		}
		var vni uint32
		var localVtep string
		var remoteVteps []string
		var evpnEnabled bool
		if bd.VXLAN != nil && bd.VXLAN.VNI > 0 {
			vni = bd.VXLAN.VNI
			localVtep = bd.VXLAN.SourceAddress
			if addr, ok := config.ResolveBridgeVXLANLocalIP(cfg, bd.VXLAN); ok && addr.IsValid() {
				localVtep = addr.String()
			}
			remoteVteps = append([]string(nil), bd.VXLAN.StaticRemoteVTEPs...)
			sort.Strings(remoteVteps)
			evpnEnabled = config.BridgeDomainEVPNEnabled(cfg, bd)
		}
		out = append(out, L2BridgeDomainStatus{
			Name:             bd.Name,
			VlanIDs:          vids,
			RoutingInterface: bd.RoutingInterface,
			IRBIfindex:       irbIfx,
			BviMAC:           bviMac,
			MACCount:         uint64(len(bd.StaticMACs)),
			MacTableSize:     maxMacs,
			MacAgingSeconds:  aging,
			Members:          members,
			FilterInput:      bd.FilterInput,
			FilterOutput:     bd.FilterOutput,
			VNI:              vni,
			LocalVtep:        localVtep,
			RemoteVteps:      remoteVteps,
			EVPNEnabled:      evpnEnabled,
		})
	}
	return out
}

func collectConfigFallbackBDMembers19575(
	cfg *config.Config,
	bd *config.BridgeDomainConfig,
	bdVlanSet map[int]bool,
) []string {
	seen := make(map[string]bool, len(bd.Members))
	var members []string
	add := func(ref string) {
		if ref != "" && !seen[ref] {
			seen[ref] = true
			members = append(members, ref)
		}
	}
	for _, m := range bd.Members {
		add(m)
	}
	if cfg.Interfaces.Interfaces != nil && len(bdVlanSet) > 0 {
		for ifName, ifc := range cfg.Interfaces.Interfaces {
			if ifc == nil || ifc.Disable {
				continue
			}
			for num, u := range ifc.Units {
				if u == nil || u.Disable || !u.FamilyBridge {
					continue
				}
				for _, vid := range u.BridgeVLANMembers {
					if bdVlanSet[vid] {
						add(fmt.Sprintf("%s.%d", ifName, num))
						break
					}
				}
			}
		}
	}
	sort.Strings(members)
	return members
}
