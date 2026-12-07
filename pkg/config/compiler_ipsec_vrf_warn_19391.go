package config

import (
	"fmt"
	"sort"
	"strings"
)

// compiler_ipsec_vrf_warn_19391.go carries the #19391 commit-time WARNING for
// route-based IPsec VPNs whose bind-interface is a member of a non-forwarding
// routing-instance VRF.
//
// In Linux netfilter, VRF-enslaved st0.<N> packets arrive at LOCAL_IN/FORWARD
// with NFQA_IFINDEX_INDEV set to the VRF master device, and the capture
// pipeline validates provenance against MasterIfindex. However, the Rust zone
// gate (d14_zone_gate) and adjudicated TUN re-entry (xpf-usp1) only support
// the default main routing table (domain 0, table 254). Feeding VRF plaintext
// into main-table re-entry would leak VRF traffic into the main routing table,
// so the capture pipeline fails closed with an explicit D11 OTHER_DOMAIN deny
// event and drops 100% of decrypted traffic on VRF-enslaved route-based VPNs.
//
// Structural #1960 no-brick posture: this helper has no error return and no
// lenient flag. It warns on every compile path (strict, lenient, node0, node1)
// in ONE aggregated deterministic advisory so an operator is told truthfully
// at commit without blocking unrelated changes on an existing box.
func appendIpsecVRFDroppedAdvisory19391Locked(cfg *Config) {
	if cfg == nil || len(cfg.Security.IPsec.VPNs) == 0 || len(cfg.RoutingInstances) == 0 {
		return
	}
	tunMap := cfg.TunnelNameMap()
	// Map each Linux device name claimed by a non-forwarding routing instance
	// to its sorted list of owning routing-instance names.
	vrfByLinux := make(map[string][]string)
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" || ri.InstanceType == "forwarding" || IsReservedRoutingInstanceName(ri.Name) {
			continue
		}
		for _, key := range RoutingInstanceMemberDeviceKeysForInstance(cfg, tunMap, ri) {
			if key.LinuxName == "" || IsManagementIfName(key.LinuxName) {
				continue
			}
			vrfByLinux[key.LinuxName] = append(vrfByLinux[key.LinuxName], ri.Name)
		}
	}
	if len(vrfByLinux) == 0 {
		return
	}
	for dev, names := range vrfByLinux {
		sort.Strings(names)
		uniq := names[:0]
		for _, n := range names {
			if len(uniq) == 0 || uniq[len(uniq)-1] != n {
				uniq = append(uniq, n)
			}
		}
		vrfByLinux[dev] = uniq
	}

	type finding struct {
		ref      string
		vpn      string
		instance string
	}
	var findings []finding
	vpnNames := make([]string, 0, len(cfg.Security.IPsec.VPNs))
	for name := range cfg.Security.IPsec.VPNs {
		vpnNames = append(vpnNames, name)
	}
	sort.Strings(vpnNames)
	for _, vpnName := range vpnNames {
		vpn := cfg.Security.IPsec.VPNs[vpnName]
		if vpn == nil || vpn.BindInterface == "" {
			continue
		}
		ifname, ifID := XFRMIfNameAndID(vpn.BindInterface)
		if ifID == 0 || ifname == "" {
			continue
		}
		instances := vrfByLinux[ifname]
		if len(instances) == 0 {
			ref := vpn.BindInterface
			if _, _, hasUnit := strings.Cut(ref, "."); !hasUnit {
				ref += ".0"
			}
			instances = vrfByLinux[ref]
		}
		if len(instances) == 0 {
			continue
		}
		for _, inst := range instances {
			findings = append(findings, finding{
				ref:      vpn.BindInterface,
				vpn:      vpnName,
				instance: inst,
			})
		}
	}
	if len(findings) == 0 {
		return
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].ref != findings[j].ref {
			return findings[i].ref < findings[j].ref
		}
		if findings[i].vpn != findings[j].vpn {
			return findings[i].vpn < findings[j].vpn
		}
		return findings[i].instance < findings[j].instance
	})
	var b strings.Builder
	b.WriteString("security ipsec: route-based IPsec VPN tunnel(s) bound to a non-default routing-instance VRF will drop all decrypted plaintext with D11 OTHER_DOMAIN (#19391):")
	for _, f := range findings {
		fmt.Fprintf(&b, "\n    %s (security ipsec vpn %s) in routing-instance %q (vrf-%s)",
			f.ref, f.vpn, f.instance, f.instance)
	}
	b.WriteString("\n  The VRF-scoped NFQUEUE divert captures decrypted plaintext on these tunnels, " +
		"but Rust zone-gate adjudication and adjudicated TUN re-entry (xpf-usp1) only support the " +
		"default main routing table (domain 0, table 254). To prevent leaking VRF traffic into the " +
		"main table, every captured frame on a VRF-enslaved route-based VPN is terminally dropped " +
		"with a POLICY_DENY (D11 OTHER_DOMAIN) event. Move the bind-interface to the default " +
		"routing instance if decrypted FORWARD traffic must be adjudicated and forwarded.")
	cfg.Warnings = append(cfg.Warnings, b.String())
}
