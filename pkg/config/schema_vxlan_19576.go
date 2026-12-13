package config

// #19576: declare Junos-style `bridge-domains <bd> vxlan`, `protocols evpn`,
// and `protocols bgp group <g> [neighbor <n>] family evpn signaling` in the
// config schema so flat-set and hierarchical spellings parse, complete, and
// validate identically.
func init() {
	if schemaBridgeDomains != nil && schemaBridgeDomains.wildcard != nil {
		schemaBridgeDomains.wildcard.children["vxlan"] = buildBridgeVXLANSchema19576()
	}

	if schemaProtocols != nil && schemaProtocols.children != nil {
		schemaProtocols.children["evpn"] = buildProtocolsEVPNSchema19576()

		if bgp := schemaProtocols.children["bgp"]; bgp != nil && bgp.children != nil {
			if grp := bgp.children["group"]; grp != nil && grp.children != nil {
				if fam := grp.children["family"]; fam != nil && fam.children != nil {
					fam.children["evpn"] = buildBGPFamilyEVPNSchema19576()
				}
				if nbr := grp.children["neighbor"]; nbr != nil && nbr.children != nil {
					if fam := nbr.children["family"]; fam != nil && fam.children != nil {
						// Distinct node instance per #9017.
						fam.children["evpn"] = buildBGPFamilyEVPNSchema19576()
					}
				}
			}
		}
	}
}

func buildBridgeVXLANSchema19576() *schemaNode {
	return &schemaNode{
		desc: "VXLAN overlay tunnel configuration",
		children: map[string]*schemaNode{
			"vni":                       {args: 1, desc: "VXLAN Network Identifier (1..16777215)"},
			"ingress-node-replication":  {desc: "Use BGP EVPN ingress replication for BUM traffic"},
			"static-remote-vtep":        {args: 1, multi: true, desc: "Static remote VTEP IP address"},
			"source-interface":          {args: 1, desc: "Local VTEP source interface (e.g. lo0.0)"},
			"source-address":            {args: 1, desc: "Local VTEP source IP address"},
			"underlay-routing-instance": {args: 1, desc: "Underlay routing-instance name for VXLAN transport"},
			"dst-port":                  {args: 1, desc: "VXLAN UDP destination port (default 4789)"},
		},
	}
}

func buildProtocolsEVPNSchema19576() *schemaNode {
	return &schemaNode{
		desc: "BGP EVPN control-plane configuration",
		children: map[string]*schemaNode{
			"encapsulation":     {args: 1, desc: "EVPN overlay encapsulation (vxlan)"},
			"extended-vni-list": {args: 1, multi: true, desc: "VNI list or 'all' advertised via EVPN"},
			"default-gateway":   {args: 1, desc: "EVPN IRB default gateway behavior (do-not-advertise | no-gateway-community | advertise)"},
			"multicast-mode":    {args: 1, desc: "EVPN BUM replication mode (ingress-replication)"},
		},
	}
}

func buildBGPFamilyEVPNSchema19576() *schemaNode {
	return &schemaNode{
		desc: "BGP L2VPN EVPN address family",
		children: map[string]*schemaNode{
			"signaling": {desc: "Enable EVPN signaling (L2VPN EVPN)"},
		},
	}
}
