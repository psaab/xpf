package config

// #19575: declare `firewall family bridge` / `firewall family ethernet-switching`
// and extended `bridge-domains` options in the config schema so flat-set and
// hierarchical spellings parse, complete, and validate identically.
func init() {
	// Extend `bridge-domains <bd>` schema with bridge-options, bvi-mac, and L2 filter bindings.
	if schemaBridgeDomains != nil && schemaBridgeDomains.wildcard != nil {
		c := schemaBridgeDomains.wildcard.children
		c["vlan-id"] = &schemaNode{args: 1, desc: "Single VLAN ID in this bridge domain"}
		c["bvi-mac"] = &schemaNode{args: 1, desc: "Explicit IRB/BVI MAC address for this bridge domain"}
		c["input-filter"] = &schemaNode{args: 1, desc: "Input L2 firewall filter name"}
		c["output-filter"] = &schemaNode{args: 1, desc: "Output L2 firewall filter name"}
		c["bridge-options"] = &schemaNode{
			desc: "Bridge domain MAC learning and aging options",
			children: map[string]*schemaNode{
				"mac-table-aging-time": {args: 1, desc: "MAC aging timeout in seconds"},
				"mac-table-size":       {args: 1, desc: "Maximum learned MAC entries"},
				"static-mac": {
					args:        1,
					closedWorld: true,
					desc:        "Static MAC address entry",
					children: map[string]*schemaNode{
						"interface": {args: 1, desc: "Target bridge-domain member interface"},
						"vlan-id":   {args: 1, desc: "Target VLAN ID"},
					},
				},
			},
		}
	}

	// Declare `interfaces <if> unit <n> family bridge` and `family ethernet-switching`
	// so multi-line `set` commands and hierarchical blocks merge cleanly (#19575).
	if schemaInterfaces != nil && schemaInterfaces.wildcard != nil {
		if unit := schemaInterfaces.wildcard.children["unit"]; unit != nil {
			if fam := unit.children["family"]; fam != nil && fam.children != nil {
				for _, l2Fam := range []string{"bridge", "ethernet-switching"} {
					fam.children[l2Fam] = buildInterfaceL2FamilySchema19575()
				}
			}
		}
	}

	// Declare `firewall family bridge` and `firewall family ethernet-switching`
	// with dedicated L2 match criteria and actions (distinct node trees per #9017).
	if schemaFirewall != nil {
		if fam := schemaFirewall.children["family"]; fam != nil {
			for _, l2Fam := range []string{"bridge", "ethernet-switching"} {
				fam.children[l2Fam] = buildL2FirewallFamilySchema19575()
			}
		}
	}
}

func buildInterfaceL2FamilySchema19575() *schemaNode {
	return &schemaNode{
		desc: "Layer 2 switching / bridge family",
		children: map[string]*schemaNode{
			"interface-mode": {args: 1, desc: "Switchport mode (access | trunk)"},
			"port-mode":      {args: 1, desc: "Switchport mode (access | trunk)"},
			"native-vlan-id": {args: 1, desc: "Native untagged VLAN ID on trunk"},
			"vlan-id":        {args: 1, desc: "Access or single VLAN ID"},
			"vlan-id-list":   {args: 1, multi: true, desc: "Allowed VLAN IDs on L2 trunk"},
			"vlan": {
				desc: "VLAN membership",
				children: map[string]*schemaNode{
					"members": {args: 1, multi: true, desc: "Member VLAN ID(s)"},
				},
			},
			"filter": {
				desc: "Interface L2 firewall filters",
				children: map[string]*schemaNode{
					"input":  {args: 1, desc: "Input L2 firewall filter name"},
					"output": {args: 1, desc: "Output L2 firewall filter name"},
				},
			},
			"vlan-rewrite": {
				desc: "Egress 802.1Q VLAN tag rewrite action",
				children: map[string]*schemaNode{
					"pop":  {desc: "Pop outer 802.1Q tag"},
					"push": {args: 1, desc: "Push outer 802.1Q tag with VLAN ID"},
					"swap": {args: 1, desc: "Swap outer 802.1Q tag with VLAN ID"},
				},
			},
		},
	}
}

func buildL2FirewallFamilySchema19575() *schemaNode {
	return &schemaNode{
		desc: "Layer 2 bridge / ethernet-switching firewall filters",
		children: map[string]*schemaNode{
			"filter": {
				args:        1,
				closedWorld: true,
				desc:        "L2 firewall filter name",
				children: map[string]*schemaNode{
					"term": {
						args:        1,
						closedWorld: true,
						desc:        "L2 filter term name",
						children: map[string]*schemaNode{
							"from": {
								desc: "L2 match conditions",
								children: map[string]*schemaNode{
									"source-mac-address":      {args: 1, multi: true, desc: "Match source MAC address (optional /mask)"},
									"destination-mac-address": {args: 1, multi: true, desc: "Match destination MAC address (optional /mask)"},
									"ether-type":              {args: 1, multi: true, desc: "Match Ethernet EtherType (hex, decimal, or name)"},
									"vlan-id":                 {args: 1, multi: true, desc: "Match outer 802.1Q VLAN ID"},
									"outer-vlan-id":           {args: 1, multi: true, desc: "Match outer 802.1Q VLAN ID"},
									"inner-vlan-id":           {args: 1, multi: true, desc: "Match inner 802.1Q VLAN ID"},
									"dot1p":                   {args: 1, multi: true, desc: "Match 802.1p priority (0-7)"},
									"vlan-pcp":                {args: 1, multi: true, desc: "Match 802.1p priority (0-7)"},
									"user-priority":           {args: 1, multi: true, desc: "Match 802.1p priority (0-7)"},
								},
							},
							"then": {
								desc: "L2 term actions",
								children: map[string]*schemaNode{
									"accept":  {desc: "Accept matching frame"},
									"discard": {desc: "Discard matching frame"},
									"count":   {args: 1, desc: "Increment L2 counter"},
									"policer": {args: 1, desc: "Apply single-rate policer"},
									"next": {
										desc: "Continue evaluation",
										children: map[string]*schemaNode{
											"term": {desc: "Continue to next filter term"},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}
