package config

// natPCPSchemaNode returns the `security nat pcp` schema subtree (#19582).
// Kept in its own file so schema_security.go stays under the modularity cap (#7253).
func natPCPSchemaNode() *schemaNode {
	return &schemaNode{
		desc:        "Port Control Protocol (RFC 6887) server for CGNAT/EIM mapping pinning",
		closedWorld: true,
		children: map[string]*schemaNode{
			"disable": {desc: "Disable the PCP server", children: nil},
			"listen-port": {
				desc:          "UDP port to listen on (default 5351)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "UDP port number",
				valueExamples: []string{"5351"},
				validator:     ValidateInteger(1, 65535),
				children:      nil,
			},
			"listen-interface": {desc: "Inside interface(s) to accept PCP requests on", args: 1, multi: true, valueHint: ValueHintInterfaceName, placeholder: "<interface-name>", children: nil},
			"listen-vrf":       {desc: "Routing instance / VRF(s) to accept PCP requests in", args: 1, multi: true, placeholder: "<vrf-name>", children: nil},
			"min-lifetime": {
				desc:          "Minimum granted PCP mapping lifetime in seconds (default 120)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Minimum lifetime in seconds",
				valueExamples: []string{"120"},
				validator:     ValidateInteger(1, 86400),
				children:      nil,
			},
			"max-lifetime": {
				desc:          "Maximum granted PCP mapping lifetime in seconds (default 86400)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Maximum lifetime in seconds",
				valueExamples: []string{"86400"},
				validator:     ValidateInteger(1, 86400),
				children:      nil,
			},
			"allow-third-party":          {desc: "Allow PCP THIRD_PARTY option for clients matching third-party-allowed-prefix", children: nil},
			"third-party-allowed-prefix": {desc: "Trusted client prefix(es) authorized to issue THIRD_PARTY PCP requests", args: 1, multi: true, placeholder: "<prefix>", children: nil},
			"allow-peer":                 {desc: "Allow PCP PEER opcode (default enabled)", children: nil},
			"disable-peer":               {desc: "Reject PCP PEER opcode requests", children: nil},
			"max-mappings-per-subscriber": {
				desc:          "Maximum concurrent PCP mappings per subscriber (default 32)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Mappings per subscriber",
				valueExamples: []string{"32"},
				validator:     ValidateInteger(1, 65535),
				children:      nil,
			},
			"rate-limit-per-client": {
				desc:          "Per-client PCP request rate limit in requests/second (0 = unlimited, default 4)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Requests per second",
				valueExamples: []string{"4"},
				validator:     ValidateInteger(0, 100000),
				children:      nil,
			},
			"rate-limit-global": {
				desc:          "Global PCP request rate limit in requests/second (0 = unlimited, default 2000)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Requests per second",
				valueExamples: []string{"2000"},
				validator:     ValidateInteger(0, 1000000),
				children:      nil,
			},
		},
	}
}
