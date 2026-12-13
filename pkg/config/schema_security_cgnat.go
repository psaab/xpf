package config

// natSourcePoolBlockAllocationSchemaNode returns the `security nat source pool
// <name> port block-allocation` schema subtree (#19581). Kept in its own file
// so schema_security.go stays under the modularity cap (#7253).
func natSourcePoolBlockAllocationSchemaNode() *schemaNode {
	return &schemaNode{
		desc:        "Dynamic Port Block Allocation (PBA, RFC 6888)",
		closedWorld: true,
		children: map[string]*schemaNode{
			"block-size": {
				desc:          "Ports per dynamically allocated block (default 64)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Block size in ports",
				valueExamples: []string{"64", "128", "256"},
				validator:     ValidateInteger(1, 65535),
				children:      nil,
			},
			"maximum-blocks-per-host": {
				desc:          "Maximum concurrent port blocks per subscriber (default 8)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Maximum blocks per host",
				valueExamples: []string{"4", "8", "16"},
				validator:     ValidateInteger(1, 1024),
				children:      nil,
			},
			"active-block-timeout": {
				desc:          "Active/idle block recycling timeout in seconds (0 = disabled)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Timeout in seconds",
				valueExamples: []string{"0", "300", "3600"},
				validator:     ValidateInteger(0, 86400),
				children:      nil,
			},
			"block-hold-down": {
				desc:          "Quarantine hold-down seconds before reassigning a released block across subscribers (default 120)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Hold-down seconds",
				valueExamples: []string{"60", "120", "300"},
				validator:     ValidateInteger(0, 86400),
				children:      nil,
			},
		},
	}
}

// natSourcePoolExcludeSchemaNode returns the `security nat source pool <name>
// exclude` leaf schema (#19581).
func natSourcePoolExcludeSchemaNode() *schemaNode {
	return &schemaNode{
		desc:         "Address or prefix excluded from the source NAT pool",
		args:         1,
		multi:        true,
		groupReplace: true,
		placeholder:  "<prefix>",
		children:     nil,
	}
}
