package config

// servicesAppIDSchemaChildren defines the typed schema under
// `services application-identification` (#19583).
//
// Kept in a dedicated sibling file so `schema_system.go` stays bounded.
// Unimplemented Junos sub-stanzas (`download`, `application-system-cache`,
// `no-application-system-cache`, `statistics`) remain accepted with `#16079`
// accepted-only warnings by the compiler without failing commit.
func servicesAppIDSchemaChildren() map[string]*schemaNode {
	return map[string]*schemaNode{
		"max-packets": {
			desc:          "Maximum packets inspected per flow before finalizing L7 AppID (default 12, range 1..64)",
			args:          1,
			placeholder:   "<packets>",
			valueType:     ValueInteger,
			valueDesc:     "Per-flow DPI packet inspection budget (1..64)",
			valueExamples: []string{"8", "12", "16"},
			validator:     ValidateInteger(1, 64),
			children:      nil,
		},
		"max-bytes": {
			desc:          "Maximum payload bytes inspected per flow before finalizing L7 AppID (default 65536)",
			args:          1,
			placeholder:   "<bytes>",
			valueType:     ValueInteger,
			valueDesc:     "Per-flow DPI byte inspection budget (256..262144)",
			valueExamples: []string{"16384", "32768", "65536"},
			validator:     ValidateInteger(256, 262144),
			children:      nil,
		},
		"pending-action": {
			desc:          "Action for packets while a dynamic-application flow is pending L7 classification (permit|deny)",
			args:          1,
			placeholder:   "<action>",
			valueType:     ValueEnumOf,
			valueDesc:     "Pending classification action: permit (fail-open, default) or deny (fail-closed)",
			valueExamples: []string{"permit", "deny"},
			validator:     ValidateEnum([]string{"permit", "deny"}),
			children:      nil,
		},
		"protocols-file": {
			desc:        "Path to an nDPI-compatible custom L7 protocols signature file",
			args:        1,
			placeholder: "<path>",
			children:    nil,
		},
		"application": {
			desc:        "Custom L7 application signature overlay",
			args:        1,
			placeholder: "<name>",
			closedWorld: true,
			children: map[string]*schemaNode{
				"category": {
					desc:        "Application category label (e.g. web, streaming, database, internal)",
					args:        1,
					placeholder: "<category>",
					children:    nil,
				},
				"protocol": {
					desc:        "Optional L4/L7 protocol hint (tcp, udp, tls, http, http2, quic, dns, ssh, wireguard, ntp, bgp, smtp, redis, postgres, mysql, mqtt, kafka, smb, ldap, sip, rtmp, stun, snmp, grpc, doh)",
					args:        1,
					placeholder: "<protocol>",
					children:    nil,
				},
				"destination-port": {
					desc:          "Optional destination port constraint (1..65535)",
					args:          1,
					placeholder:   "<port>",
					valueType:     ValueInteger,
					valueDesc:     "TCP/UDP destination port (1..65535)",
					valueExamples: []string{"443", "8443"},
					validator:     ValidateInteger(1, 65535),
					children:      nil,
				},
				"hostname": {
					desc:        "HTTP Host or DNS QNAME exact or *.suffix pattern",
					args:        1,
					multi:       true,
					placeholder: "<hostname-pattern>",
					children:    nil,
				},
				"sni": {
					desc:        "TLS or QUIC SNI exact or *.suffix pattern",
					args:        1,
					multi:       true,
					placeholder: "<sni-pattern>",
					children:    nil,
				},
				"payload-prefix": {
					desc:        "Hex-encoded L4 payload prefix signature (e.g. 5353482d322e30)",
					args:        1,
					placeholder: "<hex-bytes>",
					children:    nil,
				},
			},
		},
	}
}
