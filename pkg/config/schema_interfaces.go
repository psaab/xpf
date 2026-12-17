package config

// schema_interfaces.go carries the `interfaces` subtree of the
// config-mode grammar SSOT (#1891 domain split), plus the shared
// tunnel/wireguard subtree constructors it composes. The root
// composition, the schemaNode type, and the split rationale live in
// schema.go.

// #1319 PR 3 typed leaves (interfaces subsystem). Same fields-only
// discipline as the chassis PR 2 block: no children/args/multi
// changes, ranges derived from what the runtime actually consumes
// (cited per leaf). The `address` nodes use the typed-KEY-slot
// feature (keyValidator) because their value is a named-instance
// identity token, not a leaf value. The `unit <n>` instance key is
// ALSO typed now (keyValidator ValidateLogicalUnit, #5829): a
// non-numeric / negative / overflow / out-of-range unit id made the
// compiler SILENTLY DROP the whole unit — including its firewall
// filters (a security fail-open) — so it is rejected at commit here
// plus defense-in-depth in the compiler. Deliberately still NOT typed:
// `vrrp-group <id>` instance ids (same deferral class as the chassis
// PR-2 redundancy-group/node ids: garbage ids make the compiler
// silently coerce/drop the instance, but these ids are cross-referenced
// from other subsystems and their range is backstopped by a semantic
// commit gate — see below). NOTE (#4573): the SCHEMA
// deferral above is only safe for NON-numeric garbage; an
// OUT-OF-RANGE NUMERIC `vrrp-group <id>` is bounded by a semantic
// commit gate on the compiled *Config — `validateVRRPGroupIDStrict`
// (`compiler_validate_strict_vrrp.go`), the RFC 5798 VRID-range 1..255
// analog of the chassis `validateChassisClusterStrict` (#4434) — NOT
// through this schema walker. `track-interface priority-cost`
// (already strict-rejected by the #1814 AST pre-walk in the
// compiler — typing here would shadow those curated errors), and the
// low-risk pass-through integers and `encapsulation`. `speed` is a typed
// closed set so dataplane, networkd, and CoS consume one unambiguous link-rate
// vocabulary. `duplex` is the strict `full`/`half`/`auto` enum.
// The interfaces wildcard identity token is TYPED (keyValidator
// ValidateInterfaceName, #6834). The name is interpolated into four sites in
// the generated systemd units, one of which — `[Match] Name=` in the .network
// file — systemd reads as a WHITESPACE-SEPARATED LIST OF SHELL-STYLE GLOBS. An
// unvalidated name containing a space or a glob metacharacter therefore does
// not corrupt the file; it makes one .network claim SEVERAL interfaces. Gating
// the identity here closes all four render sites at once and reports the
// problem at commit rather than as a rename that silently fails at next boot.
// See validate_interface_name.go for why escaping at the render site would be
// worse than doing nothing.
var schemaInterfaces = &schemaNode{desc: "Interface configuration", wildcard: &schemaNode{desc: "Interface name", valueHint: ValueHintInterfaceName, placeholder: "<interface-name>", keyValidator: ValidateInterfaceName, children: map[string]*schemaNode{
	"description": {desc: "Text description of interface", args: 1, scalar: true, children: nil},
	// Compiled with the error swallowed → garbage silently means
	// "MTU not set", the zero-value sentinel. #16594: the authored
	// value is a Junos MEDIA MTU (counts the 14-byte Ethernet header,
	// +4 when tagging); compileInterfaces translates it to the L3
	// MTU programmed on the netdev (media - 14 - 4*tags), so
	// `mtu 1514` yields netdev 1500 untagged. `family ... mtu` is
	// already an L3/protocol MTU and is not translated. Min-only per
	// the no-schema-only-caps doctrine: the kernel/driver owns the
	// real ceiling and rejects loudly.
	"mtu": {
		desc:          "Maximum transmit packet size (Junos media MTU; counts Ethernet header)",
		args:          1,
		valueType:     ValueInteger,
		valueDesc:     "Media MTU in bytes (>= 1); L3 MTU programmed is value minus 14 (minus 18 when VLAN tagging) — e.g. 1514 gives IP MTU 1500; kernel/driver enforces its own ceiling",
		valueExamples: []string{"1514", "9014"},
		validator:     ValidateIntegerMin(1),
		children:      nil,
	},
	"speed": {desc: "Link speed (10m | 100m | 1g | 2.5g | 5g | 10g | 25g | 40g | 100g | auto)", args: 1, placeholder: "<speed>",
		valueType: ValueEnumOf, valueDesc: "Link speed (10m | 100m | 1g | 2.5g | 5g | 10g | 25g | 40g | 100g | auto)",
		valueExamples: []string{"1g", "10g", "100g", "auto"},
		validator:     ValidateInterfaceSpeed, children: nil},
	"duplex": {desc: "Interface duplex mode (full | half | auto)", args: 1, placeholder: "<mode>",
		valueType: ValueEnumOf, valueDesc: "Duplex mode (full | half | auto)",
		valueExamples: []string{"full", "half", "auto"},
		validator:     ValidateEnum([]string{"full", "half", "auto"}), children: nil},
	"bandwidth": {
		desc:          "Interface bandwidth",
		args:          1,
		placeholder:   "<rate>",
		valueType:     ValueRate,
		valueDesc:     "Interface bandwidth in bits/sec (e.g. 100m, 1g, or bps); must be positive",
		valueExamples: []string{"100m", "1g", "1000000000"},
		validator:     ValidateInterfaceBandwidth,
		children:      nil,
	},
	"disable":               {desc: "Disable this interface", children: nil},
	"vlan-tagging":          {desc: "Enable 802.1Q VLAN tagging", children: nil},
	"flexible-vlan-tagging": {desc: "Enable flexible 802.1Q VLAN tagging (QinQ)", children: nil},
	// #4308: native-vlan-id is enforced by #11434's userspace ingress mapping,
	// with a compile-time advisory when no unique matching unit exists (#12248).
	// The gratuitous-ARP knobs still lack sysctls, unnumbered-address lacks a
	// networkd implementation, and targeted-broadcast lacks dataplane
	// forwarding. See validateInterfaceParityWarnings.
	"native-vlan-id": {desc: "VLAN ID whose matching logical unit receives untagged frames (native VLAN — #11434)", args: 1, placeholder: "<number>",
		valueType: ValueInteger, valueDesc: "802.1Q native VLAN ID (1..4094)",
		valueExamples: []string{"1", "100"}, validator: ValidateInteger(1, 4094), children: nil},
	"gratuitous-arp-reply":      {desc: "Reply to gratuitous ARP requests (accepted-only, not yet enforced — #4308)", children: nil},
	"no-gratuitous-arp-request": {desc: "Suppress sending gratuitous ARP requests (accepted-only, not yet enforced — #4308)", children: nil},
	"encapsulation":             {desc: "Physical link-layer encapsulation", args: 1, children: nil},
	"gigether-options": {desc: "Gigabit Ethernet interface options", children: map[string]*schemaNode{
		"redundant-parent": {desc: "Parent of this redundant interface", args: 1, children: nil},
		"802.3ad":          {desc: "Link aggregation group", args: 1, children: nil},
	}},
	"aggregated-ether-options": {desc: "Aggregated Ethernet interface options", children: map[string]*schemaNode{
		"lacp": {desc: "LACP parameters", children: map[string]*schemaNode{
			"active":  {desc: "Active LACP mode", children: nil},
			"passive": {desc: "Passive LACP mode", children: nil},
			"periodic": {
				desc:          "LACP timer period (fast | slow)",
				args:          1,
				placeholder:   "<rate>",
				valueType:     ValueEnumOf,
				valueDesc:     "LACPDU periodic transmission rate (fast = 1s, slow = 30s)",
				valueExamples: []string{"fast", "slow"},
				validator:     ValidateEnum([]string{"fast", "slow"}),
				children:      nil,
			},
			"system-priority": {
				desc:          "LACP system priority",
				args:          1,
				placeholder:   "<priority>",
				valueType:     ValueInteger,
				valueDesc:     "IEEE 802.1AX LACP actor system priority (1..65535; default 32768)",
				valueExamples: []string{"127", "32768"},
				validator:     ValidateInteger(1, 65535),
				children:      nil,
			},
		}},
		"link-speed": {desc: "Member link speed", args: 1, children: nil},
		"minimum-links": {
			desc:          "Minimum active member links",
			args:          1,
			placeholder:   "<number>",
			valueType:     ValueInteger,
			valueDesc:     "Minimum active member links before the bundle goes down (>= 1)",
			valueExamples: []string{"1", "2"},
			// #6940: the leaf carried no validator, so a malformed value reached
			// compileInterfaces and `Atoi`'s discarded error made it 0. Bounded at
			// >= 1 because 0 members is not a floor an operator can mean.
			validator: ValidateIntegerMin(1),
			children:  nil,
		},
	}},
	"redundant-ether-options": {desc: "Redundant Ethernet interface options", children: map[string]*schemaNode{
		"redundancy-group": {desc: "Redundancy group for this RETH", args: 1, children: nil},
	}},
	"fabric-options": {desc: "Fabric interface options", children: map[string]*schemaNode{
		"member-interfaces": {desc: "Member interfaces", children: nil},
	}},
	"tunnel":    {desc: "Tunnel parameters", packedStatements: true, children: tunnelSchemaChildren()},
	"tailscale": tailscaleSchema(),
	// #5829: the unit instance key is a NUMERIC identity token — type it so
	// `commit`/`commit check` reject a non-numeric / negative / overflow /
	// out-of-range `unit <n>` naming the bad value, instead of the compiler
	// silently discarding the unit (and its firewall filters) later. keyValidator
	// alone gates the identity arg (schema_walk validateKeySlot); valueHint stays
	// for dynamic unit-number completion.
	// #9620 (M6): packedStatements splits `unit 0 vlan-id 10 inner-vlan-id 20;`.
	// Without it `inner-vlan-id` stayed on the vlan-id leaf: strict refused it as
	// an unknown modifier and the lenient load dropped the inner tag.
	"unit": {desc: "Logical unit number", args: 1, valueHint: ValueHintUnitNumber, placeholder: "<unit-number>", keyValidator: ValidateLogicalUnit, packedStatements: true, children: map[string]*schemaNode{
		"description":    {desc: "Text description", args: 1, scalar: true, placeholder: "<text>", children: nil},
		"disable":        {desc: "Disable this logical unit", children: nil},
		"point-to-point": {desc: "Point-to-point interface", children: nil},
		// 802.1Q VID is a 12-bit wire field: 0 is the compiler's
		// "untagged" zero-value sentinel and 4095 is reserved, so
		// 0..4094 is the accepted range (#9899) — the runtime creates
		// the sub-interface via netlink.Vlan{VlanId} (pkg/dataplane/
		// compiler_iface.go:96) and the kernel 8021q layer rejects
		// anything outside it. Canonical unsigned digits only.
		"vlan-id": {
			desc:          "VLAN ID",
			args:          1,
			placeholder:   "<number>",
			valueType:     ValueInteger,
			valueDesc:     "802.1Q VLAN ID (0..4094; 0 = untagged, canonical digits)",
			valueExamples: []string{"50", "80"},
			validator:     validateInterfaceNumeric9899(0, 4094),
			children:      nil,
		},
		// inner-vlan-id stays typed (range-validated) so a malformed value
		// reports a clean error, and the aggregate per-physical-interface QinQ
		// gate (validateQinQVLANStackAST, compiler_interfaces_qinq.go, #5879,
		// #19587, #19725) validates the combined stack across both spellings
		// (`vlan-id`+`inner-vlan-id` and `vlan-tags outer/inner`) and both
		// cluster-node views: valid IEEE 802.1ad QinQ stacks (outer 1..4094 +
		// single inner 1..4094 under `flexible-vlan-tagging`) commit and
		// forward end-to-end in the userspace dataplane (#19587), while
		// invalid stacks (missing `flexible-vlan-tagging`, inner without a
		// positive outer VID, `inner-list`/`inner-range`, malformed `vlan-tags`,
		// or standalone non-0x8100 outer TPIDs) are HARD-REJECTED at strict
		// commit. `vlan-tags` carries multi-clause `outer [tpid.]<vid> inner
		// [tpid.]<vid>` grammar parsed and validated by
		// compiler_interfaces_qinq.go rather than a single-arg setSchema leaf.
		//
		// input-vlan-map / output-vlan-map (per-unit VLAN push/pop/swap
		// rewrite) are intentionally NOT setSchema leaves: xpf has no vlan-map
		// consumer, so the rewrite never happens. They remain HARD-REJECTED at
		// commit by the #6178 honesty gate (validateVLANMapAST,
		// compiler_interfaces_vlanmap.go) rather than advertised and silently
		// dropped.
		"inner-vlan-id": {
			desc:          "Inner VLAN ID (802.1ad QinQ C-TAG)",
			args:          1,
			placeholder:   "<number>",
			valueType:     ValueInteger,
			valueDesc:     "Inner (QinQ) 802.1Q C-TAG VLAN ID (0..4094, canonical digits)",
			valueExamples: []string{"100"},
			validator:     validateInterfaceNumeric9899(0, 4094),
			children:      nil,
		},
		"peer-unit": {
			desc:          "Logical-tunnel (lt-*) peer unit number",
			args:          1,
			placeholder:   "<unit>",
			valueType:     ValueInteger,
			valueDesc:     "Peer logical unit number on the same lt-* interface (0..16385)",
			valueExamples: []string{"1", "2"},
			validator:     validateInterfaceNumeric9899(0, 16385),
			children:      nil,
		},
		"encapsulation": {
			desc:          "Unit-level link encapsulation (e.g. ethernet for lt-*)",
			args:          1,
			placeholder:   "<encapsulation>",
			valueType:     ValueEnumOf,
			valueDesc:     "Logical unit encapsulation (ethernet | vlan | frame-relay)",
			valueExamples: []string{"ethernet"},
			validator:     ValidateEnum([]string{"ethernet", "vlan", "frame-relay"}),
			children:      nil,
		},
		"tunnel": {desc: "Tunnel parameters", packedStatements: true, children: tunnelSchemaChildren()},
		"family": {desc: "Protocol family", compoundKey: true, children: map[string]*schemaNode{
			"inet": {desc: "IPv4 protocol", packedStatements: true, children: map[string]*schemaNode{
				// #4308 (fable-review-167 I-3): typed + compiled so they stop
				// silently vanishing, but ACCEPTED-ONLY today (commit-time
				// advisory). unnumbered-address needs a networkd
				// borrow-address implementation; targeted-broadcast needs
				// dataplane directed-broadcast forwarding. See
				// validateInterfaceParityWarnings.
				"unnumbered-address": {desc: "Borrow another interface's address (accepted-only, not yet enforced — #4308)", args: 1, placeholder: "<interface>",
					valueHint: ValueHintInterfaceName, children: nil},
				"targeted-broadcast": {desc: "Forward directed broadcasts to the subnet (accepted-only, not yet enforced — #4308)", children: nil},
				// Min-folded with the inet6 family mtu into unit.MTU
				// (order-independent minimum wins, #10050); not verbatim.
				// #16594: family mtu is a Junos PROTOCOL (L3/IP) MTU,
				// unlike the interface-level media MTU — never translated.
				"mtu": {
					desc:          "Maximum transmit packet size (protocol/L3 MTU)",
					args:          1,
					placeholder:   "<size>",
					valueType:     ValueInteger,
					valueDesc:     "Protocol (L3/IP) MTU in bytes (>= 1; kernel/driver enforces its own ceiling)",
					valueExamples: []string{"1500"},
					validator:     ValidateIntegerMin(1),
					children:      nil,
				},
				// Typed KEY slot: the address value is this container's
				// identity token. Every runtime consumer net.ParseCIDRs
				// configured addresses and SILENTLY SKIPS unparseable
				// ones (dataplane snapshot interfaces.go:391-394,
				// networkd Address= lines, RETH/VIP/RA walks), so a
				// bare IP or typo committed fine and then didn't exist.
				// Family rule mirrors the runtime ip.To4() split.
				"address": {
					desc:             "IPv4 address",
					args:             1,
					placeholder:      "<address>",
					keyValueType:     ValueCIDR,
					keyValueDesc:     "IPv4 address with prefix length (e.g. 10.0.1.10/24)",
					keyValueExamples: []string{"10.0.1.10/24"},
					keyValidator:     ValidateIPv4CIDR,
					children: map[string]*schemaNode{
						"primary":    {desc: "Primary address", children: nil},
						"preferred":  {desc: "Preferred address", children: nil},
						"arp":        staticNeighborSchemaNode(false),
						"vrrp-group": vrrpGroupSchemaNode(false),
					},
				},
				"dhcp": {desc: "DHCP client", children: map[string]*schemaNode{
					"lease-time": {desc: "Lease time", args: 1, placeholder: "<seconds>",
						valueType: ValueInteger, valueDesc: "DHCP lease time in seconds (>= 1; 0 means 'use the default' and cannot be requested)",
						valueExamples: []string{"3600", "86400"},
						// #6940: 0 is this leaf's DOCUMENTED sentinel for "default", so a
						// silently-zeroed malformed value was indistinguishable from an
						// unconfigured leaf. Bounded at >= 1 so the sentinel can only be
						// reached by omitting the leaf, which is what it means.
						validator: ValidateIntegerMin(1), children: nil},
					"retransmission-attempt": {desc: "Retransmission attempts", args: 1, placeholder: "<number>",
						valueType: ValueInteger, valueDesc: "DHCP retransmission attempts (>= 1)",
						valueExamples: []string{"4"}, validator: ValidateIntegerMin(1), children: nil},
					"retransmission-interval": {desc: "Retransmission interval", args: 1, placeholder: "<seconds>",
						valueType: ValueInteger, valueDesc: "Seconds between DHCP retransmissions (>= 1)",
						valueExamples: []string{"2"}, validator: ValidateIntegerMin(1), children: nil},
					"force-discover": {desc: "Force DHCP discover", children: nil},
				}},
				"sampling": {desc: "Traffic sampling", children: map[string]*schemaNode{
					"input":  {desc: "Sample input traffic", children: nil},
					"output": {desc: "Sample output traffic", children: nil},
				}},
				"filter": {desc: "Firewall filter", packedStatements: true, children: map[string]*schemaNode{
					"input":  {desc: "Input filter", args: 1, scalar: true, blockValue: true, placeholder: "<filter-name>", children: nil},
					"output": {desc: "Output filter", args: 1, scalar: true, blockValue: true, placeholder: "<filter-name>", children: nil},
				}},
				"dynamic-dns": interfaceDynamicDNSSchema(),
			}},
			"inet6": {desc: "IPv6 protocol", packedStatements: true, children: map[string]*schemaNode{
				// Compiled at compiler_interfaces.go (the lower of
				// the per-family values wins). #16594: family mtu is a
				// Junos PROTOCOL (L3/IP) MTU, unlike the interface-level
				// media MTU — never translated.
				"mtu": {
					desc:          "Maximum transmit packet size (protocol/L3 MTU)",
					args:          1,
					placeholder:   "<size>",
					valueType:     ValueInteger,
					valueDesc:     "Protocol (L3/IP) MTU in bytes (>= 1; kernel/driver enforces its own ceiling)",
					valueExamples: []string{"1500"},
					validator:     ValidateIntegerMin(1),
					children:      nil,
				},
				"dad-disable": {desc: "Disable duplicate address detection", children: nil},
				// Typed KEY slot — see the family inet address comment.
				"address": {
					desc:             "IPv6 address",
					args:             1,
					placeholder:      "<address>",
					keyValueType:     ValueCIDR,
					keyValueDesc:     "IPv6 address with prefix length (e.g. 2001:db8::1/64)",
					keyValueExamples: []string{"2001:db8::1/64"},
					keyValidator:     ValidateIPv6CIDR,
					children: map[string]*schemaNode{
						"primary":    {desc: "Primary address", children: nil},
						"preferred":  {desc: "Preferred address", children: nil},
						"neighbor":   staticNeighborSchemaNode(true),
						"vrrp-group": vrrpGroupSchemaNode(true),
						// #15199 (A05-07): Junos spells the IPv6 group
						// `vrrp-inet6-group <id> { virtual-inet6-address ...; }`.
						// Same node shape as vrrp-group; parseVRRPGroups
						// reads both names into the same VRRPGroup.
						"vrrp-inet6-group": vrrpGroupSchemaNode(true),
					},
				},
				"sampling": {desc: "Traffic sampling", children: map[string]*schemaNode{
					"input":  {desc: "Sample input traffic", children: nil},
					"output": {desc: "Sample output traffic", children: nil},
				}},
				"filter": {desc: "Firewall filter", packedStatements: true, children: map[string]*schemaNode{
					"input":  {desc: "Input filter", args: 1, scalar: true, blockValue: true, placeholder: "<filter-name>", children: nil},
					"output": {desc: "Output filter", args: 1, scalar: true, blockValue: true, placeholder: "<filter-name>", children: nil},
				}},
				"dynamic-dns": interfaceDynamicDNSSchema(),
				// #16476: Junos shorthand `family inet6 { dhcpv6; }` — a
				// bare flag the compiler consumes (compiler_interfaces.go
				// sets unit.DHCPv6) and the daemon turns into an AFInet6
				// client spec. It carries no options (those live under
				// dhcpv6-client); declaring it here makes the #10707
				// open-world walker, completion and `?` help agree with
				// the compiler instead of advising operators to remove
				// a working DHCPv6 client.
				"dhcpv6": {desc: "DHCPv6 client (shorthand; use dhcpv6-client for client options)", children: nil},
				"dhcpv6-client": {desc: "DHCPv6 client", children: map[string]*schemaNode{
					// #15693 (V37-03): typed closed sets. Pre-fix these were
					// untyped args:1 leaves, so `client-type bogus` committed
					// (daemon treats !=stateless as stateful), `client-type
					// autoconfig` (a real Junos type) silently also meant
					// stateful, and `duid-type vendor`/`duid-en` silently fell
					// back to duid-ll in normalizeDUIDType. autoconfig is in
					// the client-type set because Junos accepts it and the
					// #12714 editor test already drives it; the runtime
					// treats it as stateful (only "stateless" selects the
					// Information-Request path), which is now an explicit,
					// validated choice instead of an accident of any typo.
					"client-type":    {desc: "Client type", args: 1, placeholder: "<type>", valueType: ValueEnumOf, valueDesc: "DHCPv6 client type (stateful | stateless | autoconfig)", valueExamples: []string{"stateful", "stateless", "autoconfig"}, validator: ValidateEnum([]string{"stateful", "stateless", "autoconfig"}), children: nil},
					"client-ia-type": {desc: "Client IA type", args: 1, multi: true, placeholder: "<type>", refuseNonLeafBlockChildren: true, children: nil},
					"prefix-delegating": {desc: "Prefix delegation", children: map[string]*schemaNode{
						// #6587: both leaves were untyped `<length>` placeholders
						// parsed with an unbounded strconv.Atoi whose error is
						// DISCARDED, so `abc` and `999` both silently became a
						// value the operator never typed.
						//
						// sub-prefix-length was incidentally fail-closed —
						// netip.PrefixFrom(addr, >128) yields an invalid Prefix
						// that daemon_ra.go's IsValid() check rejects — but the
						// operator got no commit error, just a silently absent
						// delegation. preferred-prefix-length is NOT even that:
						// net.CIDRMask(999, 128) returns nil, and the IA_PD hint
						// then EGRESSES to the upstream server with wire
						// prefix-length 0.
						//
						// 0..128 is the IPv6 prefix-length domain; 0 is retained
						// as the documented "not set" sentinel both fields
						// already use.
						"preferred-prefix-length": {
							desc:          "Preferred prefix length",
							args:          1,
							placeholder:   "<0..128>",
							valueType:     ValueInteger,
							valueDesc:     "Requested IA_PD prefix length (0..128; 0 = not set, send no length hint)",
							valueExamples: []string{"48", "56", "60"},
							validator:     ValidateInteger(0, 128),
							children:      nil,
						},
						"sub-prefix-length": {
							desc:          "Sub-prefix length",
							args:          1,
							placeholder:   "<0..128>",
							valueType:     ValueInteger,
							valueDesc:     "Length of the sub-prefix derived from the delegation for RA (0..128; 0 = advertise the delegated prefix as-is)",
							valueExamples: []string{"64"},
							validator:     ValidateInteger(0, 128),
							children:      nil,
						},
						// #12533: scoped operator pin. Only a delegation
						// contained by (or equal to) a pinned prefix on
						// THIS client is exempt from the #10856 class /
						// configured-overlap refusals. Multi leaf so one
						// client can pin several disjoint spaces.
						"pinned-prefix": {
							desc:          "Pinned IA_PD exception prefix",
							args:          1,
							multi:         true,
							placeholder:   "<ipv6-prefix>",
							valueType:     ValueCIDR,
							valueDesc:     "IPv6 prefix a delegated IA_PD prefix must be contained by to be accepted despite ULA/overlap (#12533)",
							valueExamples: []string{"fd00:1234::/48", "2001:db8:1::/48"},
							validator:     ValidateIPv6CIDR,
							children:      nil, refuseNonLeafBlockChildren: true,
						},
					}},
					"client-identifier": {desc: "Client identifier", children: map[string]*schemaNode{
						"duid-type": {desc: "DUID type", args: 1, placeholder: "<type>", valueType: ValueEnumOf, valueDesc: "DUID type (duid-ll | duid-llt)", valueExamples: []string{"duid-ll", "duid-llt"}, validator: ValidateEnum([]string{"duid-ll", "duid-llt"}), children: nil},
					}},
					"req-option": {desc: "Request option", args: 1, multi: true, placeholder: "<option>", valueType: ValueEnumOf, valueDesc: "DHCPv6 option to request (dns-server | domain-name)", valueExamples: []string{"dns-server", "domain-name"}, validator: ValidateEnum([]string{"dns-server", "domain-name"}), refuseNonLeafBlockChildren: true, children: nil},
					"update-router-advertisement": {desc: "Update router advertisement", children: map[string]*schemaNode{
						"interface": {desc: "Interface", args: 1, placeholder: "<interface>", children: nil},
					}},
				}},
			}},
			"iso": {desc: "ISO protocol (IS-IS NET)", packedStatements: true, children: map[string]*schemaNode{
				// #16865: Junos carries the IS-IS NET on an interface
				// (preferably lo0) as `family iso address <NET>`; there is
				// no `protocols isis net` statement in Junos. Model the
				// leaf with the same NET validator as `protocols isis net`
				// so a malformed NET rejects at commit, and compile it
				// into InterfaceUnit.ISOAddresses for the IS-IS derivation.
				"address": {desc: "ISO NET address", args: 1, placeholder: "<net-address>", valueType: ValueIdentifier, valueDesc: "IS-IS NET (canonical XX.XXXX...00 grouping, 8 to 20 even octets with NSEL 00)", valueExamples: []string{"49.0001.0100.0000.0001.00"}, validator: ValidateISISNET, children: nil},
			}},
			"mpls": {desc: "MPLS label switching family", children: nil},
		}},
	}},
}}}

// vrrpGroupSchemaNode returns the config-mode schema subtree for a
// `vrrp-group <id> { ... }` block under a family inet/inet6 address.
// Both families share an identical leaf set — only the virtual-address
// validator and its value description differ by family (#2384). The
// native VRRP engine already family-detects each VIP by parse
// (pkg/vrrp/instance.go ip.To4()==nil), so the inet6 path needed only a
// config surface, not a runtime change. Keeping the two trees identical
// except for the VIP validator means completion and commit validation
// behave the same across families.
func vrrpGroupSchemaNode(v6 bool) *schemaNode {
	// #16558: Junos accepts a BARE virtual address in the packed spelling
	// (`virtual-address 192.168.1.15;`); the compiler normalizes it to CIDR
	// form with the enclosing unit prefix (or a host prefix when no
	// same-family enclosing prefix exists) on every path, so the packed
	// schema validator accepts bare-or-CIDR. Garbage and wrong-family
	// literals still reject. Previously this leaf required CIDR, so the
	// flat `set` spelling was strict-rejected while the tolerant compile
	// normalized the same text (#15050's gate comment claimed `set`
	// normalized — it did not).
	//
	// #18049: the hierarchical block-list spelling keeps the #1319 CIDR
	// requirement (`virtual-address { 10.0.1.1/24; }`). #16558 changed
	// validator to bare-or-CIDR for every token, so a bare block child
	// (`virtual-address { 10.0.1.1; }`) started validating instead of
	// rejecting with the CIDR missing-/prefix-length diagnostic — the
	// pre-existing TestSchemaValidate_VirtualAddress_BlockListShape red,
	// hidden while the #17282 panic killed the test binary. The walker
	// therefore validates block-list children with vaBlockValidator
	// (strict CIDR) and packed Keys with vaValidator (bare-or-CIDR).
	vaDesc := "Virtual IPv4 address, bare or with prefix length (e.g. 10.0.1.1 or 10.0.1.1/24; bare Junos form gains the enclosing unit prefix)"
	vaExamples := []string{"10.0.1.1/24", "10.0.1.1"}
	vaValidator := ValidateIPv4CIDROrBare
	vaBlockValidator := ValidateIPv4CIDR
	if v6 {
		vaDesc = "Virtual IPv6 address, bare or with prefix length (e.g. 2001:db8::1 or 2001:db8::1/64; bare Junos form gains the enclosing unit prefix)"
		vaExamples = []string{"2001:db8::1/64", "2001:db8::1"}
		vaValidator = ValidateIPv6CIDROrBare
		vaBlockValidator = ValidateIPv6CIDR
	}
	// #8839: keyValidator on the IDENTITY slot. Without it a non-numeric id is
	// accepted at commit and the group silently vanishes -- parseVRRPGroups does
	// strconv.Atoi(name) and `continue`s on error. Range and sign are already
	// caught by an existing strict gate; this closes only the silent case.
	// A same-line flat `set ... priority <n> virtual-address <vip>` nests
	// virtual-address under priority in SetPath. The schema walker and
	// parseVRRPGroups both expand this declared packed run.
	children := map[string]*schemaNode{
		"virtual-address": {
			desc:                "Virtual IP address",
			args:                1,
			multi:               true,
			placeholder:         "<address>",
			valueType:           ValueCIDR,
			valueDesc:           vaDesc,
			valueExamples:       vaExamples,
			validator:           vaValidator,
			blockChildValidator: vaBlockValidator,
			// #17241: the compiler reads EVERY key of each block
			// child via firewallMatchValues, so the packed braced
			// spelling `virtual-address { a b; }` must validate
			// every token (and must not be refused as a
			// multi-token child) — see validateMultiValueLeaf.
			allChildKeysAreValues:      true,
			refuseNonLeafBlockChildren: true,
			children:                   nil,
		},
		"priority": {
			desc:          "VRRP priority",
			args:          1,
			placeholder:   "<1..255>",
			valueType:     ValueInteger,
			valueDesc:     "VRRP priority (1..255; 255 = address owner)",
			valueExamples: []string{"100", "200", "255"},
			validator:     ValidateInteger(1, 255),
			children:      nil,
		},
		"preempt": {desc: "Allow preemption", children: map[string]*schemaNode{
			"hold-time": {
				desc:          "Seconds to wait before preempting a live lower-priority master",
				args:          1,
				placeholder:   "<seconds>",
				valueType:     ValueInteger,
				valueDesc:     "Preempt hold-time in seconds (1..3600; 0/unset = immediate)",
				valueExamples: []string{"30", "60", "120"},
				validator:     ValidateInteger(1, 3600),
				children:      nil,
			},
		}},
		"no-preempt":     {desc: "Disable preemption (preempt is on by default)", children: nil},
		"accept-data":    {desc: "Accept packets sent to the virtual address", children: nil},
		"no-accept-data": {desc: "Drop host-inbound packets sent to the virtual address unless owner (RFC 5798/9568 Accept_Mode=false)", children: nil},
		"version": {
			desc:          "VRRP protocol version (2 = RFC 3768 IPv4-only, 3 = RFC 5798/9568 default)",
			args:          1,
			placeholder:   "<2|3>",
			valueType:     ValueEnumOf,
			valueDesc:     "VRRP protocol version (2 | 3)",
			valueExamples: []string{"2", "3"},
			validator:     ValidateEnum([]string{"2", "3"}),
			children:      nil,
		},
		"advertise-interval": {
			desc:          "Advertisement interval",
			args:          1,
			placeholder:   "<seconds>",
			valueType:     ValueInteger,
			valueDesc:     "Advertisement interval in seconds (1..40; VRRPv3 12-bit centisecond wire field — Junos allows up to 255)",
			valueExamples: []string{"1", "5"},
			validator:     ValidateInteger(1, 40),
			children:      nil,
		},
		"authentication-type": {desc: "Authentication type", args: 1, placeholder: "<type>", children: nil},
		"authentication-key":  {desc: "Authentication key", args: 1, placeholder: "<key>", children: nil},
		"track-interface": {desc: "Interface to track", args: 1, placeholder: "<interface>", closedWorld: true, children: map[string]*schemaNode{
			"priority-cost": {desc: "Priority cost subtracted while the tracked interface is down", args: 1, placeholder: "<1..254>", children: nil},
			"decrement": {
				desc:          "Priority decrement while tracked interface is down (0 = link-down withdrawal, 1..254 = priority drop)",
				args:          1,
				placeholder:   "<0..254>",
				valueType:     ValueInteger,
				valueDesc:     "Priority decrement while tracked interface is down (0 = link-down withdrawal, 1..254 = priority drop)",
				valueExamples: []string{"0", "10", "50"},
				validator:     ValidateInteger(0, 254),
				children:      nil,
			},
		}},
		"track": {desc: "Interface tracking (Junos track container)", children: map[string]*schemaNode{
			"interface": {desc: "Interface to track", args: 1, placeholder: "<interface>", closedWorld: true, children: map[string]*schemaNode{
				"priority-cost": {desc: "Priority cost subtracted while the tracked interface is down", args: 1, placeholder: "<1..254>", children: nil},
				"decrement": {
					desc:          "Priority decrement while tracked interface is down (0 = link-down withdrawal, 1..254 = priority drop)",
					args:          1,
					placeholder:   "<0..254>",
					valueType:     ValueInteger,
					valueDesc:     "Priority decrement while tracked interface is down (0 = link-down withdrawal, 1..254 = priority drop)",
					valueExamples: []string{"0", "10", "50"},
					validator:     ValidateInteger(0, 254),
					children:      nil,
				},
			}},
		}},
		"follow": {
			desc: "Follow another VRRP virtual router's Active state without running an election",
			children: map[string]*schemaNode{
				"interface": {
					desc:        "Leader interface hosting the followed VRRP group",
					args:        1,
					placeholder: "<interface>",
					closedWorld: true,
					children: map[string]*schemaNode{
						"vrrp-group": {
							desc:          "Leader VRRP group ID to follow",
							args:          1,
							placeholder:   "<1..255>",
							valueType:     ValueInteger,
							valueDesc:     "Leader VRRP group ID (1..255)",
							valueExamples: []string{"1", "10", "100"},
							validator:     ValidateInteger(1, 255),
							children:      nil,
						},
					},
				},
			},
		},
		"track-priority-cost": {desc: "Priority cost when tracked interface fails", args: 1, placeholder: "<cost>", children: nil},
		// #15199 (A05-07): the Junos IPv6 spelling carries its VIPs under
		// `virtual-inet6-address` inside `vrrp-inet6-group`. Declared only
		// on the v6 node so the v4 group keeps rejecting it as unknown.
	}
	if !v6 {
		children["fast-interval"] = &schemaNode{
			desc:          "Sub-second IPv4 VRRPv3 advertisement interval (milliseconds, 10ms centisecond quantum)",
			args:          1,
			placeholder:   "<milliseconds>",
			valueType:     ValueInteger,
			valueDesc:     "IPv4 VRRPv3 fast advertisement interval in milliseconds (10..40000)",
			valueExamples: []string{"100", "500", "1000"},
			validator:     ValidateInteger(10, 40000),
			children:      nil,
		}
		children["checksum-mode"] = &schemaNode{
			desc:          "IPv4 VRRPv3 TX checksum mode (RFC 9568 vs RFC 5798 pseudo-header vs auto-adapt)",
			args:          1,
			placeholder:   "<mode>",
			valueType:     ValueEnumOf,
			valueDesc:     "IPv4 VRRPv3 TX checksum mode (rfc9568 | pseudo-header | auto)",
			valueExamples: []string{"rfc9568", "pseudo-header", "auto"},
			validator:     ValidateEnum([]string{"rfc9568", "pseudo-header", "auto"}),
			children:      nil,
		}
	}
	if v6 {
		children["version"] = &schemaNode{
			desc:          "VRRP protocol version (IPv6 requires version 3)",
			args:          1,
			placeholder:   "<3>",
			valueType:     ValueEnumOf,
			valueDesc:     "VRRP protocol version (3)",
			valueExamples: []string{"3"},
			validator:     ValidateEnum([]string{"3"}),
			children:      nil,
		}
		// #16558: Junos `inet6-advertise-interval` is MILLISECONDS
		// (100..40000) for the IPv6 group; it maps to
		// VRRPGroup.Inet6AdvertiseIntervalMS and then directly to the
		// pkg/vrrp instance cadence (which works in ms).
		// Declared only on the v6 node: the v4 group keeps rejecting it.
		children["inet6-advertise-interval"] = &schemaNode{
			desc:          "IPv6 advertisement interval (Junos spelling, milliseconds)",
			args:          1,
			placeholder:   "<milliseconds>",
			valueType:     ValueInteger,
			valueDesc:     "IPv6 advertisement interval in milliseconds (100..40000; Junos inet6-advertise-interval)",
			valueExamples: []string{"100", "1000", "5000"},
			validator:     ValidateInteger(100, 40000),
			children:      nil,
		}
		// #16558: Junos `virtual-link-local-address` names the virtual
		// router's link-local. xpf auto-derives that address (#5089), so
		// the statement is name-refused with that explanation rather
		// than silently dropped or stored inert.
		children["virtual-link-local-address"] = &schemaNode{
			desc:          "Virtual link-local address (Junos; xpf auto-derives it — unsupported, see commit error)",
			args:          1,
			placeholder:   "<address>",
			valueType:     ValueIPAddress,
			valueDesc:     "Virtual IPv6 link-local address (fe80::/10); xpf auto-derives the virtual-router link-local, so this statement is refused by name",
			valueExamples: []string{"fe80::1"},
			validator:     ValidateIPv6Address,
			children:      nil,
		}
	}
	if v6 {
		children["virtual-inet6-address"] = &schemaNode{
			desc:                "Virtual IPv6 address (Junos vrrp-inet6-group spelling)",
			args:                1,
			multi:               true,
			placeholder:         "<address>",
			valueType:           ValueCIDR,
			valueDesc:           vaDesc,
			valueExamples:       vaExamples,
			validator:           vaValidator,
			blockChildValidator: vaBlockValidator,
			// #17241: see virtual-address — every child key is a
			// compiled value (firewallMatchValues), so validate
			// every token instead of refusing packed children.
			allChildKeysAreValues:      true,
			refuseNonLeafBlockChildren: true,
			children:                   nil,
		}
	}
	return &schemaNode{desc: "VRRP group", args: 1, placeholder: "<group-id>", keyValidator: ValidateVRRPGroupID, packedFlatRun: true, children: children}
}

// tunnelSchemaChildren returns the config-mode schema children for the
// `tunnel { ... }` stanza, shared between the physical-interface and
// unit-level positions (the compiler parses both with the same property
// switch, compiler_interfaces.go:153 / :241). #1319 PR 3 typed leaves:
//
//   - source / destination: the runtime net.ParseIPs both families
//     (pkg/routing/tunnel.go:194-195; Gretun auto-selects gre vs ip6gre)
//     and an unparseable address silently skips tunnel creation.
//   - ttl: stored verbatim by the compiler, then truncated to the
//     netlink uint8 Ttl field (tunnel.go:218/:226/:235) — 256 would
//     silently wrap to 0. Omitted = unset; the runtime substitutes its
//     default of 64 (tunnel.go:202-205), not the kernel inherit
//     behaviour (AGY r1 Low on PR #1886). Explicit 0 rejects (#9899):
//     1..255 plus canonical unsigned digits.
//   - key: 0..4294967295 canonical unsigned digits (#9899); 0 is unkeyed.
//     Native GRE decap requires the K bit clear for key 0; K-present/0 is
//     distinct from unkeyed. Nonzero GRE keys use the 32-bit IKey/OKey field.
//   - keepalive: typed 0..32767 seconds (0 = disabled). An unbounded
//     value overflowed time.Duration(sec)*time.Second (int64 ns) at the
//     runtime probe/ticker multiply and could wrap non-positive →
//     time.NewTicker panic → xpfd crash (#5705). 32767 s matches the
//     de-facto GRE keepalive ceiling and is far under the int64-ns
//     overflow; the runtime also clamps (pkg/routing/tunnel.go
//     clampKeepaliveIntervalSec) as defense-in-depth.
//   - keepalive-retry: typed 1..255 (#9157). It WAS deliberately untyped, on
//     the rationale that it is "a pass-through count consumed by the keepalive
//     prober only when > 0; never a Duration multiply". That rationale is
//     accurate and it answers a DIFFERENT question: it rules out the #5705
//     OVERFLOW, and the harm here is REACHABILITY. `keepaliveTick` transitions
//     the tunnel down at `state.Failures >= state.MaxRetries`
//     (pkg/routing/tunnel_keepalive_runner.go), Failures increments once per
//     probe tick, and the runner normalizes only `<= 0 -> 3`
//     (startKeepalive) — so `keepalive-retry 99999999999` committed clean and
//     left dead-peer detection permanently unreachable: the tunnel is never
//     declared down and traffic keeps being handed to a dead peer, with the
//     configured value rendered back by `show configuration`. The `abc` row is
//     the other half: a typo'd value became the silent default 3 rather than a
//     commit error, because compiler_interfaces.go discards the strconv error.
//     1..255 is Junos's own range for this leaf; 0 is rejected rather than
//     silently meaning "the default 3".
func tunnelSchemaChildren() map[string]*schemaNode {
	return map[string]*schemaNode{
		"source": {
			desc:          "Tunnel source address",
			args:          1,
			placeholder:   "<address>",
			valueType:     ValueIPAddress,
			valueDesc:     "Tunnel source IP address (IPv4 or IPv6)",
			valueExamples: []string{"10.0.2.10", "2001:db8::1"},
			validator:     ValidateTunnelEndpoint,
			children:      nil,
		},
		"destination": {
			desc:          "Tunnel destination address",
			args:          1,
			placeholder:   "<address>",
			valueType:     ValueIPAddress,
			valueDesc:     "Tunnel destination IP address (IPv4 or IPv6)",
			valueExamples: []string{"192.0.2.1", "2001:db8::2"},
			validator:     ValidateTunnelEndpoint,
			children:      nil,
		},
		"mode": {
			desc:        "Tunnel mode",
			args:        1,
			placeholder: "<mode>",
			valueType:   ValueEnumOf,
			valueDesc:   "Tunnel encapsulation mode",
			// "ip6gre" FIRST, deliberately. The #2419 compact/block census
			// synthesises its probe values from valueExamples[0] and [1], and
			// the compact spelling of this site is compact-BLIND: the value is
			// dropped and Mode falls back to the parser's default, which is
			// "gre". An examples list starting with "gre" makes the dropped
			// value and the fallback identical, so the divergence reads as
			// EQUIVALENT and the inventory entry looks stale — a fixture that
			// uses the value the bug falls back to (#2419 stays open here).
			valueExamples: []string{"ip6gre", "gre"},
			validator:     ValidateEnum(TunnelModeNames),
			children:      nil,
		},
		"key": {
			desc:          "Tunnel key",
			args:          1,
			placeholder:   "<key>",
			valueType:     ValueInteger,
			valueDesc:     "GRE key (0 = unkeyed; nonzero 32-bit key; K-present/0 is distinct, canonical digits)",
			valueExamples: []string{"100"},
			validator:     validateInterfaceNumeric9899(0, 4294967295),
			children:      nil,
		},
		"ttl": {
			desc:          "Time to live",
			args:          1,
			placeholder:   "<number>",
			valueType:     ValueInteger,
			valueDesc:     "Tunnel TTL (1..255; omitted = use the default 64, one wire byte, canonical digits)",
			valueExamples: []string{"64"},
			validator:     validateInterfaceNumeric9899(1, 255),
			children:      nil,
		},
		"clear-dont-fragment-bit": {
			desc:     "Clear the GRE outer IPv4 Don't Fragment bit (default: copy inner DF)",
			children: nil,
		},
		"sequence-numbers": {
			desc:     "Enable RFC 2890 GRE sequence numbers on encap and decap validation",
			children: nil,
		},
		"keepalive": {
			desc:          "Keepalive interval",
			args:          1,
			placeholder:   "<seconds>",
			valueType:     ValueInteger,
			valueDesc:     "Keepalive interval in seconds (0..32767; 0 = disabled). Bounded to keep time.Duration(sec)*time.Second from overflowing int64 ns (#5705)",
			valueExamples: []string{"0", "10", "30"},
			validator:     ValidateInteger(0, 32767),
			children:      nil,
		},
		"keepalive-retry": {
			desc:        "Keepalive retry count",
			args:        1,
			placeholder: "<number>",
			valueType:   ValueInteger,
			valueDesc: "Consecutive failed keepalive probes before the tunnel is declared " +
				"down (1..255, Junos range; default 3). Bounded so `Failures >= MaxRetries` " +
				"stays REACHABLE — an unbounded count makes the dead-peer check in " +
				"pkg/routing/tunnel_keepalive_runner.go never fire (#9157)",
			valueExamples: []string{"3", "5"},
			validator:     ValidateInteger(1, 255),
			children:      nil,
		},
		// packedTail (#9172 V044): the compiler reads the packed tail
		// (packedTunnelRoutingInstance8936), so the commit gate validates it:
		// a packed `routing-instance destination;` with no name is refused
		// exactly as the braced `routing-instance { destination; }` is.
		"routing-instance": {desc: "Routing instance", packedTail: true, children: map[string]*schemaNode{
			"destination": {desc: "Destination routing instance", args: 1, placeholder: "<name>", children: nil},
		}},
		"wireguard": wireguardSchemaNode(),
	}
}

// wireguardSchemaNode returns the config-mode schema subtree for the
// `tunnel wireguard { ... }` stanza (#1432 S2a). Minimal generic
// surface — listen-port / private-key / peer{public-key, allowed-ips,
// endpoint, persistent-keepalive}. See parseTunnelWireguard in
// compiler_interfaces.go for the matching parse.
//
// #1319 PR 3: listen-port and persistent-keepalive carry exactly the
// bounds the compiler enforces SILENTLY today — parseTunnelWireguard
// accepts only 1..65535 (compiler_interfaces.go:689) and
// parseTunnelWireguardPeer only 0..65535 (:720), dropping anything else
// without a trace. The typed leaves turn that silent drop into a commit
// rejection.
func wireguardSchemaNode() *schemaNode {
	return &schemaNode{
		desc: "WireGuard tunnel parameters",
		children: map[string]*schemaNode{
			"listen-port": {
				desc:          "UDP listen port",
				args:          1,
				placeholder:   "<port>",
				valueType:     ValueInteger,
				valueDesc:     "UDP listen port (1..65535)",
				valueExamples: []string{"51820"},
				validator:     ValidateInteger(1, 65535),
				children:      nil,
			},
			"private-key":      {desc: "Local static private key (base64 or hex)", args: 1, placeholder: "<key>", children: nil},
			"private-key-file": {desc: "Path to 0600 file containing local static private key", args: 1, placeholder: "<path>", children: nil},
			// peer is a NAMED-INSTANCE container keyed by the peer's
			// public key (#1434 multi-peer): `peer <public-key> { ... }`.
			// Modeled on vrrp-group (args:1 with a child block). A WG
			// tunnel may carry N peers; the identity IS the pubkey, so
			// it moves to the instance arg (no separate public-key
			// child). The compiler hard-rejects duplicate pubkeys at
			// commit (schema_walk.go validateWireguardPeers).
			"peer": {desc: "WireGuard peer (keyed by public key, base64 or hex)", args: 1, placeholder: "<public-key>", children: map[string]*schemaNode{
				"allowed-ips": {desc: "Peer allowed IPs (CIDR)", args: 1, multi: true, placeholder: "<prefix>", valueType: ValueCIDR, valueDesc: "Peer allowed prefix (CIDR, e.g. 10.0.0.0/8 or 2001:db8::/48)", valueExamples: []string{"10.0.0.0/8", "2001:db8::/48"}, validator: ValidateWGAllowedIPPrefix, children: nil, allChildKeysAreValues: true, refuseNonLeafBlockChildren: true},
				"endpoint":    {desc: "Peer endpoint (ip:port)", args: 1, placeholder: "<ip:port>", children: nil},
				"persistent-keepalive": {
					desc:          "Persistent keepalive seconds",
					args:          1,
					placeholder:   "<seconds>",
					valueType:     ValueInteger,
					valueDesc:     "Persistent keepalive interval in seconds (0..65535; 0 = disabled)",
					valueExamples: []string{"25"},
					validator:     ValidateInteger(0, 65535),
					children:      nil,
				},
				"preshared-key":      {desc: "Per-peer preshared key (base64 or hex)", args: 1, placeholder: "<key>", children: nil},
				"preshared-key-file": {desc: "Path to 0600 file containing per-peer preshared key", args: 1, placeholder: "<path>", children: nil},
			}},
		},
	}
}

// interfaceDynamicDNSSchema returns the config-mode schema for a per-family
// Surface A router/interface-address DDNS binding (#2691 P2, plan §5.9):
// `interfaces <if> unit <n> family <af> dynamic-dns { provider X; hostname Y;
// address-source dhcp; ttl 300; }`. A fresh tree per call so the inet and inet6
// parents do not share a mutable map. The provider name stays untyped so a
// valid value is not rejected at commit; the engine warn-validates the provider
// reference + binding at commit (validateSurfaceADDNSWarnings) and is fail-open
// at runtime. The hostname leaf IS typed (#2779): the publish path silently
// rewrites a non-LDH / empty-label name to a DIFFERENT public DNS name, so a
// name that would be structurally transformed is rejected at commit via
// ValidateDDNSHostname rather than published wrong with no error.
func interfaceDynamicDNSSchema() *schemaNode {
	return &schemaNode{desc: "Publish this interface address via Dynamic DNS (Surface A, #2691)", packedStatements: true, children: map[string]*schemaNode{
		"provider": {desc: "system services dynamic-dns provider to publish through", args: 1, placeholder: "<provider-name>", children: nil},
		"hostname": {
			desc:        "FQDN to publish for this interface address",
			args:        1,
			placeholder: "<fqdn>",
			// #2779: the publish path (surfaceAName -> sanitizeFQDN) silently
			// rewrites a hostname containing non-LDH characters / empty labels
			// to a DIFFERENT public DNS name. For router-owned Surface A the
			// hostname is operator intent, so reject a name that would be
			// structurally transformed at commit instead of publishing the
			// wrong name with no error. Case + a single trailing dot are
			// accepted (benign canonicalization).
			valueType: ValueHostname,
			valueDesc: "FQDN to publish (LDH labels only: letters, digits, hyphens)",
			validator: ValidateDDNSHostname,
			children:  nil,
		},
		"address-source": {
			desc:          "Where this interface's current address is observed",
			args:          1,
			valueType:     ValueEnumOf,
			valueDesc:     "Address source (interface | dhcp | checkip)",
			valueExamples: []string{"interface", "dhcp", "checkip"},
			validator:     ValidateEnum([]string{"interface", "dhcp", "checkip"}),
			children:      nil,
		},
		"ttl": {
			desc:          "TTL (seconds) for the published A/AAAA record (default 300)",
			args:          1,
			valueType:     ValueInteger,
			valueDesc:     "Record TTL in seconds (>= 1; default 300 when unset)",
			valueExamples: []string{"300", "3600"},
			validator:     ValidateIntegerMin(1),
			children:      nil,
		},
		"source-address": {
			desc: "Source address to bind the UPDATE socket to (overrides the provider's)",
			args: 1,
			// #2780: the runtime feeds source-address to netip.ParseAddr
			// (pkg/ddns/backend_bind.go resolveBindConfig). A free-form value
			// that does not parse is a hard error there, so the backend falls
			// back to a no-op for that scope and the binding silently stops
			// emitting UPDATEs. Reject a non-IP literal at commit (reusing the
			// GRE/tunnel ValidateIPAddress) instead of committing garbage that
			// disables the scope at runtime. A bare IP only — no prefix length.
			valueType: ValueIPAddress,
			valueDesc: "Source IP literal to bind the UPDATE socket to (v4 or v6, no prefix)",
			validator: ValidateIPAddress,
			children:  nil,
		},
	}}
}
