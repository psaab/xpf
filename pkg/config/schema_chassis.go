package config

// schema_chassis.go carries the `chassis` subtree of the config-mode
// grammar SSOT (#1891 domain split) — chassis cluster, redundancy
// groups, and RETH configuration. The root composition, the schemaNode
// type, and the split rationale live in schema.go.

var schemaChassis = &schemaNode{desc: "Chassis configuration", children: map[string]*schemaNode{
	// #1319 PR 2 typed leaves (chassis cluster subsystem). Fields-only
	// annotations — no children/args/multi changes, so SetPath flat-set
	// grouping is untouched (TestSetPathGrouping_Golden). Range policy:
	// the binding bound is what the xpf runtime actually consumes
	// (narrowest binary encoding / explicit clamp), checked against
	// Junos vSRX ranges second; deliberate Junos divergences are called
	// out per leaf because xpf's own defaults sit OUTSIDE the Junos
	// ranges for several knobs (the killed Phase-3a plan copied Junos
	// ranges blindly and would have rejected deployed configs).
	// Instance-name slots (`redundancy-group <id>`, the RG-scoped
	// `node <id>`) are NOT value slots — the walker's compiler-faithful
	// contract consumes identity tokens without validation; typing them
	// needs a new walker feature (deferred, see docs/config-schema.md).
	"cluster": {desc: "Chassis cluster (high-availability) configuration", children: map[string]*schemaNode{
		// One byte of the RETH virtual MAC 02:bf:72:CC:RR:(2*reth-index+node).
		// The cluster-id byte remains bounded to 0..255; 256+ would alias MACs.
		// Heartbeat wire is uint16 (heartbeat.go:128), so the MAC byte
		// is the narrowest consumer. Junos vSRX: 0..255 (0 = disabled).
		// Deployed: 22 (docs/ha-cluster-userspace.conf:64).
		"cluster-id": {
			desc:          "Cluster identifier (0..255; one byte of the RETH virtual MAC)",
			args:          1,
			valueType:     ValueInteger,
			valueDesc:     "Cluster identifier (0..255; one byte of the RETH virtual MAC)",
			valueExamples: []string{"1"},
			validator:     ValidateInteger(0, 255),
			children:      nil,
		},
		// xpf clusters are strictly two-node: heartbeat NodeID is uint8
		// but every owner/peer decision (SlotToNodeID FPC mapping,
		// election peer model) assumes 0|1. Junos vSRX: node 0..1.
		"node": {
			desc:          "Node identifier (0..1)",
			args:          1,
			valueType:     ValueInteger,
			valueDesc:     "Node identifier (0..1)",
			valueExamples: []string{"0", "1"},
			validator:     ValidateInteger(0, 1),
			children:      nil,
		},
		// Junos vSRX reth-count range 1..MaxRethCount. Compiled verbatim
		// (compiler_system.go) and consumed for display (`show chassis
		// cluster information`, pkg/cli/cli_show_cluster.go:182).
		"reth-count": {
			desc:          "Number of RETH interfaces (1..128)",
			args:          1,
			valueType:     ValueInteger,
			valueDesc:     "Number of RETH interfaces (1..128)",
			valueExamples: []string{"2"},
			validator:     ValidateInteger(1, MaxRethCount),
			children:      nil,
		},
		// Milliseconds. xpf-DIVERGENT from Junos (1000..2000 ms): the
		// xpf default is 100 ms (cluster.DefaultHeartbeatInterval,
		// pkg/cluster/heartbeat.go:38) and deployed clusters run 200 ms
		// (docs/ha-cluster-userspace.conf:66) — the Junos floor would
		// reject xpf's own default scale. Runtime truth: any value > 0
		// is honored (group_state.go:55); 0 is rejected here because
		// the runtime silently substitutes the default for it (the
		// silent-coerce trap this gate exists to close). Upper bound is
		// the only genuine runtime ceiling — MaxDurationMillis, above
		// which the time.Duration(ms)*time.Millisecond conversion
		// (group_state.go:56) overflows negative and the heartbeat
		// sender ticker panics. No schema-only cap (Codex, PR #1845).
		"heartbeat-interval": {
			desc:          "Heartbeat send interval in milliseconds (default 100)",
			args:          1,
			valueType:     ValueInteger,
			valueDesc:     "Heartbeat send interval in milliseconds (>= 1; xpf default 100, Junos allows 1000..2000)",
			valueExamples: []string{"100", "200", "1000"},
			validator:     ValidateInteger(1, MaxDurationMillis),
			children:      nil,
		},
		// Missed-heartbeat count before the peer is declared lost.
		// xpf-DIVERGENT from Junos (3..8): xpf's default is 5
		// (cluster.DefaultHeartbeatThreshold, heartbeat.go:41) and the
		// runtime honors any value > 0 (group_state.go:58) — a plain
		// int counter, never wire-encoded. Min-only per runtime truth
		// (Codex, PR #1845; the earlier 255 cap was schema-only). 0
		// rejected (silently means default at runtime).
		"heartbeat-threshold": {
			desc:          "Missed heartbeats before the peer is declared lost (default 5)",
			args:          1,
			valueType:     ValueInteger,
			valueDesc:     "Missed heartbeats before peer is declared lost (>= 1; xpf default 5, Junos allows 3..8)",
			valueExamples: []string{"3", "5", "8"},
			validator:     ValidateIntegerMin(1),
			children:      nil,
		},
		"control-link-recovery": {desc: "Control link recovery (accepted for Junos compatibility; no runtime effect)", children: nil},
		// #7441: the operator-declared posture that lets a keyed node EVICT a
		// session-sync connection which was admitted while unkeyed and has not
		// upgraded (#6628). It is a declaration, not an inference, because the
		// discriminator does not exist on the wire: a hostile peer declines the
		// upgrade by staying silent, and that is indistinguishable from a
		// legitimate peer which is keyed but running an older, pre-#6628 build.
		// The operator knows the one thing neither node can observe — whether the
		// cluster is homogeneous — so the operator supplies it.
		//
		// NODE-LOCAL and deliberately NOT carried by config-sync: an
		// unauthenticated session-sync stream's frames reach handleConfigPayload
		// (readAuthed() gates trailer VERIFICATION only, so an unauthenticated
		// connection is a pass-through), and handleConfigSync refuses a push only
		// on the RG0 primary — a standby accepts. A posture flag carried in synced
		// config would therefore be clearable by the very connection it exists to
		// evict. preserveNodeLocalChassis (pkg/daemon) pins it across every
		// peer-sync apply. Set it per node, on each node.
		"strict-session-auth": {desc: "Evict a session-sync connection that has not authenticated (node-local; set once both nodes are keyed and on a #6628-capable build)", children: nil},
		// #4107: shared PSK authenticating the cluster control channel.
		// When set on BOTH nodes, cluster heartbeat/election messages are
		// signed with HMAC-SHA256 and a forged/unauthenticated heartbeat
		// is rejected (dual-accept during a rolling upgrade so a
		// mixed-version cluster does not split). The SAME key on both
		// nodes — ${node}-agnostic, synced by config-sync. Secret-typed
		// (compiler_system.go) so it is redacted in every show/log/JSON
		// path; the value token is masked as ##SECRET-DATA## in raw-AST
		// renders because the leaf keyword is `authentication-key`
		// (ast_redact.go). Untyped value slot, mirroring the OSPF/IS-IS/
		// RIP/interface authentication-key leaves.
		"authentication-key": {desc: "Shared PSK authenticating cluster control messages (HMAC-SHA256; same key on both nodes)", args: 1, placeholder: "<key>", children: nil},
		// #6630: a SECOND key this node accepts but never signs with, so a
		// PSK rotation can be rolled one node at a time without losing
		// heartbeat liveness. Same Secret + ##SECRET-DATA## treatment; the
		// keyword is in ast_redact.go's secret set in its own right.
		"additional-authentication-key": {desc: "Second PSK ACCEPTED (never signed with) so a key rotation can roll node-by-node; remove it to finalize", args: 1, placeholder: "<key>", children: nil},
		// control-ports fpc/port: NOT typed — compileChassis never
		// reads control-ports (compiled-leaf-only invariant).
		"control-ports": {desc: "Control port assignments (accepted for Junos compatibility; ignored)", children: map[string]*schemaNode{
			"fpc": {desc: "FPC slot for the control port (ignored)", args: 1, placeholder: "<slot>", closedWorld: true, children: map[string]*schemaNode{
				"port": {desc: "Control port number on the FPC (ignored)", args: 1, placeholder: "<port>", children: nil},
			}},
		}},
		// Interface / address leaves stay untyped until the interfaces
		// subsystem PR introduces the IP/identifier value types.
		"control-interface":   {desc: "Control link interface for heartbeats and cluster sync", args: 1, placeholder: "<interface>", children: nil},
		"peer-address":        {desc: "Cluster peer IP address on the control link", args: 1, placeholder: "<address>", children: nil},
		"fabric-interface":    {desc: "Fabric link interface for session sync and cross-chassis forwarding", args: 1, placeholder: "<interface>", children: nil},
		"fabric-peer-address": {desc: "Cluster peer IP address on the fabric link", args: 1, placeholder: "<address>", children: nil},
		// #7448: the second fabric link. Compiled since dual-fabric landed
		// (clusterStatements, compiler_chassis_cluster_packed.go; the
		// completeness warning in compiler_validate_warn.go pairs them), but
		// never declared here -- so they committed fine and were invisible to
		// `?` help and tab completion, the only two `chassis cluster`
		// statements of which that was true.
		// TestChassisClusterSchemaAndSplitterAgree_7448 now binds the two sets.
		"fabric1-interface":               {desc: "Second fabric link interface for session sync and cross-chassis forwarding", args: 1, placeholder: "<interface>", children: nil},
		"fabric1-peer-address":            {desc: "Cluster peer IP address on the second fabric link", args: 1, placeholder: "<address>", children: nil},
		"fabric-interface-authenticated":  {desc: "Attest that MACsec/802.1X link authentication is actually configured on the fabric link by the operator plant (xpf implements neither). Under security flow require-authenticated-fabric-stamps, stamps on this link are then TRUSTED (#16023). Never set it for a link that is merely direct-attached or dedicated: use fabric-interface-private (#18719)", children: nil},
		"fabric1-interface-authenticated": {desc: "Attest that MACsec/802.1X link authentication is actually configured on the second fabric link (#16023); stamps on it are then trusted under require-authenticated-fabric-stamps. For a merely direct-attached or dedicated link use fabric1-interface-private (#18719)", children: nil},
		"fabric-interface-private":        {desc: "Acknowledge that the fabric link is an isolated two-peer L2 domain (direct-attached, or a dedicated VLAN/bridge). Silences only the #10105 zone-stamp commit reminder; it is NOT authentication and never makes stamps trusted (#18719)", children: nil},
		"fabric1-interface-private":       {desc: "Acknowledge that the second fabric link is an isolated two-peer L2 domain. Silences only the #10105 commit reminder for that link; NOT authentication (#18719)", children: nil},
		"configuration-synchronize":       {desc: "Synchronize committed configuration from primary to secondary", children: nil},
		"nat-state-synchronization":       {desc: "NAT state synchronization (accepted for Junos compatibility; no runtime effect)", children: nil},
		"ipsec-session-synchronization":   {desc: "Synchronize IPsec SAs to the cluster peer", children: nil},
		"dhcp-lease-synchronization":      {desc: "Synchronize DHCP-server leases to the cluster peer (held on standby, seeded into Kea on takeover)", children: nil},
		// Milliseconds, xpf extension (default 30, pkg/vrrp/vrrp.go).
		// Both bounds are runtime-derived from the VRRPv3 encoding:
		// the ms value is integer-divided to centiseconds
		// (pkg/vrrp/instance.go:915), so <10 ms encodes as Max Advert
		// Int 0 on the wire; the wire field is 12 bits (RFC 5798,
		// packet.go:48-49 masks with 0x0FFF), so the last value that
		// still encodes to the max 4095 cs is 40959 (40959/10 = 4095)
		// and 40960 is the first that aliases (4096 & 0x0FFF = 0).
		// 10..40959 is exactly the encodable range; non-multiples of
		// 10 floor to the same centisecond the runtime sends.
		"reth-advertise-interval": {
			desc:          "VRRP advertisement interval for RETH instances (milliseconds, default 30)",
			args:          1,
			valueType:     ValueInteger,
			valueDesc:     "RETH VRRP advertisement interval in milliseconds (10..40959; default 30)",
			valueExamples: []string{"30", "100"},
			validator:     ValidateInteger(10, 40959),
			children:      nil,
		},
		// #19101: on the userspace dataplane (the only runtime path since #1476),
		// rt.Close() stops and reaps the helper, so transit forwarding pauses
		// across the stop/start gap and ResignForPlannedShutdown still hands RGs
		// to a live peer. The knob preserves pinned BPF maps and XDP attachments
		// instead of full teardown (and leaves kernel-transit sysctls/barrier
		// untouched); pinned rg_active is not inherited as ownership (#19093).
		"hitless-restart": {desc: "Preserve pinned BPF maps and XDP links across daemon shutdown instead of full teardown (userspace helper still stops so transit pauses, and RGs still resign to a live peer; HA default is fail-closed)", children: nil},
		// xpf extension. Only the two values below are acted on by the
		// runtime (pkg/cluster/heartbeat_manager.go handlePeerTimeout); any
		// other string compiled silently no-ops — the enum closes that.
		//
		// "disable-rg" is best-effort and UNACKNOWLEDGED: the fence is sent
		// after the local election and never gates ownership.
		// "disable-rg-confirmed" (#7147) sends a sequenced fence BEFORE the
		// election and waits, bounded and fail-open, for the peer to confirm
		// it disabled every redundancy group. Both are kept because they are
		// genuinely different trades, and "disable-rg" must not change
		// behaviour for configs already deployed against it.
		"peer-fencing": {
			desc:          "Fencing action sent to the peer when its heartbeats are lost (disable-rg, disable-rg-confirmed)",
			args:          1,
			valueType:     ValueEnumOf,
			valueDesc:     "Fencing action on heartbeat timeout (disable-rg = best-effort, disable-rg-confirmed = wait for peer acknowledgement)",
			valueExamples: []string{"disable-rg", "disable-rg-confirmed"},
			validator:     ValidateEnum([]string{"disable-rg", "disable-rg-confirmed"}),
			children:      nil,
		},
		// Milliseconds, xpf extension. 0 = immediate takeover once
		// ready (cluster.DefaultTakeoverHoldTime, manager.go:243);
		// negative is warned-and-ignored at runtime (group_state.go:70)
		// and rejected here. Runtime truth: any positive duration is
		// honored (group_state.go:74), so the only ceiling is
		// MaxDurationMillis — the time.Duration(ms)*time.Millisecond
		// overflow point (group_state.go:75). The earlier 1 h cap was
		// schema-only and removed (Codex, PR #1845).
		"takeover-hold-time": {
			desc:          "Extra delay before takeover in milliseconds (0 = immediate)",
			args:          1,
			valueType:     ValueInteger,
			valueDesc:     "Extra delay before takeover in milliseconds (>= 0; 0 = immediate)",
			valueExamples: []string{"0", "5000"},
			validator:     ValidateInteger(0, MaxDurationMillis),
			children:      nil,
		},
		"no-reth-vrrp":           {desc: "Disable VRRP on RETH interfaces (election over the control link only)", children: nil},
		"private-rg-election":    {desc: "Elect RG primaries over the control link without RETH VRRP (default)", children: nil},
		"no-private-rg-election": {desc: "Disable private RG election (use legacy RETH VRRP election)", children: nil},
		"redundancy-group": {desc: "Redundancy group", args: 1, placeholder: "<group-id>", children: map[string]*schemaNode{
			// #17820: every RG `node` statement requires an explicit election
			// priority. The typed child validates a present value; the AST
			// shape gate enforces presence across nested, packed, and flat-set
			// forms because the schema walker cannot require an instance child.
			"node": {desc: "Per-node settings for this redundancy group", args: 1, placeholder: "<node-id>", closedWorld: true, children: map[string]*schemaNode{
				// Junos vSRX: 1..254. Runtime-binding: the priority
				// feeds VRRP and is truncated to uint8 on the wire
				// (pkg/vrrp/instance.go:918); 255 is the RFC 5798
				// IP-owner reserved value (instance.go:256) and 0 is
				// treated as unset (vrrp.go pri==0 → default 100) —
				// both excluded. Heartbeat carries uint16 but VRRP is
				// the narrow consumer. Deployed: 200/100.
				"priority": {
					desc:          "Node priority for primary election (1..254; higher wins)",
					args:          1,
					valueType:     ValueInteger,
					valueDesc:     "Node priority for primary election (1..254; higher wins)",
					valueExamples: []string{"100", "200", "254"},
					validator:     ValidateInteger(1, 254),
					children:      nil,
				},
			}},
			// Runtime truth: a configured count > 0 drives the GARP/NA
			// burst length (pkg/vrrp/instance.go GARP loop, pkg/daemon
			// directSendGARPs, pkg/cluster/garp.go SendGratuitousARPBurstGated
			// — all only special-case <= 0 to the default). Min-only per
			// the no-schema-only-caps doctrine (Codex, PR #1845) — Junos
			// caps at 16, but enforcing that here would reject configs
			// the runtime executes fine; a sanity cap belongs in the
			// runtime first. #5695 (codex-182 M16) added that runtime
			// sanity cap: pkg/vrrp sendGARP and pkg/daemon directSendGARPs
			// clamp the effective count to config.GratuitousARPBurstClamp
			// (32, 2x the Junos max) so an unbounded count can no longer
			// fan a per-VIP raw-socket exhaustion burst on failover. The
			// commit path stays doctrine-aligned: a count over the clamp
			// is ACCEPTED but WARNS (validateGratuitousARPCountAST), never
			// hard-rejected. Deployed: 8.
			"gratuitous-arp-count": {
				desc:          "Gratuitous ARP/NA burst count on failover (default 3)",
				args:          1,
				valueType:     ValueInteger,
				valueDesc:     "Gratuitous ARP/NA burst count on failover (>= 1; default 3, Junos allows 1..16)",
				valueExamples: []string{"3", "8", "16"},
				validator:     ValidateIntegerMin(1),
				children:      nil,
			},
			"preempt": {desc: "Allow a higher-priority node to preempt the primary role", children: nil},
			// #6663: declared here because compileChassis has always
			// compiled it (redundancyGroupStatements -> compileRGStrictVIPOwnership).
			// The gap was NOT a commit rejection — the redundancy-group subtree
			// is open-world, so the statement committed and took effect — it was
			// a COMPLETION gap: `set chassis cluster redundancy-group 1 ?` never
			// offered it, so an operator could not discover from the CLI a knob
			// the compiler implements. Valueless flag, same shape as `preempt`
			// above, which it sits beside in the dispatch table.
			"strict-vip-ownership": {desc: "Only the VRRP master may hold the redundancy group's VIPs", children: nil},
			"allow-degraded-routing-takeover": {
				desc:     "Allow planned failover when dynamic routing evidence is unavailable",
				children: nil,
			},
			// interface-monitor weight is NOT typed here: the
			// `<ifname> weight <n>` tokens pack inline into one leaf
			// (children==nil here); typing the weight would require a
			// children/wildcard map, which flips SetPath's
			// replace-vs-container grouping — forbidden by the
			// fields-only rule. Its 0..255 range is instead enforced on
			// the COMPILED *Config by validateChassisClusterStrict
			// (compiler_validate_strict_chassis.go, #6549), the same
			// place the #4434 RG-id and #4880 node-priority wire-width
			// gates live — which covers BOTH parser shapes at once
			// rather than only the flat-set one a typed leaf would see.
			// Mirrors the vrrp `priority-cost` deferral
			// (schema_interfaces.go). See docs/config-schema.md.
			"interface-monitor": {desc: "Deduct weight from the redundancy group while a monitored interface is down", children: nil},
			"ip-monitoring": {desc: "Probe monitored IPs and deduct weight on failure", children: map[string]*schemaNode{
				// Junos vSRX: 0..255. Weight subtracted from the RG
				// weight, which starts at 255 (group_state.go:29,
				// SetMonitorWeight election.go:324); heartbeat monitor
				// entries carry weight as uint8.
				//
				// #6549 left these leaves to this ValidateInteger alone,
				// on the reasoning that a typed leaf covers them. #6588
				// showed that is only true for the shapes the schema
				// WALKER reaches: SchemaValidate descends setSchema, so a
				// PACKED statement (`ip-monitoring family inet 10.0.1.1
				// weight -100;`, written directly under redundancy-group)
				// sits below its depth and no validator fires. That was
				// harmless while the packed spelling compiled to nothing;
				// once #6588 made it compile, these leaves gained the same
				// compiled-int gate their interface-monitor sibling has, in
				// validateChassisClusterStrict — the one layer all three
				// spellings pass through. This ValidateInteger remains the
				// earlier, better-worded rejection for the flat-set path.
				// Both are downgraded on the tolerant load / peer-sync
				// paths (#1960 no-brick), so an out-of-range value can
				// still REACH runtime, where pkg/cluster bounds it:
				// Monitor.ipTargetWeight and the aggregate branch of
				// desiredRGIPDebts (which also protects the cumulative
				// global-threshold sum a negative weight would otherwise
				// mask), plus the Manager.SetMonitorWeight chokepoint.
				"global-weight": {
					desc:          "Weight deducted when monitored IPs fail; defaults to 255 when omitted (0..255)",
					args:          1,
					valueType:     ValueInteger,
					valueDesc:     "Weight deducted when monitored IPs fail (0..255; default 255 when omitted)",
					valueExamples: []string{"255"},
					validator:     ValidateInteger(0, 255),
					children:      nil,
				},
				// Junos vSRX: 0..255. Compiled verbatim
				// (compiler_system.go IPMonitoring.GlobalThreshold).
				"global-threshold": {
					desc:          "Cumulative failure weight that triggers failover (0..255)",
					args:          1,
					valueType:     ValueInteger,
					valueDesc:     "Cumulative failure weight that triggers failover (0..255)",
					valueExamples: []string{"100"},
					validator:     ValidateInteger(0, 255),
					children:      nil,
				},
				"family": {desc: "Address family of monitored IPs", compoundKey: true, children: map[string]*schemaNode{
					"inet": {desc: "IPv4 monitored addresses", wildcard: &schemaNode{desc: "Monitored IPv4 address", placeholder: "<address>", children: map[string]*schemaNode{
						// Junos vSRX: 0..255. 0 = inherit global-weight
						// (pkg/cluster/monitor.go pollIPMonitors).
						"weight": {
							desc:          "Weight deducted when this IP fails (0 = use global-weight)",
							args:          1,
							valueType:     ValueInteger,
							valueDesc:     "Weight deducted when this IP fails (0..255; 0 = use global-weight)",
							valueExamples: []string{"100", "255"},
							validator:     ValidateInteger(0, 255),
							children:      nil,
						},
						// #15038: bind the probe to this unit; the primary
						// probes from the unit VIP, the secondary from
						// secondary-ip-address.
						"interface": {
							desc:          "Logical interface unit the probe is bound to",
							args:          1,
							valueType:     ValueString,
							valueDesc:     "Logical interface unit (e.g. reth0.0)",
							valueExamples: []string{"reth0.0"},
							validator:     ValidateInterfaceName,
							children:      nil,
						},
						"secondary-ip-address": {
							desc:          "Source address a non-primary node uses for the probe",
							args:          1,
							valueType:     ValueIPAddress,
							valueDesc:     "IPv4 address held by the secondary node",
							valueExamples: []string{"10.0.0.3"},
							validator:     ValidateIPAddress,
							children:      nil,
						},
					}}},
				}},
			}},
		}},
	}},
	// #1956 bare-metal device-map (sibling of cluster, so per-node
	// apply-groups compose). Opt-in stable-identity managed allowlist:
	// binds host NICs by PCI/permanent-MAC to xpf logical names and
	// governs everything else via unmapped-interface-policy. Absent or
	// empty => positional mode (today's behavior). See
	// docs/bare-metal-device-map.md.
	"device-map": {desc: "Bare-metal stable-identity interface map (#1956)", children: map[string]*schemaNode{
		// `interface <logical-name>` is a named-instance container. The
		// identity token is the xpf/vSRX logical name (ge-0/0/3, fxp0);
		// keyValueType marks it typed so `?` completion shows the slot,
		// keyValidator validates the name shape at commit. The regular
		// valueType MUST stay unset (this is a container, not a leaf).
		"interface": {
			desc:             "Bind a host NIC to an xpf logical interface name",
			args:             1,
			placeholder:      "<logical-name>",
			keyValueType:     ValueIdentifier,
			keyValueDesc:     "xpf logical interface name (e.g. ge-0/0/3, fxp0)",
			keyValueExamples: []string{"ge-0/0/3", "fxp0"},
			keyValidator:     ValidateDeviceMapLogicalName,
			closedWorld:      true, // #9265
			children: map[string]*schemaNode{
				"pci": {
					desc:          "PCI bus address of the host NIC (primary identity key)",
					args:          1,
					valueType:     ValuePCIAddr,
					valueDesc:     "PCI bus address (DDDD:BB:DD.F, 4-8 hex domain digits; copy from `show chassis device-map candidates`)",
					valueExamples: []string{"0000:09:00.0", "10000:e1:00.0"},
					validator:     ValidatePCIAddr,
					children:      nil,
				},
				"mac": {
					desc:          "Permanent (factory) MAC of the host NIC (fallback identity key)",
					args:          1,
					valueType:     ValueMAC,
					valueDesc:     "Permanent MAC address (xx:xx:xx:xx:xx:xx; fallback when PCI moves)",
					valueExamples: []string{"00:11:22:33:44:55"},
					validator:     ValidateMAC,
					children:      nil,
				},
				"key": {
					desc:          "Identity resolution order (default pci-then-mac)",
					args:          1,
					valueType:     ValueEnumOf,
					valueDesc:     "Identity key order (pci-then-mac | mac-then-pci | pci | mac)",
					valueExamples: []string{"pci-then-mac", "mac"},
					validator: ValidateEnum([]string{
						"pci-then-mac", "mac-then-pci", "pci", "mac",
					}),
					children: nil,
				},
			},
		},
		"unmapped-interface-policy": {
			desc:          "Policy for NICs with no map entry (default leave-alone)",
			args:          1,
			valueType:     ValueEnumOf,
			valueDesc:     "Unmapped-NIC policy (leave-alone | manage-down)",
			valueExamples: []string{"leave-alone", "manage-down"},
			validator:     ValidateEnum([]string{"leave-alone", "manage-down"}),
			children:      nil,
		},
	}},
}}
