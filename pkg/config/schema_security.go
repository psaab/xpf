package config

import "fmt"

// schema_security.go carries the `security` and `applications` subtrees
// of the config-mode grammar SSOT (#1891 domain split). The root
// composition, the schemaNode type, and the split rationale live in
// schema.go; this file is a sibling aspect file in package config — NOT
// a subpackage — because setSchema is unexported and consumed
// in-package by schema_complete.go / schema_walk.go (two-SSOT doctrine,
// #1319).
// IPsec SA lifetime and DPD bounds are shared by schema validation, tolerant
// compilation, and strongSwan rendering.
const (
	MaxIPsecLifetimeSeconds    = 86400
	MinIPsecDPDIntervalSeconds = 1
	MaxIPsecDPDIntervalSeconds = 3600
	MinIPsecDPDThreshold       = 1
	MaxIPsecDPDThreshold       = 100
)

// Security-log enum value sets (#3349). Each MUST stay in sync with the
// corresponding runtime consumer so the commit-time validator accepts
// exactly the set the runtime applies — a value the validator allows but the
// runtime does not recognize would reintroduce the same silent-fallback bug
// the validator exists to close.
//
//   - syslogLogModes:   pkg/daemon/daemon_system.go (Mode == "event" enters
//     event mode; anything else is stream mode).
//   - syslogLogFormats: pkg/logging (syslog.go "sd-syslog" timestamp branch,
//     ringbuf.go "binary"/"structured" branches; "syslog"/"" => RFC 3164).
//   - syslogSeverities: aliases junosSyslogSeverities (schema_system.go) —
//     the full logging.ParseSeverity domain the runtime applies to a
//     `security log stream ... severity` via SyslogClient.MinSeverity
//     (daemon_system.go): emergency/alert/critical/error/warning/notice/
//     info/debug map to a MinSeverity threshold, plus any=>send-all and
//     none=>send-nothing (#5314). The two severity surfaces (this stream
//     leaf and the system-syslog `<facility> <severity>` leaf) MUST share
//     the one SSOT; before this the stream leaf carried a truncated
//     error/warning/info list that rejected critical/notice/debug/
//     emergency/alert/any/none — every one of which the runtime honors
//     (commit-rejects-valid, codex-179 C179-046).
//   - syslogFacilities: pkg/logging ParseFacilityChecked (#6830) — the
//     BSD names plus the documented Junos names in junosRemoteFacility;
//     every other name silently remaps to local0.
//   - syslogCategories: pkg/logging ParseCategory (all/session/policy/screen/
//     firewall; every other name => 0 = no filter = send ALL).
var (
	syslogLogModes   = []string{"event", "stream"}
	syslogLogFormats = []string{"binary", "sd-syslog", "structured", "syslog"}
	// syslogSeverities aliases the shared junosSyslogSeverities SSOT so the
	// stream-severity validator accepts exactly the logging.ParseSeverity
	// domain the runtime applies (C179-046). Do NOT re-list the tokens here.
	syslogSeverities = junosSyslogSeverities
	syslogFacilities = []string{
		"auth", "authorization", "change-log", "conflict-log",
		"daemon", "dfc", "firewall", "ftp",
		"interactive-commands", "kern", "kernel",
		"local0", "local1", "local2", "local3",
		"local4", "local5", "local6", "local7",
		"pfe", "syslog", "user",
	}
	syslogCategories = []string{"all", "firewall", "policy", "screen", "session"}
)

// securitySessionLogModes is the fixed set of session-logging tokens accepted
// by every session-log LIST surface (#3703): the per-policy `then log`, the
// deny-collapsed `then deny log`, `default-policy-log`, and
// `pre-id-default-policy then log`. It is the SSOT shared by the schema
// (sessionLogModeLeaf below) and the compiler readers (session log values are
// accumulated via firewallMatchValues and matched against these tokens).
var securitySessionLogModes = []string{"session-init", "session-close"}

// sessionLogModeLeaf builds the shared multi-value enum leaf for a session-log
// list surface (#3703). Before this the four surfaces modeled `log` /
// `default-policy-log` as CONTAINERS with session-init / session-close
// children, so a bracket / single-line list (`then log [ session-init
// session-close ]`) mis-nested the tail under the first token and the compiler
// readers dropped everything after session-init (the #2419 collapse class,
// unfixed on these leaves). Modeled here as a `multi && children == nil` typed
// enum leaf so:
//   - SetPath collapses ALL list values onto the one leaf's Keys (ast_edit.go
//     absorbs trailing non-sibling tokens for a multi value-tail leaf), and
//   - SchemaValidate (validateMultiValueLeaf) rejects an UNKNOWN token at
//     commit-check — strict on the operator commit path, downgraded to a
//     warning on the tolerant load / peer-sync path (#1960 no-brick) — instead
//     of the token being silently swallowed.
//
// children MUST stay nil: both the SetPath collapse (ast_edit.go:260) and the
// validateMultiValueLeaf dispatch (schema_walk.go:256) key on children == nil.
// The value-slot `?` completion surfaces the two modes via valueExamples, so
// dropping the container children does not lose completion coverage.
func sessionLogModeLeaf(desc string) *schemaNode {
	return &schemaNode{
		desc:          desc,
		args:          1,
		multi:         true,
		valueType:     ValueEnumOf,
		valueDesc:     "session-logging event",
		valueExamples: securitySessionLogModes,
		validator:     ValidateEnum(securitySessionLogModes),
		placeholder:   "<session-init|session-close>",
		children:      nil, refuseNonLeafBlockChildren: true,
	}
}

// addressBookEntryChildren15672 builds the entry grammar shared by the
// global book, a zone-local book, and a named address book (#15672).
// A factory (not a shared var) so each attachment point owns independent
// schemaNode maps. `description` is the BOOK-level description (args:1);
// the address-set `description` remains metadata-only inside each set.
func addressBookEntryChildren15672() map[string]*schemaNode {
	return map[string]*schemaNode{
		"description": {desc: "Address book description", args: 1, placeholder: "<text>", children: nil},
		"address":     {desc: "Named address (name and prefix)", args: 2, multi: true, placeholder: "<address-name>", children: nil},
		"address-set": {desc: "Address set name", args: 1, valueHint: ValueHintAddressName, placeholder: "<address-set-name>", closedWorld: true, children: map[string]*schemaNode{
			"address":     {desc: "Address to include in this set", args: 1, multi: true, placeholder: "<address-name>", children: nil},
			"address-set": {desc: "Nested address set to include", args: 1, multi: true, valueHint: ValueHintAddressName, placeholder: "<address-set-name>", children: nil},
			// NOT tagged scalar:true (#3332): AddressSet has no Description
			// field (types_security.go), so its metadata value is accepted
			// but not stored. parseAddressBookEntries still extracts any
			// address/address-set members packed after the description.
			"description": {desc: "Address set description", args: 1, placeholder: "<text>", children: nil},
		}},
	}
}

// gatewaySchemaNode builds the `gateway` grammar shared by `security ike`
// and `security ipsec` (#17172). A factory (not a shared var) so each
// attachment point owns independent schemaNode pointers: identity-keyed
// censuses (#8768 registry, #16163) must keep counting two paths. Before
// this, the two literals were hand-copied and diverged: `dead-peer-detection`
// set packedStatements only under `ike`, so the braced packed spelling
// `dead-peer-detection { interval 20 threshold 3; }` passed commit-check
// under `ike` and was false-rejected under `ipsec`.
func gatewaySchemaNode() *schemaNode {
	return &schemaNode{desc: "IKE gateway (VPN peer) name", args: 1, placeholder: "<gateway-name>", packedStatements: true, children: map[string]*schemaNode{
		"address":            {desc: "Remote gateway address(es)", args: 1, multi: true, placeholder: "<address>", children: nil},
		"local-address":      {desc: "Local IKE address", args: 1, placeholder: "<address>", children: nil},
		"ike-policy":         {desc: "IKE policy reference", args: 1, placeholder: "<policy-name>", children: nil},
		"external-interface": {desc: "External interface for IKE (derives local address)", args: 1, placeholder: "<interface-name>", children: nil},
		"local-certificate":  {desc: "Local certificate for IKE authentication", args: 1, placeholder: "<certificate-name>", children: nil},
		"version": {desc: "IKE version (v1-only|v2-only)", args: 1, placeholder: "<version>",
			valueType: ValueEnumOf, valueDesc: "IKE protocol version pin",
			valueExamples: []string{"v1-only", "v2-only"},
			validator:     ValidateEnum([]string{"v1-only", "v2-only"}), children: nil},
		"no-nat-traversal": {desc: "Disable NAT traversal (UDP encapsulation)", children: nil},
		"nat-traversal": {desc: "NAT traversal (enable|disable|force)", args: 1, placeholder: "<mode>",
			valueType: ValueEnumOf, valueDesc: "NAT traversal (UDP encapsulation) mode",
			valueExamples: []string{"enable", "disable", "force"},
			validator:     ValidateEnum([]string{"enable", "disable", "force"}), children: nil},
		// #4313 PR-C — closed-world flip. The Junos `dead-peer-detection`
		// grammar is LEAF-COMPLETE: exactly `always-send`, `optimized`,
		// `probe-idle-tunnel`, `interval <seconds>`, and `threshold <count>`
		// (all modeled), and the compiler (compiler_ipsec.go
		// parseDeadPeerDetectionNode) reads ONLY these five keywords.
		// always-send/optimized/probe-idle-tunnel are bare flags;
		// interval/threshold carry their value on the same statement line
		// (no nested block), so closed-world never descends into an AST
		// child — it cannot false-reject a valid config (#4191 class). A
		// typo (`intervl`) or garbage keyword under DPD is REJECTED at
		// strict commit instead of silently dropped; the tolerant
		// Load/SyncApply path downgrades to a warning (#1960).
		"dead-peer-detection": {desc: "Dead peer detection", packedStatements: true, closedWorld: true, children: map[string]*schemaNode{
			"always-send":       {desc: "Send DPD probes regardless of traffic", children: nil},
			"optimized":         {desc: "Optimized DPD probing", children: nil},
			"probe-idle-tunnel": {desc: "Probe idle tunnels", children: nil},
			"interval":          {desc: "DPD probe interval in seconds (default 10)", args: 1, valueType: ValueInteger, valueDesc: "Probe interval in seconds (1..3600)", valueExamples: []string{"10", "30"}, validator: ValidateInteger(MinIPsecDPDIntervalSeconds, MaxIPsecDPDIntervalSeconds), placeholder: "<seconds>", children: nil},
			"threshold":         {desc: "Failed-probe count before peer is dead (default 5)", args: 1, valueType: ValueInteger, valueDesc: "Failed-probe count (1..100)", valueExamples: []string{"5", "3"}, validator: ValidateInteger(MinIPsecDPDThreshold, MaxIPsecDPDThreshold), placeholder: "<count>", children: nil},
		}},
		// #15752 (G18-03): args:3 = type + optional qualifier + value.
		// Bare `distinguished-name` (type only, cert-derived DN) ends the
		// statement, so a packed sibling is never stolen as its value;
		// allowEmptyValue admits the bare form past the missing-args gate.
		"local-identity":  {desc: "Local IKE identity (type [qualifier] value; bare distinguished-name = cert DN)", args: 3, allowEmptyValue: true, identityBareDN: true, children: nil},
		"remote-identity": {desc: "Remote IKE identity (type [qualifier] value; bare distinguished-name = cert DN)", args: 3, allowEmptyValue: true, identityBareDN: true, children: nil},
		"dynamic": {desc: "Dynamic peer (peer has a dynamic IP and dials in). `hostname <fqdn>` is the IKE identity the peer presents (remote id @fqdn, responder-only remote_addrs = %any, #14590); a bare `dynamic` block marks a responder-only peer with no pinned identity (#2404)", children: map[string]*schemaNode{
			"hostname": {desc: "Dynamic peer IKE identity FQDN (presented identity, not DNS-resolved)", args: 1, scalar: true, placeholder: "<fqdn>", children: nil},
		}},
	}}
}

// hostInboundSchemaChildren builds the shared `host-inbound-traffic { ... }`
// child set used at BOTH the zone level and the per-interface override (#3362,
// #3703). system-services / protocols are multi-value value-tail leaves: a
// bracket / single-line / repeated list collapses ALL tokens onto the leaf's
// Keys (the #2419 contract) instead of dropping the tail. Their tokens remain
// untyped because the shared host_inbound_tokens.go SSOT validates compiled
// values; a node validator separately rejects unsupported nested value blocks.
func hostInboundSchemaChildren() map[string]*schemaNode {
	return map[string]*schemaNode{
		"system-services": {
			desc: "System services", args: 1, multi: true, absorbBareValues: true, placeholder: "<service>",
			children: nil, nodeValidator: validateHostInboundNestedValueChildren13106,
		},
		"protocols": {
			desc: "Protocols", args: 1, multi: true, absorbBareValues: true, placeholder: "<protocol>",
			children: nil, nodeValidator: validateHostInboundNestedValueChildren13106,
		},
	}
}

// hostInboundValueOperandCount13106 counts the positive value tokens a
// host-inbound value node carries, mirroring hostInboundExceptParts'
// inline-`except` handling: a trailing unquoted `except` excludes the
// token before it instead of counting as a value. The node itself
// (Keys[0] as authored) counts as its first value.
func hostInboundValueOperandCount13106(node *Node) int {
	count := 0
	previous := ""
	previousExcept := false
	for i, token := range node.Keys {
		if i > 0 && token == node.Keys[0] && !node.KeyQuoted(i) {
			continue
		}
		if token == "" {
			continue
		}
		if token == "except" && !node.KeyQuoted(i) && previous != "" && !previousExcept {
			count--
			previousExcept = true
			continue
		}
		count++
		previous = token
		previousExcept = token == "except" && !node.KeyQuoted(i)
	}
	return count
}

// validateHostInboundNestedValueChildren13106 rejects nested values below an
// already-valued service/protocol node. `X { except; }` remains the supported
// hierarchical exclusion form; `all { ssh except; }` and arbitrary nested
// payloads are unsupported and must not disappear under an untyped value leaf.
// A child `{ except; }` on a parent with more than one value token
// (`[ ssh telnet ] { except; }`, #14344) has no single operand and is
// rejected here too, naming the parent's first token.
func validateHostInboundNestedValueChildren13106(node *Node, _ *schemaNode) error {
	// A braced body on the root's own inline sequence
	// (`system-services [ ssh telnet ] { except; }`) parks the `except`
	// node directly under this node rather than under a value child.
	if len(node.Children) == 1 && len(node.Children[0].Keys) > 0 &&
		node.Children[0].Keys[0] == "except" && !node.Children[0].KeyQuoted(0) {
		child := node.Children[0]
		if len(child.Keys) == 1 && len(child.Children) == 0 &&
			hostInboundRootOperandCount13106(node) == 1 {
			return nil
		}
		if len(node.Keys) > 1 {
			return fmt.Errorf("nested child %q is unsupported under a host-inbound value", node.Keys[1])
		}
		return fmt.Errorf("nested child %q is unsupported under a host-inbound value", child.Keys[0])
	}
	for _, value := range node.Children {
		for _, child := range value.Children {
			if len(child.Keys) == 0 {
				continue
			}
			if child.Keys[0] == "except" && !child.KeyQuoted(0) &&
				len(child.Keys) == 1 && len(child.Children) == 0 &&
				len(value.Children) == 1 &&
				hostInboundValueOperandCount13106(value) == 1 {
				continue
			}
			if child.Keys[0] == "except" && !child.KeyQuoted(0) &&
				!(len(child.Keys) == 1 && len(child.Children) == 0 && len(value.Children) == 1) {
				// Malformed except shape itself (payload after it, a
				// nested payload, or sibling payloads): name the
				// modifier, as before #14344.
				return fmt.Errorf("nested child %q is unsupported under a host-inbound value", child.Keys[0])
			}
			if child.Keys[0] == "except" && !child.KeyQuoted(0) && len(value.Keys) > 0 {
				// Well-formed `{ except; }` on a multi-token parent
				// (#14344): name the parent's first token.
				return fmt.Errorf("nested child %q is unsupported under a host-inbound value", value.Keys[0])
			}
			return fmt.Errorf("nested child %q is unsupported under a host-inbound value", child.Keys[0])
		}
	}
	return nil
}

// hostInboundRootOperandCount13106 counts positive value tokens on the
// system-services / protocols node's own Keys tail (Keys[1:]), with the
// same inline-`except` handling as hostInboundValueOperandCount13106.
func hostInboundRootOperandCount13106(node *Node) int {
	if len(node.Keys) < 2 {
		return 0
	}
	sub := &Node{Keys: node.Keys[1:], KeysQuoted: node.KeysQuoted, KeysBracketed: node.KeysBracketed}
	if len(node.KeysQuoted) == len(node.Keys) {
		sub.KeysQuoted = node.KeysQuoted[1:]
	} else {
		sub.KeysQuoted = nil
	}
	if len(node.KeysBracketed) == len(node.Keys) {
		sub.KeysBracketed = node.KeysBracketed[1:]
	} else {
		sub.KeysBracketed = nil
	}
	return hostInboundValueOperandCount13106(sub)
}

// policyThenSchemaChildren builds the `then` action subtree shared by
// zone-pair (from-zone/to-zone) and global security policies. It is a
// factory (not a shared package var) so the two scopes get independent
// schemaNode trees — schema nodes are mutable containers and must not be
// aliased between two points in the grammar.
//
// #3377: the terminal actions permit/deny/reject and the count modifier
// were compiled by the security compiler (compilePolicy's `then` switch in
// compiler_security.go — cases permit, deny, reject, log, count) but were
// absent from setSchema, present only as a `// permit, deny, reject, count
// → leaf` comment placeholder. That is the compiled-but-not-schema-visible
// drift the two-SSOT rule (#1319) exists to prevent: `set security
// policies ... then ?` config-mode completion / `?` help could not offer
// the most basic policy actions. This factory makes the schema `then`
// children EXACTLY mirror the compiler switch.
//
// Sub-option modeling matches the EXACT supported surface, so completion
// never advertises a leaf that the commit-check then rejects:
//   - permit / reject: declared childless. A bare `then permit` / `then
//     reject` is supported; any child (application-services, tunnel,
//     firewall-authentication under permit; profile, tcp-reset under
//     reject) is rejected at commit by validatePolicyThenPermitStrict
//     (#3114) / validatePolicyThenRejectStrict (#3115), which stay the SSOT
//     for that rejection (walkSchemaNode ignores unknown descendants of a
//     childless container, so the schema does not double-reject).
//   - deny: carries the log/count observability modifiers it legitimately
//     combines with (applyCollapsedDenyModifiers / #3141); any OTHER deny
//     modifier is rejected by validatePolicyThenDenyStrict.
//   - log: carries its session-init/session-close sub-options (the exact
//     tokens compilePolicy's `log` arm reads).
//
// The canary in schema_policy_then_3377_test.go asserts this child set
// equals the compiler's `then` switch token set for both scopes so a
// future action leaf cannot drift back out of the schema.
func policyThenSchemaChildren() map[string]*schemaNode {
	// #3703: `then log` is a multi-value session-log LIST leaf (see
	// sessionLogModeLeaf) — a bracket / single-line list must land ALL values
	// (session-init AND session-close) on the one leaf and reject an unknown
	// token at commit. It was a container whose bracket tail mis-nested and
	// dropped everything after session-init.
	logNode := func() *schemaNode {
		return sessionLogModeLeaf("Log session")
	}
	return map[string]*schemaNode{
		"permit": {desc: "Permit matching traffic", children: nil},
		"deny": {desc: "Deny matching traffic (silently drop)", children: map[string]*schemaNode{
			"log":   logNode(),
			"count": {desc: "Count matching packets and bytes", children: nil},
		}},
		"reject":           {desc: "Reject matching traffic (ICMP unreachable / TCP RST)", children: nil},
		"log":              logNode(),
		"count":            {desc: "Count matching packets and bytes", children: nil},
		"forwarding-class": {desc: "Assign CoS forwarding class for matching/L7-classified sessions (#19583)", args: 1, scalar: true, placeholder: "<forwarding-class>", children: nil},
		"routing-instance": {desc: "Steer matching/L7-classified sessions into a PBR routing instance (#19583)", args: 1, scalar: true, placeholder: "<routing-instance>", children: nil},
	}
}

// #11367: shared strict and compiler diagnostic for an ambiguous choice block.
const defaultPolicyAmbiguousBlockDiagnostic = "expected exactly one block value, found %d children"

func validateZoneTCPRstNode13119(node *Node, _ *schemaNode) error {
	if node == nil {
		return nil
	}
	if len(node.Keys) > 1 || len(node.Children) > 0 {
		return fmt.Errorf("tcp-rst is a presence-only flag and accepts no trailing tokens or body")
	}
	return nil
}

// #15670: the Junos zone mode domain for advanced-connection-tracking.
var advancedConnectionTrackingModes15670 = []string{"allow-any-host", "allow-target-host", "allow-target-host-port"}

// validateZoneFlagNode15670 is the presence-flag validator shared by the
// #15670 zone flags (and ACT's track-all leaf): no operand, no body.
func validateZoneFlagNode15670(node *Node, _ *schemaNode) error {
	if node == nil {
		return nil
	}
	if len(node.Keys) > 1 || len(node.Children) > 0 {
		return fmt.Errorf("%s is a presence-only flag and accepts no trailing tokens or body", node.Name())
	}
	return nil
}

var schemaSecurity = &schemaNode{desc: "Security configuration", closedWorld: true, children: map[string]*schemaNode{
	// #9878: closed-world arm. Leaf-completeness audit (the schema.go
	// contract: only flip a LEAF-COMPLETE subtree). zones children =
	// {security-zone, functional-zone}: the zone compiler
	// (compiler_security_zones.go) reads description, interfaces (dynamic
	// names via wildcard), tcp-rst, screen, host-inbound-traffic, the
	// #15670 standard children (application-tracking, source-identity-log,
	// enable-reverse-reroute, unidirectional-session-refreshing,
	// advance-policy-based-routing-profile, advanced-connection-tracking,
	// white-list), and the zone-local address-book for security-zone —
	// each modeled below;
	// host-inbound service tokens ride as leaf VALUES validated by
	// validateHostInboundTokensStrict, not as keywords, so no service name
	// can false-reject. Unknown direct zone children remain strict rejects;
	// compileZones records them for the tolerant #11575 warning and unbinds
	// zones whose unknown keyword may carry enforcement. Verified three
	// ways: the AcceptsValid inventory commits every modeled leaf,
	// shipped/example configs validate, and the tolerant Load/SyncApply
	// path preserves a cfg.Warnings diagnostic.
	//
	// #15668: functional-zone management models Junos's management
	// functional zone. Only the children Junos defines for it AND the zone
	// compiler consumes are modelled (description, screen,
	// host-inbound-traffic, interfaces — no tcp-rst / address-book, which
	// have no management-zone semantics here); anything else under
	// management is a closed-world strict reject and, on the tolerant
	// path, quarantines the compiled "management" zone via the #11575
	// unknown-child channel. The compiler funnels the stanza into
	// sec.Zones["management"] through the same body compiler and strict
	// validators as a security-zone, so a non-fxp0 management interface
	// keeps its zone host-inbound treatment instead of falling into the
	// unzoned junos-host catch-all.
	"zones": {desc: "Security zones", closedWorld: true, children: map[string]*schemaNode{
		"functional-zone": {desc: "Functional zones", closedWorld: true, children: map[string]*schemaNode{
			"management": {desc: "Management functional zone", closedWorld: true, packedStatements: true, children: map[string]*schemaNode{
				"description":          {desc: "Zone description", args: 1, scalar: true, placeholder: "<text>", children: nil},
				"screen":               {desc: "Screen profile name", args: 1, scalar: true, placeholder: "<screen-name>", children: nil},
				"host-inbound-traffic": {desc: "Host inbound traffic", children: hostInboundSchemaChildren()},
				"interfaces": {desc: "Interfaces in management functional zone", wildcard: &schemaNode{
					desc: "Interface name", valueHint: ValueHintInterfaceName, placeholder: "<interface-name>",
					children: map[string]*schemaNode{
						"host-inbound-traffic": {desc: "Per-interface host inbound traffic", children: hostInboundSchemaChildren()},
					},
				}},
			}},
		}},
		"security-zone": {desc: "Security zone name", args: 1, valueHint: ValueHintZoneName, placeholder: "<zone-name>", children: map[string]*schemaNode{
			"description": {desc: "Zone description", args: 1, scalar: true, placeholder: "<text>", children: nil},
			// #3362: per-interface host-inbound-traffic override. The interface
			// name is a wildcard (dynamic) key; under it the SAME token grammar
			// as the zone-level host-inbound-traffic stanza below (system-services
			// / protocols as untyped containers — tokens validated by
			// validateHostInboundTokensStrict, not the schema). A bare
			// `interfaces <if>` (no body) stays valid (zone membership only). The
			// effective admission set for an interface is THIS interface-level
			// set when the stanza is present — it REPLACES the zone-level stanza
			// below rather than adding to it (#6515; Junos: "Interface
			// configuration overrides that of the zone"). A present-but-EMPTY
			// body is a deny-all override, not a fallback to the zone set.
			"interfaces": {desc: "Interfaces in this zone", wildcard: &schemaNode{
				desc: "Interface name", valueHint: ValueHintInterfaceName, placeholder: "<interface-name>",
				children: map[string]*schemaNode{
					"host-inbound-traffic": {desc: "Per-interface host inbound traffic", children: hostInboundSchemaChildren()},
				},
			}},
			"tcp-rst": {desc: "Send TCP RST for non-SYN TCP transit session misses", nodeValidator: validateZoneTCPRstNode13119, children: nil},
			// #15670 (V3-02): standard Junos security-zone children.
			// Presence flags share the tcp-rst validator (no operand/body);
			// malformed shapes poison the zone in compileZoneBody15668.
			"application-tracking":                 {desc: "Enable Application tracking support for this zone", nodeValidator: validateZoneFlagNode15670, children: nil},
			"source-identity-log":                  {desc: "Show user and group info in session log for this zone", nodeValidator: validateZoneFlagNode15670, children: nil},
			"enable-reverse-reroute":               {desc: "Enable reverse route lookup when there is change in ingress interface", nodeValidator: validateZoneFlagNode15670, children: nil},
			"unidirectional-session-refreshing":    {desc: "Enable unidirectional session refreshing on this zone", nodeValidator: validateZoneFlagNode15670, children: nil},
			"advance-policy-based-routing-profile": {desc: "Enable Advance Policy Based Routing on this zone", args: 1, scalar: true, placeholder: "<profile-name>", children: nil},
			"advanced-connection-tracking": {desc: "Advanced connection tracking for this zone", children: map[string]*schemaNode{
				"mode":                            {desc: "Connection tracking mode", args: 1, scalar: true, placeholder: "<mode>", valueType: ValueEnumOf, valueDesc: "connection tracking mode", valueExamples: advancedConnectionTrackingModes15670, validator: ValidateEnum(advancedConnectionTrackingModes15670), children: nil},
				"timeout":                         {desc: "Timeout in seconds for advanced-connection-tracking table", args: 1, scalar: true, placeholder: "<seconds>", valueType: ValueInteger, valueDesc: "timeout in seconds", valueExamples: []string{"60", "300"}, validator: ValidateInteger(0, 86400), children: nil},
				"track-all-policies-to-this-zone": {desc: "Mandate all policies to this zone to do connection track lookup", nodeValidator: validateZoneFlagNode15670, children: nil},
			}},
			"white-list":           {desc: "Allowlist for all IP screen options in this zone", args: 1, multi: true, scalar: true, placeholder: "<white-list-name>", children: nil, refuseNonLeafBlockChildren: true},
			"screen":               {desc: "Screen profile name", args: 1, scalar: true, placeholder: "<screen-name>", children: nil},
			"host-inbound-traffic": {desc: "Host inbound traffic", children: hostInboundSchemaChildren()},
			// #3061: zone-local address book. Same entry grammar as the
			// global book (security address-book global) but attached
			// directly under the zone (no `global` wrapper). A policy in
			// this zone resolves a name against the zone-local book first,
			// then falls back to the global book.
			"address-book": {desc: "Zone-local address book", packedStatements: true, children: addressBookEntryChildren15672()},
		}},
	}},
	// #9878: closed-world arm. Leaf-completeness audit: policies children =
	// {default-policy (+blockValue spelling), default-policy-log,
	// policy-rematch/extensive, from-zone, global}; policy children =
	// {description, match, then, scheduler-name} in both scopes; match =
	// {source/destination-address (+excluded), application, plus global
	// from-zone/to-zone}; then mirrors the compiler switch (canary in
	// schema_policy_then_3377_test.go). from-zone inherits this arm
	// (childClosed) so no separate flag; its fixed midKeyword is validated at
	// the walk (spark-F1), flat keys and hierarchical peel. Same three-way
	// verification as zones above. A typo OF a subtree root (`policie`) needs
	// the security-level arm: #10078. #12217 records unknown direct children
	// and poisons tolerant snapshots; #12628 narrowly exempts Junos-valid
	// non-enforcement statements at this node from the closed-world rejection.
	// The rest remain strict commit rejects.
	"policies": {desc: "Security policies", closedWorld: true, children: map[string]*schemaNode{
		// #3065: explicit no-match default override. Unset = deny-all
		// (fail-closed, matching the Junos default-security-policy);
		// permit-all restores the legacy fail-open behaviour.
		"default-policy": {
			desc:          "Action for traffic with no matching policy (default deny-all)",
			args:          1,
			valueType:     ValueEnumOf,
			valueDesc:     "No-match default action (permit-all | deny-all | reject-all)",
			valueExamples: []string{"deny-all", "permit-all", "reject-all"},
			validator:     ValidateEnum([]string{"permit-all", "deny-all", "reject-all"}),
			children:      nil,
			// #6774: Junos displays this as `default-policy { deny-all; }` —
			// it is a CHOICE CONTAINER there, modelled here as a valued leaf
			// so the flat-set spelling works. Accept both; the compiler
			// already does.
			blockValue: true,
		},
		// #3534 (split from #3363 Part 2): RT_FLOW session logging for the
		// IMPLICIT default-policy verdict. The `default-policy` leaf above is a
		// typed ValueEnumOf leaf that — per the schema.go typed-leaf invariant —
		// MUST NOT carry structural `then { ... }` children, so the log knob
		// lives in this sibling container (mirroring pre-id-default-policy's
		// session-init/session-close model). `session-init`/`session-close` are
		// presence-only flags wired to ConfigSnapshot.DefaultLogSessionInit/Close.
		// #3703: multi-value session-log LIST leaf (see sessionLogModeLeaf) so a
		// bracket / single-line `default-policy-log [ session-init session-close ]`
		// lands BOTH values and rejects an unknown token at commit. It was a
		// container whose bracket tail mis-nested session-close under session-init
		// and dropped it — losing the most security-relevant fallback-path audit.
		"default-policy-log": sessionLogModeLeaf("RT_FLOW session logging for the implicit default-policy verdict"),
		// #4233/#4234/#8993: `policy-rematch [extensive]` re-evaluates in-progress
		// sessions on commit, and xpf ENFORCES BOTH — see the PolicyRematch field
		// doc in types_security.go for the mechanism and #9387 for why these two
		// `desc` strings used to deny it. Modeled so the leaf gains
		// structural/`?` completion and the optional `extensive` sub-token is
		// grouped rather than mis-parsed. Guarded by pkg/daemon's
		// TestPolicyRematchHelpDoesNotDenyTheShippedEnforcement_9387, which couples
		// this text to changedPolicyRuntimeIDs actually running.
		"policy-rematch": {desc: "Re-evaluate in-progress sessions on commit when a policy's match or action changed", children: map[string]*schemaNode{
			"extensive": {desc: "Also re-evaluate sessions of an unchanged policy when a referenced address or application definition changed", children: nil},
		}},
		"from-zone": {desc: "From zone", args: 3, valueHint: ValueHintZoneName, midKeyword: "to-zone", midKeywordAt: 2, placeholder: "<zone-name>", children: map[string]*schemaNode{
			"policy": {desc: "Policy name", args: 1, valueHint: ValueHintPolicyName, placeholder: "<policy-name>", children: map[string]*schemaNode{
				"description": {desc: "Policy description", args: 1, scalar: true, placeholder: "<text>", children: nil},
				"match": {desc: "Match criteria", children: map[string]*schemaNode{
					"source-address":               {desc: "Source address", args: 1, multi: true, valueHint: ValueHintPolicyAddress, placeholder: "<address>", children: nil, refuseNonLeafBlockChildren: true},
					"destination-address":          {desc: "Destination address", args: 1, multi: true, valueHint: ValueHintPolicyAddress, placeholder: "<address>", children: nil, refuseNonLeafBlockChildren: true},
					"source-address-excluded":      {desc: "Match all sources except source-address", children: nil},
					"destination-address-excluded": {desc: "Match all destinations except destination-address", children: nil},
					"application-excluded":         {desc: "Negate application match", children: nil},
					"application":                  {desc: "Application", args: 1, multi: true, valueHint: ValueHintPolicyApp, placeholder: "<application>", children: nil, refuseNonLeafBlockChildren: true},
					"source-country":               {desc: "Match source ISO 3166-1 alpha-2 country code", args: 1, multi: true, placeholder: "<country-code>", children: nil, refuseNonLeafBlockChildren: true},
					"destination-country":          {desc: "Match destination ISO 3166-1 alpha-2 country code", args: 1, multi: true, placeholder: "<country-code>", children: nil, refuseNonLeafBlockChildren: true},
					"source-country-excluded":      {desc: "Match all sources except source-country", children: nil},
					"destination-country-excluded": {desc: "Match all destinations except destination-country", children: nil},
					"source-asn":                   {desc: "Match source 32-bit Autonomous System Number", args: 1, multi: true, placeholder: "<asn>", children: nil, refuseNonLeafBlockChildren: true},
					"destination-asn":              {desc: "Match destination 32-bit Autonomous System Number", args: 1, multi: true, placeholder: "<asn>", children: nil, refuseNonLeafBlockChildren: true},
					"source-asn-excluded":          {desc: "Match all sources except source-asn", children: nil},
					"destination-asn-excluded":     {desc: "Match all destinations except destination-asn", children: nil},
					"dynamic-application":          {desc: "L7 DPI dynamic application name (e.g. junos:TLS, junos:QUIC, custom app) (#19583)", args: 1, multi: true, placeholder: "<dynamic-application>", children: nil, refuseNonLeafBlockChildren: true},
					"application-category":         {desc: "L7 DPI application category (e.g. web, streaming, database, tunneling) (#19583)", args: 1, multi: true, placeholder: "<category>", children: nil, refuseNonLeafBlockChildren: true},
				}},
				"then": {desc: "Action", children: policyThenSchemaChildren()},
				// #3117: `scheduler-name <name>` binds a class-of-service
				// scheduler to the policy. The compiler reads it as a plain
				// string (compiler_security.go: polInst.node.FindChild(
				// "scheduler-name") → nodeVal) and the strict validator
				// rejects an undefined reference (compiler_validate_strict_cos.go
				// validatePolicySchedulerReferencesStrict). It was absent from
				// setSchema, so the leaf had no structural/`?` completion —
				// inconsistent with the two-SSOT rule that every compiled +
				// validated leaf lives in the schema tree. Untyped (plain
				// string) like `description`: the compiler consumes the raw
				// token and the strict reference check stays the SSOT for
				// undefined-scheduler rejection (no treeValidator here).
				// #14681: `scalar: true` like `description` — the leaf takes
				// exactly one scheduler name and no sub-statement, so strict
				// SchemaValidate rejects a trailing container tail
				// (`scheduler-name X { then deny; }`) instead of silently
				// dropping it on the compiler's lenient path.
				"scheduler-name": {desc: "Class-of-service scheduler bound to this policy", args: 1, scalar: true, placeholder: "<scheduler-name>", children: nil},
			}},
		}},
		"global": {desc: "Global policies", children: map[string]*schemaNode{
			"policy": {desc: "Policy name", args: 1, valueHint: ValueHintPolicyName, placeholder: "<policy-name>", children: map[string]*schemaNode{
				"description": {desc: "Policy description", args: 1, scalar: true, placeholder: "<text>", children: nil},
				"match": {desc: "Match criteria", children: map[string]*schemaNode{
					"source-address":               {desc: "Source address", args: 1, multi: true, valueHint: ValueHintPolicyAddress, placeholder: "<address>", children: nil, refuseNonLeafBlockChildren: true},
					"destination-address":          {desc: "Destination address", args: 1, multi: true, valueHint: ValueHintPolicyAddress, placeholder: "<address>", children: nil, refuseNonLeafBlockChildren: true},
					"source-address-excluded":      {desc: "Match all sources except source-address", children: nil},
					"destination-address-excluded": {desc: "Match all destinations except destination-address", children: nil},
					"application-excluded":         {desc: "Negate application match", children: nil},
					"application":                  {desc: "Application", args: 1, multi: true, valueHint: ValueHintPolicyApp, placeholder: "<application>", children: nil, refuseNonLeafBlockChildren: true},
					"dynamic-application":          {desc: "L7 DPI dynamic application name (e.g. junos:TLS, junos:QUIC, custom app) (#19583)", args: 1, multi: true, placeholder: "<dynamic-application>", children: nil, refuseNonLeafBlockChildren: true},
					"application-category":         {desc: "L7 DPI application category (e.g. web, streaming, database, tunneling) (#19583)", args: 1, multi: true, placeholder: "<category>", children: nil, refuseNonLeafBlockChildren: true},
					// #3148: a Junos global policy can carry optional
					// from-zone/to-zone match context so one global policy
					// applies to a chosen zone pair (or one wildcard side)
					// rather than every zone pair. Absent = all zones (the
					// historical global behaviour). These leaves exist ONLY
					// under global policy match — zone-pair policies take
					// their zones from the from-zone/to-zone stanza.
					//
					// #4626 M03: a Junos global policy scope is a zone LIST
					// (`match from-zone [ trust dmz ]`), so these leaves carry
					// `multi: true` (the same marker source-address /
					// application use above) — the #2419 lexer collapses the
					// bracket list onto one leaf's Keys
					// (["from-zone","trust","dmz"]) and the compiler
					// accumulates EVERY value via firewallMatchValues into the
					// Match.FromZones / Match.ToZones set. This replaced the
					// #4415 L12 `scalar: true` fail-closed reject (which
					// dropped every zone past the first) with real Junos
					// multi-zone parity.
					"from-zone":                    {desc: "Restrict this global policy to packets from these zones", args: 1, multi: true, valueHint: ValueHintZoneName, placeholder: "<zone-name>", children: nil, refuseNonLeafBlockChildren: true},
					"to-zone":                      {desc: "Restrict this global policy to packets to these zones", args: 1, multi: true, valueHint: ValueHintZoneName, placeholder: "<zone-name>", children: nil, refuseNonLeafBlockChildren: true},
					"source-country":               {desc: "Match source ISO 3166-1 alpha-2 country code", args: 1, multi: true, placeholder: "<country-code>", children: nil, refuseNonLeafBlockChildren: true},
					"destination-country":          {desc: "Match destination ISO 3166-1 alpha-2 country code", args: 1, multi: true, placeholder: "<country-code>", children: nil, refuseNonLeafBlockChildren: true},
					"source-country-excluded":      {desc: "Match all sources except source-country", children: nil},
					"destination-country-excluded": {desc: "Match all destinations except destination-country", children: nil},
					"source-asn":                   {desc: "Match source 32-bit Autonomous System Number", args: 1, multi: true, placeholder: "<asn>", children: nil, refuseNonLeafBlockChildren: true},
					"destination-asn":              {desc: "Match destination 32-bit Autonomous System Number", args: 1, multi: true, placeholder: "<asn>", children: nil, refuseNonLeafBlockChildren: true},
					"source-asn-excluded":          {desc: "Match all sources except source-asn", children: nil},
					"destination-asn-excluded":     {desc: "Match all destinations except destination-asn", children: nil},
				}},
				"then": {desc: "Action", children: policyThenSchemaChildren()},
				// #3117: scheduler-name on global policies — same compiler +
				// strict-validator path as the zone-pair policy above.
				// #14681: `scalar: true` like `description` (see zone-pair).
				"scheduler-name": {desc: "Class-of-service scheduler bound to this policy", args: 1, scalar: true, placeholder: "<scheduler-name>", children: nil},
			}},
		}},
	}},
	// #15943 (H15-01): `security user-identification` is accepted-only
	// (#10947/#15655): the compiler warns via userIdentificationWarnings
	// and the stanza has no runtime effect, exactly as the `services`
	// spelling. Without this node the security root's closed world
	// rejected a stanza the compiler is wired to accept. Opaque: the
	// sub-stanza grammar (AD/LDAP bind details) is unmodeled and carried
	// by the raw AST, so closed-world enforcement ends here.
	"user-identification": {desc: "User identification (accepted-only; no runtime effect)", closedWorldOpaque: true, children: map[string]*schemaNode{
		"authentication-source":      {desc: "Authentication source", closedWorldOpaque: true, children: nil},
		"device-information":         {desc: "Device information source", closedWorldOpaque: true, children: nil},
		"active-directory-access":    {desc: "Active Directory access", closedWorldOpaque: true, children: nil},
		"identity-management":        {desc: "Identity management", closedWorldOpaque: true, children: nil},
		"local-authentication-table": {desc: "Local authentication table", args: 1, placeholder: "<name>", closedWorldOpaque: true, children: nil},
	}},
	"authentication-source": {desc: "Authentication source (accepted-only; no runtime effect)", closedWorldOpaque: true, children: nil},
	"device-information":    {desc: "Device information source (accepted-only; no runtime effect)", closedWorldOpaque: true, children: nil},
	"screen": {desc: "Screen options", children: map[string]*schemaNode{
		"ids-option": {desc: "Screen profile name", args: 1, valueHint: ValueHintScreenProfile, placeholder: "<screen-name>", children: map[string]*schemaNode{
			// #10078: the four family bodies are compiler-owned packed
			// grammars. The screen pre-walk expands both flat and braced
			// spellings, records unsupported tails in UnknownLeaves, and the
			// strict screen gate rejects those tails. Keep the family node
			// itself declared so profile/family typos still fail closed, but
			// end inherited schema closure at this exact value boundary.
			"icmp": {desc: "ICMP screening", closedWorldOpaque: true, children: map[string]*schemaNode{
				// #3316: exposes `fragment` for tab-completion and routes
				// `icmp fragment` to ICMPScreen.Fragment. This is NOT typo
				// rejection — `fragment` is a childless ValueAny node, and
				// walkSchemaNode ignores unknown keywords (the gate is
				// opt-in; schema_walk.go), so `icmp framgent` is not caught
				// here. Unknown-screen-leaf rejection is the separate #3318.
				"fragment": {desc: "Drop fragmented ICMP/ICMPv6 packets", children: nil},
				// #6683/#7460: every check and every sub-knob is modelled so
				// the schema-driven expander (compact_tail.go) can normalise
				// the PACKED spellings into the nested shape. An unmodelled
				// keyword cannot be resolved, and the body was silently
				// dropped -- the check compiled DISABLED (#6683) or armed at a
				// default instead of the configured threshold (#7460).
				//
				// The sub-knob children are load-bearing, not decoration: as a
				// bare flag the expander would stop at `[flood]` and DROP a
				// trailing `threshold 500`, which is the same silent weakening
				// these issues are about.
				"ping-death": {desc: "Drop oversized ICMP (ping of death)", children: nil},
				// #15256 A85-01: Junos `icmp ip-sweep` alias of `ip ip-sweep`.
				"ip-sweep": {desc: "IP sweep protection (Junos icmp placement)", children: map[string]*schemaNode{
					"threshold": {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
				}},
				"flood": {desc: "ICMP flood protection", children: map[string]*schemaNode{
					"threshold": {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
				}},
			}},
			"tcp": {desc: "TCP screening", closedWorldOpaque: true, children: map[string]*schemaNode{
				"syn-flood": {desc: "SYN flood protection", children: map[string]*schemaNode{
					"alarm-threshold":       {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
					"attack-threshold":      {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
					"source-threshold":      {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
					"destination-threshold": {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
					"timeout":               {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
				}},
				"port-scan": {desc: "Port scan protection", children: map[string]*schemaNode{
					"threshold": {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
				}},
				"land":        {desc: "Drop LAND attack (src == dst)", children: nil},
				"winnuke":     {desc: "Drop WinNuke (OOB to NetBIOS)", children: nil},
				"syn-frag":    {desc: "Drop fragmented SYN", children: nil},
				"syn-fin":     {desc: "Drop SYN+FIN", children: nil},
				"no-flag":     {desc: "Drop TCP with no flags set", children: nil},
				"tcp-no-flag": {desc: "Drop TCP with no flags set (Junos spelling)", children: nil},
				"fin-no-ack":  {desc: "Drop FIN without ACK", children: nil},
			}},
			"ip": {desc: "IP screening", closedWorldOpaque: true, children: map[string]*schemaNode{
				"ip-sweep": {desc: "IP sweep protection", children: map[string]*schemaNode{
					"threshold": {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
				}},
				"source-route-option": {desc: "Drop IP source-route option", children: nil},
				"tear-drop":           {desc: "Drop teardrop (overlapping fragments)", children: nil},
			}},
			"udp": {desc: "UDP screening", closedWorldOpaque: true, children: map[string]*schemaNode{
				"flood": {desc: "UDP flood protection", children: map[string]*schemaNode{
					"threshold": {desc: "Detection threshold", args: 1, placeholder: "<number>", children: nil},
				}},
			}},
			"limit-session": {desc: "Session limits", children: map[string]*schemaNode{
				"source-ip-based":      {desc: "Source IP based limit (positive integer or 'unlimited' to opt out of default quota)", args: 1, placeholder: "<number|unlimited>", children: nil},
				"destination-ip-based": {desc: "Destination IP based limit", args: 1, placeholder: "<number>", children: nil},
			}},
			// Profile-wide audit/log-only mode: a tripped check raises a
			// log-only alarm and forwards the packet instead of dropping it
			// (Junos threshold-tuning posture). Boolean flag leaf, no value.
			"alarm-without-drop": {desc: "Alarm but do not drop (audit/log-only mode)", children: nil},
		}},
	}},
	"nat": {desc: "Network Address Translation", children: map[string]*schemaNode{
		"source": {desc: "Source NAT configuration", children: map[string]*schemaNode{
			// #2823: the pool body is a container. The compiler-read
			// persistent-nat, port, address, deterministic, and
			// routing-instance subtrees are modeled below (commit-check +
			// completion + flat-set grouping). The nested deterministic
			// `host` leaf is modeled under `port`; unknown pool-level
			// keywords are rejected by the inherited closed-world boundary.
			// The container also keeps SetPath grouping intact — trailing
			// tokens always descend, and a bare `pool <name>` still emits a
			// leaf.
			//
			// #3864: `port deterministic { block-size N; host address X }`
			// (CGNAT) is modeled so the documented flat-set quick-start
			// GROUPS onto a single `port` container instead of emitting
			// competing sibling `port deterministic ...` leaves that the
			// compiler read last-wins (block-size and host arrive on
			// separate `set` lines). The compiler (compiler_nat.go) still
			// accepts the un-modeled flat-leaf shape and ACCUMULATES across
			// both shapes, so an old on-disk config keeps compiling.
			"pool": {desc: "Source NAT pool name", args: 1, packedTail: true, valueHint: ValueHintPoolName, placeholder: "<pool-name>", children: map[string]*schemaNode{
				// #8800: the compiler has read `address` under a source NAT pool
				// since #4521 (multi-value: Keys[1:] plus block children), but the
				// schema never declared it. Undeclared meant (a) completion never
				// offered it and (b) it was not a schema child, so the brace-elision
				// pass was never even ASKED about (pool, address) and the packed
				// spelling `pool p1 address <a>;` compiled to a ZERO-address pool.
				// groupReplace (#8804 follow-up): this leaf is the case that flag's
				// own contract describes -- a multi leaf that packs a SEPARATOR onto
				// its value list is NOT a set, so apply-groups token-level UNION
				// corrupts it. This one packs `to` for a `<low> to <high>` range.
				// Without the flag, an inline `address` UNIONED with a group's
				// instead of overriding it, so a pool carried an address the
				// operator believed they had replaced:
				//   group  address 10.0.0.9/32;   inline  address 10.0.0.1/32;
				//   before #8804  addresses=1 [10.0.0.1/32]   (OVERRIDE, correct)
				//   with #8804    addresses=2 [both]          (UNION, regression)
				//
				// The fix is NOT to drop multi. multi governs FLAT-SET token
				// absorption, not validation: `set ... address <low> to <high>` and
				// the bracket list reach the compiler as one leaf only because of
				// it. Dropping it leaves SchemaValidate green -- validation is not
				// the property it governs -- while silently changing the compiled
				// result, and reds 14 existing NAT cells (#4521, #4422, #5144,
				// #6812, deterministic-NAT flat-set). Measured both ways on master.
				"address": {desc: "Address or range in the source NAT pool", args: 1, multi: true, groupReplace: true, placeholder: "<address>", children: nil},
				"port": {desc: "Source pool port block configuration", wildcard: &schemaNode{desc: "Single translated source port (1..65535)", placeholder: "<port>"}, children: map[string]*schemaNode{
					// #3906: `range <low> to <high>` (Junos) and the legacy
					// `range low <lo> high <hi>` both collapse onto this multi
					// leaf; the compiler parses both via parseSourcePoolPortRange.
					// #16717: validate the compiler-owned range operands on
					// this child alone. `no-translation`, allocation, and
					// deterministic modifiers stay visible to their own schema
					// validators and are compiled as sibling port settings.
					"range": {desc: "Explicit source port range for the pool (<low> to <high>)", multi: true, groupReplace: true, absorbBeforeWildcard: true, tailValidator: validateSourcePoolPortRangeTail16717, children: nil},
					// #3906: preserve the original source port (1:1) — the
					// pool translates the address only. Value-less leaf.
					"no-translation": {desc: "Preserve the source port (translate the address only)", children: nil},
					// #15675: Junos port allocation modifiers. The
					// compiler records PortRandomAllocation; the
					// wildcard below admits `port <N>` (single port,
					// validated by the strict pool gate as [N,N]).
					"random-allocation":    {desc: "Allocate translated ports randomly (default)", children: nil},
					"no-random-allocation": {desc: "Allocate translated ports sequentially (accepted, advisory)", children: nil},
					"deterministic": {desc: "Deterministic (CGNAT) port block allocation", children: map[string]*schemaNode{
						"block-size": {
							desc:          "Ports allocated per subscriber block",
							args:          1,
							valueType:     ValueInteger,
							valueDesc:     "Block size in ports",
							valueExamples: []string{"2016"},
							validator:     ValidateInteger(1, 65535),
							children:      nil,
						},
						"host": {desc: "Subscriber host address range", children: map[string]*schemaNode{
							"address": {desc: "Subscriber CIDR prefix", args: 1, placeholder: "<prefix>", children: nil},
						}},
					}},
				}},
				"persistent-nat": {desc: "Persistent NAT bindings", children: map[string]*schemaNode{
					"permit": {
						desc:          "Remote-host reuse scope for persistent bindings",
						args:          1,
						valueType:     ValueEnumOf,
						valueDesc:     "Persistent NAT permit scope",
						valueExamples: []string{"any-remote-host", "target-host", "target-host-port"},
						validator:     ValidateEnum([]string{"any-remote-host", "target-host", "target-host-port"}),
						children:      nil,
					},
					"inactivity-timeout": {
						desc:          "Persistent binding inactivity timeout",
						args:          1,
						valueType:     ValueInteger,
						valueDesc:     "Timeout in seconds",
						valueExamples: []string{"300", "600"},
						validator:     ValidateInteger(1, 86400),
						children:      nil,
					},
				}},
				// #4291: per-pool port-overloading-factor. Typed so the knob
				// completes and commits; accepted-but-unenforced (advisory in
				// ValidateConfig) — the SNAT allocator has no factor-scaled port
				// budget.
				"port-overloading-factor": {
					desc:          "Concurrent translations per pool address (accepted, not enforced)",
					args:          1,
					valueType:     ValueInteger,
					valueDesc:     "Overloading factor",
					valueExamples: []string{"1", "2", "4"},
					validator:     ValidateInteger(1, 32),
					children:      nil,
				},
				// #4292: per-pool translation-target routing-instance. Typed so
				// it completes and commits; accepted-but-unenforced (advisory in
				// ValidateConfig) — the dataplane does not route the post-
				// translation packet against a non-ingress table.
				"routing-instance": {desc: "Translation-target routing instance (accepted, not enforced)", args: 1, placeholder: "<routing-instance>", children: nil},
			}},
			// #2079: compileNATSource reads both alarm thresholds and the
			// strict compiler gate bounds raise to 1..100 and clear to
			// 1..100, with the cross-field rule clear < raise enforced
			// there. Keep the leaves typed here so valid alarms survive the
			// security closed-world boundary and misspellings fail closed.
			"pool-utilization-alarm": {desc: "Source NAT pool utilization alarm", packedFlatRun: true, children: map[string]*schemaNode{
				"raise-threshold": {desc: "Utilization percentage that raises the alarm (1..100)", args: 1, valueType: ValueInteger, valueDesc: "Raise percentage", valueExamples: []string{"80", "90"}, validator: ValidateInteger(1, 100), placeholder: "<percent>", children: nil},
				"clear-threshold": {desc: "Utilization percentage that clears the alarm (1..100; below raise-threshold)", args: 1, valueType: ValueInteger, valueDesc: "Clear percentage", valueExamples: []string{"70", "80"}, validator: ValidateInteger(1, 100), placeholder: "<percent>", children: nil},
			}},
			// #4291: `nat source interface port-overloading off` disables
			// source-port reuse across destinations. Typed so it completes and
			// commits; accepted-but-unenforced (advisory in ValidateConfig) —
			// source-port overloading is always on in the SNAT allocator, so
			// `off` hardens nothing.
			"interface": {desc: "Source NAT interface-address translation options", children: map[string]*schemaNode{
				"port-overloading": {
					desc:          "Source-port overloading control (off = unique src port per mapping; accepted, not enforced)",
					args:          1,
					valueType:     ValueEnumOf,
					valueDesc:     "port-overloading mode",
					valueExamples: []string{"off"},
					validator:     ValidateEnum([]string{"off"}),
					children:      nil,
				},
			}},
			"address-persistent": {desc: "Always map a source IP to the same pool address", children: nil},
			"rule-set": {desc: "Source NAT rule-set name", args: 1, placeholder: "<rule-set-name>", children: map[string]*schemaNode{
				// #3096: from/to scope by zone | interface | routing-instance.
				// All three are now enforced in the dataplane match path, so
				// each is declared for commit-time validation + CLI completion.
				"from": {desc: "Source of traffic to match", children: map[string]*schemaNode{
					"zone":             {desc: "Source zone name", args: 1, multi: true, valueHint: ValueHintZoneName, placeholder: "<zone-name>", children: nil},
					"interface":        {desc: "Ingress interface name", args: 1, multi: true, valueHint: ValueHintInterfaceName, placeholder: "<interface-name>", children: nil},
					"routing-instance": {desc: "Ingress routing instance name", args: 1, multi: true, placeholder: "<routing-instance>", children: nil},
				}},
				"to": {desc: "Destination of traffic to match", children: map[string]*schemaNode{
					"zone":             {desc: "Destination zone name", args: 1, multi: true, valueHint: ValueHintZoneName, placeholder: "<zone-name>", children: nil},
					"interface":        {desc: "Egress interface name", args: 1, multi: true, valueHint: ValueHintInterfaceName, placeholder: "<interface-name>", children: nil},
					"routing-instance": {desc: "Egress routing instance name", args: 1, multi: true, placeholder: "<routing-instance>", children: nil},
				}},
				"rule": {desc: "Source NAT rule name", args: 1, placeholder: "<rule-name>", children: map[string]*schemaNode{
					"match": {desc: "Match criteria", closedWorld: true, children: map[string]*schemaNode{
						"source-address":           {desc: "Source address prefix to match", args: 1, multi: true, placeholder: "<prefix>", children: nil, refuseNonLeafBlockChildren: true},
						"source-address-name":      {desc: "Source address book entry to match", args: 1, multi: true, placeholder: "<address-name>", children: nil, refuseNonLeafBlockChildren: true},
						"destination-address":      {desc: "Destination address prefix to match", args: 1, multi: true, placeholder: "<prefix>", children: nil, refuseNonLeafBlockChildren: true},
						"destination-address-name": {desc: "Destination address book entry to match", args: 1, multi: true, placeholder: "<address-name>", children: nil, refuseNonLeafBlockChildren: true},
						"destination-port":         {desc: "Destination port to match", args: 1, multi: true, groupReplace: true, placeholder: "<port>", children: nil},
						"application":              {desc: "Application to match", args: 1, multi: true, placeholder: "<application>", children: nil, refuseNonLeafBlockChildren: true},
					}},
					// #14626: the rule-level `then source-nat pool <name>
					// persistent-nat { permit|inactivity-timeout }` tail is now
					// MODELED (compiled per-rule; see
					// compiler_nat_source_persistent_rule_14626.go), so the
					// source-NAT then-action no longer needs the #4313/#10078
					// open-world exemption for it. The subtree stays
					// closedWorldOpaque because the compiler-owned packed runs
					// (`pool P persistent-nat permit any-remote-host`) collapse
					// the tail onto Keys past the pool-name slot, which the
					// schema walk cannot represent as children; value
					// validation for the tail is owned by the #14626 compiler
					// gate (strict reject / tolerant warn), not the walk.
					"then": {desc: "Source NAT action", children: map[string]*schemaNode{
						"source-nat": {desc: "Source NAT translation", closedWorldOpaque: true, children: map[string]*schemaNode{
							"interface": {desc: "Translate to the egress interface address", children: nil},
							"off":       {desc: "Disable source NAT for matching traffic", children: nil},
							"pool": {desc: "Translate using a source NAT pool", args: 1, valueHint: ValueHintPoolName, placeholder: "<pool-name>", closedWorldOpaque: true, children: map[string]*schemaNode{
								"persistent-nat": {desc: "Rule-level persistent NAT for this pool reference (#14626)", children: map[string]*schemaNode{
									"permit": {
										desc:          "Remote-host reuse scope for persistent bindings",
										args:          1,
										valueType:     ValueEnumOf,
										valueDesc:     "Persistent NAT permit scope",
										valueExamples: []string{"any-remote-host", "target-host", "target-host-port"},
										validator:     ValidateEnum([]string{"any-remote-host", "target-host", "target-host-port"}),
										children:      nil,
									},
									"inactivity-timeout": {
										desc:          "Persistent binding inactivity timeout",
										args:          1,
										valueType:     ValueInteger,
										valueDesc:     "Timeout in seconds",
										valueExamples: []string{"300", "600"},
										validator:     ValidateInteger(1, 86400),
										children:      nil,
									},
								}},
							}},
						}},
					}},
				}},
			}},
		}},
		"destination": {desc: "Destination NAT configuration", children: map[string]*schemaNode{
			// #8800 (follow-up): the SAME defect the source pool had, at the
			// sibling path. compileNATDestination reads `address` here --
			// parseDNATPoolAddress deliberately walks every token so
			// `address <ip> port <n>` captures both -- but this pool declared
			// `children: nil`, so the head was not a schema child, the
			// brace-elision pass was never ASKED about it, and
			// `destination pool <p> address <a>;` compiled to an EMPTY address
			// while the braced spelling compiled correctly.
			//
			// groupReplace for the same reason as the source leaf: this one packs
			// `port` onto its value list, so apply-groups token UNION would
			// corrupt it -- measured, inheriting `address 10.0.0.2/32 port 8080;`
			// over an inline `address 10.0.0.1/32 port 80;` compiled the ADDRESS
			// as "8080".
			// #10078: compileNATDestination reads these legacy Junos pool
			// siblings in addition to the address leaf. Keep them modeled
			// before arming the security umbrella: otherwise a valid
			// `pool p port 80` / `pool p routing-instance vr-red` is rejected
			// before the compiler's existing strict pool gate can run.
			"pool": {desc: "Destination NAT pool name", args: 1, packedFlatRun: true, packedValueSibling: "port", valueHint: ValueHintPoolName, placeholder: "<pool-name>", children: map[string]*schemaNode{
				// `port` is deliberately NOT a child of `address`, although Junos
				// renders `address <ip> port <n>` as one packed statement. A child
				// makes `address` a container: apply-groups then CHILD-MERGES
				// instead of groupReplace-ing (inline loses to inherited, #8800),
				// and the nested site drops across spellings (#2419). The compiler
				// token-scans the packed form (parseDNATPoolAddress), and pool-level
				// expansion hoists a flat-run `port` to the sibling the compiler's
				// `port` case reads — the same sibling shape the source pool uses.
				"address":          {desc: "Translated address (optionally with `port <n>`) for the destination NAT pool", args: 1, multi: true, groupReplace: true, placeholder: "<address>", children: nil},
				"port":             {desc: "Translated destination port (1..65535)", args: 1, valueType: ValueInteger, valueDesc: "Destination port", valueExamples: []string{"80", "443"}, validator: ValidateInteger(1, 65535), placeholder: "<port>", children: nil},
				"routing-instance": {desc: "Translation-target routing instance (accepted, not enforced)", args: 1, placeholder: "<routing-instance>", children: nil},
			}},
			"rule-set": {desc: "Destination NAT rule-set name", args: 1, placeholder: "<rule-set-name>", children: map[string]*schemaNode{
				// #3096: `from` scope by zone | interface | routing-instance.
				// #3444: a destination-NAT rule-set has only a `from` clause —
				// DNAT translates the destination on inbound, so there is no
				// egress / `to` context (unlike source NAT, which has both).
				// The `to` subtree was removed here so completion no longer
				// advertises it; a `to` scope under DNAT is rejected at strict
				// commit by validateDNATRuleSetToScopeAST (it was silently
				// dropped before the snapshot builder — the Rust DNAT runtime
				// models only `from`).
				"from": {desc: "Source of traffic to match", children: map[string]*schemaNode{
					"zone":             {desc: "Source zone name", args: 1, multi: true, valueHint: ValueHintZoneName, placeholder: "<zone-name>", children: nil},
					"interface":        {desc: "Ingress interface name", args: 1, multi: true, valueHint: ValueHintInterfaceName, placeholder: "<interface-name>", children: nil},
					"routing-instance": {desc: "Ingress routing instance name", args: 1, multi: true, placeholder: "<routing-instance>", children: nil},
				}},
				"rule": {desc: "Destination NAT rule name", args: 1, placeholder: "<rule-name>", children: map[string]*schemaNode{
					"match": {desc: "Match criteria", closedWorld: true, children: map[string]*schemaNode{
						"source-address":           {desc: "Source address prefix to match", args: 1, multi: true, placeholder: "<prefix>", children: nil, refuseNonLeafBlockChildren: true},
						"source-address-name":      {desc: "Source address book entry to match", args: 1, multi: true, placeholder: "<address-name>", children: nil, refuseNonLeafBlockChildren: true},
						"destination-address":      {desc: "Destination address prefix to match", args: 1, multi: true, placeholder: "<prefix>", children: nil, refuseNonLeafBlockChildren: true},
						"destination-address-name": {desc: "Destination address book entry to match", args: 1, multi: true, placeholder: "<address-name>", children: nil, refuseNonLeafBlockChildren: true},
						"destination-port":         {desc: "Destination port or range to match", args: 1, multi: true, groupReplace: true, placeholder: "<port>", children: nil},
						"protocol":                 {desc: "IP protocol to match", args: 1, multi: true, placeholder: "<protocol>", children: nil, refuseNonLeafBlockChildren: true},
						"application":              {desc: "Application to match", args: 1, multi: true, placeholder: "<application>", children: nil, refuseNonLeafBlockChildren: true},
					}},
					// #4313 PR-B — FIRST production closed-world subtree flip.
					// The destination-NAT rule then-action is LEAF-COMPLETE: the
					// Junos grammar under a DNAT rule `then` is exactly
					// `destination-nat { off | pool <pool-name> }` — there is no
					// persistent-nat (a source-NAT-only feature), no other action
					// keyword, and the pool reference is a terminal name with no
					// sub-block. Every valid keyword at every level below `then`
					// is modeled here (then→destination-nat; destination-nat→
					// off|pool; off/pool→leaf), and the compiler
					// (compileNATDestination, compiler_nat.go) reads only these
					// same keywords — so closing this subtree cannot false-reject
					// any valid config (the #4191 class the umbrella warns about).
					// closedWorld is inherited down every descendant level by
					// walkSchemaNode's childClosed fold, so an unmodeled keyword
					// anywhere under `then` (a typo like `poool`, or garbage
					// trailing a valid action) is REJECTED at strict operator
					// commit instead of committing clean and being silently
					// dropped by the compiler (the #4313 silent-inert bug). The
					// tolerant Load/SyncApply path downgrades the reject to a
					// warning (#1960, configstore compileTreeLenient), so a
					// stored or peer-synced config is not bricked.
					//
					// EXPLICIT OPAQUE BOUNDARY: the SOURCE-NAT rule then-action
					// stays closedWorldOpaque because its packed runs collapse
					// the (now modeled, #14626) rule-level persistent-nat tail
					// onto Keys past the pool-name slot, which the schema walk
					// cannot represent as children; the #14626 compiler gate
					// owns value validation for that tail.
					// `source-nat` sets closedWorldOpaque above so the umbrella
					// does not false-reject that valid compiler-owned tail.
					"then": {desc: "Destination NAT action", closedWorld: true, children: map[string]*schemaNode{
						"destination-nat": {desc: "Destination NAT translation", children: map[string]*schemaNode{
							"off":  {desc: "Disable destination NAT for matching traffic (no-translate exemption)", children: nil},
							"pool": {desc: "Translate using a destination NAT pool", args: 1, valueHint: ValueHintPoolName, placeholder: "<pool-name>", children: nil},
						}},
					}},
				}},
			}},
		}},
		"static": {desc: "Static NAT configuration", children: map[string]*schemaNode{
			"rule-set": {desc: "Static NAT rule-set name", args: 1, placeholder: "<rule-set-name>", children: map[string]*schemaNode{
				// `from` scopes the rule-set to an ingress context. The
				// dataplane enforces it on the inbound (DNAT) direction and,
				// symmetrically, on the reverse (SNAT) egress direction
				// (static_nat.rs match_dnat / match_snat). Junos static NAT
				// has no `to` clause (unlike source/destination NAT) — only
				// `from` (zone | interface | routing-instance). #3096 enforces
				// all three scope kinds, so each is declared for commit-time
				// validation and CLI completion (#2008 H15).
				"from": {desc: "Source of traffic to match", children: map[string]*schemaNode{
					"zone":             {desc: "Source zone name", args: 1, multi: true, valueHint: ValueHintZoneName, placeholder: "<zone-name>", children: nil},
					"interface":        {desc: "Ingress interface name", args: 1, multi: true, valueHint: ValueHintInterfaceName, placeholder: "<interface-name>", children: nil},
					"routing-instance": {desc: "Ingress routing instance name", args: 1, multi: true, placeholder: "<routing-instance>", children: nil},
				}},
				"rule": {desc: "Static NAT rule name", args: 1, placeholder: "<rule-name>", children: map[string]*schemaNode{
					// M3 (#2008): the static-NAT rule `match` reads
					// `destination-address` and `source-address` children
					// at compile (compiler_nat.go static loop ~762-771),
					// but the schema left `match.children: nil` — so those
					// keywords fell through with no structural completion
					// and schema_walk.go skipped the subtree entirely. The
					// values are address prefixes OR address-book names
					// (consumed verbatim by nodeVal), so they stay untyped
					// like the source/destination-NAT match leaves above.
					"match": {desc: "Match criteria", closedWorld: true, children: map[string]*schemaNode{
						"destination-address": {desc: "Destination address prefix to match", args: 1, multi: true, placeholder: "<prefix>", children: nil, refuseNonLeafBlockChildren: true},
						"source-address":      {desc: "Source address prefix to match", args: 1, multi: true, placeholder: "<prefix>", children: nil, refuseNonLeafBlockChildren: true},
						// #2491: external (pre-translation) destination port the
						// inbound packet must carry for a port-mapped static-NAT
						// rule (`then static-nat prefix <ip> mapped-port <port>`).
						// Typed 1..65535 so a garbage or out-of-range port fails
						// at commit instead of silently dropping the rule.
						"destination-port": {desc: "Destination port to match", args: 1, valueType: ValueInteger, valueDesc: "TCP/UDP destination port (1-65535)", valueExamples: []string{"443", "8080"}, validator: ValidateInteger(1, 65535), placeholder: "<port>", children: nil},
					}},
					// #2491: `static-nat` stays a free-form leaf (children: nil)
					// so `prefix <ip> [mapped-port <port>]`, `nptv6-prefix
					// <prefix>`, and `inet` all collapse onto ONE leaf node and
					// the compiler reads the tokens from Keys. Adding children
					// here would split the mapped-port modifier off the prefix
					// value and regress SetPath grouping (schema.go: children==
					// nil is the replace-vs-container signal). The mapped-port
					// range is validated in the compiler (compileNATStatic).
					"then": {desc: "Static NAT action", children: map[string]*schemaNode{
						// #10078: static-nat is a compiler-owned heterogeneous
						// value grammar (prefix, prefix-name, nptv6-prefix, inet,
						// and optional routing-instance). The schema keeps it as
						// one opaque leaf so all shipped spellings survive the
						// security-level arm; compileNATStatic remains its SSOT.
						"static-nat": {desc: "Static NAT translation (prefix [mapped-port <port>]|prefix-name <name>|nptv6-prefix|inet [routing-instance <ri>])", closedWorldOpaque: true, children: nil},
					}},
				}},
			}},
		}},
		// #4313 — closed-world flip. `security nat nat64` is an xpf-NATIVE
		// stanza (Junos does NAT64 via source/destination NAT + `then static-nat
		// inet`, not this spelling), so its grammar IS exactly what xpf models
		// and compiles — there is no external Junos superset to false-reject.
		// The container's only child is `rule-set`, and a rule-set's only
		// children are `prefix` and `source-pool` (both modeled, both value
		// leaves whose value rides on the same statement line). The compiler
		// (compiler_nat.go compileNAT64) reads ONLY prefix + source-pool and the
		// struct (NAT64RuleSet) holds ONLY those two — so the subtree is
		// leaf-complete by construction and closing it cannot false-reject a
		// valid config. Silent-drop here is a real footgun: a typo'd `prefx`
		// left NAT64RuleSet.Prefix empty, validateNAT64PrefixStrict skipped the
		// rule (`Prefix == ""` → continue), and the NAT64 translation silently
		// did nothing — IPv6-only clients lost IPv4 reachability with no error.
		// closedWorld inherits down every level (childClosed fold), so a typo at
		// the nat64 level (`rulset`) OR under a rule-set (`prefx`/`source-pol`)
		// is REJECTED at strict commit; the tolerant Load/SyncApply path
		// downgrades to a warning (#1960).
		"nat64": {desc: "NAT64 (IPv6-to-IPv4) translation", closedWorld: true, children: map[string]*schemaNode{
			"rule-set": {desc: "NAT64 rule-set name", args: 1, placeholder: "<rule-set-name>", children: map[string]*schemaNode{
				// #15678: optional ingress scoping, mirroring the other NAT
				// rule-sets. Exactly one of zone / routing-instance may be set
				// (validated at strict commit); source scoping lives under match.
				"from": {desc: "Source of traffic to match", children: map[string]*schemaNode{
					"zone":             {desc: "Source zone name", args: 1, multi: true, valueHint: ValueHintZoneName, placeholder: "<zone-name>", children: nil},
					"routing-instance": {desc: "Ingress routing instance name", args: 1, multi: true, placeholder: "<routing-instance>", children: nil},
				}},
				"match": {desc: "Match criteria", closedWorld: true, children: map[string]*schemaNode{
					"source-address":      {desc: "Source address prefix to match", args: 1, multi: true, placeholder: "<prefix>", children: nil, refuseNonLeafBlockChildren: true},
					"source-address-name": {desc: "Source address book entry to match", args: 1, multi: true, placeholder: "<address-name>", children: nil, refuseNonLeafBlockChildren: true},
				}},
				"prefix":      {desc: "NAT64 IPv6 prefix (must be /96)", args: 1, placeholder: "<ipv6-prefix>", children: nil},
				"source-pool": {desc: "Source NAT pool for the translated IPv4 source", args: 1, placeholder: "<pool-name>", children: nil},
			}},
		}},
		// #4313 — closed-world flip. `security nat natv6v4` is an xpf-NATIVE
		// options stanza whose entire grammar is the single flag
		// `no-v6-frag-header` (modeled). The compiler (compiler_nat.go) reads
		// ONLY that keyword and the struct (NATv6v4Config) holds ONLY
		// NoV6FragHeader, so the subtree is leaf-complete by construction. A
		// typo (`no-v6-frag-heder`) previously committed clean and silently left
		// the IPv6 fragment header in translated packets; it is now rejected at
		// strict commit (lenient path warns, #1960).
		"natv6v4": {desc: "NAT64 IPv6-to-IPv4 options", closedWorld: true, children: map[string]*schemaNode{
			"no-v6-frag-header": {desc: "Omit the IPv6 fragment header in translated packets", children: nil},
		}},
		"proxy-arp": {desc: "Proxy ARP for NAT pool addresses", children: map[string]*schemaNode{
			"interface": {desc: "Interface to answer proxy ARP on", args: 1, valueHint: ValueHintInterfaceName, placeholder: "<interface-name>", closedWorld: true, children: map[string]*schemaNode{
				"address": {desc: "Address, prefix or range to answer ARP for", args: 1, multi: true, placeholder: "<address>", children: nil},
			}},
		}},
		// #15677: Junos `security nat proxy-ndp` is the IPv6 spelling of
		// proxy-arp. Same interface/address subtree; compiles into the
		// same ProxyARP entries (installer keys family per address).
		"proxy-ndp": {desc: "Proxy NDP for NAT pool addresses", children: map[string]*schemaNode{
			"interface": {desc: "Interface to answer proxy NDP on", args: 1, valueHint: ValueHintInterfaceName, placeholder: "<interface-name>", closedWorld: true, children: map[string]*schemaNode{
				"address": {desc: "Address, prefix or range to answer NDP for", args: 1, multi: true, placeholder: "<address>", children: nil},
			}},
		}},
		// #19582: RFC 6887 Port Control Protocol (PCP v2) server configuration.
		"pcp": natPCPSchemaNode(),
	}},
	// #15672: `global` plus named books via wildcard. A book named
	// `global` would be claimed by the wildcard if `global` were not a
	// declared child (declared children win in schemaChildFor).
	"address-book": {desc: "Address books", children: map[string]*schemaNode{
		"global": {desc: "Global address book", packedStatements: true, children: addressBookEntryChildren15672()},
	}, wildcard: &schemaNode{desc: "Named address book", placeholder: "<book-name>", packedStatements: true, packedTail: true, children: map[string]*schemaNode{
		"description": {desc: "Address book description", args: 1, placeholder: "<text>", children: nil},
		"address":     {desc: "Named address (name and prefix)", args: 2, multi: true, placeholder: "<address-name>", children: nil},
		"address-set": {desc: "Address set name", args: 1, valueHint: ValueHintAddressName, placeholder: "<address-set-name>", closedWorld: true, children: map[string]*schemaNode{
			"address":     {desc: "Address to include in this set", args: 1, multi: true, placeholder: "<address-name>", children: nil},
			"address-set": {desc: "Nested address set to include", args: 1, multi: true, valueHint: ValueHintAddressName, placeholder: "<address-set-name>", children: nil},
			"description": {desc: "Address set description", args: 1, placeholder: "<text>", children: nil},
		}},
		"attach": {desc: "Attach this book to security zones", packedTail: true, children: map[string]*schemaNode{
			"zone": {desc: "Zone to attach this book to", args: 1, multi: true, valueHint: ValueHintZoneName, placeholder: "<zone-name>", children: nil},
		}},
	}}},
	"log": {desc: "Security logging configuration", packedTail: true, children: map[string]*schemaNode{
		// #3349: typed enum/value leaves so a typo (`mode steam`,
		// `format sdsyslog`, `severity wraning`, `facility locl0`,
		// `category sesion`, a non-numeric source-interface unit) fails the
		// commit instead of silently falling back at runtime (mode->stream,
		// format->RFC3164, severity->0=no floor, facility->local0,
		// category->0=all). Enum sets are pinned to the runtime parsers in
		// pkg/logging (daemon_system.go applyLogStreams + ParseSeverity /
		// ParseFacility / ParseCategory); keep in sync if those change.
		"mode": {desc: "Logging mode (stream|event)", args: 1, placeholder: "<mode>",
			valueType: ValueEnumOf, valueDesc: "security log mode",
			valueExamples: []string{"stream", "event"},
			validator:     ValidateEnum(syslogLogModes), children: nil},
		"format": {desc: "Log format (sd-syslog|syslog|binary|structured)", args: 1, placeholder: "<format>",
			valueType: ValueEnumOf, valueDesc: "security log format",
			valueExamples: []string{"sd-syslog", "syslog", "binary", "structured"},
			validator:     ValidateEnum(syslogLogFormats), children: nil},
		"source-interface": {desc: "Interface whose address is used as the syslog source", args: 1, valueHint: ValueHintInterfaceName, placeholder: "<interface-name>",
			valueType: ValueIdentifier, valueDesc: "interface name (optionally .<unit>)",
			valueExamples: []string{"ge-0-0-0", "reth1.100"},
			validator:     ValidateSyslogSourceInterface, children: nil},
		// #15270 (B19-02): the global `security log source-address` from the
		// vSRX reference stanza. compileLog stores it on LogConfig.SourceAddress;
		// apply paths use it below per-stream source-address/source-interface and
		// above the global source-interface. Typed so a bad address fails closed.
		"source-address": {desc: "Source IP for security log streams (global)", args: 1, placeholder: "<address>",
			valueType: ValueIPAddress, valueDesc: "source IP address for security log streams",
			valueExamples: []string{"192.168.99.1", "2001:db8::1"},
			validator:     ValidateIPAddress, children: nil},
		// #14577 (Y03-02): `security log report` enables session
		// aggregation reporting. compileLog reads it as a presence flag
		// (compiler_security_log.go: sec.Log.Report) and daemon_system.go
		// arms the aggregator on it. It was compiler-read but never
		// modelled, so #10078's closed-world security arm rejected it at
		// strict commit and commit-locked a leniently-carried config.
		"report": {desc: "Enable session aggregation reporting (security log report)", children: nil},
		// issue 8932/8936: packedStatements so a run written on one line --
		// `stream s1 host 192.0.2.1 category policy;` -- splits into siblings
		// instead of landing whole on the node's Keys, where every statement
		// after the first is dropped.
		//
		// The `category` loss FAILS OPEN: daemon_system.go sets Categories only
		// when the field is non-empty, and logging/syslog.go documents
		// Categories == 0 as ALL. A stream the operator scoped to `policy`
		// silently carries EVERY category -- more data leaving the box than
		// configured.
		//
		// AN ADMISSION CANNOT WORK HERE, which is why this is a node opt-in.
		// `stream <s>` is ARG-NAMED, so production calls the scope predicate
		// with the operator's actual stream name -- ("s1", "category"), never
		// ("stream", "category"). Every pair up this chain is already admitted
		"stream": {desc: "Syslog stream name", args: 1, packedStatements: true, packedTail: true, packedFlatRun: true, valueHint: ValueHintStreamName, placeholder: "<stream-name>", children: map[string]*schemaNode{
			// #9326: TYPED. This was `args: 1` with no valueType and no
			// validator, so any string reached the dialer's resolver on the
			// commit path.
			// #15270 (B19-02): value-or-container. Flat `host <addr>` carries the
			// address in Keys[1] (validated as the typed value / `port` modifier);
			// braced `host { <addr>; port <n>; }` carries it as a bare child.
			// nodeValidator owns the braced shape; `port` is typed here so flat
			// packed modifiers validate, and validateSecurityLogStreamPortsAST
			// remains the range gate for both port locations.
			"host": {desc: "Syslog server address", args: 1, placeholder: "<address>",
				valueType: ValueHostname, valueDesc: "syslog server IP address or hostname",
				valueExamples: []string{"192.0.2.10", "logs.example.net"},
				validator:     ValidateSyslogHost, nodeValidator: validateSecurityLogHostNode15270, children: map[string]*schemaNode{
					"port": {desc: "Syslog server port (default 514)", args: 1, placeholder: "<port>",
						valueType: ValueInteger, valueDesc: "syslog server port (1-65535)",
						valueExamples: []string{"514", "5514"},
						validator:     ValidateInteger(1, 65535), children: nil},
				}},
			// `port` validation (direct AND nested host{port}) lives in the
			// validateSecurityLogStreamPortsAST compiler pass (#3349): the
			// value has two AST locations the declarative schema walker cannot
			// express, the same dual-location rationale as tcp-mss.
			// #10078: packed stream runs are expanded by the schema walker
			// through this container's packedTail opt-in, using the same
			// expandFlatRun implementation as compileLog. Keep `port` a normal
			// typed leaf so a misspelled packed sibling still fails closed.
			"port": {desc: "Syslog server port (default 514)", args: 1, placeholder: "<port>", children: nil},
			"severity": {desc: "Severity filter (any|emergency|alert|critical|error|warning|notice|info|debug|none)", args: 1, placeholder: "<severity>",
				valueType: ValueEnumOf, valueDesc: "syslog severity floor",
				valueExamples: []string{"critical", "error", "warning", "info"},
				validator:     ValidateEnum(syslogSeverities), children: nil},
			"facility": {desc: "Syslog facility (e.g. local0; default local0)", args: 1, placeholder: "<facility>",
				valueType: ValueEnumOf, valueDesc: "syslog facility",
				valueExamples: []string{"local0", "local7", "daemon", "change-log"},
				validator:     ValidateEnum(syslogFacilities), children: nil},
			"format": {desc: "Per-stream format override", args: 1, placeholder: "<format>",
				valueType: ValueEnumOf, valueDesc: "security log format",
				valueExamples: []string{"sd-syslog", "syslog", "binary", "structured"},
				validator:     ValidateEnum(syslogLogFormats), children: nil},
			"category": {desc: "Event category filter (all or a specific category)", args: 1, placeholder: "<category>",
				valueType: ValueEnumOf, valueDesc: "security log category",
				valueExamples: []string{"all", "session", "policy", "screen", "firewall"},
				validator:     ValidateEnum(syslogCategories), children: nil},
			"source-address": {desc: "Source IP for this stream", args: 1, placeholder: "<address>",
				valueType: ValueIPAddress, valueDesc: "source IP address for this stream",
				valueExamples: []string{"10.0.1.10", "2001:db8::1"},
				validator:     ValidateIPAddress, children: nil},
			// #6875: modelled so the leaf is VALIDATED rather than absorbed by
			// the open-world stream subtree. Before this it parsed as an
			// unmodelled keyword, committed clean, and was compiled by nothing.
			"source-interface": {desc: "Interface whose address is used as this stream's syslog source", args: 1, valueHint: ValueHintInterfaceName, placeholder: "<interface-name>",
				valueType: ValueIdentifier, valueDesc: "interface name (optionally .<unit>)",
				valueExamples: []string{"ge-0-0-0", "reth1.100"},
				validator:     ValidateSyslogSourceInterface, children: nil},
			// H8 (#2008): transport is fully compiled
			// (compiler_security.go stream loop) and runtime-honored
			// (pkg/logging/syslog.go dial), but the schema declared no
			// `transport` child — so `protocol`/`tls-profile` got no
			// commit-time validation or `?` completion. The protocol enum
			// mirrors the runtime switch (tcp/tls handled, everything else
			// silently falls back to UDP), so a typo like `protocol tpc`
			// committed and then quietly used UDP. Validate it.
			// #6821: packedTail — the compiler reads this container's packed
			// tail (`transport protocol tls;`), so the gate must validate the
			// same expansion. Without the pairing the compact spelling of a
			// bogus `protocol` slipped past the enum below.
			"transport": {desc: "Stream transport (protocol + optional TLS profile)", packedTail: true, children: map[string]*schemaNode{
				"protocol": {desc: "Transport protocol (udp|tcp|tls)", args: 1, placeholder: "<protocol>",
					valueType: ValueEnumOf, valueDesc: "syslog transport protocol",
					valueExamples: []string{"udp", "tcp", "tls"},
					validator:     ValidateEnum([]string{"udp", "tcp", "tls"}), children: nil},
				// #3350: tls-profile is kept as a parseable leaf (so `?` /
				// completion still offer it) but is REJECTED at commit by
				// validateSecurityLogStreamTLSProfileAST (compiler.go) — it is
				// never resolved into a *tls.Config at runtime (daemon_system.go
				// passes nil; there is no TLS profile definition stanza to
				// resolve it to), so a TLS syslog stream silently uses the system
				// CA roots. The compiler gate gives a descriptive reject rather
				// than a bare schema "unknown token". `transport protocol tls`
				// alone (system-root TLS) stays valid.
				"tls-profile": {desc: "TLS profile name (rejected: not applied at runtime, #3350)", args: 1, placeholder: "<tls-profile-name>", children: nil},
			}},
		}},
		// H7 (#2008): `security log profile <name>` is a Junos log-routing
		// object — it targets a configured `stream` (`stream-name`), may be
		// the default profile (`default-profile`), and may carry per-category
		// field configuration. The whole stanza previously parsed but was
		// silently discarded (no schema child, no compiler case), so a real
		// imported config such as vsrx-ha.conf's `profile default-syslog`
		// committed with no validation and no effect. Declaring it restores
		// commit-time validation + `?` completion; the compiler cross-
		// references `stream-name` against the configured streams
		// (validateLogProfileStreamReferencesStrict). xpf per-stream routing
		// is already a Junos superset, so no runtime/dispatch change is made.
		"profile": {desc: "Security log profile (stream-routing object)", args: 1, placeholder: "<profile-name>", children: map[string]*schemaNode{
			"stream-name":     {desc: "Stream this profile routes to", args: 1, valueHint: ValueHintStreamName, placeholder: "<stream-name>", children: nil},
			"default-profile": {desc: "Designate this profile as the default", children: nil},
			"category": {desc: "Per-category field configuration", children: map[string]*schemaNode{
				"session": {desc: "Session category field configuration", children: map[string]*schemaNode{
					// #7502: say so. The compiler's `case "category":` arm is an
					// explicit no-op ("field-extra-name emission is out of scope
					// for this increment"), and LogProfile carries no field for
					// the value — so this leaf commits clean and is never
					// applied. Session log records are an audit surface, and an
					// operator adding an extra field is usually satisfying a
					// logging or compliance requirement; a silent under-record
					// is the worst way for that to fail.
					//
					// Of the 22 leaves the #7484/#7492 spelling-gate analysis
					// found unread by the compiler, 21 declare it in their own
					// `desc` — which is what `?` help shows. This was the
					// exception, and it read exactly like a working feature.
					// Declaring it does not implement it; it removes the false
					// advertisement now, at no risk to anything that works.
					"field-extra-name": {desc: "Extra field to include in session records (parsed, not implemented)", args: 1, placeholder: "<field>", children: nil},
				}},
			}},
		}},
	}},
	"flow": {desc: "Flow and session settings", children: map[string]*schemaNode{
		// #3440 H2: `security flow aging` was an opaque untyped node — the
		// schema walker skipped the whole subtree, so the compiler's
		// strconv.Atoi parse (compiler_security.go compileFlow) silently
		// accepted nonsense: a negative `early-ageout` (cast to a huge
		// uint64 in gc.SetAgingConfig) and an out-of-range watermark (`>100`
		// percent, which can never trip / never clear). Declaring the three
		// value-bearing leaves as typed integers makes the commit-check
		// schema gate (SchemaValidate) bound them: early-ageout is a
		// non-negative duration in seconds (0 = disabled), each watermark is
		// a percent in 0..100 (0 = disabled). The cross-field rule
		// (low-watermark < high-watermark when both nonzero) and unknown-leaf
		// rejection live in validateFlowAgingStrict (compiler_validate_strict.go)
		// because the schema walker is single-leaf and leaves unknown
		// keywords to the compiler. NOTE: aggressive watermark aging is
		// itself accepted-only on the userspace AF_XDP dataplane (see the
		// #3440 H1 warning in compiler_validate_warn.go) — typing the schema
		// only stops invalid values from being persisted, it does not make
		// the knob enforced.
		"aging": {desc: "Aggressive session aging thresholds", children: map[string]*schemaNode{
			"early-ageout":   {desc: "Shortened session timeout applied while aging is active", args: 1, valueType: ValueInteger, valueDesc: "Seconds (0 = disabled)", valueExamples: []string{"20", "60"}, validator: ValidateInteger(0, 86400), placeholder: "<seconds>", children: nil},
			"high-watermark": {desc: "Session-table utilization percent that activates aging", args: 1, valueType: ValueInteger, valueDesc: "Percent of max sessions (0 = disabled)", valueExamples: []string{"90"}, validator: ValidateInteger(0, 100), placeholder: "<percent>", children: nil},
			"low-watermark":  {desc: "Session-table utilization percent that deactivates aging", args: 1, valueType: ValueInteger, valueDesc: "Percent of max sessions (0 = disabled)", valueExamples: []string{"80"}, validator: ValidateInteger(0, 100), placeholder: "<percent>", children: nil},
		}},
		// #1979 Layer B (Tier 2): expand the opaque session-timeout
		// containers to real containers whose value-bearing sub-leaves are
		// typed. The compiler reads tcp-session's four `<kind>-timeout`
		// sub-leaves (compiler_security.go) + three presence flags;
		// EstablishedTimeout reaches the Rust u64 TCPSessionTimeout wire
		// field, the other three are stored only in TCPSessionConfig (not
		// wire-reaching) but share the same Duration-overflow ceiling and
		// declaring them is required for completion parity anyway. The bound
		// is MaxDurationSeconds (NOT u64-max): Rust SessionTimeouts::
		// from_seconds multiplies secs*1e9 unchecked (Layer A,
		// coerceWireSessionTimeout). The presence flags are declared
		// presence-only so completion still offers them.
		"tcp-session": {desc: "TCP session options (timeouts, SYN checks)", closedWorld: true, children: map[string]*schemaNode{
			"established-timeout": {desc: "Established TCP session timeout in seconds", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "Established TCP session timeout in seconds (0..9223372036)",
				valueExamples: []string{"1800"}, validator: ValidateInteger(0, MaxDurationSeconds), children: nil},
			"initial-timeout": {desc: "Initial (pre-established) TCP session timeout in seconds (deprecated xpf alias of tcp-initial-timeout, #16581)", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "Initial TCP session timeout in seconds (0..9223372036)",
				valueExamples: []string{"20"}, validator: ValidateInteger(0, MaxDurationSeconds), children: nil},
			"tcp-initial-timeout": {desc: "TCP session initial timeout in seconds (Junos spelling, #16581)", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "TCP session initial timeout in seconds (0..9223372036)",
				valueExamples: []string{"20"}, validator: ValidateInteger(0, MaxDurationSeconds), children: nil},
			"closing-timeout": {desc: "Closing TCP session timeout in seconds", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "Closing TCP session timeout in seconds (0..9223372036)",
				valueExamples: []string{"4"}, validator: ValidateInteger(0, MaxDurationSeconds), children: nil},
			"time-wait-timeout": {desc: "TIME_WAIT TCP session timeout in seconds", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "TIME_WAIT TCP session timeout in seconds (0..9223372036)",
				valueExamples: []string{"150"}, validator: ValidateInteger(0, MaxDurationSeconds), children: nil},
			"no-syn-check":           {desc: "Allow non-closing mid-stream TCP session creation on transit miss", children: nil},
			"no-syn-check-in-tunnel": {desc: "Disable SYN check for tunneled TCP sessions", children: nil},
			"rst-invalidate-session": {desc: "Invalidate session on TCP RST", children: nil},
			"fin-invalidate-session": {desc: "Invalidate session when TCP FIN close handshake completes (Junos, #16581)", children: nil},
			"no-sequence-check":      {desc: "Disable TCP sequence-number checking for sessions", children: nil},
			"rst-sequence-check":     {desc: "Validate TCP RST sequence against receive window (#15753)", children: nil},
			"maximum-window": {desc: "Maximum TCP receive window for sequence checking in bytes (#15753)", args: 1, placeholder: "<bytes>",
				valueType: ValueInteger, valueDesc: "Maximum TCP window in bytes (1024..1048576)",
				valueExamples: []string{"65536"}, validator: ValidateInteger(1024, 1048576), children: nil},
			"time-wait-state": {desc: "TIME_WAIT state options (#15753)", closedWorld: true, packedTail: true, children: map[string]*schemaNode{
				"session-timeout": {desc: "TIME_WAIT session timeout in seconds", args: 1, placeholder: "<seconds>",
					valueType: ValueInteger, valueDesc: "TIME_WAIT session timeout in seconds (0..9223372036)",
					valueExamples: []string{"150"}, validator: ValidateInteger(0, MaxDurationSeconds), children: nil},
				"session-ageout":             {desc: "Age out TIME_WAIT sessions", children: nil},
				"apply-to-half-close-state":  {desc: "Apply TIME_WAIT handling to half-closed state (Junos spelling, #16581)", children: nil},
				"apply-to-half-closed-state": {desc: "Apply TIME_WAIT handling to half-closed state (deprecated xpf alias of apply-to-half-close-state, #16581)", children: nil},
			}},
			"strict-syn-check": {desc: "Strict TCP three-way handshake: drop SYN carrying data and pre-handshake data; mutually exclusive with no-syn-check/no-syn-check-in-tunnel (#16479)", children: nil},
		}},
		"udp-session": {desc: "UDP session timeout (default 60 seconds)", closedWorld: true, children: map[string]*schemaNode{
			"timeout": {desc: "UDP session timeout in seconds", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "UDP session timeout in seconds (0..9223372036)",
				valueExamples: []string{"60"}, validator: ValidateInteger(0, MaxDurationSeconds), children: nil},
		}},
		"icmp-session": {desc: "ICMP session timeout (default 60 seconds)", closedWorld: true, children: map[string]*schemaNode{
			"timeout": {desc: "ICMP session timeout in seconds", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "ICMP session timeout in seconds (0..9223372036)",
				valueExamples: []string{"60"}, validator: ValidateInteger(0, MaxDurationSeconds), children: nil},
		}},
		// #1979 Layer B (Tier 3): tcp-mss owns a compiler-defined value tail.
		// The four kind keywords are modeled so the security-level arm rejects
		// a misspelled kind, while each kind's heterogeneous value spelling
		// remains opaque (`all-tcp 1396` or `all-tcp { mss 1396; }`).
		// validateTCPMSSRanges + selectMSSToken remain the SSOT for that tail.
		// #10078 pins both halves: typo kinds reject; every shipped MSS shape
		// still compiles, including the #1979 all-tcp grammar.
		"tcp-mss": {desc: "TCP MSS clamping (ipsec-vpn|gre-in|gre-out|all-tcp)", children: map[string]*schemaNode{
			"ipsec-vpn": {desc: "IPsec VPN MSS clamp (unsupported by userspace forwarding)", closedWorldOpaque: true, children: nil},
			"gre-in":    {desc: "Inbound GRE MSS clamp", closedWorldOpaque: true, children: nil},
			"gre-out":   {desc: "Outbound GRE MSS clamp", closedWorldOpaque: true, children: nil},
			"all-tcp":   {desc: "All forwarded TCP MSS clamp", closedWorldOpaque: true, children: nil},
		}},
		"allow-dns-reply":                     {desc: "Allow unsolicited DNS replies: skip the default drop of a first UDP packet to port 53 with QR=1, and skip session install for unsolicited UDP replies from port 53", children: nil},
		"allow-embedded-icmp":                 {desc: "Legacy no-op in the userspace dataplane; ICMP errors use session matching and unmatched errors use zone policy", children: nil},
		"allow-unstamped-fabric-ingress":      {desc: "ROLLING-UPGRADE WINDOW ONLY: allow absent fabric stamps to use legacy MAIN routing on routing-instance nodes (invalid stamps still drop). Remove once all peers emit zone-encoded stamps (#11061)", children: nil},
		"require-authenticated-fabric-stamps": {desc: "Honour V1/V2 fabric stamps only on link-authenticated fabric links (operator MACsec/802.1X marked authenticated at compile); unauthenticated stamps drop as invalid. Pair with chassis cluster fabric-interface-authenticated (#16023)", children: nil},
		"drop-foreign-session-hits":           {desc: "Drop a session hit whose arrival zone is not the zone that admitted the session, instead of adjudicating it in place under the arrival zone's policy and forwarding it on the owner's NAT/egress. For deployments that do not need asymmetric/multi-homed arrival (#16044)", children: nil},
		"default-source-session-limit": {
			desc:          "Default per-(zone, source IP, worker) concurrent session quota for zones without an explicit screen limit-session source-ip-based (default 4096; 'unlimited' disables, #19317)",
			args:          1,
			placeholder:   "<number|unlimited>",
			valueType:     ValueIdentifier,
			valueDesc:     "Sessions per source per worker (1..4294967295) or 'unlimited'",
			valueExamples: []string{"4096", "16384", "unlimited"},
			validator:     validateDefaultSourceSessionLimit19317,
			children:      nil,
		},
		"gre-performance-acceleration": {desc: "Enable GRE performance acceleration", children: nil},
		"power-mode-disable":           {desc: "Disable power mode", children: nil},
		// #4231 (fable-167 P-3): five `security flow` knobs previously had no
		// schema leaf and no compiler case, so they committed clean and did
		// nothing with zero operator signal. Typing them here makes them
		// first-class (completion + value validation); compileFlow records
		// their presence and compiler_validate_warn.go emits an accepted-only
		// advisory (the #2078 tcp-session doctrine) because the userspace
		// AF_XDP dataplane does not enforce any of them yet. The two duration
		// leaves are bounded seconds (0 = unset); the three toggles are
		// presence-only.
		// Junos bounds: route-change-timeout / multicast-session-lifetime are
		// 6..1800 seconds. Match them so an out-of-range value is rejected at
		// commit (as Junos does) instead of accepted into a no-op knob.
		"route-change-timeout": {desc: "Timeout after a route change before flushing affected sessions (accepted-only)", args: 1, placeholder: "<seconds>",
			valueType: ValueInteger, valueDesc: "Seconds (6..1800)", valueExamples: []string{"30"}, validator: ValidateInteger(6, 1800), children: nil},
		"sync-icmp-session":               {desc: "Sync ICMP sessions to the HA peer (no-op — xpf already syncs ICMP sessions unconditionally)", children: nil},
		"force-ip-reassembly":             {desc: "Force IP fragment reassembly before forwarding (accepted-only)", children: nil},
		"multicast-session-lifetime":      {desc: "Multicast session lifetime in seconds (accepted-only)", args: 1, placeholder: "<seconds>", valueType: ValueInteger, valueDesc: "Seconds (6..1800)", valueExamples: []string{"30"}, validator: ValidateInteger(6, 1800), children: nil},
		"preserve-incoming-fragment-size": {desc: "Preserve incoming fragment size when forwarding (accepted-only)", children: nil},
		// #14577 (Y03-02): global SYN-flood protection mode. compileFlow
		// reads it into Flow.SynFloodProtectionMode; the only honoured
		// value is "syn-cookie" (screens.go / compiler_iface.go compare
		// == "syn-cookie"). Junos also defines syn-proxy, which xpf does
		// not implement: an enum of exactly {syn-cookie} makes syn-proxy
		// (and any typo) an explicit commit reject naming the value.
		"syn-flood-protection-mode": {desc: "SYN flood protection mode (syn-cookie)", args: 1, placeholder: "<mode>",
			valueType: ValueEnumOf, valueDesc: "SYN flood protection mode",
			valueExamples: []string{"syn-cookie"},
			validator:     ValidateEnum([]string{"syn-cookie"}), children: nil},
		"traceoptions": {desc: "Flow trace debugging options", children: map[string]*schemaNode{
			// #14577 (Y03-02): `file <name> size <s> files <n>` (#3424).
			// compileFlow reads size/files via flowTraceSizeFilesValues
			// across flat, packed and braced shapes. The tail is exactly
			// two valued modifiers, so it is modelled as a typed filename
			// leaf with a tailValidator (the #4228 whole-tail mechanism,
			// as CoS transmit-rate) rather than modifier children — the
			// typed-leaf modifier walk stops after the first modifier and
			// would reject `size ... files ...`. Bounds are the #3424
			// SSOT (FlowTraceMin/Max*); validateFlowTraceSizeFilesAST
			// remains the compiler-prewalk gate for the same bounds, and
			// the size/files children below exist for completion and for
			// the hierarchical modifier-child walk.
			"file": {desc: "Trace file name (with size/files options)", args: 1, placeholder: "<filename>",
				valueType: ValueIdentifier, valueDesc: "trace file base name",
				valueExamples: []string{"rt-flow.log"},
				validator:     nil, tailValidator: validateFlowTraceFileTail14577,
				children: map[string]*schemaNode{
					"size": {desc: "Maximum trace file size in bytes", args: 1, placeholder: "<bytes>",
						valueType: ValueInteger, valueDesc: "Trace file size in bytes (10240..1073741824)",
						valueExamples: []string{"100000"}, validator: ValidateInteger(FlowTraceMinFileSize, FlowTraceMaxFileSize), children: nil},
					"files": {desc: "Number of trace files to retain", args: 1, placeholder: "<count>",
						valueType: ValueInteger, valueDesc: "Trace file count (2..1000)",
						valueExamples: []string{"3"}, validator: ValidateInteger(FlowTraceMinFileCount, FlowTraceMaxFileCount), children: nil},
				}},
			// #3984: repeated keyed-list leaf — the compiler accumulates
			// every traceoptions `flag` sibling into Traceoptions.Flags via
			// FindChildren (compiler_security.go). `multi: true` keeps each
			// `set ... flag <flag>` a distinct sibling instead of replacing
			// the previous one.
			"flag": {desc: "Trace flag (e.g. basic-datapath, session)", args: 1, multi: true, placeholder: "<flag>", children: nil, refuseNonLeafBlockChildren: true},
			"packet-filter": {desc: "Trace packet filter name", args: 1, placeholder: "<filter-name>", children: map[string]*schemaNode{
				"source-prefix":      {desc: "Source prefix to trace", args: 1, placeholder: "<prefix>", children: nil},
				"destination-prefix": {desc: "Destination prefix to trace", args: 1, placeholder: "<prefix>", children: nil},
				"protocol":           {desc: "Protocol to trace (name or number 1..255)", args: 1, placeholder: "<tcp|udp|icmp|icmp6|number>", valueType: ValueIdentifier, valueDesc: "Protocol name or number (1..255)", valueExamples: []string{"tcp", "udp", "47", "ospf"}, validator: validateFlowTraceProtocol15679, children: nil},
			}},
		}},
	}},
	// #16814: the five modeled ALG classes accept their Junos-valid
	// sub-statements as opaque accepted-but-inert children (grammar in
	// schema_security_alg.go); only `disable` is enforced. Unknown tokens
	// still reject via validateALGPackedTokens in both shapes, including
	// packed statement bodies. Unsupported Junos ALG classes remain an
	// explicit opaque wildcard: compileALG records their names for the
	// #4232 accepted-but-inert warning, while their vendor-specific body
	// is intentionally outside xpf's modeled grammar. The wildcard is not a
	// blanket security escape — only this compiler-owned ALG value/body slot
	// ends inherited closed-world enforcement.
	"alg": {desc: "ALG (application layer gateway) control", closedWorldOpaque: true, nodeValidator: validateALGPackedTokens, children: map[string]*schemaNode{
		"dns":  algProtoSchema16814("dns"),
		"ftp":  algProtoSchema16814("ftp"),
		"sip":  algProtoSchema16814("sip"),
		"tftp": algProtoSchema16814("tftp"),
		"pptp": algProtoSchema16814("pptp"),
	}, wildcard: &schemaNode{desc: "Unsupported ALG class (accepted-only; compiler warning)", closedWorldOpaque: true, children: map[string]*schemaNode{
		"disable": {desc: "Disable this ALG class", children: nil},
	}}},
	"ike": {desc: "IKE (Phase 1) configuration", children: map[string]*schemaNode{
		// M2 (#2008): the IKE (Phase 1) proposal body is fully compiled
		// (compiler_ipsec.go compileIKE proposal loop) and rendered to
		// swanctl (pkg/ipsec/ipsec.go), but the schema left
		// `proposal.children: nil` — so authentication-method/dh-group/
		// lifetime-seconds got no commit-time validation or `?`
		// completion. A bad authentication-method errors only later at
		// swanctl-generation time (authMethodToSwan); a 0/garbage
		// dh-group or lifetime-seconds silently compiles to 0 and drops
		// the term. encryption/authentication-algorithm stay untyped:
		// the renderer normalizes arbitrary algorithm spellings by string
		// substitution, so an enum here would false-reject valid configs.
		//
		// dh-group uses ValidateDHGroup (both bare-integer and group<N>):
		// the IKE compiler loop (compiler_ipsec.go compileIKE) strips the
		// "group" prefix before strconv.Atoi, so both spellings compile
		// identically. This is the deliberate asymmetry with the Phase-2
		// IPsec proposal below, whose compiler does NOT strip the prefix
		// and therefore validates dh-group as a plain positive integer.
		// #4313 — closed-world flip (Phase-1 IKE proposal crypto). The Junos
		// `security ike proposal <name>` grammar is LEAF-COMPLETE after adding
		// `description` below: the full keyword set is exactly
		// authentication-method, authentication-algorithm, dh-group,
		// encryption-algorithm, lifetime-seconds, and description — all modeled
		// here. The compiler (compiler_ipsec.go, the IKE proposal loop) reads a
		// STRICT SUBSET of those (authentication-method / encryption-algorithm /
		// authentication-algorithm / dh-group / lifetime-seconds); `description`
		// is cosmetic and compiler-ignored. Every modeled leaf carries its value
		// on the same statement line (no nested value block in Junos), so
		// closed-world never descends into an AST child of a value leaf in
		// EITHER parser shape — it cannot false-reject a valid config (the #4191
		// class the umbrella warns about). Phase-1 has no lifetime-kilobytes
		// (that is a Phase-2/ESP volume-rekey knob), so — unlike the sibling
		// `security ipsec proposal` — this subtree is complete with description
		// alone.
		//
		// Silent-drop here FAILS OPEN on crypto: a fat-fingered
		// `encryption-algorith aes-256-cbc` or `authentication-algoritm sha-256`
		// used to commit clean, the compiler then found no such child, and the
		// IKE Phase-1 SA negotiated WITHOUT the operator's chosen cipher/hash —
		// a silent downgrade to whatever the proposal (or a proposal-set
		// default) still carried, believed to be aes-256 while it was not. The
		// flip REJECTS the typo at strict operator commit (SchemaValidate); the
		// tolerant Store.Load / SyncApply path downgrades the reject to a warning
		// (#1960, configstore compileTreeLenient), so a stored or peer-synced
		// config is never bricked.
		"proposal": {desc: "IKE proposal name", args: 1, placeholder: "<proposal-name>", packedStatements: true, closedWorld: true, children: map[string]*schemaNode{
			"authentication-method": {desc: "IKE authentication method", args: 1, placeholder: "<method>",
				valueType: ValueEnumOf, valueDesc: "IKE phase 1 authentication method",
				valueExamples: []string{"pre-shared-keys", "rsa-signatures", "ecdsa-signatures", "ecdsa-signatures-256", "ecdsa-signatures-384"},
				validator:     ValidateEnum([]string{"pre-shared-keys", "rsa-signatures", "ecdsa-signatures", "ecdsa-signatures-256", "ecdsa-signatures-384"}), children: nil},
			"dh-group": {desc: "Diffie-Hellman group (e.g. 14 or group14)", args: 1, placeholder: "<dh-group>",
				valueType: ValueDHGroup, valueDesc: "Diffie-Hellman group",
				valueExamples: []string{"2", "14", "group19"}, validator: ValidateDHGroup, children: nil},
			"encryption-algorithm":     {desc: "Encryption algorithm (e.g. aes-256-cbc, aes-256-gcm)", args: 1, placeholder: "<algorithm>", children: nil},
			"authentication-algorithm": {desc: "Authentication/integrity algorithm (e.g. sha-256, hmac-sha-256-128)", args: 1, placeholder: "<algorithm>", children: nil},
			"lifetime-seconds": {desc: "IKE SA lifetime in seconds (1..86400)", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "IKE SA lifetime in seconds (1..86400)",
				valueExamples: []string{"3600", "28800", "86400"}, validator: ValidateInteger(1, MaxIPsecLifetimeSeconds), children: nil},
			// #4313: modeled so the closed-world flip is LEAF-COMPLETE. Junos
			// allows a cosmetic `description` on an IKE proposal; xpf ignores it
			// at compile (the IKE proposal loop has no case for it), but it MUST
			// be modeled or closed-world would false-reject a valid config that
			// carries it. scalar:true rejects a trailing token (#3332) — a
			// multi-word description must be quoted.
			"description": {desc: "Proposal description", args: 1, scalar: true, placeholder: "<text>", children: nil},
		}},
		// packedStatements (#8768): compileIPsec reads `mode`, `proposals`,
		// `proposal-set` and `pre-shared-key` as separate statements, and the
		// packed spelling `policy p1 pre-shared-key ascii-text <k> mode main;`
		// used to collapse them into one node, recovering the PSK and silently
		// losing the mode. Both spellings compiled cleanly and disagreed.
		"policy": {desc: "IKE policy name", args: 1, placeholder: "<policy-name>", packedStatements: true, children: map[string]*schemaNode{
			// #3896: type mode/version/nat-traversal so a typo fails closed at
			// commit instead of silently downgrading. The accepted sets mirror
			// exactly what the strongSwan generator (pkg/ipsec) recognizes:
			// mode "aggressive" → aggressive=yes else main (ike.go
			// resolveIKESettings); any unrecognized spelling silently fell back
			// to main-mode before this gate.
			"mode": {desc: "IKE phase 1 mode (main|aggressive)", args: 1, placeholder: "<mode>",
				valueType: ValueEnumOf, valueDesc: "IKE phase 1 negotiation mode",
				valueExamples: []string{"main", "aggressive"},
				validator:     ValidateEnum([]string{"main", "aggressive"}), children: nil},
			// multi (#3904): `proposals [ p1 p2 ]` offers every listed IKE
			// proposal for phase-1 negotiation. Without multi the flat-set
			// path strands every reference past the first as a child node and
			// the compiler dropped them (crypto-negotiation narrowing).
			"proposals": {desc: "IKE proposal reference(s)", args: 1, multi: true, placeholder: "<proposal-name>", children: nil, refuseNonLeafBlockChildren: true},
			// #4297 (V-1): predefined IKE proposal-set shorthand. Typed so a
			// typo (`proposal-set standrd`) fails closed at commit; the
			// compiler (expandIKEProposalSets) expands a valid keyword into
			// concrete synthetic proposals so the common vSRX idiom commits a
			// working tunnel instead of being silently dropped.
			"proposal-set": {desc: "Predefined IKE proposal set", args: 1, placeholder: "<set>",
				valueType: ValueEnumOf, valueDesc: "predefined IKE proposal set",
				valueExamples: []string{"standard", "suiteb-gcm-128"},
				validator:     ValidateEnum(ProposalSetNames()), children: nil},
			// args: 2 declares the shape the description has always stated and
			// the compiler has always read — `pre-shared-key ascii-text <key>`
			// is THREE tokens, and compileIPsec takes the value from Keys[2].
			// Leaving args at 0 meant consumeNodeKeys could not tell where this
			// statement ended, so a packed tail carrying a SECOND statement
			// (`... mode main`) could not be split and the second was swallowed
			// (#8768). Declaring the arity is what makes the split possible.
			"pre-shared-key":      {desc: "Pre-shared key (ascii-text <key>)", args: 2, placeholder: "ascii-text <key>", children: nil},
			"pre-shared-key-file": {desc: "Path to 0600 file containing pre-shared key", args: 1, placeholder: "<path>", children: nil},
			// #15752 (G18-02): Junos cert counterpart to pre-shared-key.
			"local-certificate": {desc: "Local certificate for IKE authentication", args: 1, placeholder: "<certificate-name>", children: nil},
		}},
		// packedStatements (#8768): the gateway reader reads address,
		// external-interface, local-identity and the rest as separate
		// statements; the packed spelling collapsed them into one node and
		// lost everything after the first. Grammar from gatewaySchemaNode
		// (#17172) — shared with `security ipsec gateway`.
		"gateway": gatewaySchemaNode(),
	}},
	"ipsec": {desc: "IPsec configuration", children: map[string]*schemaNode{
		// M2 (#2008): IPsec (Phase 2) proposal mirror of the IKE proposal
		// above. The Phase 2 proposal carries `protocol` (esp|ah) instead
		// of authentication-method and has no DPD; it is compiled by
		// compiler_ipsec.go compileIPsec proposal loop and rendered by
		// buildESPProposal. Same typing rationale: validate dh-group and
		// lifetime-seconds (silent-zero footgun), leave the algorithm and
		// protocol spellings untyped (the renderer accepts a wide set).
		//
		// dh-group is validated with ValidateDHGroup (both the bare integer
		// and the Junos `group<N>` spelling). As of #2639 the Phase-2
		// compiler (compiler_ipsec.go compileIPsec proposal loop) strips the
		// "group" prefix via the shared parseDHGroup helper — exactly like
		// the IKE loop — so `group14` now compiles to DHGroup=14 and renders
		// the modp/ecp term. Before #2639 the loop used a bare strconv.Atoi
		// that dropped `group14` to DHGroup=0 (silent PFS loss), and this
		// gate deliberately rejected the prefixed spelling to stay
		// compiler-faithful; the compiler fix lets both gates accept it.
		// #4313 — closed-world flip (Phase-2 ESP crypto), the sibling of the
		// already-closed Phase-1 `security ike proposal`. The subtree is now
		// LEAF-COMPLETE: the full Junos `security ipsec proposal <name>` grammar
		// is exactly protocol, encryption-algorithm, authentication-algorithm,
		// dh-group, lifetime-seconds, lifetime-kilobytes, and description. The
		// first five were already modeled; this change models lifetime-kilobytes
		// (the ESP volume-rekey knob that DISTINGUISHES the Phase-2 proposal from
		// the Phase-1 IKE proposal — Phase-1 has none) and the cosmetic
		// description. The compiler (compiler_ipsec.go, the IPsec proposal loop)
		// reads protocol / encryption-algorithm / authentication-algorithm /
		// dh-group / lifetime-seconds / lifetime-kilobytes and ignores
		// description, i.e. a subset of the modeled set — so closing carries no
		// false-reject risk (the #4191 class). Every leaf carries its value on
		// the same statement line (no nested value block in Junos), so
		// closed-world never descends into an AST child of a value leaf in
		// either parser shape. Silent-drop here FAILS OPEN on crypto exactly
		// like the IKE proposal: a fat-fingered `encryption-algorith` used to
		// commit clean and the ESP SA negotiated WITHOUT the operator's cipher
		// (a silent downgrade). The flip rejects the typo at strict commit; the
		// tolerant Load/SyncApply path downgrades it to a warning (#1960).
		// lifetime-kilobytes is captured but accepted-only (not enforced) — see
		// the ValidateConfig advisory in compiler_validate_warn.go.
		"proposal": {desc: "IPsec (Phase 2) proposal name", args: 1, placeholder: "<proposal-name>", packedStatements: true, closedWorld: true, children: map[string]*schemaNode{
			// #4298 (V-2): type the protocol so a typo fails closed. `ah`
			// is an accepted value here (grammar-valid) but hard-rejected at
			// commit by validateIPsecProposalProtocolStrict — xpf does not
			// support AH and must NOT silently render it as ESP with a
			// fabricated cipher.
			"protocol": {desc: "IPsec protocol (esp|ah)", args: 1, placeholder: "<protocol>",
				valueType: ValueEnumOf, valueDesc: "IPsec security protocol",
				valueExamples: []string{"esp", "ah"},
				validator:     ValidateEnum([]string{"esp", "ah"}), children: nil},
			"encryption-algorithm":     {desc: "Encryption algorithm (e.g. aes-256-cbc, aes-256-gcm)", args: 1, placeholder: "<algorithm>", children: nil},
			"authentication-algorithm": {desc: "Authentication/integrity algorithm (e.g. hmac-sha-256-128)", args: 1, placeholder: "<algorithm>", children: nil},
			"dh-group": {desc: "Diffie-Hellman group for PFS (e.g. 14 or group14)", args: 1, placeholder: "<dh-group>",
				valueType: ValueDHGroup, valueDesc: "Diffie-Hellman group (PFS modp/ecp number)",
				valueExamples: []string{"2", "14", "group19"}, validator: ValidateDHGroup, children: nil},
			"lifetime-seconds": {desc: "IPsec SA lifetime in seconds (1..86400)", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "IPsec SA lifetime in seconds (1..86400)",
				valueExamples: []string{"3600", "28800", "86400"}, validator: ValidateInteger(1, MaxIPsecLifetimeSeconds), children: nil},
			// #4313: modeled so the closed-world flip is LEAF-COMPLETE. The ESP
			// volume-based rekey threshold; captured (IPsecProposal.LifetimeKilobytes)
			// but accepted-only — the renderer does not yet program a byte-based
			// rekey, so ValidateConfig emits an advisory (compiler_validate_warn.go).
			"lifetime-kilobytes": {desc: "IPsec SA volume-based rekey threshold in kilobytes (accepted, not enforced)", args: 1, placeholder: "<kilobytes>",
				valueType: ValueInteger, valueDesc: "IPsec SA lifetime in kilobytes",
				valueExamples: []string{"100000", "4294967294"}, validator: ValidateIntegerMin(1), children: nil},
			// #4313: modeled so the closed-world flip is LEAF-COMPLETE. Junos
			// allows a cosmetic `description` on an IPsec proposal; xpf ignores it
			// at compile (the IPsec proposal loop has no case for it), but it MUST
			// be modeled or closed-world would false-reject a valid config that
			// carries it. scalar:true rejects a trailing token (#3332) — a
			// multi-word description must be quoted.
			"description": {desc: "Proposal description", args: 1, scalar: true, placeholder: "<text>", children: nil},
		}},
		"policy": {desc: "IPsec policy name", args: 1, placeholder: "<policy-name>", children: map[string]*schemaNode{
			// #8844: `keys` was NOT declared while compileIPsec reads it as a child
			// (compiler_ipsec.go, `case "perfect-forward-secrecy"` iterates
			// p.Children for "keys"). The desc above already documented the child
			// it failed to declare. Undeclared meant the head was not a schema
			// child, the brace-elision pass was never ASKED about the
			// ("perfect-forward-secrecy","keys") pair, and the packed spelling
			// `perfect-forward-secrecy keys group14;` produced PFSGroup=0 --
			// byte-identical to never configuring PFS at all.
			//
			// This is the #8800 shape failing in the INSECURE direction. The other
			// members fail closed (a zero-address NAT pool is rejected at strict
			// commit; an empty application-set is caught by #3146); this one
			// commits clean with forward secrecy silently off, and no gate can
			// detect it afterwards because 0 is a legitimate "disabled" value.
			//
			// No keyValidator/validator on `keys`: parseDHGroup accepts any
			// `group<N>` or bare integer and leaves PFSGroup at 0 otherwise, and
			// validating here would newly REJECT a value the tolerant Load path
			// accepts today. The silent-disable-by-bad-value route is noted on
			// #8844 as a separate question from the silent-disable-by-SPELLING
			// route this fixes.
			"perfect-forward-secrecy": {desc: "Perfect forward secrecy (keys group<N>)", children: map[string]*schemaNode{
				// #8845: valueType is REQUIRED for the validator to run. walkSchemaNode
				// gates on isTypedLeaf() && validator != nil, so a validator on an
				// untyped leaf is SILENTLY INERT -- it compiles, it reads as wired, and
				// it never executes. Measured: with the validator alone,
				// SchemaValidate returned nil for group99 AND nonsense.
				//
				// ValidateDHGroup is the SINGLE SOURCE OF TRUTH, shared with the
				// proposal-level dh-group leaf and with ipsec.formatDHGroup via
				// config.DHGroupKeyword (#8597). Not a second list.
				"keys": {desc: "Diffie-Hellman group for phase-2 PFS (e.g. group14)", args: 1, placeholder: "<group>",
					valueType: ValueDHGroup, valueDesc: "Diffie-Hellman group",
					valueExamples: []string{"14", "group19"}, validator: ValidateDHGroup, children: nil},
			}},
			// multi (#3904): mirror of the IKE proposals leaf — offer every
			// listed ESP proposal for phase-2 negotiation.
			"proposals": {desc: "IPsec proposal reference(s)", args: 1, multi: true, placeholder: "<proposal-name>", children: nil, refuseNonLeafBlockChildren: true},
			// #4297 (V-1): predefined IPsec (ESP) proposal-set shorthand;
			// mirror of the IKE policy leaf (expandIPsecProposalSets).
			"proposal-set": {desc: "Predefined IPsec proposal set", args: 1, placeholder: "<set>",
				valueType: ValueEnumOf, valueDesc: "predefined IPsec proposal set",
				valueExamples: []string{"standard", "suiteb-gcm-128"},
				validator:     ValidateEnum(ProposalSetNames()), children: nil},
		}},
		// #8796/#17172: the `security ipsec` gateway is the same container
		// as the `security ike` one — same children, same compiler path —
		// so both come from gatewaySchemaNode. Fixing one spelling and not
		// the other leaves the defect live at a spelling an operator
		// reaches the same way.
		"gateway": gatewaySchemaNode(),
		"vpn": {desc: "IPsec VPN tunnel name", args: 1, packedFlatRun: true, placeholder: "<vpn-name>", children: map[string]*schemaNode{
			// #5297: type the leaf so a non-canonical bind-interface (anything
			// but st<N> / st<N>.<unit>) fails closed at commit-check instead of
			// committing and then creating no XFRM device at reconciliation
			// (silent route-based-VPN down). The compiled-config strict gate
			// (compiler_ipsec_bindiface.go) keeps its parallel id-0 rejection
			// for group-expanded / packed forms the schema layer can miss
			// (#1960 layered defense). Tolerant Load/SyncApply downgrades this
			// to a warning (schemaValidateExpandedTree in configstore).
			"bind-interface": {desc: "Secure-tunnel interface to bind (st<N> or st<N>.<unit>)", args: 1, placeholder: "<st-interface>",
				valueType: ValueSecureTunnelIf, valueDesc: "IPsec secure-tunnel interface (st<N> or st<N>.<unit>)",
				valueExamples: []string{"st0", "st0.1"},
				validator:     ValidateSecureTunnelBindInterface, children: nil},
			// #5649 (C181-M22): type the enum so a typo (`cler`) fails closed at
			// commit instead of storing verbatim and silently becoming
			// strongSwan's copy-DF default. The renderer at pkg/ipsec/policy.go
			// only emits copy_df for copy/set/clear and OMITS the directive for
			// anything else, so `df-bit cler` would leave the outer DF copied
			// (the opposite of an intended `clear`) and blackhole oversized
			// encapsulated packets via PMTUD while commit reported success.
			// Mirrors the #4301 establish-tunnels pattern; the copy/set/clear
			// set matches the renderer's switch exactly.
			"df-bit": {desc: "Outer-header DF bit handling (copy|set|clear)", args: 1, placeholder: "<mode>",
				valueType: ValueEnumOf, valueDesc: "outer-header DF bit mode",
				valueExamples: []string{"copy", "set", "clear"},
				validator:     ValidateEnum([]string{"copy", "set", "clear"}), children: nil},
			// #4301 (V-5): type the enum so a typo (`on-tarffic`) fails closed
			// at commit instead of silently selecting a different tunnel-
			// establishment mode. `immediately` starts the child, `on-traffic`
			// installs a trap for first-packet initiation, and responder-only
			// omits start_action. An absent statement is the Junos default,
			// on-traffic (#14592): the renderer emits trap for "".
			"establish-tunnels": {desc: "Tunnel establishment (immediately|on-traffic|responder-only)", args: 1, placeholder: "<mode>",
				valueType: ValueEnumOf, valueDesc: "tunnel establishment mode",
				valueExamples: []string{"immediately", "on-traffic", "responder-only"},
				validator:     ValidateEnum([]string{"immediately", "on-traffic", "responder-only"}), children: nil},
			// #4300 (V-4): manual-key SA block. Grammar present for completion,
			// but validateIPsecManualKeyStrict hard-rejects any VPN carrying it
			// at commit — xpf has no manual-key path and must not leave a silent
			// dead tunnel.
			"manual": {desc: "Manual-key SA (NOT supported — rejected at commit; use an IKE-negotiated VPN)", children: map[string]*schemaNode{
				"protocol":                 {desc: "Manual SA protocol (esp|ah)", args: 1, placeholder: "<protocol>", children: nil},
				"spi":                      {desc: "Security parameter index", args: 1, placeholder: "<spi>", children: nil},
				"encryption":               {desc: "Manual SA encryption (algorithm + key)", children: nil},
				"authentication":           {desc: "Manual SA authentication (algorithm + key)", children: nil},
				"encryption-algorithm":     {desc: "Manual SA encryption algorithm", args: 1, placeholder: "<algorithm>", children: nil},
				"authentication-algorithm": {desc: "Manual SA authentication algorithm", args: 1, placeholder: "<algorithm>", children: nil},
			}},
			// #4299 (V-3): vpn-monitor. Accepted-but-not-enforced — captured so
			// ValidateConfig emits an advisory; xpf has no ICMP-probe liveness /
			// st0 interface-state coupling yet.
			//
			// #4313 PR-C — closed-world flip. The Junos `vpn-monitor` block is
			// LEAF-COMPLETE: its entire grammar is exactly `source-interface`,
			// `destination-ip`, and `optimized` (all modeled), and the compiler
			// (compiler_ipsec.go vpn-monitor arm ~line 478) reads ONLY these
			// three keywords. source-interface/destination-ip are value leaves
			// whose value rides on the same statement line and optimized is a
			// bare flag, so closed-world never descends into an AST child — it
			// cannot false-reject a valid config (#4191 class). A typo under
			// vpn-monitor is now REJECTED at strict commit instead of silently
			// dropped (the #4313 bug); the tolerant Load/SyncApply path
			// downgrades to a warning (#1960).
			// packedStatements (#8768): compileIPsec reads destination-ip and
			// source-interface as separate statements; the packed spelling
			// collapsed both into one node. Measured across every admitted leaf
			// pair, not the one pair it was first reported on.
			"vpn-monitor": {desc: "Tunnel liveness monitoring (accepted-but-not-enforced advisory)", packedStatements: true, closedWorld: true, children: map[string]*schemaNode{
				"source-interface": {desc: "Probe source interface", args: 1, placeholder: "<interface-name>", children: nil},
				"destination-ip":   {desc: "Probe destination IP", args: 1, placeholder: "<address>", children: nil},
				"optimized":        {desc: "Send probes only when there is no outbound traffic", children: nil},
			}},
			// #10327: compileIPsec reads these direct VPN leaves as well as
			// the nested `ike { ... }` spelling. Model both forms so direct
			// configurations commit and a misspelled direct leaf is rejected
			// by the inherited closed-world boundary.
			"gateway":             {desc: "IKE gateway reference", args: 1, placeholder: "<gateway-name>", children: nil},
			"ipsec-policy":        {desc: "IPsec policy reference", args: 1, placeholder: "<policy-name>", children: nil},
			"local-identity":      {desc: "Local identity (default local traffic selector)", args: 1, placeholder: "<identity>", children: nil},
			"remote-identity":     {desc: "Remote identity (default remote traffic selector)", args: 1, placeholder: "<identity>", children: nil},
			"pre-shared-key":      {desc: "Pre-shared key for this VPN", args: 1, placeholder: "<key>", children: nil},
			"pre-shared-key-file": {desc: "Path to 0600 file containing pre-shared key for this VPN", args: 1, placeholder: "<path>", children: nil},
			"local-address":       {desc: "Local tunnel endpoint address", args: 1, placeholder: "<address>", children: nil},
			// #4313 PR-C — closed-world flip. The Junos IPsec
			// `traffic-selector <name>` block is LEAF-COMPLETE: its entire
			// grammar is exactly `local-ip <prefix>` and `remote-ip <prefix>`
			// (both modeled), and the compiler (compiler_ipsec.go, the
			// traffic-selector loop ~line 495) reads ONLY these two keywords.
			// Each is a value leaf whose prefix rides on the same statement
			// line (no nested block in Junos), so closed-world never descends
			// into an AST child of local-ip/remote-ip in either parser shape —
			// it cannot false-reject a valid config (the #4191 class the
			// umbrella warns about). closedWorld is inherited down every
			// descendant level by walkSchemaNode's childClosed fold, so a typo
			// (`local-op`) or garbage keyword under the selector is REJECTED at
			// strict operator commit (SchemaValidate) instead of committing
			// clean and being silently dropped — the #4313 silent-inert bug
			// (a malformed selector would apply the wrong crypto proxy-id). The
			// tolerant Load/SyncApply path downgrades the reject to a warning
			// (#1960, configstore compileTreeLenient), so a stored or
			// peer-synced config is never bricked.
			"traffic-selector": {desc: "Traffic selector name", args: 1, placeholder: "<selector-name>", closedWorld: true, children: map[string]*schemaNode{
				"local-ip":  {desc: "Local traffic selector prefix", args: 1, placeholder: "<prefix>", children: nil},
				"remote-ip": {desc: "Remote traffic selector prefix", args: 1, placeholder: "<prefix>", children: nil},
			}},
			// #10327 keeps the direct leaves above and the existing nested
			// `ike` references below equivalent at the schema boundary.
			"ike": {desc: "IKE bindings for this VPN", children: map[string]*schemaNode{
				"gateway":      {desc: "IKE gateway reference", args: 1, placeholder: "<gateway-name>", children: nil},
				"ipsec-policy": {desc: "IPsec policy reference", args: 1, placeholder: "<policy-name>", children: nil},
			}},
		}},
	}},
	// #15752 (G18-01): security pki is captured (compiler_security_pki.go)
	// with an accepted-only ValidateConfig advisory — xpf has no SCEP/
	// CMPv2/CRL lifecycle runtime, so the stanza must not dangle silently
	// beside the rendered gateway certs = reference.
	"pki": {desc: "PKI / certificate management (accepted-only; no enrollment/CRL runtime, #15752)", packedStatements: true, children: map[string]*schemaNode{
		"ca-profile": {desc: "CA profile name", args: 1, packedStatements: true, placeholder: "<profile-name>", children: map[string]*schemaNode{
			"ca-identity": {desc: "CA identity", args: 1, placeholder: "<ca-identity>", children: nil},
			"enrollment": {desc: "CA enrollment", children: map[string]*schemaNode{
				"url":            {desc: "Enrollment URL", args: 1, placeholder: "<url>", children: nil},
				"retry":          {desc: "Enrollment retry count", args: 1, placeholder: "<count>", children: nil},
				"retry-interval": {desc: "Enrollment retry interval (seconds)", args: 1, placeholder: "<seconds>", children: nil},
			}},
			"revocation-check": {desc: "Revocation checking", children: map[string]*schemaNode{
				"crl": {desc: "Check CRL", children: map[string]*schemaNode{
					"url":                         {desc: "CRL URL", args: 1, placeholder: "<url>", children: nil},
					"refresh-interval":            {desc: "CRL refresh interval (hours)", args: 1, placeholder: "<hours>", children: nil},
					"disable-on-download-failure": {desc: "Disable on CRL download failure", children: nil},
				}},
				"use-ocsp": {desc: "Use OCSP for revocation checking", children: nil},
				"disable":  {desc: "Disable revocation checking", children: nil},
			}},
		}},
		"auto-re-enrollment": {desc: "Auto re-enrollment", children: map[string]*schemaNode{
			"certificate-id": {desc: "Certificate ID for auto re-enrollment", args: 1, placeholder: "<certificate-id>", children: nil},
		}},
	}},
	// Built in schema_security_dynamic_address.go (#9689 split this subtree out
	// when fail-mode took the file past the 1500 LOC refactoraudit floor).
	"dynamic-address": dynamicAddressSchema(),
	// #10078: host-key algorithms are compiler-owned key-type/value pairs
	// (`rsa-key`, `ecdsa-key`, `ed25519-key`, and vendor extensions). The
	// compiler iterates every child and writes its name/value, so modeling a
	// finite list would reject valid OpenSSH key types. Keep this exact host
	// body opaque while the `ssh-known-hosts` root remains closed.
	"ssh-known-hosts": {desc: "SSH known hosts (written to /etc/ssh/ssh_known_hosts)", children: map[string]*schemaNode{
		"host": {desc: "Known host name or address", args: 1, placeholder: "<hostname>", closedWorldOpaque: true, children: nil},
	}},
	"policy-stats": {desc: "Security policy statistics", children: map[string]*schemaNode{
		"system-wide": {desc: "System-wide policy statistics (enable|enabled|disable|disabled)", args: 1, placeholder: "<enable|enabled|disable|disabled>",
			valueType: ValueEnumOf, valueDesc: "system-wide policy statistics mode",
			valueExamples: []string{"enable", "enabled", "disable", "disabled"},
			validator:     ValidateEnum([]string{"enable", "enabled", "disable", "disabled"}), children: nil},
	}},
	"pre-id-default-policy": {desc: "Default policy before application identification", children: map[string]*schemaNode{
		"then": {desc: "Action", children: map[string]*schemaNode{
			// #3703: multi-value session-log LIST leaf (see sessionLogModeLeaf)
			// so a bracket `then log [ session-init session-close ]` lands BOTH
			// values and rejects an unknown token at commit. It was a container
			// whose bracket tail mis-nested and dropped the tail.
			"log": sessionLogModeLeaf("Logging options"),
		}},
	}},
}}

var schemaApplications = &schemaNode{desc: "Applications", children: map[string]*schemaNode{
	"application": {desc: "Application name", args: 1, valueHint: ValueHintAppName, placeholder: "<name>", children: map[string]*schemaNode{
		"protocol":         {desc: "Protocol", args: 1, placeholder: "<protocol>", children: nil},
		"destination-port": {desc: "Destination port", args: 1, placeholder: "<port>", children: nil},
		"source-port":      {desc: "Source port", args: 1, placeholder: "<port>", children: nil},
		// #3320: typed integer leaves (1..86400 s) so a malformed top-level
		// inactivity-timeout / timeout is rejected at commit-check by the
		// SchemaValidate gate (downgraded to a warning on the tolerant
		// load / peer-sync path by compileTreeLenient) instead of being silently
		// dropped to the global timeout. The inline-term shape (`term <t> ...
		// inactivity-timeout <n>`) is an opaque single statement to the schema
		// walk, so it is covered by validateApplicationSpecsStrict instead.
		"inactivity-timeout": {desc: "Inactivity timeout", args: 1, valueType: ValueInteger, valueDesc: "Timeout in seconds or never", valueExamples: []string{"300", "never"}, validator: validateAppTimeoutLeaf, placeholder: "<seconds|never>", children: nil},
		"timeout":            {desc: "Timeout", args: 1, valueType: ValueInteger, valueDesc: "Timeout in seconds or never", valueExamples: []string{"300", "never"}, validator: validateAppTimeoutLeaf, placeholder: "<seconds|never>", children: nil},
		"alg":                {desc: "Application layer gateway", args: 1, placeholder: "<alg>", children: nil},
		"description":        {desc: "Description", args: 1, scalar: true, placeholder: "<text>", children: nil},
		// #3348: typed ICMP/ICMPv6 type/code constraints (0..255) so an operator
		// can author a constrained custom echo / traceroute / ICMP-control app —
		// the runtime supports it (userspace-dp icmp_constraints, the #3020 fix)
		// but the grammar previously did not. Range-validated at the strict
		// commit gate; validateApplicationSpecsStrict additionally rejects the
		// constraint on a non-ICMP protocol (and a code without a type).
		// #15198: icmp-type also accepts a Junos symbolic name (echo-request,
		// ...), resolved by protocol in the compiler via the shared
		// icmpTypeNames/icmp6TypeNames tables; icmp-code stays numeric-only.
		"icmp-type": {desc: "ICMP/ICMPv6 message type", args: 1, valueType: ValueInteger, valueDesc: "ICMP type (numeric 0..255 or Junos name, e.g. echo-request = 8, ICMPv6 echo-request = 128)", valueExamples: []string{"8", "128", "echo-request"}, validator: ValidateICMPTypeValue, placeholder: "<type>", children: nil},
		"icmp-code": {desc: "ICMP/ICMPv6 message code", args: 1, valueType: ValueInteger, valueDesc: "ICMP code", valueExamples: []string{"0"}, validator: ValidateICMPCodeValue, placeholder: "<code>", children: nil},
		"term":      {desc: "Term", args: 1, placeholder: "<term>", children: nil},
	}},
	// #8825: the members were undeclared, so the brace-elision pass was never
	// ASKED about them and `application-set as1 application a1;` compiled to a
	// set with ZERO members while the braced form carried them. Same shape as
	// #8800, and the same two-part remedy: declare so the pass asks, and admit
	// ("application-set","application") / ("application-set","application-set")
	// in compactNormalizeInScope so it says yes.
	//
	// `description` is deliberately NOT declared here. It was measured
	// separately and is BENIGN: compileApplications accepts it "without adding
	// a member and without flagging it", and ApplicationSet has no Description
	// field, so the value lands nowhere by design and no spelling can lose it.
	// Declaring it would move completion and validation and change no compiled
	// result, which is a different change from this one.
	//
	// multi:true on both members because a bracketed list collapses onto one
	// leaf (`application [ a b c ]`, #2419/#5181) and applicationSetMemberValues
	// reads the whole token run. groupReplace is NOT set: these are pure
	// single-token value lists with no separator or operation keyword, which is
	// exactly the leaf-list UNION case apply-groups is meant to handle (#4070),
	// unlike the NAT pool address leaf that packs `to`/`port` (#8816).
	"application-set": {desc: "Application set", args: 1, valueHint: ValueHintAppSetName, placeholder: "<name>", children: map[string]*schemaNode{
		"application":     {desc: "Application member of this set", args: 1, multi: true, valueHint: ValueHintAppName, placeholder: "<application>", children: nil},
		"application-set": {desc: "Nested application-set member", args: 1, multi: true, valueHint: ValueHintAppSetName, placeholder: "<application-set>", children: nil},
	}},
}}
