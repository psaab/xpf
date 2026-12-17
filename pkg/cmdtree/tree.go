// Package cmdtree defines the canonical CLI command trees for xpf.
//
// This is the SINGLE SOURCE OF TRUTH for all command trees used by:
//   - pkg/cli (local interactive CLI)
//   - pkg/grpcapi (gRPC completion handler)
//   - cmd/cli (remote CLI client)
//
// When adding a new command, add it here and it automatically appears
// in tab completion, ? help, and resolveCommand across all CLIs.
package cmdtree

import (
	"fmt"
	"io"
	"maps"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/config"
)

// ValueType classifies the value a typed-leaf node accepts. #1319.
//
// The canonical definition lives in pkg/config (config.ValueType) so the
// config-grammar schema (config.setSchema — the live config-mode `set`
// completion + validation tree) can carry typed-leaf metadata directly
// without a config→cmdtree→config import cycle. cmdtree re-exports the
// type + constants + Placeholder via aliases so its operational-tree
// leaves are unchanged. See #1319 plan §5 ("Type ownership").
type ValueType = config.ValueType

const (
	// ValueAny is the legacy default: any string accepted, no validation.
	ValueAny = config.ValueAny
	// ValueRate is a Junos bandwidth value (bits/sec) with k/m/g suffix.
	ValueRate = config.ValueRate
	// ValueByteSize is a byte-count value with k/m/g suffix.
	ValueByteSize = config.ValueByteSize
	// ValueByteSizeOrPercent is a scheduler buffer size: byte-count with
	// k/m/g suffix, or percent with an explicit % suffix.
	ValueByteSizeOrPercent = config.ValueByteSizeOrPercent
	// ValuePercent is a percent value in the range [0, 100] (no suffix).
	ValuePercent = config.ValuePercent
	// ValueInteger is a bare integer; range enforced by the Validator.
	ValueInteger = config.ValueInteger
	// ValueIdentifier is a bare Junos identifier (no spaces, no quotes).
	ValueIdentifier = config.ValueIdentifier
	// ValueEnumOf is one of a fixed set of names (set lives in Validator).
	ValueEnumOf = config.ValueEnumOf
	// ValueBool is "true" or "false".
	ValueBool = config.ValueBool
	// ValueIPAddress is an IP address without a prefix length (#1319 PR 3).
	ValueIPAddress = config.ValueIPAddress
	// ValueCIDR is an IP address with a prefix length (#1319 PR 3).
	ValueCIDR = config.ValueCIDR
)

// LeafValidator is the typed-leaf validator signature: it takes only
// the raw token (validation runs before compile, so no *Config exists;
// #16162). Validators return nil for accepted input.
//
// We alias config.LeafValidator (same function signature) so operational
// cmdtree Nodes can carry validators declared in pkg/config directly. The
// config-mode typed-leaf gate (config.SchemaValidate, #1319 PR 1) lives in
// pkg/config and validates config.setSchema; this alias only serves the
// operational tree's own typed leaves.
type LeafValidator = config.LeafValidator

// Node defines a completion tree node with description, children, and optional dynamic values.
//
// #1319: optional typed-leaf fields (ValueType, ValueDesc, ValueExamples,
// Validator) describe the value an OPERATIONAL-tree leaf accepts. The zero
// value of ValueType is ValueAny — every existing Node is backward
// compatible by construction. Config-mode typed leaves live on
// config.setSchema, not here (see the two-SSOT note at the top of this
// package / docs/config-schema.md).
type Node struct {
	Desc      string
	Children  map[string]*Node
	DynamicFn func(cfg *config.Config) []string
	// ContextDynamicFn is like DynamicFn but receives the consumed words
	// so completions can depend on earlier arguments (e.g. zone pair).
	ContextDynamicFn func(cfg *config.Config, words []string) []string

	// ValueType, if set to a non-ValueAny value, marks this node as a
	// typed leaf: it accepts exactly one value of the given kind, and
	// SchemaValidate (pkg/config) will invoke Validator on the raw
	// string at commit-check time.
	ValueType ValueType
	// ValueDesc is a one-line human description of the value slot
	// shown in `?` completion (e.g. "Bandwidth (e.g. 100k, 10m, 1g)").
	ValueDesc string
	// ValueExamples lists illustrative values surfaced in `?` completion.
	// These appear as plain completion candidates so operators can pick
	// one. Examples are NOT validated as the only acceptable inputs;
	// Validator owns acceptance.
	ValueExamples []string
	// Validator, if set, is called at SchemaValidate time to accept or
	// reject the raw string at this leaf.
	Validator LeafValidator

	// AcceptsArgs marks a node that consumes trailing words this tree
	// deliberately does not model, so Canonicalize resolves the command
	// instead of returning CanonicalUnknown (#8304).
	//
	// It exists because "offers completions" and "accepts an argument" are
	// DIFFERENT properties that HasDynamic conflated. `show log <filename>`
	// takes an argument and has no completion source; before this the only
	// way to say "an argument is legal here" was to attach a DynamicFn that
	// returned nothing — declaring a completion source that does not exist in
	// order to describe acceptance.
	//
	// Having no way to say it was not cosmetic. A caller enforcing a
	// login-class restriction fails CLOSED on anything but CanonicalOK
	// (evaluateCommandRegex, pkg/cli/permissions_regex.go), so an
	// unmodelled-but-legal argument means ANY class carrying allow-commands or
	// deny-commands is refused a lawful command outright. Measured before this
	// change: `show log messages`, `show log 50` — the very `[N]` form that
	// node's own Desc advertises — and every `show configuration <stanza>
	// <deeper>` were CanonicalUnknown.
	//
	// OPT-IN, NEVER A RELAXATION. An unmarked node is exactly as strict as
	// before, so this cannot re-open the #8289 sibling-descent bypass. Set it
	// only where the dispatcher genuinely reads trailing words: it is a claim
	// that the command is REAL, and modelling one the CLI refuses is the
	// mirror defect. `clear security flow session all` is the worked example —
	// it looks like a peer of these, but parseClearSessionFilter rejects `all`
	// as an unknown filter, so it is correctly CanonicalUnknown and is NOT
	// marked.
	//
	// It consumes ARBITRARILY MANY trailing words, because Canonicalize leaves
	// currentNode in place across the skip. That is what a config hierarchy
	// path needs, and why a typed-leaf ValueType — admitting exactly one —
	// cannot express these. A dynamic node used to share this arm and its
	// unbounded absorption; since #9505 it takes one value, like a typed leaf.
	// Under an Options node the absorption stops at the next option keyword.
	// Since #16472 the shared form walk (CanonicalForms /
	// chargeTokens16472 in canonical_forms_16472.go) also reads this flag to
	// end a command form at an AcceptsArgs node, as the pkg/cli walk did
	// before the move; that is a deliberate second reader, not drift.
	AcceptsArgs bool
	// OptionalSelector marks a terminal command whose handler consumes at most
	// one optional word immediately after the keyword path. It is narrower
	// than AcceptsArgs: arbitrary tails and output pipes are not admitted.
	// ValidateOperationalGate uses it only for that selector position.
	OptionalSelector bool
	// LossProbe marks the data-plane statistics leaf, whose handler also
	// serves the two private HA probes `loss-baseline` and
	// `loss-since <token>` (#18635). The gate admits exactly those tails and
	// refuses every other suffix. ValidateOperationalGate is the only reader.
	LossProbe bool

	// Options marks a node whose dispatcher parses its children as combinable
	// OPTIONS, in any order (#9505): `show security flow session zone trust
	// destination-port 22`, `ping <host> routing-instance <ri> count 5`.
	//
	// Canonicalize gives every value slot exactly one value. Without this
	// flag the word after that value must be a child of the node that took it,
	// or the line is refused: #8289's rule, extended to values. With it, the
	// walk returns to this node's children once an option is complete, so the
	// next option resolves (and is canonicalized) instead of being absorbed as
	// raw text.
	//
	// Set it only where the dispatcher really loops over its arguments.
	// `show route` looks like an option list and is not: handleShowRoute
	// dispatches on args[0] and drops the rest, so `show route table X
	// protocol Y` runs `show route table X`. Marking it would let an anchored
	// deny on that command be stepped around with a sibling keyword, the
	// bypass this flag must not reopen. Honoured in Canonicalize and, since
	// #16472, in CanonicalForms / chargeTokens16472
	// (canonical_forms_16472.go) — the shared form walk that derives the
	// spellings every login-class gate judges; it reads the flag to end a
	// command form at an Options container exactly as the form walk in
	// pkg/cli did before the move. No other reader is permitted.
	Options bool

	// RequiresValue marks a dynamic node (#14687) whose value is mandatory:
	// the line may not end at this node. A typed leaf always requires its
	// value; a dynamic node by default does not, because many bare dynamic
	// commands list everything (`show security zones`, `show interfaces`).
	// Set this only where the dispatcher has no bare form and instead widens
	// to a broader listing when the value is missing — e.g. `show firewall
	// filter` (lists all filters), `show security screen ids-option` (lists
	// all profiles). Without it Canonicalize returned OK for the dangling
	// selector, so the RBAC gate judged the selector string while the
	// handler ran the broader command. Honoured only in Canonicalize.
	RequiresValue bool
	// ModifierOnly marks a child keyword of a dynamic node that may appear
	// only BEFORE the dynamic value, never after it (#14688). Canonicalize
	// refuses it once the value is filled: the handlers for such keywords
	// are unfiltered whole-set views (or a different subcommand) that take
	// no selector, so `show interfaces <name> terse` judged as the longer
	// string would evade an anchored deny on `show interfaces <name>`
	// while the handler renders the unfiltered view / summary and drops
	// the keyword. Keywords that DO honour a selector (detail/extensive
	// on interfaces) are not marked. Honoured only in Canonicalize.
	ModifierOnly bool
}

// HasDynamic returns true if the node has any dynamic completion function.
func (n *Node) HasDynamic() bool {
	return n.DynamicFn != nil || n.ContextDynamicFn != nil
}

// IsTypedLeaf reports whether the node carries a non-default ValueType,
// i.e. it expects exactly one typed value at the next slot.
func (n *Node) IsTypedLeaf() bool {
	return n.ValueType != ValueAny
}

// DynamicValues returns dynamic completion values, preferring ContextDynamicFn.
func (n *Node) DynamicValues(cfg *config.Config, words []string) []string {
	if n.ContextDynamicFn != nil {
		return n.ContextDynamicFn(cfg, words)
	}
	if n.DynamicFn != nil {
		return n.DynamicFn(cfg)
	}
	return nil
}

// Candidate holds a command name and its description for display.
type Candidate struct {
	Name string
	Desc string
}

// sourceNATRuleNames / destNATRuleNames return configured rule names for
// the `show security nat {source,destination} rule <name>` completer
// (#15773), nil-skipping tolerant-load shapes (#4866).
func sourceNATRuleNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	var names []string
	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		for _, rule := range rs.Rules {
			if rule != nil {
				names = append(names, rule.Name)
			}
		}
	}
	return names
}

func destNATRuleNames(cfg *config.Config) []string {
	if cfg == nil || cfg.Security.NAT.Destination == nil {
		return nil
	}
	var names []string
	for _, rs := range cfg.Security.NAT.Destination.RuleSets {
		if rs == nil {
			continue
		}
		for _, rule := range rs.Rules {
			if rule != nil {
				names = append(names, rule.Name)
			}
		}
	}
	return names
}

// forwardingGroupNames / forwardingPolicyNames return configured forwarding
// group / policy names for `show forwarding-groups [<name>]` and
// `show forwarding-policy [<name>]` (#19579).
func forwardingGroupNames(cfg *config.Config) []string {
	if cfg == nil || len(cfg.ForwardingOptions.ForwardingGroups) == 0 {
		return nil
	}
	names := make([]string, 0, len(cfg.ForwardingOptions.ForwardingGroups))
	for name := range cfg.ForwardingOptions.ForwardingGroups {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func forwardingPolicyNames(cfg *config.Config) []string {
	if cfg == nil || len(cfg.ForwardingOptions.ForwardingPolicies) == 0 {
		return nil
	}
	names := make([]string, 0, len(cfg.ForwardingOptions.ForwardingPolicies))
	for name := range cfg.ForwardingOptions.ForwardingPolicies {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// sourceNATPoolNames returns the configured source-NAT pool names for
// completion (session pool filter, deterministic-NAT lookup pool filter).
func sourceNATPoolNames(cfg *config.Config) []string {
	if cfg == nil || cfg.Security.NAT.SourcePools == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Security.NAT.SourcePools))
	for name := range cfg.Security.NAT.SourcePools {
		names = append(names, name)
	}
	return names
}

// zoneNames returns the configured security-zone names for the
// from-zone/to-zone selector completers (#15721).
func zoneNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		names = append(names, name)
	}
	return names
}

// destNATPoolNames returns the configured destination-NAT pool names for
// the `show security nat destination pool <name>` completer (#15721).
func destNATPoolNames(cfg *config.Config) []string {
	if cfg == nil || cfg.Security.NAT.Destination == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Security.NAT.Destination.Pools))
	for name := range cfg.Security.NAT.Destination.Pools {
		names = append(names, name)
	}
	return names
}

// interfaceNames returns the configured interface names for the
// ingress-interface selector completer (#15721).
func interfaceNames(cfg *config.Config) []string {
	if cfg == nil || cfg.Interfaces.Interfaces == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		names = append(names, name)
	}
	return names
}

// policySelectorChildren is the selector grammar shared by
// `show security match-policies` and `test policy` (#15721). It mirrors
// policymatch.ParseSelectorArgs: every value-taking selector takes exactly
// one value, in any order (Options), and non-first-fragment is valueless.
// A fresh map per call site keeps the two subtrees independent.
func policySelectorChildren() map[string]*Node {
	return map[string]*Node{
		"from-zone":            {Desc: "Source security zone", RequiresValue: true, DynamicFn: zoneNames},
		"to-zone":              {Desc: "Destination security zone", RequiresValue: true, DynamicFn: zoneNames},
		"source-ip":            {Desc: "Source IP address", ValueType: ValueIPAddress},
		"destination-ip":       {Desc: "Destination IP address", ValueType: ValueIPAddress},
		"source-port":          {Desc: "Source port (1..65535)", ValueType: ValueInteger},
		"destination-port":     {Desc: "Destination port (1..65535)", ValueType: ValueInteger},
		"protocol":             {Desc: "IP protocol (tcp, udp, icmp, or number)", ValueType: ValueIdentifier},
		"icmp-type":            {Desc: "ICMP type (0..255)", ValueType: ValueInteger},
		"icmp-code":            {Desc: "ICMP code (0..255)", ValueType: ValueInteger},
		"dynamic-application":  {Desc: "L7 dynamic application (e.g. junos:TLS)", ValueType: ValueIdentifier},
		"application-category": {Desc: "L7 application category (e.g. web)", ValueType: ValueIdentifier},
		"ingress-interface":    {Desc: "Ingress interface name", RequiresValue: true, DynamicFn: interfaceNames},
		"non-first-fragment":   {Desc: "Simulate non-first IPv4 fragment"},
	}
}

// bgpNeighborNode is the `show [protocols] bgp neighbor [<ip>
// [received-routes|advertised-routes]]` subtree (#15721). The <ip>
// placeholder carries the route keywords so the bare form stays complete
// while a route keyword without an IP is refused.
func bgpNeighborNode() *Node {
	return &Node{Desc: "Show BGP neighbor details", Children: map[string]*Node{
		"<ip>": {Desc: "Neighbor IP address", Children: map[string]*Node{
			"received-routes":   {Desc: "Show routes received from neighbor"},
			"advertised-routes": {Desc: "Show routes advertised to neighbor"},
		}},
	}}
}

// routingInstanceNames returns the configured routing-instance names for the
// `show route instance`, `test routing instance`, and `ping/traceroute
// routing-instance` completers. It skips a nil slice element — the tolerant /
// HA-sync config path (#3494) may leave nil *RoutingInstanceConfig entries the
// daemon's own validators and route builder already tolerate. cmdtree is the
// completion SSOT for the local CLI, remote CLI, and gRPC, so a read-only
// completion request must never panic on that shape (#4866).
func routingInstanceNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		names = append(names, ri.Name)
	}
	return names
}

// routingInstanceTableNames returns the per-instance route-table names
// (`<instance>.inet.0` / `<instance>.inet6.0`) appended to the main tables for
// `show route table` completion, nil-skipping like routingInstanceNames
// (#4866).
func routingInstanceTableNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	names := make([]string, 0, 2*len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		names = append(names, ri.Name+".inet.0", ri.Name+".inet6.0")
	}
	return names
}

// redundancyGroupIDs returns the configured redundancy-group IDs for the
// `request chassis cluster failover [reset] redundancy-group` completers,
// skipping a nil *RedundancyGroup entry the tolerant / HA-sync path (#3494)
// may leave in the slice (#4866).
func redundancyGroupIDs(cfg *config.Config) []string {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Chassis.Cluster.RedundancyGroups))
	for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
		if rg == nil {
			continue
		}
		names = append(names, fmt.Sprintf("%d", rg.ID))
	}
	return names
}

// OperationalTree defines tab completion for operational mode.
// This is the canonical source — all other trees derive from this.
var OperationalTree = map[string]*Node{
	"configure": {Desc: "Manipulate software configuration information", Children: map[string]*Node{
		"exclusive": {Desc: "Enter exclusive configuration mode"},
	}},
	"show": {Desc: "Show system information", Children: map[string]*Node{
		"vrrp": {Desc: "Show VRRP high availability status"},
		"mpls": {Desc: "Show MPLS label switching state", Children: map[string]*Node{
			"label-table": {Desc: "Show MPLS LFIB label table and counters"},
			"lsp":         {Desc: "Show configured MPLS label-switched paths"},
			"interface":   {Desc: "Show MPLS-enabled interfaces"},
		}},
		"chassis": {Desc: "Show chassis information", Children: map[string]*Node{
			"cluster": {Desc: "Show cluster/HA status", Children: map[string]*Node{
				"status":      {Desc: "Show cluster node status"},
				"interfaces":  {Desc: "Show cluster interfaces"},
				"information": {Desc: "Show cluster configuration details"},
				"statistics":  {Desc: "Show cluster statistics"},
				"fabric": {Desc: "Show fabric link information", Children: map[string]*Node{
					"statistics": {Desc: "Show fabric redirect statistics"},
				}},
				"control-plane": {Desc: "Show control-plane information", Children: map[string]*Node{
					"statistics": {Desc: "Show control-plane statistics"},
				}},
				"data-plane": {Desc: "Show data-plane information", Children: map[string]*Node{
					"statistics": {Desc: "Show data-plane statistics", LossProbe: true},
					"interfaces": {Desc: "Show data-plane interfaces"},
					"fairness":   {Desc: "Show userspace fairness RSS structure"},
					"flows": {Desc: "Show userspace flow-to-worker diagnostics", Children: map[string]*Node{
						"all": {Desc: "Show all helper-reported flow-to-worker rows"},
						"limit": {
							Desc:      "Limit flow-to-worker rows",
							ValueType: ValueInteger,
							ValueDesc: "Positive number of flow rows",
						},
						// The dispatcher also accepts a bare row count and
						// limit=N in one argument; the placeholder admits both.
						"<limit>": {Desc: "Positive number of flow rows (or limit=N)"},
					}},
				}},
				"ip-monitoring": {Desc: "Show IP monitoring information", Children: map[string]*Node{
					"status": {Desc: "Show IP monitoring status"},
				}},
				"fence-status": {Desc: "Show peer fencing configuration and history"},
			}},
			"device-map": {Desc: "Show bare-metal device-map bindings (#1956)", Children: map[string]*Node{
				"candidates": {Desc: "List every NIC (addr/MAC/name/link) to author a device-map"},
			}},
			"alarms":         {Desc: "Show chassis alarm status"},
			"environment":    {Desc: "Show chassis environment"},
			"forwarding":     {Desc: "Show forwarding daemon status and utilization"},
			"hardware":       {Desc: "Show installed hardware components"},
			"routing-engine": {Desc: "Show Routing Engine status"},
		}},
		"class-of-service": {Desc: "Show class-of-service information", Children: map[string]*Node{
			"interface": {Desc: "Show per-interface CoS configuration", OptionalSelector: true},
			"classifier": {Desc: "Show configured CoS classifiers", DynamicFn: func(cfg *config.Config) []string {
				return cosClassifierNames(cfg)
			}, Children: map[string]*Node{
				"name": {Desc: "Filter by classifier name", DynamicFn: func(cfg *config.Config) []string {
					return cosClassifierNames(cfg)
				}},
				"type": {Desc: "Filter by code-point type", Children: map[string]*Node{
					"dscp":       {Desc: "DSCP classifiers"},
					"ieee-802.1": {Desc: "IEEE 802.1p classifiers"},
					// #7080: the third ENFORCED behavior-aggregate classifier
					// (#6847). Without this value the filter could not name it,
					// and FormatCoSClassifiers had no arm for it either — so
					// the one classifier type the operator could not inspect
					// was the one steering their queueing.
					"inet-precedence": {Desc: "IP-precedence classifiers"},
				}},
			}},
			"scheduler-map": {Desc: "Show configured CoS scheduler-maps", DynamicFn: func(cfg *config.Config) []string {
				if cfg == nil || cfg.ClassOfService == nil {
					return nil
				}
				names := make([]string, 0, len(cfg.ClassOfService.SchedulerMaps))
				for name := range cfg.ClassOfService.SchedulerMaps {
					names = append(names, name)
				}
				return names
			}},
			"forwarding-class": {Desc: "Show the forwarding-class to queue table"},
			// #6848 (#4228 Gap 7 residual): the one Junos CoS show command the
			// Gap 7 pass did not land. It matters more now than it did then —
			// `rewrite-rules` has since grown ieee-802.1, inet-precedence and
			// exp families, three of which are accepted-but-inert, so without
			// this command an operator can configure four kinds of rewrite rule,
			// three of which do nothing, and has no way to display any of them.
			"rewrite-rule": {Desc: "Show configured CoS rewrite-rules", DynamicFn: func(cfg *config.Config) []string {
				return cosRewriteRuleNames(cfg)
			}, Children: map[string]*Node{
				"name": {Desc: "Filter by rewrite-rule name", DynamicFn: func(cfg *config.Config) []string {
					return cosRewriteRuleNames(cfg)
				}},
				"type": {Desc: "Filter by code-point type", Children: map[string]*Node{
					"dscp":            {Desc: "DSCP rewrite-rules"},
					"ieee-802.1":      {Desc: "IEEE 802.1p (PCP) rewrite-rules (accepted-but-inert)"},
					"inet-precedence": {Desc: "IP-precedence rewrite-rules (accepted-but-inert)"},
					"exp":             {Desc: "MPLS EXP rewrite-rules (accepted-but-inert)"},
				}},
			}},
		}},

		// #8304: every stanza below is a CONFIG HIERARCHY ROOT, and
		// `show configuration <path...>` joins every remaining word into that
		// path (pkg/cli/cli_show.go). The depth is unbounded and belongs to the
		// config schema, not to this tree, so each leaf declares AcceptsArgs
		// rather than the tree trying to mirror a second schema. Before this,
		// `show configuration security zones` and every sibling — system
		// services, interfaces ge-0/0/0, firewall filter f1 — were
		// CanonicalUnknown, so a restricted class was refused all of them.
		"configuration": {Desc: "Show active configuration", Children: map[string]*Node{
			"applications":   {Desc: "Application protocol definitions", AcceptsArgs: true},
			"bridge-domains": {Desc: "Bridge domain configuration", AcceptsArgs: true},
			// #9064: `groups` and `apply-groups` are real config stanzas and were
			// absent from this map entirely, so `show configuration groups` was
			// CanonicalUnknown rather than merely arg-less.
			"apply-groups":       {Desc: "Applied configuration groups", AcceptsArgs: true},
			"groups":             {Desc: "Configuration groups", AcceptsArgs: true},
			"chassis":            {Desc: "Chassis configuration", AcceptsArgs: true},
			"class-of-service":   {Desc: "Class-of-service configuration", AcceptsArgs: true},
			"event-options":      {Desc: "Event processing configuration", AcceptsArgs: true},
			"firewall":           {Desc: "Firewall filter configuration", AcceptsArgs: true},
			"forwarding-options": {Desc: "Forwarding options configuration", AcceptsArgs: true},
			"interfaces":         {Desc: "Interface configuration", AcceptsArgs: true},
			"policy-options":     {Desc: "Policy framework configuration", AcceptsArgs: true},
			"protocols":          {Desc: "Routing protocol configuration", AcceptsArgs: true},
			"routing-instances":  {Desc: "Routing instance configuration", AcceptsArgs: true},
			"routing-options":    {Desc: "Protocol-independent routing options", AcceptsArgs: true},
			"schedulers":         {Desc: "Scheduler configuration", AcceptsArgs: true},
			"security":           {Desc: "Security configuration", AcceptsArgs: true},
			"services":           {Desc: "Service configuration", AcceptsArgs: true},
			"snmp":               {Desc: "SNMP configuration", AcceptsArgs: true},
			"system":             {Desc: "System configuration", AcceptsArgs: true},
		}},
		"dhcp": {Desc: "Show DHCP information", Children: map[string]*Node{
			"leases":            {Desc: "Show DHCP leases"},
			"client-identifier": {Desc: "Show DHCPv6 DUID(s)"},
		}},
		"firewall": {Desc: "Show firewall filter configuration", Children: map[string]*Node{
			"effective": {Desc: "Show effective (compiled) firewall filter the dataplane receives"},
			"filter": {Desc: "Show specific filter by name", RequiresValue: true, DynamicFn: func(cfg *config.Config) []string {
				if cfg == nil {
					return nil
				}
				names := make([]string, 0, len(cfg.Firewall.FiltersInet)+len(cfg.Firewall.FiltersInet6)+len(cfg.Firewall.FiltersBridge))
				seen := make(map[string]struct{}, len(cfg.Firewall.FiltersInet)+len(cfg.Firewall.FiltersInet6)+len(cfg.Firewall.FiltersBridge))
				addMap := func(m map[string]*config.FirewallFilter) {
					for n, filter := range m {
						if filter == nil {
							continue
						}
						if source, _ := filter.SuppressedMemberFBF11321(); source != "" {
							continue
						}
						if _, dup := seen[n]; !dup {
							seen[n] = struct{}{}
							names = append(names, n)
						}
					}
				}
				addMap(cfg.Firewall.FiltersInet)
				addMap(cfg.Firewall.FiltersInet6)
				addMap(cfg.Firewall.FiltersBridge)
				return names
			},
				// #9505: `family <f>` and `effective` are read anywhere after the
				// filter name (firewallFamilyArg / firewallArgsHaveWord), so they
				// are options of THIS node. They are not options of `show
				// firewall`: the dispatcher honours them only after `filter
				// <name>`, and `show firewall family inet filter X` lists every
				// filter.
				Options: true,
				Children: map[string]*Node{
					"effective": {Desc: "Show the effective (compiled) filter the dataplane receives"},
					"family":    {Desc: "Address family (inet, inet6, bridge)", ValueType: ValueIdentifier},
				}},
		}},
		"flow-monitoring": {Desc: "Show flow monitoring/NetFlow configuration", Children: map[string]*Node{
			"statistics": {Desc: "Show per-collector NetFlow v9/IPFIX write-health"},
		}},
		"log": {Desc: "Show daemon log entries [N]", AcceptsArgs: true},
		"route": {Desc: "Show routing table information", Children: map[string]*Node{
			"<destination>": {Desc: "IP address or prefix to look up", Children: map[string]*Node{
				"exact":    {Desc: "Exactly match the prefix"},
				"longer":   {Desc: "More-specific (longer) prefixes"},
				"orlonger": {Desc: "Equal or more-specific prefixes"},
			}},
			"fib":     {Desc: "Display the userspace helper's fast-path FIB"},
			"terse":   {Desc: "Display terse output"},
			"detail":  {Desc: "Display detailed output"},
			"summary": {Desc: "Show routing table statistics"},
			"table": {Desc: "Show routes in named routing table", RequiresValue: true, DynamicFn: func(cfg *config.Config) []string {
				// Include built-in main tables (SSOT builtinRouteTables, #20375)
				// plus per-instance tables. #4866: routingInstanceTableNames
				// nil-skips tolerated nil RI entries.
				return append(append([]string(nil), builtinRouteTables...), routingInstanceTableNames(cfg)...)
			}},
			"protocol": {Desc: "Show routes learned from named protocol", RequiresValue: true, DynamicFn: func(_ *config.Config) []string {
				return config.RouteProtocolNames()
			}},
			"instance": {Desc: "Show routes for a routing instance", RequiresValue: true, DynamicFn: func(cfg *config.Config) []string {
				return routingInstanceNames(cfg) // #4866: nil-skip tolerated entries
			}},
		}},
		"security": {Desc: "Show security information", Children: map[string]*Node{
			"packet-trace": {Desc: "Show captured per-packet dataplane stage traces"},
			"zones": {Desc: "Show security zone information", DynamicFn: func(cfg *config.Config) []string {
				if cfg == nil {
					return nil
				}
				names := make([]string, 0, len(cfg.Security.Zones))
				for name := range cfg.Security.Zones {
					names = append(names, name)
				}
				return names
			}, Children: map[string]*Node{
				"detail": {Desc: "Show detailed zone information"},
				"terse":  {Desc: "Display terse output", ModifierOnly: true},
			}},
			"policies": {Desc: "Show security firewall policies", Children: map[string]*Node{
				"global": {Desc: "Show global security policy information"},
				// #15721: Junos `policy-name <name>` spelling. The local and
				// remote dispatchers reject it today (parsePolicyShowQuery),
				// so this models canonicalization/completion only — no
				// dispatcher behaviour changes.
				"policy-name": {Desc: "Filter by policy name", ValueType: ValueIdentifier},
				"brief":       {Desc: "Show brief policy summary"},
				"detail":      {Desc: "Show detailed policy information"},
				// #15721: hit-count admits the same from-zone/to-zone pair
				// as the bare policies view, in any order (parsePolicyShowQuery
				// is position-independent), so it is an Options node; its own
				// keyword stays completable after a selector for the
				// `from-zone X to-zone Y hit-count` spelling.
				"hit-count": {Desc: "Show policy hit counters [from-zone X to-zone Y]", Options: true, Children: map[string]*Node{
					"from-zone": {Desc: "Source zone", RequiresValue: true, DynamicFn: zoneNames},
					"to-zone":   {Desc: "Destination zone", RequiresValue: true, DynamicFn: zoneNames},
					"hit-count": {Desc: "Show policy hit counters [from-zone X to-zone Y]"},
				}},
				"from-zone": {Desc: "Filter by source zone", RequiresValue: true, DynamicFn: func(cfg *config.Config) []string {
					if cfg == nil {
						return nil
					}
					names := make([]string, 0, len(cfg.Security.Zones))
					for name := range cfg.Security.Zones {
						names = append(names, name)
					}
					return names
				}, Children: map[string]*Node{
					"to-zone": {Desc: "Filter by destination zone", RequiresValue: true, DynamicFn: func(cfg *config.Config) []string {
						if cfg == nil {
							return nil
						}
						names := make([]string, 0, len(cfg.Security.Zones))
						for name := range cfg.Security.Zones {
							names = append(names, name)
						}
						return names
					}, Children: map[string]*Node{
						// #15721: parsePolicyShowQuery reads the view keyword
						// at any position, so `from-zone X to-zone Y hit-count`
						// selects the hit-count view like the leading form.
						"hit-count": {Desc: "Show policy hit counters [from-zone X to-zone Y]"},
						"policy": {Desc: "Filter by policy name", RequiresValue: true, ContextDynamicFn: func(cfg *config.Config, words []string) []string {
							if cfg == nil {
								return nil
							}
							// Extract from-zone and to-zone from consumed words.
							var fromZone, toZone string
							for i, w := range words {
								if w == "from-zone" && i+1 < len(words) {
									fromZone = words[i+1]
								}
								if w == "to-zone" && i+1 < len(words) {
									toZone = words[i+1]
								}
							}
							if fromZone == "" || toZone == "" {
								return nil
							}
							for _, zpp := range cfg.Security.Policies {
								// #3476: skip a nil zone-pair set (tolerant /
								// HA-sync config path the runtime walker skips)
								// rather than dereferencing zpp.FromZone.
								if zpp == nil {
									continue
								}
								if zpp.FromZone == fromZone && zpp.ToZone == toZone {
									names := make([]string, 0, len(zpp.Policies))
									for _, p := range zpp.Policies {
										// #3476: skip a nil rule rather than
										// dereferencing p.Name.
										if p == nil {
											continue
										}
										names = append(names, p.Name)
									}
									return names
								}
							}
							return nil
						}},
					}},
				}},
			}},
			"screen": {Desc: "Show screen service information", Children: map[string]*Node{
				"ids-option": {Desc: "Show configured screen profile", RequiresValue: true, DynamicFn: func(cfg *config.Config) []string {
					if cfg == nil {
						return nil
					}
					names := make([]string, 0, len(cfg.Security.Screen))
					for name := range cfg.Security.Screen {
						names = append(names, name)
					}
					return names
				}, Children: map[string]*Node{
					"detail": {Desc: "Show detailed screen profile with thresholds"},
				}},
				"statistics": {Desc: "Show screen statistics", Children: map[string]*Node{
					"zone": {Desc: "Show per-zone screen counters", RequiresValue: true, DynamicFn: func(cfg *config.Config) []string {
						if cfg == nil {
							return nil
						}
						names := make([]string, 0, len(cfg.Security.Zones))
						for name := range cfg.Security.Zones {
							names = append(names, name)
						}
						return names
					}},
				}},
			}},
			"alarms": {Desc: "Show active security alarm information", Children: map[string]*Node{
				"detail": {Desc: "Show detailed security alarm information"},
			}},
			"alg": {Desc: "Show ALG status", Children: map[string]*Node{
				"status": {Desc: "Show ALG status details"},
			}},
			"user-identification": {Desc: "Show user-identification status (accepted-only; inert)", Children: map[string]*Node{
				"status": {Desc: "Show user-identification inert status"},
			}},
			"dynamic-address": {Desc: "Show dynamic address feeds"},
			"flow": {Desc: "Show security flow information", Children: map[string]*Node{
				// #9505: parseSessionFilterMode loops over every argument, so these are
				// options in any order, and each valued one takes exactly one value.
				"session": {Desc: "Show session table", Options: true, Children: map[string]*Node{
					"summary":            {Desc: "Show session count summary"},
					"brief":              {Desc: "Show sessions in compact table"},
					"application":        {Desc: "Filter sessions by application name", ValueType: ValueIdentifier},
					"interface":          {Desc: "Filter sessions by interface", ValueType: ValueIdentifier},
					"source-prefix":      {Desc: "Filter by source IP prefix", ValueType: ValueCIDR},
					"destination-prefix": {Desc: "Filter by destination IP prefix", ValueType: ValueCIDR},
					"source-port":        {Desc: "Filter by source port", ValueType: ValueInteger},
					"destination-port":   {Desc: "Filter by destination port", ValueType: ValueInteger},
					"protocol":           {Desc: "Filter by IP protocol", ValueType: ValueIdentifier},
					"zone": {Desc: "Filter by security zone", DynamicFn: func(cfg *config.Config) []string {
						if cfg == nil {
							return nil
						}
						names := make([]string, 0, len(cfg.Security.Zones))
						for name := range cfg.Security.Zones {
							names = append(names, name)
						}
						return names
					}},
					"nat":             {Desc: "Show only sessions with NAT translation"},
					"nat-only":        {Desc: "Show only sessions with NAT translation"},
					"source-nat-pool": {Desc: "Filter sessions by source NAT pool", DynamicFn: sourceNATPoolNames},
					"sort-by": {Desc: "Sort sessions for top-talkers", Children: map[string]*Node{
						"bytes":   {Desc: "Sort by total bytes (descending)"},
						"packets": {Desc: "Sort by total packets (descending)"},
					}},
				}},
				"statistics":   {Desc: "Show security flow statistics"},
				"traceoptions": {Desc: "Show flow trace configuration"},
			}},
			"nat": {Desc: "Show Network Address Translation information", Children: map[string]*Node{
				"source": {Desc: "Show source NAT", Children: map[string]*Node{
					"summary": {Desc: "Show source NAT summary"},
					"pool":    {Desc: "Show source NAT pools", DynamicFn: sourceNATPoolNames},
					"persistent-nat-table": {Desc: "Show persistent NAT bindings", Children: map[string]*Node{
						"detail": {Desc: "Show detailed persistent NAT bindings"},
					}},
					"rule": {Desc: "Show source NAT rules", Children: map[string]*Node{
						"detail": {Desc: "Show detailed source NAT rules"},
						"all":    {Desc: "Show all source NAT rules"},
						// #15773: named-rule selector, modelled as a
						// dynamic value on the `rule` node itself (the
						// `show security zones` precedent). A childless
						// <placeholder> sibling would instead make the
						// argument-free `... rule` command incomplete
						// under Canonicalize (#14687).
					}, DynamicFn: sourceNATRuleNames},
					"rule-set": {Desc: "Show source NAT rule sets", ValueType: ValueIdentifier, ValueDesc: "Rule-set name"},
					"deterministic-nat": {Desc: "Resolve deterministic CGNAT/NAPT64 mappings (applied generation)", Children: map[string]*Node{
						"internal-host": {Desc: "Forward: map an internal subscriber to its translated IP + port block", Children: map[string]*Node{
							"<address>": {Desc: "Internal subscriber IP (IPv4 mode 1, or IPv6 mode 2 NAPT64)", Children: map[string]*Node{
								"pool": {Desc: "Restrict lookup to a source NAT pool", DynamicFn: sourceNATPoolNames},
							}},
						}},
						"nat-ip": {Desc: "Reverse: map a translated IP + port back to the internal subscriber", Children: map[string]*Node{
							"<address>": {Desc: "Translated external IPv4 address", Children: map[string]*Node{
								"nat-port": {Desc: "Translated port", Children: map[string]*Node{
									"<port>": {Desc: "Translated port number (1-65535)", Children: map[string]*Node{
										"pool": {Desc: "Restrict lookup to a source NAT pool", DynamicFn: sourceNATPoolNames},
									}},
								}},
							}},
						}},
					}},
				}},
				"destination": {Desc: "Show destination NAT", Children: map[string]*Node{
					"summary": {Desc: "Show destination NAT summary"},
					"pool":    {Desc: "Show destination NAT pools", DynamicFn: destNATPoolNames},
					"rule": {Desc: "Show destination NAT rules", Children: map[string]*Node{
						"detail": {Desc: "Show detailed destination NAT rules"},
						"all":    {Desc: "Show all destination NAT rules"},
					}, DynamicFn: destNATRuleNames},
					"rule-set": {Desc: "Show destination NAT rule sets", ValueType: ValueIdentifier, ValueDesc: "Rule-set name"},
				}},
				"static": {Desc: "Show static NAT", Children: map[string]*Node{
					"rule": {Desc: "Show static NAT rules", Children: map[string]*Node{
						"detail": {Desc: "Show detailed static NAT rules (source restriction, mapped-port, prefix-name, routing-instance)"},
					}},
				}},
				"nptv6": {Desc: "Show NPTv6 prefix translation rules"},
				"nat64": {Desc: "Show NAT64 rules"},
				"pcp": {Desc: "Show Port Control Protocol (RFC 6887) server status, mappings, and statistics", Children: map[string]*Node{
					"mappings":   {Desc: "Show active PCP-pinned NAT mappings"},
					"statistics": {Desc: "Show PCP server protocol counters"},
				}},
				"consistency": {Desc: "Audit active NAT sessions against allocated blocks, ports, and HA sync state"},
			}},
			"address-book": {Desc: "Show address book entries"},
			"applications": {Desc: "Show application definitions"},
			// #9505: logging.ParseEventFilterArgs loops over every argument and reads a
			// bare positive integer anywhere as the event count.
			"log": {Desc: "Show recent security events", Options: true, Children: map[string]*Node{
				"<count>": {Desc: "Number of events to show"},
				"zone": {Desc: "Filter by security zone", DynamicFn: func(cfg *config.Config) []string {
					if cfg == nil {
						return nil
					}
					names := make([]string, 0, len(cfg.Security.Zones))
					for name := range cfg.Security.Zones {
						names = append(names, name)
					}
					return names
				}},
				"protocol": {Desc: "Filter by IP protocol", ValueType: ValueIdentifier},
				"action":   {Desc: "Filter by action (permit, deny, reject)", ValueType: ValueIdentifier},
			}},
			"statistics": {Desc: "Show global statistics", Children: map[string]*Node{
				"detail": {Desc: "Show detailed statistics with screen and session breakdown"},
			}},
			"ike": {Desc: "Show Internet Key Exchange information", Children: map[string]*Node{
				"security-associations": {Desc: "Show IKE SAs", Children: map[string]*Node{
					"detail": {Desc: "Show detailed IKE SA information"},
				}},
			}},
			"ipsec": {Desc: "Show IP Security information", Children: map[string]*Node{
				"security-associations": {Desc: "Show IPsec SAs", Children: map[string]*Node{
					"detail": {Desc: "Show detailed IPsec SA information (bytes, packets, SPI, lifetime)"},
				}},
				"statistics": {Desc: "Show IPsec statistics"},
			}},
			"vrrp": {Desc: "Show VRRP high availability status"},
			"wireguard": {Desc: "Show WireGuard tunnel status", Children: map[string]*Node{
				"detail":     {Desc: "Show per-reason drop counters and handshake activity"},
				"public-key": {Desc: "Show local public key per tunnel (give this to the peer)"},
			}},
			"match-policies": {Desc: "Match 5-tuple against policies", Options: true, Children: policySelectorChildren()},
		}},
		"services": {Desc: "Show services information", Children: map[string]*Node{
			"rpm": {Desc: "Show RPM probe results", Children: map[string]*Node{
				"probe-results": {Desc: "Show RPM probe results"},
			}},
			"ip-monitoring": {Desc: "Show IP monitoring policy status", Children: map[string]*Node{
				"status": {Desc: "Show IP monitoring policy status"},
			}},
			"application-identification": {Desc: "Show application-identification (AppID) status and L7 DPI statistics", Children: map[string]*Node{
				"status":     {Desc: "Show AppID engine status and L7 DPI configuration"},
				"statistics": {Desc: "Show L7 DPI application identification runtime statistics"},
			}},
			"user-identification": {Desc: "Show user-identification status (accepted-only; inert)", Children: map[string]*Node{
				"status": {Desc: "Show user-identification inert status"},
			}},
			"dynamic-dns": {Desc: "Show Surface A (router/interface-address) dynamic-DNS status (#2691)", Children: map[string]*Node{
				"detail": {Desc: "Show per-scope published Surface A DDNS records"},
			}},
			"load-balancer": {Desc: "Show Maglev L4 load-balancer VIPs, backends, and counters (#19580)", Children: map[string]*Node{
				"summary": {Desc: "Show Maglev L4 load-balancer summary"},
				"agents":  {Desc: "Show registered external load-balancer health agents"},
			}},
			"geoip": {Desc: "Show GeoIP country and ASN database status and lookups (#19584)", Children: map[string]*Node{
				"status": {Desc: "Show loaded GeoIP databases, network counts, and refresh status"},
				"lookup": {Desc: "Look up country and ASN for an IP address", Children: map[string]*Node{
					"<ip>": {Desc: "IPv4 or IPv6 address to look up", ValueType: ValueIPAddress},
				}},
			}},
			"tailscale": {Desc: "Show native Tailscale dataplane termination status (#19578)", Children: map[string]*Node{
				"status": {Desc: "Show Tailscale node, peer, DISCO/DERP, and AF_XDP fast-path status"},
			}},
		}},
		"interfaces": {Desc: "Show interface information", DynamicFn: func(cfg *config.Config) []string {
			if cfg == nil || cfg.Interfaces.Interfaces == nil {
				return nil
			}
			names := make([]string, 0, len(cfg.Interfaces.Interfaces))
			for name := range cfg.Interfaces.Interfaces {
				names = append(names, name)
			}
			return names
		}, Children: map[string]*Node{
			"terse":      {Desc: "Display terse output", ModifierOnly: true},
			"detail":     {Desc: "Display detailed output"},
			"extensive":  {Desc: "Display extensive output"},
			"statistics": {Desc: "Display statistics and detailed output", ModifierOnly: true},
			"rates": {Desc: "Display rolling interface traffic rate history", ModifierOnly: true, Children: map[string]*Node{
				"1s": {Desc: "Display 1-second resolution (last 10 minutes)"},
				"1m": {Desc: "Display 1-minute resolution (last 24 hours)"},
			}},
			"tunnel": {Desc: "Show tunnel interfaces", ModifierOnly: true},
			"queue": {Desc: "Show per-queue CoS statistics", ModifierOnly: true, DynamicFn: func(cfg *config.Config) []string {
				if cfg == nil || cfg.Interfaces.Interfaces == nil {
					return nil
				}
				names := make([]string, 0, len(cfg.Interfaces.Interfaces))
				for name := range cfg.Interfaces.Interfaces {
					names = append(names, name)
				}
				return names
			}},
		}},
		"protocols": {Desc: "Show protocol information", Children: map[string]*Node{
			"ospf": {Desc: "Show OSPF information", Children: map[string]*Node{
				"neighbor": {Desc: "Show OSPF neighbors", Children: map[string]*Node{
					"detail": {Desc: "Show detailed OSPF neighbor information"},
				}},
				"database":  {Desc: "Show OSPF database"},
				"interface": {Desc: "Show OSPF interface details"},
				"routes":    {Desc: "Show OSPF routes"},
			}},
			"bgp": {Desc: "Show BGP information", Children: map[string]*Node{
				"summary":  {Desc: "Show BGP peer summary"},
				"routes":   {Desc: "Show BGP routes"},
				"neighbor": bgpNeighborNode(),
			}},
			"bfd": {Desc: "Show BFD status", Children: map[string]*Node{
				"peers": {Desc: "Show BFD peer status"},
			}},
			"rip": {Desc: "Show RIP information"},
			"isis": {Desc: "Show IS-IS information", Children: map[string]*Node{
				"adjacency": {Desc: "Show IS-IS adjacencies", Children: map[string]*Node{
					"detail": {Desc: "Show detailed IS-IS adjacency information"},
				}},
				"database": {Desc: "Show IS-IS link-state database"},
				"routes":   {Desc: "Show IS-IS routes"},
			}},
			"lldp": {Desc: "Show LLDP protocol status", Children: map[string]*Node{
				"neighbors": {Desc: "Show LLDP neighbors"},
			}},
		}},
		"bgp": {Desc: "Show BGP information (alias for show protocols bgp)", Children: map[string]*Node{
			"summary":  {Desc: "Show BGP peer summary"},
			"routes":   {Desc: "Show BGP routes"},
			"neighbor": bgpNeighborNode(),
		}},
		"arp": {Desc: "Show system ARP table entries", Children: map[string]*Node{
			"no-resolve": {Desc: "Don't attempt to resolve addresses"},
		}},
		"ipv6": {Desc: "Show IPv6 information", Children: map[string]*Node{
			"neighbors":            {Desc: "Show IPv6 neighbor cache"},
			"router-advertisement": {Desc: "Show Router Advertisement status"},
		}},
		"schedulers": {Desc: "Show policy schedulers"},
		"dhcp-relay": {Desc: "Show DHCP relay status"},
		"dhcp-server": {Desc: "Show DHCP server leases", Children: map[string]*Node{
			"detail": {Desc: "Show detailed DHCP server information with pool utilization"},
			"dynamic-dns": {Desc: "Show DHCP dynamic-DNS status and counters", Children: map[string]*Node{
				"detail": {Desc: "Show owned DHCP dynamic-DNS records"},
			}},
		}},
		"snmp": {Desc: "Show SNMP statistics", Children: map[string]*Node{
			"v3": {Desc: "Show SNMPv3 USM user information"},
		}},
		"lldp": {Desc: "Show LLDP information", Children: map[string]*Node{
			"neighbors": {Desc: "Show LLDP neighbor table"},
		}},
		"system": {Desc: "Show system information", Children: map[string]*Node{
			"alarms":        {Desc: "Show system alarm status"},
			"boot-messages": {Desc: "Show boot time messages"},
			"commit": {Desc: "Show pending and historical commit information", Children: map[string]*Node{
				"history": {Desc: "Show recent commit log"},
			}},
			"connections": {Desc: "Show system connection activity"},
			"core-dumps":  {Desc: "Show system core dumps"},
			// #9064: `show system rollback 1` and `show system rollback compare 1`
			// both take a rollback INDEX. The parent needs AcceptsArgs for the
			// bare form and the child for the compare form -- declaring only one
			// leaves the other CanonicalUnknown.
			"rollback": {Desc: "Show rolled back configuration", AcceptsArgs: true, Children: map[string]*Node{
				"compare": {Desc: "Compare rollback with active config", AcceptsArgs: true},
			}},
			"backup-router":    {Desc: "Show backup router configuration"},
			"bootstrap-import": {Desc: "Show the day-0 / bootstrap configuration import outcome"},
			"buffers": {Desc: "Show buffer utilization", Children: map[string]*Node{
				"detail": {Desc: "Show detailed per-map statistics"},
			}},
			"internet-options": {Desc: "Show internet options"},
			"kernel-upgrade":   {Desc: "Show kernel-upgrade channel state (armed candidate, promotion marker, last roll)"},
			"license":          {Desc: "Show system license"},
			"login":            {Desc: "Show login configuration"},
			"memory":           {Desc: "Show system memory usage"},
			"ntp":              {Desc: "Show NTP status"},
			"processes": {Desc: "Show system process table", Children: map[string]*Node{
				"summary": {Desc: "Show summary of system processes (top-like view)"},
			}},
			"root-authentication": {Desc: "Show root authentication"},
			"configuration": {Desc: "Show configuration info", Children: map[string]*Node{
				"rescue": {Desc: "Show rescue configuration"},
			}},
			"services": {Desc: "Show configured system services"},
			"storage":  {Desc: "Show local filesystem usage"},
			"syslog":   {Desc: "Show system syslog configuration"},
			"uptime":   {Desc: "Show time since last reboot"},
			"users":    {Desc: "Show configured login users"},
		}},
		"task": {Desc: "Show daemon task/runtime information"},
		"tailscale": {Desc: "Show native Tailscale dataplane termination status (#19578)", Children: map[string]*Node{
			"status": {Desc: "Show Tailscale node, peer, DISCO/DERP, and AF_XDP fast-path status"},
		}},
		"route-map":       {Desc: "Show route-map information"},
		"routing-options": {Desc: "Show routing options"},
		"routing-instances": {Desc: "Show routing instances", Children: map[string]*Node{
			"detail": {Desc: "Show detailed routing instance information"},
		}},
		"policy-options": {Desc: "Show policy options"},
		"event-options":  {Desc: "Show event policies"},
		"routing": {Desc: "Show routing subsystem information", Children: map[string]*Node{
			"bmp": {Desc: "Show RFC 7854 BMP receiver status", Children: map[string]*Node{
				"sessions":   {Desc: "Show monitored BMP peer sessions"},
				"provenance": {Desc: "Show prefix-to-peer provenance table"},
			}},
		}},
		"bmp": {Desc: "Show RFC 7854 BMP receiver status (alias for show routing bmp)", Children: map[string]*Node{
			"sessions":   {Desc: "Show monitored BMP peer sessions"},
			"provenance": {Desc: "Show prefix-to-peer provenance table"},
		}},
		"forwarding-groups": {Desc: "Show intent-based weighted forwarding groups", DynamicFn: forwardingGroupNames},
		"forwarding-policy": {Desc: "Show intent-based forwarding policies", DynamicFn: forwardingPolicyNames},
		"forwarding-options": {Desc: "Show forwarding options", Children: map[string]*Node{
			"port-mirroring": {Desc: "Show port mirroring instances"},
		}},
		"vlans": {Desc: "Show VLAN configuration"},
		"dataplane": {Desc: "Show userspace dataplane telemetry", Children: map[string]*Node{
			"profile": {Desc: "Show per-stage RDTSCP cycle profile"},
		}},
		"bridge": {Desc: "Show bridge domain and MAC table information", Children: map[string]*Node{
			"domain":    {Desc: "Show bridge domain summaries", DynamicFn: bridgeDomainNames},
			"mac-table": {Desc: "Show bridge MAC address table", DynamicFn: bridgeDomainNames},
		}},
		"lacp": lacpShowNode(),
		"ethernet-switching": {Desc: "Show Ethernet switching information", Children: map[string]*Node{
			"table": {Desc: "Show Ethernet switching MAC table", Children: map[string]*Node{
				"bridge-domain": {Desc: "Filter by bridge domain name", RequiresValue: true, DynamicFn: bridgeDomainNames},
			}},
			"vxlan-tunnel-end-point": {Desc: "Show VXLAN tunnel endpoints"},
		}},
		"evpn": {Desc: "Show EVPN control-plane and database information", Children: map[string]*Node{
			"database": {Desc: "Show EVPN MAC/VTEP database", Children: map[string]*Node{
				"bridge-domain": {Desc: "Filter by bridge domain name", RequiresValue: true, DynamicFn: bridgeDomainNames},
			}},
		}},
		"version": {Desc: "Show software process revision levels"},
		"monitor": {Desc: "Show monitor information", Children: map[string]*Node{
			"security": {Desc: "Show security monitor information", Children: map[string]*Node{
				"flow": {Desc: "Show security flow monitor status"},
			}},
		}},
	}},
	"monitor": {Desc: "Show real-time debugging information", Children: map[string]*Node{
		// #9505: parseMonitorTrafficArgs loops over every argument. `matching`
		// takes a multi-word expression that the parser ends at the next option
		// keyword, which is exactly where the Options walk resumes.
		"traffic": {Desc: "Capture traffic on interface", Options: true, Children: map[string]*Node{
			"interface": {Desc: "Interface name to capture on", DynamicFn: func(cfg *config.Config) []string {
				if cfg == nil || cfg.Interfaces.Interfaces == nil {
					return nil
				}
				names := make([]string, 0, len(cfg.Interfaces.Interfaces))
				for name := range cfg.Interfaces.Interfaces {
					names = append(names, name)
				}
				return names
			}},
			"matching":             {Desc: "Filter expression (tcpdump syntax)", AcceptsArgs: true},
			"count":                {Desc: "Number of packets to capture", ValueType: ValueInteger},
			"dataplane":            {Desc: "Capture directly inside AF_XDP userspace workers"},
			"direction":            {Desc: "Capture direction (rx|tx|both|tunnel-inner|all)", ValueType: ValueIdentifier},
			"snaplen":              {Desc: "Capture snapshot length in bytes (64..2048)", ValueType: ValueInteger},
			"timeout":              {Desc: "Capture auto-disarm timeout in seconds (1..600)", ValueType: ValueInteger},
			"format":               {Desc: "Capture output format (text|pcapng|pcap)", ValueType: ValueIdentifier},
			"allow-host-interface": {Desc: "Permit capture on an unconfigured host interface"},
		}},
		"interface": {Desc: "Show interface traffic statistics", DynamicFn: func(cfg *config.Config) []string {
			if cfg == nil || cfg.Interfaces.Interfaces == nil {
				return nil
			}
			names := make([]string, 0, len(cfg.Interfaces.Interfaces))
			for name := range cfg.Interfaces.Interfaces {
				names = append(names, name)
			}
			return names
		}, Children: map[string]*Node{
			"traffic": {Desc: "Show traffic summary for all interfaces"},
		}},
		"security": {Desc: "Monitor security events", Children: map[string]*Node{
			"flow": {Desc: "Monitor security flow", Children: map[string]*Node{
				// #9505: handleMonitorSecurityFlowFile loops over size/files/match.
				"file": {Desc: "Configure flow trace file", Options: true, Children: map[string]*Node{
					"<filename>": {Desc: "Name of trace file"},
					"files":      {Desc: "Maximum number of trace files (2..1000, default 3)", ValueType: ValueInteger},
					"size":       {Desc: "Maximum trace file size in bytes (10240..1073741824, default 10485760)", ValueType: ValueInteger},
					"match":      {Desc: "Regular expression for lines to log", ValueType: ValueIdentifier},
				}},
				// #9505: handleMonitorSecurityFlowFilter loops over the options after
				// the filter name.
				"filter": {Desc: "Configure flow trace filter", Options: true, Children: map[string]*Node{
					"<filter-name>":      {Desc: "Name of filter"},
					"source-prefix":      {Desc: "Source IP prefix to match", ValueType: ValueCIDR},
					"destination-prefix": {Desc: "Destination IP prefix to match", ValueType: ValueCIDR},
					"source-port":        {Desc: "Source port to match", ValueType: ValueInteger},
					"destination-port":   {Desc: "Destination port to match", ValueType: ValueInteger},
					"protocol":           {Desc: "Protocol to match (tcp/udp/icmp/0..255)", ValueType: ValueIdentifier},
					"interface": {Desc: "Interface to match", DynamicFn: func(cfg *config.Config) []string {
						if cfg == nil || cfg.Interfaces.Interfaces == nil {
							return nil
						}
						names := make([]string, 0, len(cfg.Interfaces.Interfaces))
						for name := range cfg.Interfaces.Interfaces {
							names = append(names, name)
						}
						return names
					}},
				}},
				"start": {Desc: "Start flow tracing"},
				"stop":  {Desc: "Stop flow tracing"},
			}},
			// #9505: handleMonitorSecurityPacketDrop loops over every argument.
			"packet-drop": {Desc: "Monitor security packet drops", Options: true, Children: map[string]*Node{
				"source-prefix":      {Desc: "Source IP prefix to match", ValueType: ValueCIDR},
				"destination-prefix": {Desc: "Destination IP prefix to match", ValueType: ValueCIDR},
				"source-port":        {Desc: "Source port to match", ValueType: ValueInteger},
				"destination-port":   {Desc: "Destination port to match", ValueType: ValueInteger},
				"protocol":           {Desc: "Protocol to match (tcp/udp/icmp/0..255)", ValueType: ValueIdentifier},
				"from-zone": {Desc: "Ingress zone to match", DynamicFn: func(cfg *config.Config) []string {
					if cfg == nil {
						return nil
					}
					names := make([]string, 0, len(cfg.Security.Zones))
					for _, z := range cfg.Security.Zones {
						if z == nil { // #3493: tolerant/HA-sync path may carry a nil zone value
							continue
						}
						names = append(names, z.Name)
					}
					return names
				}},
				"interface": {Desc: "Ingress interface to match", DynamicFn: func(cfg *config.Config) []string {
					if cfg == nil || cfg.Interfaces.Interfaces == nil {
						return nil
					}
					names := make([]string, 0, len(cfg.Interfaces.Interfaces))
					for name := range cfg.Interfaces.Interfaces {
						names = append(names, name)
					}
					return names
				}},
				"count": {Desc: "Number of packet drops to display (1..8192)", ValueType: ValueInteger},
				"node":  {Desc: "Cluster node (0, 1, all, local, primary)", ValueType: ValueIdentifier},
			}},
		}},
	}},
	"clear": {Desc: "Clear statistics and protocol information", Children: map[string]*Node{
		"arp": {Desc: "Clear ARP table"},
		"bridge": {Desc: "Clear bridge domain state", Children: map[string]*Node{
			"mac-table": {Desc: "Clear learned dynamic MAC entries", DynamicFn: bridgeDomainNames},
		}},
		"ethernet-switching": {Desc: "Clear Ethernet switching state", Children: map[string]*Node{
			"table": {Desc: "Clear learned dynamic MAC entries", DynamicFn: bridgeDomainNames},
		}},
		"system": {Desc: "Clear system information", Children: map[string]*Node{
			"config-lock": {Desc: "Force clear stale configuration lock"},
		}},
		"interfaces": {Desc: "Clear interface information", Children: map[string]*Node{
			"statistics": {Desc: "Clear interface statistics counters"},
		}},
		"ipv6": {Desc: "Clear IPv6 information", Children: map[string]*Node{
			"neighbors": {Desc: "Clear IPv6 neighbor cache"},
		}},
		"security": {Desc: "Clear security statistics and tables", Children: map[string]*Node{
			"flow": {Desc: "Clear flow information", Children: map[string]*Node{
				// #9505: the same parseSessionFilterMode loop as `show security flow
				// session`.
				"session": {Desc: "Clear session table entries", Options: true, Children: map[string]*Node{
					"source-prefix":      {Desc: "Filter sessions by source IP prefix", ValueType: ValueCIDR},
					"destination-prefix": {Desc: "Filter sessions by destination IP prefix", ValueType: ValueCIDR},
					"source-port":        {Desc: "Filter sessions by source port", ValueType: ValueInteger},
					"destination-port":   {Desc: "Filter sessions by destination port", ValueType: ValueInteger},
					"protocol":           {Desc: "Filter sessions by IP protocol", ValueType: ValueIdentifier},
					"zone": {Desc: "Filter sessions by security zone", DynamicFn: func(cfg *config.Config) []string {
						if cfg == nil {
							return nil
						}
						names := make([]string, 0, len(cfg.Security.Zones))
						for name := range cfg.Security.Zones {
							names = append(names, name)
						}
						return names
					}},
					"interface": {Desc: "Filter sessions by interface", DynamicFn: func(cfg *config.Config) []string {
						if cfg == nil || cfg.Interfaces.Interfaces == nil {
							return nil
						}
						names := make([]string, 0, len(cfg.Interfaces.Interfaces))
						for name := range cfg.Interfaces.Interfaces {
							names = append(names, name)
						}
						return names
					}},
					"application": {Desc: "Filter sessions by application name", ValueType: ValueIdentifier},
					"nat":         {Desc: "Clear only sessions with NAT translation"},
					"nat-only":    {Desc: "Clear only sessions with NAT translation"},
					"source-nat-pool": {Desc: "Clear sessions translated by a source NAT pool", DynamicFn: func(cfg *config.Config) []string {
						if cfg == nil || cfg.Security.NAT.SourcePools == nil {
							return nil
						}
						names := make([]string, 0, len(cfg.Security.NAT.SourcePools))
						for name := range cfg.Security.NAT.SourcePools {
							names = append(names, name)
						}
						return names
					}},
				}},
			}},
			"counters": {Desc: "Clear all security counters"},
			"policies": {Desc: "Clear policy information", Children: map[string]*Node{
				"hit-count": {Desc: "Clear policy hit counters"},
			}},
			"nat": {Desc: "Clear NAT information", Children: map[string]*Node{
				"source": {Desc: "Clear source NAT", Children: map[string]*Node{
					"persistent-nat-table": {Desc: "Clear persistent NAT bindings"},
				}},
				"statistics": {Desc: "Clear NAT translation statistics"},
				"pcp": {Desc: "Clear active PCP-pinned NAT mappings", Children: map[string]*Node{
					"address": {Desc: "Clear PCP mappings for one subscriber IP address", RequiresValue: true, ValueDesc: "Subscriber IP address"},
				}},
			}},
		}},
		"firewall": {Desc: "Clear firewall counters", Children: map[string]*Node{
			"all": {Desc: "Clear all firewall filter counters"},
		}},
		"dhcp": {Desc: "Clear DHCP information", Children: map[string]*Node{
			"client-identifier": {Desc: "Clear DHCPv6 DUID(s)", AcceptsArgs: true, Children: map[string]*Node{
				// #15756: `interface <name>` completion was missing entirely
				// (#15227 residual): offer the same resolvable config-key
				// unit spellings as `request dhcp renew`, never the hidden
				// Linux lease key. The name slot is mandatory — the handler
				// rejects a dangling `interface` before any mutation.
				"interface": {Desc: "Clear DUID for one interface", RequiresValue: true, DynamicFn: func(cfg *config.Config) []string {
					return config.DHCPClientIdentifierCompletionNames(cfg)
				}},
			}},
		}},
	}},
	"request": {Desc: "Make system-level requests", Children: map[string]*Node{
		"chassis": {Desc: "Perform chassis-specific operations", Children: map[string]*Node{
			"cluster": {Desc: "Cluster operations", Children: map[string]*Node{
				"failover": {Desc: "Trigger cluster failover", Children: map[string]*Node{
					"data": {Desc: "Fail over all data redundancy groups together", Children: map[string]*Node{
						"node": {Desc: "Target node ID (local or peer)", DynamicFn: func(cfg *config.Config) []string {
							return []string{"0", "1"}
						}},
					}},
					"redundancy-group": {Desc: "Fail over a redundancy group (no node: on a data RG's owner with a live peer, a make-before-break transfer to the peer that waits for the commit; RG0, a non-owner, a dead peer, a dual-active RG or an unreachable peer resign locally)", DynamicFn: func(cfg *config.Config) []string {
						return redundancyGroupIDs(cfg) // #4866: nil-skip tolerated RG entries
					}, Children: map[string]*Node{
						"node": {Desc: "Target node ID (local or peer)", DynamicFn: func(cfg *config.Config) []string {
							if cfg == nil || cfg.Chassis.Cluster == nil {
								return []string{"0", "1"}
							}
							// Cluster is currently 2-node only.
							return []string{"0", "1"}
						}},
					}},
					"force-primary": {Desc: "Recover one redundancy group locally during the unkeyed recovery hold", Children: map[string]*Node{
						"redundancy-group": {Desc: "Recover a specific redundancy group", DynamicFn: func(cfg *config.Config) []string {
							return redundancyGroupIDs(cfg)
						}, Children: map[string]*Node{
							"override": {Desc: "Confirm the local force-primary recovery", Children: map[string]*Node{
								"unkeyed-recovery": {Desc: "Confirm unkeyed recovery"},
							}},
						}},
					}},
					"reset": {Desc: "Reset manual failover", Children: map[string]*Node{
						"redundancy-group": {Desc: "Reset failover for a redundancy group", DynamicFn: func(cfg *config.Config) []string {
							return redundancyGroupIDs(cfg) // #4866: nil-skip tolerated RG entries
						}},
					}},
				}},
				"unkeyed-grace": {Desc: "Local unkeyed-authority grace controls", Children: map[string]*Node{
					"restart": {Desc: "Restart the local unkeyed-authority grace cutoff"},
				}},
				"data-plane": {Desc: "Userspace dataplane operations", Children: map[string]*Node{
					"userspace": {Desc: "Userspace dataplane helper operations", Children: map[string]*Node{
						"forwarding": {Desc: "Control live userspace forwarding", Children: map[string]*Node{
							"arm":    {Desc: "Arm live userspace forwarding"},
							"disarm": {Desc: "Disarm live userspace forwarding"},
						}},
						"queue": {Desc: "Control a userspace queue", DynamicFn: func(cfg *config.Config) []string {
							out := make([]string, 0, 16)
							for i := 0; i < 16; i++ {
								out = append(out, fmt.Sprintf("%d", i))
							}
							return out
						}, Children: map[string]*Node{
							"register":   {Desc: "Register a queue without arming redirect"},
							"unregister": {Desc: "Unregister a queue and release redirect ownership"},
							"arm":        {Desc: "Register and arm a queue for redirect"},
							"disarm":     {Desc: "Disarm a queue while keeping it registered"},
						}},
						"binding": {Desc: "Control a userspace binding slot", Children: map[string]*Node{
							"slot": {Desc: "Binding slot", DynamicFn: func(cfg *config.Config) []string {
								out := make([]string, 0, 16)
								for i := 0; i < 16; i++ {
									out = append(out, fmt.Sprintf("%d", i))
								}
								return out
							}, Children: map[string]*Node{
								"register":   {Desc: "Register a binding without arming redirect"},
								"unregister": {Desc: "Unregister a binding and release redirect ownership"},
								"arm":        {Desc: "Register and arm a binding for redirect"},
								"disarm":     {Desc: "Disarm a binding while keeping it registered"},
							}},
						}},
						"inject-packet": {Desc: "Inject a synthetic userspace dataplane packet", Children: map[string]*Node{
							"slot": {Desc: "Binding slot", DynamicFn: func(cfg *config.Config) []string {
								out := make([]string, 0, 16)
								for i := 0; i < 16; i++ {
									out = append(out, fmt.Sprintf("%d", i))
								}
								return out
							}, Children: map[string]*Node{
								"valid": {Desc: "Inject a valid packet using the current snapshot generations", Children: map[string]*Node{
									"packet-length":    {Desc: "Optional packet length in bytes (max 4096; over-max is rejected)"},
									"destination-ip":   {Desc: "Optional destination IP used for forwarding resolution"},
									"emit-on-wire":     {Desc: "Emit a resolved synthetic packet on the egress interface"},
									"source-ip":        {Desc: "Source IP required when emitting on wire"},
									"source-port":      {Desc: "Source tuple port or ICMP identifier"},
									"destination-port": {Desc: "Destination tuple port"},
									"protocol":         {Desc: "Tuple protocol for emitted packet"},
								}},
								"fib-mismatch": {Desc: "Inject a packet with a mismatched FIB generation", Children: map[string]*Node{
									"packet-length":    {Desc: "Optional packet length in bytes (max 4096; over-max is rejected)"},
									"destination-ip":   {Desc: "Optional destination IP used for forwarding resolution"},
									"emit-on-wire":     {Desc: "Emit a resolved synthetic packet on the egress interface"},
									"source-ip":        {Desc: "Source IP required when emitting on wire"},
									"source-port":      {Desc: "Source tuple port or ICMP identifier"},
									"destination-port": {Desc: "Destination tuple port"},
									"protocol":         {Desc: "Tuple protocol for emitted packet"},
								}},
								"metadata-parse-error": {Desc: "Inject a malformed metadata packet", Children: map[string]*Node{
									"destination-ip": {Desc: "Optional destination IP used for forwarding resolution"},
								}},
							}},
						}},
					}},
				}},
			}},
		}},
		"dhcp": {Desc: "Perform DHCP operations", Children: map[string]*Node{
			"renew": {Desc: "Renew DHCP lease on an interface", DynamicFn: func(cfg *config.Config) []string {
				// #15227 A43-04: offer the resolvable config-key unit
				// spellings (ge-0/0/3.7), not bare interface names whose
				// renew the daemon then refused, and never the hidden
				// Linux lease keys.
				return config.DHCPRenewCompletionNames(cfg)
			}},
		}},
		"protocols": {Desc: "Protocol operations", Children: map[string]*Node{
			"ospf": {Desc: "OSPF operations", Children: map[string]*Node{
				"clear": {Desc: "Clear OSPF process"},
			}},
			"bgp": {Desc: "BGP operations", Children: map[string]*Node{
				"clear": {Desc: "Clear BGP sessions"},
			}},
		}},
		"security": {Desc: "Request security operations", Children: map[string]*Node{
			"ipsec": {Desc: "IPsec operations", Children: map[string]*Node{
				"sa": {Desc: "IPsec SA operations", Children: map[string]*Node{
					"clear": {Desc: "Clear all IPsec SAs"},
				}},
			}},
			"dynamic-address": {Desc: "Dynamic-address feed operations", Children: map[string]*Node{
				"acknowledge-shrink": {Desc: "Acknowledge a specific refused feed shrink", Children: map[string]*Node{
					"<feed>": {Desc: "Dynamic-address feed name", Children: map[string]*Node{
						"candidate-id": {Desc: "Current refusal candidate ID", Children: map[string]*Node{
							"<id>": {Desc: "Positive refusal candidate ID", Children: map[string]*Node{
								"candidate-hash": {Desc: "Current candidate SHA-256 hash", Children: map[string]*Node{
									"<sha256>": {Desc: "Lowercase candidate SHA-256 hex value", Children: map[string]*Node{
										"baseline-hash": {Desc: "Last-good baseline SHA-256 hash", Children: map[string]*Node{
											"<sha256>": {Desc: "Lowercase baseline SHA-256 hex value", Children: map[string]*Node{
												"old-count": {Desc: "Current candidate old prefix count", Children: map[string]*Node{
													"<count>": {Desc: "Positive old prefix count", Children: map[string]*Node{
														"new-count": {Desc: "Current candidate new prefix count", Children: map[string]*Node{
															"<count>": {Desc: "Candidate new prefix count", Children: map[string]*Node{
																"reason": {Desc: "Reason for acknowledging this shrink", AcceptsArgs: true},
															}},
														}},
													}},
												}},
											}},
										}},
									}},
								}},
							}},
						}},
					}},
				}},
			}},
			"policies": {Desc: "Security policy operations", Children: map[string]*Node{
				"check": {Desc: "Check the configured policy set for shadowed / redundant rules"},
			}},
			"packet-trace": {Desc: "Control per-packet dataplane stage tracing", Children: map[string]*Node{
				"start": {Desc: "Start per-packet pipeline stage trace", Options: true, Children: map[string]*Node{
					"interface":          {Desc: "Ingress interface to match", ValueType: ValueIdentifier},
					"zone":               {Desc: "Ingress security zone to match", ValueType: ValueIdentifier},
					"protocol":           {Desc: "Protocol to match (tcp|udp|icmp|icmpv6|0..255)", ValueType: ValueIdentifier},
					"source-prefix":      {Desc: "Source IP/CIDR to match", ValueType: ValueCIDR},
					"destination-prefix": {Desc: "Destination IP/CIDR to match", ValueType: ValueCIDR},
					"source-port":        {Desc: "Source L4 port to match", ValueType: ValueInteger},
					"destination-port":   {Desc: "Destination L4 port to match", ValueType: ValueInteger},
					"count":              {Desc: "Maximum packets to trace (1..1024)", ValueType: ValueInteger},
					"timeout":            {Desc: "Auto-disarm timeout in seconds (1..600)", ValueType: ValueInteger},
				}},
				"stop": {Desc: "Stop per-packet pipeline stage trace"},
			}},
			"nat": {Desc: "NAT operations", Children: map[string]*Node{
				"test-logging": {Desc: "Emit a synthetic RFC 8158 NAT attribution log event to configured collectors"},
			}},
			"wireguard": {Desc: "WireGuard operations", Children: map[string]*Node{
				"generate-private-key": {Desc: "Generate a fresh WireGuard private key and its public key"},
			}},
		}},
		"services": {Desc: "Perform services operations", Children: map[string]*Node{
			"flow-monitoring": {Desc: "Flow monitoring operations", Children: map[string]*Node{
				"test-export": {Desc: "Send a synthetic test flow record to configured collectors"},
			}},
		}},
		"dataplane": {Desc: "Userspace dataplane diagnostics", Children: map[string]*Node{
			"profile": {Desc: "Control per-stage RDTSCP cycle profiler", Children: map[string]*Node{
				"start": {Desc: "Start per-stage cycle profiler", Options: true, Children: map[string]*Node{
					"stride":  {Desc: "Batch sampling stride (1..1024)", ValueType: ValueInteger},
					"timeout": {Desc: "Auto-disarm timeout in seconds (1..600)", ValueType: ValueInteger},
					"reset":   {Desc: "Reset counters before starting"},
				}},
				"stop":  {Desc: "Stop per-stage cycle profiler"},
				"reset": {Desc: "Reset per-stage cycle profiler counters"},
			}},
		}},
		"system": {Desc: "Perform system-level operations", Children: map[string]*Node{
			"reboot":    {Desc: "Reboot the system"},
			"halt":      {Desc: "Halt the system"},
			"power-off": {Desc: "Power off the system"},
			"zeroize": {Desc: "Factory reset (erase all config)", Options: true, Children: map[string]*Node{
				"abandon-published-records": {Desc: "Factory reset locally without withdrawing published dynamic-DNS records"},
			}},
			"configuration": {Desc: "Manage configuration", Children: map[string]*Node{
				"rescue": {Desc: "Rescue configuration", Children: map[string]*Node{
					"save":   {Desc: "Save rescue configuration"},
					"delete": {Desc: "Delete rescue configuration"},
				}},
			}},
			"software": {Desc: "Software management", Children: map[string]*Node{
				"in-service-upgrade": {Desc: "Prepare node for in-service software upgrade (ISSU)"},
			}},
			"license": {Desc: "License operations (not implemented — xpf has no licensing runtime)", Children: map[string]*Node{
				"add":    {Desc: "Add a license (not implemented)"},
				"delete": {Desc: "Delete a license (not implemented)"},
				"renew":  {Desc: "Renew a license (not implemented)"},
				"save": {Desc: "Save license keys (not implemented)", Children: map[string]*Node{
					"filename": {Desc: "Destination filename", AcceptsArgs: true},
				}},
				"update": {Desc: "Update licenses from the configured autoupdate URL (not implemented)"},
			}},
			"dynamic-dns": {Desc: "Force a dynamic-DNS update out-of-band of the poll cycle (#3276)", Children: map[string]*Node{
				"update": {Desc: "Force an immediate publish of all DDNS records owned by this node"},
				"check":  {Desc: "Re-check the WAN/interface address now and publish only if it changed"},
			}},
		}},
	}},
	"test": {Desc: "Perform diagnostic testing", Children: map[string]*Node{
		"policy": {Desc: "Test security policy lookup", Options: true, Children: policySelectorChildren()},
		// #9505: testRouting loops over destination/instance in any order.
		"routing": {Desc: "Test route lookup", Options: true, Children: map[string]*Node{
			"destination": {Desc: "Destination IP or prefix to look up", ValueType: ValueCIDR},
			"instance": {Desc: "Routing instance for route lookup", DynamicFn: func(cfg *config.Config) []string {
				return routingInstanceNames(cfg) // #4866: nil-skip tolerated entries
			}},
		}},
		"forwarding": {Desc: "Dry-run intent-based forwarding policy evaluation", Options: true, Children: map[string]*Node{
			"interface":        {Desc: "Ingress interface name", ValueType: ValueIdentifier},
			"source-ip":        {Desc: "Source IP address", ValueType: ValueIPAddress},
			"destination-ip":   {Desc: "Destination IP address", ValueType: ValueIPAddress},
			"protocol":         {Desc: "IP protocol (tcp|udp|icmp|number)", ValueType: ValueIdentifier},
			"source-port":      {Desc: "Source L4 port", ValueType: ValueInteger},
			"destination-port": {Desc: "Destination L4 port", ValueType: ValueInteger},
			"application":      {Desc: "L7/DPI application name", ValueType: ValueIdentifier},
		}},
		"security-zone": {Desc: "Show zone for interface", Children: map[string]*Node{
			"interface": {Desc: "Interface name", RequiresValue: true, DynamicFn: func(cfg *config.Config) []string {
				if cfg == nil || cfg.Interfaces.Interfaces == nil {
					return nil
				}
				names := make([]string, 0, len(cfg.Interfaces.Interfaces))
				for name := range cfg.Interfaces.Interfaces {
					names = append(names, name)
				}
				return names
			}},
		}},
	}},
	// #9505: handlePing loops over the options after the target.
	"ping": {Desc: "Ping remote host", Options: true, Children: map[string]*Node{
		"<host>": {Desc: "Hostname or IP address of remote host"},
		// #9064: each takes a real dispatcher-read VALUE (cli_request_ping.go
		// reads count/source/size), so a bare leaf made the whole command
		// CanonicalUnknown and a restricted login class was refused a command
		// the CLI's own `usage:` string documents.
		//
		// #9505: exactly ONE value each. AcceptsArgs absorbed every later word,
		// and the ping loop ignores a word it does not recognise, so
		// `ping <host> count 5 junk` was authorized as a different string from
		// the command that ran.
		"count":  {Desc: "Number of ping requests to send", ValueType: ValueInteger},
		"source": {Desc: "Source address to use", ValueType: ValueIPAddress},
		"size":   {Desc: "Request data size in bytes", ValueType: ValueInteger},
		"routing-instance": {Desc: "Routing instance for route lookup", DynamicFn: func(cfg *config.Config) []string {
			return routingInstanceNames(cfg) // #4866: nil-skip tolerated entries
		}},
	}},
	// #9505: the same option loop as ping.
	"traceroute": {Desc: "Trace route to remote host", Options: true, Children: map[string]*Node{
		"<host>": {Desc: "Hostname or IP address of remote host"},
		// #9064: takes a value, like ping's.
		"source": {Desc: "Source address to use", ValueType: ValueIPAddress},
		"routing-instance": {Desc: "Routing instance for route lookup", DynamicFn: func(cfg *config.Config) []string {
			return routingInstanceNames(cfg) // #4866: nil-skip tolerated entries
		}},
	}},
	"quit": {Desc: "Exit CLI"},
	"exit": {Desc: "Exit CLI"},
}

// #1319 retired the cmdtree config-mode overlays (typed leaves in PR 1;
// the retained `set system dataplane` description overlay in #16161).
// Config-mode grammar below the top-level keywords lives on
// pkg/config's setSchema, which the live `set`/`delete`/`show`/`edit`
// completer, the commit-check SchemaValidate gate, and — via
// config.DescribeSetPath — LookupDesc's config-mode fallback all read.
// cmdtree remains the SSOT for the operational ("run") tree only.
// ConfigTopLevel therefore carries description-only top-level
// keywords: `set` MUST NOT grow Children again (pinned by
// TestConfigTopLevelSetIsDescriptionOnly16161). See
// pkg/cmdtree/README.md and docs/config-schema.md.

// ConfigTopLevel defines tab completion for config mode top-level commands.
var ConfigTopLevel = map[string]*Node{
	"activate":   {Desc: "Remove the inactive tag from a statement"},
	"annotate":   {Desc: "Annotate the configuration statement"},
	"copy":       {Desc: "Copy a configuration statement"},
	"deactivate": {Desc: "Add the inactive tag to a statement"},
	"insert":     {Desc: "Insert a new ordered configuration statement"},
	"rename":     {Desc: "Rename a configuration statement"},
	"set":        {Desc: "Set a configuration parameter"},
	"delete":     {Desc: "Delete a configuration statement"},
	"show":       {Desc: "Show configuration"},
	"commit": {Desc: "Commit current set of changes", Children: map[string]*Node{
		"check":     {Desc: "Check correctness of syntax; do not apply changes (optional: impact)"},
		"comment":   {Desc: "Add comment to commit"},
		"confirmed": {Desc: "Automatically rollback if not confirmed"},
	}},
	"load": {Desc: "Load configuration from ASCII file", Children: map[string]*Node{
		"rescue":   {Desc: "Replace candidate with saved rescue config"},
		"override": {Desc: "Override existing configuration"},
		"merge":    {Desc: "Merge contents with existing configuration"},
		"set":      {Desc: "Execute set commands from terminal"},
	}},
	"edit":     {Desc: "Edit a sub-level of configuration"},
	"top":      {Desc: "Exit to top level of configuration"},
	"up":       {Desc: "Exit one level of configuration"},
	"rollback": {Desc: "Roll back to a previous committed configuration"},
	"run":      {Desc: "Run an operational-mode command"},
	"exit":     {Desc: "Exit configuration mode"},
	"quit":     {Desc: "Exit configuration mode"},
}

// --- Helper functions ---

// KeysFromTree returns a sorted list of keys from a Node map.
func KeysFromTree(tree map[string]*Node) []string {
	keys := make([]string, 0, len(tree))
	for k := range tree {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// HelpCandidates returns Candidates from a tree's children for help display.
func HelpCandidates(tree map[string]*Node) []Candidate {
	candidates := make([]Candidate, 0, len(tree))
	for name, node := range tree {
		candidates = append(candidates, Candidate{Name: name, Desc: node.Desc})
	}
	return candidates
}

// isPlaceholder returns true for angle-bracket nodes like "<host>" that act as
// positional argument wildcards in the tree.
func isPlaceholder(name string) bool {
	return len(name) > 2 && name[0] == '<' && name[len(name)-1] == '>'
}

// findPlaceholder returns the placeholder node in a tree level, if any.
func findPlaceholder(tree map[string]*Node) *Node {
	for name, node := range tree {
		if isPlaceholder(name) {
			return node
		}
	}
	return nil
}

// ResolveUniquePrefix returns the exact item, or a uniquely matching prefix.
func ResolveUniquePrefix(items []string, input string) (string, bool) {
	for _, item := range items {
		if item == input {
			return item, true
		}
	}
	matches := FilterPrefix(items, input)
	if len(matches) != 1 {
		return "", false
	}
	return matches[0], true
}

// resolveTreeWord resolves one operator word against a tree level: an exact
// keyword, or the one keyword it uniquely prefixes (#7172). A <placeholder>
// key is NEVER a keyword (#14196). A placeholder names a value slot, not a
// word an operator may type, so it is excluded from both arms: an exact
// `<host>` and every `<`-prefix that would uniquely expand to it fall through
// to the caller's value-slot arms, which consume it as data exactly once
// (#9505) or refuse it when that slot is already filled. Letting the
// placeholder resolve as a keyword rewrote a trailing literal `<` into a
// fake `<host>` keyword in the canonical string the login-class gate judges,
// while the handler executed the real target before it — so an anchored
// `deny-commands "^ping <target>$"` matched neither the polluted full form
// nor the keyword-only prefix (which stops at the target) and the denied
// ping ran.
func resolveTreeWord(tree map[string]*Node, word string) (string, *Node, []string, bool) {
	if node, ok := tree[word]; ok && !isPlaceholder(word) {
		return word, node, nil, true
	}
	var names []string
	for name := range tree {
		if !isPlaceholder(name) && strings.HasPrefix(name, word) {
			names = append(names, name)
		}
	}
	if len(names) == 1 {
		name := names[0]
		return name, tree[name], names, true
	}
	if len(names) == 0 {
		// No real keyword matches. Report placeholder names among the prefix
		// matches so a caller distinguishing ambiguity from absence does not
		// read a lone `<...` prefix as an unknown word with no candidates;
		// a single placeholder is still not a resolution.
		return "", nil, FilterPrefix(KeysOf(tree), word), false
	}
	return "", nil, names, false
}

// CompleteFromTree walks the tree to find completion candidates for the given words and partial.
// It is the name-only projection of CompleteFromTreeWithDesc (#16138:
// the twin walkers were merged into the single CompleteFromTreeWithDesc
// walk below, so the two surfaces cannot drift; candidate names and order
// are exactly the WithDesc names in order).
func CompleteFromTree(tree map[string]*Node, words []string, partial string, cfg *config.Config) []string {
	pairs := CompleteFromTreeWithDesc(tree, words, partial, cfg)
	if pairs == nil {
		return nil
	}
	names := make([]string, len(pairs))
	for i, p := range pairs {
		names[i] = p.Name
	}
	return names
}

// CompleteFromTreeWithDesc walks the tree returning name+description pairs.
// It is the single completion walk (#16138): CompleteFromTree is its
// name-only projection, replacing the former twin walkers. Note the
// merged typed-leaf projection: a typed leaf's placeholder now carries
// its value description and precedes any examples (typedLeafCandidates
// order); the pre-merge name-only walker appended examples before the
// placeholder and dropped the description.
func CompleteFromTreeWithDesc(tree map[string]*Node, words []string, partial string, cfg *config.Config) []Candidate {
	cands, _ := completeFromTreeWithDesc(tree, words, partial, cfg, false, false, false, nil)
	return cands
}

// CanonicalizeCompletionWords expands uniquely-abbreviated keywords in a
// consumed completion word slice to the exact canonical spellings resolved by
// CompleteFromTreeWithDesc (#19502).
//
// When strict Canonicalize accepts words, its authoritative canonical
// expansion is returned unchanged. When Canonicalize refuses an incomplete
// completion prefix (such as a trailing RequiresValue dynamic slot, a pending
// typed leaf, or an in-progress Options walk), it runs the same
// completeFromTreeWithDesc traversal in canonicalization-only mode (no
// candidate construction, no DynamicFn/ContextDynamicFn provider calls) so
// post-value keyword abbreviations (`from-zone trust to untrust pol` ->
// `from-zone trust to-zone untrust policy`, `ping h rou` -> `ping h
// routing-instance`, `show security flow session zone X source-n` ->
// `... source-nat-pool`) expand identically for authorization gates and the
// completion walker.
func CanonicalizeCompletionWords(tree map[string]*Node, words []string) []string {
	if len(words) == 0 {
		return nil
	}
	if canon, res := Canonicalize(tree, words); res == CanonicalOK {
		return canon
	}
	_, canonWords := completeFromTreeWithDesc(tree, words, "", nil, false, false, true, nil)
	return canonWords
}

// completeFromTreeWithDesc is CompleteFromTreeWithDesc with
// LookupDesc-only and canonicalization-only modes (#16151, #19502). When
// rejectRepeatedOptions is set a repeated option keyword (#15719) ends the
// walk instead of resuming among the options: LookupDesc describes a typed
// line rather than offering the in-progress next word, while completion
// must offer a repeated option's values mid-typing
// (TestCompleteTypedAndDynamicValuesAfterOptionLeaves15720). When
// describeDynamicSlot is set, the walk answers {partial,
// "(configured)"} when it ends at a dynamic node's value slot,
// without enumerating provider values: LookupDesc has no config
// to enumerate with and historically answered "(configured)" for
// any name there. When canonOnly is set, the walk resolves canonWords
// identically and returns immediately without constructing candidates or
// invoking any dynamic provider. When dynamicFilter is non-nil, each
// dynamic value candidate emitted by a node's DynamicFn or ContextDynamicFn
// is offered only when dynamicFilter(node, canonWords, candidate) returns
// true (#19371).
func completeFromTreeWithDesc(tree map[string]*Node, words []string, partial string, cfg *config.Config, rejectRepeatedOptions, describeDynamicSlot, canonOnly bool, dynamicFilter func(node *Node, canonWords []string, candidate string) bool) ([]Candidate, []string) {
	current := tree
	var currentNode *Node
	parentTyped := false
	dynamicConsumed := false
	// A dynamic node consumes at most one unmatched value (#11835).
	dynamicFilled := false
	// options mirrors Canonicalize (#9505/#15720); see CompleteFromTree.
	// nil stays distinguishable from a declared empty map.
	var options map[string]*Node
	atOptionsLeaf := false
	inOptionsSubtree := false
	subtreeConsumed := false
	optionsValueFilled := false
	// #16151: seenOptions mirrors Canonicalize #15719 (by node
	// identity, so abbreviated and full spellings collide) and is
	// consulted only when rejectRepeatedOptions is set.
	seenOptions := map[*Node]bool{}
	var optionsNode *Node
	optionSubtreeSeen := false
	// #5196 (A3-b1-F4): canonicalize accepted keyword prefixes so
	// ContextDynamicFn providers see exact keywords. Mirrors CompleteFromTree.
	canonWords := append([]string(nil), words...)
	for wi, w := range words {
		if atOptionsLeaf {
			// Previous word was a childless option leaf; this word is
			// its value. Consume one word, then resume among the options
			// (#15720). Clear dynamicFilled too so a later dynamic option
			// is not read as already filled.
			atOptionsLeaf = false
			parentTyped = false
			dynamicFilled = false
			dynamicConsumed = true
			optionsValueFilled = true
			// See CompleteFromTree: a following option keyword means
			// the previous option's value slot was never filled.
			if _, _, _, isOpt := resolveTreeWord(options, w); isOpt && wi < len(words)-1 {
				return nil, canonWords
			}
			continue
		}
		dynamicConsumed = false
		matchTree := current
		canonName, node, matches, ok := resolveTreeWord(current, w)
		if !ok && options != nil && !inOptionsSubtree && !parentTyped && !optionsValueFilled && !(currentNode != nil && currentNode.HasDynamic() && !dynamicFilled) {
			// The previous option is complete: this word may be the
			// next option (#15720, mirroring Canonicalize #9505;
			// !inOptionsSubtree mirrors Canonicalize currentNode != optionSubtree, #19502).
			if name2, node2, matches2, ok2 := resolveTreeWord(options, w); ok2 {
				canonName, node, matches, ok = name2, node2, matches2, true
				current = options
				matchTree = options
			} else if len(matches2) > len(matches) {
				matches = matches2
				matchTree = options
			}
		}
		if !ok {
			if optionsValueFilled {
				// #15720: a dynamic/typed option's value was just
				// consumed and this word is neither an option nor a
				// value for anything: Canonicalize refuses it, so
				// completion offers nothing.
				return nil, canonWords
			}
			if parentTyped {
				parentTyped = false
				dynamicConsumed = true
				continue
			}
			if currentNode != nil && currentNode.HasDynamic() && !dynamicFilled {
				dynamicFilled = true
				dynamicConsumed = true
				if options != nil && wi < len(words)-1 {
					// #15720: this word filled a dynamic option's
					// value; the next word must resolve among the
					// options, so a stray word there returns nil
					// below instead of completing the option map.
					optionsValueFilled = true
				}
				continue
			}
			// Check for placeholder node that consumes any value
			if ph := findPlaceholder(current); ph != nil {
				if ph.Children != nil {
					currentNode = ph
					current = ph.Children
					dynamicFilled = false
				}
				dynamicConsumed = true
				continue
			}
			if wi == len(words)-1 && len(matches) > 0 {
				if canonOnly {
					return nil, canonWords
				}
				var candidates []Candidate
				for _, name := range matches {
					if n := matchTree[name]; n != nil {
						candidates = append(candidates, Candidate{Name: name, Desc: n.Desc})
					}
				}
				return candidates, canonWords
			}
			return nil, canonWords
		}
		// Record the canonical keyword for the resolved word (#5196).
		canonWords[wi] = canonName
		// #16151: repeated-option gate (LookupDesc only; see the
		// wrapper). Mirrors Canonicalize #15719: an option keyword
		// resolved at the Options root (the Options node itself, a
		// completed option resuming via the option map, or a
		// multi-token subtree root) may appear once; a subtree
		// child (bytes under sort-by) completes its option and is
		// not itself an option resolution.
		if rejectRepeatedOptions && optionsNode != nil {
			wasSubtreeChild := optionSubtreeSeen
			atRoot := node == optionsNode || (options != nil && maps.Equal(current, options))
			if atRoot {
				if seenOptions[node] {
					return nil, canonWords
				}
				seenOptions[node] = true
				optionSubtreeSeen = len(node.Children) > 0 && node != optionsNode
			} else if wasSubtreeChild {
				optionSubtreeSeen = false
			}
		}
		currentNode = node
		parentTyped = node.IsTypedLeaf()
		dynamicFilled = false
		if node.Options && node.Children != nil {
			options = node.Children
			if node.RequiresValue && (node.HasDynamic() || parentTyped) {
				// #20656: an Options owner that also requires its own value
				// (e.g. `show firewall filter <name> [effective|family ...]`)
				// must fill that required value before exposing its option
				// modifiers.
				atOptionsLeaf = true
			}
			if rejectRepeatedOptions {
				optionsNode = node
				seenOptions = map[*Node]bool{node: true}
			}
		}
		if node.Children == nil {
			if options != nil && maps.Equal(current, options) {
				if wi == len(words)-1 {
					if canonOnly {
						return nil, canonWords
					}
					if node.HasDynamic() {
						if describeDynamicSlot && partial != "" {
							return []Candidate{{Name: partial, Desc: "(configured)"}}, canonWords
						}
						// #5196 (A3-b1-F3): run the provider on nil cfg too.
						// #5196 (A3-b1-F4): pass canonical keywords.
						var candidates []Candidate
						for _, name := range node.DynamicValues(cfg, canonWords) {
							if strings.HasPrefix(name, partial) {
								if dynamicFilter != nil && !dynamicFilter(node, canonWords, name) {
									continue
								}
								candidates = append(candidates, Candidate{Name: name, Desc: "(configured)"})
							}
						}
						return candidates, canonWords
					}
					// Pure typed leaf with no children: surface placeholder + examples.
					if parentTyped {
						return typedLeafCandidates(node, partial), canonWords
					}
					// Flag leaf: offer the remaining options with their
					// descriptions (mirrors the fall-through below).
					var candidates []Candidate
					for name, n := range options {
						if strings.HasPrefix(name, partial) {
							candidates = append(candidates, Candidate{Name: name, Desc: n.Desc})
						}
					}
					return candidates, canonWords
				}
				if node.HasDynamic() || parentTyped {
					// Value pending: resume among the options after the
					// next word is consumed as this option's value.
					atOptionsLeaf = true
					current = options
					continue
				}
				// Flag leaf with words remaining: resume among the options.
				current = options
				continue
			}
			if options != nil && inOptionsSubtree {
				// #15720: a leaf of a subtree under the Options node
				// (sort-by bytes): the subtree option is complete, so
				// resume among the options. At the last word the options
				// themselves are the candidates (dynamic/typed last-word
				// handling below is for value slots, not this leaf).
				if wi == len(words)-1 {
					if canonOnly {
						return nil, canonWords
					}
					var cands []Candidate
					for name, n := range options {
						if strings.HasPrefix(name, partial) {
							cands = append(cands, Candidate{Name: name, Desc: n.Desc})
						}
					}
					return cands, canonWords
				}
				current = options
				inOptionsSubtree = false
				subtreeConsumed = true
				continue
			}
			if node.HasDynamic() && wi < len(words)-1 {
				// #19502 (mirroring Canonicalize #8289): descend to the
				// leaf's nil child map so the next word fills this leaf's
				// value slot instead of jumping sideways to a sibling keyword.
				current = nil
				dynamicConsumed = true
				continue
			}
			if node.HasDynamic() {
				if canonOnly {
					return nil, canonWords
				}
				if describeDynamicSlot && partial != "" {
					return []Candidate{{Name: partial, Desc: "(configured)"}}, canonWords
				}
				// #5196 (A3-b1-F3): run the provider on nil cfg too.
				// #5196 (A3-b1-F4): pass canonical keywords.
				var candidates []Candidate
				for _, name := range node.DynamicValues(cfg, canonWords) {
					if strings.HasPrefix(name, partial) {
						if dynamicFilter != nil && !dynamicFilter(node, canonWords, name) {
							continue
						}
						candidates = append(candidates, Candidate{Name: name, Desc: "(configured)"})
					}
				}
				return candidates, canonWords
			}
			// Pure typed leaf with no children: surface placeholder + examples.
			if parentTyped {
				if canonOnly {
					return nil, canonWords
				}
				return typedLeafCandidates(node, partial), canonWords
			}
			return nil, canonWords
		}
		if options != nil && inOptionsSubtree && !node.Options {
			// #15720: a non-Options subtree under an Options node
			// (sort-by under session): a leaf here (bytes) completes
			// the subtree, and the walk resumes among the options.
			if wi == len(words)-1 {
				if canonOnly {
					return nil, canonWords
				}
				var cands []Candidate
				for name, n := range options {
					if strings.HasPrefix(name, partial) {
						cands = append(cands, Candidate{Name: name, Desc: n.Desc})
					}
				}
				return cands, canonWords
			}
			current = options
			subtreeConsumed = true
			continue
		}
		inOptionsSubtree = options != nil && maps.Equal(current, options) && !node.Options
		current = node.Children
	}

	if canonOnly {
		return nil, canonWords
	}
	if subtreeConsumed {
		var cands []Candidate
		for name, n := range current {
			if strings.HasPrefix(name, partial) {
				cands = append(cands, Candidate{Name: name, Desc: n.Desc})
			}
		}
		return cands, canonWords
	}
	if atOptionsLeaf && currentNode != nil {
		// Words ended while an option leaf's value slot was pending.
		if currentNode.HasDynamic() {
			if describeDynamicSlot && partial != "" {
				return []Candidate{{Name: partial, Desc: "(configured)"}}, canonWords
			}
			var candidates []Candidate
			for _, name := range currentNode.DynamicValues(cfg, canonWords) {
				if strings.HasPrefix(name, partial) {
					if dynamicFilter != nil && !dynamicFilter(currentNode, canonWords, name) {
						continue
					}
					candidates = append(candidates, Candidate{Name: name, Desc: "(configured)"})
				}
			}
			return candidates, canonWords
		}
		if parentTyped {
			return typedLeafCandidates(currentNode, partial), canonWords
		}
	}
	// #16151: in describe mode, ending at a dynamic node's own
	// value slot (last word is that node, e.g. session `zone`)
	// describes any name as "(configured)" without enumerating.
	if describeDynamicSlot && len(words) > 0 && currentNode != nil && currentNode.HasDynamic() && !dynamicFilled && partial != "" {
		// Only when the walk actually ends at that node: current
		// is its (possibly nil) child level and no value was
		// consumed. Child keywords are also in `current`, so a
		// name matching a child keyword is described by the
		// normal candidates below, not here; LookupDesc checks
		// those first via its normal-mode call.
		if _, isChild := current[partial]; !isChild {
			return []Candidate{{Name: partial, Desc: "(configured)"}}, canonWords
		}
	}
	var candidates []Candidate
	for name, node := range current {
		if strings.HasPrefix(name, partial) {
			candidates = append(candidates, Candidate{Name: name, Desc: node.Desc})
		}
	}
	if parentTyped && currentNode != nil {
		candidates = append(candidates, typedLeafCandidates(currentNode, partial)...)
	}
	if !dynamicConsumed && currentNode != nil && currentNode.HasDynamic() && !(options != nil && maps.Equal(current, options)) && !describeDynamicSlot {
		// #5196 (A3-b1-F3): nil-config-aware providers must still run.
		// #5196 (A3-b1-F4): pass canonical keywords, not raw abbreviations.
		for _, name := range currentNode.DynamicValues(cfg, canonWords) {
			if strings.HasPrefix(name, partial) {
				if dynamicFilter != nil && !dynamicFilter(currentNode, canonWords, name) {
					continue
				}
				candidates = append(candidates, Candidate{Name: name, Desc: "(configured)"})
			}
		}
	}
	return candidates, canonWords
}

// typedLeafCandidates returns the `?` completion entries for the value
// slot of a typed leaf: a single placeholder entry carrying the value's
// description, plus one entry per declared example.
func typedLeafCandidates(node *Node, partial string) []Candidate {
	var out []Candidate
	if ph := node.ValueType.Placeholder(); ph != "" {
		desc := node.ValueDesc
		if desc == "" {
			desc = node.Desc
		}
		if strings.HasPrefix(ph, partial) {
			out = append(out, Candidate{Name: ph, Desc: desc})
		}
	}
	for _, ex := range node.ValueExamples {
		if strings.HasPrefix(ex, partial) {
			out = append(out, Candidate{Name: ex, Desc: "example"})
		}
	}
	return out
}

// LookupDesc finds the description for a candidate name given the command path words.
// Works for both operational and config mode.
func LookupDesc(words []string, name string, configMode bool) string {
	var tree map[string]*Node
	if configMode {
		if len(words) == 0 {
			if node, ok := ConfigTopLevel[name]; ok {
				return node.Desc
			}
			return ""
		}
		resolvedTop, ok := ResolveUniquePrefix(KeysFromTree(ConfigTopLevel), words[0])
		if !ok {
			return ""
		}
		if resolvedTop == "run" {
			tree = OperationalTree
			words = words[1:]
		} else {
			switch resolvedTop {
			case "set", "delete", "activate", "deactivate", "show", "edit":
				// #16161: everything below these keywords is
				// config grammar owned by pkg/config's setSchema.
				// Describe it from the schema, never from a
				// cmdtree overlay (the deleted `set system
				// dataplane` map was the last one).
				if desc, ok := config.DescribeSetPath(words[1:], name); ok {
					return desc
				}
				return ""
			}
			// Walk config top-level children (e.g. "commit" → "check")
			node, ok := ConfigTopLevel[resolvedTop]
			if !ok {
				return ""
			}
			for _, w := range words[1:] {
				if node.Children == nil {
					return ""
				}
				_, node, _, ok = resolveTreeWord(node.Children, w)
				if !ok {
					return ""
				}
			}
			if node.Children != nil {
				if child, ok := node.Children[name]; ok {
					return child.Desc
				}
			}
			return ""
		}
	} else {
		tree = OperationalTree
	}

	// #16151: LookupDesc is the description projection of the
	// single completion walk, not a third walker. Delegating to
	// completeFromTreeWithDesc (with the repeated-option gate, so
	// a repeated option a typed line may not contain describes
	// nothing, mirroring Canonicalize #15719) makes the three
	// surfaces agree by construction: a name is described exactly
	// when the walk offers it with that description. Dynamic value
	// candidates carry "(configured)", which reproduces LookupDesc's
	// historical answer for a consumed dynamic option.
	cands, _ := completeFromTreeWithDesc(tree, words, name, nil, true, false, false, nil)
	for _, c := range cands {
		if c.Name == name {
			return c.Desc
		}
	}
	// A configured value absent from the nil-config enumeration
	// yields no candidate above; historically LookupDesc answered
	// "(configured)" for ANY name at a consumed dynamic slot.
	// The describe-mode walk answers exactly that, without
	// enumerating provider values.
	descCands, _ := completeFromTreeWithDesc(tree, words, name, nil, true, true, false, nil)
	for _, c := range descCands {
		if c.Name == name {
			return c.Desc
		}
	}
	return ""
}

// WriteHelp prints aligned completion candidates to w.
// The entire output is built as a single string and written in one call
// so that readline's wrapWriter triggers only one Refresh cycle.
func WriteHelp(w io.Writer, candidates []Candidate) {
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Name < candidates[j].Name })
	maxWidth := 20
	for _, c := range candidates {
		if len(c.Name)+2 > maxWidth {
			maxWidth = len(c.Name) + 2
		}
	}
	var sb strings.Builder
	sb.WriteString("Possible completions:\n")
	for _, c := range candidates {
		if c.Desc != "" {
			fmt.Fprintf(&sb, "  %-*s %s\n", maxWidth, c.Name, c.Desc)
		} else {
			fmt.Fprintf(&sb, "  %s\n", c.Name)
		}
	}
	io.WriteString(w, sb.String())
}

// PrintTreeHelp prints self-generating help from a tree path.
func PrintTreeHelp(header string, tree map[string]*Node, path ...string) {
	fmt.Println(header)
	current := tree
	for _, p := range path {
		node, ok := current[p]
		if !ok {
			return
		}
		if node.Children == nil {
			return
		}
		current = node.Children
	}
	WriteHelp(os.Stdout, HelpCandidates(current))
}

// CommonPrefix returns the longest full-rune shared prefix among the given
// strings (#20841). Comparing rune-by-rune ensures candidates that share a
// leading UTF-8 byte but diverge mid-rune (e.g. "café" vs "cafè") never yield
// a truncated invalid byte sequence that turns into U+FFFD on completion.
func CommonPrefix(items []string) string {
	if len(items) == 0 {
		return ""
	}
	prefix := items[0]
	for _, s := range items[1:] {
		n := 0
		for n < len(prefix) && n < len(s) {
			r1, w1 := utf8.DecodeRuneInString(prefix[n:])
			r2, w2 := utf8.DecodeRuneInString(s[n:])
			if r1 != r2 || w1 != w2 || (r1 == utf8.RuneError && w1 == 1 && prefix[n] != s[n]) {
				break
			}
			n += w1
		}
		prefix = prefix[:n]
		if prefix == "" {
			return ""
		}
	}
	return prefix
}

// KeysOf returns an unsorted list of keys from a Node map.
func KeysOf(m map[string]*Node) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// cosClassifierNames returns the configured CoS classifier names (DSCP,
// IEEE-802.1p, and inet-precedence) for tab-completion of `show class-of-service classifier`.
// The inet-precedence names come from the names slice, not Defs, so entryless
// classifiers complete like #6848 (#9899 F103).
func cosClassifierNames(cfg *config.Config) []string {
	if cfg == nil || cfg.ClassOfService == nil {
		return nil
	}
	names := make([]string, 0,
		len(cfg.ClassOfService.DSCPClassifiers)+len(cfg.ClassOfService.IEEE8021Classifiers)+len(cfg.ClassOfService.INetPrecedenceClassifiers))
	for name := range cfg.ClassOfService.DSCPClassifiers {
		names = append(names, name)
	}
	for name := range cfg.ClassOfService.IEEE8021Classifiers {
		names = append(names, name)
	}
	names = append(names, cfg.ClassOfService.INetPrecedenceClassifiers...)
	return names
}

// cosRewriteRuleNames returns every configured rewrite-rule name across all
// four code-point families, for `show class-of-service rewrite-rule` completion
// (#6848). It deliberately includes the accepted-but-inert families
// (ieee-802.1, inet-precedence, exp): an operator who configured an inert rule
// must be able to tab-complete it and SEE that it is inert — completing only
// the enforced dscp rules would hide exactly the rules this command exists to
// surface. The two name-only families are stored as slices, not maps
// (ClassOfServiceConfig.INetPrecedenceRewriteRules / EXPRewriteRules).
func cosRewriteRuleNames(cfg *config.Config) []string {
	if cfg == nil || cfg.ClassOfService == nil {
		return nil
	}
	cos := cfg.ClassOfService
	names := make([]string, 0,
		len(cos.DSCPRewriteRules)+len(cos.IEEE8021RewriteRules)+
			len(cos.INetPrecedenceRewriteRules)+len(cos.EXPRewriteRules))
	for name := range cos.DSCPRewriteRules {
		names = append(names, name)
	}
	for name := range cos.IEEE8021RewriteRules {
		names = append(names, name)
	}
	names = append(names, cos.INetPrecedenceRewriteRules...)
	names = append(names, cos.EXPRewriteRules...)
	return names
}

func bridgeDomainNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.BridgeDomains))
	for _, bd := range cfg.BridgeDomains {
		if bd != nil && bd.Name != "" {
			names = append(names, bd.Name)
		}
	}
	return names
}

// FilterPrefix returns only items that start with the given prefix.
func FilterPrefix(items []string, prefix string) []string {
	if prefix == "" {
		return items
	}
	var result []string
	for _, item := range items {
		if strings.HasPrefix(item, prefix) {
			result = append(result, item)
		}
	}
	return result
}
