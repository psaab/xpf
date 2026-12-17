package cmdtree

import (
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// #19371: Per-candidate authorization for operational cmdtree DynamicFn /
// ContextDynamicFn completions.
//
// Previously, both gRPC (pkg/grpcapi/authz_complete_14144.go) and CLI
// (pkg/cli/completion_authz_14988.go) evaluated only bare command/subtree
// prefixes before handing ActiveConfig to CompleteFromTreeWithDesc, so
// deeper instance-level deny-configuration regexes (e.g. "^interfaces fxp0",
// "^security zones security-zone mgmt", "^routing-instances secret-vrf",
// "^security nat source pool cgn-") never matched and DynamicFn leaked denied
// object names across show/monitor/clear/request/test/ping/traceroute.
//
// This file classifies every dynamic node in OperationalTree into its owning
// configuration hierarchy and provides the single shared authorized walker
// (CompleteFromTreeWithDescAuth) that both gRPC and CLI call. A census test
// walks OperationalTree to pin 100% coverage; any unclassified node fails
// closed when configuration restrictions are active.

type dynamicCandidateKind int

const (
	dynKindUnknown dynamicCandidateKind = iota
	dynKindStatic
	dynKindZone
	dynKindInterface
	dynKindInterfaceUnit
	dynKindPolicy
	dynKindScreenProfile
	dynKindSourceNATPool
	dynKindDestNATPool
	dynKindSourceNATRule
	dynKindDestNATRule
	dynKindFirewallFilter
	dynKindRoutingInstance
	dynKindRouteTable
	dynKindCoSClassifier
	dynKindCoSSchedulerMap
	dynKindCoSRewriteRule
	dynKindRedundancyGroup
	dynKindForwardingGroup
	dynKindForwardingPolicy
	dynKindBridgeDomain
)

type dynamicNodePathSpec struct {
	path []string
	kind dynamicCandidateKind
}

// dynamicNodePathSpecs maps every dynamic node in OperationalTree to the
// configuration object family its DynamicFn / ContextDynamicFn enumerates.
var dynamicNodePathSpecs = []dynamicNodePathSpec{
	// show class-of-service
	{[]string{"show", "class-of-service", "classifier"}, dynKindCoSClassifier},
	{[]string{"show", "class-of-service", "classifier", "name"}, dynKindCoSClassifier},
	{[]string{"show", "class-of-service", "scheduler-map"}, dynKindCoSSchedulerMap},
	{[]string{"show", "class-of-service", "rewrite-rule"}, dynKindCoSRewriteRule},
	{[]string{"show", "class-of-service", "rewrite-rule", "name"}, dynKindCoSRewriteRule},
	// show firewall
	{[]string{"show", "firewall", "filter"}, dynKindFirewallFilter},
	// show forwarding-groups / forwarding-policy (#19579)
	{[]string{"show", "forwarding-groups"}, dynKindForwardingGroup},
	{[]string{"show", "forwarding-policy"}, dynKindForwardingPolicy},
	// show route
	{[]string{"show", "route", "table"}, dynKindRouteTable},
	{[]string{"show", "route", "protocol"}, dynKindStatic},
	{[]string{"show", "route", "instance"}, dynKindRoutingInstance},
	// show security
	{[]string{"show", "security", "zones"}, dynKindZone},
	{[]string{"show", "security", "policies", "hit-count", "from-zone"}, dynKindZone},
	{[]string{"show", "security", "policies", "hit-count", "to-zone"}, dynKindZone},
	{[]string{"show", "security", "policies", "from-zone"}, dynKindZone},
	{[]string{"show", "security", "policies", "from-zone", "to-zone"}, dynKindZone},
	{[]string{"show", "security", "policies", "from-zone", "to-zone", "policy"}, dynKindPolicy},
	{[]string{"show", "security", "screen", "ids-option"}, dynKindScreenProfile},
	{[]string{"show", "security", "screen", "statistics", "zone"}, dynKindZone},
	{[]string{"show", "security", "flow", "session", "zone"}, dynKindZone},
	{[]string{"show", "security", "flow", "session", "source-nat-pool"}, dynKindSourceNATPool},
	{[]string{"show", "security", "nat", "source", "pool"}, dynKindSourceNATPool},
	{[]string{"show", "security", "nat", "source", "rule"}, dynKindSourceNATRule},
	{[]string{"show", "security", "nat", "source", "deterministic-nat", "internal-host", "<address>", "pool"}, dynKindSourceNATPool},
	{[]string{"show", "security", "nat", "source", "deterministic-nat", "nat-ip", "<address>", "nat-port", "<port>", "pool"}, dynKindSourceNATPool},
	{[]string{"show", "security", "nat", "destination", "pool"}, dynKindDestNATPool},
	{[]string{"show", "security", "nat", "destination", "rule"}, dynKindDestNATRule},
	{[]string{"show", "security", "log", "zone"}, dynKindZone},
	{[]string{"show", "security", "match-policies", "from-zone"}, dynKindZone},
	{[]string{"show", "security", "match-policies", "to-zone"}, dynKindZone},
	{[]string{"show", "security", "match-policies", "ingress-interface"}, dynKindInterface},
	// show interfaces
	{[]string{"show", "interfaces"}, dynKindInterface},
	{[]string{"show", "interfaces", "queue"}, dynKindInterface},
	// show lacp (#20932)
	{[]string{"show", "lacp", "interfaces"}, dynKindInterface},
	{[]string{"show", "lacp", "statistics"}, dynKindInterface},
	// show bridge / ethernet-switching / evpn
	{[]string{"show", "bridge", "domain"}, dynKindBridgeDomain},
	{[]string{"show", "bridge", "mac-table"}, dynKindBridgeDomain},
	{[]string{"show", "ethernet-switching", "table", "bridge-domain"}, dynKindBridgeDomain},
	{[]string{"show", "evpn", "database", "bridge-domain"}, dynKindBridgeDomain},
	// monitor
	{[]string{"monitor", "traffic", "interface"}, dynKindInterface},
	{[]string{"monitor", "interface"}, dynKindInterface},
	{[]string{"monitor", "security", "flow", "filter", "interface"}, dynKindInterface},
	{[]string{"monitor", "security", "packet-drop", "from-zone"}, dynKindZone},
	{[]string{"monitor", "security", "packet-drop", "interface"}, dynKindInterface},
	// clear
	{[]string{"clear", "bridge", "mac-table"}, dynKindBridgeDomain},
	{[]string{"clear", "ethernet-switching", "table"}, dynKindBridgeDomain},
	{[]string{"clear", "security", "flow", "session", "zone"}, dynKindZone},
	{[]string{"clear", "security", "flow", "session", "interface"}, dynKindInterface},
	{[]string{"clear", "security", "flow", "session", "source-nat-pool"}, dynKindSourceNATPool},
	{[]string{"clear", "dhcp", "client-identifier", "interface"}, dynKindInterfaceUnit},
	// request
	{[]string{"request", "chassis", "cluster", "failover", "data", "node"}, dynKindStatic},
	{[]string{"request", "chassis", "cluster", "failover", "redundancy-group"}, dynKindRedundancyGroup},
	{[]string{"request", "chassis", "cluster", "failover", "redundancy-group", "node"}, dynKindStatic},
	{[]string{"request", "chassis", "cluster", "failover", "force-primary", "redundancy-group"}, dynKindRedundancyGroup},
	{[]string{"request", "chassis", "cluster", "failover", "reset", "redundancy-group"}, dynKindRedundancyGroup},
	{[]string{"request", "chassis", "cluster", "data-plane", "userspace", "queue"}, dynKindStatic},
	{[]string{"request", "chassis", "cluster", "data-plane", "userspace", "binding", "slot"}, dynKindStatic},
	{[]string{"request", "chassis", "cluster", "data-plane", "userspace", "inject-packet", "slot"}, dynKindStatic},
	{[]string{"request", "dhcp", "renew"}, dynKindInterfaceUnit},
	// test
	{[]string{"test", "policy", "from-zone"}, dynKindZone},
	{[]string{"test", "policy", "to-zone"}, dynKindZone},
	{[]string{"test", "policy", "ingress-interface"}, dynKindInterface},
	{[]string{"test", "routing", "instance"}, dynKindRoutingInstance},
	{[]string{"test", "security-zone", "interface"}, dynKindInterface},
	// ping / traceroute
	{[]string{"ping", "routing-instance"}, dynKindRoutingInstance},
	{[]string{"traceroute", "routing-instance"}, dynKindRoutingInstance},
}

// dynamicNodeRegistry resolves OperationalTree *Node pointers to their
// dynamicCandidateKind in O(1), independent of option ordering under Options
// nodes.
var dynamicNodeRegistry = buildDynamicNodeRegistry(OperationalTree)

// buildDynamicNodeRegistry walks tree along every spec in dynamicNodePathSpecs
// and records each dynamic node's classification.
func buildDynamicNodeRegistry(tree map[string]*Node) map[*Node]dynamicCandidateKind {
	reg := make(map[*Node]dynamicCandidateKind, len(dynamicNodePathSpecs))
	for _, spec := range dynamicNodePathSpecs {
		if n := lookupNodeByPath(tree, spec.path); n != nil {
			reg[n] = spec.kind
		}
	}
	return reg
}

// lookupNodeByPath returns the exact Node at path in tree, or nil if absent.
func lookupNodeByPath(tree map[string]*Node, path []string) *Node {
	cur := tree
	var node *Node
	for _, key := range path {
		if cur == nil {
			return nil
		}
		node = cur[key]
		if node == nil {
			return nil
		}
		cur = node.Children
	}
	return node
}

// CompleteFromTreeWithDescAuth walks tree identically to
// CompleteFromTreeWithDesc while pricing every dynamic candidate against both
// confRules (the candidate's canonical owning config path(s) when
// confRestricted is true) and opRules (the canonical operational command with
// candidate appended when opRestricted is true) (#19371). Static keywords and
// typed-leaf placeholders are preserved unchanged.
type completionAuthzCache struct {
	sourceNATBuilt  bool
	sourceNATOwners map[string][]string
	sourceNATVisits int
	destNATBuilt    bool
	destNATOwners   map[string][]string
	destNATVisits   int
}

func (c *completionAuthzCache) sourceNATRuleConfigPaths(cfg *config.Config, candidate string) []string {
	if cfg == nil {
		return nil
	}
	if !c.sourceNATBuilt {
		c.sourceNATBuilt = true
		c.sourceNATOwners = make(map[string][]string)
		for _, rs := range cfg.Security.NAT.Source {
			if rs == nil {
				continue
			}
			seenInRS := make(map[string]struct{}, len(rs.Rules))
			for _, rule := range rs.Rules {
				c.sourceNATVisits++
				if rule == nil {
					continue
				}
				if _, dup := seenInRS[rule.Name]; dup {
					continue
				}
				seenInRS[rule.Name] = struct{}{}
				c.sourceNATOwners[rule.Name] = append(
					c.sourceNATOwners[rule.Name],
					"security nat source rule-set "+rs.Name+" rule "+rule.Name,
				)
			}
		}
	}
	return c.sourceNATOwners[candidate]
}

func (c *completionAuthzCache) destNATRuleConfigPaths(cfg *config.Config, candidate string) []string {
	if cfg == nil || cfg.Security.NAT.Destination == nil {
		return nil
	}
	if !c.destNATBuilt {
		c.destNATBuilt = true
		c.destNATOwners = make(map[string][]string)
		for _, rs := range cfg.Security.NAT.Destination.RuleSets {
			if rs == nil {
				continue
			}
			seenInRS := make(map[string]struct{}, len(rs.Rules))
			for _, rule := range rs.Rules {
				c.destNATVisits++
				if rule == nil {
					continue
				}
				if _, dup := seenInRS[rule.Name]; dup {
					continue
				}
				seenInRS[rule.Name] = struct{}{}
				c.destNATOwners[rule.Name] = append(
					c.destNATOwners[rule.Name],
					"security nat destination rule-set "+rs.Name+" rule "+rule.Name,
				)
			}
		}
	}
	return c.destNATOwners[candidate]
}

func completeFromTreeWithDescAuthCached(
	tree map[string]*Node,
	words []string,
	partial string,
	cfg *config.Config,
	confRules config.CompiledLoginRegexes,
	confRestricted bool,
	opRules config.CompiledLoginRegexes,
	opRestricted bool,
	cache *completionAuthzCache,
) []Candidate {
	if !confRestricted && !opRestricted {
		return CompleteFromTreeWithDesc(tree, words, partial, cfg)
	}
	filter := func(node *Node, canonWords []string, candidate string) bool {
		return operationalDynamicCandidateAllowedCached(
			node, canonWords, candidate, cfg,
			confRules, confRestricted,
			opRules, opRestricted,
			cache,
		)
	}
	cands, _ := completeFromTreeWithDesc(tree, words, partial, cfg, false, false, false, filter)
	return cands
}

func CompleteFromTreeWithDescAuth(
	tree map[string]*Node,
	words []string,
	partial string,
	cfg *config.Config,
	confRules config.CompiledLoginRegexes,
	confRestricted bool,
	opRules config.CompiledLoginRegexes,
	opRestricted bool,
) []Candidate {
	var cache completionAuthzCache
	return completeFromTreeWithDescAuthCached(
		tree, words, partial, cfg,
		confRules, confRestricted,
		opRules, opRestricted,
		&cache,
	)
}

// operationalDynamicCandidateAllowed adjudicates one dynamic completion
// candidate emitted by node at canonWords against opRules and confRules.
func operationalDynamicCandidateAllowed(
	node *Node,
	canonWords []string,
	candidate string,
	cfg *config.Config,
	confRules config.CompiledLoginRegexes,
	confRestricted bool,
	opRules config.CompiledLoginRegexes,
	opRestricted bool,
) bool {
	return operationalDynamicCandidateAllowedCached(
		node, canonWords, candidate, cfg,
		confRules, confRestricted,
		opRules, opRestricted,
		nil,
	)
}

func operationalDynamicCandidateAllowedCached(
	node *Node,
	canonWords []string,
	candidate string,
	cfg *config.Config,
	confRules config.CompiledLoginRegexes,
	confRestricted bool,
	opRules config.CompiledLoginRegexes,
	opRestricted bool,
	cache *completionAuthzCache,
) bool {
	if opRestricted {
		fullCmd := strings.Join(append(append([]string(nil), canonWords...), candidate), " ")
		if !opRules.Evaluate(fullCmd).Allowed {
			return false
		}
	}
	if !confRestricted {
		return true
	}
	kind := dynamicNodeRegistry[node]
	if kind == dynKindUnknown {
		return false
	}
	if kind == dynKindStatic {
		return true
	}
	owningPaths, root, isBuiltin, ok := dynamicCandidateConfigPathsCached(cfg, kind, canonWords, candidate, cache)
	if !ok {
		return false
	}
	if !isBuiltin {
		if len(owningPaths) == 0 {
			return false
		}
		for _, p := range owningPaths {
			if !config.ConfigPathAllowed(confRules, p, root) {
				return false
			}
		}
	}
	return operationalDynamicContextAllowed(confRules, kind, canonWords, candidate)
}

// OperationalConfigPaths maps an operational command prefix to the config
// subtree(s) its cmdtree DynamicFns enumerate, in *-configuration spelling
// (#14708, #19371). Shared by pkg/grpcapi and pkg/cli so the two completion
// gates cannot drift.
func OperationalConfigPaths(words []string) []string {
	if len(words) >= 2 && words[0] == "test" && words[1] == "policy" {
		return []string{"security zones", "security policies"}
	}
	if len(words) >= 3 && words[0] == "show" && words[1] == "security" && words[2] == "match-policies" {
		return []string{"security zones", "security policies"}
	}
	if len(words) >= 2 && words[0] == "test" && words[1] == "security-zone" {
		return []string{"interfaces"}
	}
	return nil
}

// isPolicyLookupCommand reports whether canonWords invokes a security policy
// lookup command (`show security policies ...`, `show security match-policies
// ...`, or `test policy ...`).
func isPolicyLookupCommand(canonWords []string) bool {
	if len(canonWords) >= 2 && canonWords[0] == "test" && canonWords[1] == "policy" {
		return true
	}
	if len(canonWords) >= 3 && canonWords[0] == "show" && canonWords[1] == "security" &&
		(canonWords[2] == "policies" || canonWords[2] == "match-policies") {
		return true
	}
	return false
}

// operationalDynamicContextAllowed enforces additional context config paths
// for operational policy-lookup commands (`show security policies ...`,
// `show security match-policies ...`, `test policy ...`) so a class denied
// security policies (or one zone-pair policy branch, regardless of Options
// ordering or repeated selectors) cannot enumerate candidates at that policy
// selector even when the candidate's own hierarchy (e.g. zones or interfaces)
// is allowed (#19371).
func operationalDynamicContextAllowed(
	confRules config.CompiledLoginRegexes,
	kind dynamicCandidateKind,
	canonWords []string,
	candidate string,
) bool {
	if !isPolicyLookupCommand(canonWords) || kind == dynKindPolicy || len(canonWords) == 0 {
		return true
	}
	prior := canonWords[:len(canonWords)-1]
	fromZones := extractAllWordArgs(prior, "from-zone")
	toZones := extractAllWordArgs(prior, "to-zone")
	last := canonWords[len(canonWords)-1]

	switch last {
	case "from-zone":
		if !config.ConfigPathAllowed(confRules, "security policies from-zone "+candidate, "security policies") {
			return false
		}
		for _, tz := range toZones {
			if !config.ConfigPathAllowed(confRules, "security policies from-zone "+candidate+" to-zone "+tz, "security policies") {
				return false
			}
		}
		for _, fz := range fromZones {
			if !config.ConfigPathAllowed(confRules, "security policies from-zone "+fz, "security policies") {
				return false
			}
			for _, tz := range toZones {
				if !config.ConfigPathAllowed(confRules, "security policies from-zone "+fz+" to-zone "+tz, "security policies") {
					return false
				}
			}
		}
		return true
	case "to-zone":
		if len(fromZones) == 0 {
			return config.ConfigPathAllowed(confRules, "security policies", "security policies")
		}
		for _, fz := range fromZones {
			if !config.ConfigPathAllowed(confRules, "security policies from-zone "+fz+" to-zone "+candidate, "security policies") {
				return false
			}
			for _, tz := range toZones {
				if !config.ConfigPathAllowed(confRules, "security policies from-zone "+fz+" to-zone "+tz, "security policies") {
					return false
				}
			}
		}
		return true
	default:
		if !config.ConfigPathAllowed(confRules, "security policies", "security policies") {
			return false
		}
		for _, fz := range fromZones {
			if !config.ConfigPathAllowed(confRules, "security policies from-zone "+fz, "security policies") {
				return false
			}
			for _, tz := range toZones {
				if !config.ConfigPathAllowed(confRules, "security policies from-zone "+fz+" to-zone "+tz, "security policies") {
					return false
				}
			}
		}
		return true
	}
}

// extractLastWordArg returns the last token immediately following key in
// words, or "" (matching tree.go's last-wins ContextDynamicFn and
// ParseSelectorArgs semantics).
func extractLastWordArg(words []string, key string) string {
	var val string
	for i := 0; i+1 < len(words); i++ {
		if words[i] == key {
			val = words[i+1]
		}
	}
	return val
}

// extractAllWordArgs returns every token immediately following key in words,
// in order, so repeated option keys are all adjudicated fail-closed.
func extractAllWordArgs(words []string, key string) []string {
	var vals []string
	for i := 0; i+1 < len(words); i++ {
		if words[i] == key {
			vals = append(vals, words[i+1])
		}
	}
	return vals
}

// interfaceUnitConfigPaths derives the canonical `interfaces <base> unit <n>`
// owning config path for a `<ifName>.<unit>` completion candidate (such as
// DHCP renew / client-identifier candidates) by splitting on the last `.` and
// canonicalizing the unit token, independent of whether a separate dotted
// interface stanza exists (#19371). Fails closed when candidate carries no
// valid `.unit` suffix.
func interfaceUnitConfigPaths(candidate string) ([]string, bool) {
	idx := strings.LastIndex(candidate, ".")
	if idx <= 0 || idx+1 >= len(candidate) {
		return nil, false
	}
	base := candidate[:idx]
	_, canonUnit, err := config.CanonicalLogicalUnit(candidate[idx+1:])
	if err != nil {
		return nil, false
	}
	return []string{"interfaces " + base + " unit " + canonUnit}, true
}

// builtinRouteTables is the single source of truth for non-configured built-in
// routing table completions shared between `show route table` emission
// (tree.go) and per-candidate authorization (dynKindRouteTable) (#20375).
var builtinRouteTables = []string{"inet.0", "inet6.0", "mpls.0"}

func isBuiltinRouteTable(candidate string) bool {
	for _, tbl := range builtinRouteTables {
		if candidate == tbl {
			return true
		}
	}
	return false
}

// dynamicCandidateConfigPaths resolves one dynamic candidate to its canonical
// owning configuration path(s), bare subtree root, and whether it is a
// non-configured built-in literal (such as inet.0/inet6.0/mpls.0).
func dynamicCandidateConfigPaths(
	cfg *config.Config,
	kind dynamicCandidateKind,
	canonWords []string,
	candidate string,
) (owningPaths []string, root string, isBuiltin bool, ok bool) {
	return dynamicCandidateConfigPathsCached(cfg, kind, canonWords, candidate, nil)
}

func dynamicCandidateConfigPathsCached(
	cfg *config.Config,
	kind dynamicCandidateKind,
	canonWords []string,
	candidate string,
	cache *completionAuthzCache,
) (owningPaths []string, root string, isBuiltin bool, ok bool) {
	switch kind {
	case dynKindZone:
		return []string{config.ZoneConfigPath(cfg, candidate)}, "security zones", false, true
	case dynKindInterface:
		return config.InterfaceConfigPaths(cfg, candidate), "interfaces", false, true
	case dynKindInterfaceUnit:
		paths, valid := interfaceUnitConfigPaths(candidate)
		if !valid {
			return nil, "", false, false
		}
		return paths, "interfaces", false, true
	case dynKindPolicy:
		fromZone := extractLastWordArg(canonWords, "from-zone")
		toZone := extractLastWordArg(canonWords, "to-zone")
		if fromZone == "" || toZone == "" {
			return nil, "", false, false
		}
		return []string{"security policies from-zone " + fromZone + " to-zone " + toZone + " policy " + candidate}, "security policies", false, true
	case dynKindScreenProfile:
		return []string{"security screen ids-option " + candidate}, "security screen", false, true
	case dynKindSourceNATPool:
		return []string{"security nat source pool " + candidate}, "security nat", false, true
	case dynKindDestNATPool:
		return []string{"security nat destination pool " + candidate}, "security nat", false, true
	case dynKindSourceNATRule:
		if cache != nil {
			return cache.sourceNATRuleConfigPaths(cfg, candidate), "security nat", false, true
		}
		return sourceNATRuleConfigPaths(cfg, candidate), "security nat", false, true
	case dynKindDestNATRule:
		if cache != nil {
			return cache.destNATRuleConfigPaths(cfg, candidate), "security nat", false, true
		}
		return destNATRuleConfigPaths(cfg, candidate), "security nat", false, true
	case dynKindFirewallFilter:
		return firewallFilterConfigPaths(cfg, candidate), "firewall", false, true
	case dynKindRoutingInstance:
		return []string{"routing-instances " + candidate}, "routing-instances", false, true
	case dynKindRouteTable:
		if isBuiltinRouteTable(candidate) {
			return nil, "", true, true
		}
		if ri, found := strings.CutSuffix(candidate, ".inet.0"); found && ri != "" {
			return []string{"routing-instances " + ri}, "routing-instances", false, true
		}
		if ri, found := strings.CutSuffix(candidate, ".inet6.0"); found && ri != "" {
			return []string{"routing-instances " + ri}, "routing-instances", false, true
		}
		return nil, "", false, false
	case dynKindCoSClassifier:
		return cosClassifierConfigPaths(cfg, candidate), "class-of-service", false, true
	case dynKindCoSSchedulerMap:
		return []string{"class-of-service scheduler-maps " + candidate}, "class-of-service", false, true
	case dynKindCoSRewriteRule:
		return cosRewriteRuleConfigPaths(cfg, candidate), "class-of-service", false, true
	case dynKindRedundancyGroup:
		return []string{"chassis cluster redundancy-group " + candidate}, "chassis cluster", false, true
	case dynKindForwardingGroup:
		return []string{"forwarding-options forwarding-group " + candidate}, "forwarding-options", false, true
	case dynKindForwardingPolicy:
		return []string{"forwarding-options forwarding-policy " + candidate}, "forwarding-options", false, true
	case dynKindBridgeDomain:
		return []string{"bridge-domains " + candidate}, "bridge-domains", false, true
	default:
		return nil, "", false, false
	}
}

// sourceNATRuleConfigPaths returns every owning config path for a source NAT
// rule named candidate in cfg.
func sourceNATRuleConfigPaths(cfg *config.Config, candidate string) []string {
	if cfg == nil {
		return nil
	}
	var paths []string
	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		for _, rule := range rs.Rules {
			if rule != nil && rule.Name == candidate {
				paths = append(paths, "security nat source rule-set "+rs.Name+" rule "+candidate)
				break
			}
		}
	}
	return paths
}

// destNATRuleConfigPaths returns every owning config path for a destination
// NAT rule named candidate in cfg.
func destNATRuleConfigPaths(cfg *config.Config, candidate string) []string {
	if cfg == nil || cfg.Security.NAT.Destination == nil {
		return nil
	}
	var paths []string
	for _, rs := range cfg.Security.NAT.Destination.RuleSets {
		if rs == nil {
			continue
		}
		for _, rule := range rs.Rules {
			if rule != nil && rule.Name == candidate {
				paths = append(paths, "security nat destination rule-set "+rs.Name+" rule "+candidate)
				break
			}
		}
	}
	return paths
}

// firewallFilterConfigPaths returns every owning config path for a firewall
// filter named candidate in cfg.
func firewallFilterConfigPaths(cfg *config.Config, candidate string) []string {
	if cfg == nil {
		return nil
	}
	var paths []string
	seen := make(map[string]struct{}, 2)
	add := func(p string) {
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			paths = append(paths, p)
		}
	}
	if f := cfg.Firewall.FiltersInet[candidate]; f != nil {
		if f.OriginFamily != "" {
			add("firewall family " + f.OriginFamily + " filter " + candidate)
		} else {
			add("firewall family inet filter " + candidate)
		}
	}
	if f := cfg.Firewall.FiltersInet6[candidate]; f != nil {
		if f.OriginFamily != "" {
			add("firewall family " + f.OriginFamily + " filter " + candidate)
		} else {
			add("firewall family inet6 filter " + candidate)
		}
	}
	if f := cfg.Firewall.FiltersBridge[candidate]; f != nil {
		if f.OriginFamily != "" {
			add("firewall family " + f.OriginFamily + " filter " + candidate)
		} else {
			add("firewall family bridge filter " + candidate)
		}
	}
	return paths
}

// cosClassifierConfigPaths returns every owning config path for a CoS
// classifier named candidate in cfg.
func cosClassifierConfigPaths(cfg *config.Config, candidate string) []string {
	if cfg == nil || cfg.ClassOfService == nil {
		return nil
	}
	var paths []string
	if _, ok := cfg.ClassOfService.DSCPClassifiers[candidate]; ok {
		paths = append(paths, "class-of-service classifiers dscp "+candidate)
	}
	if _, ok := cfg.ClassOfService.IEEE8021Classifiers[candidate]; ok {
		paths = append(paths, "class-of-service classifiers ieee-802.1 "+candidate)
	}
	for _, name := range cfg.ClassOfService.INetPrecedenceClassifiers {
		if name == candidate {
			paths = append(paths, "class-of-service classifiers inet-precedence "+candidate)
			break
		}
	}
	return paths
}

// cosRewriteRuleConfigPaths returns every owning config path for a CoS
// rewrite-rule named candidate in cfg.
func cosRewriteRuleConfigPaths(cfg *config.Config, candidate string) []string {
	if cfg == nil || cfg.ClassOfService == nil {
		return nil
	}
	cos := cfg.ClassOfService
	var paths []string
	if _, ok := cos.DSCPRewriteRules[candidate]; ok {
		paths = append(paths, "class-of-service rewrite-rules dscp "+candidate)
	}
	if _, ok := cos.IEEE8021RewriteRules[candidate]; ok {
		paths = append(paths, "class-of-service rewrite-rules ieee-802.1 "+candidate)
	}
	for _, name := range cos.INetPrecedenceRewriteRules {
		if name == candidate {
			paths = append(paths, "class-of-service rewrite-rules inet-precedence "+candidate)
			break
		}
	}
	for _, name := range cos.EXPRewriteRules {
		if name == candidate {
			paths = append(paths, "class-of-service rewrite-rules exp "+candidate)
			break
		}
	}
	return paths
}
