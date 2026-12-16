// redistribute.go converts a Junos routing export value into FRR
// `redistribute` commands, skipping-and-warning on anything that cannot
// resolve to a source protocol so one bad line never poisons the whole
// managed frr-reload (#1880/#2223).
//
// Split out of policy_render.go (#6424); #12065 derives filtered route-maps per
// source protocol and avoids daemon-unsupported `match source-protocol` clauses.
//
// Symbols:
//   - knownRedistProtocols
//   - resolveRedistribute
//   - bgpExportPolicies14586, bgpPolicyRedistEntries14586
package frr

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// knownRedistProtocols are the FRR redistribute protocol keywords.
// ospf6 / ripng are the FRR keywords for OSPFv3 / RIPng redistribution;
// without them a bare `export ospf6` / `export ripng` falls through to the
// skip-and-warn path and IPv6 IGP redistribution cannot be expressed (#2943).
// #7121: the domain moved to config.FRRRoutingProtocolKeyword so the COMMIT
// gate can consult it. It lived here, where a commit-time validator could not
// reach it (pkg/frr imports pkg/config, not the reverse), which is why an
// unknown `from protocol` token committed clean and degraded the reload.
func knownRedistProtocol(name string) bool {
	return config.RoutingProtocolResolvable(name)
}

// resolveRedistribute converts a Junos export value into FRR redistribute commands.
// A known protocol emits a bare `redistribute <proto>` line.
// If it matches a policy-statement, it emits one `redistribute <proto>
// route-map <policy>-<proto>-xpf-redist` line per source protocol. Each
// referenced map contains only terms applicable to that source.
//
// Invariant: this never emits a syntactically-invalid `redistribute
// <name>` line. FRR's `redistribute` requires a source protocol token
// (connected/static/ospf/bgp/rip/isis/kernel); a bare policy-statement or
// typo name is rejected by FRR's parser. Because the line lands in the
// xpf-managed section, ONE rejected line fails the WHOLE reload, not just
// this stanza. frr-reload.py exits non-zero, and the additive `vtysh -f`
// fallback in reloadLocked applies every other line but also exits non-zero
// on that one: FRR stable/10.6 vtysh_config_from_file keeps going past a
// rejected line and returns its error. So the reload fails, and every retry
// re-reads the same file and fails the same way. What is lost is REMOVAL, not
// addition: a later commit that deletes a route, neighbour or policy leaves it
// live in FRR for as long as the bad line is rendered (#1880/#2223, #9510). So
// when an export cannot be resolved to a source protocol we SKIP it and warn
// rather than poison the managed reload.
//
// Cases after the no-from expansion (#14380) and the reject-only
// gate (#14698):
//
//   - A policy-statement whose explicit `from protocol` sources are
//     all self or off-family at this node, or a policy-statement
//     with no terms at all, still skips and warns: there is no
//     per-source route-map to attach at this node.
//     A term with NO `from protocol` that can accept is NOT in this
//     class — it applies to every source (redistPolicyForProtocol)
//     and enumerates the whole node-fitting keyword domain.
//     Per-source maps are defined union-wide only for the node an
//     export actually references.
//   - #14698: a source named ONLY by reject terms (explicit or
//     no-from) enrols nothing. `from protocol` in a reject term is a
//     Junos filter condition, never a redistribution request; the
//     reject term still rides in any enrolled source's filtered map.
//   - The export is neither a known protocol token nor a defined
//     policy-statement (a name that slipped past validation on a tolerant
//     load / peer-sync path, opts.lenientRoutingExportRef in pkg/config).
//     The strict validator REJECTS this case at commit; only the lenient
//     load/peer-sync path can reach the renderer with such a name.
//
// A source protocol can also be valid in general and still be rejected where
// the line lands. FRR's redistribute grammar is per address family, so
// `redistribute ospf6` under `router ospf` is rejected exactly like a typo
// (#9510). redistSourceFitsNode filters that on BOTH paths, at the use site,
// rather than rejecting the policy at commit: a policy-statement is reusable,
// and `from protocol ospf6` is valid under `router ospf6`.
// redistEntry is one source a `redistribute` export resolves to under an
// enclosing router: the FRR source protocol, and the route-map to attach
// ("" for a bare protocol token).
//
// #15158: clusterMode records that the enclosing section renders the
// tagged cluster Null0 defaults. A bare static entry (routeMap == "")
// would redistribute them unfiltered, so format paths rewrite it to
// clusterNull0DenyRouteMap15158; filtered entries already name a generated
// map that carries the tag deny itself. Non-static entries ignore it.
type redistEntry struct {
	proto       string
	routeMap    string
	clusterMode bool
	// #16864: isis marks an entry whose routeMap is an IS-IS-AF
	// variant base (still suffixed per line AF by isisRedistributeLines).
	isis bool
}

func normalizedRedistProtocol(proto string) string {
	return config.CanonicalSourceProtocol(proto)
}

func redistProtocolRouteMapName(policy, proto string) string {
	return policy + "-" + normalizedRedistProtocol(proto) + config.ReservedRedistSuffix
}

// #15156 (B07-01): composed per-source redistribute maps.
//
// FRR keeps ONE route-map per (router, AF, source): successive
// `redistribute <proto> route-map X` lines replace, they do not chain.
// An IGP `export [ P1 P2 ]` chain — and the #14586 BGP origination union
// across neighbours — therefore must emit exactly one line per source,
// naming a composed map that evaluates the chain's per-source terms in
// chain order. Name: join(policies,"-") + ReservedChainSuffix +
// "-<proto>" + ReservedRedistSuffix, e.g.
// `NO-RFC1918-STATICS-xpf-chain-static-xpf-redist`.
// Collision with an operator policy or another generated map is refused
// fail-closed (redistChainMapCollision15156), mirroring #5277/#12065.
func redistChainRouteMapName15156(chain []string, proto string) string {
	return composedChainName(chain) + "-" + normalizedRedistProtocol(proto) + config.ReservedRedistSuffix
}

// redistChainDefined16868 returns the distinct defined policy names in
// chain order (bare tokens and empty entries dropped).
func redistChainDefined16868(chain []string, po *config.PolicyOptionsConfig) []string {
	seen := make(map[string]bool)
	var out []string
	for _, name := range chain {
		if name == "" || seen[name] || !isDefinedPolicyStatement(name, po) {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// redistChainHasBare15156 reports whether proto appears in chain only
// via a bare protocol token.
func redistChainHasBare15156(chain []string, po *config.PolicyOptionsConfig, proto string) bool {
	for _, name := range chain {
		if name == "" || isDefinedPolicyStatement(name, po) {
			continue
		}
		if kw, isProto := config.FRRRoutingProtocolKeyword(name); isProto && normalizedRedistProtocol(kw) == proto {
			return true
		}
	}
	return false
}

// redistChainEnrols15156 reports whether ps enrols proto under
// #14698 at (self, node): proto is in the policy's node-filtered
// per-source protocol set (redistProtocolsForNode applies the same
// accept-only, known-token, self/family and permit-dominated gates
// as the entry renderer, without rendering entries).
func redistChainEnrols15156(ps *config.PolicyStatement, self, node, proto string) bool {
	for _, p := range redistProtocolsForNode(ps, self, node) {
		if p == proto {
			return true
		}
	}
	return false
}

// redistChainMemberTerminal16868 reports whether ps, evaluated for
// proto, terminates the chain at its policy default: an authored
// accept/reject default with no bare `then next policy` term in the
// per-source filtered view. Mirrors the termination rule in
// renderRedistComposedMapVariant16864 / #5277.
func redistChainMemberTerminal16868(ps *config.PolicyStatement, proto string) bool {
	if ps == nil || (ps.DefaultAction != "accept" && ps.DefaultAction != "reject") {
		return false
	}
	return !policyHasNextPolicyTerm(redistPolicyForProtocol(ps, proto))
}

// redistChainEffective16868 returns the members named for proto
// when the chain composes: the prefix through the first
// terminal-default member, extended through the first enrolling
// member after it when the terminal member is the ONLY member in
// that prefix (so the prefix is exactly the guard) — then the
// enrollee keeps the attachment composed instead of collapsing to
// the guard's per-source map (the k3 shape: a connected source
// guarded only by a default reject). When the prefix already
// contains an enrolling member beside the terminal (e.g. a
// protocol-less default-accept policy that enrols every source),
// the prefix stands and later members stay excluded, mirroring
// Junos termination. enrolled reports per-member #14698 enrolment.
func redistChainEffective16868(chain []string, po *config.PolicyOptionsConfig, proto string, enrolled func(string) bool) []string {
	termIdx := -1
	for i, name := range chain {
		if redistChainMemberTerminal16868(po.PolicyStatements[name], proto) {
			termIdx = i
			break
		}
	}
	if termIdx != 0 {
		if termIdx < 0 {
			return append([]string(nil), chain...)
		}
		return append([]string(nil), chain[:termIdx+1]...)
	}
	for i := 1; i < len(chain); i++ {
		if enrolled(chain[i]) {
			return append([]string(nil), chain[:i+1]...)
		}
	}
	return append([]string(nil), chain[:1]...)
}

// redistChainForSource15156 resolves a proto across an ordered policy
// chain. #16868: whenever any member enrols the source, the composed
// chain is the whole defined chain (truncated at a terminal default,
// see redistChainEffective16868) — a reject-only guard, a protocol-less
// reject guard, or a policy whose only terminal for the source is its
// policy-level reject enrols nothing under #14698 yet must still run
// first in the composed map. It returns that effective chain, whether
// the source also appears via a bare protocol token, and whether any
// member enrols it.
func (m *Manager) redistChainForSource15156(chain []string, po *config.PolicyOptionsConfig, self, node, proto string) (policies []string, bare bool, ok bool) {
	bare = redistChainHasBare15156(chain, po, proto)
	defined := redistChainDefined16868(chain, po)
	enrolled := func(name string) bool {
		return redistChainEnrols15156(po.PolicyStatements[name], self, node, proto)
	}
	any := false
	for _, name := range defined {
		if enrolled(name) {
			any = true
			break
		}
	}
	if len(defined) == 0 || !any {
		return nil, bare, bare
	}
	return redistChainEffective16868(defined, po, proto, enrolled), bare, true
}

// redistChainEntries15156 composes one entry per source across a chain:
// bare-token sources stay bare, a source enrolled by exactly one
// defined member (in a single-member chain) keeps its per-source map,
// and a source enrolled in a multi-member chain names the composed
// map over the whole effective chain (#16868).
func (m *Manager) redistChainEntries15156(chain []string, po *config.PolicyOptionsConfig, self, node string) []redistEntry {
	protoSet := make(map[string]bool)
	var protos []string
	add := func(p string) {
		if !protoSet[p] {
			protoSet[p] = true
			protos = append(protos, p)
		}
	}
	for _, name := range chain {
		if name == "" {
			continue
		}
		if !isDefinedPolicyStatement(name, po) {
			for _, e := range m.redistributeEntriesAt(name, po, self, node) {
				add(e.proto)
			}
			continue
		}
		for _, e := range m.redistributeEntriesAt(name, po, self, node) {
			add(e.proto)
		}
	}
	sort.Strings(protos)
	var out []redistEntry
	for _, proto := range protos {
		policies, bare, _ := m.redistChainForSource15156(chain, po, self, node, proto)
		switch {
		case len(policies) >= 2:
			out = append(out, redistEntry{proto: proto, routeMap: redistChainRouteMapName15156(policies, proto)})
		case len(policies) == 1:
			out = append(out, redistEntry{proto: proto, routeMap: redistProtocolRouteMapName(policies[0], proto)})
		case bare:
			out = append(out, redistEntry{proto: proto})
		}
	}
	if ctx, ok := redistVariantForNode16864(self, node); ok {
		for i := range out {
			if out[i].routeMap == "" {
				continue
			}
			if ctx.isis {
				out[i].isis = true
				continue
			}
			out[i].routeMap += "-" + ctx.variant
		}
	}
	return out
}

// redistChainNameKey15156 identifies a distinct (chain, source) composed
// map; chains are stored sorted by rendered name at call sites.
func redistChainKey15156(chain []string, proto string) string {
	return strings.Join(chain, "\x00") + "\x01" + proto
}

type ripGroupPool17688 struct {
	entries []redistEntry
	ors     map[string]redistComposedReq15156
}

// ripIndependentRedistributionChains17688 separates the global chain
// from the group chains. Compiled configs retain GlobalRedistribute;
// the multiset fallback supports older in-memory configs that only
// carry the legacy flattened union.
func ripIndependentRedistributionChains17688(rip *config.RIPConfig) [][]string {
	if rip == nil {
		return nil
	}
	var chains [][]string
	seen := make(map[string]bool)
	add := func(chain []string) {
		if len(chain) == 0 {
			return
		}
		key := strings.Join(chain, "\x00")
		if !seen[key] {
			seen[key] = true
			chains = append(chains, append([]string(nil), chain...))
		}
	}
	for _, group := range rip.Groups {
		if group != nil {
			add(group.Export)
		}
	}
	global := rip.GlobalRedistribute
	if global == nil {
		global = append([]string(nil), rip.Redistribute...)
		groupCounts := make(map[string]int)
		for _, group := range rip.Groups {
			if group == nil {
				continue
			}
			for _, name := range group.Export {
				groupCounts[name]++
			}
		}
		remaining := global[:0]
		for _, name := range global {
			if groupCounts[name] > 0 {
				groupCounts[name]--
				continue
			}
			remaining = append(remaining, name)
		}
		global = remaining
	}
	add(global)
	return chains
}

func ripGroupORRouteMapName17688(chains [][]string, proto string) string {
	structural := redistOrStructuralName16868(chains)
	sum := sha256.Sum256([]byte(structural))
	var digest [16]byte
	hex.Encode(digest[:], sum[:8])
	return config.ReservedOrPrefix16868 + "rip-" + string(digest[:]) +
		config.ReservedOrMarker16868 + ReservedChainSuffix + "-" +
		normalizedRedistProtocol(proto) + config.ReservedRedistSuffix + "-rip"
}

func (m *Manager) ripGroupPool17688(rip *config.RIPConfig, po *config.PolicyOptionsConfig, metrics *qnhMetricScope11447) ripGroupPool17688 {
	type sourceProgram struct {
		bare   bool
		chains [][]string
		seen   map[string]bool
		entry  redistEntry
	}
	byProto := make(map[string]*sourceProgram)
	for _, chain := range ripIndependentRedistributionChains17688(rip) {
		for _, entry := range m.redistChainEntries15156(chain, po, "rip", "rip") {
			program := byProto[entry.proto]
			if program == nil {
				program = &sourceProgram{seen: make(map[string]bool)}
				byProto[entry.proto] = program
			}
			if entry.routeMap == "" {
				program.bare = true
				continue
			}
			policies, _, ok := m.redistChainForSource15156(chain, po, "rip", "rip", entry.proto)
			if !ok || len(policies) == 0 {
				continue
			}
			key := strings.Join(policies, "\x00")
			if program.seen[key] {
				continue
			}
			program.seen[key] = true
			program.chains = append(program.chains, append([]string(nil), policies...))
			if len(program.chains) == 1 {
				program.entry = entry
				single := []redistEntry{program.entry}
				m.applyQNHChain15156(policies, metrics, single)
				program.entry = single[0]
			}
		}
	}
	protos := make([]string, 0, len(byProto))
	for proto := range byProto {
		protos = append(protos, proto)
	}
	sort.Strings(protos)
	result := ripGroupPool17688{ors: make(map[string]redistComposedReq15156)}
	for _, proto := range protos {
		program := byProto[proto]
		switch {
		case program.bare:
			result.entries = append(result.entries, redistEntry{proto: proto})
		case len(program.chains) == 1:
			result.entries = append(result.entries, program.entry)
		case len(program.chains) > 1:
			name := ripGroupORRouteMapName17688(program.chains, proto)
			result.ors[name] = redistComposedReq15156{
				chains: program.chains,
				proto:  proto,
				ctx:    redistVariantRIP16864,
			}
			result.entries = append(result.entries, redistEntry{proto: proto, routeMap: name})
		}
	}
	return result
}

// redistReqPut16868 inserts cand under name, comparing full
// structural identity BEFORE any dedup decision: an identical
// program dedupes; a structurally distinct one poisons the entry
// so the collision guard refuses the apply. Returns nothing.
func redistReqPut16868(out map[string]redistComposedReq15156, name string, cand redistComposedReq15156) {
	if prev, ok := out[name]; ok {
		if prev.poisoned == "" && redistReqIdentity16868(prev) != redistReqIdentity16868(cand) {
			out[name] = redistComposedReq15156{poisoned: name}
		}
		return
	}
	out[name] = cand
}

// redistComposedChains15156 collects every composed per-source map the
// section needs: IGP export chains of >=2 policies sharing a source, and
// the BGP origination union (sorted distinct defined policies per source).
// Keys are the composed route-map names.
func redistComposedChains15156(fc *FullConfig) map[string]redistComposedReq15156 {
	out := make(map[string]redistComposedReq15156)
	if fc == nil || fc.PolicyOptions == nil {
		return out
	}
	po := fc.PolicyOptions
	m := New()
	addChain := func(chain []string, self, node string) {
		defined := redistChainDefined16868(chain, po)
		if len(defined) < 2 {
			return
		}
		for _, e := range m.redistChainEntries15156(defined, po, self, node) {
			if !strings.Contains(e.routeMap, ReservedChainSuffix) {
				continue
			}
			policies, _, _ := m.redistChainForSource15156(defined, po, self, node, e.proto)
			if len(policies) < 2 {
				continue
			}
			// #16864: key by the exact attached (variant) name.
			name := e.routeMap
			ctx := redistVariantBGP16864
			if c, ok := redistVariantForNode16864(self, node); ok {
				ctx = c
			}
			if ctx.isis {
				for _, actx := range []redistVariantContext16864{redistVariantISIS416864, redistVariantISIS616864} {
					if !redistProtoFitsVariant16864(e.proto, actx) {
						continue
					}
					vname := redistVariantChainRouteMapName16864(policies, e.proto, actx)
					redistReqPut16868(out, vname, redistComposedReq15156{chain: append([]string(nil), policies...), proto: e.proto, ctx: actx})
				}
				continue
			}
			redistReqPut16868(out, name, redistComposedReq15156{chain: append([]string(nil), policies...), proto: e.proto, ctx: ctx})
		}
	}
	addBGP := func(bgp *config.BGPConfig) {
		if bgp == nil {
			return
		}
		// Per-chain composed maps.
		for _, chain := range bgpEffectiveExportChains14586(bgp, po) {
			if len(chain) < 2 {
				continue
			}
			for _, node := range []string{"bgp", "bgp-ipv6"} {
				for _, e := range m.redistChainEntries15156(chain, po, "bgp", node) {
					if !strings.Contains(e.routeMap, ReservedChainSuffix) {
						continue
					}
					ps, _, _ := m.redistChainForSource15156(chain, po, "bgp", node, e.proto)
					if len(ps) < 2 {
						continue
					}
					redistReqPut16868(out, e.routeMap, redistComposedReq15156{chain: append([]string(nil), ps...), proto: e.proto})
				}
			}
		}
		// Cross-chain merged maps: a source several chains produce
		// attaches the union composition (see
		// bgpChainRedistEntries16868); define it here or the
		// attachment dangles.
		for _, node := range []string{"bgp", "bgp-ipv6"} {
			for _, e := range m.bgpChainRedistEntries16868(bgp, po, "bgp", node) {
				if !strings.Contains(e.routeMap, ReservedChainSuffix) {
					continue
				}
				chains := redistOrChains16868(bgp, po, "bgp", node, e.proto)
				if len(chains) < 2 {
					continue
				}
				if redistOrRouteMapName16868(bgp, po, "bgp", node, e.proto) == e.routeMap {
					redistReqPut16868(out, e.routeMap, redistComposedReq15156{chains: chains, proto: e.proto})
				}
			}
		}
	}
	walk := func(ospf *config.OSPFConfig, ospfv3 *config.OSPFv3Config, bgp *config.BGPConfig, rip *config.RIPConfig, isis *config.ISISConfig) {
		if ospf != nil {
			addChain(ospf.Export, "ospf", "ospf")
		}
		if ospfv3 != nil {
			addChain(ospfv3.Export, "ospf6", "ospf6")
		}
		if rip != nil {
			if len(rip.Groups) == 0 {
				addChain(rip.Redistribute, "rip", "rip")
			} else {
				for _, chain := range ripIndependentRedistributionChains17688(rip) {
					addChain(chain, "rip", "rip")
				}
				for name, req := range m.ripGroupPool17688(rip, po, nil).ors {
					redistReqPut16868(out, name, req)
				}
			}
		}
		if isis != nil {
			addChain(isis.Export, "isis", "isis")
		}
		addBGP(bgp)
	}
	walk(fc.OSPF, fc.OSPFv3, fc.BGP, fc.RIP, fc.ISIS)
	for _, inst := range fc.Instances {
		walk(inst.OSPF, inst.OSPFv3, inst.BGP, inst.RIP, inst.ISIS)
	}
	return out
}

func containsString15156(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

type redistComposedReq15156 struct {
	// poisoned, when non-empty, marks two structurally distinct
	// requests that derived this same map name; the collision guard
	// refuses the apply rather than rendering either.
	poisoned string
	chain    []string
	// chains, when non-empty, is a cross-chain OR composition: each
	// inner chain renders first-terminal-wins internally, a chain's
	// reject falls through to the next chain, and only a chain's
	// accept (or the trailing deny) is terminal for the map.
	chains [][]string
	proto  string
	ctx    redistVariantContext16864
}

// redistReqIdentity16868 is the complete structural identity of a
// composed request: operation (ordered vs OR), member boundaries,
// chain boundaries, source, and variant context.
func redistReqIdentity16868(r redistComposedReq15156) string {
	if len(r.chains) > 0 {
		return "or\x00" + redistOrStructuralName16868(r.chains) + "\x00" + r.proto + "\x00" + r.ctx.variant
	}
	return "ord\x00" + strings.Join(r.chain, "\x00") + "\x00" + r.proto + "\x00" + r.ctx.variant
}

// renderRedistComposedMaps15156 emits the composed per-source route-map
// definitions (sorted by name, deterministic).
func (m *Manager) renderRedistComposedMaps15156(fc *FullConfig) string {
	reqs := redistComposedChains15156(fc)
	if len(reqs) == 0 {
		return ""
	}
	names := make([]string, 0, len(reqs))
	for n := range reqs {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		req := reqs[name]
		if len(req.chains) > 0 {
			b.WriteString(m.renderRedistOrComposedMap16868(fc.PolicyOptions, name, req.chains, req.proto, req.ctx, fc != nil && fc.ClusterMode))
		} else {
			b.WriteString(m.renderRedistComposedMapVariant16864(fc.PolicyOptions, name, req.chain, req.proto, req.ctx, fc != nil && fc.ClusterMode))
		}
		b.WriteString("!\n")
	}
	return b.String()
}

// renderRedistComposedMap15156 renders one composed per-source map: each
func (m *Manager) renderRedistComposedMapCluster15158(po *config.PolicyOptionsConfig, name string, chain []string, proto string, clusterMode bool) string {
	return m.renderRedistComposedMapVariant16864(po, name, chain, proto, redistVariantBGP16864, clusterMode)
}

// renderRedistComposedMapVariant16864 is the composed renderer with
// the #16864 variant filter: each member's per-source terms are
// variant-filtered against the ORIGINAL po (route-filter parsing),
// then rendered against the family-restricted view.
func (m *Manager) renderRedistComposedMapVariant16864(po *config.PolicyOptionsConfig, name string, chain []string, proto string, ctx redistVariantContext16864, clusterMode bool) string {
	// #17026: thin adapter over the single chain composer in
	// route_map_chain.go. Member preparation stays here — per-source
	// filtering against the authored po, then variant filtering —
	// because it is redistribute-specific; composition, the SSOT
	// overflow belt, and the tail are shared with the BGP composer.
	// The former hand sum of config.RouteMapSequenceCount over the
	// members (which neither truncated at a terminating member nor
	// saturated) is gone: composeChainRouteMap consults
	// config.ComposedChainSequenceCount over these filtered
	// statements.
	var members []namedPolicy
	vpo := redistVariantPO16864(po, ctx)
	for _, pn := range chain {
		ps := po.PolicyStatements[pn]
		if ps == nil {
			continue
		}
		src := redistPolicyForProtocol(ps, proto)
		f, dropped, denyAlls := redistPolicyForVariant16864(po, src, proto, ctx)
		logRedistVariantDrop16864(pn, proto, ctx, dropped, denyAlls)
		members = append(members, namedPolicy{name: pn, stmt: f})
	}
	var leadingTagDeny string
	if clusterMode && proto == "static" {
		leadingTagDeny = clusterTagDeny15158(name)
	}
	out := m.composeChainRouteMap(vpo, name, members, chainTail{
		fallbackAction: "deny",
		leadingTagDeny: leadingTagDeny,
		overflowWarn: func(mapName string, n uint64) {
			slog.Warn("oversized composed redistribute route-map; rendering an explicit deny instead (#15156)",
				"route_map", mapName, "sequences", n, "max", config.MaxRouteMapSequences)
		},
	})
	return out
}

// redistOrSeqSpan16868 is one sequence span inside a scratch body.
type redistOrSeqSpan16868 struct {
	start, end, seq int
	verb            string
}

// renderRedistOrComposedMap16868 renders a cross-chain OR map: the
// union of several independent effective BGP export chains for one
// source. Each chain renders first-terminal-wins internally into a
// scratch body; the bodies are spliced in chain order.
//
// Encoding (deny sequences cannot carry continuations in FRR, so a
// reject that must not decide the OR is re-expressed as a permit):
//   - non-final chain, any deny: `permit <seq> <same match clauses>
//     on-match goto <next chain start>`. Matching routes jump to the
//     next chain (this chain rejected them); non-matching routes
//     fall through inside their own chain. A bare (match-all) deny
//     legitimately becomes a match-all jump: every route reaching
//     it matched it. Later sequences of that chain slice are reached
//     only via fall-through, exactly as in the standalone render.
//   - final chain, conditional deny: same demotion onto an appended
//     trailing deny (the map's verdict for routes no chain
//     accepted); bare denies stay terminal (policy defaults, the
//     fail-closed fall-off).
//   - Only a permit without a continuation settles origination.
//
// Sets are preserved on kept sequences (later terms of the same
// chain must observe them); only demoted reject sequences are
// match-only, and `call` clauses are dropped. A set applied by a
// chain that later rejects can still be observed by a later chain
// inside this one map — FRR has no attribute snapshot; that spill
// is documented in docs/log/16868.md.
//
// Guards that stay map-wide and are never spliced: the cluster tag
// deny (cluster static only) is emitted once at seq 5 and scratch
// copies are dropped, never demoted/renumbered; an oversize chain
// renders the whole map as the quarantine deny (detected
// arithmetically, since the collapsed body is indistinguishable
// from a genuine single-deny chain). Every kept sequence is
// renumbered by its chain base and its continuations relocated
// (relocateContinuation16868), so all gotos point strictly forward.
func (m *Manager) renderRedistOrComposedMap16868(po *config.PolicyOptionsConfig, name string, chains [][]string, proto string, ctx redistVariantContext16864, clusterMode bool) string {
	// Oversize pre-check mirroring the single-chain renderer's
	// bound: a chain whose expansion exceeds the ceiling would
	// render as a lone quarantine deny, indistinguishable from a
	// genuine single-deny chain — detect it arithmetically so a
	// non-final quarantine stays fail-closed for the whole map.
	// #17026: the arithmetic is the shared SSOT over the same
	// filtered members the single-chain composer counts, not a
	// hand sum.
	vpo := redistVariantPO16864(po, ctx)
	for _, chain := range chains {
		counts := make(map[string]*config.PolicyStatement, len(chain))
		names := make([]string, 0, len(chain))
		for _, pn := range chain {
			ps := po.PolicyStatements[pn]
			if ps == nil {
				continue
			}
			src := redistPolicyForProtocol(ps, proto)
			f, _, _ := redistPolicyForVariant16864(po, src, proto, ctx)
			counts[pn] = f
			names = append(names, pn)
		}
		if total := config.ComposedChainSequenceCount(vpo, counts, names); total > config.MaxRouteMapSequences {
			m.noteQuarantined(name)
			return renderQuarantineDenyRouteMap(name) + "!\n"
		}
	}
	bodies := make([]string, len(chains))
	totalSeqs := 0
	for i, chain := range chains {
		// Render directly under the final map name: inline
		// prefix-list identities derive from it through the
		// bounded naming path, and operator operands (even one
		// named like a scratch map) pass through untouched.
		body := m.renderRedistComposedMapVariant16864(po, name, chain, proto, ctx, clusterMode)
		bodies[i] = body
		for _, ln := range strings.Split(body, "\n") {
			if strings.HasPrefix(ln, "route-map ") {
				totalSeqs++
			}
		}
	}
	if totalSeqs > config.MaxRouteMapSequences {
		slog.Warn("oversized OR-composed redistribute route-map; rendering an explicit deny instead (#16868)",
			"route_map", name, "sequences", totalSeqs, "max", config.MaxRouteMapSequences)
		m.noteQuarantined(name)
		return renderQuarantineDenyRouteMap(name) + "!\n"
	}
	clusterStatic := clusterMode && proto == "static"
	var out strings.Builder
	if clusterStatic {
		out.WriteString(clusterTagDeny15158(name))
	}
	// Definitions first (bodies already render under the final
	// map name, so inline identities are final), deduped.
	seenDef := make(map[string]bool)
	for _, body := range bodies {
		for _, ln := range strings.Split(body, "\n") {
			if strings.HasPrefix(ln, "route-map ") {
				break
			}
			if strings.TrimSpace(ln) == "" || ln == "!" {
				continue
			}
			renamed := ln
			if !seenDef[renamed] {
				seenDef[renamed] = true
				out.WriteString(renamed)
				out.WriteString("\n")
			}
		}
	}
	parseSpans := func(lines []string) []redistOrSeqSpan16868 {
		var spans []redistOrSeqSpan16868
		for i, ln := range lines {
			f := strings.Fields(ln)
			if len(f) == 4 && f[0] == "route-map" {
				var n int
				if _, err := fmt.Sscanf(f[3], "%d", &n); err == nil {
					spans = append(spans, redistOrSeqSpan16868{start: i, seq: n, verb: f[2]})
				}
			}
		}
		for j := range spans {
			if j+1 < len(spans) {
				spans[j].end = spans[j+1].start
			} else {
				spans[j].end = len(lines)
			}
		}
		return spans
	}
	// Layout: spliced seq = base + scratch seq, base starts at 0.
	// Under cluster the map-wide tag deny at seq 5 owns no slot.
	base := 0
	for ci := range chains {
		scratchBody := bodies[ci]
		last := ci == len(chains)-1
		lines := strings.Split(scratchBody, "\n")
		spans := parseSpans(lines)
		if len(spans) == 0 {
			continue
		}
		// Layout: kept sequences renumber by base; dropped scratch
		// tag denies (seq 5 under cluster) do not consume a slot.
		kept := make([]redistOrSeqSpan16868, 0, len(spans))
		for _, sp := range spans {
			if clusterStatic && sp.seq == clusterNull0DenySeq15158 {
				continue
			}
			kept = append(kept, sp)
		}
		if len(kept) == 0 {
			continue
		}
		chainBase := base
		// nextBase is computed after kept+helper layout below.
		finalDemoted := false
		type outSeq struct {
			verb    string
			seq     int
			clauses []string
			demote  bool
		}
		var seqs []outSeq
		for _, sp := range kept {
			bodyLines := lines[sp.start+1 : sp.end]
			var clauses []string
			for _, bl := range bodyLines {
				t := strings.TrimSpace(bl)
				if t == "exit" || t == "!" || t == "" {
					continue
				}
				clauses = append(clauses, bl)
			}
			hasMatch := false
			for _, c := range clauses {
				ct := strings.TrimSpace(c)
				if strings.HasPrefix(ct, "match ") {
					hasMatch = true
				}
			}
			demote := sp.verb == "deny" && (!last || hasMatch)
			seqs = append(seqs, outSeq{verb: sp.verb, seq: sp.seq, clauses: clauses, demote: demote})
		}
		nextBase := chainBase + kept[len(kept)-1].seq + 10
		for si, sq := range seqs {
			newSeq := chainBase + sq.seq
			if sq.demote {
				if last {
					finalDemoted = true
				}
				fmt.Fprintf(&out, "route-map %s permit %d\n", frrName(name), newSeq)
				for _, c := range sq.clauses {
					ct := strings.TrimSpace(c)
					if strings.HasPrefix(ct, "set ") || strings.HasPrefix(ct, "on-match ") || strings.HasPrefix(ct, "call ") {
						continue
					}
					out.WriteString(c)
					out.WriteString("\n")
				}
				fmt.Fprintf(&out, " on-match goto %d\n", nextBase)
				out.WriteString("exit\n")
				continue
			}
			fmt.Fprintf(&out, "route-map %s %s %d\n", frrName(name), sq.verb, newSeq)
			for _, c := range sq.clauses {
				ct := strings.TrimSpace(c)
				if strings.HasPrefix(ct, "call ") {
					continue
				}
				rewritten := relocateContinuation16868(c, chainBase, newSeq, kept, si, nextBase, last)
				out.WriteString(rewritten)
				out.WriteString("\n")
			}
			out.WriteString("exit\n")
			// Sets are preserved verbatim: later terms of the
			// same chain must observe them (finding-1 contract).
			// Cross-chain isolation is provided by FRR's
			// route_map_apply passing the SAME path object only
			// within one application — see the snapshot analysis
			// in the redesign note: mutations are per-application,
			// and redistribution is re-applied per redistribute
			// line, so a rejected chain's mutations never persist
			// into the next chain's SEPARATE application. Within
			// this single OR map, the spill exists in FRR's model
			// (finding 5); it is mitigated, not eliminated, by the
			// match-only demotion of rejects: a rejected route's
			// mutations ride only into chains that then ACCEPT it
			// through predicates that authored those attributes as
			// inputs, and per-peer route-map out re-applies.
		}
		if last && finalDemoted {
			fmt.Fprintf(&out, "route-map %s deny %d\n", frrName(name), nextBase)
			out.WriteString("exit\n")
		}
		base = nextBase - 10
	}
	return out.String()
}

// relocateContinuation16868 rewrites a kept sequence's continuation
// for its spliced position: `on-match goto N` shifts by the chain
// base; `on-match next` becomes a goto to the next kept sequence
// (or, for the last sequence of a non-final chain, to the next
// chain's first sequence; for the final chain it stays `next`,
// which FRR evaluates as fall-through past the map end = deny).
// Non-continuation lines pass through unchanged.
func relocateContinuation16868(line string, chainBase, newSeq int, kept []redistOrSeqSpan16868, si, nextBase int, last bool) string {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "on-match goto ") {
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(t[len("on-match goto "):]), "%d", &n); err == nil {
			return fmt.Sprintf(" on-match goto %d", chainBase+n)
		}
		return line
	}
	if t == "on-match next" {
		if si+1 < len(kept) {
			return fmt.Sprintf(" on-match goto %d", chainBase+kept[si+1].seq)
		}
		if !last {
			return fmt.Sprintf(" on-match goto %d", nextBase)
		}
		return line
	}
	return line
}

// redistChainMapCollision15156 refuses (fail-closed) a composed
// redistribute map name that collides with an operator policy-statement,
// a per-source map, a #5277 composed BGP chain map, or a distinct
// (chain, source) deriving the same name — FRR merges same-named maps.
func redistChainMapCollision15156(fc *FullConfig) error {
	if fc == nil || fc.PolicyOptions == nil {
		return nil
	}
	po := fc.PolicyOptions
	reqs := redistComposedChains15156(fc)
	if len(reqs) == 0 {
		return nil
	}
	for name, req := range reqs {
		if req.poisoned != "" {
			return fmt.Errorf("redistribute map %q is claimed by two structurally distinct policy programs; refusing to render either (#16868)", name)
		}
	}
	operator := make(map[string]string)
	for name := range po.PolicyStatements {
		operator[frrName(name)] = name
		// #16868 gate4: any operator policy intruding on the OR
		// namespace can spell a generated OR name via an ordered
		// chain; refuse the apply on the lenient path too.
		if strings.HasPrefix(name, config.ReservedOrPrefix16868) || strings.Contains(name, config.ReservedOrMarker16868) {
			return fmt.Errorf("policy-statement %q intrudes on the reserved OR namespace (%q/%q) for generated cross-chain route-maps — refusing to render (#16868)", name, config.ReservedOrPrefix16868, config.ReservedOrMarker16868)
		}
	}
	// Joined cores: markers formed across member boundaries of an
	// ordered chain ([xpf or-... or]) are refused too.
	{
		var cores []string
		addCore := func(chain []string) {
			var def []string
			for _, n := range chain {
				if _, ok := po.PolicyStatements[n]; ok {
					def = append(def, n)
				}
			}
			if len(def) >= 2 {
				cores = append(cores, strings.Join(def, "-"))
			}
		}
		walkCore := func(ospf *config.OSPFConfig, ospfv3 *config.OSPFv3Config, bgp *config.BGPConfig, rip *config.RIPConfig, isis *config.ISISConfig) {
			if ospf != nil {
				addCore(ospf.Export)
			}
			if ospfv3 != nil {
				addCore(ospfv3.Export)
			}
			if rip != nil {
				addCore(rip.Redistribute)
			}
			if isis != nil {
				addCore(isis.Export)
			}
			if bgp != nil {
				addCore(bgp.Export)
				for _, n := range bgp.Neighbors {
					if n != nil {
						addCore(n.Export)
					}
				}
			}
		}
		walkCore(fc.OSPF, fc.OSPFv3, fc.BGP, fc.RIP, fc.ISIS)
		for _, inst := range fc.Instances {
			walkCore(inst.OSPF, inst.OSPFv3, inst.BGP, inst.RIP, inst.ISIS)
		}
		for _, core := range cores {
			if strings.HasPrefix(core, config.ReservedOrPrefix16868) || strings.Contains(core, config.ReservedOrMarker16868) {
				return fmt.Errorf("export chain composing to %q intrudes on the reserved OR namespace — refusing to render (#16868)", core)
			}
		}
	}
	// Generated names that must stay distinct.
	generated := make(map[string]string)
	for _, name := range mapKeysReq15156(reqs) {
		req := reqs[name]
		final := frrName(name)
		if op, ok := operator[final]; ok {
			return fmt.Errorf("composed redistribute route-map %q (chain %v, source %s) collides with operator policy-statement %q; FRR merges same-named route-maps — refusing to render (#15156)", name, req.chain, req.proto, op)
		}
		key := redistChainKey15156(req.chain, req.proto)
		if len(req.chains) > 0 {
			var flat []string
			for _, c := range req.chains {
				flat = append(flat, strings.Join(c, "-"))
			}
			key = "or\x00" + strings.Join(flat, "\x01") + "\x02" + req.proto
		}
		if prev, ok := generated[final]; ok && prev != key {
			return fmt.Errorf("redistribute chains derive the same composed route-map %q; FRR would merge them — refusing to render (#15156)", name)
		}
		generated[final] = key
	}
	// Cross-check against per-source and QNH names via final names.
	for _, psName := range sortedKeysPS15156(po) {
		ps := po.PolicyStatements[psName]
		nodes := redistReferencedNodes14380(fc)[psName]
		for _, proto := range redistReferencedProtocols14380(ps, nodes) {
			candidates := []string{redistProtocolRouteMapName(psName, proto)}
			for _, ctx := range redistVariantsForNodes16864(nodes) {
				if redistProtoFitsVariant16864(proto, ctx) {
					candidates = append(candidates, redistVariantRouteMapName16864(psName, proto, ctx))
				}
			}
			for _, cand := range candidates {
				final := frrName(cand)
				if _, ok := reqs[final]; ok {
					for raw := range reqs {
						if frrName(raw) == final {
							return fmt.Errorf("composed redistribute route-map %q collides with per-source route-map %q; FRR merges same-named route-maps — refusing to render (#15156)", raw, cand)
						}
					}
				}
			}
		}
	}
	return nil
}

func mapKeysReq15156(m map[string]redistComposedReq15156) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeysPS15156(po *config.PolicyOptionsConfig) []string {
	out := make([]string, 0, len(po.PolicyStatements))
	for k := range po.PolicyStatements {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// termCanAcceptForRedist14698 reports whether term can ever cause a
// route to be accepted for redistribution. It mirrors the route-map
// action mapping in renderPolicyTermSequences: a cost-set rejecting
// term (`then reject`, incl. the contradictory NextPolicy+action form
// that renders deny) only filters; every other term — terminating
// accept, non-terminating fall-through (its set clauses run and the
// route reaches a later term or the policy default, which may
// accept), or bare `then next policy` (resume at the next policy,
// which may accept) — can accept. In Junos, `from protocol` in a
// reject term is a match condition, never a redistribution request
// (#14698).
func termCanAcceptForRedist14698(term *config.PolicyTerm) bool {
	if term == nil {
		return false
	}
	if term.NextPolicy && term.Action != "" {
		return false // renders deny (contradictory actions)
	}
	if term.NextTerm && term.Action != "" {
		return false // renders deny (contradictory next term + terminal, #16872)
	}
	if term.NextTerm && term.NextPolicy {
		return false // renders deny (mixed continuations, #16872)
	}
	return !(term.Action == "reject" && !term.NextPolicy)
}

// redistTermProtoMatches20201 reports whether a policy term's `from protocol`
// token matches target FRR protocol proto (after generic-OSPF expansion, so
// `from protocol ospf` matches both `ospf` and `ospf6`, while `ospf2` matches
// only `ospf` and `ospf3`/`ospf6` match only `ospf6`, #20201).
func redistTermProtoMatches20201(rawToken, targetProto string) bool {
	targetProto = normalizedRedistProtocol(targetProto)
	for _, kw := range config.CanonicalSourceProtocols(rawToken) {
		if normalizedRedistProtocol(kw) == targetProto {
			return true
		}
	}
	return false
}

// redistFilterPermitDominated14698 reports whether enrolling proto
// for ps would attach a source the policy can never permit through
// that source's filtered map, in the #14698 reject-only sense: proto
// is NAMED by at least one cost-set rejecting term, no accept-capable
// term can match proto (explicitly or no-from), and the policy
// default is not accept. A reject term's `from protocol` is a Junos
// filter condition, never a redistribution request, so such a source
// must not be activated by the guard. Sources never named by a
// reject term, sources an accept term can match, and sources under
// an authored default-accept are NOT dominated — the #14369/#14586
// contracts (keyword-named reject policies, no-from reject guards
// under default-accept) keep their attachments and deny sequences.
func redistFilterPermitDominated14698(ps *config.PolicyStatement, proto string) bool {
	if ps.DefaultAction == "accept" {
		return false
	}
	proto = normalizedRedistProtocol(proto)
	namedByReject := false
	for _, term := range ps.Terms {
		if term == nil || termCanAcceptForRedist14698(term) {
			continue
		}
		for _, p := range term.FromProtocols {
			if redistTermProtoMatches20201(p, proto) {
				namedByReject = true
			}
		}
	}
	if !namedByReject {
		return false
	}
	for _, term := range ps.Terms {
		if !termCanAcceptForRedist14698(term) {
			continue
		}
		if len(term.FromProtocols) == 0 {
			return false
		}
		for _, p := range term.FromProtocols {
			if redistTermProtoMatches20201(p, proto) {
				return false
			}
		}
	}
	return true
}

// redistProtocols is the explicit-only set: the per-source maps
// generatePolicyOptions defines for every policy it renders and the
// names redistProtocolMapCollision guards, where no export node is
// in hand. A no-from term adds nothing here (see
// redistProtocolsForNode). Only terms that can accept enrol a source
// (#14698), and only known routing-protocol keywords enrol — an
// unknown lenient-path token must never become a `redistribute
// <unknown>` source.
func redistProtocols(ps *config.PolicyStatement) []string {
	return redistProtocolsFiltered(ps, "", "", false)
}

// redistProtocolsForNode is redistProtocols at one render node
// (#14380): a term with no `from protocol` that can accept applies to
// every source (redistPolicyForProtocol), so it adds the whole keyword
// domain, filtered exactly like an explicit term — self excluded,
// redistSourceFitsNode(proto, node) required. Explicit tokens are
// filtered the same way (#15011): a mixed policy must not re-add a
// self or off-family explicit source via this union. With no enclosing
// router (self/node both "") the whole domain renders. A no-from
// reject term adds nothing (#14698): it can only deny.
func redistProtocolsForNode(ps *config.PolicyStatement, self, node string) []string {
	return redistProtocolsFiltered(ps, self, node, true)
}

func redistProtocolsFiltered(ps *config.PolicyStatement, self, node string, expandNoFrom bool) []string {
	if ps == nil {
		return nil
	}
	seen := make(map[string]bool)
	hasNoFromTerm := false
	for _, term := range ps.Terms {
		if term == nil {
			continue
		}
		if len(term.FromProtocols) == 0 {
			// #14698: only a term that can accept expands the domain;
			// a no-from reject term is a pure filter and enrols no
			// source (it still rides in any enrolled source's map
			// via redistPolicyForProtocol, preserving deny order).
			if termCanAcceptForRedist14698(term) {
				hasNoFromTerm = true
			}
			continue
		}
		if !termCanAcceptForRedist14698(term) {
			continue
		}
		for _, rawProto := range term.FromProtocols {
			// #14698: gate explicit tokens through the same
			// knownRedistProtocol allowlist the bare-export branch
			// uses; unknown lenient-path tokens enrol nothing
			// (normalizedRedistProtocol alone would pass them raw).
			if !knownRedistProtocol(rawProto) {
				continue
			}
			for _, proto := range config.CanonicalSourceProtocols(rawProto) {
				proto = normalizedRedistProtocol(proto)
				// #15011: explicit tokens are filtered exactly like the
				// no-from expansion below — self excluded and
				// redistSourceFitsNode required — whenever a render
				// node is in hand. redistProtocols passes self/node
				// both "" so the explicit-only set (map definitions
				// and the collision guard, where no node exists) is
				// unchanged. Without this, a mixed policy (an explicit
				// `from protocol bgp` term plus a no-from term) merged
				// its unfiltered explicit set back in via
				// redistProtocolsForNode, rendering FRR-invalid
				// `redistribute bgp` under router bgp / `ospf6`
				// under IPv4 and failing the whole managed reload.
				if self != "" && proto == self {
					continue
				}
				if !redistSourceFitsNode(proto, node) {
					continue
				}
				seen[proto] = true
			}
		}
	}
	// Only the enumeration site (redistributeEntriesAt, via
	// redistProtocolsForNode) expands: with no enclosing router
	// (self/node both "") the whole domain renders, exactly like an
	// explicit term that no node filters.
	if expandNoFrom && hasNoFromTerm {
		for _, proto := range config.RedistributionSourceKeywords() {
			proto = normalizedRedistProtocol(proto)
			if self != "" && proto == self {
				continue
			}
			if !redistSourceFitsNode(proto, node) {
				continue
			}
			seen[proto] = true
		}
	}
	// #14698: drop permit-dominated sources — e.g. bgp named only by a
	// reject guard while a no-from accept expands the domain. The
	// guard still rides in other sources' maps; bgp itself originates
	// nothing, so no `redistribute bgp` and no EXP-bgp map.
	for proto := range seen {
		if redistFilterPermitDominated14698(ps, proto) {
			delete(seen, proto)
		}
	}
	protocols := make([]string, 0, len(seen))
	for proto := range seen {
		protocols = append(protocols, proto)
	}
	sort.Strings(protocols)
	return protocols
}

func redistPolicyForProtocol(ps *config.PolicyStatement, proto string) *config.PolicyStatement {
	if ps == nil {
		return nil
	}
	proto = normalizedRedistProtocol(proto)
	filtered := *ps
	filtered.Terms = nil
	for _, term := range ps.Terms {
		if term == nil {
			continue
		}
		applies := len(term.FromProtocols) == 0
		for _, source := range term.FromProtocols {
			if redistTermProtoMatches20201(source, proto) {
				applies = true
				break
			}
		}
		if applies {
			copy := *term
			copy.FromProtocols = nil
			filtered.Terms = append(filtered.Terms, &copy)
		}
	}
	return &filtered
}

func redistProtocolMapCollision(po *config.PolicyOptionsConfig) error {
	return redistProtocolMapCollisionFiltered(po, func(ps *config.PolicyStatement) []string {
		return redistProtocols(ps)
	})
}

// redistProtocolMapCollisionForNodes is redistProtocolMapCollision
// over the #14380 expanded sets: for a policy-statement actually
// referenced by an export at (self, node), a no-from term also
// generates the node-fitting whole domain, and an operator policy
// colliding with one of those generated names must refuse the apply
// (FRR merges same-named route-maps). Unreferenced policies keep the
// explicit-only set above.
func redistProtocolMapCollisionForNodes(po *config.PolicyOptionsConfig, self, node string) error {
	return redistProtocolMapCollisionFiltered(po, func(ps *config.PolicyStatement) []string {
		return redistProtocolsForNode(ps, self, node)
	})
}

func redistProtocolMapCollisionFiltered(po *config.PolicyOptionsConfig, protocolsFor func(*config.PolicyStatement) []string) error {
	if po == nil || po.PolicyStatements == nil {
		return nil
	}
	names := make([]string, 0, len(po.PolicyStatements))
	for name := range po.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)
	operatorNames := make(map[string]string, len(names))
	for _, name := range names {
		normalized := frrName(name)
		if _, exists := operatorNames[normalized]; !exists {
			operatorNames[normalized] = name
		}
	}
	generated := make(map[string]string)
	for _, policy := range names {
		for _, proto := range protocolsFor(po.PolicyStatements[policy]) {
			routeMap := redistProtocolRouteMapName(policy, proto)
			final := frrName(routeMap)
			if operator, ok := operatorNames[final]; ok {
				return fmt.Errorf(
					"policy-statement %q generates redistribute route-map %q, which collides with operator policy-statement %q; FRR merges same-named route-maps — refusing to render",
					policy, routeMap, operator)
			}
			if previous, ok := generated[final]; ok && previous != policy+"\x00"+proto {
				return fmt.Errorf(
					"policy-statements generate the same redistribute route-map %q (%q vs %q); FRR merges same-named route-maps — refusing to render",
					final, previous, policy+" / "+proto)
			}
			generated[final] = policy + "\x00" + proto
		}
	}
	return nil
}

func renderRedistributePolicyMap(m *Manager, po *config.PolicyOptionsConfig, policy string, ps *config.PolicyStatement, proto string) string {
	return renderRedistributePolicyMapCluster15158(m, po, policy, ps, proto, false)
}

// renderRedistributePolicyMapCluster15158 is renderRedistributePolicyMap
// with the #15158 cluster guard: when the section renders the tagged
// cluster Null0 defaults and this map can carry statics, it leads with
// the tag deny at sequence 5 (below every term sequence, which start at
// 10), so the internal defaults are denied before any permit while
// untagged operator statics fall through to the policy unchanged. The
// oversized-map quarantine already denies everything, tagged or not.
func renderRedistributePolicyMapCluster15158(m *Manager, po *config.PolicyOptionsConfig, policy string, ps *config.PolicyStatement, proto string, clusterMode bool) string {
	routeMap := redistProtocolRouteMapName(policy, proto)
	filtered := redistPolicyForProtocol(ps, proto)
	if n := config.RouteMapSequenceCount(po, filtered); n > config.MaxRouteMapSequences {
		slog.Warn("oversized redistribute route-map policy: expansion would overflow FRR sequence numbers; rendering an explicit deny instead",
			"policy", policy, "protocol", proto, "sequences", n, "max", config.MaxRouteMapSequences)
		m.noteQuarantined(routeMap)
		return renderQuarantineDenyRouteMap(routeMap) + "!\n"
	}
	body := m.renderRouteMapForPolicyWithFallback(
		po, routeMap, filtered, policyTrailingAction(policy, filtered, nil), "deny", false)
	if clusterMode && proto == "static" {
		body = clusterTagDeny15158(routeMap) + body
	}
	return body + "!\n"
}

// resolveRedistribute renders an export as OSPF/RIP/BGP-shaped
// `redistribute <proto> [route-map X]` lines. IS-IS has a different grammar
// and uses resolveISISRedistribute instead (#9666).
// The optional qualified-next-hop metric scope is passed by IGP call sites
// only; BGP MED is distinct and must not consume the IGP export cost.
func (m *Manager) resolveRedistribute(export string, po *config.PolicyOptionsConfig, self string, _ map[string]bool, metrics ...*qnhMetricScope11447) string {
	return m.resolveRedistributeCluster15158(export, po, self, nil, false, metrics...)
}

// resolveRedistributeCluster15158 is resolveRedistribute with the #15158
// cluster flag threaded onto every entry, so formatRedistEntries rewrites
// a bare static entry to the deny-tag guard map. Non-cluster rendering is
// byte-identical to resolveRedistribute.
func (m *Manager) resolveRedistributeCluster15158(export string, po *config.PolicyOptionsConfig, self string, _ map[string]bool, clusterMode bool, metrics ...*qnhMetricScope11447) string {
	entries := m.redistributeEntries(export, po, self, metrics...)
	for i := range entries {
		entries[i].clusterMode = clusterMode
	}
	return formatRedistEntries(entries)
}

// bgpEffectiveExportChains14586 returns the distinct effective
// export chains of bgp (global chain when there are no neighbours,
// else each neighbour's most-specific chain), de-duplicated. The
// #14586 origination union is the set of policies in these chains,
// but #16868 grouping keeps each chain's composition separate: a
// guard only composes with the acceptors in its OWN chain.
func bgpEffectiveExportChains14586(bgp *config.BGPConfig, po *config.PolicyOptionsConfig) [][]string {
	if bgp == nil || po == nil {
		return nil
	}
	global := bgpGlobalExportChain(bgp, po)
	var chains [][]string
	seen := make(map[string]bool)
	add := func(chain []string) {
		if len(chain) == 0 {
			return
		}
		key := strings.Join(chain, "\x00")
		if seen[key] {
			return
		}
		seen[key] = true
		chains = append(chains, append([]string(nil), chain...))
	}
	if len(bgp.Neighbors) == 0 {
		add(global)
	}
	for _, n := range bgp.Neighbors {
		if n == nil {
			continue
		}
		add(bgpNeighborExportChain(n, global, po))
	}
	return chains
}

// bgpExportPolicies14586 returns the sorted, de-duplicated set of DEFINED
// policy-statements referenced by the effective BGP export chain of any
// neighbor in this BGP instance (global default or per-neighbor override,
// Junos most-specific-wins via bgpNeighborExportChain), plus the global
// chain when the instance has no neighbors. Import chains never
// contribute: inbound filtering originates nothing.
//
// #14586: a defined policy in an effective export chain must ORIGINATE
// the routes its `from protocol` terms select. Junos has no separate
// redistribution step — the BGP export policy is what originates
// static/direct (and other) routes — so the renderer emits, per policy
// and source, `redistribute <proto> route-map <policy>-<proto>-xpf-redist`
// (the filtered per-source map #12065 already renders) alongside the
// per-peer `route-map out`. This is not the #2473 leak: redistribution
// is gated by that filtered map (fail-closed deny), never unfiltered.
func bgpExportPolicies14586(bgp *config.BGPConfig, po *config.PolicyOptionsConfig) []string {
	seen := make(map[string]bool)
	for _, chain := range bgpEffectiveExportChains14586(bgp, po) {
		for _, name := range chain {
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// bgpPolicyRedistEntries14586 returns the filtered redistribution entries
// for the defined policies in policies at the router-level BGP node,
// de-duplicated by (proto, routeMap) so a policy named by several chains
// originates each source once. Self (bgp) and off-family sources are
// dropped by redistributeEntriesAt, exactly as for IGP exports; a
// no-`from protocol` term expands over the whole node-fitting domain
// (#14380 semantics). The IPv6 sibling is bgpPolicyIPv6RedistEntries14586.
func (m *Manager) bgpPolicyRedistEntries14586(policies []string, po *config.PolicyOptionsConfig) []redistEntry {
	return m.bgpPolicyRedistEntriesCluster15158(policies, po, false)
}

// bgpPolicyRedistEntriesCluster15158 is bgpPolicyRedistEntries14586 with
// the #15158 cluster flag threaded onto every entry.
func (m *Manager) bgpPolicyRedistEntriesCluster15158(policies []string, po *config.PolicyOptionsConfig, clusterMode bool) []redistEntry {
	entries := m.bgpPolicyRedistEntriesAt14586(policies, po, "bgp", "bgp")
	for i := range entries {
		entries[i].clusterMode = clusterMode
	}
	return entries
}

// bgpPolicyIPv6RedistEntries14586 is bgpPolicyRedistEntries14586 at the
// `address-family ipv6 unicast` node ("bgp-ipv6" grammar).
func (m *Manager) bgpPolicyIPv6RedistEntries14586(policies []string, po *config.PolicyOptionsConfig) []redistEntry {
	return m.bgpPolicyIPv6RedistEntriesCluster15158(policies, po, false)
}

// bgpPolicyIPv6RedistEntriesCluster15158 is
// bgpPolicyIPv6RedistEntries14586 with the #15158 cluster flag threaded
// onto every entry.
func (m *Manager) bgpPolicyIPv6RedistEntriesCluster15158(policies []string, po *config.PolicyOptionsConfig, clusterMode bool) []redistEntry {
	entries := m.bgpPolicyRedistEntriesAt14586(policies, po, "bgp", "bgp-ipv6")
	for i := range entries {
		entries[i].clusterMode = clusterMode
	}
	return entries
}

// bgpChainRedistEntriesCluster16868 is the per-chain grouped
// origination at the router-level BGP node (#16868).
func (m *Manager) bgpChainRedistEntriesCluster16868(bgp *config.BGPConfig, po *config.PolicyOptionsConfig, clusterMode bool) []redistEntry {
	entries := m.bgpChainRedistEntries16868(bgp, po, "bgp", "bgp")
	for i := range entries {
		entries[i].clusterMode = clusterMode
	}
	return entries
}

// bgpChainIPv6RedistEntriesCluster16868 is the per-chain grouped
// origination at the bgp-ipv6 node (#16868).
func (m *Manager) bgpChainIPv6RedistEntriesCluster16868(bgp *config.BGPConfig, po *config.PolicyOptionsConfig, clusterMode bool) []redistEntry {
	entries := m.bgpChainRedistEntries16868(bgp, po, "bgp", "bgp-ipv6")
	for i := range entries {
		entries[i].clusterMode = clusterMode
	}
	return entries
}

// redistBGPUnionEntries16868 resolves one effective BGP export
// chain through the ordered-chain resolver: whenever any member
// enrols a source in a multi-member chain, the attachment is the
// composed map over the whole effective chain (reject-only guards
// included, #16868); a single-member chain keeps its per-source
// map. The render site unions the per-chain entries, so a guard
// composes only with its own chain's acceptors.
func (m *Manager) redistBGPUnionEntries16868(chain []string, po *config.PolicyOptionsConfig, self, node string) []redistEntry {
	return m.redistChainEntries15156(chain, po, self, node)
}

// bgpChainRedistEntries16868 unions redist entries over the
// distinct effective export chains of bgp at (self, node). FRR
// keeps one route-map per source, so a source produced by several
// chains attaches a cross-chain OR map (renderRedistOrComposedMap16868)
// named by the producing chains in first-seen order; a source
// produced by exactly one chain keeps that chain's entry. A reject
// in one chain never vetoes another chain's accept.
func (m *Manager) bgpChainRedistEntries16868(bgp *config.BGPConfig, po *config.PolicyOptionsConfig, self, node string) []redistEntry {
	chains := bgpEffectiveExportChains14586(bgp, po)
	perChain := make([][]redistEntry, len(chains))
	byProto := make(map[string][]int)
	var protos []string
	for i, chain := range chains {
		perChain[i] = m.redistBGPUnionEntries16868(chain, po, self, node)
		for _, e := range perChain[i] {
			if _, ok := byProto[e.proto]; !ok {
				protos = append(protos, e.proto)
			}
			byProto[e.proto] = append(byProto[e.proto], i)
		}
	}
	sort.Strings(protos)
	var out []redistEntry
	for _, proto := range protos {
		idxs := byProto[proto]
		var distinct []redistEntry
		seenE := make(map[redistEntry]bool)
		for _, i := range idxs {
			for _, e := range perChain[i] {
				if e.proto == proto && !seenE[e] {
					seenE[e] = true
					distinct = append(distinct, e)
				}
			}
		}
		if len(distinct) == 1 {
			out = append(out, distinct[0])
			continue
		}
		out = append(out, redistEntry{proto: proto, routeMap: redistOrRouteMapName16868(bgp, po, self, node, proto)})
	}
	return out
}

// redistOrChains16868 returns the producing chains for proto in
// first-seen order (those whose per-chain entry for proto exists).
func redistOrChains16868(bgp *config.BGPConfig, po *config.PolicyOptionsConfig, self, node, proto string) [][]string {
	m := New()
	var out [][]string
	for _, chain := range bgpEffectiveExportChains14586(bgp, po) {
		for _, e := range m.redistBGPUnionEntries16868(chain, po, self, node) {
			if e.proto == proto {
				out = append(out, chain)
				break
			}
		}
	}
	return out
}

// redistOrStructuralName16868 encodes the full grouping
// unambiguously: every policy member is length-prefixed
// (<len>:<raw>), members join with ",", chains join with ";", so
// no two distinct groupings (hyphens inside names included) can
// ever flatten to the same name. This is the structural identity
// also used for collision keys.
func redistOrStructuralName16868(chains [][]string) string {
	var cb strings.Builder
	for ci, chain := range chains {
		if ci > 0 {
			cb.WriteString(";")
		}
		for mi, name := range chain {
			if mi > 0 {
				cb.WriteString(",")
			}
			fmt.Fprintf(&cb, "%d:%s", len(name), name)
		}
	}
	return cb.String()
}

// redistOrRouteMapName16868 names the cross-chain OR map. Readable
// form when it fits under the 96-byte generated-name bound; over
// budget it falls back to a bounded hash form over the structural
// identity (same 64-bit digest discipline as inlinePrefixListName),
// so the route-map name token itself can never exceed FRR's
// 128-byte limit however long the policy names are.
func redistOrRouteMapName16868(bgp *config.BGPConfig, po *config.PolicyOptionsConfig, self, node, proto string) string {
	chains := redistOrChains16868(bgp, po, self, node, proto)
	structural := redistOrStructuralName16868(chains)
	suffix := "-xpf-or" + ReservedChainSuffix + "-" + normalizedRedistProtocol(proto) + config.ReservedRedistSuffix
	readable := structural + suffix
	if len(readable) <= 96 {
		return readable
	}
	sum := sha256.Sum256([]byte(structural))
	var digest [16]byte
	hex.Encode(digest[:], sum[:8])
	return "xpf-or-" + string(digest[:]) + suffix
}

func (m *Manager) bgpPolicyRedistEntriesAt14586(policies []string, po *config.PolicyOptionsConfig, self, node string) []redistEntry {
	// Flat-set callers (origination detection, single-policy tests)
	// keep the chain resolver over the sorted set as one chain.
	return m.redistBGPUnionEntries16868(policies, po, self, node)
}

// redistReferencedNodes14380 collects the (self, node) pairs at which
// a policy-statement is actually referenced by a redistribute-backed
// export, so the per-source maps generatePolicyOptions defines and the
// collision belt guards cover exactly the nodes whose attachments name
// them. IGP exports (OSPF/OSPFv3/RIP/IS-IS, global and per-instance)
// contribute their (self, node) pair; #14586 BGP exports contribute
// ("bgp", "bgp") AND ("bgp", "bgp-ipv6") — a defined policy in an
// effective BGP export chain now also renders as a filtered
// `redistribute … route-map <policy>-<proto>-xpf-redist` per family,
// so its per-source maps (incl. a no-from policy's expanded set) must
// be defined at both BGP nodes.
func redistReferencedNodes14380(fc *FullConfig) map[string][][2]string {
	out := make(map[string][][2]string)
	if fc == nil {
		return out
	}
	po := fc.PolicyOptions
	add := func(name, self, node string) {
		if name == "" || !isDefinedPolicyStatement(name, po) {
			return
		}
		for _, p := range out[name] {
			if p[0] == self && p[1] == node {
				return
			}
		}
		out[name] = append(out[name], [2]string{self, node})
	}
	walk := func(ospf *config.OSPFConfig, ospfv3 *config.OSPFv3Config, bgp *config.BGPConfig, rip *config.RIPConfig, isis *config.ISISConfig) {
		if ospf != nil {
			for _, e := range ospf.Export {
				add(e, "ospf", "ospf")
			}
		}
		if ospfv3 != nil {
			for _, e := range ospfv3.Export {
				add(e, "ospf6", "ospf6")
			}
		}
		if bgp != nil {
			// #14586: the union of effective export chains (global +
			// per-neighbor) at both BGP family nodes.
			for _, name := range bgpExportPolicies14586(bgp, po) {
				add(name, "bgp", "bgp")
				add(name, "bgp", "bgp-ipv6")
			}
		}
		if rip != nil {
			for _, e := range rip.Redistribute {
				add(e, "rip", "rip")
			}
		}
		if isis != nil {
			for _, e := range isis.Export {
				add(e, "isis", "isis")
			}
		}
	}
	walk(fc.OSPF, fc.OSPFv3, fc.BGP, fc.RIP, fc.ISIS)
	for _, inst := range fc.Instances {
		walk(inst.OSPF, inst.OSPFv3, inst.BGP, inst.RIP, inst.ISIS)
	}
	return out
}

// redistReferencedProtocols14380 returns, per policy-statement, the
// union of per-source protocols over the nodes that actually
// reference it: the explicit set (for unreferenced-node map
// definitions) plus, at each referencing node, the node-filtered
// set — explicit tokens filtered by self/family (#15011) and, for
// a no-from term, the whole node-fitting domain.
func redistReferencedProtocols14380(ps *config.PolicyStatement, nodes [][2]string) []string {
	seen := make(map[string]bool)
	for _, proto := range redistProtocols(ps) {
		seen[proto] = true
	}
	for _, nd := range nodes {
		for _, proto := range redistProtocolsForNode(ps, nd[0], nd[1]) {
			seen[proto] = true
		}
	}
	out := make([]string, 0, len(seen))
	for proto := range seen {
		out = append(out, proto)
	}
	sort.Strings(out)
	return out
}

func applyQNHMetricRouteMap11447(export string, metrics *qnhMetricScope11447, entries []redistEntry, resolvedAsPolicy bool, self string) {
	if metrics == nil {
		return
	}
	routeMap := ""
	// #14369: a defined policy-statement named `static` resolves through
	// the policy branch, so its static entries take the policy QNH map;
	// the bare-protocol staticMap applies only to the bare-token reading.
	if export == "static" && knownRedistProtocol(export) && !resolvedAsPolicy {
		routeMap = metrics.staticMap
	} else {
		routeMap = metrics.policyMaps[export]
		if routeMap != "" {
			if ctx, ok := redistVariantForNode16864(self, self); ok && !ctx.isis {
				routeMap = qnhMetricPolicyVariantRouteMap11447(routeMap, ctx)
			}
		}
	}
	if routeMap == "" {
		return
	}
	for i := range entries {
		if entries[i].proto == "static" {
			entries[i].routeMap = routeMap
		}
	}
}

// guardedStaticRouteMap15158 returns the route-map a static entry must
// attach so the tagged cluster defaults are denied: the entry's own
// filtered map when it has one (that map carries the tag deny in cluster
// mode), else the generated deny-tag guard map.
func guardedStaticRouteMap15158(e redistEntry) string {
	if e.routeMap != "" {
		return e.routeMap
	}
	return clusterNull0DenyRouteMap15158
}

func formatRedistEntries(entries []redistEntry) string {
	var sb strings.Builder
	for _, e := range entries {
		routeMap := e.routeMap
		if e.clusterMode && e.proto == "static" {
			routeMap = guardedStaticRouteMap15158(e)
		}
		if routeMap == "" {
			fmt.Fprintf(&sb, " redistribute %s\n", sanitizeFRRValue(e.proto))
			continue
		}
		fmt.Fprintf(&sb, " redistribute %s route-map %s\n", sanitizeFRRValue(e.proto), frrName(routeMap))
	}
	return sb.String()
}

// resolveRedistributeChainCluster15158 renders a whole IGP export
// chain as one redistribute line per source (#15156) with the #15158
// cluster flag threaded onto every entry, including the composed
// multi-policy entries whose maps are guarded in
// renderRedistComposedMap15156. With <2 defined policies it is
// byte-identical to resolving each export singly.
func (m *Manager) resolveRedistributeChainCluster15158(chain []string, po *config.PolicyOptionsConfig, self string, clusterMode bool, metrics ...*qnhMetricScope11447) string {
	if countDefined15156(chain, po) < 2 {
		var b strings.Builder
		for _, e := range chain {
			b.WriteString(m.resolveRedistributeCluster15158(e, po, self, nil, clusterMode, metrics...))
		}
		return b.String()
	}
	entries := m.redistChainEntries15156(chain, po, self, self)
	if len(metrics) > 0 && metrics[0] != nil {
		m.applyQNHChain15156(chain, metrics[0], entries)
	}
	for i := range entries {
		entries[i].clusterMode = clusterMode
	}
	return formatRedistEntries(entries)
}

func (m *Manager) resolveISISRedistributeChain(chain []string, po *config.PolicyOptionsConfig, isisLevel string, metrics ...*qnhMetricScope11447) string {
	return m.resolveISISRedistributeChainCluster15158(chain, po, isisLevel, false, metrics...)
}

// resolveISISRedistributeChainCluster15158 is
// resolveISISRedistributeChain with the #15158 cluster flag threaded
// onto every entry.
func (m *Manager) resolveISISRedistributeChainCluster15158(chain []string, po *config.PolicyOptionsConfig, isisLevel string, clusterMode bool, metrics ...*qnhMetricScope11447) string {
	if countDefined15156(chain, po) < 2 {
		var b strings.Builder
		for _, e := range chain {
			b.WriteString(m.resolveISISRedistributeCluster15158(e, po, isisLevel, nil, clusterMode, metrics...))
		}
		return b.String()
	}
	entries := m.redistChainEntries15156(chain, po, "isis", "isis")
	if len(metrics) > 0 && metrics[0] != nil {
		m.applyQNHChain15156(chain, metrics[0], entries)
	}
	for i := range entries {
		entries[i].clusterMode = clusterMode
	}
	return isisRedistributeLines(entries, isisLevel)
}

func countDefined15156(chain []string, po *config.PolicyOptionsConfig) int {
	n := 0
	for _, e := range chain {
		if isDefinedPolicyStatement(e, po) {
			n++
		}
	}
	return n
}

// applyQNHChain15156 rewrites only single-policy (or bare) static entries
// to their QNH metric map, preserving per-policy scoping; a composed
// multi-policy static entry keeps its composed map (metric overlay for
// composed chains is deferred — see docs/log/15156.md).
func (m *Manager) applyQNHChain15156(chain []string, metrics *qnhMetricScope11447, entries []redistEntry) {
	for i := range entries {
		if entries[i].proto != "static" {
			continue
		}
		if strings.Contains(entries[i].routeMap, ReservedChainSuffix) {
			continue
		}
		if entries[i].routeMap == "" {
			if metrics.staticMap != "" {
				entries[i].routeMap = metrics.staticMap
			}
			continue
		}
		for _, name := range chain {
			if entries[i].routeMap == redistProtocolRouteMapName(name, "static") {
				if rm := metrics.policyMaps[name]; rm != "" {
					entries[i].routeMap = rm
				}
			}
		}
	}
}

// resolveISISRedistribute renders an export in isisd's grammar (#9666):
//
//	redistribute <ipv4|ipv6> <proto> <level-1|level-2> [route-map X]
//
// isisd installs only that form (isis_cli.c isis_redistribute_cmd). The
// address-family keyword and the level are mandatory, so the OSPF-shaped
// `redistribute <proto>` resolveRedistribute renders was rejected for EVERY
// IS-IS export, and one rejected line fails the whole managed reload (#9510).
//
// The families come from the source's lib/route_types.txt columns
// (frrRedistSourceAFI): ospf/rip are IPv4 only, ospf6/ripng IPv6 only, the
// rest both. xpf enables both `ip router isis` and `ipv6 router isis` on its
// circuits (#8450), so a dual-family source is redistributed into both.
//
// The levels come from the router's is-type, through the same canonicalizer
// the is-type line uses (#8446): level-1 -> level-1; level-1-2 -> one line per
// level, since a router in both levels redistributes into both and each FRR
// line names one; everything else -> the narrow level-2 default.
func (m *Manager) resolveISISRedistribute(export string, po *config.PolicyOptionsConfig, isisLevel string, _ map[string]bool, metrics ...*qnhMetricScope11447) string {
	return m.resolveISISRedistributeCluster15158(export, po, isisLevel, nil, false, metrics...)
}

// resolveISISRedistributeCluster15158 is resolveISISRedistribute with the
// #15158 cluster flag threaded onto every entry.
func (m *Manager) resolveISISRedistributeCluster15158(export string, po *config.PolicyOptionsConfig, isisLevel string, _ map[string]bool, clusterMode bool, metrics ...*qnhMetricScope11447) string {
	entries := m.redistributeEntries(export, po, "isis", metrics...)
	for i := range entries {
		entries[i].clusterMode = clusterMode
	}
	return isisRedistributeLines(entries, isisLevel)
}

func isisRedistributeLines(entries []redistEntry, isisLevel string) string {
	level, ok := config.CanonicalISISLevel(isisLevel)
	if !ok {
		level = config.DefaultISISLevel
	}
	var levels []string
	switch level {
	case "level-1":
		levels = []string{"level-1"}
	case "level-1-2":
		levels = []string{"level-1", "level-2"}
	default:
		levels = []string{"level-2"}
	}
	var sb strings.Builder
	for _, e := range entries {
		afi, known := frrRedistSourceAFI[e.proto]
		if !known {
			afi = afiBoth
		}
		for _, fam := range []struct {
			bit  redistAFI
			name string
		}{{afiV4, "ipv4"}, {afiV6, "ipv6"}} {
			if afi&fam.bit == 0 {
				continue
			}
			for _, lv := range levels {
				routeMap := e.routeMap
				if e.isis && routeMap != "" {
					if fam.bit == afiV6 {
						routeMap += "-isis-v6"
					} else {
						routeMap += "-isis-v4"
					}
				}
				if e.clusterMode && e.proto == "static" {
					variantEntry := e
					variantEntry.routeMap = routeMap
					routeMap = guardedStaticRouteMap15158(variantEntry)
				}
				if routeMap == "" {
					fmt.Fprintf(&sb, " redistribute %s %s %s\n", fam.name, sanitizeFRRValue(e.proto), lv)
				} else {
					fmt.Fprintf(&sb, " redistribute %s %s %s route-map %s\n", fam.name, sanitizeFRRValue(e.proto), lv, frrName(routeMap))
				}
			}
		}
	}
	return sb.String()
}

func (m *Manager) redistributeEntries(export string, po *config.PolicyOptionsConfig, self string, metrics ...*qnhMetricScope11447) []redistEntry {
	entries := m.redistributeEntriesAt(export, po, self, self)
	if len(metrics) > 0 {
		applyQNHMetricRouteMap11447(export, metrics[0], entries, isDefinedPolicyStatement(export, po), self)
	}
	return entries
}

// resolveBGPIPv6Redistribute renders a BGP bare-token export into
// `address-family ipv6 unicast` (#9667). It applies the same self and policy
// rules as resolveRedistribute under router bgp, but filters sources by the
// grammar installed in that address family ("bgp-ipv6"), and indents the lines
// one level deeper to sit inside the block.
func (m *Manager) resolveBGPIPv6Redistribute(export string, po *config.PolicyOptionsConfig, _ map[string]bool) string {
	return m.resolveBGPIPv6RedistributeCluster15158(export, po, nil, false)
}

// resolveBGPIPv6RedistributeCluster15158 is resolveBGPIPv6Redistribute
// with the #15158 cluster flag threaded onto every entry.
func (m *Manager) resolveBGPIPv6RedistributeCluster15158(export string, po *config.PolicyOptionsConfig, _ map[string]bool, clusterMode bool) string {
	entries := m.redistributeEntriesAt(export, po, "bgp", "bgp-ipv6")
	for i := range entries {
		entries[i].clusterMode = clusterMode
	}
	return indentFRRLines(formatRedistEntries(entries), " ")
}

func indentFRRLines(s, prefix string) string {
	if s == "" {
		return s
	}
	lines := strings.SplitAfter(s, "\n")
	var sb strings.Builder
	for _, l := range lines {
		if l == "" {
			continue
		}
		sb.WriteString(prefix)
		sb.WriteString(l)
	}
	return sb.String()
}

// redistributeEntriesAt is redistributeEntries with the render node separate
// from the router identity: self decides the self-redistribute drop, node
// selects the redistribute grammar a source must fit (#9667, #9510).
func (m *Manager) redistributeEntriesAt(export string, po *config.PolicyOptionsConfig, self, node string) []redistEntry {
	// #14369: a DEFINED policy-statement wins over the bare-protocol
	// reading (the Junos reading, and the BGP renderer's reading in
	// protocols_render.go). Look up the RAW export name, before the
	// bare-token canonicalization below, so a policy literally
	// named `direct` (or any protocol keyword) is honored as a policy;
	// the bare-token reading applies only when no such policy exists.
	// #14376 canonicalization therefore happens AFTER this lookup and
	// only on the bare-token path: a defined policy name is never
	// rewritten, and an unknown lenient-path name still misses both
	// branches by its exact name and reaches skip-and-warn below.
	if po != nil && po.PolicyStatements != nil {
		if ps, ok := po.PolicyStatements[export]; ok {
			protocols := make(map[string]bool)
			skipped := false
			hasNoFromTerm := false
			for _, term := range ps.Terms {
				if term == nil {
					continue
				}
				// A term with no `from protocol` matches routes from
				// every source (redistPolicyForProtocol), so a term
				// that can accept contributes the whole keyword
				// domain below, filtered exactly like an explicit
				// term: self excluded, redistSourceFitsNode(proto,
				// node) required. #14698: a no-from REJECT term is a
				// pure filter — it enrols no source, though it still
				// rides in any enrolled source's map via
				// redistPolicyForProtocol.
				if len(term.FromProtocols) == 0 {
					if termCanAcceptForRedist14698(term) {
						hasNoFromTerm = true
					}
					continue
				}
				// #14698: a reject term's `from protocol` is a match
				// condition, never a redistribution request; only
				// terms that can accept enrol their sources. The
				// reject term itself is preserved in the per-source
				// map by redistPolicyForProtocol, so its filtering
				// is unchanged for enrolled sources.
				if !termCanAcceptForRedist14698(term) {
					continue
				}
				for _, rawProto := range term.FromProtocols {
					// #14698: unknown lenient-path tokens enrol
					// nothing — only the knownRedistProtocol
					// allowlist may become a redistribute source.
					if !knownRedistProtocol(rawProto) {
						continue
					}
					expanded := config.CanonicalSourceProtocols(rawProto)
					matchedAny := false
					for _, kw := range expanded {
						proto := normalizedRedistProtocol(kw)
						// Skip a policy term that matches the enclosing
						// protocol's own routes — `redistribute ospf
						// route-map X` under `router ospf` is self-
						// redistribution and FRR rejects it (#2943).
						if self != "" && proto == self {
							skipped = true
							continue
						}
						// #9510: a term whose source is outside the enclosing
						// router's address family is dropped here, at the use
						// site. The same policy stays valid under a router
						// whose grammar lists that source.
						if !redistSourceFitsNode(proto, node) {
							if len(expanded) == 1 {
								slog.Warn("FRR redistribute policy term skipped: source protocol is not in this router's address family",
									"policy", export, "protocol", self, "source", proto)
							}
							skipped = true
							continue
						}
						protocols[proto] = true
						matchedAny = true
					}
					if !matchedAny && len(expanded) > 1 {
						slog.Warn("FRR redistribute policy term skipped: source protocol is not in this router's address family",
							"policy", export, "protocol", self, "source", normalizedRedistProtocol(rawProto))
					}
				}
			}
			if hasNoFromTerm {
				// #14380: a no-from term expands over every source
				// that fits this node (redistProtocolsForNode), so a
				// protocol-less or mixed policy yields the union.
				for _, proto := range redistProtocolsForNode(ps, self, node) {
					protocols[proto] = true
				}
			}
			// #14698: prune permit-dominated sources (redistProtocols-
			// Filtered already drops them on the expansion path; this
			// covers explicit-only enrollment, e.g. a bgp source whose
			// every applying term rejects).
			for proto := range protocols {
				if redistFilterPermitDominated14698(ps, proto) {
					delete(protocols, proto)
				}
			}
			if len(protocols) > 0 {
				sorted := make([]string, 0, len(protocols))
				for p := range protocols {
					sorted = append(sorted, p)
				}
				sort.Strings(sorted)
				entries := make([]redistEntry, 0, len(sorted))
				for _, proto := range sorted {
					e := redistEntry{proto: proto, routeMap: redistProtocolRouteMapName(export, proto)}
					if ctx, ok := redistVariantForNode16864(self, node); ok {
						if ctx.isis {
							e.isis = true
						} else {
							e.routeMap += "-" + ctx.variant
						}
					}
					entries = append(entries, e)
				}
				return entries
			}
			if skipped {
				// Every `from protocol` was filtered above, as self or as
				// another address family. "has no `from protocol`" would send
				// the operator looking for a term that already exists.
				slog.Warn("FRR redistribute export skipped: no `from protocol` in the policy-statement applies under this router",
					"policy", export, "protocol", self)
				return nil
			}
			// Defined policy-statement with no source at this node
			// (no terms at all). Nothing valid to redistribute here.
			// Skip + warn rather than emit the FRR-invalid
			// `redistribute <policy>` line that would degrade the
			// managed-section reload (#2223).
			slog.Warn("FRR redistribute export skipped: policy-statement has no applicable source protocol under this router",
				"policy", export,
				"hint", "redistribute requires a source protocol; add `from protocol <proto>` to the policy or use a bare protocol token")
			return nil
		}
	}

	// #14376: canonicalize a bare protocol token ONCE, before the
	// self/AFI gates and emission. knownRedistProtocol
	// (config.RoutingProtocolResolvable) resolves case-variant and
	// padded spellings — `BGP`, `OSPF6`, ` bgp` — by trimming and
	// lower-casing, so it ADMITS them; but the self check
	// (`export == self`), the AFI check (redistSourceFitsNode, keyed
	// by canonical keywords), and the emitted token below previously
	// compared and rendered the RAW export string, so `export BGP`
	// under `router bgp` bypassed the self-redistribute drop,
	// `export OSPF6` under `router ospf` bypassed the family filter,
	// and the renderer wrote `redistribute BGP` — a token FRR
	// rejects, failing the whole managed reload. FRRRoutingProtocolKeyword
	// also maps Junos `direct` to FRR `connected` (#2144), subsuming
	// the former direct-only special case. This runs only after the
	// #14369 defined-policy lookup above, so a policy named e.g.
	// `direct` or `static` is never rewritten here.
	if kw, ok := config.FRRRoutingProtocolKeyword(export); ok {
		export = kw
	}
	if knownRedistProtocol(export) {
		// A protocol can never redistribute itself: FRR rejects
		// `redistribute ospf` under `router ospf` (etc.), and ONE
		// rejected line degrades the WHOLE managed reload (#1880/#2223).
		// Drop the self-redistribute rather than poison the section
		// (#2943). self is "" for callers with no enclosing protocol.
		if self != "" && export == self {
			slog.Warn("FRR redistribute export skipped: protocol cannot redistribute itself",
				"protocol", self)
			return nil
		}
		// #9510: the source must also be in a family the enclosing router's
		// redistribute grammar lists (redistribute_afi_9510.go).
		if !redistSourceFitsNode(export, node) {
			slog.Warn("FRR redistribute export skipped: source protocol is not in this router's address family",
				"protocol", self, "source", export)
			return nil
		}
		// #8597 (muse-004 K87): sanitized for PARITY, not because this site is
		// reachable with a dirty operand.
		//
		// This branch is gated by knownRedistProtocol above — an ALLOWLIST,
		// which is the stronger belt — so a control byte can never arrive here.
		// Measured: knownRedistProtocol("static\n x") is false. The belt is
		// here so the file has no unbelted `redistribute %s` interpolation for
		// a future audit to have to reason about, and so a future change that
		// widens the allowlist does not silently open the hole.
		//
		// The two-operand site below is the one that WAS reachable.
		return []redistEntry{{proto: export}}
	}

	// Unknown token: neither a known protocol nor a defined policy-statement
	// (a name that slipped past the strict validator on a tolerant load /
	// peer-sync path). Never emit a bare `redistribute <name>` — it has no
	// valid source protocol and would be rejected by frr-reload, degrading
	// the entire managed reload (#2223).
	slog.Warn("FRR redistribute export skipped: not a known protocol or defined policy-statement",
		"export", export,
		"hint", "use a known protocol (connected/static/ospf/bgp/rip/isis/kernel) or a defined policy-statement with a `from protocol`")
	return nil
}

// isDefinedPolicyStatement reports whether name resolves to a defined
// policy-statement in policyOptions. This is the SAME predicate the
// commit-time validator uses (checkRedist/checkPolicyRef in
// pkg/config/compiler_validate_strict.go) to distinguish a route-map-out
// reference from a bare redistribute protocol token. A defined
// policy-statement renders as `route-map <name> out`; anything else (a
// bare protocol token, or a typo that slipped past the strict validator on
// a lenient load/HA-sync path) goes to resolveRedistribute.
func isDefinedPolicyStatement(name string, po *config.PolicyOptionsConfig) bool {
	if po == nil || po.PolicyStatements == nil {
		return false
	}
	_, ok := po.PolicyStatements[name]
	return ok
}
