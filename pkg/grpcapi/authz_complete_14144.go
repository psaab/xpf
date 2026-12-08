package grpcapi

import (
	"context"
	"strings"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
)

// #14144: Complete disclosure.
//
// Complete was priced at PermView and classified as a config-mode method
// (#9633), so authorizeRPCCommand exempted it from the operational regexes,
// and authorizeRPCConfigMutation never saw it (configMutationLineFor returns
// ok=false for a completion request, so it fell through to Load/Rollback
// handling and returned nil). Neither *-configuration nor *-commands was ever
// consulted. Yet the handler returns live-config-derived candidates — zone,
// policy, address-book, application, interface and VRF names together with
// their configured descriptions and CIDRs — built by valueProvider and by the
// cmdtree DynamicFns from ActiveConfig. A PermView class with
// deny-configuration "^security" (or deny-commands "^show configuration")
// could therefore enumerate exactly the subtree those gates conceal from
// ShowConfig/Set, one Tab press at a time.
//
// The fix is at the DATA SOURCE, not the RPC price: raising Complete to
// PermConfig would take tab completion away from every read-only operator,
// including for paths they may read. Instead, when the admitted principal's
// class carries regexes, live values are offered only for paths those regexes
// allow, and the cmdtree walkers receive a nil config (their providers are
// nil-safe by contract, #5196) when the completed command is denied. Schema
// keywords — the public grammar, available in the shipped docs — are still
// offered for allowed parent paths, so completion stays usable; a candidate
// whose consumed path is itself denied is not offered at all. Fail-closed
// throughout: an invalid regex, an unidentified principal, or a class-less
// principal suppresses live values, mirroring the interceptor's posture
// (which denies such callers before the handler in production; the handler
// posture keeps direct/in-process calls safe too).

// #14708 (D15-03): the #14144 gate above adjudicated only the CURSOR path,
// but a ValueHint reads a FIXED hierarchy regardless of where the cursor
// sits — ValueHintInterfaceName enumerates cfg.Interfaces from an OSPF,
// BGP, routing-instance or zone cursor; ValueHintPolicyAddress enumerates
// the global address book from a policy-match cursor. A class denying
// ^interfaces (or ^security address-book) therefore still received the
// denied subtree's names, descriptions and CIDRs from any allowed cursor.
// config.HintRoots maps each hint to the canonical config path(s) whose subtree
// its values are drawn from; wrapProvider requires EVERY root to be
// allowed in addition to the cursor path. Roots are stated in the same
// space-joined spelling the *-configuration regexes match (the form the
// operator writes in `set …` / `show configuration …`), so an anchored
// deny on the owning subtree fires here exactly as it does at its home
// cursor. PolicyName is deliberately absent: its values come from the
// zone pair named in the cursor path itself (or the global policy list
// under … policies global), so the cursor-path check already prices the
// exact subtree read. UnitNumber likewise reads the interface named in
// the cursor path under interfaces. PolicyAddress/PolicyApp also offer
// built-in literals (any, any-ipv4, predefined junos-* names): those are
// public catalogue data, not configured values, but gating the whole
// hint on the owning subtree is the fail-closed reading — a class denied
// the address book loses the slot's live completions entirely rather
// than receiving a filtered view that still confirms the slot exists.

// completionAuth is the admitted principal's regex posture for one Complete
// call, resolved once from the same snapshot the interceptor used.
type completionAuth struct {
	ctx            context.Context
	unrestricted   bool // superuser, or a legacy direct (non-RPC) caller path
	canConfigure   bool // principal holds PermConfig (or legacy direct caller)
	identified     bool
	hasClass       bool
	cfg            *config.Config
	confRules      config.CompiledLoginRegexes
	confRestricted bool
	confErr        bool
	opRules        config.CompiledLoginRegexes
	opRestricted   bool
	opErr          bool
}

// legacyCompletionAuth is the posture for the direct completeConfigPairs /
// completeOperationalPairs entry points used by in-process callers and tests:
// no principal exists on that path, and the pre-#14144 behaviour (schema plus
// live values from the store) is preserved there. The RPC handler never uses
// it — it resolves completionAuthFor from the admitted principal.
func legacyCompletionAuth() completionAuth {
	return completionAuth{unrestricted: true, canConfigure: true}
}

func (s *Server) completionAuthFor(ctx context.Context) completionAuth {
	p, identified := s.completionPrincipal(ctx)
	if identified && p.Superuser {
		return completionAuth{ctx: ctx, unrestricted: true, canConfigure: true, identified: true}
	}
	a := completionAuth{ctx: ctx, identified: identified, hasClass: p.Class != ""}
	if !identified || p.Class == "" {
		return a
	}
	cfg := s.activeConfig()
	a.cfg = cfg
	if cfg == nil {
		// Cannot evaluate the class's rules — fail closed for live values.
		a.confErr = true
		a.opErr = true
		return a
	}
	a.canConfigure = authz.Authorize(cfg, p, config.PermConfig) == nil
	if rules, ok, err := config.ConfigurationLoginRegexesFor(cfg, p.Class); err != nil {
		a.confErr = true
	} else {
		a.confRules, a.confRestricted = rules, ok
	}
	if rules, ok, err := config.OperationalLoginRegexesFor(cfg, p.Class); err != nil {
		a.opErr = true
	} else {
		a.opRules, a.opRestricted = rules, ok
	}
	return a
}

func (s *Server) completionPrincipal(ctx context.Context) (authz.Principal, bool) {
	if ctx == nil {
		return authz.Principal{}, false
	}
	if p, ok := authorizedPrincipalFromContext(ctx); ok {
		return p, true
	}
	if _, ok := ctx.Value(connPeerKey{}).(*connPeer); ok {
		return principalFromContext(ctx, s.activeConfig()), true
	}
	return authz.Principal{}, false
}

// liveAllowed reports whether any live-config-derived value may be offered.
func (a completionAuth) liveAllowed() bool {
	if a.unrestricted {
		return true
	}
	return a.identified && a.hasClass && a.cfg != nil && !a.confErr && !a.opErr
}

// providerPathAllowed adjudicates one ValueProvider call: path is the config
// path consumed so far (e.g. [security zones security-zone]).
func (a completionAuth) providerPathAllowed(path []string) bool {
	if a.unrestricted {
		return true
	}
	if !a.liveAllowed() {
		return false
	}
	if !a.confRestricted || len(path) == 0 {
		return true
	}
	return a.configPathFormsAllowed(path)
}

// configPathFormsAllowed reports whether every effective spelling of
// path (including `groups <name>` unwrapping, #15942) is allowed by the
// *-configuration rules.
func (a completionAuth) configPathFormsAllowed(path []string) bool {
	if !a.confRestricted {
		return true
	}
	for _, p := range config.EffectiveConfigPaths(path) {
		if len(p) == 0 {
			continue
		}
		if !a.confRules.Evaluate(strings.Join(p, " ")).Allowed {
			return false
		}
	}
	return true
}

// showConfigCandidateAllowed reports whether completing candidate under
// `show configuration <path>` is permitted by the class's operational
// *-commands rules across every effective spelling and intermediate prefix
// (#19371).
func (a completionAuth) showConfigCandidateAllowed(path []string, candidate string) bool {
	if !a.opRestricted {
		return true
	}
	withCand := make([]string, len(path)+1)
	copy(withCand, path)
	withCand[len(path)] = candidate
	return config.ShowConfigCommandAllowed(a.opRules, withCand)
}

// filterShowConfigCandidates drops live `show configuration <path>` candidates
// denied by the class's operational *-commands rules (#19371).
func (a completionAuth) filterShowConfigCandidates(path []string, cands []config.SchemaCompletion) []config.SchemaCompletion {
	if !a.opRestricted || len(cands) == 0 {
		return cands
	}
	out := make([]config.SchemaCompletion, 0, len(cands))
	for _, sc := range cands {
		if a.showConfigCandidateAllowed(path, sc.Name) {
			out = append(out, sc)
		}
	}
	return out
}

func (a completionAuth) sessionID() string {
	if a.ctx == nil {
		return ""
	}
	return connSessionID(a.ctx)
}

// wrapProvider returns the value provider Complete may use: live values
// filtered per-candidate by config.ProvideValuesAuthorized (#19371) and, for
// `show configuration <path>`, by the class's operational *-commands rules;
// schema placeholders remain intact otherwise.
//
// allowCandidate gates access to an uncommitted candidate (#19500):
// operational completion (ConfigMode=false, e.g. `show configuration <path>`)
// MUST pass false so PermView and operational callers always draw from
// ActiveConfig without consulting or compiling any uncommitted candidate.
// Config-mode completion (ConfigMode=true) passes true, which still requires
// PermConfig (`a.canConfigure`) and session-lock ownership via
// CandidateConfigForCompletionAs.
func (a completionAuth) wrapProvider(s *Server, allowCandidate bool) config.ValueProvider {
	if a.unrestricted {
		if allowCandidate && a.canConfigure {
			sid := a.sessionID()
			return s.sessionValueProvider(sid, sid == "")
		}
		return s.activeValueProvider()
	}
	return func(hint config.ValueHint, path []string) []config.SchemaCompletion {
		if s == nil || s.store == nil || !a.providerPathAllowed(path) {
			return nil
		}
		var cfg *config.Config
		var catalogueSuppressed bool
		if allowCandidate && a.canConfigure {
			sid := a.sessionID()
			cfg, catalogueSuppressed = s.completionConfigForSession(sid, sid == "")
		} else {
			cfg = s.store.ActiveConfig()
		}
		if cfg == nil {
			return nil
		}
		cands := config.ProvideValuesAuthorized(cfg, hint, path, catalogueSuppressed, a.confRules, a.confRestricted)
		if !allowCandidate && a.opRestricted {
			return a.filterShowConfigCandidates(path, cands)
		}
		return cands
	}
}

// configPathAllowed adjudicates a consumed config path for STRUCTURAL
// (schema-keyword) completion in config mode and under
// `show configuration`: a path the class's *-configuration regexes deny
// offers no candidates at all.
func (a completionAuth) configPathAllowed(path []string) bool {
	if a.unrestricted {
		return true
	}
	if a.confErr {
		return false
	}
	if !a.confRestricted || len(path) == 0 {
		return true
	}
	return a.configPathFormsAllowed(path)
}

// showConfigPathAllowed adjudicates `show configuration <path>` completion:
// the configuration gate on the sub-path AND the operational gate on every
// effective canonical `show configuration …` command spelling (including
// `groups <g>` unwrapping and `$`-anchored ancestor denies on every
// intermediate canonical prefix, #19502, #19371).
func (a completionAuth) showConfigPathAllowed(path []string) bool {
	if a.unrestricted {
		return true
	}
	if a.ctx != nil && a.ctx.Err() != nil {
		return false
	}
	if a.opErr || !a.configPathAllowed(path) {
		return false
	}
	if a.opRestricted {
		if !config.ShowConfigCommandAllowed(a.opRules, path) {
			return false
		}
	}
	return true
}

// operationalConfigPaths delegates to the shared cmdtree.OperationalConfigPaths
// table so gRPC and CLI agree on policy/interface operational subtrees
// (#14708, #19371).
func operationalConfigPaths(words []string) []string {
	return cmdtree.OperationalConfigPaths(words)
}

// canonicalOperationalWords expands uniquely-abbreviated operational
// words to their canonical spelling before any regex is judged
// (#15942 H1-02, #19502): delegates to cmdtree.CanonicalizeCompletionWords
// so the gRPC admission gate, gRPC data-source gate, CLI completion gate,
// and cmdtree.CompleteFromTreeWithDesc share one exact traversal through
// dynamic, typed, placeholder, and Options value slots.
func canonicalOperationalWords(words []string) []string {
	return cmdtree.CanonicalizeCompletionWords(cmdtree.OperationalTree, words)
}

// operationalAllowed reports whether live cmdtree DynamicFn values may be
// computed for an operational command prefix (canonical spelling, see
// canonicalOperationalWords). Every typed prefix is checked against the
// operational regexes (a deny on any ancestor command conceals its
// dynamic values), and the config subtrees the command's providers
// enumerate are checked against the configuration regexes: the words
// after `show` for `show …` commands (most `show …` dynamic providers
// enumerate configured objects — zones, policies, routing instances),
// and the mapped owning subtree for the non-show providers in
// operationalConfigPaths (#14708: `test policy from-zone` previously
// evaluated "policy from-zone", which no ^security deny matches, and
// leaked zone names).
func (a completionAuth) operationalAllowed(words []string) bool {
	if a.unrestricted {
		return true
	}
	if a.ctx != nil && a.ctx.Err() != nil {
		return false
	}
	if !a.liveAllowed() {
		return false
	}
	if len(words) == 0 || len(words) > maxCompleteWords {
		return false
	}
	totalBytes := 0
	for _, w := range words {
		totalBytes += len(w)
		if totalBytes > maxCompleteLineBytes {
			return false
		}
	}
	canon := canonicalOperationalWords(words)
	if len(canon) == 0 {
		return false
	}
	var full string
	if a.opRestricted || (a.confRestricted && len(canon) > 1 && canon[0] == "show") {
		full = strings.Join(canon, " ")
	}
	if a.opRestricted {
		// Evaluate the full canonical form before walking prefixes, and slice
		// each prefix directly from full (O(1) memory per prefix, #19220).
		if !a.opRules.Evaluate(full).Allowed {
			return false
		}
		end := 0
		for i := 0; i < len(canon)-1; i++ {
			if a.ctx != nil && a.ctx.Err() != nil {
				return false
			}
			if i > 0 {
				end++
			}
			end += len(canon[i])
			if !a.opRules.Evaluate(full[:end]).Allowed {
				return false
			}
		}
	}
	if a.confRestricted && len(canon) > 1 {
		if canon[0] == "show" {
			if !a.confRules.Evaluate(full[len(canon[0])+1:]).Allowed {
				return false
			}
		}
		for _, root := range operationalConfigPaths(canon) {
			if !a.confRules.Evaluate(root).Allowed {
				return false
			}
		}
	}
	return true
}

// treeConfig returns the config the cmdtree walkers may draw dynamic values
// from for operational words (including `run ...` in config mode), or nil
// when live values are denied there. Operational commands query active
// runtime state, never another session's uncommitted candidate (#19500).
func (a completionAuth) treeConfig(s *Server, words []string) *config.Config {
	if s == nil || s.store == nil {
		return nil
	}
	if !a.operationalAllowed(words) {
		return nil
	}
	return s.store.ActiveConfig()
}

// completeOperationalTree completes words against cmdtree.OperationalTree with
// per-candidate dynamic authorization via cmdtree.CompleteFromTreeWithDescAuth
// (#19371).
func (a completionAuth) completeOperationalTree(s *Server, words []string, partial string) []cmdtree.Candidate {
	cfg := a.treeConfig(s, words)
	if a.unrestricted {
		return cmdtree.CompleteFromTreeWithDesc(cmdtree.OperationalTree, words, partial, cfg)
	}
	return cmdtree.CompleteFromTreeWithDescAuth(
		cmdtree.OperationalTree, words, partial, cfg,
		a.confRules, a.confRestricted,
		a.opRules, a.opRestricted,
	)
}
