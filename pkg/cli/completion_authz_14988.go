package cli

import (
	"strings"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
)

// #14988 (D37-03): TAB completion, `?` context help and the `help`
// command bypassed checkPermission, checkCommandRegex and
// ConfigurationLoginRegexesFor, leaking live ActiveConfig values.
// The gRPC Complete RPC was gated for the same disclosure in
// #14144/#14708/#14952; this is the on-box twin. The gate is at the
// DATA SOURCE, mirroring completionAuth there:
//
//   - coarse: a candidate whose command the class cannot run
//     (checkPermission on the candidate's full command line, plus a
//     canonical-prefix retry for partials) is not offered. Config-mode
//     candidates require the class to be able to enter configure at
//     all; `run …` candidates are priced as operational commands.
//   - *-commands: live cmdtree DynamicFn values are computed from a
//     nil config when any typed operational prefix is denied (nil-safe
//     providers, #5196), and `show configuration …` candidates are
//     withheld when the canonical command is denied.
//   - *-configuration: live valueProvider values are offered only for
//     allowed consumed paths (cursor AND the hint's owning subtree,
//     #14708); a denied consumed config path offers no candidates.
//
// Fail closed throughout: an unknown class, or a class whose regexes
// do not compile, gets no live values and (for the coarse gate, which
// checkPermission already denies) no candidates. An unset class (the
// legacy no-RBAC mode) and a class with no regexes in a family are
// untouched by that family, so neighbouring legitimate completion is
// bit-identical.

// completionAuthz is the session class's posture for one completion,
// resolved once per completion call from ActiveConfig.
type completionAuthz struct {
	unrestricted   bool // unset class: legacy no-RBAC mode
	identified     bool // class name is non-empty
	cfg            *config.Config
	confRules      config.CompiledLoginRegexes
	confRestricted bool
	confErr        bool
	opRules        config.CompiledLoginRegexes
	opRestricted   bool
	opErr          bool
}

func (c *CLI) completionAuthz() completionAuthz {
	if c != nil {
		// #16071: completions price the CURRENT class, not a stale one.
		c.refreshUserClass()
	}
	if c == nil || c.UserClass() == "" {
		return completionAuthz{unrestricted: true}
	}
	a := completionAuthz{identified: true}
	if c.store != nil {
		a.cfg = c.store.ActiveConfig()
	}
	if a.cfg == nil {
		// No snapshot to evaluate against: suppress live values. The
		// coarse gate still applies (it resolves built-ins with nil cfg).
		a.confErr = true
		a.opErr = true
		return a
	}
	if rules, ok, err := config.ConfigurationLoginRegexesFor(a.cfg, c.UserClass()); err != nil {
		a.confErr = true
	} else {
		a.confRules, a.confRestricted = rules, ok
	}
	if rules, ok, err := config.OperationalLoginRegexesFor(a.cfg, c.UserClass()); err != nil {
		a.opErr = true
	} else {
		a.opRules, a.opRestricted = rules, ok
	}
	return a
}

// liveAllowed reports whether any live-config-derived value may be offered.
func (a completionAuthz) liveAllowed() bool {
	if a.unrestricted {
		return true
	}
	return a.identified && a.cfg != nil && !a.confErr && !a.opErr
}

// --- coarse permission gate -------------------------------------------

// operationalCandidateAllowed reports whether the class may run the
// operational command that candidate `name` at consumed `words` would
// start. The candidate command is judged as typed and, when that does
// not resolve, by canonical prefix expansion — the same two spellings
// checkPermission's abbreviation handling covers.
func (c *CLI) operationalCandidateAllowed(a *completionAuthz, words []string, name string) bool {
	if a.unrestricted {
		return true
	}
	parts := append(append([]string(nil), words...), name)
	if c.checkPermission(parts) == nil {
		return true
	}
	// A partial candidate/word may not resolve yet; expand via the shared
	// completion canonicalizer (#19502) so abbreviated leading verbs and
	// post-value keywords (`sh sec pol from dmz to untrust pol`, `pi h rou`)
	// are judged by their canonical command rather than failing on value words.
	if canon := cmdtree.CanonicalizeCompletionWords(operationalTree, parts); len(canon) > 0 {
		return c.checkPermission(canon) == nil
	}
	// `?` (dispatchOperational's help verb) is not a command; never offer
	// help verbs as candidates (they are not in the trees, but stay safe).
	return false
}

// filterOperationalCandidates drops candidates the coarse gate denies.
// Static keywords for an allowed command survive; only the command
// word itself is priced (its live values are priced separately).
func (c *CLI) filterOperationalCandidates(a *completionAuthz, words []string, cands []completionCandidate) []completionCandidate {
	if a.unrestricted || len(cands) == 0 {
		return cands
	}
	out := make([]completionCandidate, 0, len(cands))
	for _, cand := range cands {
		if c.operationalCandidateAllowed(a, words, cand.name) {
			out = append(out, cand)
		}
	}
	return out
}

// --- *-configuration gate ----------------------------------------------

// Hint roots are the shared config.HintRoots table (#16160, #14708).

// configPathFormsAllowed reports whether every effective spelling of
// path (including `groups <name>` unwrapping, #15942) is allowed by the
// *-configuration rules.
func (a completionAuthz) configPathFormsAllowed(path []string) bool {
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
func (a completionAuthz) showConfigCandidateAllowed(path []string, candidate string) bool {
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
func (a completionAuthz) filterShowConfigCandidates(path []string, cands []config.SchemaCompletion) []config.SchemaCompletion {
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

// wrapValueProvider returns the provider completions may use: live values
// filtered per-candidate by config.ProvideValuesAuthorized (#19371) and, for
// `show configuration <path>`, by the class's operational *-commands rules.
// Operational completion (`show configuration <path>`, including `run show
// configuration <path>`) passes allowCandidate=false so it always reads
// ActiveConfig without consulting or compiling any uncommitted candidate
// (#19500).
func (c *CLI) wrapValueProvider(a *completionAuthz, allowCandidate bool) config.ValueProvider {
	if a.unrestricted {
		if allowCandidate {
			return c.valueProvider
		}
		return c.activeValueProvider
	}
	return func(hint config.ValueHint, path []string) []config.SchemaCompletion {
		if c == nil || c.store == nil || !a.liveAllowed() {
			return nil
		}
		if a.confRestricted && len(path) > 0 && !a.configPathFormsAllowed(path) {
			return nil
		}
		var cfg *config.Config
		var catalogueSuppressed bool
		if allowCandidate {
			cfg, catalogueSuppressed = c.completionConfig()
		} else {
			cfg = c.store.ActiveConfig()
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

// configPathAllowed adjudicates a consumed config path for structural
// completion in config mode and under `show configuration`: a denied
// path offers no candidates at all. Edit-path tokens are prepended by
// the caller (the effective cursor).
func (a completionAuthz) configPathAllowed(path []string) bool {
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

// showConfigPathAllowed additionally evaluates every effective canonical
// `show configuration …` command spelling (including `groups <g>` unwrapping
// and `$`-anchored ancestor denies on every intermediate canonical prefix,
// #19502, #19371) against the operational regexes.
func (a completionAuthz) showConfigPathAllowed(path []string) bool {
	if a.unrestricted {
		return true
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

// --- *-commands gate for operational live values -----------------------

// operationalConfigPaths14988 delegates to the shared
// cmdtree.OperationalConfigPaths table so CLI and gRPC cannot drift
// (#14708, #19371).
func operationalConfigPaths14988(words []string) []string {
	return cmdtree.OperationalConfigPaths(words)
}

// canonicalOperationalWords expands uniquely-abbreviated operational
// words to their canonical spelling before any regex is judged
// (#15942 H1-02, #19502): delegates to cmdtree.CanonicalizeCompletionWords
// so the CLI gate, gRPC gates, and cmdtree.CompleteFromTreeWithDesc share
// one exact traversal through dynamic, typed, placeholder, and Options
// value slots.
func canonicalOperationalWords(words []string) []string {
	return cmdtree.CanonicalizeCompletionWords(operationalTree, words)
}

const (
	// maxCompleteLineBytes and maxCompleteWords mirror pkg/grpcapi's fail-closed
	// completion ceilings (#19220) so CLI live-value prefix evaluation stays
	// bounded in memory and CPU on oversized token slices.
	maxCompleteLineBytes = 8192
	maxCompleteWords     = 256
)

func (a completionAuthz) operationalLiveAllowed(words []string) bool {
	if a.unrestricted {
		return true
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
		for _, root := range operationalConfigPaths14988(canon) {
			if !a.confRules.Evaluate(root).Allowed {
				return false
			}
		}
	}
	return true
}

// treeConfigFor returns the config the cmdtree walkers may draw dynamic
// values from for operational words (including `run ...` in config mode),
// or nil when live values are denied there. Operational commands query
// active runtime state, never an uncommitted candidate (#19500).
func (c *CLI) treeConfigFor(a *completionAuthz, words []string) *config.Config {
	if c == nil || c.store == nil {
		return nil
	}
	if !a.operationalLiveAllowed(words) {
		return nil
	}
	return c.store.ActiveConfig()
}

// completeOperationalTree completes words against operationalTree with
// per-candidate dynamic authorization via cmdtree.CompleteFromTreeWithDescAuth
// (#19371).
func (c *CLI) completeOperationalTree(a *completionAuthz, words []string, partial string) []completionCandidate {
	cfg := c.treeConfigFor(a, words)
	if a.unrestricted {
		return completeFromTreeWithDesc(operationalTree, words, partial, cfg)
	}
	treeCands := cmdtree.CompleteFromTreeWithDescAuth(
		operationalTree, words, partial, cfg,
		a.confRules, a.confRestricted,
		a.opRules, a.opRestricted,
	)
	candidates := make([]completionCandidate, 0, len(treeCands))
	for _, tc := range treeCands {
		candidates = append(candidates, completionCandidate{name: tc.Name, desc: tc.Desc})
	}
	return candidates
}

// --- shared candidate computation (TAB + `?`) --------------------------

// inConfigModeForCompletion reports whether TAB/`?` completion and its
// config snapshot should use configuration mode rather than operational
// mode (#19278). When another session holds the config lock (gRPC, REST,
// or a reserved system holder), the console stays at its operational
// prompt and must offer operational completions backed by ActiveConfig.
// Ownerless store.EnterConfigure() (holder == "") remains in config mode
// for legacy in-process test fixtures.
func (c *CLI) inConfigModeForCompletion() bool {
	if c == nil || c.store == nil {
		return false
	}
	holder, locked := c.store.ConfigHolder()
	if !locked {
		return false
	}
	if holder == localConfigSessionID {
		return true
	}
	return holder == "" && (c.UserClass() == "" || c.checkPermission([]string{"configure"}) == nil)
}

// completeForHelp computes completion candidates for consumed `words`
// plus `partial`, gated. It is the ONE computation both
// cliCompleter.Do (TAB) and the `?` listener in Run use, so the two
// cannot drift into disagreeing about what a class may see.
func (c *CLI) completeForHelp(words []string, partial string) []completionCandidate {
	auth := c.completionAuthz()
	if c.inConfigModeForCompletion() {
		return c.completeConfigGated(&auth, words, partial)
	}
	return c.completeOperationalGated(&auth, words, partial)
}

func (c *CLI) completeOperationalGated(a *completionAuthz, words []string, partial string) []completionCandidate {
	// "show configuration <path>" — delegate sub-path to config schema.
	if subPath, ok := showConfigurationSubPath(words); ok {
		// #20374 (#14988 residual): enforce coarse operational permission
		// (PermView) before querying or returning live config schema values,
		// matching gRPC Complete's PermView floor and filterOperationalCandidates.
		if !a.unrestricted {
			showCmd := append([]string{"show", "configuration"}, subPath...)
			if c.checkPermission(showCmd) != nil {
				return nil
			}
		}
		subPath = config.ResolveConsumedSetPathPrefixForAuthz(subPath)
		if !a.showConfigPathAllowed(subPath) {
			return nil
		}
		schemaCompletions := config.CompleteSetPathWithValues(subPath, c.wrapValueProvider(a, false))
		if schemaCompletions != nil {
			var candidates []completionCandidate
			for _, sc := range schemaCompletions {
				if partial == "" || strings.HasPrefix(sc.Name, partial) {
					candidates = append(candidates, completionCandidate{name: sc.Name, desc: sc.Desc})
				}
			}
			if len(candidates) > 0 {
				return candidates
			}
		}
		// Fall through to the tree walk (gRPC parity: an empty schema
		// answer still offers tree keywords for an allowed path).
	}
	candidates := c.completeOperationalTree(a, words, partial)
	return c.filterOperationalCandidates(a, words, candidates)
}

func (c *CLI) completeConfigGated(a *completionAuthz, words []string, partial string) []completionCandidate {
	// Coarse: config-mode candidates require entering configure.
	// `run …` candidates are operational and priced there instead.
	isRun := len(words) > 0 && words[0] == "run"
	if !a.unrestricted && !isRun {
		if c.checkPermission([]string{"configure"}) != nil {
			return nil
		}
	}
	cands := c.completeConfigWithDescAuth(a, words, partial)
	if a.unrestricted {
		return cands
	}
	if isRun {
		return c.filterOperationalCandidates(a, words[1:], cands)
	}
	return cands
}

// completeConfigWithDescAuth is completeConfigWithDesc with the gated
// provider / tree config / path checks.
func (c *CLI) completeConfigWithDescAuth(a *completionAuthz, words []string, partial string) []completionCandidate {
	if len(words) == 0 {
		return filterTreeCandidates(configTopLevel, partial)
	}
	resolvedTop, ok := resolveUniqueTreePrefix(configTopLevel, words[0])
	if !ok {
		if len(words) == 1 {
			return filterTreeCandidates(configTopLevel, words[0])
		}
		return nil
	}
	switch resolvedTop {
	case "set", "delete", "activate", "deactivate", "show", "edit":
		// Effective cursor: prepend edit path BEFORE resolving consumed
		// set-path tokens (#14716, #15237 A53-06, #19502) so relative
		// abbreviations under `[edit security]` (`set polici from-zone ...`)
		// resolve in their true schema subtree and ambiguous trailing tokens
		// still expand leading prefixes (`sec po`).
		rawPath := words[1:]
		if c.store != nil {
			if ep := c.store.GetEditPath(); len(ep) > 0 {
				rawPath = append(append([]string(nil), config.NormalizeEditPathTokens(ep)...), rawPath...)
			}
		}
		effective := config.ResolveConsumedSetPathPrefixForAuthz(rawPath)
		if !a.configPathAllowed(effective) {
			return nil
		}
		schemaCompletions := config.CompleteSetPathWithValues(effective, c.wrapValueProvider(a, true))
		if schemaCompletions == nil {
			return nil
		}
		var candidates []completionCandidate
		for _, sc := range schemaCompletions {
			if strings.HasPrefix(sc.Name, partial) {
				candidates = append(candidates, completionCandidate{name: sc.Name, desc: sc.Desc})
			}
		}
		return candidates
	case "run":
		return c.completeOperationalGated(a, words[1:], partial)
	case "commit", "load":
		if len(words) == 1 {
			node := configTopLevel[resolvedTop]
			if node == nil || node.Children == nil {
				return nil
			}
			var candidates []completionCandidate
			for name, child := range node.Children {
				if strings.HasPrefix(name, partial) {
					candidates = append(candidates, completionCandidate{name: name, desc: child.Desc})
				}
			}
			return candidates
		}
		return nil
	default:
		return nil
	}
}

// --- help ---------------------------------------------------------------

// filteredOperationalHelp returns the operational help candidates the
// class may see (`?`/`help` at the top level).
func (c *CLI) filteredOperationalHelp() []completionCandidate {
	auth := c.completionAuthz()
	return c.filterOperationalCandidates(&auth, nil, treeHelpCandidates(operationalTree))
}

// filteredConfigHelp returns the config-mode help candidates the class
// may see: none when the class cannot enter configure.
func (c *CLI) filteredConfigHelp() []completionCandidate {
	auth := c.completionAuthz()
	if !auth.unrestricted && c.checkPermission([]string{"configure"}) != nil {
		return nil
	}
	return treeHelpCandidates(configTopLevel)
}
