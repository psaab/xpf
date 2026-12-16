package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrDPDKDataplaneRetired is the sentinel error returned at commit
// time when a configuration sets `system dataplane-type dpdk`. External
// API consumers (gRPC orchestration, REST wrappers, CLI tooling) can
// match this with errors.Is rather than substring-searching the wrapped
// error text. The wrapped form is preserved verbatim so the operator-
// facing migration message remains stable; see #1525.
//
// Mirrors the runtime-side dataplane.ErrDPDKBackendRetired sentinel
// introduced by #1527 so the config-time and runtime layers both expose
// structured rejections.
var ErrDPDKDataplaneRetired = errors.New(
	"the DPDK dataplane backend has been retired; " +
		"use 'set system dataplane-type userspace' " +
		"(see #1525)")

// ErrEBPFDataplaneRetired is the sentinel error returned at commit
// time when a configuration sets `system dataplane-type ebpf`. The
// parse path still accepts the token as a legal value so that
// `load merge` / `load override` of a pre-retirement configuration
// does not syntax-error; this strict validator is what tells the
// operator to migrate.
//
// Mirrors the runtime-side dataplane.ErrEBPFBackendRetired sentinel
// introduced by #1476 so the config-time and runtime layers both
// expose structured rejections. The verbatim message must remain
// stable for downstream tooling that matches by text.
var ErrEBPFDataplaneRetired = errors.New(
	"the legacy eBPF dataplane backend has been retired; " +
		"use 'set system dataplane-type userspace' " +
		"(see #1373)")

// duplicateBlockMergeWarning9023 formats the explicit context recorded by the
// merge walk. Keeping the fields structured avoids reparsing token boundaries
// and lets each unnamed fold identify its instance/group scope (#12123/#12120).
func duplicateBlockMergeWarning9023(merge duplicateBlockMerge9023) string {
	if merge.kind == duplicateBlockMergeUnnamed9023 {
		switch {
		case merge.parent == "" && merge.keyword == "protocols":
			return "duplicate top-level `protocols` containers were merged in source order (#12120)"
		case merge.parent == "routing-instances":
			site := "routing-instances " + diagnosticMergeName9023(merge.name)
			if merge.group != "" {
				site = "groups " + diagnosticMergeName9023(merge.group) + " / " + site
			}
			return "duplicate unnamed `" + merge.keyword + "` containers under " +
				site + " were merged in source order (#12043)"
		case merge.parent == "interface-routes" && merge.keyword == "rib-group":
			return "duplicate unnamed `rib-group` containers under `" +
				duplicateMergeSite9023(merge, "routing-options interface-routes") +
				"` were merged in source order (#12120)"
		case merge.parent == "rib":
			return "duplicate unnamed `static` containers under `" +
				duplicateMergeSite9023(merge, "rib") +
				"` were merged in source order (#12120)"
		case merge.parent == "protocols":
			return "duplicate unnamed `" + merge.keyword + "` containers under `" +
				duplicateMergeSite9023(merge, "protocols") +
				"` were merged in source order (#12120)"
		case merge.parent == "routing-options":
			return "duplicate unnamed `routing-options " + merge.keyword +
				"` containers under " + duplicateMergeSite9023(merge, "routing-options") +
				" were merged in source order (#12120)"
		}
	}
	var message string
	if merge.kind == duplicateBlockMergeContainer9023 && merge.parent == "routing-instances" {
		message = "duplicate `routing-instances` containers were merged in source order (#9023)"
	} else if merge.kind == duplicateBlockMergeNamed9023 && merge.parent == "routing-instances" {
		message = "duplicate routing-instance definition `" + diagnosticMergeName9023(merge.name) +
			"` was merged into one typed instance in source order (#11459/#9023)"
	} else if merge.kind == duplicateBlockMergeNamed9023 && merge.parent == "rib-groups" {
		message = "duplicate rib-group definition `" + diagnosticMergeName9023(merge.name) +
			"` was merged into one rib-group in source order (#11791)"
	} else {
		what := merge.parent
		if merge.keyword != "" {
			what = strings.TrimSpace(what + " " + merge.keyword)
		}
		if merge.name != "" {
			what = strings.TrimSpace(what + " " + merge.name)
		}
		message = "duplicate block `" + what + "` — the repeated statements were merged into the " +
			"first occurrence (#9023); previously the later block replaced the earlier " +
			"one and its configuration was discarded"
	}
	return duplicateMergeScopedWarning9023(message, merge)
}

func duplicateMergeSite9023(merge duplicateBlockMerge9023, parent string) string {
	site := parent
	if location := duplicateMergeLocation9023(merge); location != "" {
		site = location + " " + site
	}
	return site
}

func duplicateMergeLocation9023(merge duplicateBlockMerge9023) string {
	var parts []string
	if merge.group != "" {
		parts = append(parts, "groups "+diagnosticMergeName9023(merge.group))
	}
	if merge.scope != "" {
		parts = append(parts, merge.scope)
	}
	return strings.Join(parts, " / ")
}

func duplicateMergeScopedWarning9023(message string, merge duplicateBlockMerge9023) string {
	location := duplicateMergeLocation9023(merge)
	if location == "" {
		return message
	}
	issue := strings.LastIndex(message, " (#")
	if issue < 0 {
		return message + " under " + location
	}
	return message[:issue] + " under " + location + message[issue:]
}

func diagnosticMergeName9023(name string) string {
	if strings.ContainsAny(name, " \t\r\n\"'") {
		return fmt.Sprintf("%q", name)
	}
	return name
}

// CompileConfig converts a parsed ConfigTree AST into a typed Config struct.
// It clones the tree before expansion so the original tree is not mutated.
func CompileConfig(tree *ConfigTree) (*Config, error) {
	return compileTree(tree, strictCompileOpts(), nil)
}

// CompileConfigWithCurrentClusterPrimary is CompileConfig with the
// persisted signing primary supplied for the #16025 staged-rotation
// exception (fold 2). current is the *Config active immediately before
// the candidate (configstore passes its compiled active config), or nil
// for a fresh candidate. Only the cluster-auth gate reads it.
//
// The #18744 placeholder gate judges iff current is non-nil. Callers that
// know more about the commit (configstore: whether the store has ever
// committed, and whether this is the bootstrap import) use
// CompileConfigJudgingPlaceholders instead.
func CompileConfigWithCurrentClusterPrimary(tree *ConfigTree, current *Config) (*Config, error) {
	return CompileConfigJudgingPlaceholders(tree, current, current != nil)
}

// CompileConfigForNodeWithCurrentClusterPrimary is the node-aware form.
func CompileConfigForNodeWithCurrentClusterPrimary(tree *ConfigTree, nodeID int, current *Config) (*Config, error) {
	return CompileConfigForNodeJudgingPlaceholders(tree, nodeID, current, current != nil)
}

// CompileConfigJudgingPlaceholders is CompileConfigWithCurrentClusterPrimary
// with the #18744 decision made by the caller. judge true refuses a published
// placeholder that is not in current's accepted set; with current nil, that
// set is empty, so any placeholder is refused. judge false leaves the
// placeholder warning-only.
func CompileConfigJudgingPlaceholders(tree *ConfigTree, current *Config, judge bool) (*Config, error) {
	return CompileConfigJudgingPlaceholdersWithPackedTailGate18771(tree, current, judge, false)
}

// CompileConfigJudgingPlaceholdersWithPackedTailGate18771 is the narrow
// configstore promotion core. Existing public wrappers pin eligibility false.
func CompileConfigJudgingPlaceholdersWithPackedTailGate18771(tree *ConfigTree, current *Config, judge, eligible bool) (*Config, error) {
	cfg, _, err := CompileConfigJudgingPlaceholdersDrops18771(tree, current, judge, eligible)
	return cfg, err
}

// CompileConfigJudgingPlaceholdersDrops18771 is
// CompileConfigJudgingPlaceholdersWithPackedTailGate18771 plus the
// gate's adjudicated findings, for the enforcement refusal path.
// Existing wrappers discard the findings.
func CompileConfigJudgingPlaceholdersDrops18771(tree *ConfigTree, current *Config, judge, eligible bool) (*Config, []PackedTailGateFinding18771, error) {
	opts := currentClusterOpts(current)
	opts.judgePlaceholders18744 = judge
	opts.packedTailGateEligible18771 = eligible
	return compileTreeWithDerivedObserver18771(tree, opts, nil, nil)
}

// CompileConfigForNodeJudgingPlaceholders is the node-aware form.
func CompileConfigForNodeJudgingPlaceholders(tree *ConfigTree, nodeID int, current *Config, judge bool) (*Config, error) {
	return CompileConfigForNodeJudgingPlaceholdersWithPackedTailGate18771(tree, nodeID, current, judge, false)
}

// CompileConfigForNodeJudgingPlaceholdersWithPackedTailGate18771 is the
// node-aware configstore promotion core.
func CompileConfigForNodeJudgingPlaceholdersWithPackedTailGate18771(tree *ConfigTree, nodeID int, current *Config, judge, eligible bool) (*Config, error) {
	cfg, _, err := CompileConfigForNodeJudgingPlaceholdersDrops18771(tree, nodeID, current, judge, eligible)
	return cfg, err
}

// CompileConfigForNodeJudgingPlaceholdersDrops18771 is the node-aware
// Drops form; see CompileConfigJudgingPlaceholdersDrops18771.
func CompileConfigForNodeJudgingPlaceholdersDrops18771(tree *ConfigTree, nodeID int, current *Config, judge, eligible bool) (*Config, []PackedTailGateFinding18771, error) {
	opts := currentClusterOpts(current)
	opts.judgePlaceholders18744 = judge
	opts.packedTailGateEligible18771 = eligible
	return compileTreeWithDerivedObserver18771(tree, opts, &nodeID, nil)
}

// currentClusterOpts builds the compileOpts carrying the active config's
// cluster-key state: the trimmed signing primary for the #16025 fold-2
// exception and the exact-byte accepted set {primary, additional} for the
// #16858 transition interlock. Both are derived from the same current config
// so the two gates can never be fed different views of "active". Keys are
// held only for equality checks and never logged or rendered.
func currentClusterOpts(cfg *Config) compileOpts {
	opts := strictCompileOpts()
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return opts
	}
	k := strings.TrimSpace(cfg.Chassis.Cluster.ControlLinkAuthKey.Reveal())
	opts.currentClusterPrimary16025 = &k
	accepted := &clusterAcceptedKeys16858{
		primary:    cfg.Chassis.Cluster.ControlLinkAuthKey.Reveal(),
		additional: cfg.Chassis.Cluster.ControlLinkAuthKeyAlt.Reveal(),
	}
	if accepted.primary != "" || accepted.additional != "" {
		opts.currentClusterAccepted16858 = accepted
	}
	return opts
}

// currentClusterPrimary returns the trimmed active signing primary, or
// nil when there is no active cluster config. Retained as the test seam
// for the #16025 fold-2 helper shape.
func currentClusterPrimary(cfg *Config) *string {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	k := strings.TrimSpace(cfg.Chassis.Cluster.ControlLinkAuthKey.Reveal())
	return &k
}

// CompileConfigLenient is CompileConfig with the tolerant-path
// downgrades enabled (#1798 control-char sanitize-in-place, lenient
// VRRP track duplicates). Use on TOLERANT paths that compile an
// already-active / already-persisted config the operator did not just
// author — e.g. Store.Load of a persisted config — so an upgraded node
// boots through. MUST NOT be used on the candidate-commit path:
// commit / commit-check use the strict CompileConfig so new operator
// edits hard-reject. The node-aware sibling CompileConfigForNodeLenient
// covers the cluster paths (Store.SyncApply, peer-interface display).
// (The former #1733 equal-flow worker-cap downgrade was retired in
// #1830 (e) — the dataplane no longer caps equal-flow at 32 workers.)
func CompileConfigLenient(tree *ConfigTree) (*Config, error) {
	return compileTree(tree, lenientCompileOpts(), nil)
}

// validateWebManagementAuthStrict hard-rejects a `system services
// web-management` config that binds the REST / config API to a NON-LOOPBACK
// address without any REST authentication configured (#4047, fable-161 F-155).
//
// The REST server (pkg/api) serves the mutating config endpoints — POST
// /api/v1/config/{set,delete,commit,commit-confirmed,rollback,load,activate}
// and /api/v1/system/action — with NO auth middleware unless api-auth is set:
// pkg/api/server.go wires the auth middleware only when cfg.Auth != nil, and
// the daemon (daemon_run.go) sets apiCfg.Auth only when web-management api-auth
// carries at least one user or api-key. The default bind is loopback
// 127.0.0.1:8080 (safe); a `web-management http|https interface <mgmt-if>`
// stanza resolves to the interface's routable address (daemon_run.go ->
// resolveInterfaceAddrs), so binding off-loopback WITHOUT api-auth exposes every
// mutating config RPC to any host that can reach the management address — a
// network attacker can reconfigure the firewall unauthenticated.
//
// A non-loopback bind is signalled by a non-empty HTTPInterface or
// HTTPSInterface (the only way web-management moves the REST server off
// loopback). "Authenticated" means APIAuth carries at least one user OR
// api-key — the same predicate daemon_run.go uses to actually wire the auth
// middleware, so this gate rejects exactly the configs that would bind
// unauthenticated. HTTPS is covered too: transport encryption without
// authentication still lets any reachable client mutate config.
//
// Strict on the commit / commit-check path (hard-reject). Downgraded to a
// cfg.Warnings entry on the tolerant load / peer-sync paths
// (lenientWebManagementAuth) so an already-persisted or peer-synced config that
// an older binary accepted still BOOTS (#1960 fail-closed-on-load). The daemon's
// runtime bind path independently CLAMPS a non-loopback + no-auth bind back to
// loopback (part B, daemon_run.go), so the leniently-loaded config is preserved
// but not left exposed — the operator adds api-auth and recommits to restore the
// non-loopback bind.
func validateWebManagementAuthStrict(cfg *Config) error {
	if cfg == nil || cfg.System.Services == nil || cfg.System.Services.WebManagement == nil {
		return nil
	}
	wm := cfg.System.Services.WebManagement
	authed := apiAuthHasUsableCredential(wm.APIAuth)
	// #16072: the loopback /metrics gate needs a credential to check against.
	// Without one the runtime snapshot is nil and dynamicAuthMiddleware passes
	// every request through, so the gate would be silently inert. Reject at
	// strict commit; the tolerant path downgrades this with the rest of the
	// web-management auth family.
	if wm.APIAuth != nil && wm.APIAuth.MetricsRequireAuth && !authed {
		return fmt.Errorf("system services web-management api-auth metrics-require-auth requires at least one usable api-auth credential — without one there is no credential for loopback /metrics to require, so the gate would be silently inert; configure `set system services web-management api-auth {user <name> password <pw> | api-key <key>}` or remove metrics-require-auth (#16072)")
	}
	// An API-auth credential is never accepted over the clear HTTP leg. The
	// runtime disables that leg when it sees api-auth; reject the explicit
	// configuration at strict commit and downgrade it to a warning on tolerant
	// load/peer-sync (#10826).
	if wm.HTTP && authed {
		return fmt.Errorf("system services web-management HTTP is cleartext and cannot serve api-auth credentials; disable HTTP and use HTTPS (#10826)")
	}
	var binds []string
	if wm.HTTPInterface != "" {
		binds = append(binds, fmt.Sprintf("http interface %q", wm.HTTPInterface))
	}
	if wm.HTTPSInterface != "" {
		binds = append(binds, fmt.Sprintf("https interface %q", wm.HTTPSInterface))
	}
	if len(binds) == 0 {
		return nil // loopback bind (default) — safe without auth
	}
	// #5636: an EMPTY Basic password or empty api-key is NOT a valid
	// credential — a quoted-empty secret (`password ""` / `api-key ""`) parses
	// as a credential row but authenticates any request that presents the empty
	// value, so it must not satisfy the off-loopback auth gate. Count only
	// USABLE credentials here; the daemon runtime independently filters empty
	// and below-minimum secrets, and strict commit has already rejected them.
	if authed {
		return nil
	}
	return fmt.Errorf(
		"system services web-management binds the REST/config API off-loopback (%s) without api-auth — the REST API is UNAUTHENTICATED, so an off-loopback bind exposes the mutating config endpoints (set / commit / rollback / system action) to the network; configure `set system services web-management api-auth {user <name> password <pw> | api-key <key>}` or remove the interface binding to keep the API on loopback (#4047)",
		strings.Join(binds, ", "))
}

// validateWebManagementTLSCertificateStrict keeps custom TLS credentials an
// all-or-nothing, unambiguous web-management setting. The tolerant config-load
// path reports the same error as a warning so an older committed config does
// not prevent the management lifeline from starting.
func validateWebManagementTLSCertificateStrict(cfg *Config) error {
	if cfg == nil || cfg.System.Services == nil || cfg.System.Services.WebManagement == nil {
		return nil
	}
	wm := cfg.System.Services.WebManagement
	certSet := strings.TrimSpace(wm.TLSCertificate) != ""
	keySet := strings.TrimSpace(wm.TLSPrivateKey) != ""
	if certSet != keySet {
		return fmt.Errorf("system services web-management https requires both certificate and private-key paths")
	}
	if certSet && wm.SystemGeneratedCert {
		return fmt.Errorf("system services web-management https must choose either a custom certificate/private-key pair or system-generated-certificate")
	}
	return nil
}

// apiAuthHasUsableCredential reports whether an api-auth stanza carries at
// least one NON-EMPTY credential: a user with a non-empty password, or a
// non-empty api-key. An empty Basic password or empty api-key is never a valid
// credential — wiring it would let a request presenting `username:` (no
// password) or an empty Bearer/X-API-Key token authenticate — so it must not
// count as "authenticated" for the off-loopback bind gate (#5636). Mirrors the
// runtime credential wiring in daemon_run.go and the empty-secret rejection in
// pkg/api/auth.go.
func apiAuthHasUsableCredential(a *APIAuthConfig) bool {
	if a == nil {
		return false
	}
	for _, u := range a.Users {
		if u != nil && u.Password.Reveal() != "" {
			return true
		}
	}
	for _, k := range a.APIKeys {
		if k.Reveal() != "" {
			return true
		}
	}
	for _, k := range a.Keys {
		if k != nil && k.Secret.Reveal() != "" {
			return true
		}
	}
	return false
}

// validateAPIAuthNoEmptySecretsStrict rejects a `system services web-management
// api-auth` stanza that carries an EMPTY Basic password or an EMPTY api-key. A
// quoted-empty secret (`password ""` / `api-key ""`) parses as a real
// credential row: without this gate the compiler stores it, daemon_run.go wires
// it into the runtime AuthConfig, and the middleware's constant-time compare
// matches a request that presents the empty value (`username:` with no
// password, or a `Bearer `/empty X-API-Key token). On an OFF-loopback bind that
// is an authentication bypass — any reachable client authenticates with an
// empty secret (#5636, codex-review-181 M28). An empty secret is never a valid
// credential regardless of bind, so reject it at strict commit / commit-check.
// Downgraded to a warning on the tolerant load / peer-sync path
// (lenientWebManagementAuth) so an already-persisted config still BOOTS (#1960);
// the empty credential is independently dropped at runtime wiring
// (daemon_run.go) and rejected by the middleware (pkg/api/auth.go), so it never
// becomes an active credential.
func validateAPIAuthNoEmptySecretsStrict(cfg *Config) error {
	if cfg == nil || cfg.System.Services == nil || cfg.System.Services.WebManagement == nil {
		return nil
	}
	wm := cfg.System.Services.WebManagement
	if wm.APIAuth == nil {
		return nil
	}
	for _, u := range wm.APIAuth.Users {
		if u != nil && u.Password.Reveal() == "" {
			return fmt.Errorf(
				"system services web-management api-auth user %q has an empty password — an empty Basic secret is not a valid credential and would authenticate any request presenting `%s:` with no password (an auth bypass on an off-loopback bind); set a non-empty password or remove the user (#5636)",
				u.Username, u.Username)
		}
	}
	for _, k := range wm.APIAuth.APIKeys {
		if k.Reveal() == "" {
			return fmt.Errorf(
				"system services web-management api-auth has an empty api-key — an empty api-key is not a valid credential and would authenticate any request presenting an empty Bearer / X-API-Key token (an auth bypass on an off-loopback bind); set a non-empty api-key or remove it (#5636)")
		}
	}
	for _, k := range wm.APIAuth.Keys {
		if k != nil && k.Secret.Reveal() == "" {
			return fmt.Errorf("system services web-management api-auth key %q has an empty secret (#5636)", k.Name)
		}
	}
	return nil
}

// validateAPIAuthCredentialsStrict requires a bounded lifetime and a known
// login class for every REST credential. Missing class inherits the
// least-privilege default; missing expiry never becomes an immortal credential.
func validateAPIAuthCredentialsStrict(cfg *Config) error {
	if cfg == nil || cfg.System.Services == nil || cfg.System.Services.WebManagement == nil {
		return nil
	}
	auth := cfg.System.Services.WebManagement.APIAuth
	if auth == nil {
		return nil
	}
	defaultClass := auth.DefaultClass
	if defaultClass == "" {
		defaultClass = "read-only"
	}
	now := time.Now()
	validate := func(kind, name, class string, expires time.Time) error {
		if class == "" {
			class = defaultClass
		}
		if _, known := ResolveClassPermissions(cfg, class); !known {
			return fmt.Errorf("system services web-management api-auth %s %q refers to unknown login class %q", kind, name, class)
		}
		if expires.IsZero() {
			return fmt.Errorf("system services web-management api-auth %s %q requires an expires date (#10826)", kind, name)
		}
		if !now.Before(expires) {
			return fmt.Errorf("system services web-management api-auth %s %q has expired; choose a future expiry date (#10826)", kind, name)
		}
		return nil
	}
	for _, user := range auth.Users {
		if user == nil {
			continue
		}
		expires := user.ExpiresAt
		if expires.IsZero() {
			expires = auth.DefaultExpiresAt
		}
		if err := validate("user", user.Username, user.Class, expires); err != nil {
			return err
		}
	}
	for i := range auth.APIKeys {
		if err := validate("api-key", fmt.Sprintf("%d", i+1), defaultClass, auth.DefaultExpiresAt); err != nil {
			return err
		}
	}
	for _, key := range auth.Keys {
		if key == nil {
			continue
		}
		expires := key.ExpiresAt
		if expires.IsZero() {
			expires = auth.DefaultExpiresAt
		}
		if err := validate("key", key.Name, key.Class, expires); err != nil {
			return err
		}
	}
	return nil
}

// compileTree is the single compile orchestrator behind the four public
// entry points (#16167, formerly the twin
// orchestrators). nodeID is the node-scope selector:
// nil compiles the generic union-of-groups verdict (no node identity
// stamped, ${node} expanded through the #15031 node0-fallback pass);
// a non-nil pointer compiles that node's scoped view (its ${node} group
// expanded, NodeID stamped for the #4329 derivations). Both branches
// must go through this one body so every pre-expansion gate and
// transform runs identically on both compile paths — a step present on
// only one of them makes cluster peers compile the same config
// differently (#8662/#8752). Never re-add a second orchestrator or a
// boolean node-scope flag: presence is carried by the pointer alone.
func compileTree(tree *ConfigTree, opts compileOpts, nodeID *int) (*Config, error) {
	cfg, _, err := compileTreeWithDerivedObserver18771(tree, opts, nodeID, nil)
	return cfg, err
}

func compileTreeWithDerivedObserver18771(tree *ConfigTree, opts compileOpts, nodeID *int, observer func(compileOpts)) (*Config, []PackedTailGateFinding18771, error) {
	var gate *packedTailGateRun18771
	if opts.packedTailGateEligible18771 && !opts.skipPackedTailGate18771 {
		gate = newPackedTailGateRun18771(opts, nodeID)
	}
	// #2008 H1: prune `inactive:`-marked subtrees BEFORE every other
	// pre-expansion gate, group expansion, and compilation. Doing it first
	// means the tunnel-id collision gate ignores inactive tunnel
	// definitions, an `inactive: apply-groups foo` suppresses the inherited
	// config, and inactive nodes inside a `groups {}` body are pruned —
	// none of the ~15 compiler files or validators ever observe an inactive
	// node. cloneForExpansion returns a fresh, freely-mutable pruned tree in a
	// single deep copy (no double-clone on the has-inactive path); the result
	// never aliases the caller's tree, so the caller retains groups/apply-groups
	// nodes for `show configuration` and ExpandGroups below mutates only our copy.
	// The strip is centralized in this shared entry so BOTH cluster nodes
	// compile the identical active set from the same persisted
	// (Inactive-flag-carrying, JSON-synced) tree — a deactivated stanza is
	// dead on both nodes, with no split-brain firewall posture.
	tree = tree.cloneForExpansion()
	// #15037: capture the any-node physical-interface set NOW, before
	// ExpandGroups below removes the groups stanza the peer node's
	// interface declarations live in.
	opts.physicalInterfaces = physicalInterfacesInTree(tree)
	if _, err := HashAPIAuthSecrets(tree); err != nil {
		return nil, nil, err
	}

	// #8662: normalize brace-elided ("compact") statements into their braced
	// shape BEFORE group expansion and every validator, so nothing downstream
	// has to know the two spellings exist. Applied at BOTH compile entry
	// points — this one and the node-aware sibling — because a normalization
	// present on only one of them would make a cluster peer compile the same
	// config differently from the node that authored it, which is the class of
	// asymmetry #8597 K51 was. Scoped to the security-relevant subset for now;
	// see compact_normalize_8662.go.
	if !opts.skipCompactNormalize {
		if gate != nil {
			normalizeCompactStanzasWithPackedTailGate18771(tree, gate)
		} else {
			normalizeCompactStanzas(tree)
		}
	}
	normalizeImplicitInetFilters9899(tree)
	// #8752: fold a repeated named-instance statement into the first
	// occurrence, on the TOLERANT path only. The strict path keeps rejecting
	// (#3473) so the operator is still told to rename; the tolerant path cannot
	// reject — it exists to boot a config already on disk — and its only other
	// option is to split the statements into two policies, which is what it does
	// today and which loses the second statement's content. Runs at BOTH compile
	// entry points for the reason the comment above gives: a transform present on
	// only one makes a peer compile the same config differently from the node
	// that authored it.
	//
	// It also WARNS rather than merging silently. The #3473 gate's lenient arm
	// exists to tell the operator their on-disk config has a duplicate; merging
	// removes the duplicate and would therefore remove the diagnostic with it,
	// swallowing exactly the information the gate was added to surface.
	var dupMergeWarnings []string
	// Issues 9023/#12043: registered duplicate containers merge on BOTH paths. The
	// routing-instances dynamic-name fold (#11459) runs before typed compilation
	// so strict and tolerant paths produce one deterministic record per name;
	// the policy fold below remains tolerant-only because strict commits reject
	// duplicate policy names.
	registeredMerges := mergeDuplicateBlocks9023(tree)
	// Keep the pre-fold tree for group conflict provenance. The main tolerant
	// fold remains pre-expansion; the clone preserves source boundaries while
	// the effective group-expanded policies are inspected below.
	var expandedPolicySourceTree *ConfigTree
	var foldWidened []foldWidenedPolicy9571
	var directActionConflicts []directTerminalActionConflict11063
	if opts.lenientDuplicatePolicyNames {
		if treeHasGroupApplications11063(tree) {
			expandedPolicySourceTree = tree.Clone()
			if hasGroupScopedDuplicateBlockMerge9023(registeredMerges) {
				stripDuplicateBlockMergeMarkers9023(expandedPolicySourceTree)
			}
		}
		var merged []string
		merged, foldWidened, directActionConflicts = mergeDuplicateNamedInstances(tree)
		for _, what := range merged {
			// The wording deliberately carries "duplicate policy name" and
			// "#3473": that is the existing contract for this diagnostic, and
			// the #3473 cell matches on it. Merging must not silently retire a
			// warning by rephrasing it.
			dupMergeWarnings = append(dupMergeWarnings,
				"duplicate policy name in `"+what+"` — the repeated statements were merged "+
					"into the first occurrence on the tolerant path so the configuration "+
					"loads as authored; a strict commit rejects the duplicate instead "+
					"(#3473/#8752)")
		}
		for _, w := range foldWidened {
			if w.semantic {
				dupMergeWarnings = append(dupMergeWarnings, foldSemanticWarning14968(w))
			} else {
				dupMergeWarnings = append(dupMergeWarnings, foldWidenedWarning9571(w))
			}
		}
	}
	if gate != nil {
		packedTailGateSnapshotPoint18771(tree, gate)
	}

	// #1873 R-B: tunnel-endpoint id collision gate. Runs on the
	// PRE-expansion tree (ExpandGroups removes the groups stanza) so
	// the check covers the UNION of tunnel names across all groups —
	// both cluster nodes accept/reject identically. Strict paths
	// hard-reject; lenient paths warn (see tunnelid.go). Read-only, so it is
	// safe to run on the soon-to-be-expanded copy.
	tunnelIDWarnings, tunnelIDErr := validateTunnelEndpointIDCollisionAST(
		tree, opts)
	if tunnelIDErr != nil {
		return nil, nil, tunnelIDErr
	}

	// #16586: reth LAG gate. Like the tunnel gate above it runs on the
	// PRE-expansion tree and unions the authored view with the node0 /
	// node1 expansions, so a reth with two or more local children per
	// node rejects identically on both cluster nodes even when the
	// children live only in per-node groups. Strict hard-rejects;
	// lenient warns (#1960). Read-only on clones.
	rethLAGWarnings, rethLAGErr := validateRethMultiChildAST(
		tree, opts.lenientRethMultiChild)
	if rethLAGErr != nil {
		return nil, nil, rethLAGErr
	}

	// #16810: ${node} distinct-IGP-identity excuse. Runs PRE-expansion
	// (the expanded tree no longer carries the groups stanza). Both
	// the generic compile (node0 fallback view) and a per-node strict
	// compile need it: neither view alone can see that the peer's
	// identity differs. Tolerant compiles only warn, so they skip
	// the both-node-views comparison. The probe is a cheap AST scan;
	// the comparison runs only when a node group actually sets an
	// IGP identity, and its inner compiles are lenient so there is
	// no recursion.
	if !opts.lenientClusterIGPIdentity16810 &&
		igpIdentityNodeViewsDistinct16810(tree) {
		opts.igpIdentityExcused16810 = true
	}

	// #3075: stable-zone-id collision gate. Like the tunnel gate above it runs
	// on the PRE-expansion tree and unions zone names across all groups (Views
	// 1/2/3, see zoneid.go) so both cluster nodes accept/reject identically.
	// Strict hard-rejects a colliding pair; lenient warns. It also returns the
	// main/node0/node1 zone names runtime quarantine decides over (#12247).
	zoneIDWarnings, zoneQuarantineNames, zoneIDErr := validateZoneIDCollisionAST(
		tree, opts.lenientZoneIDCollision)
	if zoneIDErr != nil {
		return nil, nil, zoneIDErr
	}
	// #13095: thread the runtime zone-name union into compileExpanded so it
	// stamps cfg.ZoneQuarantineNames BEFORE the zone gates read the
	// quarantine set (see the stamp site in compileExpanded).
	opts.zoneQuarantineNames = zoneQuarantineNames

	// #3855: stable routing-instance table-id collision gate. Like the zone gate
	// above it runs on the PRE-expansion tree and unions the instance names each
	// compile path's own group expansion lands (#9657), so both cluster nodes
	// accept/reject identically. Strict hard-rejects a colliding pair of routing
	// instances; lenient warns and compileRoutingInstances quarantines the later
	// instance.
	riTableIDWarnings, riTableIDErr := validateRoutingInstanceTableIDCollisionAST(
		tree, nodeID, opts.lenientRoutingInstanceTableIDCollision)
	if riTableIDErr != nil {
		return nil, nil, riTableIDErr
	}
	// #9622: reserved routing-instance name gate — same three-view name union
	// as the table-id gate above. Strict only: the lenient paths skip it and
	// compileRoutingInstances quarantines the instance with one warning.
	if !opts.lenientReservedRoutingInstanceName {
		if err := validateReservedRoutingInstanceNamesAST(tree, nodeID); err != nil {
			return nil, nil, err
		}
	}
	// #11391: strict commit verifies that every VRF-based routing instance can
	// become its derived vrf-<name> Linux device. Forwarding instances do not
	// create that device. Tolerant paths skip this gate and quarantine only
	// invalid VRF-based names in compileRoutingInstances.
	if !opts.lenientRoutingInstanceKernelName {
		if err := validateRoutingInstanceKernelNameAST(tree, nodeID); err != nil {
			return nil, nil, err
		}
	}
	// #16792: strict commit verifies that every bridge domain can become its
	// derived br-<name> Linux device (the #11391 gate covered only vrf- via
	// irb-backed domains). Tolerant paths skip this gate and quarantine only
	// invalid names in compileBridgeDomains.
	if !opts.lenientBridgeDomainKernelName {
		if err := validateBridgeDomainKernelNameAST(tree, nodeID); err != nil {
			return nil, nil, err
		}
	}

	// #5180: duplicate hierarchical named-block gate. Runs PRE-expansion on the
	// top-level stanzas (never a group body — apply-groups deep-merges rather
	// than duplicating) so an authored `groups`/`interfaces`/`screen ids-option`
	// block written twice is rejected (strict) instead of silently reduced to
	// last-writer-wins; lenient warns and keeps the historical result. It also
	// rejects a quoted-empty group/interface/screen-ids-option name (#6455). A
	// duplicate authored entirely inside an applied group body is deferred (#6455
	// Finding 1) — see dup_names_6455.go.
	dupBlockWarnings, dupBlockErr := validateDuplicateNamedBlockAST(
		tree, opts.lenientDuplicateNamedBlock)
	if dupBlockErr != nil {
		return nil, nil, dupBlockErr
	}

	// #14448/#19257: duplicate api-auth class/expires gate — see
	// validateAPIAuthDuplicateScalarAST. Inspects top-level stanzas
	// and every effective cluster-node group-expanded view; strict rejects
	// a conflicting duplicate, lenient warns and the reader keeps the last
	// value.
	apiAuthDupWarnings, apiAuthDupErr := validateAPIAuthDuplicateScalarAST(
		tree, nodeID, opts.lenientAPIAuthDuplicateScalar)
	if apiAuthDupErr != nil {
		return nil, nil, apiAuthDupErr
	}

	// #5649 (C181-M18): duplicate NAT rule-name gate — see
	// validateDuplicateNATRuleNamesAST. Pre-expansion, top-level `security`
	// stanzas only, beside the #5180 gate. Two same-named rules in one NAT
	// rule-set BOTH survive as first-match entries sharing one config identity
	// (the rule name; counter-less for NPTv6 static); strict rejects,
	// lenient warns. Also rejects a quoted-empty rule name (#6455).
	dupNATRuleWarnings, dupNATRuleErr := validateDuplicateNATRuleNamesAST(
		tree, opts.lenientDuplicateNATRuleName)
	if dupNATRuleErr != nil {
		return nil, nil, dupNATRuleErr
	}

	// #6454 (C181-M18 sibling): duplicate NAT rule-SET-name gate — see
	// validateDuplicateNATRuleSetNamesAST. The rule-SET axis one level above the
	// #5649 rule-name gate: two same-named rule-sets within one nat type
	// (source/destination/static/nat64) BOTH survive as separate first-match
	// tables sharing one name, and the CLI named-rule-set show lookup returns on
	// the first match, so the operator cannot disambiguate the two (not a
	// per-rule counter merge — NATCounterKey includes the rule name). Pre-
	// expansion, top-level `security` stanzas only, keyed by (natType, rule-set)
	// so a same-named rule-set across DIFFERENT nat types stays legitimate; strict
	// rejects, lenient warns. Also rejects a quoted-empty rule-set name (#6455).
	dupNATRuleSetWarnings, dupNATRuleSetErr := validateDuplicateNATRuleSetNamesAST(
		tree, opts.lenientDuplicateNATRuleSetName)
	if dupNATRuleSetErr != nil {
		return nil, nil, dupNATRuleSetErr
	}

	// #6455 Finding 1: the POST-expansion half of the duplicate-name gate
	// family. The three gates above scan only top-level stanzas, so a duplicate
	// authored ENTIRELY inside an applied group body — appended wholesale by
	// apply-groups, never coalesced — reaches the compiled config with both
	// instances alive while the byte-identical inline duplicate is rejected.
	// This re-runs the SAME three scanners on a group-EXPANDED clone, once per
	// cluster node (node0 AND node1) like the #5878/#5879/#6178 union gates, so
	// the fragment-coalescing false-reject that killed a per-group-body scan
	// cannot occur (the fragments are one node by then) and a peer-only `groups
	// node1` duplicate is caught. Findings the pre-expansion gates already
	// warned about are dropped so an inline duplicate reports once. See
	// dup_names_expanded_6455.go.
	dupExpandedWarnings, dupExpandedErr := validateDuplicateNamesExpandedAST(
		tree, opts.lenientDuplicateNamesExpanded,
		concatWarnings(dupBlockWarnings, dupNATRuleWarnings, dupNATRuleSetWarnings))
	if dupExpandedErr != nil {
		return nil, nil, dupExpandedErr
	}

	// #17712: compare source-NAT duplicate contexts only after group inheritance.
	// The raw inline fragments can both look unscoped even when their effective
	// contexts differ; the expanded gate also retains the #16607 duplicate
	// control for contexts that remain equal after inheritance.
	dupSNATCtxWarnings, dupSNATCtxErr := validateSourceNATDuplicateContextExpandedAST(
		tree, opts.lenientSourceNATDuplicateContext)
	if dupSNATCtxErr != nil {
		return nil, nil, dupSNATCtxErr
	}

	// #5878: numeric interface-unit alias gate (#5631) as a BOTH-NODE-effective
	// union. Runs PRE-expansion, beside the tunnel/zone/table-id gates, so a
	// peer-only `groups node1`/`${node}` alias that collides only in the
	// STANDBY node's effective view is rejected at commit even on a generic
	// (non-node) compile — the union is a pure function of the candidate and
	// verdict-identical across both nodes. Strict rejects; lenient warns
	// (#1960). See validateInterfaceUnitAliasCollisionsAST.
	unitAliasWarnings, unitAliasErr := validateInterfaceUnitAliasCollisionsAST(
		tree, opts.lenientInterfaceUnitAliasCollisions)
	if unitAliasErr != nil {
		return nil, nil, unitAliasErr
	}

	// #5879/#19587/#19725: canonical per-physical-interface QinQ / stacked-VLAN
	// validation gate — see compiler_interfaces_qinq.go. Runs PRE-expansion
	// beside the tunnel/zone/table-id/unit-alias union gates: it expands the
	// candidate once per cluster node itself (node0 AND node1) so the
	// accept/reject verdict is identical on both nodes. Valid outer (1..4094) +
	// single inner (1..4094) stacks under `flexible-vlan-tagging` commit
	// cleanly; strict hard-rejects invalid/incomplete QinQ stacks, malformed
	// `vlan-tags` (`inner-list`/`inner-range`), and standalone non-0x8100 outer
	// TPIDs, while lenient warns (#1960).
	qinqWarnings, qinqErr := validateQinQVLANStackAST(tree, opts.lenientQinQVLANStack)
	if qinqErr != nil {
		return nil, nil, qinqErr
	}

	// #6178: input-vlan-map / output-vlan-map (per-unit VLAN rewrite) honesty
	// gate — see compiler_interfaces_vlanmap.go. Runs PRE-expansion beside
	// the QinQ gate, expanding the candidate once per cluster node (node0 AND
	// node1) so a peer-only-group vlan-map is caught and the verdict is
	// HA-symmetric. Strict hard-rejects an unsupported push/pop/swap; lenient
	// warns (#1960).
	vlanMapWarnings, vlanMapErr := validateVLANMapAST(tree, opts.lenientVLANMap)
	if vlanMapErr != nil {
		return nil, nil, vlanMapErr
	}

	// #14574: vlan-id without vlan-tagging/flexible-vlan-tagging gate — see
	// compiler_interfaces_vlan_tagging.go. Runs PRE-expansion beside the
	// QinQ/vlanMap gates, expanding once per cluster node so the verdict is
	// HA-symmetric. Strict hard-rejects; lenient warns (#1960).
	vlanIDTaggingWarnings, vlanIDTaggingErr := validateVlanIDTaggingAST(tree, opts.lenientVlanIDTagging)
	if vlanIDTaggingErr != nil {
		return nil, nil, vlanIDTaggingErr
	}

	// #6662 / #6701 (#6706 review blocker): the `system login` packed-body and
	// built-in-class-shadow gates, as BOTH-NODE-effective unions. Pre-expansion
	// for the same reason as the #5878/#5879/#6178 gates above — a `groups
	// node1` login body that only the PEER's `${node}` expansion selects is
	// stripped before an expanded-view gate could see it, commits green on the
	// origin, and reaches the standby through the tolerant sync path where it
	// only warns. See compiler_system_login_gates.go.
	loginPackedWarnings, loginPackedErr := validateLoginPackedStatementsAST(
		tree, opts.lenientLoginPackedStatements)
	if loginPackedErr != nil {
		return nil, nil, loginPackedErr
	}
	loginShadowWarnings, loginShadowErr := validateLoginClassShadowsBuiltinAST(
		tree, opts.lenientLoginClassShadowsBuiltin)
	if loginShadowErr != nil {
		return nil, nil, loginShadowErr
	}
	// #11358/#12238: scheduler windows are checked across the node0 AND node1
	// effective group expansions before this compiler chooses node0 fallback.
	// Otherwise a peer-only repeated boundary, or weekday statements that a
	// peer-only group supplies separately, could escape commit validation and
	// reach the other node through sync. Fragments merged into an existing
	// weekday statement are diagnosed as one statement (#12643).
	schedulerWindowWarnings11358, schedulerUnresolvable16010, schedulerWindowErr11358 := validateSchedulerWindowPairs11358(
		tree, opts.lenientSchedulerWindowPairs11358)
	if schedulerWindowErr11358 != nil {
		return nil, nil, schedulerWindowErr11358
	}

	// Expand groups before compilation — resolve all apply-groups references.
	// TAGGED (#9854): inherited nodes carry InheritedFrom so the syslog host
	// coalescing can preserve apply-groups precedence (an inline explicit
	// scalar beats an inherited one even though expansion appends adopted
	// nodes after inline ones). The tags ride the cloneForExpansion copy made
	// above, never the caller's tree, and no reader except that coalescing
	// (plus `| display inheritance`, which re-derives them on its own clone)
	// branches on them — plain Format/validators never see them.
	//
	// nodeID selects the expansion flavor: nil runs the generic #15031
	// node0-fallback pass (expanding exactly once — a plain pass that
	// fails midway on an undefined "${node}" group has already partially
	// merged the tree, so retrying with node=node0 vars on that same tree
	// drops the earlier groups' provenance and can accept a
	// default-policy conflict the fresh node0 compile rejects); &id runs
	// the node-scoped pass with vars {"node": "node<id>"}.
	// #16003: diagnose literal `apply-groups-except` names matching no
	// defined group, BEFORE expansion removes the groups stanza. Expansion
	// keeps them a no-op (never an error); this warning, computed on the
	// pre-expansion clone with the vars each compile flavor will use, is
	// the only diagnostic. Generic compile mirrors its node0 fallback.
	var exceptVars16003 map[string]string
	if nodeID != nil {
		exceptVars16003 = map[string]string{"node": fmt.Sprintf("node%d", *nodeID)}
	} else if treeHasNodeVarApplyGroups15031(tree.Children) || treeHasNodeVarExcept16003(tree.Children) {
		exceptVars16003 = map[string]string{"node": "node0"}
	}
	unresolvedExcept16003 := unresolvedApplyGroupsExcept16003(tree, exceptVars16003)
	usedNodeFallback := false
	var vars map[string]string
	if nodeID == nil {
		fellBack, expandErr := tree.ExpandGroupsNodeFallback15031(true)
		if expandErr != nil {
			return nil, nil, fmt.Errorf("apply-groups: %w", expandErr)
		}
		usedNodeFallback = fellBack
	} else {
		vars = map[string]string{"node": fmt.Sprintf("node%d", *nodeID)}
		if err := tree.ExpandGroupsWithVarsTagged(vars); err != nil {
			return nil, nil, fmt.Errorf("apply-groups: %w", err)
		}
	}
	dupMergeWarnings = resolveDuplicateBlockMergeWarnings9023(tree, registeredMerges, dupMergeWarnings)

	if expandedPolicySourceTree != nil {
		if nodeID == nil {
			if _, err := expandedPolicySourceTree.ExpandGroupsNodeFallback15031(true); err != nil {
				return nil, nil, fmt.Errorf("apply-groups: %w", err)
			}
		} else if err := expandedPolicySourceTree.ExpandGroupsWithVarsTagged(vars); err != nil {
			return nil, nil, fmt.Errorf("apply-groups: %w", err)
		}
		expandedConflicts := collectDirectTerminalActionConflictsFromExpandedTree(
			expandedPolicySourceTree)
		directActionConflicts = mergeDirectConflicts11063(
			directActionConflicts, expandedConflicts)
	}

	if gate != nil {
		observePackedTailGateEffective18771(tree, gate)
	}

	// #4329/#17157: thread the runtime cluster node identity into
	// compileExpanded so it can stamp ClusterConfig.NodeID for a leaf-less
	// flat vSRX config BEFORE any NodeID-dependent derivation runs (reth
	// member resolution AND the compile-time fabric-member /
	// FabricInterface auto-detect). The pointer IS the node-scope
	// selector (#16167 presence-carried-by-pointer): opts.nodeID ==
	// nodeID, so no parallel boolean can disagree with the stamped
	// value. See resolveDerivedConfig for the full rationale and guards.
	opts.nodeID = nodeID
	// The compiler's list readers consume direct child keys and deliberately
	// do not descend into value blocks. Reject nested content here as well as
	// in SchemaValidate so CompileConfig and tolerant compile entry points
	// cannot install a silently truncated list.
	var nestedPath [64]string
	if err := findNestedMultiValueContentError(tree.Children, setSchema, nestedPath[:0]); err != nil {
		return nil, nil, err
	}
	cfg, err := compileExpanded(tree, opts)
	if err != nil {
		return nil, nil, err
	}
	if usedNodeFallback {
		cfg.Warnings = append(cfg.Warnings, `apply-groups "${node}" resolved using default node0 context during generic compile`)
	}
	for _, name := range unresolvedExcept16003 {
		cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("apply-groups-except references undefined group %q; the exclusion has no effect (#16003)", name))
	}
	// Mark source-action conflicts and widening folds after compilation, when
	// the LenientContentDropped flag lives on the compiled policy.
	markDirectTerminalActionConflicts11063(cfg, directActionConflicts)
	markFoldWidenedPolicies9571(cfg, foldWidened)
	// #16010: on the tolerant path the scheduler-window-pair gate warns
	// instead of rejecting; mark the conflicting schedulers unresolvable
	// so the runtime fails closed rather than resolving all-day widest.
	markSchedulersUnresolvable16010(cfg, schedulerUnresolvable16010)
	cfg.Warnings = append(cfg.Warnings, tunnelIDWarnings...)
	cfg.Warnings = append(cfg.Warnings, rethLAGWarnings...)
	cfg.Warnings = append(cfg.Warnings, dupMergeWarnings...)
	cfg.Warnings = append(cfg.Warnings, zoneIDWarnings...)
	cfg.Warnings = append(cfg.Warnings, riTableIDWarnings...)
	cfg.Warnings = append(cfg.Warnings, dupBlockWarnings...)
	cfg.Warnings = append(cfg.Warnings, apiAuthDupWarnings...)
	cfg.Warnings = append(cfg.Warnings, dupNATRuleWarnings...)
	cfg.Warnings = append(cfg.Warnings, dupNATRuleSetWarnings...)
	cfg.Warnings = append(cfg.Warnings, dupSNATCtxWarnings...)
	cfg.Warnings = append(cfg.Warnings, dupExpandedWarnings...)
	cfg.Warnings = append(cfg.Warnings, unitAliasWarnings...)
	cfg.Warnings = append(cfg.Warnings, qinqWarnings...)
	cfg.Warnings = append(cfg.Warnings, vlanMapWarnings...)
	cfg.Warnings = append(cfg.Warnings, vlanIDTaggingWarnings...)
	cfg.Warnings = append(cfg.Warnings, loginPackedWarnings...)
	cfg.Warnings = append(cfg.Warnings, schedulerWindowWarnings11358...)
	appendClusterNTPAdvisoryLocked(cfg, opts)
	appendClusterNTPInstanceAdvisoryLocked(cfg, opts)
	appendNTPRoutingInstanceAdvisoryLocked(cfg)
	appendContestedTrunkZoneAdvisoryLocked(cfg, opts)
	appendDPDThresholdIKEv2AdvisoryLocked(cfg, opts)
	appendIPsecMultiAddrPSKAdvisoryLocked(cfg, opts)
	appendGreUnitFilterShadowAdvisoryLocked(cfg, opts)
	appendWgUnitFilterShadowAdvisory16059Locked(cfg, opts)
	appendSSHUnmanagedAdvisory16737Locked(cfg, opts)
	appendIpsecVRFDroppedAdvisory19391Locked(cfg)
	// Warning ORDER is operator-visible and differed between the former
	// twins at exactly this suffix (#16167 review folds). Site-by-site,
	// the parent orders were:
	//   generic: ... Wg, SharedDeviceUnzoned, MgmtZone(#10308),
	//            RxMTU(#9727), Fabric(#10105/#13967), loginShadow
	//   node:    ... Wg, Fabric(#10105/#13967), SharedDeviceUnzoned,
	//            MgmtZone(#10308), RxMTU(#9727), loginShadow
	// i.e. the node body hoisted the fabric block above the
	// SharedDeviceUnzoned/MgmtZone/RxMTU advisory trio. Emit the node's
	// exact sequence when nodeID != nil, the generic sequence when nil.
	fabricAdvisories := func() {
		if !opts.suppressFabricStampAdvisory {
			cfg.Warnings = append(cfg.Warnings, fabricStampSharedSegmentAdvisories10105(cfg)...)
		}
	}
	if nodeID == nil {
		appendSharedDeviceUnzonedUnitAdvisoryLocked(cfg, opts)
		appendUserspaceMgmtZoneAdvisoryLocked(cfg, opts)
		appendUserspaceRxMTUAdvisoryLocked(cfg, opts)
		fabricAdvisories()
	} else {
		fabricAdvisories()
		appendSharedDeviceUnzonedUnitAdvisoryLocked(cfg, opts)
		appendUserspaceMgmtZoneAdvisoryLocked(cfg, opts)
		appendUserspaceRxMTUAdvisoryLocked(cfg, opts)
	}
	cfg.Warnings = append(cfg.Warnings, loginShadowWarnings...)
	if opts.lenientLoginClassShadowsBuiltin {
		cfg.Warnings = append(cfg.Warnings, neutraliseShadowedLoginAssignments14387(cfg)...)
	}
	// #6706: record that a `system login` path was authored packed, so the
	// daemon can tell "RBAC never configured" from "RBAC configured and dropped"
	// — both of which arrive here as System.Login == nil. Set from the BROADER
	// detector, not from len(loginPackedWarnings): the reporting gate is silent
	// for the short prefixes, and those are precisely the ones whose packed and
	// nested spellings disagree about whether the CLI denies or permits.
	cfg.System.LoginDroppedByPacking = loginPathPackedAnywhere(tree)
	if gate != nil {
		gate.originalIGPIdentityExcused18771 = opts.igpIdentityExcused16810
	}
	if observer != nil {
		observer(opts)
	}
	var findings []PackedTailGateFinding18771
	if gate != nil {
		findings = gate.adjudicate18771(cfg)
	}
	return cfg, findings, nil
}

// CompileConfigForNode is like CompileConfig but resolves ${node} variables
// in apply-groups names before lookup. nodeID selects which per-node group
// to apply (e.g. nodeID=0 maps "node" -> "node0", so apply-groups "${node}"
// resolves to group "node0"). This supports a single shared config for both
// nodes in a chassis cluster.
func CompileConfigForNode(tree *ConfigTree, nodeID int) (*Config, error) {
	return compileTree(tree, strictCompileOpts(), &nodeID)
}

// CompileConfigForNodeLenient is CompileConfigForNode with the
// tolerant-path downgrades enabled (see CompileConfigLenient). Use on
// node-aware TOLERANT paths that compile an already-active / peer-synced
// config the local operator did not just author: Store.SyncApply (HA
// peer-sync ingress) and the read-only peer-interface display re-compiles
// (cli_show_interfaces.go, server_show_interfaces.go). MUST NOT be used to
// decide whether a CANDIDATE commit is accepted — see CompileConfigLenient.
//
// ONE deliberate exception, and it does not weaken that rule (#6861 F3):
// ValidatePeerEffectiveStrict (compiler_peer_effective.go) calls this from a
// strict commit helper. It is not using the lenient compile as the acceptance
// decision — it is using it to MODEL what the standby's tolerant SyncApply will
// instantiate, and then re-imposes strictness by running
// peerEffectiveStrictSubjects over the result. The candidate's own acceptance
// still comes from the strict CompileConfig on the local view. Reading that
// call as a violation and "fixing" it to the strict compiler would break the
// peer gate: a peer view that will not strict-compile is exactly the case it
// must inspect, and a compile error there is swallowed by its
// `err != nil -> return nil` arm.
func CompileConfigForNodeLenient(tree *ConfigTree, nodeID int) (*Config, error) {
	return CompileConfigForNodeLenientWithPackedTailGate18771(tree, nodeID, false)
}

// CompileConfigForNodeLenientWithPackedTailGate18771 is the peer-model core
// used only by an eligible configstore promotion.
func CompileConfigForNodeLenientWithPackedTailGate18771(tree *ConfigTree, nodeID int, eligible bool) (*Config, error) {
	opts := lenientCompileOpts()
	opts.packedTailGateEligible18771 = eligible
	// No Drops form here by design: peer findings remain slog-only
	// and must never reach a refusal, so no caller is offered them.
	return compileTree(tree, opts, &nodeID)
}

// compileExpanded compiles an already-expanded (groups resolved) ConfigTree
// into a typed Config. Shared by CompileConfig and CompileConfigForNode.
func compileExpanded(tree *ConfigTree, opts compileOpts) (*Config, error) {
	// P1 (#4406 step 1): AST pre-walk gates. Extracted into runPreWalkGates
	// (compiler_prewalk.go) — the contiguous SAFE phase that MUTATES `tree`
	// via expandInterfaceRanges (#4027) BEFORE the base skeleton (P2) and the
	// section dispatch (P4), returning its warnings in source order for the P3
	// append below and the FIRST gate error. Behavior-preserving lift; do NOT
	// reorder P1 relative to P2+.
	//
	// #17157: every #16001/#3339/#3884 result returns the SAME way — in the
	// preWalkResult return value. No pointer out-parameter on compileOpts
	// carries a result out of this phase anymore.
	preWalk, err := runPreWalkGates(tree, opts)
	if err != nil {
		return nil, err
	}
	preWalkWarnings := preWalk.warnings
	uncovered16001 := preWalk.uncovered16001
	applicationNameCollisions := preWalk.applicationNameCollisions
	firewallFilterCollisions := preWalk.firewallFilterCollisions
	firewallNamelessSites17257 := preWalk.firewallNameless17257
	policyNamelessSites17257 := preWalk.policyNameless17257
	// #15037: the any-node physical-interface set arrives via opts (compileTree
	// computed it pre-expansion; this tree is already expanded)
	// and is stamped onto cfg below for the interface-monitor name gate.

	cfg := &Config{
		Security: SecurityConfig{
			Zones:  make(map[string]*ZoneConfig),
			Screen: make(map[string]*ScreenProfile),
			// #3065: fail-CLOSED no-match default. The PolicyAction zero
			// value is PolicyPermit (iota==0), so an unset default-policy
			// would otherwise ship as permit-all — the opposite of the
			// Junos SRX default-security-policy (deny-all). Initialize the
			// fallback to PolicyDeny here so an absent
			// `security policies default-policy` stanza denies unmatched
			// zone-pair traffic. An operator opts back into permit-all
			// explicitly via `set security policies default-policy
			// permit-all` (handled in compilePolicies).
			DefaultPolicy: PolicyDeny,
		},
		Interfaces: InterfacesConfig{
			Interfaces: make(map[string]*InterfaceConfig),
		},
		Applications: ApplicationsConfig{
			Applications:    make(map[string]*Application),
			ApplicationSets: make(map[string]*ApplicationSet),
		},
		ClassOfService: &ClassOfServiceConfig{
			ForwardingClasses:             make(map[string]*CoSForwardingClass),
			DSCPClassifiers:               make(map[string]*CoSDSCPClassifier),
			DSCPRewriteRules:              make(map[string]*CoSDSCPRewriteRule),
			INetPrecedenceRewriteRuleDefs: make(map[string]*CoSINetPrecedenceRewriteRule),
			EXPRewriteRuleDefs:            make(map[string]*CoSEXPRewriteRule),
			Schedulers:                    make(map[string]*CoSScheduler),
			SchedulerMaps:                 make(map[string]*CoSSchedulerMap),
			Interfaces:                    make(map[string]*CoSInterface),
		},
	}
	if applicationNameCollisions != nil {
		cfg.Applications.CollidingNames = applicationNameCollisions
	}
	cfg.Firewall.CollidingNames = pruneIdenticalFirewallCollisions15997(tree, firewallFilterCollisions)
	cfg.PhysicalInterfaces = opts.physicalInterfaces
	cfg.Warnings = append(cfg.Warnings, preWalkWarnings...)
	for name := range cfg.Firewall.CollidingNames {
		cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("firewall filter %q is quarantined from both filter pools on tolerant loads (#15997)", name))
	}
	// #13095: stamp the pre-expansion three-view runtime zone-name union
	// (#10248, validateZoneIDCollisionAST via opts) BEFORE any gate reads the
	// quarantine set. zoneInterfaceMembershipConflicts,
	// ZoneAuthoredBoundSecureTunnelUnitRefs, the mgmt-zone advisory and the
	// host-inbound warn builders all derive exclusions from
	// ZoneQuarantineExclusionsForConfig(cfg); stamping only AFTER
	// compileExpanded returned (the pre-#13095 order) left every in-compile
	// consumer on the local-zone fallback, so a zone quarantined cluster-wide
	// by a peer-node StableZoneID collision still contested interfaces
	// against healthy zones and cascaded QuarantinedZoneInterfaceKeys onto
	// them. The wrappers no longer re-stamp after the return.
	cfg.ZoneQuarantineNames = opts.zoneQuarantineNames

	// P4 (#4406 step 2): section-compile dispatch. Extracted into
	// compileSections (compiler_dispatch.go) — the ordered per-section
	// dispatch that routes each root child (in author order) to its
	// already-extracted section compiler and returns the FIRST section error.
	// Behavior-preserving lift; do NOT reorder P4 relative to P3 above or the
	// P5 cross-section derivations below.
	if err := compileSections(tree, cfg, opts); err != nil {
		return nil, err
	}
	if err := resolveSecretFiles(cfg, opts.lenientSecretFiles); err != nil {
		return nil, err
	}
	// #16604/#17677: routing-instance `default` is declaration-sensitive.
	// Resolve the authored literals only after all top-level sections have
	// compiled, because routing-instances may follow security in source order.
	lowerNATDefaultRoutingInstanceAliases16604(cfg)
	if opts.lenientBridgeDomainKernelName && len(cfg.BridgeDomains) > 0 {
		cfg.BridgeDomains = quarantineInvalidBridgeDomains16792(cfg)
	}
	// #16001: mark the tolerated uncovered-family `except` terms the AST
	// gate found, now that both pools are compiled. Builders refuse those
	// candidates whole; the covered arm keeps its authored semantics.
	markUncoveredFamilyExcept16001(cfg, uncovered16001)
	// #15650: zero-ingress port-mirroring gate runs on the fully merged
	// table (a later forwarding-options root may supply the ingress).
	if err := validatePortMirroringZeroIngress15650(&cfg.ForwardingOptions, opts.lenientPortMirroring15256, &cfg.Warnings); err != nil {
		return nil, fmt.Errorf("forwarding-options: %w", err)
	}
	// #19485: missing-output port-mirroring gate runs on the fully merged
	// table (a later forwarding-options root may supply the output, #15650).
	if err := validatePortMirroringOutputRequired19485(&cfg.ForwardingOptions, opts.lenientPortMirroringOutputRequired19485, &cfg.Warnings); err != nil {
		return nil, fmt.Errorf("forwarding-options: %w", err)
	}
	// #19484: finalize and validate forwarding-options sampling/dhcp-relay
	// once every forwarding-options root has merged (#15650 residual).
	if err := finalizeForwardingOptions19484(&cfg.ForwardingOptions, opts, &cfg.Warnings); err != nil {
		return nil, fmt.Errorf("forwarding-options: %w", err)
	}
	// #15672: named books are now compiled (compileAddressBook), so the
	// pre-#15672 dropped-named-book collision quarantine is gone; booked
	// entries resolve through the attached-zone fold instead.
	// #11367 rejects an ambiguous choice block; #11821 rejects conflicting
	// duplicate actions. Both tolerant paths must stay fail-closed after
	// author-ordered security roots have compiled.
	if (opts.lenientDefaultPolicyBlock11367 &&
		hasAmbiguousDefaultPolicyBlock11367(tree.Children)) ||
		(opts.lenientDefaultPolicyConflict11821 &&
			(hasConflictingDefaultPolicyStanzas11821(tree.Children) ||
				hasConflictingDefaultPolicyValues12821(tree.Children) ||
				hasInvalidDefaultPolicyValue15998(tree.Children))) {
		cfg.Security.DefaultPolicy = PolicyDeny
	}
	if opts.lenientPolicyStatsSystemWide12825 &&
		hasInvalidOrConflictingPolicyStatsSystemWide12825(tree.Children) {
		cfg.Security.PolicyStatsEnabled = false
	}

	// P5 (#4406 step 5): cross-section derivations. Extracted into
	// resolveDerivedConfig (compiler_derivations.go) — the contiguous,
	// NON-reorderable block of post-dispatch mutations that fold cross-section
	// state into the compiled *Config now that every section compiler (P4) has
	// populated its own sub-struct. In internal order: the #4329 NodeID stamp
	// (MUST precede the fabric fixup AND validateDeviceMapStrict, which both
	// read cc.NodeID) → resolveBGPAutonomousSystem → lo0-filter extract →
	// resolveCoSTrafficControlProfiles → applyCoSInterfaceLevelBindings (#19256:
	// profile resolution MUST precede the interface-level fold so unit profile
	// beats interface-level direct knobs) → fabric member/interface fixup. It runs
	// NO validation and returns NO error — a pure mutation phase. Behavior-
	// preserving lift; runs AFTER the P4 section dispatch above and BEFORE the
	// P6a early-strict folds below, so every derived field the later validators
	// read is populated in the same order. Do NOT reorder or split the
	// sub-steps.
	resolveDerivedConfig(cfg, opts)
	if mplsWarns, err := validateMPLSConfig(cfg, opts.lenientMPLSConfig20119); err != nil {
		return nil, err
	} else if len(mplsWarns) > 0 {
		cfg.Warnings = append(cfg.Warnings, mplsWarns...)
	}

	// #12069: resolve community names used as `then community add|set`
	// values only after every policy-options root has populated both the
	// community and policy maps. This preserves use-before-definition and
	// cross-root behavior while letting strict validation see literal values.
	resolvePolicyCommunityOperands(cfg)

	// #17252: resolve every IPsec VPN's authored gateway leaf once into
	// GatewayRef (defined gateway in Gateways) or InlineEndpoints (legacy
	// inline endpoint list), after all security roots have populated both
	// Gateways and VPNs regardless of authoring order.
	resolveIPsecVPNGateways(cfg)

	// P6a (#4406 step 6, FINAL): early-strict validation + the two folds.
	// Extracted into runEarlyStrictAndFolds (compiler_earlystrict.go) — the
	// RISKY entangled phase that interleaves validation with two cfg-mutations
	// whose output is consumed non-locally in P6b: the fail-fast
	// validateDataplaneTypeStrict (#1526, wins the first-error slot), the
	// pristine-book address-book/zone name gate (#3061/#4340, before the fold
	// injects `/`-bearing synthetic names), the resolveZoneLocalAddressBooks and
	// resolveStaticNATThenPrefixNames folds (MUT cfg.Security, read by the P6b
	// policy match-address + validateStaticNATThenTargetStrict gates — invariant
	// #5), and the #1538 errors.Join independent-strict-family accumulator (fully
	// CONTAINED here — NOT threaded into P6b). Behavior-preserving lift; runs
	// AFTER the P5 derivations above and BEFORE the P6b uniform gates below, so
	// the strict first-error slot (invariant #6) and the tolerant-path warning
	// order (invariant #7) are unchanged. Do NOT reorder the interleave.
	if err := runEarlyStrictAndFolds(cfg, opts); err != nil {
		return nil, err
	}

	// #12084 Astra R2: compileStaticRoutes keeps bare static and rib inet6.0
	// collections separate, but the snapshot maps IPv6 destinations from both
	// into the same effective table. Fold aliases before any typed routing
	// validators inspect one collection at a time.
	canonicalizeStaticRoutesAcrossTables(cfg)

	// #16558: normalize bare Junos VRRP virtual-addresses BEFORE the
	// uniform gates. The strict validateVRRPVIPPrefixStrict gate (in
	// runUniformGates) must see the normalized form for a bare VIP with
	// a same-family enclosing prefix — otherwise it would reject the
	// Juniper spelling the schema now accepts — while a bare VIP with
	// no enclosing prefix stays bare (strict: hostFallback=false) for
	// that gate to reject by name, or gains a host prefix on the
	// tolerant path (hostFallback=true, warned in the tail gates; the
	// warnings returned here on the tolerant path are appended there
	// too — normalize is idempotent, so the second pass is a no-op and
	// emits none).
	if opts.lenientVRRPVIPPrefix {
		_ = normalizeBareVRRPVIPs(cfg, true)
	} else {
		_ = normalizeBareVRRPVIPs(cfg, false)
	}

	// P6b (#4406 step 4): uniform fail-open validation gates. Extracted into
	// runUniformGates (compiler_uniformgates.go) — the long contiguous run of
	// ~75 independent validators, each of which returns the FIRST strict error
	// or downgrades to a warning on its tolerant flag. They read the compiled
	// *Config and expanded tree; warnings/diagnostic metadata may be appended,
	// but tolerant #11060 membership rewrites are deferred until tail validation.
	if err := runUniformGates(tree, cfg, opts); err != nil {
		return nil, err
	}
	// #17257: the typed section compilers cannot retain packed nameless terms.
	// Restore a fail-closed placeholder at each pre-walk site after typed gates
	// have observed the compiled config, but before tail validation derives
	// active-config state.
	neutralizePackedNamelessTerms17257(cfg, firewallNamelessSites17257, policyNamelessSites17257)

	// P7 (#4406 step 3): tail validation / finalization gates. Extracted into
	// runTailGates (compiler_tailgates.go) — the contiguous trailing gate
	// sequence (ValidateConfig structural warnings through the SSH-hardening
	// advisory) that threads warnings and dispatches the FIRST strict error.
	// Behavior-preserving lift; runs LAST, AFTER the P6b uniform gates and
	// BEFORE the final return, so the strict first-error slot and the
	// tolerant-path warning order are unchanged.
	if err := runTailGates(cfg, opts); err != nil {
		return nil, err
	}
	// #11060: tolerant conflicts are recorded in the uniform-gate phase but
	// memberships are removed only now, after legacy tail validators have seen
	// the authored refs. No compiled-config consumer observes the ambiguous
	// memberships because this runs before CompileConfig returns.
	quarantinedRI := false
	if len(cfg.QuarantinedRIMemberDeviceConflicts) > 0 {
		quarantineRIDualClaimDevices(cfg, cfg.TunnelNameMap())
		quarantinedRI = true
	}
	// #11392/#11364: tolerant membership warnings remain intact, but compiled
	// consumers must not put management-class devices or configured host-inbound
	// lifelines into a tenant routing domain. Quarantine after legacy tail gates.
	if opts.lenientRIMgmtMember11392 {
		quarantineRIRoleMembers(cfg, cfg.TunnelNameMap())
		quarantinedRI = true
	}
	// #13098: validateVRFOverlap ran inside runTailGates BEFORE the two
	// quarantines above rewrote RoutingInstances. If either quarantine
	// changed effective membership, the warnings it appended describe the
	// pre-quarantine config while TolerantVRFOverlapAdmissions (re-run by
	// the metrics collector on the returned config) describes the
	// post-quarantine one. Re-run the detector leniently and replace the
	// stale overlap warnings in place so cfg.Warnings and the admissions
	// reporter always describe the same effective config. Strict compiles
	// never quarantine (both passes are tolerant-only), so the strict
	// #7924 rejection in runTailGates is unaffected.
	if quarantinedRI {
		refreshVRFOverlapWarningsAfterQuarantine(cfg, opts.lenientVRFOverlapPBR)
	}
	// Poisoned zones keep authored memberships through all validation so
	// contested interfaces are rejected/quarantined, but must not expose
	// partially compiled enforcement state to callers.
	clearDroppedEnforcementZoneBindings11575(cfg)
	if deferJunosHostWarnings(opts) {
		// #13138: this advisory consumes the final effective ingress ownership,
		// matching BuildJunosHostDenyProjection downstream.
		cfg.Warnings = append(cfg.Warnings, validateJunosHostDirectDeliveryWarnings(cfg)...)
	}
	// #19583: validate `services application-identification` budgets, custom L7
	// signatures, and dynamic-application / application-category policy & filter
	// references (fail-closed on strict commit; warn on tolerant load).
	if appIDWarns, err := validateServicesAppID(cfg, opts.tolerant); err != nil {
		return nil, err
	} else if len(appIDWarns) > 0 {
		cfg.Warnings = append(cfg.Warnings, appIDWarns...)
	}

	// #19722/#19723: validate `services load-balancer` VIP tuple uniqueness and
	// completeness across all merged roots (fail-closed on strict commit; warn
	// on tolerant load so partial spelling-gate probes and legacy loads stay green).
	if lbWarns, err := validateServicesLoadBalancer(cfg, opts.tolerant); err != nil {
		return nil, err
	} else if len(lbWarns) > 0 {
		cfg.Warnings = append(cfg.Warnings, lbWarns...)
	}

	// #1539: the structural invariant `cfg.System.DPDKDataplane = nil`
	// was added on master (PR #1553) as a runtime safeguard against
	// AST leakage of retired DPDK sub-tree fields. After this PR
	// deletes the DPDKDataplane field entirely (per #1539 author's
	// explicit note: "This is dead code after #1528 (Phase 3) deletes
	// the field entirely; remove this line in #1528"), the field no
	// longer exists, so the Go compiler enforces the invariant at
	// compile time — there is no value to nil out.

	return cfg, nil
}
