package refactoraudit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// #17328 (R4-Q60-04): MaxTotalPolicyRuleExpansion must be single-sourced in
// pkg/config (the #8317 direction: consumers import pkg/config and alias the
// constant). Re-adding a second literal `65536` in pkg/dataplane/userspace
// (or anywhere else under pkg/) turns this ratchet RED.
func TestMaxTotalPolicyRuleExpansionSingleSource17328(t *testing.T) {
	root := repoRoot(t)
	pkgRoot := filepath.Join(root, "pkg")

	const canonicalFile = "pkg/config/compiler_validate_strict_policy_expansion_13921.go"
	const userspaceAliasFile = "pkg/dataplane/userspace/policies.go"
	// Concatenated so this test file itself does not appear in a repo-wide
	// grep for the literal 65536 definition.
	const literalNeedle = "MaxTotalPolicyRuleExpansion" + " = 65536"

	var literalSites []string
	var literalTextSites []string
	sawCanonicalLiteral := false
	sawUserspaceAlias := false

	fset := token.NewFileSet()
	err := filepath.WalkDir(pkgRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, literalNeedle) {
				literalTextSites = append(literalTextSites, fmt.Sprintf("%s:%d", rel, i+1))
			}
		}

		f, err := parser.ParseFile(fset, path, raw, 0)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for idx, ident := range vs.Names {
					if ident.Name != "MaxTotalPolicyRuleExpansion" {
						continue
					}
					if idx >= len(vs.Values) {
						t.Errorf("%s: MaxTotalPolicyRuleExpansion %s has no RHS value", rel, gd.Tok)
						continue
					}
					pos := fset.Position(ident.Pos())
					switch val := vs.Values[idx].(type) {
					case *ast.BasicLit:
						literalSites = append(literalSites, fmt.Sprintf("%s:%d (%s)", rel, pos.Line, val.Value))
						if rel == canonicalFile && gd.Tok == token.CONST && val.Value == "65536" {
							sawCanonicalLiteral = true
						}
					case *ast.SelectorExpr:
						x, ok := val.X.(*ast.Ident)
						if !ok || x.Name != "config" || val.Sel.Name != "MaxTotalPolicyRuleExpansion" {
							t.Errorf("%s:%d: MaxTotalPolicyRuleExpansion selector RHS must alias config.MaxTotalPolicyRuleExpansion, got %T.%s",
								rel, pos.Line, val.X, val.Sel.Name)
							continue
						}
						if rel == userspaceAliasFile && gd.Tok == token.CONST {
							sawUserspaceAlias = true
						}
					default:
						t.Errorf("%s:%d: unexpected RHS for MaxTotalPolicyRuleExpansion (%T); must be literal only in %s or alias config.MaxTotalPolicyRuleExpansion",
							rel, pos.Line, vs.Values[idx], canonicalFile)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", pkgRoot, err)
	}

	if !sawCanonicalLiteral {
		t.Errorf("canonical definition `const %s` missing from %s", literalNeedle, canonicalFile)
	}
	if !sawUserspaceAlias {
		t.Errorf("%s must declare `const MaxTotalPolicyRuleExpansion = config.MaxTotalPolicyRuleExpansion` (alias, not literal)", userspaceAliasFile)
	}
	if len(literalSites) != 1 {
		t.Errorf("MaxTotalPolicyRuleExpansion literal definitions = %d (%v), want exactly 1 (%s)",
			len(literalSites), literalSites, canonicalFile)
	}
	if len(literalTextSites) != 1 {
		t.Errorf("production occurrences of `%s` = %d (%v), want exactly 1 (%s)",
			literalNeedle, len(literalTextSites), literalTextSites, canonicalFile)
	}
}

type configCannotImportEntry17328 struct {
	anchor string // unique substring inside the matching comment group
	guard  string // alias site, shared helper, or drift-guard test name
	reason string // why the comment is allowed to stay
}

// configCannotImportAllowlist17328 enumerates every production comment group in
// pkg/config matching `cannot import` or `import cycle` (#17328).
//
// Adding a new unguarded "cannot import" / "import cycle" mirror comment in
// pkg/config fails TestConfigCannotImportMirrorRatchet17328. Prefer the #8317
// direction (define the constant/helper in pkg/config and alias/call it from
// the consumer package); only add an entry here when a genuine reverse mirror
// is pinned by a named drift-guard test or explicit alias site.
var configCannotImportAllowlist17328 = map[string][]configCannotImportEntry17328{
	// Guarded SSOT / alias rows (#8317, #1319, #9810, #16656, #2074, #17049):
	"pkg/config/compiler_validate_strict_chassis.go": {
		{
			anchor: "dataplane.MaxRedundancyGroups",
			guard:  "alias: pkg/dataplane/types.go MaxRedundancyGroups = config.MaxRedundancyGroups",
			reason: "#8317 canonical rule: constant lives in pkg/config, aliased by pkg/dataplane",
		},
	},
	"pkg/config/default_instance_ingress.go": {
		{
			anchor: "DefaultInstanceIngressIfaces",
			guard:  "delegate: pkg/routing delegates to config.DefaultInstanceIngressIfaces",
			reason: "#9810 shared helper lives in pkg/config, delegated to by pkg/routing",
		},
	},
	"pkg/config/value_type.go": {
		{
			anchor: "type ValueType = config.ValueType",
			guard:  "alias: pkg/cmdtree aliases config.ValueType",
			reason: "#1319 shared type lives in pkg/config, aliased by pkg/cmdtree",
		},
	},
	"pkg/config/feed_destination.go": {
		{
			anchor: "BlockedFeedDestinationPrefixes",
			guard:  "shared: pkg/feeds imports config.FeedDestinationBlocked",
			reason: "#16656 shared predicate lives in pkg/config, imported by pkg/feeds",
		},
	},
	"pkg/config/compiler_ipsec.go": {
		{
			anchor: "IsUsableIPsecEndpoint",
			guard:  "shared: pkg/ipsec imports config.IsUsableIPsecEndpoint",
			reason: "#2074 shared predicate lives in pkg/config, imported by pkg/ipsec (re-anchored from IsAnyIPsecSelector after #17273 unglued the doc comment)",
		},
	},
	"pkg/config/routemap_chain_bound.go": {
		{
			anchor: "ComposedChainSequenceCount",
			guard:  "shared: pkg/frr consults config.ComposedChainSequenceCount",
			reason: "shared chain-bound SSOT lives in pkg/config, consumed by pkg/frr",
		},
	},
	"pkg/config/stable_reth_ll.go": {
		{
			anchor: "StableRethLinkLocal",
			guard:  "delegate: pkg/cluster StableRethLinkLocal delegates to pkg/config",
			reason: "#17049 shared helper lives in pkg/config, delegated to by pkg/cluster and userspace",
		},
		{
			anchor: "RethPlaceholderAddress",
			guard:  "shared: pkg/cluster and pkg/dataplane/userspace call config.RethPlaceholderAddress",
			reason: "#17049 shared helper lives in pkg/config, called by pkg/cluster and userspace",
		},
	},

	// Drift-guard-pinned mirror rows (DSCP, protocol, reserved app, PRF names,
	// event names, BSD syslog facilities, FRR aliases, helper state paths):
	"pkg/config/compiler_validate_strict_filter.go": {
		{
			anchor: "validateFilterProtocolsStrict",
			guard:  "test: TestFilterProtocolResolvableMatchesProtocolNumber (pkg/appid)",
			reason: "protocol validator pinned against appid.ProtocolNumber",
		},
		{
			anchor: "The valid name set is filterDSCPResolvable",
			guard:  "test: TestFilterDSCPResolvableMatchesDSCPValues (pkg/config)",
			reason: "DSCP validator pinned against dataplane.DSCPValues",
		},
		{
			anchor: "filterDSCPNames INLINE-mirrors",
			guard:  "test: TestFilterDSCPResolvableMatchesDSCPValues (pkg/config)",
			reason: "DSCP name table pinned against dataplane.DSCPValues",
		},
		{
			anchor: "filterProtocolResolvable reports whether",
			guard:  "test: TestFilterProtocolResolvableMatchesProtocolNumber (pkg/appid)",
			reason: "protocol name set pinned against appid.ProtocolNumber",
		},
		{
			anchor: "TestProtocolIsPortBearingMatchesDataplaneExtraction",
			guard:  "test: TestProtocolIsPortBearingMatchesDataplaneExtraction (pkg/appid)",
			reason: "port-bearing protocol subset pinned against dataplane ip_proto.rs has_l4_ports",
		},
	},
	"pkg/config/compiler_security_flow.go": {
		{
			anchor: "packet-filter ... protocol",
			guard:  "test: TestFilterProtocolResolvableMatchesProtocolNumber (pkg/appid)",
			reason: "reuses filterProtocolResolvable pinned against appid.ProtocolNumber",
		},
		{
			anchor: "#15679: protocol validation",
			guard:  "test: TestFilterProtocolResolvableMatchesProtocolNumber (pkg/appid)",
			reason: "reuses filterProtocolResolvable pinned against appid.ProtocolNumber",
		},
	},
	"pkg/config/compiler_validate_strict_application.go": {
		{
			anchor: "appid.CatalogNames",
			guard:  "test: pkg/appid catalog walk parity tests",
			reason: "mirrors appid.CatalogNames user-app walk without config->appid import cycle",
		},
		{
			anchor: "TestReservedApplicationNameMatchesUnknownSentinel",
			guard:  "test: TestReservedApplicationNameMatchesUnknownSentinel (pkg/appid)",
			reason: "reserved application sentinel pinned against pkg/appid unknown sentinel",
		},
	},
	"pkg/config/schema_validators.go": {
		{
			anchor: "cmdtree Nodes can hold one of these directly",
			guard:  "alias: pkg/cmdtree LeafValidator matches config.LeafValidator signature",
			reason: "LeafValidator func type defined in pkg/config to avoid config->cmdtree cycle",
		},
		{
			anchor: "prfHash",
			guard:  "test: pkg/configstore PRF name drift-guard against prfHash",
			reason: "KnownPRFNames exported for configstore drift-guard against prfHash",
		},
	},
	"pkg/config/event_options_inert_14660.go": {
		{
			anchor: "TestKnownEventNamesMatchesRPMProducers14660",
			guard:  "test: TestKnownEventNamesMatchesRPMProducers14660 (pkg/configstore)",
			reason: "KnownEventNames pinned against pkg/rpm producers",
		},
	},
	"pkg/config/compiler_openworld_10707.go": {
		{
			anchor: "ParseFacilityChecked",
			guard:  "test: #16462 ParseFacilityChecked parity tests (pkg/logging)",
			reason: "BSD syslog facility set pinned against logging.ParseFacilityChecked",
		},
	},
	"pkg/config/compiler_validate_strict_routing.go": {
		{
			anchor: "TestFRRNameAliasParity16867",
			guard:  "test: TestFRRNameAliasParity16867 (pkg/frr)",
			reason: "FRR sanitized alias derivation pinned against pkg/frr renderer",
		},
	},
	"pkg/config/schema_validators_system.go": {
		{
			anchor: "TestReservedHelperStatePathsMatchOwners",
			guard:  "test: TestReservedHelperStatePathsMatchOwners",
			reason: "reserved helper state-file paths pinned against configstore/daemon owners",
		},
	},

	// Existing pre-#17328 local mirrors / warning-only validators (ratcheted so
	// no NEW unguarded mirrors can be added without a guard):
	"pkg/config/compiler_application_alg_warn.go": {
		{
			anchor: "applicationALGProtocolNumber",
			guard:  "warning-only: tcp(6)/udp(17) subset of appid.ProtocolNumber",
			reason: "commit-time ALG warning checks only TCP/UDP (6/17); runtime appid is authoritative",
		},
	},
	"pkg/config/dup_host_local_address.go": {
		{
			anchor: "buildHostInboundOverrideMapLocal",
			guard:  "shared-merge: MergeHostInboundTraffic (#12317)",
			reason: "uses shared MergeHostInboundTraffic for host-inbound override classification",
		},
	},
	"pkg/config/routemap_seq_bound.go": {
		{
			anchor: "CommunityMemberIsRegex",
			guard:  "shared-helpers: CommunityMemberIsRegex / ValidCommunityMember (#18055)",
			reason: "derives route-map sequence predicates from shared pkg/config community helpers",
		},
	},
	"pkg/config/compiler_validate_strict_routing_rulewindows.go": {
		{
			anchor: "mainRIBName",
			guard:  "legacy-declined: #16203/#16183 (muse P8 routing)",
			reason: "rib-group rule-window resolver tracked under #16203/#16183",
		},
	},
	"pkg/config/compiler_validate_warn_ddns.go": {
		{
			anchor: "updateServerHasUserinfo",
			guard:  "warning-only: pkg/ddns.updateServerHasUserinfo (#16440)",
			reason: "commit-time warning mirror; pkg/ddns backend gate is authoritative",
		},
		{
			anchor: "ddnsKnownDyndns2NameSet",
			guard:  "warning-only: pkg/ddns.dyndns2Endpoints",
			reason: "commit-time completeness warning only; pkg/ddns runtime table is authoritative",
		},
		{
			anchor: "ddnsDyndns2ServerValid",
			guard:  "warning-only: pkg/ddns.resolveDyndns2Endpoint",
			reason: "commit-time warning only; pkg/ddns runtime resolver is authoritative",
		},
		{
			anchor: "ddnsCheckIPURLValid",
			guard:  "warning-only: pkg/ddns.validateCheckIPURL",
			reason: "commit-time warning only; pkg/ddns runtime CheckIP gate is authoritative",
		},
		{
			anchor: "ddnsGenericURLTemplateValid",
			guard:  "warning-only: pkg/ddns.validateGenericURLTemplate",
			reason: "commit-time warning only; pkg/ddns runtime backend gate is authoritative",
		},
		{
			anchor: "ddnsTemplateHost",
			guard:  "warning-only: pkg/ddns.ddnsTemplateHost",
			reason: "commit-time warning only; pkg/ddns runtime template host check is authoritative",
		},
		{
			anchor: "ddnsAllowlistMalformedTokens",
			guard:  "warning-only: pkg/ddns.ParseAllowlistChecked",
			reason: "commit-time warning only; pkg/ddns runtime allowlist splitter is authoritative",
		},
	},
}

var cannotImportCommentRe17328 = regexp.MustCompile(`(?i)cannot\s+import|import[\s-]+cycle`)

// #17328 (R4-Q60-04): every production comment group in pkg/config matching
// `cannot import` or `import cycle` must be accounted for in
// configCannotImportAllowlist17328 with a named alias site or drift-guard
// test and reason. Adding a new unguarded "cannot import" mirror comment
// (or re-adding one in compiler_validate_strict_policy_expansion_13921.go)
// turns this ratchet RED; deleting a legacy mirror requires pruning its
// allowlist entry so the ratchet tightens monotonically.
func TestConfigCannotImportMirrorRatchet17328(t *testing.T) {
	// Verify every allowlist entry carries a non-empty anchor, guard, and reason.
	matched := make(map[string][]bool, len(configCannotImportAllowlist17328))
	for rel, entries := range configCannotImportAllowlist17328 {
		matched[rel] = make([]bool, len(entries))
		for i, e := range entries {
			if strings.TrimSpace(e.anchor) == "" || strings.TrimSpace(e.guard) == "" || strings.TrimSpace(e.reason) == "" {
				t.Fatalf("allowlist %s[%d] has empty anchor/guard/reason: %+v", rel, i, e)
			}
		}
	}

	root := repoRoot(t)
	cfgRoot := filepath.Join(root, "pkg", "config")
	fset := token.NewFileSet()

	err := filepath.WalkDir(cfgRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		entries := configCannotImportAllowlist17328[rel]
		for _, cg := range f.Comments {
			text := cg.Text()
			if !cannotImportCommentRe17328.MatchString(text) {
				continue
			}
			pos := fset.Position(cg.Pos())
			found := -1
			for i, e := range entries {
				if strings.Contains(text, e.anchor) && !matched[rel][i] {
					found = i
					break
				}
			}
			if found < 0 {
				t.Errorf("%s:%d: unguarded `cannot import`/`import cycle` comment in pkg/config.\n"+
					"Prefer the #8317 single-source direction (define in pkg/config and alias/call from consumer).\n"+
					"Only add to configCannotImportAllowlist17328 if pinned by an alias site or drift-guard test.\n"+
					"Comment:\n%s", rel, pos.Line, strings.TrimSpace(text))
				continue
			}
			matched[rel][found] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", cfgRoot, err)
	}

	// Monotonic ratchet: flag stale allowlist entries so removed mirrors shrink the table.
	for rel, flags := range matched {
		for i, ok := range flags {
			if !ok {
				e := configCannotImportAllowlist17328[rel][i]
				t.Errorf("stale allowlist entry %s[%d] (anchor=%q, guard=%q): comment removed — prune this row from configCannotImportAllowlist17328",
					rel, i, e.anchor, e.guard)
			}
		}
	}
}
