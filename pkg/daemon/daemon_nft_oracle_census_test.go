package daemon

// daemon_nft_oracle_census_test.go (#17324 / R4-Q30-03):
//
// Guards the T1 oracle-vs-netlink shared-derivation boundary at the AST and
// documentation level:
//
//  1. TestOracleSharesOnlyAllowlistedDerivations:
//     - Parses every non-test pkg/daemon/*.go file plus
//       daemon_nft_netlink_parity_test.go via go/parser + go/ast
//       (filesystem-only, no .git dependency).
//     - Traces the intra-package free-function call graph from every
//       text-oracle entrypoint (buildHostInbound*Payload, buildLo0*Payload,
//       buildFenceTablePayload, nftRulesFromTerm) across all non-test
//       pkg/daemon/*.go files so moving a helper into a split file cannot
//       evade the census.
//     - Explicitly includes daemon_nft*.go (non-test),
//       host_inbound_ingress_9637.go, host_inbound_reinject_9637.go, and
//       daemon_nft_netlink_parity_test.go.
//     - Fails on ANY call or function-value reference to pkg/nftables (under
//       any import alias, or dot-import) outside explicit allowlists of naming
//       helpers, reviewed derivations, and (in wiring/parity files only)
//       netlink wiring helpers.
//     - Enforces bidirectional staleness: usedOracle is tracked strictly on
//       oracle files (!allowWiring), and netlinkWiringHelpers staleness is
//       checked separately.
//     - Verifies Lo0PortFallbackL4ProtoExpr is no longer exported from
//       pkg/nftables.
//     - Parses the Markdown table under "T1 proves rendering only for" in
//       pkg/daemon/README.md with a real table parser (header, divider,
//       contiguous rows) and enforces BIDIRECTIONAL sync between column 1
//       symbols and oracleReviewedDerivations U {toNftViews}.
//  2. TestOracleSharesOnlyAllowlistedDerivations_RejectsUnallowlisted proves
//     direct calls, aliased/default/dot imports, func-value escapes, wiring
//     helpers in oracle files, and intra-package call-graph helper-file escapes
//     all turn the census RED.
//  3. TestOracleReadmeBoundaryTableParser_RejectsDrift proves deleting the
//     table while keeping prose, dropping one symbol row, or adding a stale
//     symbol row all turn the README table check RED.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const nftablesImportPath = "github.com/psaab/xpf/pkg/nftables"

// oracleNamingHelpers are pure identifier/name formatters shared between the
// text oracle and the netlink builder so counter/set/chain names and log
// prefixes match byte-for-byte. They derive no packet-matching semantics.
var oracleNamingHelpers = map[string]string{
	"Lo0CounterName":                         "lo0 term named counter identifier",
	"Lo0ImplicitDiscardCounterName":          "lo0 implicit-discard named counter identifier",
	"HostInboundAcceptCounterName":           "host-inbound global accept named counter identifier",
	"HostInboundDenyCounterName":             "host-inbound zone/unzoned deny named counter identifier",
	"HostInboundJunosHostDenyCounterName":    "host-inbound junos-host deny named counter identifier",
	"HostInboundJunosHostChainName":          "host-inbound junos-host subchain identifier",
	"HostInputFenceOverlayCounterName":       "host-input fence overlay marker counter identifier",
	"HostInboundScreenFloodCounterName":      "host-inbound screen flood named counter identifier",
	"HostInboundScreenFloodSetName":          "host-inbound per-source flood meter set name",
	"HostInboundScreenFloodAggregateSetName": "host-inbound aggregate flood meter set name",
	"HostInboundScreenFloodAlarmPrefix":      "host-inbound alarm-without-drop log prefix",
}

// oracleReviewedDerivations are the ONLY rule/scope/predicate derivations the
// text oracle may share with pkg/nftables. For these constructs T1 proves
// rendering parity ONLY — semantic correctness is proved independently by the
// config-driven property cells in daemon_nft_oracle_property_test.go,
// daemon_nft_netlink_parity_test.go,
// pkg/nftables/oracle_shared_derivation_property_test.go, and
// pkg/nftables/lo0_th_port_l4proto_guard_9953_test.go.
var oracleReviewedDerivations = map[string]string{
	"HostInboundStaleReplyFenceRules": "cold-boot fence stale-reply catalog drop rules",
	"HostInboundStaleReplyGuardRules": "steady-state and gap-fence stale-reply catalog drop rules",
	"HostInboundScreenFloodRules":     "per-zone/per-family host-inbound flood screen budgets",
	"HostInboundWGIngressByZone":      "per-zone direct and VRF WireGuard ingress scope coalescing",
	"CanonicalHostInputFenceOverlay":  "sorted/deduplicated master/slave overlay scope",
	"Lo0NeedsPortProtocolFallback":    "predicate for bare transport-port l4proto fallback",
	"Lo0TermComparesPort":             "predicate reporting whether an lo0 term matches ports",
	"Lo0PortFallbackProtocols":        "numeric fallback protocol set [tcp, udp] for bare lo0 ports",
}

// netlinkWiringHelpers are production installer/probe calls permitted ONLY in
// daemon_nft_netlink.go and daemon_nft_netlink_parity_test.go, never in the
// text-oracle builders (daemon_nft.go, daemon_nft_term_lower.go,
// host_inbound_ingress_9637.go, host_inbound_reinject_9637.go, or any helper
// file reachable from text-oracle entrypoints).
var netlinkWiringHelpers = map[string]string{
	"NewNetlinkInstaller":    "production netlink installer constructor",
	"IsNFTablesUnavailable":  "nf_tables subsystem unavailability classifier",
	"ProbeNFTablesAvailable": "nf_tables subsystem availability probe",
}

type oracleNftRef struct {
	File string
	Line int
	Name string
	Kind string // "call", "func-value", or "dot-import"
}

func isOracleEntrypointName(name string) bool {
	if name == "buildFenceTablePayload" || name == "nftRulesFromTerm" {
		return true
	}
	return (strings.HasPrefix(name, "buildHostInbound") || strings.HasPrefix(name, "buildLo0")) &&
		strings.Contains(name, "Payload")
}

func exportedNftablesTopLevelFuncs(t *testing.T, nftDir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(nftDir)
	if err != nil {
		t.Fatalf("read %s: %v", nftDir, err)
	}
	fset := token.NewFileSet()
	funcs := make(map[string]bool)
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(nftDir, ent.Name())
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !ast.IsExported(fn.Name.Name) {
				continue
			}
			funcs[fn.Name.Name] = true
		}
	}
	if len(funcs) == 0 {
		t.Fatalf("expected exported top-level functions in %s", nftDir)
	}
	return funcs
}

// collectOracleReachableFiles walks the intra-package free-function call graph
// starting from every text-oracle entrypoint across parsed non-test package
// files. Both direct `callee(...)` calls and unqualified package-level function
// identifier references (function values) are followed so splitting an oracle
// helper into any new pkg/daemon/*.go file is caught automatically.
func collectOracleReachableFiles(files map[string]*ast.File) (reachedFiles map[string]bool, reachedFuncs map[string]bool) {
	type freeFuncInfo struct {
		file string
		decl *ast.FuncDecl
	}
	freeFuncs := make(map[string]freeFuncInfo)
	for filename, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			freeFuncs[fn.Name.Name] = freeFuncInfo{file: filename, decl: fn}
		}
	}

	reachedFuncs = make(map[string]bool)
	var queue []string
	for name := range freeFuncs {
		if isOracleEntrypointName(name) {
			reachedFuncs[name] = true
			queue = append(queue, name)
		}
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		info := freeFuncs[cur]
		if info.decl.Body == nil {
			continue
		}
		// Track SelectorExpr.Sel identifiers so `x.Foo` is never mistaken for
		// a package-level free function `Foo`.
		selectorSels := make(map[*ast.Ident]bool)
		ast.Inspect(info.decl.Body, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				selectorSels[sel.Sel] = true
			}
			return true
		})
		ast.Inspect(info.decl.Body, func(n ast.Node) bool {
			ident, ok := n.(*ast.Ident)
			if !ok || selectorSels[ident] {
				return true
			}
			if _, exists := freeFuncs[ident.Name]; exists && !reachedFuncs[ident.Name] {
				reachedFuncs[ident.Name] = true
				queue = append(queue, ident.Name)
			}
			return true
		})
	}

	reachedFiles = make(map[string]bool)
	for fn := range reachedFuncs {
		reachedFiles[freeFuncs[fn].file] = true
	}
	return reachedFiles, reachedFuncs
}

func scanOracleNftRefs(fset *token.FileSet, file *ast.File, filename string, exportedFuncs map[string]bool) []oracleNftRef {
	aliases := make(map[string]bool)
	var refs []oracleNftRef
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != nftablesImportPath {
			continue
		}
		if imp.Name != nil {
			switch imp.Name.Name {
			case "_":
				continue
			case ".":
				refs = append(refs, oracleNftRef{
					File: filename,
					Line: fset.Position(imp.Pos()).Line,
					Name: ".",
					Kind: "dot-import",
				})
				continue
			default:
				aliases[imp.Name.Name] = true
			}
		} else {
			aliases["nftables"] = true
		}
	}
	if len(aliases) == 0 {
		return refs
	}

	callSels := make(map[*ast.SelectorExpr]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok || !aliases[ident.Name] {
			return true
		}
		callSels[sel] = true
		refs = append(refs, oracleNftRef{
			File: filename,
			Line: fset.Position(sel.Pos()).Line,
			Name: sel.Sel.Name,
			Kind: "call",
		})
		return true
	})

	// Also catch indirect function-value escapes such as `fn := xnft.SomeHelper`.
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || callSels[sel] {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok || !aliases[ident.Name] {
			return true
		}
		if exportedFuncs[sel.Sel.Name] {
			refs = append(refs, oracleNftRef{
				File: filename,
				Line: fset.Position(sel.Pos()).Line,
				Name: sel.Sel.Name,
				Kind: "func-value",
			})
		}
		return true
	})
	return refs
}

func checkOracleNftRefs(refs []oracleNftRef, allowWiring bool) (violations []string, usedOracle map[string]bool, usedWiring map[string]bool) {
	usedOracle = make(map[string]bool)
	usedWiring = make(map[string]bool)
	for _, ref := range refs {
		if ref.Kind == "dot-import" {
			violations = append(violations, fmt.Sprintf("%s:%d: dot-import of %s is forbidden in oracle/parity files", ref.File, ref.Line, nftablesImportPath))
			continue
		}
		if _, ok := oracleNamingHelpers[ref.Name]; ok {
			if !allowWiring {
				usedOracle[ref.Name] = true
			}
			continue
		}
		if _, ok := oracleReviewedDerivations[ref.Name]; ok {
			if !allowWiring {
				usedOracle[ref.Name] = true
			}
			continue
		}
		if allowWiring {
			if _, ok := netlinkWiringHelpers[ref.Name]; ok {
				usedWiring[ref.Name] = true
				continue
			}
		}
		violations = append(violations, fmt.Sprintf(
			"%s:%d: unallowlisted pkg/nftables %s %q — either keep the oracle derivation independent or review, document in pkg/daemon/README.md, add an independent config-driven property cell, and allowlist it explicitly",
			ref.File, ref.Line, ref.Kind, ref.Name,
		))
	}
	return violations, usedOracle, usedWiring
}

var (
	mdTableDividerCellRe = regexp.MustCompile(`^:?-{3,}:?$`)
	backtickSymbolRe     = regexp.MustCompile("`([^`]+)`")
)

func splitMarkdownRow(line string) ([]string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "|") || !strings.HasSuffix(trimmed, "|") {
		return nil, false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(trimmed, "|"), "|")
	parts := strings.Split(inner, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts, len(parts) >= 2
}

func isMarkdownTableDivider(line string) bool {
	cells, ok := splitMarkdownRow(line)
	if !ok {
		return false
	}
	for _, c := range cells {
		if !mdTableDividerCellRe.MatchString(c) {
			return false
		}
	}
	return true
}

// parseT1RenderingOnlyTable parses the Markdown table immediately following the
// "T1 proves rendering only for" lead-in paragraph in pkg/daemon/README.md and
// returns the set of shared symbols declared in column 1 of its contiguous data
// rows. It stops at the first non-table line and fails if no valid table/rows
// exist, so prose mentions alone can never satisfy the check.
func parseT1RenderingOnlyTable(readme string) (map[string]bool, error) {
	const boundaryHeading = "T1 proves rendering only for"
	lines := strings.Split(readme, "\n")
	leadIdx := -1
	for i, line := range lines {
		if strings.Contains(line, boundaryHeading) {
			leadIdx = i
			break
		}
	}
	if leadIdx < 0 {
		return nil, fmt.Errorf("missing %q lead-in heading", boundaryHeading)
	}

	// Scan forward within the same section (stop at a new Markdown heading or
	// another bold top-level item after a blank line) to find the table header +
	// divider immediately belonging to this subsection.
	tableStart := -1
	sawBlankAfterLead := false
	for i := leadIdx + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			sawBlankAfterLead = true
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			break
		}
		if _, isRow := splitMarkdownRow(trimmed); isRow {
			if i+1 < len(lines) && isMarkdownTableDivider(lines[i+1]) {
				tableStart = i
				break
			}
		}
		// After a blank line following the lead-in paragraph, encountering a
		// non-table paragraph means the table was omitted before the next topic.
		if sawBlankAfterLead {
			break
		}
	}
	if tableStart < 0 {
		return nil, fmt.Errorf("no Markdown table (header + divider) immediately follows %q", boundaryHeading)
	}

	symbols := make(map[string]bool)
	dataRows := 0
	for i := tableStart + 2; i < len(lines); i++ {
		cells, isRow := splitMarkdownRow(lines[i])
		if !isRow {
			break
		}
		dataRows++
		col1 := cells[0]
		matches := backtickSymbolRe.FindAllStringSubmatch(col1, -1)
		for _, m := range matches {
			tok := strings.TrimSpace(m[1])
			// Skip file-path citations inside column 1 parentheses (e.g. `daemon_nft.go`).
			if strings.HasSuffix(tok, ".go") || strings.Contains(tok, "/") {
				continue
			}
			tok = strings.TrimPrefix(tok, "xnft.")
			if tok != "" {
				symbols[tok] = true
			}
		}
	}
	if dataRows == 0 {
		return nil, fmt.Errorf("Markdown table under %q has zero data rows", boundaryHeading)
	}
	return symbols, nil
}

func validateT1BoundaryTable(readme string) []string {
	got, err := parseT1RenderingOnlyTable(readme)
	if err != nil {
		return []string{err.Error()}
	}
	want := make(map[string]bool, len(oracleReviewedDerivations)+1)
	want["toNftViews"] = true
	for name := range oracleReviewedDerivations {
		want[name] = true
	}
	var errs []string
	for name := range want {
		if !got[name] {
			errs = append(errs, fmt.Sprintf("README boundary table omits required shared symbol %q", name))
		}
	}
	for name := range got {
		if !want[name] {
			errs = append(errs, fmt.Sprintf("README boundary table lists stale/unallowlisted symbol %q not in oracleReviewedDerivations U {toNftViews}", name))
		}
	}
	sort.Strings(errs)
	return errs
}

func TestOracleSharesOnlyAllowlistedDerivations(t *testing.T) {
	exportedFuncs := exportedNftablesTopLevelFuncs(t, filepath.Join("..", "nftables"))

	// #17324 requirement 4: nft TEXT rendering must not live in pkg/nftables.
	if exportedFuncs["Lo0PortFallbackL4ProtoExpr"] {
		t.Errorf("pkg/nftables still exports Lo0PortFallbackL4ProtoExpr; nft text rendering must live beside its oracle consumer in pkg/daemon/daemon_nft_term_lower.go")
	}

	// Parse ALL non-test pkg/daemon/*.go files so the intra-package call graph
	// from text-oracle entrypoints catches helpers split into any file.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read pkg/daemon dir: %v", err)
	}
	fset := token.NewFileSet()
	nonTestFiles := make(map[string]*ast.File)
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		nonTestFiles[name] = f
	}

	reachedFiles, reachedFuncs := collectOracleReachableFiles(nonTestFiles)
	if len(reachedFuncs) == 0 {
		t.Fatal("intra-package call graph found zero text-oracle entrypoints")
	}

	// Build the scan set: explicit core oracle/wiring/parity files PLUS every
	// non-test file discovered by the intra-package oracle call graph.
	scanSet := map[string]bool{
		"host_inbound_ingress_9637.go":      true,
		"host_inbound_reinject_9637.go":     true,
		"daemon_nft_netlink_parity_test.go": true,
	}
	for name := range nonTestFiles {
		if strings.HasPrefix(name, "daemon_nft") {
			scanSet[name] = true
		}
	}
	for name := range reachedFiles {
		scanSet[name] = true
	}

	// Parse daemon_nft_netlink_parity_test.go as well.
	parityAST, err := parser.ParseFile(fset, "daemon_nft_netlink_parity_test.go", nil, 0)
	if err != nil {
		t.Fatalf("parse daemon_nft_netlink_parity_test.go: %v", err)
	}
	allParsed := make(map[string]*ast.File, len(nonTestFiles)+1)
	for k, v := range nonTestFiles {
		allParsed[k] = v
	}
	allParsed["daemon_nft_netlink_parity_test.go"] = parityAST

	scanFiles := make([]string, 0, len(scanSet))
	for name := range scanSet {
		scanFiles = append(scanFiles, name)
	}
	sort.Strings(scanFiles)
	for _, must := range []string{
		"daemon_nft.go",
		"daemon_nft_netlink.go",
		"daemon_nft_term_lower.go",
		"host_inbound_ingress_9637.go",
		"host_inbound_reinject_9637.go",
		"daemon_nft_netlink_parity_test.go",
	} {
		if !scanSet[must] {
			t.Fatalf("expected %q in oracle census scan set; got %v", must, scanFiles)
		}
	}

	usedOracle := make(map[string]bool)
	usedWiring := make(map[string]bool)
	var violations []string
	for _, filename := range scanFiles {
		f := allParsed[filename]
		if f == nil {
			t.Fatalf("missing parsed AST for %s", filename)
		}
		refs := scanOracleNftRefs(fset, f, filename, exportedFuncs)
		allowWiring := filename == "daemon_nft_netlink.go" || filename == "daemon_nft_netlink_parity_test.go"
		fileViolations, usedO, usedW := checkOracleNftRefs(refs, allowWiring)
		violations = append(violations, fileViolations...)
		for name := range usedO {
			usedOracle[name] = true
		}
		for name := range usedW {
			usedWiring[name] = true
		}
	}

	for _, v := range violations {
		t.Error(v)
	}

	// Bidirectional allowlist enforcement: stale entries must be removed when
	// the oracle or wiring layer stops referencing them.
	for name := range oracleNamingHelpers {
		if !usedOracle[name] {
			t.Errorf("stale oracleNamingHelpers entry %q is no longer referenced in oracle files; remove it", name)
		}
	}
	for name := range oracleReviewedDerivations {
		if !usedOracle[name] {
			t.Errorf("stale oracleReviewedDerivations entry %q is no longer referenced in oracle files; remove it", name)
		}
	}
	for name := range netlinkWiringHelpers {
		if !usedWiring[name] {
			t.Errorf("stale netlinkWiringHelpers entry %q is no longer referenced in wiring/parity files; remove it", name)
		}
	}

	// README table completeness & bidirectional sync.
	readmeBytes, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("read pkg/daemon/README.md: %v", err)
	}
	for _, tableErr := range validateT1BoundaryTable(string(readmeBytes)) {
		t.Error(tableErr)
	}
}

func TestOracleSharesOnlyAllowlistedDerivations_RejectsUnallowlisted(t *testing.T) {
	exportedFuncs := exportedNftablesTopLevelFuncs(t, filepath.Join("..", "nftables"))

	cases := []struct {
		name        string
		filename    string
		allowWiring bool
		src         string
		wantFail    bool
		wantSubstr  string
	}{
		{
			name:     "unallowlisted_direct_call",
			filename: "daemon_nft.go",
			src: `package daemon
import xnft "github.com/psaab/xpf/pkg/nftables"
func f() { _ = xnft.SomeNewSharedHelper() }
`,
			wantFail:   true,
			wantSubstr: "SomeNewSharedHelper",
		},
		{
			name:     "unallowlisted_aliased_import",
			filename: "daemon_nft.go",
			src: `package daemon
import myalias "github.com/psaab/xpf/pkg/nftables"
func f() { _ = myalias.SomeNewSharedHelper() }
`,
			wantFail:   true,
			wantSubstr: "SomeNewSharedHelper",
		},
		{
			name:     "default_package_name_import",
			filename: "daemon_nft_term_lower.go",
			src: `package daemon
import "github.com/psaab/xpf/pkg/nftables"
func f() { _ = nftables.SomeNewSharedHelper() }
`,
			wantFail:   true,
			wantSubstr: "SomeNewSharedHelper",
		},
		{
			name:     "dot_import_rejected",
			filename: "daemon_nft.go",
			src: `package daemon
import . "github.com/psaab/xpf/pkg/nftables"
func f() {}
`,
			wantFail:   true,
			wantSubstr: "dot-import",
		},
		{
			name:     "func_value_escape_rejected",
			filename: "daemon_nft.go",
			src: `package daemon
import xnft "github.com/psaab/xpf/pkg/nftables"
var leaked = xnft.HostInboundStaleReplyCatalog
`,
			wantFail:   true,
			wantSubstr: "HostInboundStaleReplyCatalog",
		},
		{
			name:     "wiring_helper_forbidden_in_oracle",
			filename: "daemon_nft.go",
			src: `package daemon
import xnft "github.com/psaab/xpf/pkg/nftables"
func f() { _ = xnft.NewNetlinkInstaller() }
`,
			wantFail:   true,
			wantSubstr: "NewNetlinkInstaller",
		},
		{
			name:     "allowlisted_oracle_calls_pass",
			filename: "daemon_nft.go",
			src: `package daemon
import xnft "github.com/psaab/xpf/pkg/nftables"
func f(v []xnft.HostInboundZoneView) {
	_ = xnft.HostInboundDenyCounterName("wan", "ip")
	_ = xnft.HostInboundScreenFloodRules(v)
	_ = xnft.HostInboundWGIngressByZone(v)
}
`,
			wantFail: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.filename, tc.src, 0)
			if err != nil {
				t.Fatalf("parse synthetic source: %v", err)
			}
			refs := scanOracleNftRefs(fset, f, tc.filename, exportedFuncs)
			violations, _, _ := checkOracleNftRefs(refs, tc.allowWiring)
			if tc.wantFail {
				if len(violations) == 0 {
					t.Fatalf("expected AST guard violation containing %q, got none", tc.wantSubstr)
				}
				joined := strings.Join(violations, "\n")
				if !strings.Contains(joined, tc.wantSubstr) {
					t.Errorf("expected violation containing %q, got:\n%s", tc.wantSubstr, joined)
				}
			} else if len(violations) > 0 {
				t.Errorf("expected zero violations for allowlisted snippet, got:\n%s", strings.Join(violations, "\n"))
			}
		})
	}

	// Negative self-test for intra-package call-graph discovery: an unallowlisted
	// call hidden in a brand-new split helper file reachable from a text-oracle
	// entrypoint must be discovered and flagged.
	t.Run("split_helper_file_escape_caught_by_call_graph", func(t *testing.T) {
		fset := token.NewFileSet()
		oracleSrc := `package daemon
func buildHostInboundFilterPayload() string { return splitHelper9999() }
`
		helperSrc := `package daemon
import xnft "github.com/psaab/xpf/pkg/nftables"
func splitHelper9999() string { _ = xnft.SomeHiddenSharedHelper(); return "" }
`
		f1, err := parser.ParseFile(fset, "daemon_nft.go", oracleSrc, 0)
		if err != nil {
			t.Fatalf("parse synthetic oracle: %v", err)
		}
		f2, err := parser.ParseFile(fset, "split_helper_9999.go", helperSrc, 0)
		if err != nil {
			t.Fatalf("parse synthetic helper: %v", err)
		}
		files := map[string]*ast.File{
			"daemon_nft.go":        f1,
			"split_helper_9999.go": f2,
		}
		reachedFiles, _ := collectOracleReachableFiles(files)
		if !reachedFiles["split_helper_9999.go"] {
			t.Fatalf("call graph failed to discover split_helper_9999.go; reached=%v", reachedFiles)
		}
		refs := scanOracleNftRefs(fset, f2, "split_helper_9999.go", exportedFuncs)
		violations, _, _ := checkOracleNftRefs(refs, false)
		if len(violations) == 0 || !strings.Contains(strings.Join(violations, "\n"), "SomeHiddenSharedHelper") {
			t.Fatalf("expected violation for SomeHiddenSharedHelper in split_helper_9999.go, got %v", violations)
		}
	})
}

func TestOracleReadmeBoundaryTableParser_RejectsDrift(t *testing.T) {
	validTable := `
  **T1 proves rendering only for shared derivations (#17324).**
  Summary paragraph.

  | Shared symbol (oracle call site) | Why it is shared | Independent proof |
  |---|---|---|
  | ` + "`toNftViews`" + ` (` + "`daemon_nft.go`" + `) | converter | property |
  | ` + "`xnft.HostInboundStaleReplyGuardRules`" + ` | catalog | property |
  | ` + "`xnft.HostInboundStaleReplyFenceRules`" + ` | fence | property |
  | ` + "`xnft.HostInboundScreenFloodRules`" + ` | screen | property |
  | ` + "`xnft.HostInboundWGIngressByZone`" + ` | wg | property |
  | ` + "`xnft.CanonicalHostInputFenceOverlay`" + ` | overlay | property |
  | ` + "`xnft.Lo0NeedsPortProtocolFallback`" + `, ` + "`xnft.Lo0TermComparesPort`" + `, ` + "`xnft.Lo0PortFallbackProtocols`" + ` | lo0 | property |

  Next section prose mentioning unrelated symbols.
`
	if errs := validateT1BoundaryTable(validTable); len(errs) != 0 {
		t.Fatalf("expected valid README table to pass, got %v", errs)
	}

	// (a) Deleting the table while keeping heading + prose mentioning all symbols must FAIL.
	proseOnly := `
  **T1 proves rendering only for shared derivations (#17324).**
  Prose mentions toNftViews, HostInboundStaleReplyGuardRules,
  HostInboundStaleReplyFenceRules, HostInboundScreenFloodRules,
  HostInboundWGIngressByZone, CanonicalHostInputFenceOverlay,
  Lo0NeedsPortProtocolFallback, Lo0TermComparesPort, Lo0PortFallbackProtocols.

  Next paragraph without any table.
`
	if errs := validateT1BoundaryTable(proseOnly); len(errs) == 0 {
		t.Error("expected missing Markdown table (prose-only) to FAIL, got pass")
	}

	// (b) Dropping one symbol row must FAIL.
	droppedRow := strings.Replace(validTable, "| `xnft.HostInboundWGIngressByZone` | wg | property |\n", "", 1)
	if errs := validateT1BoundaryTable(droppedRow); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "HostInboundWGIngressByZone") {
		t.Errorf("expected dropped HostInboundWGIngressByZone row to FAIL, got %v", errs)
	}

	// (c) Adding a stale/extra symbol row must FAIL.
	staleRow := strings.Replace(validTable,
		"| `xnft.HostInboundWGIngressByZone` | wg | property |\n",
		"| `xnft.HostInboundWGIngressByZone` | wg | property |\n  | `xnft.StaleRemovedHelper` | old | none |\n", 1)
	if errs := validateT1BoundaryTable(staleRow); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "StaleRemovedHelper") {
		t.Errorf("expected stale StaleRemovedHelper row to FAIL, got %v", errs)
	}
}
