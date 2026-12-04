package daemon

// daemon_nft_oracle_independence_test.go (#17324 / R4-Q30-03):
//
// Guards the T1 oracle-vs-netlink independence boundary:
//
//  1. TestOracleSharesOnlyAllowlistedDerivations parses every non-test
//     pkg/daemon/daemon_nft*.go file and daemon_nft_netlink_parity_test.go via
//     go/parser + go/ast (filesystem-only, no .git) and fails on ANY call or
//     function-value reference to pkg/nftables (under any import alias, or
//     dot-import) outside an explicit allowlist of naming helpers plus the
//     reviewed derivations documented in pkg/daemon/README.md. It also enforces
//     no stale allowlist entries, README table completeness, and that
//     Lo0PortFallbackL4ProtoExpr is no longer exported from pkg/nftables.
//  2. TestOracleSharesOnlyAllowlistedDerivations_RejectsUnallowlisted proves
//     the AST guard turns RED on unallowlisted calls, renamed aliases,
//     dot-imports, function-value escapes, and wiring helpers used inside
//     oracle files.
//  3. Independent config-driven PROPERTY cells compute expected security
//     properties directly from *config.Config (never calling any shared
//     pkg/nftables derivation helper) for every reviewed shared derivation:
//       - TestHostInboundFloodScreenPropertyFromConfig
//       - TestHostInboundStaleReplyGuardPropertyFromConfig
//       - TestHostInputFenceOverlayCanonicalProperty
//       - TestLo0PortFallbackPropertyFromConfig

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

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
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
// config-driven property cells in this file, in daemon_nft_netlink_parity_test.go,
// and in pkg/nftables/oracle_shared_derivation_property_test.go +
// pkg/nftables/lo0_th_port_l4proto_guard_9953_test.go.
var oracleReviewedDerivations = map[string]string{
	"HostInboundStaleReplyFenceRules": "cold-boot fence stale-reply catalog drop rules",
	"HostInboundStaleReplyGuardRules": "steady-state and gap-fence stale-reply catalog drop rules",
	"HostInboundScreenFloodRules":     "per-zone/per-family host-inbound flood screen budgets",
	"CanonicalHostInputFenceOverlay":  "sorted/deduplicated master/slave overlay scope",
	"Lo0NeedsPortProtocolFallback":    "predicate for bare transport-port l4proto fallback",
	"Lo0TermComparesPort":             "predicate reporting whether an lo0 term matches ports",
	"Lo0PortFallbackProtocols":        "numeric fallback protocol set [tcp, udp] for bare lo0 ports",
}

// netlinkWiringHelpers are production installer/probe calls permitted ONLY in
// daemon_nft_netlink.go and daemon_nft_netlink_parity_test.go, never in the
// text-oracle builders (daemon_nft.go / daemon_nft_term_lower.go).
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

func checkOracleNftRefs(filename string, refs []oracleNftRef, allowWiring bool) (violations []string, usedOracle map[string]bool) {
	usedOracle = make(map[string]bool)
	for _, ref := range refs {
		if ref.Kind == "dot-import" {
			violations = append(violations, fmt.Sprintf("%s:%d: dot-import of %s is forbidden in oracle/parity files", ref.File, ref.Line, nftablesImportPath))
			continue
		}
		if _, ok := oracleNamingHelpers[ref.Name]; ok {
			usedOracle[ref.Name] = true
			continue
		}
		if _, ok := oracleReviewedDerivations[ref.Name]; ok {
			usedOracle[ref.Name] = true
			continue
		}
		if allowWiring {
			if _, ok := netlinkWiringHelpers[ref.Name]; ok {
				continue
			}
		}
		violations = append(violations, fmt.Sprintf(
			"%s:%d: unallowlisted pkg/nftables %s %q — either keep the oracle derivation independent or review, document in pkg/daemon/README.md, add an independent config-driven property cell, and allowlist it explicitly",
			ref.File, ref.Line, ref.Kind, ref.Name,
		))
	}
	return violations, usedOracle
}

func TestOracleSharesOnlyAllowlistedDerivations(t *testing.T) {
	exportedFuncs := exportedNftablesTopLevelFuncs(t, filepath.Join("..", "nftables"))

	// #17324 requirement 4: nft TEXT rendering must not live in pkg/nftables.
	if exportedFuncs["Lo0PortFallbackL4ProtoExpr"] {
		t.Errorf("pkg/nftables still exports Lo0PortFallbackL4ProtoExpr; nft text rendering must live beside its oracle consumer in pkg/daemon/daemon_nft_term_lower.go")
	}

	matches, err := filepath.Glob("daemon_nft*.go")
	if err != nil {
		t.Fatalf("glob daemon_nft*.go: %v", err)
	}
	var scanFiles []string
	for _, name := range matches {
		if strings.HasSuffix(name, "_test.go") && name != "daemon_nft_netlink_parity_test.go" {
			continue
		}
		scanFiles = append(scanFiles, name)
	}
	sort.Strings(scanFiles)
	if len(scanFiles) < 4 {
		t.Fatalf("expected daemon_nft.go, daemon_nft_netlink.go, daemon_nft_term_lower.go, and daemon_nft_netlink_parity_test.go; got %v", scanFiles)
	}

	fset := token.NewFileSet()
	usedOracle := make(map[string]bool)
	var violations []string
	for _, filename := range scanFiles {
		f, err := parser.ParseFile(fset, filename, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", filename, err)
		}
		refs := scanOracleNftRefs(fset, f, filename, exportedFuncs)
		allowWiring := filename == "daemon_nft_netlink.go" || filename == "daemon_nft_netlink_parity_test.go"
		fileViolations, used := checkOracleNftRefs(filename, refs, allowWiring)
		violations = append(violations, fileViolations...)
		for name := range used {
			usedOracle[name] = true
		}
	}

	for _, v := range violations {
		t.Error(v)
	}

	// Bidirectional allowlist enforcement: stale entries must be removed when the
	// oracle stops calling a shared helper.
	for name := range oracleNamingHelpers {
		if !usedOracle[name] {
			t.Errorf("stale oracleNamingHelpers entry %q is no longer referenced in daemon_nft*.go; remove it", name)
		}
	}
	for name := range oracleReviewedDerivations {
		if !usedOracle[name] {
			t.Errorf("stale oracleReviewedDerivations entry %q is no longer referenced in daemon_nft*.go; remove it", name)
		}
	}

	// README table completeness: every reviewed shared derivation and toNftViews
	// must be documented under "T1 proves rendering only for".
	readmeBytes, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("read pkg/daemon/README.md: %v", err)
	}
	readme := string(readmeBytes)
	const boundaryHeading = "T1 proves rendering only for"
	idx := strings.Index(readme, boundaryHeading)
	if idx < 0 {
		t.Fatalf("pkg/daemon/README.md is missing the %q boundary table (#17324)", boundaryHeading)
	}
	// Check the bounded section around the table (next 8 KiB) so unrelated
	// mentions elsewhere in the 400 KiB README cannot satisfy the check.
	end := idx + 8192
	if end > len(readme) {
		end = len(readme)
	}
	section := readme[idx:end]
	for name := range oracleReviewedDerivations {
		if !strings.Contains(section, name) {
			t.Errorf("pkg/daemon/README.md %q table omits allowlisted shared derivation %q", boundaryHeading, name)
		}
	}
	if !strings.Contains(section, "toNftViews") {
		t.Errorf("pkg/daemon/README.md %q table omits common-mode converter `toNftViews`", boundaryHeading)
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
			violations, _ := checkOracleNftRefs(tc.filename, refs, tc.allowWiring)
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
}

// configPropertyHostInboundFixture builds a realistic multi-zone *config.Config
// with screen flood thresholds (drop + alarm-without-drop), per-zone
// host-inbound system-services (different admitted services per zone), and an
// unzoned addressed interface. Used by both the pure-unit oracle property cells
// below and the live-kernel T1 property subtests in daemon_nft_netlink_parity_test.go.
func configPropertyHostInboundFixture() *config.Config {
	cfg := &config.Config{}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/0": {
			Name: "ge-0/0/0",
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"198.51.100.1/24", "2001:db8:100::1/64"}},
			},
		},
		"ge-0/0/1": {
			Name: "ge-0/0/1",
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"198.51.101.1/24", "2001:db8:101::1/64"}},
			},
		},
		"ge-0/0/2": {
			Name: "ge-0/0/2",
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"198.51.102.1/24", "2001:db8:102::1/64"}},
			},
		},
	}
	cfg.Security.Screen = map[string]*config.ScreenProfile{
		"wan-screen": {
			Name: "wan-screen",
			ICMP: config.ICMPScreen{FloodThreshold: 30},
			UDP:  config.UDPScreen{FloodThreshold: 20},
			TCP: config.TCPScreen{
				SynFlood: &config.SynFloodConfig{
					AttackThreshold: 100,
					SourceThreshold: 5,
				},
			},
		},
		"dmz-alarm-screen": {
			Name:             "dmz-alarm-screen",
			AlarmWithoutDrop: true,
			ICMP:             config.ICMPScreen{FloodThreshold: 10},
			UDP:              config.UDPScreen{FloodThreshold: 15},
		},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"wan": {
			Name:          "wan",
			Interfaces:    []string{"ge-0/0/0.0"},
			ScreenProfile: "wan-screen",
			HostInboundTraffic: &config.HostInboundTraffic{
				SystemServices: []string{"https"},
			},
		},
		"dmz": {
			Name:          "dmz",
			Interfaces:    []string{"ge-0/0/1.0"},
			ScreenProfile: "dmz-alarm-screen",
			HostInboundTraffic: &config.HostInboundTraffic{
				SystemServices: []string{"ssh"},
			},
		},
	}
	return cfg
}

// extractInputChainRules extracts the trimmed rule lines inside `chain input { ... }`
// from either an oracle payload or a `nft list table` dump.
func extractInputChainRules(ruleset string) []string {
	var out []string
	inInput := false
	for _, raw := range strings.Split(ruleset, "\n") {
		line := strings.TrimSpace(raw)
		if !inInput {
			if strings.HasPrefix(line, "chain input {") {
				inInput = true
			}
			continue
		}
		if line == "}" {
			break
		}
		if line == "" || strings.HasPrefix(line, "type filter hook input") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// assertFloodScreenPropertyFromConfig checks directly from *config.Config
// (without calling xnft.HostInboundScreenFloodRules) that every zone carrying
// a screen profile with flood thresholds yields >= 1 rule per address family
// scoped to that zone's ingress netdev(s) with the expected rate and action.
func assertFloodScreenPropertyFromConfig(t *testing.T, side string, cfg *config.Config, rules []string) {
	t.Helper()
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)

	for _, zoneName := range zoneNames {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil || zone.ScreenProfile == "" {
			continue
		}
		prof := cfg.Security.Screen[zone.ScreenProfile]
		if prof == nil {
			continue
		}
		// Derive expected Linux netdev names directly from zone.Interfaces.
		var netdevs []string
		for _, ifRef := range zone.Interfaces {
			base := ifRef
			if dot := strings.IndexByte(base, '.'); dot >= 0 {
				base = base[:dot]
			}
			netdevs = append(netdevs, config.LinuxIfName(base))
		}
		if len(netdevs) == 0 {
			continue
		}

		type check struct {
			label       string
			protoTokens []string // any matching token in the rule line
			rate        int
			wantDrop    bool
			wantLogWarn bool
		}
		for _, fam := range []struct {
			name     string
			nfTokens []string
			icmpToks []string
		}{
			{"ip", []string{"meta nfproto ipv4", "ip saddr"}, []string{"meta l4proto icmp", "meta l4proto 1", "icmp type"}},
			{"ip6", []string{"meta nfproto ipv6", "ip6 saddr"}, []string{"meta l4proto ipv6-icmp", "meta l4proto 58", "icmpv6 type"}},
		} {
			var checks []check
			if prof.ICMP.FloodThreshold > 0 {
				checks = append(checks, check{
					label:       "icmp-flood",
					protoTokens: fam.icmpToks,
					rate:        prof.ICMP.FloodThreshold,
					wantDrop:    !prof.AlarmWithoutDrop,
					wantLogWarn: prof.AlarmWithoutDrop,
				})
			}
			if prof.UDP.FloodThreshold > 0 {
				checks = append(checks, check{
					label:       "udp-flood",
					protoTokens: []string{"meta l4proto udp", "meta l4proto 17"},
					rate:        prof.UDP.FloodThreshold,
					wantDrop:    !prof.AlarmWithoutDrop,
					wantLogWarn: prof.AlarmWithoutDrop,
				})
			}
			if prof.TCP.SynFlood != nil && prof.TCP.SynFlood.AttackThreshold > 0 {
				checks = append(checks, check{
					label:       "syn-flood-aggregate",
					protoTokens: []string{"tcp flags & (syn | ack) == syn", "tcp flags syn / syn,ack"},
					rate:        prof.TCP.SynFlood.AttackThreshold,
					wantDrop:    !prof.AlarmWithoutDrop,
					wantLogWarn: prof.AlarmWithoutDrop,
				})
			}
			if prof.TCP.SynFlood != nil && prof.TCP.SynFlood.SourceThreshold > 0 {
				checks = append(checks, check{
					label:       "syn-flood-source",
					protoTokens: []string{"tcp flags & (syn | ack) == syn", "tcp flags syn / syn,ack"},
					rate:        prof.TCP.SynFlood.SourceThreshold,
					wantDrop:    !prof.AlarmWithoutDrop,
					wantLogWarn: prof.AlarmWithoutDrop,
				})
			}

			for _, ck := range checks {
				rateExpr := fmt.Sprintf("limit rate over %d/second", ck.rate)
				found := false
				for _, line := range rules {
					if !strings.Contains(line, rateExpr) {
						continue
					}
					if !containsAny(line, fam.nfTokens) {
						continue
					}
					if !containsAny(line, ck.protoTokens) {
						continue
					}
					if !containsAllQuoted(line, netdevs) {
						continue
					}
					if ck.wantDrop && !strings.HasSuffix(line, " drop") {
						continue
					}
					if ck.wantLogWarn && (!strings.Contains(line, `log prefix "xpf screen flood `) || strings.HasSuffix(line, " drop")) {
						continue
					}
					found = true
					break
				}
				if !found {
					t.Errorf("%s: zone %q (%s) missing flood-screen rule for %s (rate=%d/s, alarmWithoutDrop=%v, netdevs=%v)\ninput chain rules:\n%s",
						side, zoneName, fam.name, ck.label, ck.rate, prof.AlarmWithoutDrop, netdevs, strings.Join(rules, "\n"))
				}
			}
		}
	}
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func containsAllQuoted(s string, names []string) bool {
	for _, n := range names {
		if !strings.Contains(s, strconv.Quote(n)) {
			return false
		}
	}
	return true
}

// lineHasDport checks whether a rendered nft rule line carries a `<proto> dport`
// match that contains the target port number (either numeric or nft-rendered
// service name via /etc/services in kernel dumps).
func lineHasDport(line, proto string, port uint16, serviceNames ...string) bool {
	idx := strings.Index(line, proto+" dport ")
	if idx < 0 {
		return false
	}
	rest := line[idx+len(proto+" dport "):]
	// Restrict to the dport token/set before `drop`.
	if dropIdx := strings.Index(rest, " drop"); dropIdx >= 0 {
		rest = rest[:dropIdx]
	}
	tokens := portTokenRe.FindAllString(rest, -1)
	wantNum := strconv.Itoa(int(port))
	for _, tok := range tokens {
		if tok == wantNum {
			return true
		}
		for _, name := range serviceNames {
			if tok == name {
				return true
			}
		}
	}
	return false
}

var portTokenRe = regexp.MustCompile(`[A-Za-z0-9_-]+`)

// assertStaleReplySteadyStatePropertyFromConfig checks directly from
// *config.Config (never calling xnft.HostInboundStaleReplyGuardRules) that
// denied service ports (e.g. ssh/22, snmp/161 on wan; https/443 on dmz) are
// guarded by reply-direction DROP rules BEFORE the global reply-direction
// accept, while zone-admitted services and client-role exempt UDP ports
// (dhcp/67/68/546/547, ntp/123) are NOT guarded on that zone's ingress.
func assertStaleReplySteadyStatePropertyFromConfig(t *testing.T, side string, rules []string) {
	t.Helper()
	replyAcceptIdx := -1
	for i, line := range rules {
		if strings.Contains(line, "ct state established,related") &&
			strings.Contains(line, "ct direction reply") &&
			strings.HasSuffix(line, " accept") {
			replyAcceptIdx = i
			break
		}
	}
	if replyAcceptIdx < 0 {
		t.Fatalf("%s: missing `ct state established,related ct direction reply accept` anchor in input chain:\n%s",
			side, strings.Join(rules, "\n"))
	}
	preReply := rules[:replyAcceptIdx]

	type zoneExpect struct {
		zone       string
		iif        string
		v4Addr     string
		v6Addr     string
		wantDenied []struct {
			proto string
			port  uint16
			names []string
		}
		wantNotGuard []struct {
			proto string
			port  uint16
			names []string
		}
	}
	expects := []zoneExpect{
		{
			zone:   "wan",
			iif:    "ge-0-0-0",
			v4Addr: "198.51.100.1",
			v6Addr: "2001:db8:100::1",
			wantDenied: []struct {
				proto string
				port  uint16
				names []string
			}{
				{"tcp", 22, []string{"ssh"}},
				{"udp", 161, []string{"snmp"}},
			},
			wantNotGuard: []struct {
				proto string
				port  uint16
				names []string
			}{
				{"tcp", 443, []string{"https"}},
				{"udp", 67, []string{"bootps"}},
				{"udp", 68, []string{"bootpc"}},
				{"udp", 123, []string{"ntp"}},
				{"udp", 546, []string{"dhcpv6-client"}},
				{"udp", 547, []string{"dhcpv6-server"}},
			},
		},
		{
			zone:   "dmz",
			iif:    "ge-0-0-1",
			v4Addr: "198.51.101.1",
			v6Addr: "2001:db8:101::1",
			wantDenied: []struct {
				proto string
				port  uint16
				names []string
			}{
				{"tcp", 443, []string{"https"}},
				{"udp", 161, []string{"snmp"}},
			},
			wantNotGuard: []struct {
				proto string
				port  uint16
				names []string
			}{
				{"tcp", 22, []string{"ssh"}},
				{"udp", 123, []string{"ntp"}},
			},
		},
	}

	for _, exp := range expects {
		for _, fam := range []struct {
			prefix string
			addr   string
		}{{"ip daddr", exp.v4Addr}, {"ip6 daddr", exp.v6Addr}} {
			// Find reply-direction drop rules scoped positively to this zone's ingress.
			var zoneLines []string
			for _, line := range preReply {
				if !strings.Contains(line, "ct state established,related") ||
					!strings.Contains(line, "ct direction reply") ||
					!strings.HasSuffix(line, " drop") {
					continue
				}
				if !strings.Contains(line, "iifname "+strconv.Quote(exp.iif)) || strings.Contains(line, "iifname !=") {
					continue
				}
				if !strings.Contains(line, fam.prefix) || !strings.Contains(line, fam.addr) {
					continue
				}
				zoneLines = append(zoneLines, line)
			}
			for _, d := range exp.wantDenied {
				matched := false
				for _, line := range zoneLines {
					if lineHasDport(line, d.proto, d.port, d.names...) {
						matched = true
						break
					}
				}
				if !matched {
					t.Errorf("%s: zone %q (%s) missing pre-reply stale-reply DROP guard for denied %s/%d\npre-reply rules:\n%s",
						side, exp.zone, fam.prefix, d.proto, d.port, strings.Join(preReply, "\n"))
				}
			}
			for _, okPort := range exp.wantNotGuard {
				for _, line := range zoneLines {
					if lineHasDport(line, okPort.proto, okPort.port, okPort.names...) {
						t.Errorf("%s: zone %q (%s) unexpectedly guarded admitted/exempt %s/%d in line:\n%s",
							side, exp.zone, fam.prefix, okPort.proto, okPort.port, line)
					}
				}
			}
		}
	}
}

// assertStaleReplyFenceProperty verifies that a cold-boot or gap fence emits
// reply-direction DROP rules covering the expected local addresses and denied
// catalog ports (including zone-admitted ports on a cold-boot fence) BEFORE
// `ct state established,related accept`.
func assertStaleReplyFenceProperty(t *testing.T, side string, rules []string, v4Addrs, v6Addrs []string) {
	t.Helper()
	estAcceptIdx := -1
	for i, line := range rules {
		if strings.Contains(line, "ct state established,related") && strings.HasSuffix(line, " accept") {
			estAcceptIdx = i
			break
		}
	}
	if estAcceptIdx < 0 {
		t.Fatalf("%s: missing `ct state established,related accept` anchor in fence chain:\n%s",
			side, strings.Join(rules, "\n"))
	}
	preEst := rules[:estAcceptIdx]

	for _, fam := range []struct {
		prefix string
		addrs  []string
	}{{"ip daddr", v4Addrs}, {"ip6 daddr", v6Addrs}} {
		for _, want := range []struct {
			proto string
			port  uint16
			names []string
		}{
			{"tcp", 22, []string{"ssh"}},
			{"tcp", 443, []string{"https"}},
			{"udp", 161, []string{"snmp"}},
		} {
			for _, addr := range fam.addrs {
				found := false
				for _, line := range preEst {
					if !strings.Contains(line, "ct state established,related") ||
						!strings.Contains(line, "ct direction reply") ||
						!strings.HasSuffix(line, " drop") {
						continue
					}
					if !strings.Contains(line, fam.prefix) || !strings.Contains(line, addr) {
						continue
					}
					if lineHasDport(line, want.proto, want.port, want.names...) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("%s: fence missing pre-established stale-reply DROP for %s %s %s/%d\npre-established rules:\n%s",
						side, fam.prefix, addr, want.proto, want.port, strings.Join(preEst, "\n"))
				}
			}
		}
	}
}

func TestHostInboundFloodScreenPropertyFromConfig(t *testing.T) {
	cfg := configPropertyHostInboundFixture()
	views := dpuserspace.BuildZoneHostInboundViews(cfg)
	payload := buildHostInboundFilterPayload(views, nil, nil, nil, nil, true)
	rules := extractInputChainRules(payload)
	assertFloodScreenPropertyFromConfig(t, "oracle-text", cfg, rules)

	// Destination-fallback property: a zone view with flood thresholds and local
	// addresses but no ingress netdev scope must still yield per-family rules
	// scoped by destination address.
	fallbackViews := []dpuserspace.ZoneHostInboundView{{
		Zone:               "addr-only",
		V4Addrs:            []string{"198.51.100.99"},
		V6Addrs:            []string{"2001:db8:100::99"},
		UDPFloodThreshold:  25,
		ICMPFloodThreshold: 12,
	}}
	fbPayload := buildHostInboundFilterPayload(fallbackViews, nil, nil, nil, nil, true)
	fbRules := extractInputChainRules(fbPayload)
	for _, want := range []struct {
		fam  string
		addr string
		rate string
	}{
		{"ip daddr", "198.51.100.99", "limit rate over 25/second"},
		{"ip6 daddr", "2001:db8:100::99", "limit rate over 25/second"},
		{"ip daddr", "198.51.100.99", "limit rate over 12/second"},
		{"ip6 daddr", "2001:db8:100::99", "limit rate over 12/second"},
	} {
		found := false
		for _, line := range fbRules {
			if strings.Contains(line, want.fam) && strings.Contains(line, want.addr) && strings.Contains(line, want.rate) && strings.HasSuffix(line, " drop") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("oracle-text destination-fallback missing flood rule (%s %s %s):\n%s",
				want.fam, want.addr, want.rate, strings.Join(fbRules, "\n"))
		}
	}
}

func TestHostInboundStaleReplyGuardPropertyFromConfig(t *testing.T) {
	cfg := configPropertyHostInboundFixture()
	views := dpuserspace.BuildZoneHostInboundViews(cfg)
	unzonedV4, unzonedV6 := dpuserspace.BuildUnzonedHostInboundAddrs(cfg)

	// Steady-state host-inbound table.
	steadyPayload := buildHostInboundFilterPayload(views, unzonedV4, unzonedV6, nil, nil, true)
	assertStaleReplySteadyStatePropertyFromConfig(t, "oracle-steady", extractInputChainRules(steadyPayload))

	// Cold-boot fence: denies ALL catalog services across all zoned + unzoned addrs.
	fencePayload := buildHostInboundFencePayload(views, unzonedV4, unzonedV6, nil, nil, nil, nil, dhcpBackstopLists{})
	assertStaleReplyFenceProperty(t, "oracle-cold-boot-fence", extractInputChainRules(fencePayload),
		[]string{"198.51.100.1", "198.51.101.1", "198.51.102.1"},
		[]string{"2001:db8:100::1", "2001:db8:101::1", "2001:db8:102::1"},
	)

	// Gap fence: denies ALL catalog services for uncovered addresses.
	gapPayload := buildHostInboundGapFencePayload(views, unzonedV4, unzonedV6, nil, nil, nil, nil, nil, nil, nil, dhcpBackstopLists{}, nil, nil)
	assertStaleReplyFenceProperty(t, "oracle-gap-fence", extractInputChainRules(gapPayload),
		[]string{"198.51.102.1"},
		[]string{"2001:db8:102::1"},
	)
}

func assertOverlayCanonicalProperty(t *testing.T, side string, rules []string) {
	t.Helper()
	firstAccept := len(rules)
	for i, line := range rules {
		if strings.HasSuffix(line, " accept") {
			firstAccept = i
			break
		}
	}
	head := rules[:firstAccept]

	pair1Count, pair2Count, masterSetCount := 0, 0, 0
	for _, line := range head {
		if !strings.HasSuffix(line, " drop") {
			continue
		}
		if strings.Contains(line, `"vrf-c"`) && strings.Contains(line, `meta sdifname "ge-1"`) {
			pair1Count++
		}
		if strings.Contains(line, `"vrf-c"`) && strings.Contains(line, `meta sdifname "ge-2"`) {
			pair2Count++
		}
		if strings.Contains(line, `"vrf-a"`) && strings.Contains(line, `"vrf-b"`) && !strings.Contains(line, "sdifname") {
			masterSetCount++
		}
	}
	if pair1Count != 1 || pair2Count != 1 || masterSetCount != 1 {
		t.Errorf("%s: expected exactly 1 head DROP each for (vrf-c,ge-1), (vrf-c,ge-2), and {vrf-a,vrf-b} before first accept; got counts (%d, %d, %d)\nhead rules:\n%s",
			side, pair1Count, pair2Count, masterSetCount, strings.Join(head, "\n"))
	}
}

func TestHostInputFenceOverlayCanonicalProperty(t *testing.T) {
	cfg := configPropertyHostInboundFixture()
	views := dpuserspace.BuildZoneHostInboundViews(cfg)

	unsorted := &xnft.HostInputFenceOverlay{
		MasterSet: []string{"vrf-b", "vrf-a", "vrf-b"},
		MasterSlavePairs: []xnft.HostInputFencePair{
			{Master: "vrf-c", Slave: "ge-2"},
			{Master: "vrf-c", Slave: "ge-1"},
			{Master: "vrf-c", Slave: "ge-2"},
		},
		Generation: 7,
		State:      "closed",
	}
	sorted := &xnft.HostInputFenceOverlay{
		MasterSet: []string{"vrf-a", "vrf-b"},
		MasterSlavePairs: []xnft.HostInputFencePair{
			{Master: "vrf-c", Slave: "ge-1"},
			{Master: "vrf-c", Slave: "ge-2"},
		},
		Generation: 7,
		State:      "closed",
	}

	gotUnsorted := buildHostInboundFilterPayloadWithOverlay(views, nil, nil, nil, nil, true, unsorted, nil, nil, dhcpBackstopLists{})
	gotSorted := buildHostInboundFilterPayloadWithOverlay(views, nil, nil, nil, nil, true, sorted, nil, nil, dhcpBackstopLists{})
	if gotUnsorted != gotSorted {
		t.Errorf("oracle overlay payload depends on input ordering or duplicates:\n--- unsorted ---\n%s\n--- sorted ---\n%s", gotUnsorted, gotSorted)
	}
	assertOverlayCanonicalProperty(t, "oracle-overlay", extractInputChainRules(gotUnsorted))
}

func configPropertyLo0FallbackFixture() *config.Config {
	cfg := &config.Config{}
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"lo0-v4": {
			Name: "lo0-v4",
			Terms: []*config.FirewallFilterTerm{
				{Name: "bare-port", DestinationPorts: []string{"22"}, Action: config.FilterActionAccept},
				{Name: "explicit-tcp", Protocols: []string{"tcp"}, DestinationPorts: []string{"443"}, Action: config.FilterActionAccept},
				{Name: "icmp-with-port", ICMPTypes: []int{8}, DestinationPorts: []string{"22"}, Action: config.FilterActionDiscard},
				{Name: "portless", SourceAddresses: []string{"10.0.0.0/8"}, Action: config.FilterActionAccept},
				{Name: "catch-all", Action: config.FilterActionDiscard},
			},
		},
	}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"lo0-v6": {
			Name: "lo0-v6",
			Terms: []*config.FirewallFilterTerm{
				{Name: "bare-port-v6", SourcePorts: []string{"53"}, Action: config.FilterActionAccept},
				{Name: "catch-all-v6", Action: config.FilterActionDiscard},
			},
		},
	}
	return cfg
}

func assertLo0PortFallbackProperty(t *testing.T, side string, rules []string) {
	t.Helper()
	var foundBareV4, foundBareV6, foundExplicitTCP, foundICMP, foundPortless bool
	for _, line := range rules {
		// Bare IPv4 destination-port 22 (no protocol) MUST carry tcp+udp l4proto guard.
		if strings.Contains(line, "meta nfproto ipv4") &&
			(strings.Contains(line, "th dport 22") || strings.Contains(line, "th dport ssh")) &&
			strings.HasSuffix(line, " accept") {
			if containsAny(line, []string{"meta l4proto { 6, 17 }", "meta l4proto { tcp, udp }"}) {
				foundBareV4 = true
			}
		}
		// Bare IPv6 source-port 53 (no protocol) MUST carry tcp+udp l4proto guard.
		if strings.Contains(line, "meta nfproto ipv6") &&
			(strings.Contains(line, "th sport 53") || strings.Contains(line, "th sport domain")) &&
			strings.HasSuffix(line, " accept") {
			if containsAny(line, []string{"meta l4proto { 6, 17 }", "meta l4proto { tcp, udp }"}) {
				foundBareV6 = true
			}
		}
		// Explicit `protocol tcp` + port 443 MUST stay TCP-only (never acquire udp/17).
		// Raw oracle text renders `meta l4proto 6 th dport 443`; kernel `nft list table`
		// simplifies the same expression to `tcp dport 443` (or `tcp dport https`).
		if strings.HasSuffix(line, " accept") && !strings.Contains(line, "17") && !strings.Contains(line, "udp") {
			rawTCP := containsAny(line, []string{"th dport 443", "th dport https"}) &&
				containsAny(line, []string{"meta l4proto 6", "meta l4proto tcp"})
			kernelTCP := containsAny(line, []string{"tcp dport 443", "tcp dport https"})
			if rawTCP || kernelTCP {
				foundExplicitTCP = true
			}
		}
		// ICMP term with port MUST NOT acquire tcp/udp fallback (would match nothing -> fail-open).
		if strings.Contains(line, "icmp type") && strings.HasSuffix(line, " drop") {
			if containsAny(line, []string{"meta l4proto { 6, 17 }", "meta l4proto { tcp, udp }"}) {
				t.Errorf("%s: ICMP term acquired tcp/udp fallback (matches nothing / fail-open): %s", side, line)
			}
			foundICMP = true
		}
		// Portless term MUST NOT acquire any meta l4proto predicate.
		if strings.Contains(line, "ip saddr 10.0.0.0/8") && strings.HasSuffix(line, " accept") {
			if strings.Contains(line, "meta l4proto") {
				t.Errorf("%s: portless term unexpectedly acquired meta l4proto: %s", side, line)
			}
			foundPortless = true
		}
	}
	if !foundBareV4 {
		t.Errorf("%s: bare IPv4 port term missing `meta l4proto { 6, 17 }` / `{ tcp, udp }` guard\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
	if !foundBareV6 {
		t.Errorf("%s: bare IPv6 port term missing `meta l4proto { 6, 17 }` / `{ tcp, udp }` guard\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
	if !foundExplicitTCP {
		t.Errorf("%s: explicit TCP port term missing TCP-only l4proto predicate\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
	if !foundICMP {
		t.Errorf("%s: ICMP term missing from rendered lo0 rules\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
	if !foundPortless {
		t.Errorf("%s: portless term missing from rendered lo0 rules\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
}

func TestLo0PortFallbackPropertyFromConfig(t *testing.T) {
	cfg := configPropertyLo0FallbackFixture()
	payload := buildLo0FilterPayload(cfg, "lo0-v4", "lo0-v6")
	assertLo0PortFallbackProperty(t, "oracle-lo0", extractInputChainRules(payload))
}
