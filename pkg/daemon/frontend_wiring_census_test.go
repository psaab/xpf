package daemon

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cli"
	"github.com/psaab/xpf/pkg/feeds"
	"github.com/psaab/xpf/pkg/grpcapi"
)

// #17323: Frontend wiring completeness census (AST + reflection).
//
// Daemon-owned observability and control callbacks live on *Daemon and are
// wired by hand into grpcapi.Config (daemon_run_servers.go) and the console
// *cli.CLI (daemon_run.go). Because an unwired callback renders nothing by
// design (#7181), forgetting a console setter or a gRPC config field fails
// silently — which is how #7181 shipped without wiring console `show security
// zones [detail]` and how `RAMgr` was wired into gRPC only.
//
// This census guards THREE links simultaneously:
//  1. Every func field on grpcapi.Config MUST appear in grpcConfigFuncWiring
//     as either an exact `*cli.CLI` `Set*` method name or `"rpc-only: <reason>"`.
//  2. Every non-func exported field on grpcapi.Config MUST appear in
//     grpcConfigNonFuncWiring as either a `*cli.CLI` `Set*` method name,
//     `"cli-ctor: <reason>"`, or `"rpc-only: <reason>"`.
//  3. Every `*cli.CLI` `Set*` method MUST be targeted by one of the two
//     grpcapi.Config tables OR documented in cliOnlySetters, AND every mapped
//     setter MUST be actually invoked on `shell.` inside `(*Daemon).Run` in
//     daemon_run.go with non-nil arguments and sufficient arity (verified via
//     go/parser + go/ast, never raw string search).
//  4. `(*Daemon).grpcServerConfig` in daemon_run_servers.go MUST bind every
//     non-seam func field on grpcapi.Config (runtime reflection mirroring
//     #9443's apiServerConfig check, plus AST verification of the composite
//     literal and startGRPCServer's call).

var grpcConfigFuncWiring = map[string]string{
	"RPMResultsFn":                "SetRPMResultsFn",
	"IPMonStatusFn":               "SetIPMonStatusFn",
	"LBStateFn":                   "SetLBStateFn",
	"LBAgentsFn":                  "SetLBAgentsFn",
	"BMPStatusFn":                 "SetBMPStatusFn",
	"ForwardingMgrFn":             "SetForwardingMgrFn",
	"TailscaleStatusFn":           "SetTailscaleStatusFn",
	"NATPoolAlarmsFn":             "SetNATPoolAlarmsFn",
	"NATPoolExhaustionAlarmsFn":   "SetNATPoolExhaustionAlarmsFn",
	"ClockSkewAlarmsFn":           "SetClockSkewAlarmsFn",
	"PeerSnapshotProtocolAlarmFn": "SetPeerSnapshotProtocolAlarmFn",
	"DeltaSchemaWithheldFn":       "SetDeltaSchemaWithheldFn",
	"FeedsFn":                     "SetFeedsFn",
	"FeedsAckFn":                  "SetFeedsAckFn",
	"FeedOverlayFn":               "SetFeedOverlayFn",
	"LLDPNeighborsFn":             "SetLLDPNeighborsFn",
	"DDNSStatsFn":                 "SetDDNSStatsFn",
	"DDNSOwnedRecordsFn":          "SetDDNSOwnedRecordsFn",
	"SurfaceADDNSStatsFn":         "SetSurfaceADDNSStatsFn",
	"SurfaceADDNSStatusFn":        "SetSurfaceADDNSStatusFn",
	"SurfaceADDNSForceFn":         "SetSurfaceADDNSForceFn",
	"GeoIPStatusFn":               "SetGeoIPFns",
	"GeoIPLookupFn":               "SetGeoIPFns",
	"GeoIPViewFn":                 "SetGeoIPViewFn",
	"FlowCollectorHealthFn":       "SetFlowCollectorHealthFn",
	"FlowExportTestFn":            "SetFlowExportTestFn",
	"RatesFn":                     "SetRatesFn",
	"PCPStatsFn":                  "SetPCPCallbacks",
	"PCPLeasesFn":                 "SetPCPCallbacks",
	"PCPLeasesBoundedFn":          "rpc-only: bounded gRPC summary/mappings preview snapshot (#20789); local console renders full table via PCPLeasesFn",
	"PCPClearFn":                  "SetPCPCallbacks",
	"NATConsistencyFn":            "SetCGNATCallbacks",
	"NATTestLoggingFn":            "SetCGNATCallbacks",
	"CommitFn":                    "SetCommitFns",
	"CommitConfirmedFn":           "SetCommitFns",
	"ZeroizeFn":                   "SetFactoryResetFn",
	"FabricPeerAddrFn":            "SetFabricPeer",
	"FabricVRFDeviceFn":           "SetFabricPeer",
	"ListenersFn":                 "SetListenersFn",
	"KernelUpgradeStatusFn":       "SetKernelUpgradeStatusFn",
	"BootstrapImportFn":           "SetBootstrapImportFn",
	"HostInboundAppliedFn":        "SetHostInboundAppliedFn",
	"PeerLookupFn":                "rpc-only: test seam overriding primary gRPC socket peer-identity lookup (#5278); console uses osident.Current()",
	"D11ArmFn":                    "rpc-only: D11 attestation authority arm RPC; not exposed on the interactive console",
	"D11LedgerFn":                 "rpc-only: D11 attestation evidence ledger RPC; not exposed on the interactive console",
}

// grpcConfigNonFuncWiring classifies every non-func exported field on
// grpcapi.Config so future manager fields (like RAMgr) cannot be wired into
// gRPC while silently omitted from the console.
var grpcConfigNonFuncWiring = map[string]string{
	"Store":      "cli-ctor: passed to cli.New in daemon_run.go",
	"DP":         "cli-ctor: passed to cli.New as cliDP in daemon_run.go",
	"EventBuf":   "cli-ctor: passed to cli.New in daemon_run.go",
	"Routing":    "cli-ctor: passed to cli.New in daemon_run.go",
	"FRR":        "cli-ctor: passed to cli.New in daemon_run.go",
	"IPsec":      "cli-ctor: passed to cli.New in daemon_run.go",
	"Cluster":    "cli-ctor: passed to cli.New in daemon_run.go",
	"DHCP":       "cli-ctor: passed to cli.New in daemon_run.go",
	"DHCPServer": "rpc-only: console reads Kea leases directly via dhcpserver.New() (cli.dhcpServerFn test seam)",
	"VRRPMgr":    "SetVRRPManager",
	"RAMgr":      "SetRAManager",
	"Version":    "SetVersion",
	"FwdSampler": "SetForwardingSampler",
}

// cliOnlySetters classifies *cli.CLI Set* methods that have no corresponding
// grpcapi.Config field. Every entry except SetUserClass (applied via
// applyCLILoginClass in cli_rbac.go) is still AST-verified to be called on
// `shell.` inside `(*Daemon).Run`.
var cliOnlySetters = map[string]string{
	"SetApplyConfigFn":            "console-only non-commit reconcile fallback (rollback/confirm) wired in daemon_run.go",
	"SetFabricAuthUnarmedAlarmFn": "console-only bridge reading grpcapi.Server.FabricAuthUnarmedAlarm(); gRPC server owns the state directly",
	"SetUserClass":                "console-only RBAC login class wired via applyCLILoginClass in cli_rbac.go (#6701)",
	"SetRefreshUserClassFn":       "console-only RBAC refresher wired in daemon_run.go (#16071)",
}

// grpcConfigInjectionSeams17323 are the grpcapi.Config func fields that are
// test injection seams where nil selects the production default (mirroring
// apiConfigInjectionSeams9443).
var grpcConfigInjectionSeams17323 = map[string]string{
	"PeerLookupFn": "nil selects pkg/authz kernel peer lookup (#5278)",
}

type shellCallInfo struct {
	argCount  int
	hasNilArg bool
}

type daemonRunASTSummary struct {
	shellCalls               map[string][]shellCallInfo
	calledApplyCLILogin      bool
	calledCLINew             bool
	cliRBACCallsSetUserClass bool
}

func isLiteralIdent(expr ast.Expr, name string) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == name
}

func inspectLiveBlock(node ast.Node, fn func(ast.Node)) {
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if ifStmt, ok := n.(*ast.IfStmt); ok && isLiteralIdent(ifStmt.Cond, "false") {
			// Skip dead `if false { ... }` branch; still inspect Else if present.
			if ifStmt.Else != nil {
				inspectLiveBlock(ifStmt.Else, fn)
			}
			return false
		}
		fn(n)
		return true
	})
}

func findMethodDecl(file *ast.File, recvName, funcName string) *ast.FuncDecl {
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name == nil || fd.Name.Name != funcName || fd.Recv == nil || len(fd.Recv.List) != 1 {
			continue
		}
		recvType := fd.Recv.List[0].Type
		if star, ok := recvType.(*ast.StarExpr); ok {
			recvType = star.X
		}
		if id, ok := recvType.(*ast.Ident); ok && id.Name == recvName {
			return fd
		}
	}
	return nil
}

func parseDaemonRunShellCalls(daemonRunSrc, cliRBACSrc string) (daemonRunASTSummary, error) {
	summary := daemonRunASTSummary{
		shellCalls: make(map[string][]shellCallInfo),
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "daemon_run.go", daemonRunSrc, 0)
	if err != nil {
		return summary, fmt.Errorf("parse daemon_run.go: %w", err)
	}
	runDecl := findMethodDecl(file, "Daemon", "Run")
	if runDecl == nil || runDecl.Body == nil {
		return summary, fmt.Errorf("(*Daemon).Run not found in daemon_run.go")
	}
	inspectLiveBlock(runDecl.Body, func(n ast.Node) {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return
		}
		switch fun := call.Fun.(type) {
		case *ast.SelectorExpr:
			if isLiteralIdent(fun.X, "shell") {
				info := shellCallInfo{argCount: len(call.Args)}
				for _, arg := range call.Args {
					if isLiteralIdent(arg, "nil") {
						info.hasNilArg = true
					}
				}
				summary.shellCalls[fun.Sel.Name] = append(summary.shellCalls[fun.Sel.Name], info)
			}
			if isLiteralIdent(fun.X, "cli") && fun.Sel.Name == "New" {
				summary.calledCLINew = true
			}
		case *ast.Ident:
			if fun.Name == "applyCLILoginClass" && len(call.Args) > 0 && isLiteralIdent(call.Args[0], "shell") {
				summary.calledApplyCLILogin = true
			}
		}
	})

	rbacFile, err := parser.ParseFile(fset, "cli_rbac.go", cliRBACSrc, 0)
	if err != nil {
		return summary, fmt.Errorf("parse cli_rbac.go: %w", err)
	}
	inspectLiveBlock(rbacFile, func(n ast.Node) {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && isLiteralIdent(sel.X, "shell") && sel.Sel.Name == "SetUserClass" {
			summary.cliRBACCallsSetUserClass = true
		}
	})
	return summary, nil
}

func checkFrontendWiringCensus(
	grpcCfgType reflect.Type,
	cliPtrType reflect.Type,
	funcTable map[string]string,
	nonFuncTable map[string]string,
	cliOnly map[string]string,
	daemonRunSrc string,
	cliRBACSrc string,
) []string {
	var errs []string

	summary, err := parseDaemonRunShellCalls(daemonRunSrc, cliRBACSrc)
	if err != nil {
		return []string{err.Error()}
	}

	// Track all setters targeted by grpcConfigFuncWiring / grpcConfigNonFuncWiring
	// and how many fields map into each setter (arity guard for multi-arg setters).
	setterFieldCounts := make(map[string]int)
	funcFields := make(map[string]bool)
	nonFuncFields := make(map[string]bool)

	// 1. Inspect every exported field of grpcapi.Config (func + non-func).
	for i := 0; i < grpcCfgType.NumField(); i++ {
		f := grpcCfgType.Field(i)
		if f.PkgPath != "" {
			continue
		}
		if f.Type.Kind() == reflect.Func {
			funcFields[f.Name] = true
			entry, ok := funcTable[f.Name]
			if !ok {
				errs = append(errs, fmt.Sprintf("unclassified grpcapi.Config func field %q: add it to grpcConfigFuncWiring as a *cli.CLI Set* method or \"rpc-only: <reason>\"", f.Name))
				continue
			}
			if strings.HasPrefix(entry, "rpc-only:") {
				if strings.TrimSpace(strings.TrimPrefix(entry, "rpc-only:")) == "" {
					errs = append(errs, fmt.Sprintf("grpcapi.Config.%s marked rpc-only without a reason", f.Name))
				}
				continue
			}
			if _, ok := cliPtrType.MethodByName(entry); !ok {
				errs = append(errs, fmt.Sprintf("grpcapi.Config.%s maps to %q, which does not exist on *cli.CLI", f.Name, entry))
				continue
			}
			setterFieldCounts[entry]++
		} else {
			nonFuncFields[f.Name] = true
			entry, ok := nonFuncTable[f.Name]
			if !ok {
				errs = append(errs, fmt.Sprintf("unclassified grpcapi.Config non-func field %q: add it to grpcConfigNonFuncWiring as a *cli.CLI Set* method, \"cli-ctor: <reason>\", or \"rpc-only: <reason>\"", f.Name))
				continue
			}
			switch {
			case strings.HasPrefix(entry, "rpc-only:"):
				if strings.TrimSpace(strings.TrimPrefix(entry, "rpc-only:")) == "" {
					errs = append(errs, fmt.Sprintf("grpcapi.Config.%s marked rpc-only without a reason", f.Name))
				}
			case strings.HasPrefix(entry, "cli-ctor:"):
				if strings.TrimSpace(strings.TrimPrefix(entry, "cli-ctor:")) == "" {
					errs = append(errs, fmt.Sprintf("grpcapi.Config.%s marked cli-ctor without a reason", f.Name))
				}
				if !summary.calledCLINew {
					errs = append(errs, fmt.Sprintf("grpcapi.Config.%s marked cli-ctor, but (*Daemon).Run does not call cli.New", f.Name))
				}
			default:
				if _, ok := cliPtrType.MethodByName(entry); !ok {
					errs = append(errs, fmt.Sprintf("grpcapi.Config.%s maps to %q, which does not exist on *cli.CLI", f.Name, entry))
					continue
				}
				setterFieldCounts[entry]++
			}
		}
	}

	// 2. Detect stale rows in funcTable and nonFuncTable.
	for field := range funcTable {
		if !funcFields[field] {
			errs = append(errs, fmt.Sprintf("stale row in grpcConfigFuncWiring: %q is not a func field on grpcapi.Config", field))
		}
	}
	for field := range nonFuncTable {
		if !nonFuncFields[field] {
			errs = append(errs, fmt.Sprintf("stale row in grpcConfigNonFuncWiring: %q is not a non-func field on grpcapi.Config", field))
		}
	}

	// 3. Collect all Set* methods on *cli.CLI and verify classification + AST wiring.
	cliSetters := make(map[string]bool)
	for i := 0; i < cliPtrType.NumMethod(); i++ {
		m := cliPtrType.Method(i)
		if !strings.HasPrefix(m.Name, "Set") {
			continue
		}
		cliSetters[m.Name] = true
		minArgs, mapped := setterFieldCounts[m.Name]
		if !mapped {
			reason, ok := cliOnly[m.Name]
			if !ok {
				errs = append(errs, fmt.Sprintf("unclassified *cli.CLI setter %q: map it in grpcConfigFuncWiring/grpcConfigNonFuncWiring or document it in cliOnlySetters", m.Name))
				continue
			}
			if strings.TrimSpace(reason) == "" {
				errs = append(errs, fmt.Sprintf("cliOnlySetters[%q] has an empty reason", m.Name))
			}
			minArgs = 1
		}

		// Verify AST call in (*Daemon).Run (or applyCLILoginClass for SetUserClass).
		if m.Name == "SetUserClass" {
			if !summary.calledApplyCLILogin || !summary.cliRBACCallsSetUserClass {
				errs = append(errs, "SetUserClass must be wired via applyCLILoginClass(shell, ...) in (*Daemon).Run and shell.SetUserClass in cli_rbac.go")
			}
			continue
		}
		calls := summary.shellCalls[m.Name]
		if len(calls) == 0 {
			errs = append(errs, fmt.Sprintf("*cli.CLI.%s is classified as wired, but (*Daemon).Run never calls shell.%s(...)", m.Name, m.Name))
			continue
		}
		for _, c := range calls {
			if c.hasNilArg {
				errs = append(errs, fmt.Sprintf("(*Daemon).Run calls shell.%s with a literal nil argument", m.Name))
			}
			if c.argCount < minArgs {
				errs = append(errs, fmt.Sprintf("(*Daemon).Run calls shell.%s with %d arg(s), want at least %d", m.Name, c.argCount, minArgs))
			}
		}
	}

	// 4. Detect stale or duplicate rows in cliOnly.
	for setter := range cliOnly {
		if !cliSetters[setter] {
			errs = append(errs, fmt.Sprintf("stale row in cliOnlySetters: %q is not a Set* method on *cli.CLI", setter))
		}
		if _, mapped := setterFieldCounts[setter]; mapped {
			errs = append(errs, fmt.Sprintf("duplicate row: %q is mapped by grpcapi.Config AND listed in cliOnlySetters", setter))
		}
	}

	sort.Strings(errs)
	return errs
}

func checkGRPCServerConfigAST(daemonRunServersSrc string, grpcCfgType reflect.Type, seams map[string]string) []string {
	var errs []string
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "daemon_run_servers.go", daemonRunServersSrc, 0)
	if err != nil {
		return []string{fmt.Sprintf("parse daemon_run_servers.go: %v", err)}
	}

	startDecl := findMethodDecl(file, "Daemon", "startGRPCServer")
	if startDecl == nil || startDecl.Body == nil {
		return []string{"(*Daemon).startGRPCServer not found in daemon_run_servers.go"}
	}
	calledHelper := false
	inspectLiveBlock(startDecl.Body, func(n ast.Node) {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && isLiteralIdent(sel.X, "d") && sel.Sel.Name == "grpcServerConfig" {
			calledHelper = true
		}
	})
	if !calledHelper {
		errs = append(errs, "(*Daemon).startGRPCServer must obtain its grpcapi.Config from d.grpcServerConfig(...)")
	}

	cfgDecl := findMethodDecl(file, "Daemon", "grpcServerConfig")
	if cfgDecl == nil || cfgDecl.Body == nil {
		return append(errs, "(*Daemon).grpcServerConfig not found in daemon_run_servers.go")
	}

	assigned := make(map[string]ast.Expr)
	foundLiteral := false
	inspectLiveBlock(cfgDecl.Body, func(n ast.Node) {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return
		}
		sel, ok := cl.Type.(*ast.SelectorExpr)
		if !ok || !isLiteralIdent(sel.X, "grpcapi") || sel.Sel.Name != "Config" {
			return
		}
		foundLiteral = true
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if key, ok := kv.Key.(*ast.Ident); ok {
				assigned[key.Name] = kv.Value
			}
		}
	})
	if !foundLiteral {
		return append(errs, "(*Daemon).grpcServerConfig has no grpcapi.Config composite literal")
	}

	for i := 0; i < grpcCfgType.NumField(); i++ {
		f := grpcCfgType.Field(i)
		if f.PkgPath != "" {
			continue
		}
		val, present := assigned[f.Name]
		_, isSeam := seams[f.Name]
		switch {
		case isSeam && present:
			errs = append(errs, fmt.Sprintf("grpcapi.Config.%s is listed as a test seam but assigned in grpcServerConfig", f.Name))
		case !isSeam && !present:
			errs = append(errs, fmt.Sprintf("grpcapi.Config.%s is missing from grpcServerConfig literal in daemon_run_servers.go", f.Name))
		case !isSeam && isLiteralIdent(val, "nil"):
			errs = append(errs, fmt.Sprintf("grpcapi.Config.%s is assigned literal nil in grpcServerConfig", f.Name))
		}
	}

	sort.Strings(errs)
	return errs
}

func readFileInPkg(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func TestFrontendWiringCensus17323(t *testing.T) {
	errs := checkFrontendWiringCensus(
		reflect.TypeOf(grpcapi.Config{}),
		reflect.TypeOf((*cli.CLI)(nil)),
		grpcConfigFuncWiring,
		grpcConfigNonFuncWiring,
		cliOnlySetters,
		readFileInPkg(t, "daemon_run.go"),
		readFileInPkg(t, "cli_rbac.go"),
	)
	if len(errs) > 0 {
		t.Fatalf("frontend wiring census violations:\n  %s", strings.Join(errs, "\n  "))
	}
}

// Runtime + AST check of (*Daemon).grpcServerConfig, mirroring #9443's
// TestAPIServerConfigBindsEveryHook_9443.
func TestGRPCServerConfigBindsEveryHook17323(t *testing.T) {
	// 1. Runtime reflection with non-nil feeds.Manager: every non-seam func
	// field must be bound (including FeedsAckFn).
	dWithFeeds := &Daemon{feeds: feeds.New(nil)}
	cfg := dWithFeeds.grpcServerConfig(nil, nil)
	v := reflect.ValueOf(cfg)
	ty := v.Type()
	funcs := 0
	for i := 0; i < ty.NumField(); i++ {
		f := ty.Field(i)
		if f.Type.Kind() != reflect.Func {
			continue
		}
		funcs++
		set := !v.Field(i).IsNil()
		reason, seam := grpcConfigInjectionSeams17323[f.Name]
		switch {
		case seam && set:
			t.Errorf("#17323: grpcapi.Config.%s is listed as an injection seam (%s) but grpcServerConfig now sets it", f.Name, reason)
		case !seam && !set:
			t.Errorf("#17323: grpcapi.Config.%s is not assigned by grpcServerConfig; wire it there or list it as a seam", f.Name)
		}
	}
	for name := range grpcConfigInjectionSeams17323 {
		if _, ok := ty.FieldByName(name); !ok {
			t.Errorf("#17323: seam %s no longer exists on grpcapi.Config", name)
		}
	}
	if funcs < 25 {
		t.Fatalf("precondition: expected grpcapi.Config to carry >=25 func hooks, found %d", funcs)
	}

	// 2. When d.feeds == nil, FeedsAckFn stays nil while every other non-seam
	// hook (including HostInboundAppliedFn) stays bound.
	cfgNoFeeds := (&Daemon{}).grpcServerConfig(nil, nil)
	if cfgNoFeeds.FeedsAckFn != nil {
		t.Error("expected FeedsAckFn == nil when d.feeds == nil")
	}
	if cfgNoFeeds.HostInboundAppliedFn == nil {
		t.Fatal("HostInboundAppliedFn must be bound even when d.feeds == nil")
	}

	// 3. AST check of daemon_run_servers.go: startGRPCServer calls
	// d.grpcServerConfig and every non-seam field (func + non-func) is set.
	astErrs := checkGRPCServerConfigAST(
		readFileInPkg(t, "daemon_run_servers.go"),
		ty,
		grpcConfigInjectionSeams17323,
	)
	if len(astErrs) > 0 {
		t.Fatalf("grpcServerConfig AST violations:\n  %s", strings.Join(astErrs, "\n  "))
	}
}

// Negative control 1: deleting the HostInboundAppliedFn row MUST turn the
// census red (both as an unclassified grpcapi.Config func field and as an
// unclassified *cli.CLI setter).
func TestFrontendWiringCensusFailsWhenHostInboundRowDeleted17323(t *testing.T) {
	table := copyStringMap(grpcConfigFuncWiring)
	delete(table, "HostInboundAppliedFn")

	errs := checkFrontendWiringCensus(
		reflect.TypeOf(grpcapi.Config{}),
		reflect.TypeOf((*cli.CLI)(nil)),
		table,
		grpcConfigNonFuncWiring,
		cliOnlySetters,
		readFileInPkg(t, "daemon_run.go"),
		readFileInPkg(t, "cli_rbac.go"),
	)
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, `unclassified grpcapi.Config func field "HostInboundAppliedFn"`) {
		t.Fatalf("expected unclassified HostInboundAppliedFn error, got:\n%s", joined)
	}
	if !strings.Contains(joined, `unclassified *cli.CLI setter "SetHostInboundAppliedFn"`) {
		t.Fatalf("expected unclassified SetHostInboundAppliedFn error, got:\n%s", joined)
	}
}

// Negative control 2: adding an unclassified func field OR an unclassified
// non-func field to grpcapi.Config MUST turn the census red.
func TestFrontendWiringCensusFailsOnUnclassifiedFields17323(t *testing.T) {
	baseType := reflect.TypeOf(grpcapi.Config{})
	baseFields := make([]reflect.StructField, 0, baseType.NumField()+1)
	for i := 0; i < baseType.NumField(); i++ {
		f := baseType.Field(i)
		if f.PkgPath != "" {
			continue
		}
		baseFields = append(baseFields, reflect.StructField{Name: f.Name, Type: f.Type})
	}
	daemonRunSrc := readFileInPkg(t, "daemon_run.go")
	cliRBACSrc := readFileInPkg(t, "cli_rbac.go")

	t.Run("unclassified func field", func(t *testing.T) {
		fields := append(append([]reflect.StructField(nil), baseFields...), reflect.StructField{
			Name: "UnclassifiedNewStateFn",
			Type: reflect.TypeOf(func() string { return "" }),
		})
		errs := checkFrontendWiringCensus(
			reflect.StructOf(fields),
			reflect.TypeOf((*cli.CLI)(nil)),
			grpcConfigFuncWiring,
			grpcConfigNonFuncWiring,
			cliOnlySetters,
			daemonRunSrc,
			cliRBACSrc,
		)
		joined := strings.Join(errs, "\n")
		if !strings.Contains(joined, `unclassified grpcapi.Config func field "UnclassifiedNewStateFn"`) {
			t.Fatalf("expected unclassified func field error, got:\n%s", joined)
		}
	})

	t.Run("unclassified non-func field", func(t *testing.T) {
		fields := append(append([]reflect.StructField(nil), baseFields...), reflect.StructField{
			Name: "UnclassifiedNewMgr",
			Type: reflect.TypeOf((*int)(nil)),
		})
		errs := checkFrontendWiringCensus(
			reflect.StructOf(fields),
			reflect.TypeOf((*cli.CLI)(nil)),
			grpcConfigFuncWiring,
			grpcConfigNonFuncWiring,
			cliOnlySetters,
			daemonRunSrc,
			cliRBACSrc,
		)
		joined := strings.Join(errs, "\n")
		if !strings.Contains(joined, `unclassified grpcapi.Config non-func field "UnclassifiedNewMgr"`) {
			t.Fatalf("expected unclassified non-func field error, got:\n%s", joined)
		}
	})
}

// Negative control 3: a stale row in grpcConfigFuncWiring MUST fail the census.
func TestFrontendWiringCensusFailsOnStaleRow17323(t *testing.T) {
	table := copyStringMap(grpcConfigFuncWiring)
	table["RemovedCallbackFn"] = "rpc-only: stale entry"

	errs := checkFrontendWiringCensus(
		reflect.TypeOf(grpcapi.Config{}),
		reflect.TypeOf((*cli.CLI)(nil)),
		table,
		grpcConfigNonFuncWiring,
		cliOnlySetters,
		readFileInPkg(t, "daemon_run.go"),
		readFileInPkg(t, "cli_rbac.go"),
	)
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, `stale row in grpcConfigFuncWiring: "RemovedCallbackFn"`) {
		t.Fatalf("expected stale row error, got:\n%s", joined)
	}
}

// Negative control 4: commenting out a setter, passing literal nil (single- or
// multi-arg), or dropping SetRAManager in daemon_run.go MUST fail the AST check.
func TestFrontendWiringCensusASTNegativeControls17323(t *testing.T) {
	daemonRunSrc := readFileInPkg(t, "daemon_run.go")
	cliRBACSrc := readFileInPkg(t, "cli_rbac.go")

	cases := []struct {
		name    string
		old     string
		new     string
		wantSub string
	}{
		{
			name:    "commented out SetHostInboundAppliedFn",
			old:     "shell.SetHostInboundAppliedFn(d.HostInboundApplied)",
			new:     "// shell.SetHostInboundAppliedFn(d.HostInboundApplied)",
			wantSub: "(*Daemon).Run never calls shell.SetHostInboundAppliedFn(...)",
		},
		{
			name:    "literal nil argument to SetHostInboundAppliedFn",
			old:     "shell.SetHostInboundAppliedFn(d.HostInboundApplied)",
			new:     "shell.SetHostInboundAppliedFn(nil)",
			wantSub: "calls shell.SetHostInboundAppliedFn with a literal nil argument",
		},
		{
			name:    "partial literal nil in multi-arg SetCommitFns",
			old:     "shell.SetCommitFns(d.shellCommitFn(), d.shellCommitConfirmedFn())",
			new:     "shell.SetCommitFns(d.shellCommitFn(), nil)",
			wantSub: "calls shell.SetCommitFns with a literal nil argument",
		},
		{
			name:    "dropped SetRAManager call",
			old:     "shell.SetRAManager(d.ra)",
			new:     "// shell.SetRAManager(d.ra)",
			wantSub: "(*Daemon).Run never calls shell.SetRAManager(...)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(daemonRunSrc, tc.old) {
				t.Fatalf("precondition failed: daemon_run.go does not contain %q", tc.old)
			}
			mutated := strings.Replace(daemonRunSrc, tc.old, tc.new, 1)
			errs := checkFrontendWiringCensus(
				reflect.TypeOf(grpcapi.Config{}),
				reflect.TypeOf((*cli.CLI)(nil)),
				grpcConfigFuncWiring,
				grpcConfigNonFuncWiring,
				cliOnlySetters,
				mutated,
				cliRBACSrc,
			)
			joined := strings.Join(errs, "\n")
			if !strings.Contains(joined, tc.wantSub) {
				t.Fatalf("expected error containing %q, got:\n%s", tc.wantSub, joined)
			}
		})
	}
}

// Negative control 5: deleting HostInboundAppliedFn from grpcServerConfig in
// daemon_run_servers.go MUST fail the AST census.
func TestGRPCServerConfigASTFailsWhenHostInboundDropped17323(t *testing.T) {
	src := readFileInPkg(t, "daemon_run_servers.go")
	const target = "HostInboundAppliedFn: d.HostInboundApplied,"
	if !strings.Contains(src, target) {
		t.Fatalf("precondition failed: daemon_run_servers.go missing %q", target)
	}
	mutated := strings.Replace(src, target, "// deleted", 1)
	errs := checkGRPCServerConfigAST(mutated, reflect.TypeOf(grpcapi.Config{}), grpcConfigInjectionSeams17323)
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, "grpcapi.Config.HostInboundAppliedFn is missing from grpcServerConfig literal") {
		t.Fatalf("expected missing HostInboundAppliedFn error, got:\n%s", joined)
	}
}
