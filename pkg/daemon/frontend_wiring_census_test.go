package daemon

import (
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cli"
	"github.com/psaab/xpf/pkg/grpcapi"
)

// #17323: Frontend wiring completeness census.
//
// Daemon-owned observability and control callbacks live on *Daemon and are
// wired by hand into grpcapi.Config (daemon_run_servers.go) and the console
// *cli.CLI (daemon_run.go). Because an unwired callback renders nothing by
// design (#7181), forgetting a console setter fails silently — which is how
// #7181 shipped without wiring console `show security zones [detail]`.
//
// Every func field on grpcapi.Config MUST appear in grpcConfigFuncWiring as
// either:
//   - the exact `*cli.CLI` `Set*` method name (which must exist on *cli.CLI
//     AND be called on `shell.` in daemon_run.go), or
//   - "rpc-only: <non-empty reason>".
//
// Every `Set*` method on `*cli.CLI` MUST either be targeted by
// grpcConfigFuncWiring or appear in cliOnlySetters with a reason (non-func
// daemon fields or console-only hooks). Any unclassified field, unclassified
// setter, stale row, or unwired setter call in daemon_run.go turns this test
// red.

var grpcConfigFuncWiring = map[string]string{
	"RPMResultsFn":                "SetRPMResultsFn",
	"IPMonStatusFn":               "SetIPMonStatusFn",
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
	"FlowCollectorHealthFn":       "SetFlowCollectorHealthFn",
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

// cliOnlySetters classifies *cli.CLI Set* methods that do not correspond to a
// func field on grpcapi.Config (either they correspond to non-func
// grpcapi.Config fields or are console-specific hooks).
var cliOnlySetters = map[string]string{
	"SetVersion":                  "non-func grpcapi.Config.Version wired in daemon_run.go",
	"SetForwardingSampler":        "non-func grpcapi.Config.FwdSampler wired in daemon_run.go",
	"SetVRRPManager":              "non-func grpcapi.Config.VRRPMgr wired in daemon_run.go",
	"SetRAManager":                "non-func grpcapi.Config.RAMgr wired in daemon_run.go (#17323)",
	"SetApplyConfigFn":            "console-only non-commit reconcile fallback (rollback/confirm) wired in daemon_run.go",
	"SetFabricAuthUnarmedAlarmFn": "console-only bridge reading grpcapi.Server.FabricAuthUnarmedAlarm(); gRPC server owns the state directly",
	"SetUserClass":                "console-only RBAC login class wired via cli_rbac.go (#6701)",
	"SetRefreshUserClassFn":       "console-only RBAC refresher wired in daemon_run.go (#16071)",
}

func checkFrontendWiringCensus(
	grpcCfgType reflect.Type,
	cliPtrType reflect.Type,
	funcTable map[string]string,
	cliOnly map[string]string,
	daemonRunSrc string,
) []string {
	var errs []string

	// 1. Collect all func fields on grpcapi.Config.
	funcFields := make(map[string]bool)
	for i := 0; i < grpcCfgType.NumField(); i++ {
		f := grpcCfgType.Field(i)
		if f.Type.Kind() != reflect.Func {
			continue
		}
		funcFields[f.Name] = true
		entry, ok := funcTable[f.Name]
		if !ok {
			errs = append(errs, fmt.Sprintf("unclassified grpcapi.Config func field %q: add it to grpcConfigFuncWiring as a *cli.CLI Set* method or \"rpc-only: <reason>\"", f.Name))
			continue
		}
		if strings.HasPrefix(entry, "rpc-only:") {
			reason := strings.TrimSpace(strings.TrimPrefix(entry, "rpc-only:"))
			if reason == "" {
				errs = append(errs, fmt.Sprintf("grpcapi.Config.%s marked rpc-only without a reason", f.Name))
			}
			continue
		}
		if _, ok := cliPtrType.MethodByName(entry); !ok {
			errs = append(errs, fmt.Sprintf("grpcapi.Config.%s maps to %q, which does not exist on *cli.CLI", f.Name, entry))
			continue
		}
		callToken := "shell." + entry + "("
		if !strings.Contains(daemonRunSrc, callToken) {
			errs = append(errs, fmt.Sprintf("grpcapi.Config.%s maps to %s, but daemon_run.go does not call %q", f.Name, entry, callToken))
		}
	}

	// 2. Detect stale rows in funcTable.
	targetedSetters := make(map[string]bool)
	for field, entry := range funcTable {
		if !funcFields[field] {
			errs = append(errs, fmt.Sprintf("stale row in grpcConfigFuncWiring: %q is not a func field on grpcapi.Config", field))
		}
		if !strings.HasPrefix(entry, "rpc-only:") {
			targetedSetters[entry] = true
		}
	}

	// 3. Collect all Set* methods on *cli.CLI and verify classification.
	cliSetters := make(map[string]bool)
	for i := 0; i < cliPtrType.NumMethod(); i++ {
		m := cliPtrType.Method(i)
		if !strings.HasPrefix(m.Name, "Set") {
			continue
		}
		cliSetters[m.Name] = true
		if targetedSetters[m.Name] {
			continue
		}
		reason, ok := cliOnly[m.Name]
		if !ok {
			errs = append(errs, fmt.Sprintf("unclassified *cli.CLI setter %q: map it in grpcConfigFuncWiring or document it in cliOnlySetters", m.Name))
		} else if strings.TrimSpace(reason) == "" {
			errs = append(errs, fmt.Sprintf("cliOnlySetters[%q] has an empty reason", m.Name))
		}
	}

	// 4. Detect stale or duplicate rows in cliOnly.
	for setter := range cliOnly {
		if !cliSetters[setter] {
			errs = append(errs, fmt.Sprintf("stale row in cliOnlySetters: %q is not a Set* method on *cli.CLI", setter))
		}
		if targetedSetters[setter] {
			errs = append(errs, fmt.Sprintf("duplicate row: %q is in both grpcConfigFuncWiring and cliOnlySetters", setter))
		}
	}

	sort.Strings(errs)
	return errs
}

func readDaemonRunSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("daemon_run.go")
	if err != nil {
		t.Fatalf("read daemon_run.go: %v", err)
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
	daemonRunSrc := readDaemonRunSource(t)
	errs := checkFrontendWiringCensus(
		reflect.TypeOf(grpcapi.Config{}),
		reflect.TypeOf((*cli.CLI)(nil)),
		grpcConfigFuncWiring,
		cliOnlySetters,
		daemonRunSrc,
	)
	if len(errs) > 0 {
		t.Fatalf("frontend wiring census violations:\n  %s", strings.Join(errs, "\n  "))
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
		cliOnlySetters,
		readDaemonRunSource(t),
	)
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, `unclassified grpcapi.Config func field "HostInboundAppliedFn"`) {
		t.Fatalf("expected unclassified HostInboundAppliedFn error, got:\n%s", joined)
	}
	if !strings.Contains(joined, `unclassified *cli.CLI setter "SetHostInboundAppliedFn"`) {
		t.Fatalf("expected unclassified SetHostInboundAppliedFn error, got:\n%s", joined)
	}
}

// Negative control 2: adding an unclassified func field to grpcapi.Config MUST
// turn the census red.
func TestFrontendWiringCensusFailsOnUnclassifiedFuncField17323(t *testing.T) {
	baseType := reflect.TypeOf(grpcapi.Config{})
	fields := make([]reflect.StructField, 0, baseType.NumField()+1)
	for i := 0; i < baseType.NumField(); i++ {
		f := baseType.Field(i)
		if f.PkgPath != "" {
			continue
		}
		fields = append(fields, reflect.StructField{Name: f.Name, Type: f.Type})
	}
	fields = append(fields, reflect.StructField{
		Name: "UnclassifiedNewStateFn",
		Type: reflect.TypeOf(func() string { return "" }),
	})
	augmentedType := reflect.StructOf(fields)

	errs := checkFrontendWiringCensus(
		augmentedType,
		reflect.TypeOf((*cli.CLI)(nil)),
		grpcConfigFuncWiring,
		cliOnlySetters,
		readDaemonRunSource(t),
	)
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, `unclassified grpcapi.Config func field "UnclassifiedNewStateFn"`) {
		t.Fatalf("expected unclassified UnclassifiedNewStateFn error, got:\n%s", joined)
	}
}

// Negative control 3: a stale row in grpcConfigFuncWiring MUST fail the census.
func TestFrontendWiringCensusFailsOnStaleRow17323(t *testing.T) {
	table := copyStringMap(grpcConfigFuncWiring)
	table["RemovedCallbackFn"] = "rpc-only: stale entry"

	errs := checkFrontendWiringCensus(
		reflect.TypeOf(grpcapi.Config{}),
		reflect.TypeOf((*cli.CLI)(nil)),
		table,
		cliOnlySetters,
		readDaemonRunSource(t),
	)
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, `stale row in grpcConfigFuncWiring: "RemovedCallbackFn"`) {
		t.Fatalf("expected stale row error, got:\n%s", joined)
	}
}

// Negative control 4: declaring SetHostInboundAppliedFn without calling it in
// daemon_run.go MUST fail the census.
func TestFrontendWiringCensusFailsWhenDaemonRunDropsSetterCall17323(t *testing.T) {
	stripped := strings.ReplaceAll(readDaemonRunSource(t), "shell.SetHostInboundAppliedFn(", "// removed(")

	errs := checkFrontendWiringCensus(
		reflect.TypeOf(grpcapi.Config{}),
		reflect.TypeOf((*cli.CLI)(nil)),
		grpcConfigFuncWiring,
		cliOnlySetters,
		stripped,
	)
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, "daemon_run.go does not call \"shell.SetHostInboundAppliedFn(\"") {
		t.Fatalf("expected missing daemon_run.go call error, got:\n%s", joined)
	}
}
