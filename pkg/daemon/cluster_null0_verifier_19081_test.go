package daemon

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/coalesce"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	v4ClusterNull0JSON19081 = `{"0.0.0.0/0": [{
		"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
		"distance": 250, "tag": 2500, "table": 254,
		"nexthops": [{"fib": true, "unreachable": true, "blackhole": true, "active": true}]
	}]}`
	v4OperatorDiscardJSON19081 = `{"0.0.0.0/0": [{
		"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
		"distance": 5, "table": 254,
		"nexthops": [{"fib": true, "unreachable": true, "blackhole": true, "active": true}]
	}]}`
	v4CoveringDiscardDefaultJSON19081 = `{"0.0.0.0/0": [
		{
			"prefix": "0.0.0.0/0", "protocol": "static", "selected": true, "installed": true,
			"distance": 5, "table": 254,
			"nexthops": [
				{"ip": "192.0.2.1", "active": true, "recursive": true},
				{"fib": true, "unreachable": true, "blackhole": true, "active": true}
			]
		},
		{
			"prefix": "0.0.0.0/0", "protocol": "static", "selected": false, "installed": false,
			"distance": 250, "tag": 2500, "table": 254,
			"nexthops": [{"unreachable": true, "blackhole": true, "active": true}]
		}
	]}`
	v6ClusterNull0JSON19081 = `{"::/0": [{
		"prefix": "::/0", "protocol": "static", "selected": true, "installed": true,
		"distance": 250, "tag": 2500, "table": 254,
		"nexthops": [{"fib": true, "unreachable": true, "blackhole": true, "active": true}]
	}]}`
)

func clusterConfig19081() string {
	return `chassis {
	cluster {
		cluster-id 1;
		node 0;
		reth-count 1;
		redundancy-group 0 { node 0 priority 200; }
		redundancy-group 1 { node 0 priority 200; }
	}
}
`
}

func TestDaemonClusterNull0VerifierWiring19081(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if _, err := store.SyncApply(`routing-options {
	static {
		route 0.0.0.0/0 discard;
	}
}
`, nil); err != nil {
		t.Fatalf("SyncApply standalone: %v", err)
	}

	exec := &frr.RecordingExecutor{
		VtyshResp: map[string]string{
			"show ip route 0.0.0.0/0 json": v4ClusterNull0JSON19081,
			"show ipv6 route ::/0 json":    v6ClusterNull0JSON19081,
		},
	}
	d := &Daemon{
		store: store,
		frr:   frr.NewForTest(t.TempDir()+"/frr.conf", exec),
	}

	// Standalone mode must return false with zero vtysh invocations.
	ok, err := d.verifyClusterNull0Default19081(netlink.FAMILY_V4)
	if err != nil || ok {
		t.Fatalf("standalone verify = (%v, %v), want (false, nil)", ok, err)
	}
	if calls := exec.VtyshCallsSnapshot(); len(calls) != 0 {
		t.Fatalf("standalone verify called vtysh %v, want 0 calls", calls)
	}

	// Switch to cluster mode and wire the production verifier into routing.
	if _, err := store.SyncApply(clusterConfig19081(), nil); err != nil {
		t.Fatalf("SyncApply cluster: %v", err)
	}

	t.Cleanup(routing.SetClusterNull0VerifierForTest(nil))
	d.installClusterNull0Verifier19081()
	t.Cleanup(d.clearClusterNull0Verifier19081)
	t.Cleanup(routing.SetLearnedRouteListFnForTest(func(family int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
		if filter == nil || filter.Table != 254 {
			return nil, nil
		}
		return []netlink.Route{{
			Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: 20, Protocol: netlink.RouteProtocol(196),
		}}, nil
	}))

	// Genuine cluster Null0 in both families -> ClusterTerminal=true.
	got, err := routing.ImportLearnedRoutes([]int{254})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes (genuine): %v", err)
	}
	if len(got) != 2 || !got[0].ClusterTerminal || !got[1].ClusterTerminal {
		t.Fatalf("genuine cluster Null0 = %+v, want both v4 and v6 ClusterTerminal=true", got)
	}

	// Operator discard wins in zebra for v4 while v6 stays cluster Null0.
	exec.SetVtyshResult("show ip route 0.0.0.0/0 json", v4OperatorDiscardJSON19081, nil)
	got, err = routing.ImportLearnedRoutes([]int{254})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes (v4 operator): %v", err)
	}
	for _, lr := range got {
		if lr.Family == netlink.FAMILY_V4 && lr.ClusterTerminal {
			t.Errorf("v4 operator discard falsely marked ClusterTerminal: %+v", lr)
		}
		if lr.Family == netlink.FAMILY_V6 && !lr.ClusterTerminal {
			t.Errorf("v6 cluster Null0 lost ClusterTerminal: %+v", lr)
		}
	}

	// Covering-discard-resolved default static wins in zebra for v4 -> unmarked.
	exec.SetVtyshResult("show ip route 0.0.0.0/0 json", v4CoveringDiscardDefaultJSON19081, nil)
	got, err = routing.ImportLearnedRoutes([]int{254})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes (v4 covering discard): %v", err)
	}
	for _, lr := range got {
		if lr.Family == netlink.FAMILY_V4 && lr.ClusterTerminal {
			t.Errorf("v4 covering-discard default falsely marked ClusterTerminal: %+v", lr)
		}
		if lr.Family == netlink.FAMILY_V6 && !lr.ClusterTerminal {
			t.Errorf("v6 cluster Null0 lost ClusterTerminal: %+v", lr)
		}
	}

	// Clearing the verifier on shutdown restores fail-closed behavior.
	d.clearClusterNull0Verifier19081()
	got, err = routing.ImportLearnedRoutes([]int{254})
	if err != nil {
		t.Fatalf("ImportLearnedRoutes (cleared): %v", err)
	}
	for _, lr := range got {
		if lr.ClusterTerminal {
			t.Errorf("cleared verifier must fail closed, got %+v", lr)
		}
	}
}

// TestDaemonClusterNull0TransientErrorRetriesAndRecovers19081 proves Seat 2's
// recovery invariant (#19081): a transient vtysh failure fails closed to
// ClusterTerminal=false without aborting import, schedules a bounded backed-off
// route-listener retry, and upgrades ClusterTerminal back to true automatically
// once zebra answers — without requiring a new kernel netlink route event.
func TestDaemonClusterNull0TransientErrorRetriesAndRecovers19081(t *testing.T) {
	origInit, origMax := clusterNull0RetryInitial19081, clusterNull0RetryMax19081
	clusterNull0RetryInitial19081 = 20 * time.Millisecond
	clusterNull0RetryMax19081 = 80 * time.Millisecond
	t.Cleanup(func() {
		clusterNull0RetryInitial19081 = origInit
		clusterNull0RetryMax19081 = origMax
	})

	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if _, err := store.SyncApply(clusterConfig19081(), nil); err != nil {
		t.Fatalf("SyncApply cluster: %v", err)
	}

	exec := &frr.RecordingExecutor{}
	exec.SetVtyshResult("show ip route 0.0.0.0/0 json", "", errors.New("vtysh timeout"))
	exec.SetVtyshResult("show ipv6 route ::/0 json", v6ClusterNull0JSON19081, nil)

	d := &Daemon{
		store: store,
		frr:   frr.NewForTest(t.TempDir()+"/frr.conf", exec),
	}
	t.Cleanup(routing.SetClusterNull0VerifierForTest(nil))
	d.installClusterNull0Verifier19081()
	t.Cleanup(d.clearClusterNull0Verifier19081)
	t.Cleanup(routing.SetLearnedRouteListFnForTest(func(family int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
		if filter == nil || filter.Table != 254 {
			return nil, nil
		}
		return []netlink.Route{{
			Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: 20, Protocol: netlink.RouteProtocol(196),
		}}, nil
	}))

	var mu sync.Mutex
	var attempts int
	recovered := make(chan struct{}, 1)
	loop := coalesce.New(func(context.Context) bool {
		got, err := routing.ImportLearnedRoutes([]int{254})
		if err != nil {
			return false
		}
		mu.Lock()
		attempts++
		cur := attempts
		mu.Unlock()
		if cur == 1 {
			// Still failing on first retry -> next backoff arms (40ms -> 80ms);
			// now recover zebra so the next retry succeeds.
			exec.SetVtyshResult("show ip route 0.0.0.0/0 json", v4ClusterNull0JSON19081, nil)
			return true
		}
		for _, lr := range got {
			if lr.Family == netlink.FAMILY_V4 && lr.ClusterTerminal {
				select {
				case recovered <- struct{}{}:
				default:
				}
			}
		}
		return true
	})
	loop.SetTimings(5*time.Millisecond, 10*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.setRouteListenerLoop(loop)
	loop.StartWithContext(ctx)
	defer loop.Stop()

	// Initial import hits transient vtysh timeout -> fails closed (false) and arms retry.
	initial, err := routing.ImportLearnedRoutes([]int{254})
	if err != nil {
		t.Fatalf("initial ImportLearnedRoutes: %v", err)
	}
	for _, lr := range initial {
		if lr.Family == netlink.FAMILY_V4 && lr.ClusterTerminal {
			t.Fatalf("expected fail-closed v4 ClusterTerminal=false on timeout, got %+v", lr)
		}
		if lr.Family == netlink.FAMILY_V6 && !lr.ClusterTerminal {
			t.Fatalf("expected healthy v6 ClusterTerminal=true, got %+v", lr)
		}
	}

	select {
	case <-recovered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for backed-off retry to recover v4 ClusterTerminal=true")
	}

	// After recovery, retry backoff state must be reset and no timer armed.
	d.clusterNull0Retry.mu.Lock()
	nextDelay := d.clusterNull0Retry.nextDelay
	timerArmed := d.clusterNull0Retry.timer != nil
	d.clusterNull0Retry.mu.Unlock()
	if nextDelay != 0 || timerArmed {
		t.Fatalf("after recovery nextDelay=%v timerArmed=%v, want 0 and false", nextDelay, timerArmed)
	}

	// Shutdown cleanup cancels any newly armed timer cleanly.
	exec.SetVtyshResult("show ip route 0.0.0.0/0 json", "", errors.New("vtysh down"))
	_, _ = routing.ImportLearnedRoutes([]int{254})
	d.clearClusterNull0Verifier19081()
	d.clusterNull0Retry.mu.Lock()
	timerAfterClear := d.clusterNull0Retry.timer != nil
	stopped := d.clusterNull0Retry.stopped
	d.clusterNull0Retry.mu.Unlock()
	if timerAfterClear || !stopped {
		t.Fatalf("after clear timerArmed=%v stopped=%v, want false and true", timerAfterClear, stopped)
	}
}

func TestDaemonClusterNull0VerifierOverlappingInstances19081(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if _, err := store.SyncApply(clusterConfig19081(), nil); err != nil {
		t.Fatalf("SyncApply cluster: %v", err)
	}

	execA := &frr.RecordingExecutor{VtyshResp: map[string]string{
		"show ip route 0.0.0.0/0 json": v4OperatorDiscardJSON19081,
	}}
	execB := &frr.RecordingExecutor{VtyshResp: map[string]string{
		"show ip route 0.0.0.0/0 json": v4ClusterNull0JSON19081,
	}}
	dA := &Daemon{store: store, frr: frr.NewForTest(t.TempDir()+"/frr-a.conf", execA)}
	dB := &Daemon{store: store, frr: frr.NewForTest(t.TempDir()+"/frr-b.conf", execB)}

	t.Cleanup(routing.SetClusterNull0VerifierForTest(nil))
	t.Cleanup(routing.SetLearnedRouteListFnForTest(func(family int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
		if family != netlink.FAMILY_V4 || filter == nil || filter.Table != 254 {
			return nil, nil
		}
		return []netlink.Route{{
			Dst: nil, Type: unix.RTN_BLACKHOLE, Priority: 20, Protocol: netlink.RouteProtocol(196),
		}}, nil
	}))

	dA.installClusterNull0Verifier19081()
	dB.installClusterNull0Verifier19081()
	t.Cleanup(dB.clearClusterNull0Verifier19081)

	// Clearing older daemon A must not clobber newer daemon B's registration.
	dA.clearClusterNull0Verifier19081()
	got, err := routing.ImportLearnedRoutes([]int{254})
	if err != nil || len(got) != 1 || !got[0].ClusterTerminal {
		t.Fatalf("after clearing older daemon A, got=%+v err=%v, want B's ClusterTerminal=true", got, err)
	}

	dB.clearClusterNull0Verifier19081()
	got, err = routing.ImportLearnedRoutes([]int{254})
	if err != nil || len(got) != 1 || got[0].ClusterTerminal {
		t.Fatalf("after clearing active daemon B, got=%+v err=%v, want ClusterTerminal=false", got, err)
	}
}

// TestDaemonClusterNull0VerifierCallSitesPinned19081 pins the production
// bringup, early-error defer, and shutdown wiring call sites (matching #9035's
// bind-the-wiring pattern so deleting any production call fails this test).
func TestDaemonClusterNull0VerifierCallSitesPinned19081(t *testing.T) {
	selectorChain := func(expr ast.Expr) string {
		var parts []string
		for {
			switch e := expr.(type) {
			case *ast.SelectorExpr:
				parts = append(parts, e.Sel.Name)
				expr = e.X
			case *ast.Ident:
				parts = append(parts, e.Name)
				for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
					parts[i], parts[j] = parts[j], parts[i]
				}
				out := ""
				for i, p := range parts {
					if i > 0 {
						out += "."
					}
					out += p
				}
				return out
			default:
				return ""
			}
		}
	}

	findCallPos := func(file, fnName, wantChain string, wantDefer bool) token.Pos {
		t.Helper()
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		var target *ast.FuncDecl
		for _, decl := range parsed.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Name.Name == fnName {
				target = fd
				break
			}
		}
		if target == nil {
			t.Fatalf("%s: function %s not found", file, fnName)
		}
		var found token.Pos
		ast.Inspect(target.Body, func(n ast.Node) bool {
			if wantDefer {
				ds, ok := n.(*ast.DeferStmt)
				if !ok {
					return true
				}
				if selectorChain(ds.Call.Fun) == wantChain {
					found = ds.Pos()
					return false
				}
				return true
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if selectorChain(call.Fun) == wantChain {
				found = call.Pos()
				return false
			}
			return true
		})
		if !found.IsValid() {
			t.Fatalf("%s:%s missing call to %s (wantDefer=%v)", file, fnName, wantChain, wantDefer)
		}
		return found
	}

	frrNewPos := findCallPos("daemon_run_bringup.go", "initManagers", "frr.New", false)
	installPos := findCallPos("daemon_run_bringup.go", "initManagers", "d.installClusterNull0Verifier19081", false)
	if installPos <= frrNewPos {
		t.Fatalf("daemon_run_bringup.go: d.installClusterNull0Verifier19081 must run after frr.New()")
	}

	_ = findCallPos("daemon_run.go", "Run", "d.clearClusterNull0Verifier19081", true)

	clearPos := findCallPos("daemon_run_shutdown.go", "runShutdownSequence", "d.clearClusterNull0Verifier19081", false)
	stopPos := findCallPos("daemon_run_shutdown.go", "runShutdownSequence", "d.frr.Stop", false)
	if clearPos >= stopPos {
		t.Fatalf("daemon_run_shutdown.go: d.clearClusterNull0Verifier19081 must run before d.frr.Stop()")
	}
}
