package cluster

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19209: exact 3-goroutine AB-BA sync.RWMutex deadlock captured live on
// loss:xpf-userspace-fw1:
//
//  1. G1 (SessionSync.reconcileStaleSessions) holds cluster.Manager.mu.RLock
//     via WithLocalMastershipSnapshot and blocks acquiring userspace.Manager.mu.
//  2. G2 (heartbeatReceiver.checkTimeout -> prearmPeerLivenessProbe) blocks
//     acquiring cluster.Manager.mu.Lock behind G1's RLock, blocking all
//     subsequent cluster.Manager.mu.RLock callers under Go's sync.RWMutex.
//  3. G3 (userspace.Manager.statusLoop / prepareSnapshotForApply) holds
//     userspace.Manager.mu and calls LocalGroupPrimary / IsLocalPrimary /
//     IsLocalPrimaryAny.
//
// With wait-free localPrimarySnap, G3 never touches cluster.Manager.mu,
// observes the exact ownership state, and releases dpMu so G1 and G2 complete
// immediately. Reverting any of the three readers to m.mu.RLock deadlocks G3
// permanently behind G2 and fails this test.
func TestLocalPrimaryDeadlockCycle19209(t *testing.T) {
	m := NewManager(0, 1)
	m.UpdateConfig(makeConfig(
		makeRG(0, false, map[int]int{0: 200, 1: 100}),
		makeRG(1, false, map[int]int{0: 200, 1: 100}),
	))

	primary, gen := m.LocalMastershipSnapshot(1)
	if !primary || gen == 0 {
		t.Fatalf("precondition: RG1 must start primary with nonzero gen, got primary=%v gen=%d", primary, gen)
	}

	var dpMu sync.Mutex
	dpMu.Lock() // G3 (test goroutine) holds userspace.Manager.mu.

	g1InSnapshot := make(chan struct{})
	g1Done := make(chan error, 1)
	go func() {
		ok, err := m.WithLocalMastershipSnapshot(map[int]uint64{1: gen}, func() error {
			close(g1InSnapshot)
			// Simulate syncSessionRequestOutcomesLocked acquiring userspace.Manager.mu
			// while WithLocalMastershipSnapshot holds cluster.Manager.mu.RLock.
			dpMu.Lock()
			dpMu.Unlock()
			return nil
		})
		if err != nil {
			g1Done <- err
			return
		}
		if !ok {
			g1Done <- os.ErrInvalid
			return
		}
		g1Done <- nil
	}()

	<-g1InSnapshot

	g2Done := make(chan struct{})
	go func() {
		// Simulate heartbeatReceiver.checkTimeout -> prearmPeerLivenessProbe
		// queueing as a writer on cluster.Manager.mu behind G1's RLock.
		m.mu.Lock()
		m.mu.Unlock()
		close(g2Done)
	}()

	// Deterministically wait until G2 is queued on m.mu.Lock(): Go's
	// sync.RWMutex causes TryRLock() to return false the instant a writer has
	// announced itself and started blocking all new RLock() callers.
	waitWriterDeadline := time.Now().Add(2 * time.Second)
	for {
		if m.mu.TryRLock() {
			m.mu.RUnlock()
			if time.Now().After(waitWriterDeadline) {
				dpMu.Unlock()
				<-g1Done
				<-g2Done
				t.Fatal("timed out waiting for G2 writer to queue on cluster.Manager.mu")
			}
			runtime.Gosched()
			continue
		}
		break
	}

	// Now G1 holds m.mu.RLock() waiting for dpMu, G2 is parked in m.mu.Lock()
	// blocking every future m.mu.RLock(), and G3 holds dpMu. Invoke all three
	// lock-free readers on a child goroutine with a strict timeout so a revert
	// fails cleanly instead of hanging until the package test timeout.
	readDone := make(chan struct{})
	var (
		gotPrimary, gotKnown       bool
		gotUnknownPri, gotUnkKnown bool
		gotIsPrimary               bool
		gotIsPrimaryAny            bool
	)
	go func() {
		gotPrimary, gotKnown = m.LocalGroupPrimary(1)
		gotUnknownPri, gotUnkKnown = m.LocalGroupPrimary(99)
		gotIsPrimary = m.IsLocalPrimary(1)
		gotIsPrimaryAny = m.IsLocalPrimaryAny()
		close(readDone)
	}()

	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		// Unblock G1 -> G2 before failing so test cleanup does not leak goroutines.
		dpMu.Unlock()
		<-g1Done
		<-g2Done
		<-readDone
		t.Fatal("DEADLOCK (#19209): LocalGroupPrimary / IsLocalPrimary / IsLocalPrimaryAny blocked on cluster.Manager.mu while a writer was queued behind WithLocalMastershipSnapshot")
	}

	// Release userspace.Manager.mu so G1 exits WithLocalMastershipSnapshot and
	// G2 acquires and releases m.mu.Lock().
	dpMu.Unlock()

	select {
	case err := <-g1Done:
		if err != nil {
			t.Fatalf("G1 WithLocalMastershipSnapshot returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("G1 did not complete after dpMu.Unlock")
	}

	select {
	case <-g2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("G2 writer did not complete after G1 released RLock")
	}

	if !gotPrimary || !gotKnown {
		t.Fatalf("LocalGroupPrimary(1) = (%v, %v), want (true, true)", gotPrimary, gotKnown)
	}
	if gotUnknownPri || gotUnkKnown {
		t.Fatalf("LocalGroupPrimary(99) = (%v, %v), want (false, false)", gotUnknownPri, gotUnkKnown)
	}
	if !gotIsPrimary {
		t.Fatal("IsLocalPrimary(1) = false, want true")
	}
	if !gotIsPrimaryAny {
		t.Fatal("IsLocalPrimaryAny() = false, want true")
	}
}

// assertLocalPrimaryParity19209 verifies LocalGroupPrimary, IsLocalPrimary,
// and IsLocalPrimaryAny match m.groups verbatim across all tracked RGs plus
// probe IDs spanning bitmask boundaries and overflow IDs.
func assertLocalPrimaryParity19209(t *testing.T, m *Manager, step string, probeIDs ...int) {
	t.Helper()
	m.mu.RLock()
	wantKnown := make(map[int]bool, len(m.groups))
	wantPrimary := make(map[int]bool, len(m.groups))
	wantAny := false
	for id, rg := range m.groups {
		wantKnown[id] = true
		if rg != nil && rg.State == StatePrimary {
			wantPrimary[id] = true
			wantAny = true
		}
	}
	m.mu.RUnlock()

	checkIDs := make(map[int]bool, len(wantKnown)+len(probeIDs))
	for id := range wantKnown {
		checkIDs[id] = true
	}
	for _, id := range probeIDs {
		checkIDs[id] = true
	}

	for id := range checkIDs {
		gotPri, gotKnown := m.LocalGroupPrimary(id)
		if gotKnown != wantKnown[id] || gotPri != wantPrimary[id] {
			t.Fatalf("%s: LocalGroupPrimary(%d) = (%v, %v), want (%v, %v)",
				step, id, gotPri, gotKnown, wantPrimary[id], wantKnown[id])
		}
		if got := m.IsLocalPrimary(id); got != wantPrimary[id] {
			t.Fatalf("%s: IsLocalPrimary(%d) = %v, want %v", step, id, got, wantPrimary[id])
		}
	}
	if gotAny := m.IsLocalPrimaryAny(); gotAny != wantAny {
		t.Fatalf("%s: IsLocalPrimaryAny() = %v, want %v", step, gotAny, wantAny)
	}
}

// #19209: verify LocalGroupPrimary / IsLocalPrimary / IsLocalPrimaryAny track
// every RG lifecycle event atomically: nil/empty manager, config creation,
// bitmask boundary (RG 63) and overflow (RG 64, RG 100), election transitions,
// monitor weight-0 demotion, manual failover / SecondaryHold, reset, disabled,
// removal, and same-ID re-add.
func TestLocalPrimaryLifecycleParity19209(t *testing.T) {
	probes := []int{-1, 0, 1, 2, 63, 64, 100, 128}

	// Nil receiver safety.
	var nilMgr *Manager
	if p, k := nilMgr.LocalGroupPrimary(0); p || k {
		t.Fatalf("nil.LocalGroupPrimary(0) = (%v, %v), want (false, false)", p, k)
	}
	if nilMgr.IsLocalPrimary(0) {
		t.Fatal("nil.IsLocalPrimary(0) = true, want false")
	}
	if nilMgr.IsLocalPrimaryAny() {
		t.Fatal("nil.IsLocalPrimaryAny() = true, want false")
	}

	// Fresh manager before any UpdateConfig.
	m := NewManager(0, 1)
	assertLocalPrimaryParity19209(t, m, "fresh-manager", probes...)

	// Initial config covering low IDs, bitmask edge (63), and overflow (64, 100).
	fullCfg := makeConfig(
		makeRG(0, true, map[int]int{0: 200, 1: 100}),
		makeRG(1, true, map[int]int{0: 200, 1: 100}),
		makeRG(63, false, map[int]int{0: 200, 1: 100}),
		makeRG(64, false, map[int]int{0: 200, 1: 100}),
		makeRG(100, false, map[int]int{0: 200, 1: 100}),
	)
	m.UpdateConfig(fullCfg)
	assertLocalPrimaryParity19209(t, m, "after-initial-config", probes...)
	if !m.IsLocalPrimary(63) || !m.IsLocalPrimary(64) || !m.IsLocalPrimary(100) {
		t.Fatal("expected RG 63, 64, and 100 to elect primary on single node")
	}

	// Demote RG 1 and RG 64 via weight-0 interface monitor failure.
	m.SetMonitorWeight(1, "ge-0/0/1", true, 255)
	m.SetMonitorWeight(64, "ge-0/0/2", true, 255)
	assertLocalPrimaryParity19209(t, m, "after-weight-zero-demotion", probes...)
	if p, k := m.LocalGroupPrimary(1); p || !k {
		t.Fatalf("RG1 after weight-0: got (%v, %v), want (false, true)", p, k)
	}
	if p, k := m.LocalGroupPrimary(64); p || !k {
		t.Fatalf("RG64 after weight-0: got (%v, %v), want (false, true)", p, k)
	}

	// Recover monitor debt.
	m.SetMonitorWeight(1, "ge-0/0/1", false, 255)
	m.SetMonitorWeight(64, "ge-0/0/2", false, 255)
	assertLocalPrimaryParity19209(t, m, "after-monitor-recovery", probes...)

	// Exercise explicit state transitions including SecondaryHold and Disabled.
	for _, st := range []NodeState{StateSecondary, StateSecondaryHold, StateDisabled, StatePrimary} {
		m.SetGroupStateForTesting(1, st)
		m.SetGroupStateForTesting(63, st)
		m.SetGroupStateForTesting(64, st)
		assertLocalPrimaryParity19209(t, m, "set-state-"+st.String(), probes...)
	}

	// Manual failover on RG 1 (single-node transitions to SecondaryHold -> weight 0), then reset.
	if _, err := m.ManualFailover(1); err != nil {
		t.Fatalf("ManualFailover(1): %v", err)
	}
	assertLocalPrimaryParity19209(t, m, "after-manual-failover-rg1", probes...)
	if err := m.ResetFailover(1); err != nil {
		t.Fatalf("ResetFailover(1): %v", err)
	}
	assertLocalPrimaryParity19209(t, m, "after-reset-failover-rg1", probes...)

	// Demote every RG to secondary and verify IsLocalPrimaryAny() becomes false
	// (including when overflow RGs were previously primary).
	for _, id := range []int{0, 1, 63, 64, 100} {
		m.SetGroupStateForTesting(id, StateSecondary)
	}
	assertLocalPrimaryParity19209(t, m, "all-secondary", probes...)
	if m.IsLocalPrimaryAny() {
		t.Fatal("IsLocalPrimaryAny() must be false when every RG is secondary")
	}

	// Only overflow RG 100 primary -> IsLocalPrimaryAny() must be true!
	m.SetGroupStateForTesting(100, StatePrimary)
	assertLocalPrimaryParity19209(t, m, "overflow-only-primary", probes...)
	if !m.IsLocalPrimaryAny() {
		t.Fatal("IsLocalPrimaryAny() must be true when overflow RG 100 is primary")
	}

	// Remove RG 1, RG 63, RG 64, RG 100 via UpdateConfig -> must report unknown!
	m.UpdateConfig(makeConfig(
		makeRG(0, true, map[int]int{0: 200, 1: 100}),
	))
	assertLocalPrimaryParity19209(t, m, "after-rg-removal", probes...)
	for _, removed := range []int{1, 63, 64, 100} {
		if p, k := m.LocalGroupPrimary(removed); p || k {
			t.Fatalf("removed RG%d: LocalGroupPrimary = (%v, %v), want (false, false)", removed, p, k)
		}
	}

	// Re-add RG 1 and RG 64 with control-interface arm debt (starts Secondary, known).
	reAddCfg := &config.ClusterConfig{
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			makeRG(0, true, map[int]int{0: 200, 1: 100}),
			makeRG(1, false, map[int]int{0: 200, 1: 100}),
			makeRG(64, false, map[int]int{0: 200, 1: 100}),
		},
	}
	m.UpdateConfig(reAddCfg)
	t.Cleanup(m.Stop)
	assertLocalPrimaryParity19209(t, m, "after-readd-with-arm-debt", probes...)
	if p, k := m.LocalGroupPrimary(1); p || !k {
		t.Fatalf("re-added RG1 with arm debt: got (%v, %v), want (false, true)", p, k)
	}
	if p, k := m.LocalGroupPrimary(64); p || !k {
		t.Fatalf("re-added RG64 with arm debt: got (%v, %v), want (false, true)", p, k)
	}
}

// #19209: preserve #8640's zero-allocation hot-path contract across all three
// wait-free readers (LocalGroupPrimary, IsLocalPrimary, IsLocalPrimaryAny),
// for bitmask-resident (RG 1), unknown (RG 99), overflow (RG 64), and
// overflow-only primary paths.
func TestLocalPrimaryZeroAlloc19209(t *testing.T) {
	m := NewManager(0, 1)
	m.UpdateConfig(makeConfig(
		makeRG(1, false, map[int]int{0: 200}),
		makeRG(64, false, map[int]int{0: 200}),
	))

	// Verify expected return values before measuring allocations so assertions
	// cannot pass vacuously against an unpopulated snapshot.
	if p, k := m.LocalGroupPrimary(1); !p || !k {
		t.Fatalf("precondition LocalGroupPrimary(1) = (%v, %v), want (true, true)", p, k)
	}
	if p, k := m.LocalGroupPrimary(99); p || k {
		t.Fatalf("precondition LocalGroupPrimary(99) = (%v, %v), want (false, false)", p, k)
	}
	if p, k := m.LocalGroupPrimary(64); !p || !k {
		t.Fatalf("precondition LocalGroupPrimary(64) = (%v, %v), want (true, true)", p, k)
	}
	if !m.IsLocalPrimary(1) || !m.IsLocalPrimary(64) || !m.IsLocalPrimaryAny() {
		t.Fatal("precondition: RG1 and RG64 must be primary")
	}

	checks := []struct {
		name string
		fn   func()
	}{
		{"LocalGroupPrimary(1)", func() { _, _ = m.LocalGroupPrimary(1) }},
		{"LocalGroupPrimary(99)", func() { _, _ = m.LocalGroupPrimary(99) }},
		{"LocalGroupPrimary(64)", func() { _, _ = m.LocalGroupPrimary(64) }},
		{"IsLocalPrimary(1)", func() { _ = m.IsLocalPrimary(1) }},
		{"IsLocalPrimary(64)", func() { _ = m.IsLocalPrimary(64) }},
		{"IsLocalPrimaryAny()(bitmask)", func() { _ = m.IsLocalPrimaryAny() }},
	}
	for _, tc := range checks {
		if got := testing.AllocsPerRun(500, tc.fn); got != 0 {
			t.Errorf("%s allocated %v times per call, want 0", tc.name, got)
		}
	}

	// Demote bitmask-resident RG 1 so IsLocalPrimaryAny() must traverse
	// snap.overflow to observe RG 64 primary, and verify that path is also
	// zero-alloc.
	m.SetGroupStateForTesting(1, StateSecondary)
	if !m.IsLocalPrimaryAny() {
		t.Fatal("precondition: IsLocalPrimaryAny() must be true when overflow RG 64 is primary")
	}
	if got := testing.AllocsPerRun(500, func() { _ = m.IsLocalPrimaryAny() }); got != 0 {
		t.Errorf("IsLocalPrimaryAny()(overflow-only) allocated %v times per call, want 0", got)
	}
}

// stubImporter19209 satisfies go/types.Importer hermetically without external
// package loading: same-package types (Manager, RedundancyGroupState,
// PeerGroupState, Monitor, etc.) resolve with full fidelity while external
// imports return empty completed packages.
type stubImporter19209 struct{}

func (stubImporter19209) Import(path string) (*types.Package, error) {
	name := path[strings.LastIndex(path, "/")+1:]
	if dot := strings.Index(name, "."); dot > 0 {
		name = name[:dot]
	}
	pkg := types.NewPackage(path, name)
	pkg.MarkComplete()
	return pkg, nil
}

// #19209 structural invariant (type-checked via go/types):
//  1. Across ALL non-test functions/methods in pkg/cluster (including package-
//     level helpers and sibling types), no mutation of Manager.groups
//     (assignment, index write, delete, or clear) may occur outside
//     (*Manager).updateConfig.
//  2. Across ALL non-test functions/methods in pkg/cluster, no assignment to
//     RedundancyGroupState.State may occur outside (*Manager).setLocalRGStateLocked.
//  3. Both (*Manager).updateConfig and (*Manager).setLocalRGStateLocked must
//     call publishLocalPrimarySnapLocked() at top-level AFTER their last
//     mutation with no intervening return statement.
func TestLocalPrimaryProductionMutationsPublishSnapshot19209(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Clean(name), nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", name, err)
		}
		files = append(files, file)
	}
	info := &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Uses:  make(map[*ast.Ident]types.Object),
	}
	tcfg := types.Config{
		Importer: stubImporter19209{},
		Error:    func(error) {},
	}
	pkg, _ := tcfg.Check("cluster", fset, files, info)
	if pkg == nil {
		t.Fatal("go/types returned nil package for pkg/cluster")
	}
	mgrObj := pkg.Scope().Lookup("Manager")
	rgObj := pkg.Scope().Lookup("RedundancyGroupState")
	if mgrObj == nil || rgObj == nil {
		t.Fatalf("go/types failed to resolve Manager (%v) or RedundancyGroupState (%v)", mgrObj, rgObj)
	}
	mgrNamed, ok := mgrObj.Type().(*types.Named)
	if !ok {
		t.Fatalf("Manager type is %T, want *types.Named", mgrObj.Type())
	}
	rgNamed, ok := rgObj.Type().(*types.Named)
	if !ok {
		t.Fatalf("RedundancyGroupState type is %T, want *types.Named", rgObj.Type())
	}

	isNamed := func(typ types.Type, want *types.Named) bool {
		if typ == nil {
			return false
		}
		if ptr, ok := typ.(*types.Pointer); ok {
			typ = ptr.Elem()
		}
		named, ok := typ.(*types.Named)
		return ok && named == want
	}
	isManagerGroups := func(expr ast.Expr) bool {
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "groups" {
			return false
		}
		return isNamed(info.TypeOf(sel.X), mgrNamed)
	}
	isLocalRGState := func(expr ast.Expr) bool {
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "State" {
			return false
		}
		return isNamed(info.TypeOf(sel.X), rgNamed)
	}
	isPublishCallStmt := func(stmt ast.Stmt) bool {
		es, ok := stmt.(*ast.ExprStmt)
		if !ok {
			return false
		}
		call, ok := es.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "publishLocalPrimarySnapLocked" && isNamed(info.TypeOf(sel.X), mgrNamed)
	}

	var (
		sawUpdateConfig   bool
		sawSetLocalState  bool
		sawMgrGroupsWrite int
		sawLocalRGWrite   int
	)

	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			isManagerMethod := false
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				if isNamed(info.TypeOf(fn.Recv.List[0].Type), mgrNamed) {
					isManagerMethod = true
				}
			}
			isUpdateConfig := isManagerMethod && fn.Name.Name == "updateConfig"
			isSetLocalState := isManagerMethod && fn.Name.Name == "setLocalRGStateLocked"

			firstGroupsMutStmt := -1
			lastGroupsMutStmt := -1
			firstStateMutStmt := -1
			lastStateMutStmt := -1
			pubStmt := -1

			for stmtIdx, stmt := range fn.Body.List {
				if isPublishCallStmt(stmt) && pubStmt == -1 {
					pubStmt = stmtIdx
				}
				ast.Inspect(stmt, func(n ast.Node) bool {
					switch node := n.(type) {
					case *ast.CallExpr:
						if ident, ok := node.Fun.(*ast.Ident); ok && (ident.Name == "delete" || ident.Name == "clear") && len(node.Args) >= 1 {
							if isManagerGroups(node.Args[0]) {
								sawMgrGroupsWrite++
								if firstGroupsMutStmt == -1 {
									firstGroupsMutStmt = stmtIdx
								}
								lastGroupsMutStmt = stmtIdx
								if !isUpdateConfig {
									pos := fset.Position(node.Pos())
									t.Errorf("%s:%d (%s): mutates Manager.groups via %s() outside (*Manager).updateConfig",
										pos.Filename, pos.Line, fn.Name.Name, ident.Name)
								}
							}
						}
					case *ast.AssignStmt:
						for _, lhs := range node.Lhs {
							if isManagerGroups(lhs) {
								sawMgrGroupsWrite++
								if firstGroupsMutStmt == -1 {
									firstGroupsMutStmt = stmtIdx
								}
								lastGroupsMutStmt = stmtIdx
								if !isUpdateConfig {
									pos := fset.Position(lhs.Pos())
									t.Errorf("%s:%d (%s): assigns Manager.groups outside (*Manager).updateConfig",
										pos.Filename, pos.Line, fn.Name.Name)
								}
							}
							if idx, ok := lhs.(*ast.IndexExpr); ok && isManagerGroups(idx.X) {
								sawMgrGroupsWrite++
								if firstGroupsMutStmt == -1 {
									firstGroupsMutStmt = stmtIdx
								}
								lastGroupsMutStmt = stmtIdx
								if !isUpdateConfig {
									pos := fset.Position(lhs.Pos())
									t.Errorf("%s:%d (%s): writes Manager.groups[...] outside (*Manager).updateConfig",
										pos.Filename, pos.Line, fn.Name.Name)
								}
							}
							if isLocalRGState(lhs) {
								sawLocalRGWrite++
								if firstStateMutStmt == -1 {
									firstStateMutStmt = stmtIdx
								}
								lastStateMutStmt = stmtIdx
								if !isSetLocalState {
									pos := fset.Position(lhs.Pos())
									t.Errorf("%s:%d (%s): assigns RedundancyGroupState.State outside (*Manager).setLocalRGStateLocked (#19209)",
										pos.Filename, pos.Line, fn.Name.Name)
								}
							}
						}
					}
					return true
				})
			}

			if isUpdateConfig {
				sawUpdateConfig = true
				if lastGroupsMutStmt < 0 {
					t.Fatal("(*Manager).updateConfig: go/types did not observe expected Manager.groups mutations")
				}
				if pubStmt <= lastGroupsMutStmt {
					t.Fatalf("(*Manager).updateConfig: publishLocalPrimarySnapLocked top-level stmt index %d must follow last Manager.groups mutation at %d",
						pubStmt, lastGroupsMutStmt)
				}
				if stmtsContainReturn19209(fn.Body.List[firstGroupsMutStmt:pubStmt]) {
					t.Fatal("(*Manager).updateConfig: found return statement between first Manager.groups mutation and publishLocalPrimarySnapLocked()")
				}
			}
			if isSetLocalState {
				sawSetLocalState = true
				if lastStateMutStmt < 0 {
					t.Fatal("(*Manager).setLocalRGStateLocked: go/types did not observe expected RedundancyGroupState.State assignment")
				}
				if pubStmt <= lastStateMutStmt {
					t.Fatalf("(*Manager).setLocalRGStateLocked: publishLocalPrimarySnapLocked top-level stmt index %d must follow RedundancyGroupState.State assignment at %d",
						pubStmt, lastStateMutStmt)
				}
				if stmtsContainReturn19209(fn.Body.List[firstStateMutStmt:pubStmt]) {
					t.Fatal("(*Manager).setLocalRGStateLocked: found return statement between RedundancyGroupState.State assignment and publishLocalPrimarySnapLocked()")
				}
			}
		}
	}
	if !sawUpdateConfig || !sawSetLocalState {
		t.Fatalf("expected to inspect both updateConfig (%v) and setLocalRGStateLocked (%v)", sawUpdateConfig, sawSetLocalState)
	}
	if sawMgrGroupsWrite == 0 || sawLocalRGWrite == 0 {
		t.Fatalf("vacuous go/types check: sawMgrGroupsWrite=%d sawLocalRGWrite=%d", sawMgrGroupsWrite, sawLocalRGWrite)
	}
}

func stmtsContainReturn19209(stmts []ast.Stmt) bool {
	found := false
	for _, s := range stmts {
		ast.Inspect(s, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false // return inside a nested closure does not exit the enclosing function
			}
			if _, ok := n.(*ast.ReturnStmt); ok {
				found = true
				return false
			}
			return true
		})
	}
	return found
}
