package daemon

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"
)

// TestNoRawApplySemOutsidePrimitive17022 enforces the #17022 hard-zero source
// invariant across pkg/daemon/:
//  1. Zero `*ast.Ident` named `applySem` may exist in any non-test Go file
//     outside `apply_lock.go`, except the 2 exact sites in `daemon.go`
//     (`applySem *semaphore.Weighted` in `type Daemon struct`, and
//     `applySem: ...` key in `New`).
//  2. Zero `*.sem` selector accesses and zero non-empty `applyPermit{...}`
//     composite literals may exist outside `apply_lock.go`.
//  3. Zero `"golang.org/x/sync/semaphore"` imports may exist in non-test Go
//     files outside `apply_lock.go` and `daemon.go`.
//  4. Zero `*ast.Ident` matching the retired legacy wrappers
//     (`acquireApplySemForShutdown`, `acquireApplySemForShutdownContext`,
//     `beginBackgroundApply`, `acquireBackgroundApplySem`) may remain.
//  5. Every `Acquire(context.Background(), ...)` call across ALL non-test
//     `pkg/daemon/*.go` files (including `apply_lock.go`) must discard its
//     return value via `_ = ...` or a bare expression statement (no dead error
//     checks, binary comparisons, value specs, or returns).
func TestNoRawApplySemOutsidePrimitive17022(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read pkg/daemon dir: %v", err)
	}

	retiredHelpers := map[string]bool{
		"acquireApplySemForShutdown":        true,
		"acquireApplySemForShutdownContext": true,
		"beginBackgroundApply":              true,
		"acquireBackgroundApplySem":         true,
	}

	primitiveMethods := map[string]bool{
		"acquireApplyForShutdown":        false,
		"acquireApplyForShutdownDefault": false,
		"acquireApplyForRequest":         false,
		"acquireApplyForTransaction":     false,
		"acquireApplyForBackground":      false,
		"beginBackgroundApplyLock":       false,
		"acquireBackgroundApplyLock":     false,
		"tryAcquireApplyLock":            false,
	}

	seenDaemonStructField := false
	seenDaemonNewInit := false
	parsedFiles := 0

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsedFiles++
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, filepath.Clean(name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		// Forbid golang.org/x/sync/semaphore import outside apply_lock.go and daemon.go.
		if name != "apply_lock.go" && name != "daemon.go" {
			for _, imp := range file.Imports {
				impPath, unqErr := strconv.Unquote(imp.Path.Value)
				if unqErr == nil && impPath == "golang.org/x/sync/semaphore" {
					pos := fset.Position(imp.Pos())
					t.Errorf("#17022: forbidden semaphore import outside apply_lock.go/daemon.go at %s:%d",
						pos.Filename, pos.Line)
				}
			}
		}

		if name == "apply_lock.go" {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				if _, tracked := primitiveMethods[fn.Name.Name]; tracked {
					primitiveMethods[fn.Name.Name] = true
				}
			}
		}

		// Precompute the 2 exact allowed applySem *ast.Ident pointers in daemon.go.
		allowedApplySemIdents := map[*ast.Ident]bool{}
		if name == "daemon.go" {
			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						ts, ok := spec.(*ast.TypeSpec)
						if !ok || ts.Name.Name != "Daemon" {
							continue
						}
						st, ok := ts.Type.(*ast.StructType)
						if !ok || st.Fields == nil {
							continue
						}
						for _, field := range st.Fields.List {
							for _, ident := range field.Names {
								if ident.Name == "applySem" {
									allowedApplySemIdents[ident] = true
									seenDaemonStructField = true
								}
							}
						}
					}
				case *ast.FuncDecl:
					if d.Recv != nil || d.Name.Name != "New" || d.Body == nil {
						continue
					}
					ast.Inspect(d.Body, func(n ast.Node) bool {
						kv, ok := n.(*ast.KeyValueExpr)
						if !ok {
							return true
						}
						if ident, ok := kv.Key.(*ast.Ident); ok && ident.Name == "applySem" {
							allowedApplySemIdents[ident] = true
							seenDaemonNewInit = true
						}
						return true
					})
				}
			}
		}

		// Parent-tracking AST walk for exact structural checks.
		var stack []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return false
			}
			var parent ast.Node
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			stack = append(stack, n)

			switch node := n.(type) {
			case *ast.Ident:
				if retiredHelpers[node.Name] {
					pos := fset.Position(node.Pos())
					t.Errorf("#17022: retired helper identifier %s at %s:%d; use apply_lock.go primitives",
						node.Name, pos.Filename, pos.Line)
				}
				if name != "apply_lock.go" && node.Name == "applySem" && !allowedApplySemIdents[node] {
					pos := fset.Position(node.Pos())
					t.Errorf("#17022: raw applySem identifier outside apply_lock.go at %s:%d",
						pos.Filename, pos.Line)
				}
			case *ast.SelectorExpr:
				if name != "apply_lock.go" && node.Sel.Name == "sem" {
					pos := fset.Position(node.Pos())
					t.Errorf("#17022: raw .sem field access outside apply_lock.go at %s:%d",
						pos.Filename, pos.Line)
				}
			case *ast.CompositeLit:
				if name != "apply_lock.go" && len(node.Elts) > 0 {
					if ident, ok := node.Type.(*ast.Ident); ok && ident.Name == "applyPermit" {
						pos := fset.Position(node.Pos())
						t.Errorf("#17022: non-empty applyPermit{...} literal outside apply_lock.go at %s:%d",
							pos.Filename, pos.Line)
					}
				}
			case *ast.CallExpr:
				if isBackgroundAcquireCall17022(node) && !isDiscardedBgAcquireParent17022(parent, node) {
					pos := fset.Position(node.Pos())
					t.Errorf("#17022: Acquire(context.Background(), ...) return value is not discarded via `_ = ...` or bare ExprStmt at %s:%d",
						pos.Filename, pos.Line)
				}
			}
			return true
		})
	}

	if parsedFiles == 0 {
		t.Fatal("parsed 0 non-test Go files in pkg/daemon")
	}
	if !seenDaemonStructField {
		t.Error("#17022: expected Daemon.applySem struct field in daemon.go")
	}
	if !seenDaemonNewInit {
		t.Error("#17022: expected applySem initialization in daemon.go New()")
	}
	for method, found := range primitiveMethods {
		if !found {
			t.Errorf("#17022: expected canonical primitive %s in apply_lock.go", method)
		}
	}
}

func isBackgroundAcquireCall17022(call *ast.CallExpr) bool {
	if call == nil || len(call.Args) == 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Acquire" {
		return false
	}
	argCall, ok := call.Args[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	argSel, ok := argCall.Fun.(*ast.SelectorExpr)
	if !ok || argSel.Sel.Name != "Background" {
		return false
	}
	pkgIdent, ok := argSel.X.(*ast.Ident)
	return ok && pkgIdent.Name == "context"
}

func isDiscardedBgAcquireParent17022(parent ast.Node, call *ast.CallExpr) bool {
	switch p := parent.(type) {
	case *ast.ExprStmt:
		return p.X == call
	case *ast.AssignStmt:
		if p.Tok != token.ASSIGN {
			return false
		}
		for i, rhs := range p.Rhs {
			if rhs != call {
				continue
			}
			if i < len(p.Lhs) {
				if ident, ok := p.Lhs[i].(*ast.Ident); ok && ident.Name == "_" {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}

func TestApplyPermitReleaseIdempotentAndNilSafe17022(t *testing.T) {
	// Zero-value and nil pointer Release must be safe no-ops (#8597).
	var zero applyPermit
	if zero.Held() {
		t.Fatal("zero applyPermit must report Held()==false")
	}
	zero.Release()
	var nilPermit *applyPermit
	nilPermit.Release()

	// Double release on a held permit must release the semaphore exactly once.
	sem := semaphore.NewWeighted(1)
	if !sem.TryAcquire(1) {
		t.Fatal("precondition TryAcquire failed")
	}
	p := applyPermit{sem: sem, held: true}
	if !p.Held() {
		t.Fatal("held applyPermit must report Held()==true")
	}
	p.Release()
	if p.Held() {
		t.Fatal("released applyPermit must report Held()==false")
	}
	// A second Release must NOT panic with semaphore: released more than held.
	p.Release()
	if !sem.TryAcquire(1) {
		t.Fatal("semaphore was not free after single Release")
	}
	sem.Release(1)
}

func TestApplyLockForShutdown17022(t *testing.T) {
	// Nil applySem -> unheld permit, nil error.
	nilDaemon := &Daemon{}
	p, err := nilDaemon.acquireApplyForShutdown(context.Background())
	if err != nil || p.Held() {
		t.Fatalf("nil applySem ForShutdown = (%v, %v), want (unheld, nil)", p.Held(), err)
	}
	p.Release()

	d := &Daemon{applySem: semaphore.NewWeighted(1)}

	// Nil ctx falls back to default bounded shutdown context without panicking.
	p, err = d.acquireApplyForShutdown(nil) //nolint:staticcheck // intentionally testing nil ctx guard
	if err != nil || !p.Held() {
		t.Fatalf("nil ctx ForShutdown = (%v, %v), want (held, nil)", p.Held(), err)
	}
	p.Release()

	// Default bounded wrapper succeeds when uncontended.
	p, err = d.acquireApplyForShutdownDefault()
	if err != nil || !p.Held() {
		t.Fatalf("acquireApplyForShutdownDefault = (%v, %v), want (held, nil)", p.Held(), err)
	}
	p.Release()

	// Expired context + free semaphore -> #17014 TryAcquire fallback succeeds.
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	p, err = d.acquireApplyForShutdown(expired)
	if err != nil || !p.Held() {
		t.Fatalf("expired ctx + free sem ForShutdown = (%v, %v), want (held, nil)", p.Held(), err)
	}
	p.Release()

	// Expired context + held semaphore -> returns error, unheld permit; Release is safe no-op (#8597).
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("precondition acquire: %v", err)
	}
	defer d.applySem.Release(1)
	p, err = d.acquireApplyForShutdown(expired)
	if !errors.Is(err, context.Canceled) || p.Held() {
		t.Fatalf("expired ctx + held sem ForShutdown = (%v, %v), want (unheld, Canceled)", p.Held(), err)
	}
	p.Release() // Must NOT release the precondition holder's permit.
	if d.applySem.TryAcquire(1) {
		d.applySem.Release(1)
		t.Fatal("unheld shutdown permit Release freed another holder's semaphore")
	}
}

func TestApplyLockForRequest17022(t *testing.T) {
	// Nil applySem: nilProceed=false returns errApplyLockUnavailable, nilProceed=true returns nil.
	nilDaemon := &Daemon{}
	p, err := nilDaemon.acquireApplyForRequest(context.Background(), false)
	if !errors.Is(err, errApplyLockUnavailable) || p.Held() {
		t.Fatalf("nil applySem nilProceed=false = (%v, %v), want (unheld, errApplyLockUnavailable)", p.Held(), err)
	}
	p, err = nilDaemon.acquireApplyForRequest(context.Background(), true)
	if err != nil || p.Held() {
		t.Fatalf("nil applySem nilProceed=true = (%v, %v), want (unheld, nil)", p.Held(), err)
	}

	d := &Daemon{applySem: semaphore.NewWeighted(1)}
	p, err = d.acquireApplyForRequest(context.Background(), false)
	if err != nil || !p.Held() {
		t.Fatalf("uncontended ForRequest = (%v, %v), want (held, nil)", p.Held(), err)
	}

	// Contended + cancelled context returns context.Canceled.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	p2, err := d.acquireApplyForRequest(cancelled, false)
	if !errors.Is(err, context.Canceled) || p2.Held() {
		t.Fatalf("contended cancelled ForRequest = (%v, %v), want (unheld, Canceled)", p2.Held(), err)
	}
	p.Release()
}

func TestApplyLockForTransaction17022(t *testing.T) {
	// Nil applySem honors nilProceed and still enforces retestFence / retestReset.
	nilDaemon := &Daemon{}
	if p, ok := nilDaemon.acquireApplyForTransaction(applyTxOpts{who: "nil-refuse", nilProceed: false}); ok || p.Held() {
		t.Fatalf("nil applySem nilProceed=false = (%v, %v), want (unheld, false)", p.Held(), ok)
	}
	if p, ok := nilDaemon.acquireApplyForTransaction(applyTxOpts{who: "nil-proceed", nilProceed: true}); !ok || p.Held() {
		t.Fatalf("nil applySem nilProceed=true = (%v, %v), want (unheld, true)", p.Held(), ok)
	}
	nilDaemon.enterResetGeneration()
	if p, ok := nilDaemon.acquireApplyForTransaction(applyTxOpts{who: "nil-reset", retestReset: true, nilProceed: true}); ok || p.Held() {
		t.Fatalf("nil applySem resetting nilProceed=true = (%v, %v), want (unheld, false)", p.Held(), ok)
	}

	// Pre-fenced transaction refuses immediately without blocking on a held semaphore (#15054).
	d := &Daemon{applySem: semaphore.NewWeighted(1)}
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("precondition acquire: %v", err)
	}
	d.fenceBackgroundApplies()
	if p, ok := d.acquireApplyForTransaction(applyTxOpts{who: "tx-prefenced", retestFence: true}); ok || p.Held() {
		p.Release()
		t.Fatalf("pre-fenced ForTransaction = (%v, %v), want (unheld, false)", p.Held(), ok)
	}
	d.applySem.Release(1)

	// Fenced while parked: acquires, sees fence, releases, returns false (#15054).
	d2 := &Daemon{applySem: semaphore.NewWeighted(1)}
	if err := d2.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("precondition acquire: %v", err)
	}
	done := make(chan bool, 1)
	go func() {
		p, ok := d2.acquireApplyForTransaction(applyTxOpts{who: "tx-postfenced", retestFence: true})
		defer p.Release()
		done <- ok
	}()
	time.Sleep(15 * time.Millisecond)
	d2.fenceBackgroundApplies()
	d2.applySem.Release(1)
	if ok := <-done; ok {
		t.Fatal("post-acquire fenced ForTransaction succeeded, want false")
	}
	if !d2.applySem.TryAcquire(1) {
		t.Fatal("post-acquire fenced ForTransaction leaked applySem")
	}
	d2.applySem.Release(1)

	// Terminal reset under lock refuses and releases (#5281).
	d3 := &Daemon{applySem: semaphore.NewWeighted(1)}
	d3.enterResetGeneration()
	if p, ok := d3.acquireApplyForTransaction(applyTxOpts{who: "tx-reset", retestReset: true}); ok || p.Held() {
		p.Release()
		t.Fatalf("resetting ForTransaction = (%v, %v), want (unheld, false)", p.Held(), ok)
	}
	if !d3.applySem.TryAcquire(1) {
		t.Fatal("reset-refused ForTransaction leaked applySem")
	}
	d3.applySem.Release(1)

	// Recoverable failed factoryReset: resetting set while holding applySem, then
	// cleared via exitResetGeneration before Release — parked transaction MUST proceed.
	d4 := &Daemon{applySem: semaphore.NewWeighted(1)}
	if err := d4.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("precondition acquire: %v", err)
	}
	d4.enterResetGeneration()
	done4 := make(chan bool, 1)
	go func() {
		p, ok := d4.acquireApplyForTransaction(applyTxOpts{who: "tx-recoverable-reset", retestReset: true})
		defer p.Release()
		done4 <- ok
	}()
	time.Sleep(15 * time.Millisecond)
	d4.exitResetGeneration()
	d4.applySem.Release(1)
	if ok := <-done4; !ok {
		t.Fatal("ForTransaction falsely refused after recoverable failed factoryReset cleared resetting")
	}
}

func TestApplyLockForBackground17022(t *testing.T) {
	// Nil applySem: nilProceed=false refuses, nilProceed=true proceeds unless gated.
	nilDaemon := &Daemon{}
	if p, ok := nilDaemon.acquireApplyForBackground(context.Background(), applyBgOpts{who: "bg-nil-refuse"}); ok || p.Held() {
		t.Fatalf("nil applySem nilProceed=false = (%v, %v), want (unheld, false)", p.Held(), ok)
	}
	if p, ok := nilDaemon.acquireApplyForBackground(context.Background(), applyBgOpts{who: "bg-nil-proceed", nilProceed: true}); !ok || p.Held() {
		t.Fatalf("nil applySem nilProceed=true = (%v, %v), want (unheld, true)", p.Held(), ok)
	}
	nilDaemon.enterResetGeneration()
	if p, ok := nilDaemon.acquireApplyForBackground(context.Background(), applyBgOpts{who: "bg-nil-reset", retestReset: true, nilProceed: true}); ok || p.Held() {
		t.Fatalf("nil applySem resetting nilProceed=true = (%v, %v), want (unheld, false)", p.Held(), ok)
	}
	nilDaemon.exitResetGeneration()
	nilDaemon.fenceBackgroundApplies()
	if p, ok := nilDaemon.acquireApplyForBackground(context.Background(), applyBgOpts{who: "bg-nil-fenced", retestFence: true, nilProceed: true}); ok || p.Held() {
		t.Fatalf("nil applySem fenced nilProceed=true = (%v, %v), want (unheld, false)", p.Held(), ok)
	}

	// Recoverable failed factoryReset: resetting set while holding applySem, then
	// cleared via exitResetGeneration before Release — parked one-shot background
	// caller with retestReset=true MUST wait for the permit and proceed (#5281).
	t.Run("recoverable_failed_reset", func(t *testing.T) {
		d := &Daemon{applySem: semaphore.NewWeighted(1)}
		if err := d.applySem.Acquire(context.Background(), 1); err != nil {
			t.Fatalf("precondition acquire: %v", err)
		}
		d.enterResetGeneration()
		done := make(chan bool, 1)
		go func() {
			p, ok := d.acquireApplyForBackground(context.Background(), applyBgOpts{
				who:         "bg-recoverable-reset",
				retestReset: true,
			})
			p.Release()
			done <- ok
		}()
		time.Sleep(15 * time.Millisecond)
		d.exitResetGeneration()
		d.applySem.Release(1)
		if ok := <-done; !ok {
			t.Fatal("acquireApplyForBackground falsely refused after recoverable failed factoryReset cleared resetting")
		}
		if !d.applySem.TryAcquire(1) {
			t.Fatal("recoverable-reset acquireApplyForBackground leaked applySem")
		}
		d.applySem.Release(1)
	})

	// Post-acquire re-tests release permit when fence, bootstrap, reset, or ctx trips while waiting.
	cases := []struct {
		name string
		opts applyBgOpts
		trip func(d *Daemon, cancel context.CancelFunc)
	}{
		{
			name: "post_fence",
			opts: applyBgOpts{who: "bg-fence", retestFence: true},
			trip: func(d *Daemon, _ context.CancelFunc) { d.fenceBackgroundApplies() },
		},
		{
			name: "post_bootstrap",
			opts: applyBgOpts{who: "bg-bootstrap", retestBootstrap: true},
			trip: func(d *Daemon, _ context.CancelFunc) { d.bootstrapMode.Store(true) },
		},
		{
			name: "post_reset",
			opts: applyBgOpts{who: "bg-reset", retestReset: true},
			trip: func(d *Daemon, _ context.CancelFunc) { d.enterResetGeneration() },
		},
		{
			name: "post_ctx",
			opts: applyBgOpts{who: "bg-ctx", retestCtx: true},
			trip: func(_ *Daemon, cancel context.CancelFunc) { cancel() },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{applySem: semaphore.NewWeighted(1)}
			if err := d.applySem.Acquire(context.Background(), 1); err != nil {
				t.Fatalf("precondition acquire: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			done := make(chan bool, 1)
			go func() {
				p, ok := d.acquireApplyForBackground(ctx, tc.opts)
				defer p.Release()
				done <- ok
			}()
			time.Sleep(15 * time.Millisecond)
			tc.trip(d, cancel)
			d.applySem.Release(1)
			if ok := <-done; ok {
				t.Fatalf("%s: acquireApplyForBackground succeeded, want false", tc.name)
			}
			if !d.applySem.TryAcquire(1) {
				t.Fatalf("%s: refused acquireApplyForBackground leaked applySem", tc.name)
			}
			d.applySem.Release(1)
		})
	}

	// Presets: beginBackgroundApplyLock refuses bootstrap; acquireBackgroundApplyLock allows bootstrap.
	dBoot := &Daemon{applySem: semaphore.NewWeighted(1)}
	dBoot.bootstrapMode.Store(true)
	if p, ok := dBoot.beginBackgroundApplyLock(context.Background(), "preset-full"); ok || p.Held() {
		p.Release()
		t.Fatal("beginBackgroundApplyLock must refuse in bootstrap mode")
	}
	p, ok := dBoot.acquireBackgroundApplyLock("preset-partial")
	if !ok || !p.Held() {
		t.Fatal("acquireBackgroundApplyLock must allow bootstrap mode for non-full-config refreshes")
	}
	p.Release()
}

func TestApplyLockTryAcquire17022(t *testing.T) {
	// Nil applySem refuses.
	if p, ok := (&Daemon{}).tryAcquireApplyLock(); ok || p.Held() {
		t.Fatalf("nil applySem TryAcquire = (%v, %v), want (unheld, false)", p.Held(), ok)
	}

	d := &Daemon{applySem: semaphore.NewWeighted(1)}
	// TryAcquire ignores applyFenced (essential for lock-ordered Manager.mu callbacks).
	d.fenceBackgroundApplies()

	p, ok := d.tryAcquireApplyLock()
	if !ok || !p.Held() {
		t.Fatalf("free fenced TryAcquire = (%v, %v), want (held, true)", p.Held(), ok)
	}
	if p2, ok2 := d.tryAcquireApplyLock(); ok2 || p2.Held() {
		p2.Release()
		t.Fatalf("busy TryAcquire = (%v, %v), want (unheld, false)", p2.Held(), ok2)
	}
	p.Release()
	if p3, ok3 := d.tryAcquireApplyLock(); !ok3 || !p3.Held() {
		t.Fatalf("post-release TryAcquire = (%v, %v), want (held, true)", p3.Held(), ok3)
	} else {
		p3.Release()
	}
}

// TestApplyLockZeroAllocs17022 verifies 0 allocs/op across all 7
// non-timeout-creating acquire/release paths (#16777).
// Note: acquireApplyForShutdownDefault is intentionally excluded because
// newShutdownApplyContext() allocates via context.WithTimeout.
func TestApplyLockZeroAllocs17022(t *testing.T) {
	d := &Daemon{applySem: semaphore.NewWeighted(1)}
	ctx := context.Background()
	bgOpts := applyBgOpts{
		who:             "hot-tick",
		retestFence:     true,
		retestBootstrap: true,
		retestReset:     true,
		retestCtx:       true,
	}
	txOpts := applyTxOpts{
		who:         "tx",
		retestFence: true,
		retestReset: true,
	}

	checks := []struct {
		name string
		fn   func()
	}{
		{
			name: "acquireApplyForShutdown+defer",
			fn: func() {
				p, err := d.acquireApplyForShutdown(ctx)
				if err != nil || !p.Held() {
					t.Fatal("uncontended acquireApplyForShutdown failed")
				}
				defer p.Release()
			},
		},
		{
			name: "acquireApplyForRequest+defer",
			fn: func() {
				p, err := d.acquireApplyForRequest(ctx, false)
				if err != nil || !p.Held() {
					t.Fatal("uncontended acquireApplyForRequest failed")
				}
				defer p.Release()
			},
		},
		{
			name: "acquireApplyForTransaction+defer",
			fn: func() {
				p, ok := d.acquireApplyForTransaction(txOpts)
				if !ok || !p.Held() {
					t.Fatal("uncontended acquireApplyForTransaction failed")
				}
				defer p.Release()
			},
		},
		{
			name: "acquireApplyForBackground+direct",
			fn: func() {
				p, ok := d.acquireApplyForBackground(ctx, bgOpts)
				if !ok || !p.Held() {
					t.Fatal("uncontended acquireApplyForBackground failed")
				}
				p.Release()
			},
		},
		{
			name: "acquireApplyForBackground+defer",
			fn: func() {
				p, ok := d.acquireApplyForBackground(ctx, bgOpts)
				if !ok || !p.Held() {
					t.Fatal("uncontended acquireApplyForBackground failed")
				}
				defer p.Release()
			},
		},
		{
			name: "beginBackgroundApplyLock+defer",
			fn: func() {
				p, ok := d.beginBackgroundApplyLock(ctx, "hot")
				if !ok || !p.Held() {
					t.Fatal("uncontended beginBackgroundApplyLock failed")
				}
				defer p.Release()
			},
		},
		{
			name: "acquireBackgroundApplyLock+defer",
			fn: func() {
				p, ok := d.acquireBackgroundApplyLock("hot")
				if !ok || !p.Held() {
					t.Fatal("uncontended acquireBackgroundApplyLock failed")
				}
				defer p.Release()
			},
		},
		{
			name: "tryAcquireApplyLock+direct",
			fn: func() {
				p, ok := d.tryAcquireApplyLock()
				if !ok || !p.Held() {
					t.Fatal("uncontended tryAcquireApplyLock failed")
				}
				p.Release()
			},
		},
		{
			name: "tryAcquireApplyLock+defer",
			fn: func() {
				p, ok := d.tryAcquireApplyLock()
				if !ok || !p.Held() {
					t.Fatal("uncontended tryAcquireApplyLock failed")
				}
				defer p.Release()
			},
		},
	}

	for _, tc := range checks {
		if allocs := testing.AllocsPerRun(500, tc.fn); allocs != 0 {
			t.Errorf("%s allocated %v times/op, want 0 (#16777)", tc.name, allocs)
		}
	}
}
