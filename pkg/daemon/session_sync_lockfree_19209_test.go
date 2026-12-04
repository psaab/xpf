package daemon

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
)

// #19209: markAppliedSnapshotLocked invokes m.appliedConfigCommitter under
// userspace.Manager.mu, which calls d.updateSessionSyncTimeoutProfile(cfg) ->
// d.getSessionSync(). Meanwhile ss.OnBulkSyncReceived and
// setActiveTransportIfCurrent hold d.clusterCommsMu across cluster.Manager.mu,
// and SessionSync.reconcileStaleSessions holds cluster.Manager.mu.RLock across
// userspace.Manager.mu.
//
// If getSessionSync() acquires d.clusterCommsMu, those three paths form a
// 3-lock AB-BA cycle (userspace.Manager.mu -> clusterCommsMu ->
// cluster.Manager.mu -> userspace.Manager.mu). Serving getSessionSync() from
// leaf d.sessionSyncPtrMu breaks that edge completely.
func TestUpdateSessionSyncTimeoutProfileDoesNotBlockOnClusterCommsMu19209(t *testing.T) {
	d := &Daemon{}
	ss := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:1", nil)
	if !d.publishSessionSyncIfCurrent(0, ss) {
		t.Fatal("publishSessionSyncIfCurrent returned false")
	}

	// Hold d.clusterCommsMu.Lock() as OnBulkSyncReceived /
	// setActiveTransportIfCurrent do while calling into cluster.Manager.
	d.clusterCommsMu.Lock()
	unlocked := false
	defer func() {
		if !unlocked {
			d.clusterCommsMu.Unlock()
		}
	}()

	cfg := &config.Config{}
	cfg.Security.Flow.UDPSessionTimeout = 10

	done := make(chan *cluster.SessionSync, 1)
	go func() {
		got := d.getSessionSync()
		d.updateSessionSyncTimeoutProfile(cfg)
		done <- got
	}()

	select {
	case got := <-done:
		if got != ss {
			t.Fatalf("getSessionSync() = %p, want %p", got, ss)
		}
	case <-time.After(2 * time.Second):
		d.clusterCommsMu.Unlock()
		unlocked = true
		<-done
		t.Fatal("DEADLOCK (#19209): getSessionSync / updateSessionSyncTimeoutProfile blocked on d.clusterCommsMu")
	}

	d.clusterCommsMu.Unlock()
	unlocked = true

	if got := ss.ReceiverSessionTimeoutProfileForTesting().UDPSessionSeconds; got != 10 {
		t.Fatalf("ss receiver UDP timeout = %ds, want 10s", got)
	}
	stored := d.sessionSyncTimeoutProfile.Load()
	if stored == nil || stored.UDPSessionSeconds != 10 {
		t.Fatalf("stored timeout profile = %+v, want UDPSessionSeconds=10", stored)
	}
}

// #16880 + #19209: racing updateSessionSyncTimeoutProfile (under
// userspace.Manager.mu, acquiring only d.sessionSyncPtrMu) against
// publishSessionSyncIfCurrent (under d.clusterCommsMu -> d.sessionSyncPtrMu)
// must never lose the newer timeout profile or overwrite ss with a stale
// pre-publication profile.
func TestSessionSyncTimeoutProfileHandoffConcurrentWithPublish19209(t *testing.T) {
	staleCfg := &config.Config{}
	staleCfg.Security.Flow.UDPSessionTimeout = 60
	latestCfg := &config.Config{}
	latestCfg.Security.Flow.UDPSessionTimeout = 10

	for iter := range 200 {
		d := &Daemon{}
		d.updateSessionSyncTimeoutProfile(staleCfg)
		ss := cluster.NewSessionSync(":0", "10.0.0.2:4785", nil)

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			if !d.publishSessionSyncIfCurrent(0, ss) {
				t.Errorf("iter %d: publishSessionSyncIfCurrent returned false", iter)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			d.updateSessionSyncTimeoutProfile(latestCfg)
		}()
		close(start)
		wg.Wait()

		if got := ss.ReceiverSessionTimeoutProfileForTesting().UDPSessionSeconds; got != 10 {
			t.Fatalf("iter %d: published ss retained stale UDP timeout %ds, want 10s (lost #16880 handoff)", iter, got)
		}
		if stored := d.sessionSyncTimeoutProfile.Load(); stored == nil || stored.UDPSessionSeconds != 10 {
			t.Fatalf("iter %d: stored timeout profile = %+v, want UDPSessionSeconds=10", iter, stored)
		}
	}
}

// #19209 structural invariant: every production assignment to Daemon.sessionSync
// must funnel through setSessionSyncLocked so getSessionSync() under leaf
// sessionSyncPtrMu is always race-free with clusterCommsMu writers.
func TestSessionSyncProductionWritesUseSetSessionSyncLocked19209(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	sawHelper := false
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Clean(name), nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			isHelper := fn.Name.Name == "setSessionSyncLocked"
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				assign, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for _, lhs := range assign.Lhs {
					sel, ok := lhs.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "sessionSync" {
						continue
					}
					if isHelper {
						sawHelper = true
						continue
					}
					pos := fset.Position(lhs.Pos())
					t.Errorf("%s:%d (%s): assigns .sessionSync directly outside setSessionSyncLocked (#19209)",
						pos.Filename, pos.Line, fn.Name.Name)
				}
				return true
			})
		}
	}
	if !sawHelper {
		t.Fatal("setSessionSyncLocked not found or did not assign d.sessionSync")
	}
}
