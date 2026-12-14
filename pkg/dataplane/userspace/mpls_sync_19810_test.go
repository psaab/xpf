package userspace

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/routing"
)

func TestSyncMPLSRoutesControlRPCAndHelperRestartReplay19810(t *testing.T) {
	m := New()

	// 1. Helper not running: SyncMPLSRoutes caches dynamic routes and marks pending replay.
	initial := []routing.MPLSLabelRoute{
		{
			InLabel:          700,
			Action:           "swap",
			OutLabels:        []uint32{701},
			NextHops:         []string{"10.0.0.2"},
			EgressInterfaces: []string{"ge-0/0/0.0"},
			Source:           "ldp",
		},
	}
	if err := m.SyncMPLSRoutes(initial); !errors.Is(err, ErrUserspaceHelperNotRunning) {
		t.Fatalf("SyncMPLSRoutes without helper = %v, want ErrUserspaceHelperNotRunning", err)
	}
	if !m.mplsSyncPending || len(m.lastMPLSDynamicRoutes) != 1 || m.lastMPLSDynamicRoutes[0].InLabel != 700 {
		t.Fatalf("expected pending cached MPLS routes, got pending=%v routes=%+v", m.mplsSyncPending, m.lastMPLSDynamicRoutes)
	}

	// 2. Helper starts / restarts: replayCachedMPLSLocked replays cached routes via `sync_mpls_routes`.
	sockPath := filepath.Join(t.TempDir(), "ctrl.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var mu sync.Mutex
	var received []ControlRequest
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		for i := 0; i < 2; i++ {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			var req ControlRequest
			_ = json.NewDecoder(conn).Decode(&req)
			mu.Lock()
			received = append(received, req)
			mu.Unlock()
			_ = json.NewEncoder(conn).Encode(ControlResponse{OK: true})
			_ = conn.Close()
		}
	}()

	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.cfg.ControlSocket = sockPath

	m.mu.Lock()
	m.replayCachedMPLSLocked()
	pendingAfterReplay := m.mplsSyncPending
	m.mu.Unlock()
	if pendingAfterReplay {
		t.Fatalf("expected mplsSyncPending cleared after successful replay")
	}

	// 3. Live incremental replace while helper is running.
	updated := []routing.MPLSLabelRoute{
		{
			InLabel:          700,
			Action:           "swap",
			OutLabels:        []uint32{702},
			NextHops:         []string{"10.0.1.2"},
			EgressInterfaces: []string{"ge-0/0/1.0"},
			Source:           "ldp",
		},
	}
	if err := m.SyncMPLSRoutes(updated); err != nil {
		t.Fatalf("live SyncMPLSRoutes: %v", err)
	}
	<-serveDone

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 sync_mpls_routes RPCs (replay + live update), got %d", len(received))
	}
	if received[0].Type != "sync_mpls_routes" || len(received[0].MPLSRoutes) != 1 || !slices.Equal(received[0].MPLSRoutes[0].OutLabels, []uint32{701}) {
		t.Fatalf("unexpected replay RPC: %+v", received[0])
	}
	if received[1].Type != "sync_mpls_routes" || len(received[1].MPLSRoutes) != 1 || !slices.Equal(received[1].MPLSRoutes[0].OutLabels, []uint32{702}) {
		t.Fatalf("unexpected live update RPC: %+v", received[1])
	}
}

func TestMergeCachedMPLSStaticOverDynamicPrecedence19810(t *testing.T) {
	m := New()
	m.mplsDynamicSynced = true
	m.lastMPLSDynamicRoutes = []MplsLabelRouteSnapshot{
		{InLabel: 100, Action: "swap", OutLabels: []uint32{999}, NextHops: []string{"10.0.1.2"}, Source: "ldp"},
		{InLabel: 700, Action: "swap", OutLabels: []uint32{701}, NextHops: []string{"10.0.0.2"}, Source: "ldp"},
	}

	// Case 1: Static label 100 exists -> static 100 (200) MUST win over dynamic 100 (999); dynamic 700 is merged.
	origMPLS := &MplsConfigSnapshot{
		EnabledInterfaces: []string{"ge-0/0/0.0"},
		LabelRoutes: []MplsLabelRouteSnapshot{
			{InLabel: 100, Action: "swap", OutLabels: []uint32{200}, NextHops: []string{"10.0.0.2"}, Source: "static"},
			// Stale dynamic label 650 from an older build must be replaced by current cached dynamic set.
			{InLabel: 650, Action: "php", NextHops: []string{"10.0.0.9"}, Source: "ldp"},
		},
	}
	snapWithStatic := &ConfigSnapshot{MPLS: origMPLS}
	m.mu.Lock()
	m.mergeCachedMPLSIntoSnapshotLocked(snapWithStatic)
	m.mu.Unlock()

	// Original *MplsConfigSnapshot pointer MUST NOT be mutated in place!
	if snapWithStatic.MPLS == origMPLS {
		t.Fatalf("mergeCachedMPLSIntoSnapshotLocked mutated aliased MPLS pointer in place")
	}
	if len(origMPLS.LabelRoutes) != 2 || origMPLS.LabelRoutes[1].InLabel != 650 {
		t.Fatalf("aliased original MPLS.LabelRoutes was mutated: %+v", origMPLS.LabelRoutes)
	}
	if len(snapWithStatic.MPLS.LabelRoutes) != 2 {
		t.Fatalf("expected 2 merged routes (static 100 + dynamic 700), got %+v", snapWithStatic.MPLS.LabelRoutes)
	}
	r100 := snapWithStatic.MPLS.LabelRoutes[0]
	r700 := snapWithStatic.MPLS.LabelRoutes[1]
	if r100.InLabel != 100 || r100.Source != "static" || !slices.Equal(r100.OutLabels, []uint32{200}) {
		t.Fatalf("static precedence broken for label 100: %+v", r100)
	}
	if r700.InLabel != 700 || r700.Source != "ldp" || !slices.Equal(r700.OutLabels, []uint32{701}) {
		t.Fatalf("dynamic label 700 missing or altered: %+v", r700)
	}

	// Case 2: Static label 100 removed in a later commit -> underlying dynamic label 100 (999) surfaces seamlessly!
	snapNoStatic := &ConfigSnapshot{
		MPLS: &MplsConfigSnapshot{
			EnabledInterfaces: []string{"ge-0/0/0.0"},
		},
	}
	m.mu.Lock()
	m.mergeCachedMPLSIntoSnapshotLocked(snapNoStatic)
	m.mu.Unlock()

	if len(snapNoStatic.MPLS.LabelRoutes) != 2 || snapNoStatic.MPLS.LabelRoutes[0].InLabel != 100 ||
		!slices.Equal(snapNoStatic.MPLS.LabelRoutes[0].OutLabels, []uint32{999}) {
		t.Fatalf("expected dynamic label 100 to surface after static removal, got %+v", snapNoStatic.MPLS.LabelRoutes)
	}

	// Case 3: Authoritative empty SyncMPLSRoutes(nil) MUST strip stale dynamic routes on snapshot merge/clone
	// without mutating m.lastSnapshot.MPLS (#19810 withdrawal resurrection guard).
	_ = m.SyncMPLSRoutes(nil)
	m.lastSnapshot = &ConfigSnapshot{
		MPLS: &MplsConfigSnapshot{
			EnabledInterfaces: []string{"ge-0/0/0.0"},
			LabelRoutes: []MplsLabelRouteSnapshot{
				{InLabel: 100, Action: "swap", OutLabels: []uint32{200}, NextHops: []string{"10.0.0.2"}, Source: "static"},
				{InLabel: 700, Action: "swap", OutLabels: []uint32{701}, NextHops: []string{"10.0.0.2"}, Source: "ldp"},
			},
		},
	}
	m.mu.Lock()
	cloned, ok := m.cloneRetainedSnapshotLocked()
	m.mu.Unlock()
	if !ok || cloned.MPLS == nil {
		t.Fatalf("cloneRetainedSnapshotLocked returned empty")
	}
	if len(cloned.MPLS.LabelRoutes) != 1 || cloned.MPLS.LabelRoutes[0].InLabel != 100 {
		t.Fatalf("authoritative empty sync failed to strip withdrawn dynamic route 700: %+v", cloned.MPLS.LabelRoutes)
	}
	if len(m.lastSnapshot.MPLS.LabelRoutes) != 2 {
		t.Fatalf("cloneRetainedSnapshotLocked mutated m.lastSnapshot.MPLS in place: %+v", m.lastSnapshot.MPLS.LabelRoutes)
	}
}
