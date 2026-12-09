package grpcapi

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/factoryreset"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestSystemActionZeroizeAbandonPublishedRecords_19369(t *testing.T) {
	t.Run("gated path threads abandon context, journals distinctly, and uses abandon pending wipe", func(t *testing.T) {
		origStop := scheduleStopDaemon
		origPending, origPendingAbandon := zeroizePendingWipe, zeroizePendingWipeAbandon
		t.Cleanup(func() {
			scheduleStopDaemon = origStop
			zeroizePendingWipe, zeroizePendingWipeAbandon = origPending, origPendingAbandon
		})

		stopped := false
		scheduleStopDaemon = func() { stopped = true }
		defaultWipeCalls, abandonWipeCalls := 0, 0
		zeroizePendingWipe = func(string, string, string, factoryreset.LogInventory, string) error {
			defaultWipeCalls++
			return nil
		}
		zeroizePendingWipeAbandon = func(string, string, string, factoryreset.LogInventory, string) error {
			abandonWipeCalls++
			return nil
		}

		dir := t.TempDir()
		store := newConfigStore(t, filepath.Join(dir, "xpf.conf"))
		var sawAbandonCtx bool
		var journalAtWipe []byte
		s := &Server{
			store: store,
			zeroizeFn: func(ctx context.Context, wipe func() error) error {
				sawAbandonCtx = factoryreset.AbandonPublishedRecordsFromContext(ctx)
				journalAtWipe, _ = os.ReadFile(filepath.Join(dir, ".config.journal"))
				return wipe()
			},
		}

		resp, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "zeroize-abandon-published-records"})
		if err != nil {
			t.Fatalf("SystemAction(zeroize-abandon-published-records): %v", err)
		}
		if !sawAbandonCtx {
			t.Fatal("zeroize-abandon-published-records must pass factoryreset.WithAbandonPublishedRecords(ctx) to zeroizeFn")
		}
		if abandonWipeCalls != 1 || defaultWipeCalls != 0 {
			t.Fatalf("wipe calls: abandon=%d default=%d, want 1/0", abandonWipeCalls, defaultWipeCalls)
		}
		if !bytes.Contains(journalAtWipe, []byte(`"detail":"zeroize abandon-published-records"`)) {
			t.Fatalf("journal must record 'zeroize abandon-published-records' before wipe; got:\n%s", journalAtWipe)
		}
		if !stopped {
			t.Fatal("successful abandon zeroize must schedule daemon stop")
		}
		if !strings.Contains(resp.GetMessage(), "abandoned locally") {
			t.Fatalf("response message must disclose local abandonment, got %q", resp.GetMessage())
		}
	})

	t.Run("default zeroize does not set abandon context or call abandon wipe", func(t *testing.T) {
		origStop := scheduleStopDaemon
		origPending, origPendingAbandon := zeroizePendingWipe, zeroizePendingWipeAbandon
		t.Cleanup(func() {
			scheduleStopDaemon = origStop
			zeroizePendingWipe, zeroizePendingWipeAbandon = origPending, origPendingAbandon
		})
		scheduleStopDaemon = func() {}
		defaultWipeCalls, abandonWipeCalls := 0, 0
		zeroizePendingWipe = func(string, string, string, factoryreset.LogInventory, string) error {
			defaultWipeCalls++
			return nil
		}
		zeroizePendingWipeAbandon = func(string, string, string, factoryreset.LogInventory, string) error {
			abandonWipeCalls++
			return nil
		}

		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		sawAbandonCtx := true
		s := &Server{
			store: store,
			zeroizeFn: func(ctx context.Context, wipe func() error) error {
				sawAbandonCtx = factoryreset.AbandonPublishedRecordsFromContext(ctx)
				return wipe()
			},
		}
		if _, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "zeroize"}); err != nil {
			t.Fatalf("SystemAction(zeroize): %v", err)
		}
		if sawAbandonCtx {
			t.Fatal("default zeroize must NOT set AbandonPublishedRecords context marker")
		}
		if defaultWipeCalls != 1 || abandonWipeCalls != 0 {
			t.Fatalf("default wipe calls: default=%d abandon=%d, want 1/0", defaultWipeCalls, abandonWipeCalls)
		}
	})

	t.Run("ungated fallback invokes abandon ungated wipe and fails closed without stopping daemon on error", func(t *testing.T) {
		origStop := scheduleStopDaemon
		origUngated, origUngatedAbandon := zeroizeUngatedWipe, zeroizeUngatedWipeAbandon
		t.Cleanup(func() {
			scheduleStopDaemon = origStop
			zeroizeUngatedWipe, zeroizeUngatedWipeAbandon = origUngated, origUngatedAbandon
		})
		stopped := false
		scheduleStopDaemon = func() { stopped = true }
		zeroizeUngatedWipe = func(string, string, string, factoryreset.LogInventory, string) error {
			t.Fatal("abandon action must not call default ungated wipe")
			return nil
		}
		abandonErr := errors.New("simulated abandon failure")
		zeroizeUngatedWipeAbandon = func(string, string, string, factoryreset.LogInventory, string) error {
			return abandonErr
		}

		s := &Server{store: newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))}
		if _, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "zeroize-abandon-published-records"}); err == nil {
			t.Fatal("expected error when ungated abandon wipe fails")
		}
		if stopped {
			t.Fatal("failed abandon zeroize must NOT stop daemon")
		}

		zeroizeUngatedWipeAbandon = func(string, string, string, factoryreset.LogInventory, string) error { return nil }
		if _, err := s.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "zeroize-abandon-published-records"}); err != nil {
			t.Fatalf("ungated abandon zeroize success: %v", err)
		}
		if !stopped {
			t.Fatal("successful ungated abandon zeroize must schedule daemon stop")
		}
	})
}

func TestSystemActionZeroizeAbandonAuthzAndFabricDenied_19369(t *testing.T) {
	req := &pb.SystemActionRequest{Action: "zeroize-abandon-published-records"}
	full := pb.BpfrxService_SystemAction_FullMethodName

	if perm, _ := methodPermission(full, req); perm != config.PermMaint {
		t.Fatalf("zeroize-abandon-published-records priced %s, want PermMaint", permName(perm))
	}

	s := &Server{}
	probe := &unaryCallProbe{}
	info := &grpc.UnaryServerInfo{FullMethod: full}
	if _, err := s.fabricAllowlistUnaryInterceptor(context.Background(), req, info, probe.handler); status.Code(err) != codes.PermissionDenied || probe.called {
		t.Fatalf("fabric allowlist must deny zeroize-abandon-published-records: err=%v called=%v", err, probe.called)
	}

	cfg := loginCfg9633(&config.LoginClass{
		Name:              "ops",
		Permissions:       []string{"all"},
		DenyCommands:      "request system zeroize",
		DenyLeavesPresent: []string{"deny-commands"},
	})
	if err := s.authorizeRPCCommand(cfg, "ops", full, req); err == nil {
		t.Fatal("deny-commands \"request system zeroize\" must deny zeroize-abandon-published-records")
	}

	// #19369 fold-1: anchored deny-commands "^request system zeroize$" MUST
	// block BOTH default zeroize and abandon-published-records (RED if Options:true
	// is removed from the cmdtree zeroize node).
	anchoredCfg := loginCfg9633(&config.LoginClass{
		Name:              "ops-anchored",
		Permissions:       []string{"all"},
		DenyCommands:      "^request system zeroize$",
		DenyLeavesPresent: []string{"deny-commands"},
	})
	if err := s.authorizeRPCCommand(anchoredCfg, "ops-anchored", full, &pb.SystemActionRequest{Action: "zeroize"}); err == nil {
		t.Fatal("anchored deny-commands \"^request system zeroize$\" must deny default zeroize")
	}
	if err := s.authorizeRPCCommand(anchoredCfg, "ops-anchored", full, req); err == nil {
		t.Fatal("anchored deny-commands \"^request system zeroize$\" must deny zeroize-abandon-published-records")
	}

	// Narrower deny-commands "abandon-published-records" must block ONLY the
	// abandon override while still permitting default zeroize.
	abandonOnlyCfg := loginCfg9633(&config.LoginClass{
		Name:              "ops-no-abandon",
		Permissions:       []string{"all"},
		DenyCommands:      "abandon-published-records",
		DenyLeavesPresent: []string{"deny-commands"},
	})
	if err := s.authorizeRPCCommand(abandonOnlyCfg, "ops-no-abandon", full, req); err == nil {
		t.Fatal("deny-commands \"abandon-published-records\" must deny zeroize-abandon-published-records")
	}
	if err := s.authorizeRPCCommand(abandonOnlyCfg, "ops-no-abandon", full, &pb.SystemActionRequest{Action: "zeroize"}); err != nil {
		t.Fatalf("deny-commands \"abandon-published-records\" must still permit default zeroize, got %v", err)
	}
}
