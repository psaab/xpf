package configstore

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type captureSlogHandler19842 struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *captureSlogHandler19842) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureSlogHandler19842) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, r.Clone())
	h.mu.Unlock()
	return nil
}
func (h *captureSlogHandler19842) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureSlogHandler19842) WithGroup(string) slog.Handler      { return h }

func (h *captureSlogHandler19842) countPeerSyncWarnings() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		if strings.Contains(r.Message, "HA peer-synced config") {
			n++
		}
	}
	return n
}

func (h *captureSlogHandler19842) reset() {
	h.mu.Lock()
	h.records = nil
	h.mu.Unlock()
}

// TestLocalValidationEmitsNoPeerSyncWarning_19842 pins #19842: local strict
// validation (CommitCheck and CheckText) must normalize its hypothetical peer
// clone quietly without logging an HA peer-sync ingestion warning — even when
// the candidate carries a peer-scoped retired dataplane-type leaf and is
// subsequently rejected. Real SyncApplyGated ingress must keep logging the
// HA peer-sync warning and rewriting the leaf.
func TestLocalValidationEmitsNoPeerSyncWarning_19842(t *testing.T) {
	capHandler := &captureSlogHandler19842{}
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(capHandler))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	// 1. Local CommitCheck on node0 with peer-retired leaf + peer IPIP (rejected).
	s := newTestStoreAt(t, filepath.Join(t.TempDir(), "local"))
	s.SetNodeID(0)
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := s.LoadOverride(ipipPeerRetiredPlusIpip); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	candBefore := s.CandidateTree().Format()
	if _, err := s.CommitCheck(); err == nil || !strings.Contains(err.Error(), "mode ipip") {
		t.Fatalf("CommitCheck err = %v, want peer IPIP rejection", err)
	}
	if got := capHandler.countPeerSyncWarnings(); got != 0 {
		t.Fatalf("local CommitCheck emitted %d HA peer-synced warnings before any sync, want 0", got)
	}
	if got := s.CandidateTree().Format(); got != candBefore {
		t.Fatalf("CommitCheck mutated candidate tree:\nbefore:\n%s\nafter:\n%s", candBefore, got)
	}

	// 2. Local CheckText on node0 with the same rejected candidate.
	capHandler.reset()
	if _, err := CheckText(ipipPeerRetiredPlusIpip, 0); err == nil || !strings.Contains(err.Error(), "mode ipip") {
		t.Fatalf("CheckText err = %v, want peer IPIP rejection", err)
	}
	if got := capHandler.countPeerSyncWarnings(); got != 0 {
		t.Fatalf("local CheckText emitted %d HA peer-synced warnings before any sync, want 0", got)
	}

	// 3. Control: real SyncApplyGated ingress on node1 MUST still warn and rewrite.
	capHandler.reset()
	peer := newTestStoreAt(t, filepath.Join(t.TempDir(), "peer"))
	peer.SetNodeID(1)
	peerCfg, err := peer.SyncApplyGated(context.Background(), ipipPeerRetiredPlusIpip, nil, nil)
	if err != nil {
		t.Fatalf("SyncApplyGated: %v", err)
	}
	if peerCfg.System.DataplaneType != "" {
		t.Fatalf("SyncApplyGated did not rewrite retired dataplane-type, got %q", peerCfg.System.DataplaneType)
	}
	if got := capHandler.countPeerSyncWarnings(); got == 0 {
		t.Fatal("real SyncApplyGated emitted 0 HA peer-synced warnings for retired leaf, want >= 1")
	}
}
