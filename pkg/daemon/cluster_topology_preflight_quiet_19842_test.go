package daemon

import (
	"context"
	"log/slog"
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

// TestPeerControlPreflightEmitsNoPeerSyncWarning_19842 pins #19842 on the
// daemon's cluster control-address preflight: normalizing hypothetical active
// and candidate peer clones must use RewriteRetiredDataplaneTypeReadOnly so
// local preflight never emits a received HA peer-sync ingestion warning.
func TestPeerControlPreflightEmitsNoPeerSyncWarning_19842(t *testing.T) {
	store := peerControlAddrStore18630(t, peerControlAddrNew18630)
	if err := store.SetFromInput("groups node1 system dataplane-type dpdk"); err != nil {
		t.Fatalf("stage peer retired leaf: %v", err)
	}
	_, gen, _ := store.CandidateGateSample()
	d := runningPeerControlDaemon18630(store)

	capHandler := &captureSlogHandler19842{}
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(capHandler))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	err := clusterPeerControlAddressCommitPreflight(store, d.cluster, gen)
	requirePeerControlAddressRefusal18630(t, err)
	if got := capHandler.countPeerSyncWarnings(); got != 0 {
		t.Fatalf("clusterPeerControlAddressCommitPreflight emitted %d HA peer-synced warnings, want 0", got)
	}
}
