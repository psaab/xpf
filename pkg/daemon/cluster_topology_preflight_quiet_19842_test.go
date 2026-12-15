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

func (h *captureSlogHandler19842) reset() {
	h.mu.Lock()
	h.records = nil
	h.mu.Unlock()
}

// TestPeerControlPreflightEmitsNoPeerSyncWarning_19842 pins #19842 on both
// peer-tree normalization calls inside clusterPeerControlAddressCommitPreflight:
// normalizing hypothetical activeTree AND candidate tree clones must use
// RewriteRetiredDataplaneTypeReadOnly so local preflight never emits a received
// HA peer-sync ingestion warning.
func TestPeerControlPreflightEmitsNoPeerSyncWarning_19842(t *testing.T) {
	capHandler := &captureSlogHandler19842{}
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(capHandler))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	t.Run("candidate tree with peer retired leaf emits no peer-sync warning", func(t *testing.T) {
		capHandler.reset()
		store := peerControlAddrStore18630(t, peerControlAddrNew18630)
		if err := store.SetFromInput("groups node1 system dataplane-type dpdk"); err != nil {
			t.Fatalf("stage peer retired leaf in candidate: %v", err)
		}
		_, gen, _ := store.CandidateGateSample()
		d := runningPeerControlDaemon18630(store)

		err := clusterPeerControlAddressCommitPreflight(store, d.cluster, gen)
		requirePeerControlAddressRefusal18630(t, err)
		if got := capHandler.countPeerSyncWarnings(); got != 0 {
			t.Fatalf("candidate rewrite emitted %d HA peer-synced warnings, want 0", got)
		}
	})

	t.Run("active tree with peer retired leaf (absent from candidate) emits no peer-sync warning", func(t *testing.T) {
		capHandler.reset()
		// Start with baseline peer control address, commit peer retired leaf into
		// activeTree, then remove it from candidate while renumbering peer addr so
		// ONLY activeTree carries the retired leaf.
		store := peerControlAddrStore18630(t, peerControlAddrOld18630)
		if err := store.SetFromInput("groups node1 system dataplane-type dpdk"); err != nil {
			t.Fatalf("stage peer retired leaf for active baseline: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("commit active baseline with peer retired leaf: %v", err)
		}
		if err := store.DeleteFromInput("groups node1 system dataplane-type dpdk"); err != nil {
			t.Fatalf("remove peer retired leaf from candidate: %v", err)
		}
		if err := store.DeleteFromInput("groups node1 interfaces em0 unit 0 family inet address " + peerControlAddrOld18630); err != nil {
			t.Fatalf("delete baseline peer control address: %v", err)
		}
		if err := store.SetFromInput("groups node1 interfaces em0 unit 0 family inet address " + peerControlAddrNew18630); err != nil {
			t.Fatalf("set candidate peer control address: %v", err)
		}
		if !strings.Contains(store.ActiveTree().Format(), "dataplane-type dpdk") {
			t.Fatal("precondition failed: active tree must carry retired dataplane-type dpdk")
		}
		if strings.Contains(store.CandidateTree().Format(), "dataplane-type dpdk") {
			t.Fatal("precondition failed: candidate tree must not carry retired dataplane-type dpdk")
		}

		capHandler.reset()
		_, gen, _ := store.CandidateGateSample()
		d := runningPeerControlDaemon18630(store)

		err := clusterPeerControlAddressCommitPreflight(store, d.cluster, gen)
		requirePeerControlAddressRefusal18630(t, err)
		if got := capHandler.countPeerSyncWarnings(); got != 0 {
			t.Fatalf("activeTree rewrite emitted %d HA peer-synced warnings, want 0", got)
		}
	})
}
