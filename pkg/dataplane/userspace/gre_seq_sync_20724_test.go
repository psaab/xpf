package userspace

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"testing"
)

func TestGreTxSeqImportMonotonicReplayBeforeActivationAndUnknownVerb20724(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var sent []ControlRequest
	var failErr error
	m := New()
	m.clusterHA = true
	m.procGen = 1
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.haGroups = map[int]HAGroupStatus{
		1: {RGID: 1, Active: true, WatchdogTimestamp: 100},
	}
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		mu.Lock()
		sent = append(sent, req)
		err := failErr
		mu.Unlock()
		return err
	}
	defer m.ClearGreTxSeqCache()

	w1 := GreTxSeqWire{
		OuterFamily:    "inet",
		Source:         "192.0.2.1",
		Destination:    "192.0.2.2",
		Key:            0x12345678,
		TransportTable: "blue",
		TxSeq:          5_000_000,
	}
	if err := m.ImportGreTxSeqs([]GreTxSeqWire{w1}); err != nil {
		t.Fatalf("first ImportGreTxSeqs: %v", err)
	}
	if len(sent) != 1 || sent[0].Type != "import_gre_tx_seqs" || len(sent[0].GreTxSeqs) != 1 || sent[0].GreTxSeqs[0].TxSeq != 5_000_000 {
		t.Fatalf("unexpected first import request: %+v", sent)
	}

	// Stale/older watermark (4,000,000) for same identity is ignored without re-sending.
	stale := w1
	stale.TxSeq = 4_000_000
	if err := m.ImportGreTxSeqs([]GreTxSeqWire{stale}); err != nil {
		t.Fatalf("stale ImportGreTxSeqs: %v", err)
	}
	if len(sent) != 1 {
		t.Fatalf("stale watermark must not re-send import IPC, got %d requests", len(sent))
	}

	// Wraparound across 0xFFFF_FFFF -> 0 via valid RFC 2890 forward steps (< 2^31).
	midStep := w1
	midStep.TxSeq = 0x8000_0000
	if err := m.ImportGreTxSeqs([]GreTxSeqWire{midStep}); err != nil {
		t.Fatalf("mid-step ImportGreTxSeqs: %v", err)
	}
	nearWrap := w1
	nearWrap.TxSeq = 0xFFFF_FF00
	if err := m.ImportGreTxSeqs([]GreTxSeqWire{nearWrap}); err != nil {
		t.Fatalf("near-wrap ImportGreTxSeqs: %v", err)
	}
	wrappedZero := w1
	wrappedZero.TxSeq = 0
	if err := m.ImportGreTxSeqs([]GreTxSeqWire{wrappedZero}); err != nil {
		t.Fatalf("wrapped-zero ImportGreTxSeqs: %v", err)
	}
	if len(sent) != 4 || sent[3].GreTxSeqs[0].TxSeq != 0 {
		t.Fatalf("wrapped-zero must advance and transmit tx_seq=0, got %+v", sent)
	}

	// Helper restart (procGen 1 -> 2): syncHAStateLocked MUST replay cached
	// import_gre_tx_seqs BEFORE update_ha_state activates RG1.
	m.mu.Lock()
	m.procGen = 2
	_ = m.syncHAStateLocked() // post-send status apply may fail unshimmed (userspace_ctrl)
	m.mu.Unlock()
	if len(sent) < 6 {
		t.Fatalf("expected replay + update_ha_state, got %d requests", len(sent))
	}
	if sent[4].Type != "import_gre_tx_seqs" || sent[5].Type != "update_ha_state" {
		t.Fatalf("expected import_gre_tx_seqs BEFORE update_ha_state, got [%s, %s]", sent[4].Type, sent[5].Type)
	}
	if len(sent[4].GreTxSeqs) != 1 || sent[4].GreTxSeqs[0].TxSeq != 0 {
		t.Fatalf("replayed wrapped-zero watermark mismatch: %+v", sent[4].GreTxSeqs)
	}

	// Second syncHAStateLocked on same procGen=2 must NOT resend already-synced import_gre_tx_seqs.
	m.mu.Lock()
	_ = m.syncHAStateLocked()
	m.mu.Unlock()
	if sent[len(sent)-1].Type != "update_ha_state" || sent[len(sent)-2].Type != "update_ha_state" {
		t.Fatalf("already-synced procGen must not resend import_gre_tx_seqs: last two = [%s, %s]",
			sent[len(sent)-2].Type, sent[len(sent)-1].Type)
	}

	// Sticky unknown-verb suppression on pre-#20724 helper.
	failErr = errors.New("unknown request type import_gre_tx_seqs")
	m.mu.Lock()
	m.procGen = 3
	m.mu.Unlock()
	newer := w1
	newer.TxSeq = 100
	beforeUnknown := len(sent)
	if err := m.ImportGreTxSeqs([]GreTxSeqWire{newer}); err != nil {
		t.Fatalf("unknown verb must return nil, got %v", err)
	}
	if len(sent) != beforeUnknown+1 {
		t.Fatalf("expected 1 probe on new procGen=3, got %d", len(sent)-beforeUnknown)
	}
	newer2 := w1
	newer2.TxSeq = 200
	if err := m.ImportGreTxSeqs([]GreTxSeqWire{newer2}); err != nil {
		t.Fatalf("sticky unknown verb must return nil, got %v", err)
	}
	if len(sent) != beforeUnknown+1 {
		t.Fatalf("sticky unknown verb must not re-send on same procGen=3")
	}
}

func TestGreTxSeqExportFoldsActiveFrontierForHalfSpaceAndActiveRestart20724(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var sent []ControlRequest
	m := New()
	m.clusterHA = true
	m.procGen = 1
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.haGroups = map[int]HAGroupStatus{
		1: {RGID: 1, Active: true, WatchdogTimestamp: 100},
	}
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		mu.Lock()
		sent = append(sent, req)
		mu.Unlock()
		return nil
	}
	defer m.ClearGreTxSeqCache()

	base := GreTxSeqWire{
		OuterFamily:    "inet",
		Source:         "192.0.2.1",
		Destination:    "192.0.2.2",
		Key:            0x12345678,
		TransportTable: "blue",
		TxSeq:          5_000_000,
	}
	var currentExport []GreTxSeqWire
	greTxSeqStatesMu.Lock()
	getGreTxSeqStateLocked(m, true).exportHook = func() ([]GreTxSeqWire, error) {
		return append([]GreTxSeqWire(nil), currentExport...), nil
	}
	greTxSeqStatesMu.Unlock()

	// Seed initial peer watermark 5,000,000, then advance active helper by
	// > 2^31 (+0x8005_0000 in two <2^31 export samples).
	if err := m.ImportGreTxSeqs([]GreTxSeqWire{base}); err != nil {
		t.Fatalf("seed ImportGreTxSeqs: %v", err)
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 seed import, got %d", len(sent))
	}

	mid := base
	mid.TxSeq = base.TxSeq + 0x4002_8000
	currentExport = []GreTxSeqWire{mid}
	if _, err := m.ExportGreTxSeqs(); err != nil {
		t.Fatalf("mid ExportGreTxSeqs: %v", err)
	}
	high := base
	high.TxSeq = base.TxSeq + 0x8005_0000
	currentExport = []GreTxSeqWire{high}
	if _, err := m.ExportGreTxSeqs(); err != nil {
		t.Fatalf("high ExportGreTxSeqs: %v", err)
	}

	// Steady-state syncHAStateLocked on same procGen=1 must NOT re-import.
	m.mu.Lock()
	_ = m.syncHAStateLocked()
	m.mu.Unlock()
	if len(sent) != 2 || sent[1].Type != "update_ha_state" {
		t.Fatalf("export fold must not mark current procGen dirty, got %+v", sent)
	}

	// Active helper restart (procGen 1 -> 2) MUST replay the folded high frontier
	// BEFORE update_ha_state activates RG1.
	m.mu.Lock()
	m.procGen = 2
	_ = m.syncHAStateLocked()
	m.mu.Unlock()
	if len(sent) < 4 || sent[2].Type != "import_gre_tx_seqs" || sent[3].Type != "update_ha_state" {
		t.Fatalf("active helper restart must replay folded frontier before update_ha_state, got %+v", sent)
	}
	if len(sent[2].GreTxSeqs) != 1 || sent[2].GreTxSeqs[0].TxSeq != high.TxSeq {
		t.Fatalf("replayed active frontier = %+v, want TxSeq=%#x", sent[2].GreTxSeqs, high.TxSeq)
	}

	// Failback watermark after >2^31 active packets must NOT be rejected by
	// half-space lockout against the stale initial 5,000,000 seed.
	failback := base
	failback.TxSeq = high.TxSeq + (1 << 20)
	if err := m.ImportGreTxSeqs([]GreTxSeqWire{failback}); err != nil {
		t.Fatalf("failback ImportGreTxSeqs: %v", err)
	}
	if len(sent) != 5 || sent[4].Type != "import_gre_tx_seqs" || sent[4].GreTxSeqs[0].TxSeq != failback.TxSeq {
		t.Fatalf("failback watermark after >2^31 active traffic must advance, got %+v", sent)
	}

	// Close() must clean up Manager's entry in greTxSeqStates.
	_ = m.Close()
	greTxSeqStatesMu.Lock()
	_, stillPresent := greTxSeqStates[m]
	greTxSeqStatesMu.Unlock()
	if stillPresent {
		t.Fatal("Manager.Close() must clean up greTxSeqStates entry")
	}
}
