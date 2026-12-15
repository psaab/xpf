package routing

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type revalidatingEVPNSource19881 struct {
	mu           sync.Mutex
	allLive      map[[6]byte]bool
	revalErr     error
	revalCalls   int
	revalBatches [][][6]byte
}

func (s *revalidatingEVPNSource19881) ExportLocalBridgeMACs(
	_ context.Context,
	bdFilter string,
	limit uint32,
) ([]EVPNLocalMAC, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := make([][6]byte, 0, len(s.allLive))
	for m := range s.allLive {
		list = append(list, m)
	}
	sortMACSlice19809(list)
	truncated := false
	capN := int(limit)
	if capN <= 0 {
		capN = EVPNMaxLocalExportMACs
	}
	if len(list) > capN {
		list = list[:capN]
		truncated = true
	}
	out := make([]EVPNLocalMAC, len(list))
	for i, m := range list {
		out[i] = EVPNLocalMAC{
			BridgeDomain: bdFilter,
			VNI:          10100,
			MAC:          formatMAC19809(m),
		}
	}
	return out, truncated, nil
}

func (s *revalidatingEVPNSource19881) RevalidateLocalBridgeMACs(
	_ context.Context,
	_ string,
	_ uint32,
	_ uint64,
	candidates [][6]byte,
) (map[[6]byte]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revalCalls++
	s.revalBatches = append(s.revalBatches, append([][6]byte(nil), candidates...))
	if s.revalErr != nil {
		return nil, s.revalErr
	}
	live := make(map[[6]byte]bool)
	for _, c := range candidates {
		if s.allLive[c] {
			live[c] = true
		}
	}
	return live, nil
}

func makeSortedUnicastMAC19881(idx int) [6]byte {
	return [6]byte{0x02, 0x00, 0x00, byte(idx >> 16), byte(idx >> 8), byte(idx)}
}

// #19881: Under sustained truncation (>4096 live MACs), bounded revalidation of
// omitted prior records must retire aged MACs without withdrawing an omitted
// live MAC (#4097), and an interrupted revalidation must withdraw neither.
func TestEVPNSustainedTruncationRetiresAgedWithoutDroppingOmittedLive19881(t *testing.T) {
	cfg := testEVPNExportConfig19809(10100, 0)

	// Two high-sorting MACs that fall past the 4096 prefix once 4097 MACs exist.
	macOmittedLive := [6]byte{0x02, 0xff, 0x00, 0x00, 0x00, 0x01}
	macOmittedAged := [6]byte{0x02, 0xff, 0x00, 0x00, 0x00, 0x02}

	src := &revalidatingEVPNSource19881{
		allLive: map[[6]byte]bool{
			macOmittedLive: true,
			macOmittedAged: true,
		},
	}
	backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
		10100: {VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "bdl10100", DedicatedPort: true},
	})

	var notifyMu sync.Mutex
	var lastNotified map[uint32]map[string]bool
	exp := NewEVPNLocalMACExporter(src, backend, time.Hour, func(int) bool { return true }, func(byVNI map[uint32]map[string]bool) {
		notifyMu.Lock()
		lastNotified = byVNI
		notifyMu.Unlock()
	})
	// Force batch size = 1 to verify bounded round-robin revalidation across multiple passes.
	exp.revalidateBatch = 1
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(cfg)
	exp.mu.Unlock()

	// 1. Initial untruncated pass exports both macOmittedLive and macOmittedAged.
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("seed ExportOnce: %v", err)
	}
	if _, ok := backend.fdb[102][macOmittedLive]; !ok {
		t.Fatalf("expected macOmittedLive seeded in FDB")
	}
	if _, ok := backend.fdb[102][macOmittedAged]; !ok {
		t.Fatalf("expected macOmittedAged seeded in FDB")
	}

	// 2. Grow domain to 4097 live MACs (4096 lower-sorting MACs + macOmittedLive)
	//    and age out macOmittedAged so every poll is truncated at 4096.
	src.mu.Lock()
	delete(src.allLive, macOmittedAged)
	for i := 1; i <= EVPNMaxLocalExportMACs; i++ {
		src.allLive[makeSortedUnicastMAC19881(i)] = true
	}
	// Inject interrupted revalidation first!
	src.revalErr = errors.New("interrupted control-socket read")
	src.mu.Unlock()

	if err := exp.ExportOnce(context.Background()); err == nil {
		t.Fatalf("expected interrupted revalidation to return error")
	}
	// Interrupted pass MUST withdraw NEITHER macOmittedLive NOR macOmittedAged.
	if _, ok := backend.fdb[102][macOmittedLive]; !ok {
		t.Fatalf("interrupted truncated pass withdrew omitted live MAC")
	}
	if _, ok := backend.fdb[102][macOmittedAged]; !ok {
		t.Fatalf("interrupted truncated pass withdrew omitted aged MAC before healthy observation")
	}

	// 3. Clear revalidation error and run two bounded passes (batch size 1 covers
	//    both omitted MACs across 2 passes while domain remains truncated at 4097 live MACs).
	src.mu.Lock()
	src.revalErr = nil
	src.mu.Unlock()

	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("truncated revalidation pass 1: %v", err)
	}
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("truncated revalidation pass 2: %v", err)
	}

	// macOmittedAged MUST be retired from FDB and loop-suppression set;
	// macOmittedLive (#4097) MUST remain retained!
	if _, ok := backend.fdb[102][macOmittedAged]; ok {
		t.Fatalf("aged omitted MAC was NOT retired under sustained truncation")
	}
	if _, ok := backend.fdb[102][macOmittedLive]; !ok {
		t.Fatalf("live omitted MAC (#4097) was erroneously withdrawn under sustained truncation")
	}
	if got := len(exp.ExportedSnapshot()[10100]); got != EVPNMaxLocalExportMACs+1 {
		t.Fatalf("retained exported count = %d, want %d (4096 prefix + 1 omitted live)", got, EVPNMaxLocalExportMACs+1)
	}
	notifyMu.Lock()
	agedSuppressed := lastNotified[10100][formatMAC19809(macOmittedAged)]
	liveSuppressed := lastNotified[10100][formatMAC19809(macOmittedLive)]
	notifyMu.Unlock()
	if agedSuppressed {
		t.Fatalf("aged omitted MAC lingered in loop-suppression set after retirement")
	}
	if !liveSuppressed {
		t.Fatalf("live omitted MAC missing from loop-suppression set")
	}
}
