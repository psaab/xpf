package userspace

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestIdleLeaseImportChunksBelowControlCap20199 pins #20199:
//   - Production idleLeaseImportChunkBudget equals MaxControlRequestBytes/2.
//   - ImportPersistentNatLeaseBatch splits large batches whose combined JSON
//     request exceeds the chunk budget into multiple additive
//     import_idle_leases requests, each staying under the budget, with
//     ClearGenerationValidated=true preserved on every chunk and no duplicate
//     clear_persistent_nat_leases between chunks.
//   - ImportIdleLeases likewise splits large batches cleanly.
func TestIdleLeaseImportChunksBelowControlCap20199(t *testing.T) {
	if idleLeaseImportChunkBudget != MaxControlRequestBytes/2 {
		t.Fatalf("idleLeaseImportChunkBudget = %d, want MaxControlRequestBytes/2 (%d)",
			idleLeaseImportChunkBudget, MaxControlRequestBytes/2)
	}

	const testBudget = 2048
	prevBudget := idleLeaseImportChunkBudget
	idleLeaseImportChunkBudget = testBudget
	t.Cleanup(func() { idleLeaseImportChunkBudget = prevBudget })

	// Construct leases with multiple PermittedRemotes so the whole batch
	// comfortably exceeds testBudget while each lease fits well inside it.
	const totalLeases = 18
	leases := make([]IdleLeaseWire, totalLeases)
	for i := range leases {
		remotes := make([]PersistentNatRemote, 8)
		for j := range remotes {
			remotes[j] = PersistentNatRemote{
				IP:   fmt.Sprintf("198.51.100.%d", (i*8+j)%250+1),
				Port: uint16(10000 + i*10 + j),
			}
		}
		leases[i] = IdleLeaseWire{
			Pool:             "cgnat-pool-a",
			PoolKind:         1,
			Protocol:         17,
			SrcIP:            fmt.Sprintf("100.64.0.%d", i+1),
			SrcPort:          uint16(2000 + i),
			RoutingScope:     intPtr(0),
			EgressScope:      intPtr(0),
			TranslatedIP:     "203.0.113.10",
			TranslatedPort:   uint16(40000 + i),
			PermittedRemotes: remotes,
			RemainingNs:      30_000_000_000,
			TimeoutNs:        60_000_000_000,
		}
	}

	// Verify the unchunked request really exceeds testBudget.
	wholeBody, err := marshalControlRequest(&ControlRequest{
		Type:                     "import_idle_leases",
		SuppressStatus:           true,
		IdleLeases:               leases,
		ClearGenerationValidated: true,
	})
	if err != nil {
		t.Fatalf("marshal whole batch: %v", err)
	}
	if len(wholeBody) <= testBudget {
		t.Fatalf("test fixture whole request = %d bytes, want > %d", len(wholeBody), testBudget)
	}

	dir := t.TempDir()
	var sent []ControlRequest
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.cfg.StateFile = filepath.Join(dir, "state.json")
	m.lastStatus.ConfigSnapshotProtocolVersion = ProtocolVersion
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		body, mErr := marshalControlRequest(&req)
		if mErr != nil {
			return ControlResponse{}, mErr
		}
		if req.Type == "import_idle_leases" && len(body) > testBudget {
			return ControlResponse{}, fmt.Errorf("chunk request %d bytes exceeded budget %d", len(body), testBudget)
		}
		sent = append(sent, req)
		return ControlResponse{
			OK:     true,
			Status: &ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion},
		}, nil
	}

	batch := PersistentNatLeaseBatch{
		OriginID:   "0123456789abcdef0123456789abcdef",
		Generation: 5,
		Leases:     leases,
	}
	if err := m.ImportPersistentNatLeaseBatch(batch); err != nil {
		t.Fatalf("ImportPersistentNatLeaseBatch failed: %v", err)
	}

	var clearCount int
	var importChunks int
	var imported []IdleLeaseWire
	for _, req := range sent {
		switch req.Type {
		case "clear_persistent_nat_leases":
			clearCount++
			if importChunks > 0 {
				t.Fatalf("clear_persistent_nat_leases sent after chunk %d; later chunks must not clear earlier ones", importChunks)
			}
		case "import_idle_leases":
			importChunks++
			if !req.ClearGenerationValidated {
				t.Fatalf("chunk %d missing ClearGenerationValidated=true", importChunks)
			}
			imported = append(imported, req.IdleLeases...)
		}
	}
	if clearCount != 1 {
		t.Fatalf("clear_persistent_nat_leases count = %d, want 1", clearCount)
	}
	if importChunks < 2 {
		t.Fatalf("import_idle_leases chunks = %d, want >= 2", importChunks)
	}
	if len(imported) != totalLeases {
		t.Fatalf("reconstructed imported leases = %d, want %d", len(imported), totalLeases)
	}
	for i := range leases {
		if imported[i].SrcIP != leases[i].SrcIP || imported[i].TranslatedPort != leases[i].TranslatedPort {
			t.Fatalf("lease[%d] mismatch: got %+v, want %+v", i, imported[i], leases[i])
		}
	}

	// Local ImportIdleLeases also chunks cleanly with ClearGenerationValidated=false.
	sent = nil
	if err := m.ImportIdleLeases(leases); err != nil {
		t.Fatalf("ImportIdleLeases failed: %v", err)
	}
	importChunks = 0
	imported = nil
	for _, req := range sent {
		if req.Type != "import_idle_leases" {
			t.Fatalf("unexpected verb %q in ImportIdleLeases", req.Type)
		}
		if req.ClearGenerationValidated {
			t.Fatalf("ImportIdleLeases chunk unexpectedly set ClearGenerationValidated=true")
		}
		importChunks++
		imported = append(imported, req.IdleLeases...)
	}
	if importChunks < 2 || len(imported) != totalLeases {
		t.Fatalf("ImportIdleLeases chunks=%d imported=%d, want >=2 chunks and %d leases",
			importChunks, len(imported), totalLeases)
	}
}

func intPtr(v uint32) *uint32 { return &v }
