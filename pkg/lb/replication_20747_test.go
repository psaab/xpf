package lb

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func makeOversizedAgentSnapshot20747(vipCount, backendsPerVIP int) AgentSyncSnapshot {
	backends := make(map[string][]ReplicatedBackendSpec, vipCount)
	for v := 0; v < vipCount; v++ {
		vipName := fmt.Sprintf("vip-%02d", v)
		bes := make([]ReplicatedBackendSpec, backendsPerVIP)
		for i := 0; i < backendsPerVIP; i++ {
			bes[i] = ReplicatedBackendSpec{
				Address: fmt.Sprintf("10.%d.%d.%d", v, i/250, (i%250)+1),
				Weight:  100,
			}
		}
		backends[vipName] = bes
	}
	return AgentSyncSnapshot{
		Version: agentSyncWireVersion,
		Seq:     42,
		Agents: []ReplicatedAgentEntry{{
			Name:        "hc-large",
			TTLSeconds:  60,
			RemainingMS: 55000,
			Backends:    backends,
		}},
	}
}

func TestMarshalAndAssemble16VIPsMaxBackends20747(t *testing.T) {
	t.Parallel()

	const maxFrameBytes = 512*1024 - 16
	snap := makeOversizedAgentSnapshot20747(16, MaxBackendsPerVIP)

	// Confirm the raw single-frame JSON genuinely exceeds the 512 KiB HA frame cap.
	unframed, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal unframed: %v", err)
	}
	if len(unframed) <= maxFrameBytes {
		t.Fatalf("test fixture must exceed %d bytes, got %d", maxFrameBytes, len(unframed))
	}

	frames, err := MarshalAgentSyncFrames(snap, maxFrameBytes)
	if err != nil {
		t.Fatalf("MarshalAgentSyncFrames: %v", err)
	}
	if len(frames) < 2 {
		t.Fatalf("expected >= 2 multipart frames, got %d", len(frames))
	}
	for i, f := range frames {
		if len(f) > maxFrameBytes {
			t.Fatalf("frame[%d] length %d exceeds cap %d", i, len(f), maxFrameBytes)
		}
	}

	assembler := NewAgentSyncAssembler()
	t0 := time.Unix(1700000000, 0).UTC()
	var assembled AgentSyncSnapshot
	var recvAt time.Time
	var complete bool
	for i, f := range frames {
		var part AgentSyncSnapshot
		if err := json.Unmarshal(f, &part); err != nil {
			t.Fatalf("unmarshal frame[%d]: %v", i, err)
		}
		if part.Version != agentSyncMultipartWireVersion || part.PartIndex != i || part.PartTotal != len(frames) || part.PartID == 0 {
			t.Fatalf("frame[%d] metadata = ver=%d id=%d idx=%d total=%d, want ver=%d non-zero id, %d/%d",
				i, part.Version, part.PartID, part.PartIndex, part.PartTotal, agentSyncMultipartWireVersion, i, len(frames))
		}
		// Pre-#20747 peers only run ValidatePeerAgentState (which requires Version=1
		// and rejects Version=2), ensuring partial frames never wipe existing overlays.
		if err := ValidatePeerAgentState(part); err == nil {
			t.Fatalf("frame[%d] was accepted by single-frame ValidatePeerAgentState", i)
		}
		assembled, recvAt, complete, err = assembler.Add(part, t0.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("assembler.Add(part %d): %v", i, err)
		}
		if i < len(frames)-1 && complete {
			t.Fatalf("assembler completed prematurely at part %d/%d", i, len(frames))
		}
	}
	if !complete {
		t.Fatal("assembler did not complete after final part")
	}
	if !recvAt.Equal(t0) {
		t.Fatalf("reassembled receivedAt = %v, want part-0 arrival %v", recvAt, t0)
	}
	if len(assembled.Agents) != 1 || assembled.Agents[0].Name != "hc-large" {
		t.Fatalf("assembled agents = %+v, want single agent hc-large", assembled.Agents)
	}
	if len(assembled.Agents[0].Backends) != 16 {
		t.Fatalf("assembled VIP count = %d, want 16", len(assembled.Agents[0].Backends))
	}
	for v := 0; v < 16; v++ {
		vipName := fmt.Sprintf("vip-%02d", v)
		if got := len(assembled.Agents[0].Backends[vipName]); got != MaxBackendsPerVIP {
			t.Fatalf("vip %s backend count = %d, want %d", vipName, got, MaxBackendsPerVIP)
		}
	}
}

func TestMarshalSmallSetSingleFrameAndAssemblerValidation20747(t *testing.T) {
	t.Parallel()

	const maxFrameBytes = 512*1024 - 16
	small := AgentSyncSnapshot{
		Version: agentSyncWireVersion,
		Seq:     3,
		Agents: []ReplicatedAgentEntry{{
			Name:        "hc-small",
			TTLSeconds:  30,
			RemainingMS: 25000,
			Backends: map[string][]ReplicatedBackendSpec{
				"web": {{Address: "10.0.0.1", Weight: 100}},
			},
		}},
	}
	frames, err := MarshalAgentSyncFrames(small, maxFrameBytes)
	if err != nil {
		t.Fatalf("MarshalAgentSyncFrames(small): %v", err)
	}
	if len(frames) != 1 {
		t.Fatalf("small snapshot produced %d frames, want 1", len(frames))
	}
	var decoded AgentSyncSnapshot
	if err := json.Unmarshal(frames[0], &decoded); err != nil {
		t.Fatalf("unmarshal small frame: %v", err)
	}
	if decoded.PartID != 0 || decoded.PartIndex != 0 || decoded.PartTotal != 0 {
		t.Fatalf("small single-frame snapshot must omit multipart fields, got %+v", decoded)
	}

	// Reject unreassembled multipart snapshots in ValidatePeerAgentState, and
	// reject Version=1 multipart frames in ValidatePeerAgentStatePart (rolling-upgrade guard).
	partV2 := AgentSyncSnapshot{Version: agentSyncMultipartWireVersion, Seq: 4, PartID: 1, PartIndex: 0, PartTotal: 2}
	if err := ValidatePeerAgentState(partV2); err == nil {
		t.Fatal("ValidatePeerAgentState accepted unreassembled multipart fragment")
	}
	partV1 := AgentSyncSnapshot{Version: agentSyncWireVersion, Seq: 4, PartID: 1, PartIndex: 0, PartTotal: 2}
	if err := ValidatePeerAgentStatePart(partV1); err == nil {
		t.Fatal("ValidatePeerAgentStatePart accepted Version=1 multipart fragment")
	}

	// Assembler rejects malformed/out-of-order parts and aggregate backend overflow.
	asm := NewAgentSyncAssembler()
	now := time.Now()
	if _, _, _, err := asm.Add(AgentSyncSnapshot{Version: 2, Seq: 1, PartID: 0, PartIndex: 0, PartTotal: 2}, now); err == nil {
		t.Fatal("accepted multipart frame with zero PartID")
	}
	if _, _, _, err := asm.Add(AgentSyncSnapshot{Version: 2, Seq: 1, PartID: 9, PartIndex: 0, PartTotal: 1}, now); err == nil {
		t.Fatal("accepted multipart frame with PartTotal=1")
	}
	if _, _, _, err := asm.Add(AgentSyncSnapshot{Version: 2, Seq: 1, PartID: 9, PartIndex: 1, PartTotal: 2}, now); err == nil {
		t.Fatal("accepted orphaned part 1 without part 0")
	}

	// Malformed part carrying active PartID must clear active assembly immediately.
	if _, _, _, err := asm.Add(AgentSyncSnapshot{Version: 2, Seq: 2, PartID: 55, PartIndex: 0, PartTotal: 2}, now); err != nil {
		t.Fatalf("seed part 0: %v", err)
	}
	if !asm.HasPending() {
		t.Fatal("expected pending assembly after part 0")
	}
	if _, _, _, err := asm.Add(AgentSyncSnapshot{Version: 2, Seq: 2, PartID: 55, PartIndex: 1, PartTotal: 2,
		Agents: []ReplicatedAgentEntry{{Name: "bad name!", TTLSeconds: 30, RemainingMS: 1000}}}, now); err == nil {
		t.Fatal("accepted malformed part 1")
	}
	if asm.HasPending() {
		t.Fatal("malformed part for active PartID did not clear pending assembly")
	}

	// Assembly age cap (> maxAgentSyncAssemblyAge) discards stale partial assembly.
	if _, _, _, err := asm.Add(AgentSyncSnapshot{Version: 2, Seq: 3, PartID: 56, PartIndex: 0, PartTotal: 2}, now); err != nil {
		t.Fatalf("seed part 0 for expiry: %v", err)
	}
	if _, _, _, err := asm.Add(AgentSyncSnapshot{Version: 2, Seq: 3, PartID: 56, PartIndex: 1, PartTotal: 2}, now.Add(maxAgentSyncAssemblyAge+time.Second)); err == nil {
		t.Fatal("accepted expired multipart assembly past maxAgentSyncAssemblyAge")
	}
	if asm.HasPending() {
		t.Fatal("expired assembly was not cleared")
	}

	// Aggregate > MaxBackendsPerVIP across two parts must fail cleanly.
	half := make([]ReplicatedBackendSpec, 600)
	for i := range half {
		half[i] = ReplicatedBackendSpec{Address: fmt.Sprintf("10.0.%d.%d", i/250, (i%250)+1), Weight: 100}
	}
	p0 := AgentSyncSnapshot{
		Version: 2, Seq: 5, PartID: 77, PartIndex: 0, PartTotal: 2,
		Agents: []ReplicatedAgentEntry{{
			Name: "hc-1", TTLSeconds: 30, RemainingMS: 20000,
			Backends: map[string][]ReplicatedBackendSpec{"web": half},
		}},
	}
	p1 := AgentSyncSnapshot{
		Version: 2, Seq: 5, PartID: 77, PartIndex: 1, PartTotal: 2,
		Agents: []ReplicatedAgentEntry{{
			Name: "hc-1", TTLSeconds: 30, RemainingMS: 20000,
			Backends: map[string][]ReplicatedBackendSpec{"web": half},
		}},
	}
	if _, _, complete, err := asm.Add(p0, now); err != nil || complete {
		t.Fatalf("p0 Add: complete=%v err=%v", complete, err)
	}
	if _, _, _, err := asm.Add(p1, now); err == nil {
		t.Fatal("assembler accepted aggregate 1200 backends (> MaxBackendsPerVIP=1024) across parts")
	}
}

func TestMarshalAgentSyncFramesEscapedNamesAndEmptySliceMap20747(t *testing.T) {
	t.Parallel()

	// VIP name containing JSON-escaped characters (<>&") plus a second agent whose
	// Backends map has only empty slices must split safely within maxFrameBytes
	// without dropping the empty-slice agent.
	escapedVIP := `vip-<>&"-"<>&"-` + fmt.Sprintf("%040d", 1)
	bes := make([]ReplicatedBackendSpec, 40)
	for i := range bes {
		bes[i] = ReplicatedBackendSpec{Address: fmt.Sprintf("10.5.0.%d", i+1), Weight: 100}
	}
	snap := AgentSyncSnapshot{
		Version: agentSyncWireVersion,
		Seq:     11,
		Agents: []ReplicatedAgentEntry{
			{
				Name:        "hc-escaped",
				TTLSeconds:  60,
				RemainingMS: 50000,
				Backends:    map[string][]ReplicatedBackendSpec{escapedVIP: bes},
			},
			{
				Name:        "hc-empty-map",
				TTLSeconds:  60,
				RemainingMS: 50000,
				Backends:    map[string][]ReplicatedBackendSpec{"empty-vip": {}},
			},
		},
	}

	const tightCap = 1024
	frames, err := MarshalAgentSyncFrames(snap, tightCap)
	if err != nil {
		t.Fatalf("MarshalAgentSyncFrames(tightCap): %v", err)
	}
	if len(frames) < 2 {
		t.Fatalf("expected >= 2 frames under tight cap, got %d", len(frames))
	}
	asm := NewAgentSyncAssembler()
	now := time.Now()
	var assembled AgentSyncSnapshot
	var complete bool
	for i, f := range frames {
		if len(f) > tightCap {
			t.Fatalf("frame[%d] length %d exceeds tight cap %d", i, len(f), tightCap)
		}
		var part AgentSyncSnapshot
		if err := json.Unmarshal(f, &part); err != nil {
			t.Fatalf("unmarshal frame[%d]: %v", i, err)
		}
		assembled, _, complete, err = asm.Add(part, now)
		if err != nil {
			t.Fatalf("Add frame[%d]: %v", i, err)
		}
	}
	if !complete {
		t.Fatal("escaped/empty-map snapshot did not complete reassembly")
	}
	if len(assembled.Agents) != 2 || assembled.Agents[1].Name != "hc-empty-map" {
		t.Fatalf("empty-slice-map agent was dropped or corrupted: %+v", assembled.Agents)
	}
	if got := len(assembled.Agents[0].Backends[escapedVIP]); got != len(bes) {
		t.Fatalf("escaped VIP backend count = %d, want %d", got, len(bes))
	}
}
