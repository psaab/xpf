package flowexport

import "testing"

func TestRejectedFlowStateBound17815(t *testing.T) {
	e, err := NewExporter(&ExportConfig{})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	defer e.Close()

	const testCap = 1024
	e.rejectedMax = testCap

	keyAt := func(i int) FlowKey {
		return FlowKey{
			SrcIP: "192.0.2.1", DstIP: "198.51.100.2",
			SrcPort: uint16(i + 1), DstPort: 443, Protocol: 6,
		}
	}
	first := keyAt(0)
	second := keyAt(1)
	for i := range testCap {
		e.MarkFlowRejectedAtOpen(keyAt(i))
	}
	if got := len(e.RejectedKeys()); got != testCap {
		t.Fatalf("rejected keys at cap = %d, want %d", got, testCap)
	}
	if !e.HasFlowState(first) {
		t.Fatal("first rejected key must have state before cap eviction")
	}

	// Re-seeing a decided key must not evict or alter the retained set at capacity.
	e.MarkFlowRejectedAtOpen(first)
	if got := len(e.RejectedKeys()); got != testCap || !e.HasFlowState(first) {
		t.Fatalf("duplicate at cap changed state: size=%d first=%t, want %d/true", got, e.HasFlowState(first), testCap)
	}
	if got := e.RejectedFlowEvictions(); got != 0 {
		t.Fatalf("duplicate at cap evicted %d entries, want 0", got)
	}

	// #19279: crossing the cap evicts only the oldest entry (FIFO), never a wholesale clear.
	newKey := keyAt(testCap)
	e.MarkFlowRejectedAtOpen(newKey)
	if got := len(e.RejectedKeys()); got != testCap {
		t.Fatalf("rejected keys after cap+1 = %d, want %d (oldest-first eviction)", got, testCap)
	}
	if e.HasFlowState(first) {
		t.Fatal("oldest rejected key must be evicted when the cap is reached")
	}
	if !e.HasFlowState(second) {
		t.Fatal("second-oldest rejected key must survive single-entry eviction")
	}
	if !e.HasFlowState(newKey) {
		t.Fatal("the key triggering eviction must remain remembered")
	}
	if got := e.RejectedFlowEvictions(); got != 1 {
		t.Fatalf("RejectedFlowEvictions = %d, want 1", got)
	}
}
