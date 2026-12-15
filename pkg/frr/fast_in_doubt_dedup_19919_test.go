package frr

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// TestFastInDoubtDeduplicatesRepeatedFailures19919 pins #19919:
// repeated failed FastInstallStatics batches must keep fastInDoubt bounded to
// one deterministic entry per distinct canonical route identity (or normalized
// unparseable line) instead of growing linearly with failure count, while
// preserving fail-closed clearing semantics for v4, v6, unrelated drift, and
// unparseable evidence.
func TestFastInDoubtDeduplicatesRepeatedFailures19919(t *testing.T) {
	var currentDiff []byte
	fx := &fastFake19050{
		fakeExecutor: &fakeExecutor{},
		installErr:   errors.New("vtysh transient failure"),
		testOut:      func() []byte { return currentDiff },
	}
	m := newFastTestManager19050(t, fx)
	m.DisableDegradedRetry()

	v4Line := "ip route 10.10.0.0/16 192.0.2.1"
	v6Line := "ipv6 route 2001:0db8:0001::/48 2001:0db8::0001"
	v6AltSpelling := "ipv6 route   2001:db8:1::/48   2001:db8::1   10"

	for i := 0; i < 10; i++ {
		want := []string{v4Line, v6Line}
		if i%2 == 1 {
			want = []string{v6AltSpelling, v4Line}
		}
		outcome, _ := m.FastInstallStatics(want, nil)
		if outcome != FastInDoubt {
			t.Fatalf("attempt %d outcome = %v, want FastInDoubt", i, outcome)
		}
	}

	m.reloadMu.Lock()
	if m.fastInDoubt == nil {
		m.reloadMu.Unlock()
		t.Fatal("fastInDoubt must be non-nil after failed installs")
	}
	gotLines := append([]string(nil), m.fastInDoubt.lines...)
	gotByIDLen := len(m.fastInDoubt.byID)
	m.reloadMu.Unlock()

	wantLines := []string{
		"ipv6 route 2001:0db8:0001::/48 2001:0db8::0001",
		"ip route 10.10.0.0/16 192.0.2.1",
	}
	if !reflect.DeepEqual(gotLines, wantLines) {
		t.Fatalf("fastInDoubt.lines = %v (len=%d), want deduplicated %v", gotLines, len(gotLines), wantLines)
	}
	if gotByIDLen != 2 {
		t.Fatalf("len(fastInDoubt.byID) = %d, want 2", gotByIDLen)
	}

	// Barrier succeeds, but diff naming ONLY the v4 route must prevent clearing.
	currentDiff = []byte("Lines To Delete\n===============\nno ip route 10.10.0.0/16 192.0.2.1\n")
	m.reloadMu.Lock()
	stop, _ := m.resolveFastInDoubtLocked(context.Background())
	stillInDoubt := m.fastInDoubt != nil
	m.reloadMu.Unlock()
	if stop || !stillInDoubt {
		t.Fatalf("diff naming v4 route must prevent clearing: stop=%v inDoubt=%v", stop, stillInDoubt)
	}

	// Diff naming ONLY the canonicalized v6 route must also prevent clearing.
	currentDiff = []byte("Lines To Add\n============\nno ipv6 route 2001:db8:1::/48 2001:db8::1\n")
	m.reloadMu.Lock()
	stop, _ = m.resolveFastInDoubtLocked(context.Background())
	stillInDoubt = m.fastInDoubt != nil
	m.reloadMu.Unlock()
	if stop || !stillInDoubt {
		t.Fatalf("diff naming v6 route must prevent clearing: stop=%v inDoubt=%v", stop, stillInDoubt)
	}

	// Unrelated non-static drift (e.g. QNH metric overlay) MUST allow clearing.
	currentDiff = []byte("Lines To Delete\n===============\nroute-map QNH permit 10\n no set metric 100\n")
	m.reloadMu.Lock()
	stop, _ = m.resolveFastInDoubtLocked(context.Background())
	stillInDoubt = m.fastInDoubt != nil
	m.reloadMu.Unlock()
	if !stop || stillInDoubt {
		t.Fatalf("unrelated non-static drift must clear fastInDoubt: stop=%v inDoubt=%v", stop, stillInDoubt)
	}

	// Unparseable line repeated must deduplicate in storage while remaining fail-closed.
	m.reloadMu.Lock()
	for i := 0; i < 5; i++ {
		m.markFastInDoubtLocked([]string{"ip route   not-a-prefix   192.0.2.1"})
	}
	unparsedLines := append([]string(nil), m.fastInDoubt.lines...)
	currentDiff = []byte("Lines To Delete\n===============\nno ip route 198.51.100.0/24 192.0.2.9\n")
	stop, _ = m.resolveFastInDoubtLocked(context.Background())
	stillInDoubt = m.fastInDoubt != nil
	m.reloadMu.Unlock()
	if len(unparsedLines) != 1 {
		t.Fatalf("unparseable line should deduplicate to 1 entry, got %v", unparsedLines)
	}
	if stop || !stillInDoubt {
		t.Fatalf("unparseable evidence must fail closed on any static route in diff: stop=%v inDoubt=%v", stop, stillInDoubt)
	}
}
