package cluster

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/l2announce"
)

// TestBurstSendErrorsAccessor confirms the exported cluster.BurstSendErrors
// forwarding accessor reflects the underlying l2announce atomic counter.
func TestBurstSendErrorsAccessor(t *testing.T) {
	if got, want := BurstSendErrors(), l2announce.BurstSendErrors(); got != want {
		t.Fatalf("BurstSendErrors() = %d, want %d", got, want)
	}
}

// TestFormatStatisticsSurfacesBurstSendErrors17327 verifies that
// `show chassis cluster statistics` (Manager.FormatStatistics) renders the
// GARP/NA burst send errors counter, leaves it unchanged on healthy bursts,
// and reflects increments under the l2announce burstSend failing seam (#17327).
func TestFormatStatisticsSurfacesBurstSendErrors17327(t *testing.T) {
	m := NewManager(0, 1)
	m.SetSyncStats(&SessionSync{})
	baseline := BurstSendErrors()

	before := m.FormatStatistics()
	wantBefore := fmt.Sprintf("GARP/NA burst send errors:  %d", baseline)
	if !strings.Contains(before, wantBefore) {
		t.Fatalf("FormatStatistics missing %q:\n%s", wantBefore, before)
	}
	ctrlIdx := strings.Index(before, "Control link statistics:")
	advIdx := strings.Index(before, "Failover advertisement statistics:")
	syncIdx := strings.Index(before, "Services Synchronized:")
	if ctrlIdx < 0 || advIdx < 0 || syncIdx < 0 || !(ctrlIdx < advIdx && advIdx < syncIdx) {
		t.Fatalf("expected Failover advertisement statistics between Control link statistics and Services Synchronized (indices ctrl=%d adv=%d sync=%d):\n%s",
			ctrlIdx, advIdx, syncIdx, before)
	}

	// Healthy burst: counter and rendered statistics must stay unchanged.
	_, _ = l2announce.ExerciseBurstFollowupsForTesting(false, 3, 1<<30)
	healthy := m.FormatStatistics()
	if !strings.Contains(healthy, wantBefore) {
		t.Fatalf("FormatStatistics drifted on healthy burst, want %q:\n%s", wantBefore, healthy)
	}

	// Failing burst: count=4 -> 6 follow-up frames, 1 succeeds, 5 fail.
	_, delta := l2announce.ExerciseBurstFollowupsForTesting(false, 4, 1)
	if delta != 5 {
		t.Fatalf("burstSendErrors delta = %d, want 5", delta)
	}
	after := m.FormatStatistics()
	wantAfter := fmt.Sprintf("GARP/NA burst send errors:  %d", baseline+5)
	if !strings.Contains(after, wantAfter) {
		t.Fatalf("FormatStatistics missing incremented %q:\n%s", wantAfter, after)
	}
}

// ExerciseGARPBurstFollowupsInTest drives the l2announce burstSend seam from
// package cluster_test so metrics tests can verify Prometheus increments
// end-to-end against real burst follow-up failures.
func ExerciseGARPBurstFollowupsInTest(t *testing.T, ipv6 bool, count, succeedFirst int) {
	t.Helper()
	_, _ = l2announce.ExerciseBurstFollowupsForTesting(ipv6, count, succeedFirst)
}
