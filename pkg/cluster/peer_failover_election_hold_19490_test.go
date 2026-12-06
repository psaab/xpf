package cluster

import (
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/config"
)

func setupTakeoverReady16016TransferFixture19490(t *testing.T, rgIDs []int) (*Manager, *authorityClock16016, *config.ClusterConfig) {
	t.Helper()
	m, clock, _ := setupAuthorityManager16016(t)
	groups := make([]*config.RedundancyGroup, 0, len(rgIDs))
	hbGroups := make([]HeartbeatGroup, 0, len(rgIDs))
	for _, rgID := range rgIDs {
		groups = append(groups, makeRG(rgID, false, map[int]int{0: 100, 1: 200}))
		hbGroups = append(hbGroups, HeartbeatGroup{
			GroupID: uint8(rgID), Priority: 200, Weight: 255, State: uint8(StatePrimary),
		})
	}
	cfg := makeConfig(groups...)
	cfg.ControlInterface = "em0"
	m.UpdateConfig(cfg)
	drainClusterEvents6527(m)
	m.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1, Groups: hbGroups})
	m.mu.Lock()
	for _, rgID := range rgIDs {
		m.groups[rgID].Ready = true
		m.groups[rgID].ReadySince = time.Now().Add(-m.takeoverHoldTime - time.Second)
		m.groups[rgID].ReadinessReasons = nil
	}
	m.mu.Unlock()
	drainClusterEvents6527(m)
	return m, clock, cfg
}

func assertClassifiesAsElectionHold19490(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected election hold error, got nil")
	}
	if got := clusterfailover.ClassifyRefusal("FailedPrecondition", err.Error()); got != clusterfailover.RefusalElectionHold {
		t.Fatalf("ClassifyRefusal(FailedPrecondition, %q) = %v, want RefusalElectionHold (%v)",
			err.Error(), got, clusterfailover.RefusalElectionHold)
	}
}

func assertNoReservationOrStateMutation19490(t *testing.T, m *Manager, rgIDs []int, wantEpochs map[int]uint64) {
	t.Helper()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, rgID := range rgIDs {
		if owner := m.failoverInProgress[rgID]; owner != 0 {
			t.Errorf("RG%d failoverInProgress leaked (%d)", rgID, owner)
		}
		if wantEpochs != nil {
			if got := m.operatorEpoch[rgID]; got != wantEpochs[rgID] {
				t.Errorf("RG%d operatorEpoch mutated from %d to %d on refused admission", rgID, wantEpochs[rgID], got)
			}
		}
		rg := m.groups[rgID]
		if rg == nil {
			t.Errorf("RG%d missing from m.groups", rgID)
		} else if rg.State != StateSecondary {
			t.Errorf("RG%d state = %v, want %v", rgID, rg.State, StateSecondary)
		}
		if _, ok := m.transferOverrides[rgID]; ok {
			t.Errorf("RG%d unexpectedly installed transferOverride", rgID)
		}
	}
}

func snapshotOperatorEpochs19490(m *Manager, rgIDs []int) map[int]uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[int]uint64, len(rgIDs))
	for _, rgID := range rgIDs {
		out[rgID] = m.operatorEpoch[rgID]
	}
	return out
}

// #19490: RequestPeerFailover and RequestPeerFailoverBatch must refuse at
// reservation under any kernel-upgrade hold without calling transferReadinessFn,
// transferPreActivateFn, or peerFailoverFn, classify end-to-end as
// RefusalElectionHold, and proceed once cleared.
func TestRequestPeerFailoverRefusesKernelUpgradeHold19490(t *testing.T) {
	reasons := []struct {
		name   string
		reason string
	}{
		{"candidate", KernelUpgradeHoldCandidate},
		{"unreadable-journal", KernelUpgradeHoldUnreadableJournal},
		{"empty-reason", ""},
	}
	modes := []struct {
		name    string
		rgIDs   []int
		request func(*Manager, []int) error
	}{
		{"single", []int{1}, func(m *Manager, ids []int) error { return m.RequestPeerFailover(ids[0]) }},
		{"batch", []int{1, 2}, func(m *Manager, ids []int) error { return m.RequestPeerFailoverBatch(ids) }},
	}

	for _, r := range reasons {
		for _, mode := range modes {
			t.Run(r.name+"/"+mode.name, func(t *testing.T) {
				m := newTransferFixture18559(t, mode.rgIDs)
				tr := &preActivateTrace18559{}
				wireTrace18559(m, tr, nil, nil)
				transferReadyCalls := 0
				m.SetTransferReadinessFunc(func(int) (bool, []string) {
					transferReadyCalls++
					return true, nil
				})

				m.SetKernelUpgradeHold(r.reason)
				epochsBefore := snapshotOperatorEpochs19490(m, mode.rgIDs)

				err := mode.request(m, mode.rgIDs)
				if err == nil {
					t.Fatalf("expected hold refusal for kernelUpgradeHold (%q), got nil", r.reason)
				}
				if !strings.Contains(err.Error(), "kernel-upgrade election hold active") ||
					!strings.Contains(err.Error(), "cannot take over redundancy group") {
					t.Fatalf("unexpected error = %q, want kernel-upgrade hold refusal", err)
				}
				if r.reason != "" && !strings.Contains(err.Error(), r.reason) {
					t.Fatalf("error %q missing hold reason %q", err, r.reason)
				}
				assertClassifiesAsElectionHold19490(t, err)
				if got := tr.get(); len(got) != 0 {
					t.Fatalf("hooks invoked despite kernel-upgrade hold: %v", got)
				}
				if transferReadyCalls != 0 {
					t.Fatalf("transferReadinessFn invoked %d times despite reservation hold refusal", transferReadyCalls)
				}
				if !m.KernelUpgradeHeld() {
					t.Fatal("RequestPeerFailover cleared kernelUpgradeHold")
				}
				assertNoReservationOrStateMutation19490(t, m, mode.rgIDs, epochsBefore)

				// Positive control: clearing the hold lets the transfer succeed.
				m.ClearKernelUpgradeHold()
				if err := mode.request(m, mode.rgIDs); err != nil {
					t.Fatalf("request after ClearKernelUpgradeHold failed: %v", err)
				}
				for _, rgID := range mode.rgIDs {
					if !m.IsLocalPrimary(rgID) {
						t.Errorf("RG%d not primary after control transfer", rgID)
					}
				}
			})
		}
	}
}

// #19490: RequestPeerFailover and RequestPeerFailoverBatch must refuse at
// reservation when the #16016 election hold (unkeyed-authority grace expiry OR
// post-keying recovery hold) is active, without invoking transferPreActivateFn
// or peerFailoverFn, classify end-to-end as RefusalElectionHold, and proceed
// once an authenticated peer heartbeat releases the recovery hold.
func TestRequestPeerFailoverRefuses16016ElectionHold19490(t *testing.T) {
	modes := []struct {
		name    string
		rgIDs   []int
		request func(*Manager, []int) error
	}{
		{"single", []int{1}, func(m *Manager, ids []int) error { return m.RequestPeerFailover(ids[0]) }},
		{"batch", []int{1, 2}, func(m *Manager, ids []int) error { return m.RequestPeerFailoverBatch(ids) }},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			m, clock, cfg := setupTakeoverReady16016TransferFixture19490(t, mode.rgIDs)
			tr := &preActivateTrace18559{}
			wireTrace18559(m, tr, nil, nil)
			transferReadyCalls := 0
			m.SetTransferReadinessFunc(func(int) (bool, []string) {
				transferReadyCalls++
				return true, nil
			})

			// 1. Unkeyed-authority grace expired.
			clock.advance(unkeyedAuthorityGrace)
			if !m.ElectionHoldActive() || !m.UnkeyedAuthorityExpired() {
				t.Fatal("setup: expected #16016 unkeyed-authority grace to be expired")
			}
			epochsBefore := snapshotOperatorEpochs19490(m, mode.rgIDs)

			err := mode.request(m, mode.rgIDs)
			if err == nil {
				t.Fatal("expected refusal under expired #16016 unkeyed-authority hold, got nil")
			}
			if !strings.Contains(err.Error(), "election hold active") ||
				!strings.Contains(err.Error(), unkeyedAuthorityExpiredReason) {
				t.Fatalf("unexpected expired-hold error = %q", err)
			}
			assertClassifiesAsElectionHold19490(t, err)
			if got := tr.get(); len(got) != 0 {
				t.Fatalf("hooks invoked under expired #16016 hold: %v", got)
			}
			if transferReadyCalls != 0 {
				t.Fatalf("transferReadinessFn invoked %d times under expired #16016 hold", transferReadyCalls)
			}
			assertNoReservationOrStateMutation19490(t, m, mode.rgIDs, epochsBefore)

			// 2. Keying an expired cluster transitions to the #16016 recovery hold.
			key := []byte("recovery-key-19490")
			keyedCfg := *cfg
			keyedCfg.ControlLinkAuthKey = config.NewSecret(string(key))
			m.UpdateConfig(&keyedCfg)
			if !m.RecoveryHoldActive() || !m.ElectionHoldActive() {
				t.Fatal("setup: keying expired cluster did not arm #16016 recovery hold")
			}
			epochsBefore = snapshotOperatorEpochs19490(m, mode.rgIDs)

			err = mode.request(m, mode.rgIDs)
			if err == nil {
				t.Fatal("expected refusal under #16016 recovery hold, got nil")
			}
			if !strings.Contains(err.Error(), "election hold active") ||
				!strings.Contains(err.Error(), "unkeyed-authority recovery hold") {
				t.Fatalf("unexpected recovery-hold error = %q", err)
			}
			assertClassifiesAsElectionHold19490(t, err)
			if got := tr.get(); len(got) != 0 {
				t.Fatalf("hooks invoked under #16016 recovery hold: %v", got)
			}
			if transferReadyCalls != 0 {
				t.Fatalf("transferReadinessFn invoked %d times under #16016 recovery hold", transferReadyCalls)
			}
			assertNoReservationOrStateMutation19490(t, m, mode.rgIDs, epochsBefore)

			// 3. Positive control: fresh authenticated peer heartbeat clears the
			// recovery hold and lets the transfer succeed.
			r := newHeartbeatReceiver(m, nil, DefaultHeartbeatThreshold, DefaultHeartbeatInterval, nil)
			hbGroups := make([]HeartbeatGroup, 0, len(mode.rgIDs))
			for _, rgID := range mode.rgIDs {
				hbGroups = append(hbGroups, HeartbeatGroup{
					GroupID: uint8(rgID), Priority: 200, Weight: 255, State: uint8(StatePrimary),
				})
			}
			pkt := &HeartbeatPacket{NodeID: 1, ClusterID: 1, Groups: hbGroups}
			frame := MarshalHeartbeatAuth(pkt, key, 19490, 1)
			decoded, err := UnmarshalHeartbeat(frame)
			if err != nil {
				t.Fatalf("UnmarshalHeartbeat: %v", err)
			}
			if !r.admitFrame(frame, decoded) {
				t.Fatal("authenticated peer heartbeat was rejected")
			}
			if m.ElectionHoldActive() || m.RecoveryHoldActive() {
				t.Fatal("authenticated peer heartbeat did not clear #16016 recovery hold")
			}
			if err := mode.request(m, mode.rgIDs); err != nil {
				t.Fatalf("request after recovery hold cleared failed: %v", err)
			}
			for _, rgID := range mode.rgIDs {
				if !m.IsLocalPrimary(rgID) {
					t.Errorf("RG%d not primary after control transfer", rgID)
				}
			}
		})
	}
}

type abortCallRecord19490 struct {
	mu     sync.Mutex
	calls  int
	reqIDs []uint64
	rgSets [][]int
}

func (a *abortCallRecord19490) record(rgIDs []int, reqID uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	a.reqIDs = append(a.reqIDs, reqID)
	a.rgSets = append(a.rgSets, append([]int(nil), rgIDs...))
}

// #19490: if a node-wide election hold activates mid-flight while peerFailoverFn
// is in flight (after reservation and pre-activation), both single and batch
// paths must abort cleanly with exact trace order, exact reqID, roll back
// pre-activation, preserve any pre-existing local ManualFailover hold and
// timestamp, release failoverInProgress, and return a hold-specific error that
// classifies as RefusalElectionHold (never a generic commit failure).
func TestRequestPeerFailoverMidFlightHoldRaceAbortsCleanly19490(t *testing.T) {
	modes := []struct {
		name    string
		rgIDs   []int
		request func(*Manager, []int) error
	}{
		{"single", []int{1}, func(m *Manager, ids []int) error { return m.RequestPeerFailover(ids[0]) }},
		{"batch", []int{1, 2}, func(m *Manager, ids []int) error { return m.RequestPeerFailoverBatch(ids) }},
	}

	for _, mode := range modes {
		wantLabel := idsLabel18559(mode.rgIDs)

		t.Run("kernel-hold-during-fn/"+mode.name, func(t *testing.T) {
			m := newTransferFixture18559(t, mode.rgIDs)
			origManualAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
			m.mu.Lock()
			for _, rgID := range mode.rgIDs {
				m.groups[rgID].ManualFailover = true
				m.groups[rgID].ManualFailoverAt = origManualAt
			}
			m.mu.Unlock()

			tr := &preActivateTrace18559{}
			wireTrace18559(m, tr, nil, nil)
			aborts := &abortCallRecord19490{}
			m.SetPeerFailoverAbortFunc(func(rgID int, reqID uint64) error {
				tr.add("abort")
				aborts.record([]int{rgID}, reqID)
				return nil
			})
			m.SetPeerFailoverAbortBatchFunc(func(rgIDs []int, reqID uint64) error {
				tr.add("abort")
				aborts.record(rgIDs, reqID)
				return nil
			})
			m.SetPeerFailoverFunc(func(int) (uint64, error) {
				tr.add("request")
				m.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)
				return 88, nil
			})
			m.SetPeerFailoverBatchFunc(func([]int) (uint64, error) {
				tr.add("request")
				m.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)
				return 88, nil
			})

			err := mode.request(m, mode.rgIDs)
			if err == nil {
				t.Fatal("expected hold-specific error on mid-flight kernelUpgradeHold race")
			}
			if !strings.Contains(err.Error(), "kernel-upgrade election hold active") ||
				!strings.Contains(err.Error(), KernelUpgradeHoldCandidate) {
				t.Fatalf("unexpected mid-flight error = %q, want kernel-upgrade hold text", err)
			}
			if strings.Contains(err.Error(), "failed to commit") {
				t.Fatalf("mid-flight error fell through to generic commit error: %q", err)
			}
			assertClassifiesAsElectionHold19490(t, err)

			wantTrace := []string{"activate" + wantLabel, "request", "abort", "release" + wantLabel}
			if got := tr.get(); !reflect.DeepEqual(got, wantTrace) {
				t.Fatalf("trace = %v, want exact %v", got, wantTrace)
			}
			if aborts.calls != 1 || len(aborts.reqIDs) != 1 || aborts.reqIDs[0] != 88 ||
				!reflect.DeepEqual(aborts.rgSets[0], mode.rgIDs) {
				t.Fatalf("abort record = (calls=%d reqIDs=%v rgSets=%v), want 1 call reqID=88 rgs=%v",
					aborts.calls, aborts.reqIDs, aborts.rgSets, mode.rgIDs)
			}

			assertNoReservationOrStateMutation19490(t, m, mode.rgIDs, nil)
			m.mu.RLock()
			for _, rgID := range mode.rgIDs {
				rg := m.groups[rgID]
				if !rg.ManualFailover || !rg.ManualFailoverAt.Equal(origManualAt) {
					t.Errorf("RG%d pre-existing ManualFailover=(%v, %v), want (true, %v)",
						rgID, rg.ManualFailover, rg.ManualFailoverAt, origManualAt)
				}
			}
			m.mu.RUnlock()
		})

		t.Run("16016-expiry-during-fn/"+mode.name, func(t *testing.T) {
			m, clock, _ := setupTakeoverReady16016TransferFixture19490(t, mode.rgIDs)
			origManualAt := time.Now().Add(-2 * time.Minute).Truncate(time.Millisecond)
			m.mu.Lock()
			for _, rgID := range mode.rgIDs {
				m.groups[rgID].ManualFailover = true
				m.groups[rgID].ManualFailoverAt = origManualAt
			}
			m.mu.Unlock()

			tr := &preActivateTrace18559{}
			wireTrace18559(m, tr, nil, nil)
			aborts := &abortCallRecord19490{}
			m.SetPeerFailoverAbortFunc(func(rgID int, reqID uint64) error {
				tr.add("abort")
				aborts.record([]int{rgID}, reqID)
				return nil
			})
			m.SetPeerFailoverAbortBatchFunc(func(rgIDs []int, reqID uint64) error {
				tr.add("abort")
				aborts.record(rgIDs, reqID)
				return nil
			})
			m.SetPeerFailoverFunc(func(int) (uint64, error) {
				tr.add("request")
				clock.advance(unkeyedAuthorityGrace)
				return 89, nil
			})
			m.SetPeerFailoverBatchFunc(func([]int) (uint64, error) {
				tr.add("request")
				clock.advance(unkeyedAuthorityGrace)
				return 89, nil
			})

			err := mode.request(m, mode.rgIDs)
			if err == nil {
				t.Fatal("expected hold-specific error on mid-flight #16016 expiry race")
			}
			if !strings.Contains(err.Error(), "election hold active") ||
				!strings.Contains(err.Error(), unkeyedAuthorityExpiredReason) {
				t.Fatalf("unexpected mid-flight #16016 error = %q", err)
			}
			if strings.Contains(err.Error(), "failed to commit") {
				t.Fatalf("mid-flight #16016 error fell through to generic commit error: %q", err)
			}
			assertClassifiesAsElectionHold19490(t, err)

			wantTrace := []string{"activate" + wantLabel, "request", "abort", "release" + wantLabel}
			if got := tr.get(); !reflect.DeepEqual(got, wantTrace) {
				t.Fatalf("trace = %v, want exact %v", got, wantTrace)
			}
			if aborts.calls != 1 || len(aborts.reqIDs) != 1 || aborts.reqIDs[0] != 89 ||
				!reflect.DeepEqual(aborts.rgSets[0], mode.rgIDs) {
				t.Fatalf("abort record = (calls=%d reqIDs=%v rgSets=%v), want 1 call reqID=89 rgs=%v",
					aborts.calls, aborts.reqIDs, aborts.rgSets, mode.rgIDs)
			}

			assertNoReservationOrStateMutation19490(t, m, mode.rgIDs, nil)
			m.mu.RLock()
			for _, rgID := range mode.rgIDs {
				rg := m.groups[rgID]
				if !rg.ManualFailover || !rg.ManualFailoverAt.Equal(origManualAt) {
					t.Errorf("RG%d pre-existing ManualFailover=(%v, %v), want (true, %v)",
						rgID, rg.ManualFailover, rg.ManualFailoverAt, origManualAt)
				}
			}
			m.mu.RUnlock()
		})

		t.Run("kernel-hold-during-transfer-readiness/"+mode.name, func(t *testing.T) {
			m := newTransferFixture18559(t, mode.rgIDs)
			tr := &preActivateTrace18559{}
			wireTrace18559(m, tr, nil, nil)
			m.SetTransferReadinessFunc(func(int) (bool, []string) {
				m.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)
				return true, nil
			})

			err := mode.request(m, mode.rgIDs)
			if err == nil || !strings.Contains(err.Error(), "kernel-upgrade election hold active") {
				t.Fatalf("err = %v, want kernel-upgrade hold refusal before pre-activate/send", err)
			}
			assertClassifiesAsElectionHold19490(t, err)
			if got := tr.get(); len(got) != 0 {
				t.Fatalf("hooks invoked after hold armed during transferReadinessFn: %v", got)
			}
			assertNoReservationOrStateMutation19490(t, m, mode.rgIDs, nil)
		})

		t.Run("kernel-hold-during-preactivate/"+mode.name, func(t *testing.T) {
			m := newTransferFixture18559(t, mode.rgIDs)
			tr := &preActivateTrace18559{}
			wireTrace18559(m, tr, nil, nil)
			m.SetTransferPreActivateHooks(
				func(ids []int) error {
					tr.add("activate" + idsLabel18559(ids))
					m.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)
					return nil
				},
				func(ids []int) { tr.add("release" + idsLabel18559(ids)) },
			)

			err := mode.request(m, mode.rgIDs)
			if err == nil || !strings.Contains(err.Error(), "kernel-upgrade election hold active") {
				t.Fatalf("err = %v, want kernel-upgrade hold refusal before peer send", err)
			}
			assertClassifiesAsElectionHold19490(t, err)
			wantTrace := []string{"activate" + wantLabel, "release" + wantLabel}
			if got := tr.get(); !reflect.DeepEqual(got, wantTrace) {
				t.Fatalf("trace = %v, want exact %v", got, wantTrace)
			}
			assertNoReservationOrStateMutation19490(t, m, mode.rgIDs, nil)
		})
	}
}

// #19490: direct commit paths (commitRequestedPeerFailoverWith and
// commitRequestedPeerFailoverBatch) must also refuse with hold-specific text
// classifying as RefusalElectionHold without installing transferOverrides or
// falling through to runElection's generic commit failure.
func TestCommitRequestedPeerFailoverRefusesDirectElectionHold19490(t *testing.T) {
	t.Run("single/kernel-hold", func(t *testing.T) {
		m := newTransferFixture18559(t, []int{1})
		m.SetKernelUpgradeHold(KernelUpgradeHoldUnreadableJournal)
		err := m.commitRequestedPeerFailoverWith(1, 55, nil)
		if err == nil || !strings.Contains(err.Error(), "kernel-upgrade election hold active") ||
			!strings.Contains(err.Error(), KernelUpgradeHoldUnreadableJournal) {
			t.Fatalf("commitRequestedPeerFailoverWith err = %v, want kernel-upgrade hold text", err)
		}
		assertClassifiesAsElectionHold19490(t, err)
		assertNoReservationOrStateMutation19490(t, m, []int{1}, nil)
	})

	t.Run("batch/16016-expired", func(t *testing.T) {
		m, clock, _ := setupTakeoverReady16016TransferFixture19490(t, []int{1, 2})
		clock.advance(unkeyedAuthorityGrace)
		err := m.commitRequestedPeerFailoverBatch([]int{1, 2}, 56)
		if err == nil || !strings.Contains(err.Error(), "election hold active") ||
			!strings.Contains(err.Error(), unkeyedAuthorityExpiredReason) {
			t.Fatalf("commitRequestedPeerFailoverBatch err = %v, want #16016 hold text", err)
		}
		assertClassifiesAsElectionHold19490(t, err)
		assertNoReservationOrStateMutation19490(t, m, []int{1, 2}, nil)
	})
}
