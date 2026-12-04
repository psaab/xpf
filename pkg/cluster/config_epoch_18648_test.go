package cluster

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

// #18648:
//   - The non-authority stale-config refusal barrier MUST remain strictly
//     fail-closed at max(applyingConfigGen, lastAppliedConfigGen), even when an
//     incoming config's text matches the standby's active config (e.g. an
//     authority A -> B [dropped/failed on standby] -> A rollback).
//   - Reusing the authority's bound generation across unchanged reconnect and
//     capability pushes keeps cold-prime bulk stamps aligned with the pushed
//     generation and re-ACKs cleanly without spurious refusals.
//   - Genuine mid-bulk stale-config refusals (all 4 legs: v4/v6 pre-write and
//     v4/v6 #6368 post-write rollbacks) close the ended bulk window as
//     bulkIncomplete, notify inventory callers, withhold BulkAck/reconcile, and
//     schedule a bounded BulkRequest.

// TestRollbackABAStillRefusesMissedPolicyBSessions18648 is the fail-closed
// regression test for authority rollback A (gen 10) -> B (gen 14, missed on
// standby) -> A (gen 16): even though policy-A at gen 16 is byte-identical to
// the standby's active policy-A from gen 10, the standby cannot prove policy
// continuity across [10, 16] and MUST refuse policy-B sessions stamped 14 both
// during the gen-16 apply fence and after gen-16 completes.
func TestRollbackABAStillRefusesMissedPolicyBSessions18648(t *testing.T) {
	dp := &mockSweepDP{
		v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{},
		v6sessions: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{},
	}
	ss := NewSessionSync(":0", "10.0.0.2:4785", dp)
	ss.IsPrimaryFn = func() bool { return false }

	const policyA = "system { host-name fw0; } security { policies { policy-A; } }"

	inGen16Apply := make(chan struct{})
	releaseGen16Apply := make(chan struct{})
	var gen16Once sync.Once
	var applyCount int
	ss.OnConfigReceived = func(text string) error {
		applyCount++
		if applyCount == 2 {
			// Models standby taking the "already matches active" path on A@16.
			gen16Once.Do(func() {
				close(inGen16Apply)
				<-releaseGen16Apply
			})
		}
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ss.configApplyLoop(ctx)

	// 1. Standby applies policy-A at gen 10.
	ss.recordRecvConfigGen(10)
	ss.configApplyCh <- configApplyItem{gen: 10, text: policyA}
	drainConfigApply(t, ss)
	waitFenceCleared(t, ss)

	// 2. Authority commits policy-B at gen 14 (failed/dropped before reaching
	//    standby), then rolls back to policy-A at gen 16.
	ss.recordRecvConfigGen(16)
	ss.configApplyCh <- configApplyItem{gen: 16, text: policyA}
	<-inGen16Apply

	// During the gen-16 apply fence, policy-B sessions stamped 14 MUST be refused.
	kFenceV4 := configEpochKeyV4(51101)
	installWithConfigEpochV4(ss, kFenceV4, 14)
	if _, ok := dp.v4sessions[kFenceV4]; ok {
		t.Fatal("policy-B v4 session stamped 14 bypassed applyingConfigGen fence during A@16 rollback")
	}
	kFenceV6 := configEpochKeyV6(51102)
	installWithConfigEpochV6(ss, kFenceV6, 14)
	if _, ok := dp.v6sessions[kFenceV6]; ok {
		t.Fatal("policy-B v6 session stamped 14 bypassed applyingConfigGen fence during A@16 rollback")
	}
	// A session compiled under the rolled-back A@16 policy IS admitted.
	kCurrentV4 := configEpochKeyV4(51103)
	installWithConfigEpochV4(ss, kCurrentV4, 16)
	if _, ok := dp.v4sessions[kCurrentV4]; !ok {
		t.Fatal("current policy-A v4 session stamped 16 was refused during A@16 apply")
	}

	close(releaseGen16Apply)
	drainConfigApply(t, ss)
	waitFenceCleared(t, ss)

	// After gen-16 completes, lastAppliedConfigGen is 16 and policy-B sessions
	// stamped 14 MUST STILL be refused (both v4 and v6).
	if got := ss.lastAppliedConfigGen.Load(); got != 16 {
		t.Fatalf("lastAppliedConfigGen = %d, want 16", got)
	}
	kPostV4 := configEpochKeyV4(51104)
	installWithConfigEpochV4(ss, kPostV4, 14)
	if _, ok := dp.v4sessions[kPostV4]; ok {
		t.Fatal("policy-B v4 session stamped 14 was admitted under policy-A after A->B(missed)->A@16 rollback")
	}
	kPostV6 := configEpochKeyV6(51105)
	installWithConfigEpochV6(ss, kPostV6, 14)
	if _, ok := dp.v6sessions[kPostV6]; ok {
		t.Fatal("policy-B v6 session stamped 14 was admitted under policy-A after A->B(missed)->A@16 rollback")
	}
	if got := ss.stats.SessionsStaleConfigIgnored.Load(); got != 4 {
		t.Fatalf("SessionsStaleConfigIgnored = %d, want 4", got)
	}
}

// TestDuplicateSameGenPushReAcksAndAdmitsMatchingBulk18648 verifies the
// receiver behavior when the authority reuses the exact bound generation (e.g.
// ...014) across OnPeerConnected and OnPeerCapabilitiesChanged while cold-prime
// bulk entries carry that same generation:
//   - First push (...014 > 0) applies once and sets lastAppliedConfigGen = ...014.
//   - Second push (...014 == ...014) takes the #18521 duplicate re-ACK path,
//     keeps ConfigStale() == false, and does not raise the barrier past ...014.
//   - Concurrent cold-prime bulk entries stamped ...014 land with zero refusals.
//   - Also verifies recordLastSentConfigGen refreshes previously-unknown
//     capability metadata when the same generation is re-sent after
//     PeerCapabilities arrives, without postponing sentMono (#18521/#17816).
func TestDuplicateSameGenPushReAcksAndAdmitsMatchingBulk18648(t *testing.T) {
	rx, dp := receiver9655(t, false, map[uint16]int{1: 1, 2: 2})
	rx.IsPrimaryFn = func() bool { return false }
	rx.stats.Connected.Store(true)
	rx.testZoneMapSettle = 10 * time.Millisecond
	rx.testBulkRerequestBackoff = 20 * time.Millisecond

	const (
		activeCfg = "system {\n    host-name fw0;\n}\n"
		boundGen  = uint64(45593887786014)
	)

	var applyCount int
	var applyMu sync.Mutex
	rx.OnConfigReceived = func(text string) error {
		applyMu.Lock()
		applyCount++
		applyMu.Unlock()
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rx.configApplyLoop(ctx)

	rx.handleMessage(nil, syncMsgBulkStart, bulkStartPayload(1, nil))

	// First push on OnPeerConnected at boundGen.
	rx.recordRecvConfigGen(boundGen)
	rx.configApplyCh <- configApplyItem{gen: boundGen, text: activeCfg}
	drainConfigApply(t, rx)
	waitFenceCleared(t, rx)

	// Second push on OnPeerCapabilitiesChanged reusing boundGen.
	rx.recordRecvConfigGen(boundGen)
	rx.configApplyCh <- configApplyItem{gen: boundGen, text: activeCfg}
	drainConfigApply(t, rx)
	waitFenceCleared(t, rx)

	applyMu.Lock()
	gotApplies := applyCount
	applyMu.Unlock()
	if gotApplies != 1 {
		t.Fatalf("OnConfigReceived calls = %d, want 1 (second identical-gen push takes #18521 duplicate re-ACK)", gotApplies)
	}
	if got := rx.lastAppliedConfigGen.Load(); got != boundGen {
		t.Fatalf("lastAppliedConfigGen = %d, want %d", got, boundGen)
	}
	if rx.TransferReadiness().ConfigStale() {
		t.Fatal("TransferReadiness().ConfigStale() = true after bound-gen pushes, want false")
	}

	// Cold-prime bulk entries stamped with boundGen land with ZERO refusals.
	kV4 := configEpochKeyV4(51201)
	vV4 := dataplane.SessionValue{State: dataplane.SessStateEstablished, IngressZone: 1, EgressZone: 2, ConfigEpoch: boundGen}
	if !rx.handleSessionV4(nil, encodeSessionV4Payload(kV4, vV4)) {
		t.Fatal("cold-prime v4 session stamped at boundGen was refused")
	}
	kV6 := configEpochKeyV6(51202)
	vV6 := dataplane.SessionValueV6{State: dataplane.SessStateEstablished, IngressZone: 1, EgressZone: 2, ConfigEpoch: boundGen}
	if !rx.handleSessionV6(nil, encodeSessionV6Payload(kV6, vV6)) {
		t.Fatal("cold-prime v6 session stamped at boundGen was refused")
	}
	if !rx.handleMessage(nil, syncMsgBulkEnd, bulkStartPayload(1, nil)) {
		t.Fatal("BulkEnd failed after all boundGen cold-prime entries landed")
	}
	if !rx.BulkEverCompleted() {
		t.Fatal("BulkEverCompleted() = false, want true")
	}
	if got := rx.stats.SessionsStaleConfigIgnored.Load(); got != 0 {
		t.Fatalf("SessionsStaleConfigIgnored = %d, want 0", got)
	}
	if _, ok := dp.v4sessions[kV4]; !ok {
		t.Fatal("cold-prime v4 session missing from dataplane")
	}
	if _, ok := dp.v6sessions[kV6]; !ok {
		t.Fatal("cold-prime v6 session missing from dataplane")
	}

	// Verify recordLastSentConfigGen refreshes unknown capability metadata on
	// same-gen re-send without resetting sentMono (legacy peer case).
	t.Run("same-gen resend refreshes unknown legacy capability without resetting sentMono", func(t *testing.T) {
		var clock int64 = 100_000_000_000
		s := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		s.nowMonoFn = func() int64 { return clock }

		// First send at peer-connect before capabilities arrive.
		s.recordLastSentConfigGen(boundGen)
		debtBefore := s.configApplyDebtSnapshot16756()
		if debtBefore.capabilityKnown || debtBefore.sentMono != clock {
			t.Fatalf("initial debt = %+v, want capabilityKnown=false sentMono=%d", debtBefore, clock)
		}

		// Peer advertises legacy capabilities (no capFlag2ConfigApplyAck).
		clock += int64(5 * time.Second)
		legacyCaps := capabilityFrame14161(t, 8, localCapabilityFlags, SessionSyncWireVersion)
		s.handleMessage(nil, syncMsgPeerCapabilities, legacyCaps)

		// Second send on OnPeerCapabilitiesChanged reuses boundGen.
		s.recordLastSentConfigGen(boundGen)
		debtAfter := s.configApplyDebtSnapshot16756()
		if !debtAfter.capabilityKnown || debtAfter.ackCapable {
			t.Fatalf("refreshed debt = %+v, want capabilityKnown=true ackCapable=false", debtAfter)
		}
		if debtAfter.sentMono != debtBefore.sentMono {
			t.Fatalf("same-gen resend reset sentMono from %d to %d", debtBefore.sentMono, debtAfter.sentMono)
		}

		// After the legacy peer disconnects, PeerConfigStale must still honor
		// the refreshed legacy NACK-only debt rather than demanding an ACK.
		s.mu.Lock()
		s.peerSnaps.peerSnapshotProtocolWriteMu.Lock()
		s.retirePeerIncarnationLocked(nil)
		s.peerSnaps.peerSnapshotProtocolWriteMu.Unlock()
		s.mu.Unlock()
		if stale, reason := s.PeerConfigStale(); stale {
			t.Fatalf("disconnected legacy peer became stale after same-gen capability refresh: %q", reason)
		}
	})
}

func TestGenuineBulkStaleConfigRefusalWithholdsAckAndRerequests18648(t *testing.T) {
	cases := []struct {
		name   string
		refuse func(rx *SessionSync, dp *mockSweepDP)
	}{
		{
			name: "v4 pre-write stale-config refusal",
			refuse: func(rx *SessionSync, _ *mockSweepDP) {
				rx.recordAppliedConfigGen(20)
				val := dataplane.SessionValue{State: dataplane.SessStateEstablished, IngressZone: 1, EgressZone: 2, ConfigEpoch: 14}
				if rx.handleSessionV4(nil, encodeSessionV4Payload(configEpochKeyV4(54001), val)) {
					t.Fatal("expected stale-config v4 bulk session to be refused")
				}
			},
		},
		{
			name: "v6 pre-write stale-config refusal",
			refuse: func(rx *SessionSync, _ *mockSweepDP) {
				rx.recordAppliedConfigGen(20)
				val := dataplane.SessionValueV6{State: dataplane.SessStateEstablished, IngressZone: 1, EgressZone: 2, ConfigEpoch: 14}
				if rx.handleSessionV6(nil, encodeSessionV6Payload(configEpochKeyV6(54002), val)) {
					t.Fatal("expected stale-config v6 bulk session to be refused")
				}
			},
		},
		{
			name: "v4 post-write rollback refusal (#6368)",
			refuse: func(rx *SessionSync, dp *mockSweepDP) {
				rx.recordAppliedConfigGen(10)
				dp.onSetV4 = func() { rx.beginConfigApply(20) }
				defer func() {
					dp.onSetV4 = nil
					rx.recordAppliedConfigGen(20)
					rx.endConfigApply()
				}()
				val := dataplane.SessionValue{State: dataplane.SessStateEstablished, IngressZone: 1, EgressZone: 2, ConfigEpoch: 14}
				if rx.handleSessionV4(nil, encodeSessionV4Payload(configEpochKeyV4(54003), val)) {
					t.Fatal("expected post-write stale-config v4 bulk session to be rolled back")
				}
			},
		},
		{
			name: "v6 post-write rollback refusal (#6368)",
			refuse: func(rx *SessionSync, dp *mockSweepDP) {
				rx.recordAppliedConfigGen(10)
				dp.onSetV6 = func() { rx.beginConfigApply(20) }
				defer func() {
					dp.onSetV6 = nil
					rx.recordAppliedConfigGen(20)
					rx.endConfigApply()
				}()
				val := dataplane.SessionValueV6{State: dataplane.SessStateEstablished, IngressZone: 1, EgressZone: 2, ConfigEpoch: 14}
				if rx.handleSessionV6(nil, encodeSessionV6Payload(configEpochKeyV6(54004), val)) {
					t.Fatal("expected post-write stale-config v6 bulk session to be rolled back")
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rx, dp := receiver9655(t, false, map[uint16]int{1: 1, 2: 2})
			rx.IsPrimaryFn = func() bool { return false }
			rx.stats.Connected.Store(true)
			rx.testZoneMapSettle = 10 * time.Millisecond
			rx.testBulkRerequestBackoff = 20 * time.Millisecond

			// Pre-existing peer-owned session (IngressZone=2 -> RG 2, not local
			// primary; receiver9655 marks RG 1 local primary). It MUST survive a
			// withheld Bulk #1 (proving reconcileStaleSessions did not run) and
			// be purged only after clean replacement Bulk #2 reconciles.
			preExistingKey := configEpochKeyV4(54000)
			dp.v4sessions[preExistingKey] = dataplane.SessionValue{
				State:       dataplane.SessStateEstablished,
				IngressZone: 2,
				EgressZone:  1,
				Flags:       dataplane.SessFlagClusterSynced,
			}

			// A stale-config refusal BEFORE BulkStart (bulkInProgress == false)
			// must NOT increment bulkStaleConfigRefused or poison the next bulk.
			rx.recordAppliedConfigGen(5)
			preBulkVal := dataplane.SessionValue{State: dataplane.SessStateEstablished, IngressZone: 1, EgressZone: 2, ConfigEpoch: 1}
			if rx.handleSessionV4(nil, encodeSessionV4Payload(configEpochKeyV4(53999), preBulkVal)) {
				t.Fatal("expected pre-bulk stale-config v4 session to be refused")
			}
			rx.bulkMu.Lock()
			preBulkRefused := rx.bulkStaleConfigRefused
			rx.bulkMu.Unlock()
			if preBulkRefused != 0 {
				t.Fatalf("pre-bulk stale refusal incremented bulkStaleConfigRefused to %d, want 0", preBulkRefused)
			}

			// Track OnSessionInventoryBulkAborted for an active inventory bulk.
			var abortMu sync.Mutex
			var abortCalls int
			var abortGen, abortToken, abortSerial uint64
			rx.OnSessionInventoryBulkAborted = func(gen, token, serial uint64) {
				abortMu.Lock()
				abortCalls++
				abortGen, abortToken, abortSerial = gen, token, serial
				abortMu.Unlock()
			}

			// Bulk #1 opens with an active inventory request and suffers a
			// genuine stale-config refusal.
			rx.handleMessage(nil, syncMsgBulkStart, bulkStartPayload(1, nil))
			rx.bulkMu.Lock()
			rx.inventoryActive = true
			rx.inventoryActiveGeneration = 7
			rx.inventoryActiveRequestToken = 11
			bulk1Serial := rx.bulkRecvSerial
			rx.bulkMu.Unlock()

			tc.refuse(rx, dp)
			if rx.handleMessage(nil, syncMsgBulkEnd, bulkStartPayload(1, nil)) {
				t.Fatal("BulkEnd unexpectedly succeeded despite stale-config refusal during bulk")
			}
			if rx.BulkEverCompleted() {
				t.Fatal("BulkEverCompleted() latched on incomplete bulk with stale-config refusal")
			}
			readiness := rx.TransferReadiness()
			if !readiness.BulkIncomplete || !readiness.BulkReceiveInProgress || readiness.ReadyForManualFailover() {
				t.Fatalf("TransferReadiness after withheld Bulk #1 = %+v, want BulkIncomplete=true BulkReceiveInProgress=true Ready=false", readiness)
			}
			// Verify the ended bulk window was cleanly closed under bulkMu.
			rx.bulkMu.Lock()
			stillInProgress := rx.bulkInProgress
			recvV4Nil := rx.bulkRecvV4 == nil
			recvV6Nil := rx.bulkRecvV6 == nil
			failedV4Nil := rx.bulkInstallFailedV4 == nil
			failedV6Nil := rx.bulkInstallFailedV6 == nil
			zoneSnapNil := rx.bulkZoneSnapshot == nil
			refusedCleared := rx.bulkStaleConfigRefused == 0
			invCleared := !rx.inventoryActive && rx.inventoryActiveGeneration == 0 && rx.inventoryActiveRequestToken == 0
			rx.bulkMu.Unlock()
			if stillInProgress || !recvV4Nil || !recvV6Nil || !failedV4Nil || !failedV6Nil || !zoneSnapNil || !refusedCleared || !invCleared {
				t.Fatalf("withheld BulkEnd left window state pinned: inProgress=%v recvV4Nil=%v recvV6Nil=%v failedV4Nil=%v failedV6Nil=%v zoneSnapNil=%v refusedCleared=%v invCleared=%v",
					stillInProgress, recvV4Nil, recvV6Nil, failedV4Nil, failedV6Nil, zoneSnapNil, refusedCleared, invCleared)
			}
			abortMu.Lock()
			gotAborts, gotGen, gotToken, gotSerial := abortCalls, abortGen, abortToken, abortSerial
			abortMu.Unlock()
			if gotAborts != 1 || gotGen != 7 || gotToken != 11 || gotSerial != bulk1Serial {
				t.Fatalf("OnSessionInventoryBulkAborted = (%d calls, gen=%d token=%d serial=%d), want (1, 7, 11, %d)",
					gotAborts, gotGen, gotToken, gotSerial, bulk1Serial)
			}

			// Pre-existing peer-owned session MUST survive withheld Bulk #1.
			if _, ok := dp.v4sessions[preExistingKey]; !ok {
				t.Fatal("pre-existing peer-owned session was deleted by withheld Bulk #1; reconcileStaleSessions must not run")
			}

			// Duplicate BulkEnd for epoch 1 is ignored without a second BulkRequest.
			if rx.handleMessage(nil, syncMsgBulkEnd, bulkStartPayload(1, nil)) {
				t.Fatal("duplicate BulkEnd after closed withheld window unexpectedly returned true")
			}

			// Post-BulkEnd incremental installs must NOT pollute BulkSyncSessions
			// or reallocate bulkRecvV4.
			bulkCountBefore := rx.stats.BulkSyncSessions.Load()
			incKey := configEpochKeyV4(54050)
			incVal := dataplane.SessionValue{State: dataplane.SessStateEstablished, IngressZone: 1, EgressZone: 2, ConfigEpoch: 20}
			if !rx.handleSessionV4(nil, encodeSessionV4Payload(incKey, incVal)) {
				t.Fatal("post-BulkEnd incremental v4 session at epoch 20 was refused")
			}
			if got := rx.stats.BulkSyncSessions.Load(); got != bulkCountBefore {
				t.Fatalf("post-BulkEnd incremental polluted BulkSyncSessions: before=%d after=%d", bulkCountBefore, got)
			}
			rx.bulkMu.Lock()
			recvV4StillNil := rx.bulkRecvV4 == nil
			rx.bulkMu.Unlock()
			if !recvV4StillNil {
				t.Fatal("post-BulkEnd incremental populated bulkRecvV4 after closed withheld window")
			}

			if n := drainRerequests18521(t, rx); n != 1 {
				t.Fatalf("withheld bulk queued %d BulkRequests, want 1", n)
			}
			if got := rx.Stats().BulkRerequestsSent; got != 1 {
				t.Fatalf("BulkRerequestsSent = %d, want 1", got)
			}

			// Replacement Bulk #2 arrives stamped with the new config epoch 20
			// and must install, reconcile (purging preExistingKey), clear
			// BulkIncomplete, and ACK.
			rx.handleMessage(nil, syncMsgBulkStart, bulkStartPayload(2, nil))
			freshKey := configEpochKeyV4(54099)
			freshVal := dataplane.SessionValue{State: dataplane.SessStateEstablished, IngressZone: 1, EgressZone: 2, ConfigEpoch: 20}
			if !rx.handleSessionV4(nil, encodeSessionV4Payload(freshKey, freshVal)) {
				t.Fatal("replacement bulk session at epoch 20 was refused")
			}
			if !rx.handleMessage(nil, syncMsgBulkEnd, bulkStartPayload(2, nil)) {
				t.Fatal("replacement BulkEnd failed after clean bulk at new config epoch")
			}
			if !rx.BulkEverCompleted() {
				t.Fatal("BulkEverCompleted() = false after clean replacement bulk")
			}
			readiness = rx.TransferReadiness()
			if readiness.BulkIncomplete || readiness.BulkReceiveInProgress || !readiness.ReadyForManualFailover() {
				t.Fatalf("TransferReadiness after clean replacement Bulk #2 = %+v, want BulkIncomplete=false BulkReceiveInProgress=false Ready=true", readiness)
			}
			if _, ok := dp.v4sessions[freshKey]; !ok {
				t.Fatal("replacement bulk session missing from dataplane")
			}
			if _, ok := dp.v4sessions[preExistingKey]; ok {
				t.Fatal("pre-existing peer-owned session was NOT purged by clean replacement Bulk #2 reconcile")
			}
		})
	}
}

func TestLegacyZeroEpochResetAndAuthorityBranchPreserved18648(t *testing.T) {
	// 1. Legacy epoch 0 and gen 0 remain rolling-upgrade safe; resetRecvGen
	//    clears the barrier.
	dp := &mockSweepDP{v4sessions: map[dataplane.SessionKey]dataplane.SessionValue{}}
	ss := NewSessionSync(":0", "10.0.0.2:4785", dp)
	ss.IsPrimaryFn = func() bool { return false }
	ss.recordAppliedConfigGen(20)

	installWithConfigEpochV4(ss, configEpochKeyV4(55001), 0)
	if _, ok := dp.v4sessions[configEpochKeyV4(55001)]; !ok {
		t.Fatal("legacy epoch-0 install was refused")
	}
	ss.resetRecvGen()
	installWithConfigEpochV4(ss, configEpochKeyV4(55002), 5)
	if _, ok := dp.v4sessions[configEpochKeyV4(55002)]; !ok {
		t.Fatal("install after resetRecvGen was refused; resetRecvGen must clear barrier")
	}

	// 2. RG0 authority branch (#18636) is untouched.
	authority, authDP := newAuthority18636(t, 100)
	sentGen := authority.ReserveConfigGen()
	authority.recordLastSentConfigGen(sentGen)
	authority.ReserveConfigGen() // unused reservation past sentGen

	// Reverse-tagged at sentGen -> admitted.
	installWithConfigEpochV4(authority, configEpochKeyV4(55003), configEpochReverseTag|sentGen)
	if _, ok := authDP.v4sessions[configEpochKeyV4(55003)]; !ok {
		t.Fatal("authority refused peer session stamped at newest sentGen")
	}
	// Reverse-tagged strictly below sentGen -> refused.
	installWithConfigEpochV4(authority, configEpochKeyV4(55004), configEpochReverseTag|(sentGen-1))
	if _, ok := authDP.v4sessions[configEpochKeyV4(55004)]; ok {
		t.Fatal("authority admitted peer session stamped below sentGen")
	}
}

// TestDuplicateReAckGuardsAgainstLocalDivergenceAndDualActiveAuthority18648
// pins the Seat 2 P1 guard on #18521's duplicate re-ACK fast path:
//   - Subcase A: when local active config diverged outside peer config sync
//     (e.g. split-brain promotion + local commit + demotion), receiving the
//     authority's reused generation G0 == lastAppliedConfigGen MUST fall
//     through to OnConfigReceived, converge, and ACK G0 only after apply
//     succeeds (and supersede any lingering split-brain send debt). Once
//     converged (diverged == false), a subsequent G0 takes the #18521 fast path.
//   - Subcase B: when this node is still the RG0 config authority (dual-active),
//     receiving reused G0 == lastAppliedConfigGen MUST fall through to
//     OnConfigReceived -> ErrConfigSyncRejectedAuthority, count
//     ConfigsRejectedAsAuthority, and send ConfigApplyNack(G0) (never ACK).
func TestDuplicateReAckGuardsAgainstLocalDivergenceAndDualActiveAuthority18648(t *testing.T) {
	const g0 = uint64(45593887786014)

	hasFrame := func(conn *captureConn, wantType uint8, wantGen uint64) bool {
		for _, f := range conn.frames() {
			if f.msgType == wantType && len(f.payload) >= 8 &&
				binary.LittleEndian.Uint64(f.payload[:8]) == wantGen {
				return true
			}
		}
		return false
	}

	t.Run("split-brain local divergence converges before ACKing reused G0", func(t *testing.T) {
		s := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		conn := &captureConn{}
		s.mu.Lock()
		s.conn0 = conn
		s.mu.Unlock()
		s.IsPrimaryFn = func() bool { return false }
		s.lastAppliedConfigGen.Store(g0)
		s.SetOverdueConfigApplyDebtForTesting(g0+99, 2*time.Minute)

		var diverged atomic.Bool
		diverged.Store(true)
		s.LocalConfigDivergedFromPeerApply = diverged.Load

		var applies atomic.Int32
		s.OnConfigReceived = func(text string) error {
			applies.Add(1)
			diverged.Store(false)
			return nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go s.configApplyLoop(ctx)

		// Push 1 (diverged=true): must fall through to OnConfigReceived,
		// supersede lingering split-brain send debt, and ACK G0.
		s.configApplyCh <- configApplyItem{gen: g0, text: "policy-A", conn: conn}
		drainConfigApply(t, s)
		waitFenceCleared(t, s)

		if got := applies.Load(); got != 1 {
			t.Fatalf("OnConfigReceived calls while diverged = %d, want 1", got)
		}
		if !waitFor18521(t, 2*time.Second, func() bool { return hasFrame(conn, syncMsgConfigApplyAck, g0) }) {
			t.Fatal("reused G0 did not send ConfigApplyAck after converging diverged standby")
		}
		if stale, reason := s.PeerConfigStale(); stale {
			t.Fatalf("converged peer apply did not supersede lingering split-brain send debt: %q", reason)
		}

		// Push 2 (diverged=false): unchanged standby takes the #18521 fast path.
		s.configApplyCh <- configApplyItem{gen: g0, text: "policy-A", conn: conn}
		drainConfigApply(t, s)
		waitFenceCleared(t, s)
		if got := applies.Load(); got != 1 {
			t.Fatalf("OnConfigReceived calls after convergence = %d, want 1 (fast path)", got)
		}
	})

	t.Run("dual-active RG0 authority rejects and NACKs reused G0", func(t *testing.T) {
		s := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		conn := &captureConn{}
		s.mu.Lock()
		s.conn0 = conn
		s.mu.Unlock()
		s.IsPrimaryFn = func() bool { return true }
		s.LocalConfigDivergedFromPeerApply = func() bool { return false }
		s.lastAppliedConfigGen.Store(g0)

		var applies atomic.Int32
		s.OnConfigReceived = func(text string) error {
			applies.Add(1)
			return ErrConfigSyncRejectedAuthority
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go s.configApplyLoop(ctx)

		s.configApplyCh <- configApplyItem{
			gen:                g0,
			text:               "policy-A",
			conn:               conn,
			authorityAtReceive: true,
		}
		drainConfigApply(t, s)
		waitFenceCleared(t, s)

		if got := applies.Load(); got != 1 {
			t.Fatalf("dual-active RG0 primary skipped OnConfigReceived on reused G0 (applies=%d, want 1)", got)
		}
		if got := s.stats.ConfigsRejectedAsAuthority.Load(); got != 1 {
			t.Fatalf("ConfigsRejectedAsAuthority = %d, want 1", got)
		}
		if !waitFor18521(t, 2*time.Second, func() bool { return hasFrame(conn, syncMsgConfigApplyNack, g0) }) {
			t.Fatal("dual-active RG0 primary did not NACK reused G0")
		}
		if hasFrame(conn, syncMsgConfigApplyAck, g0) {
			t.Fatal("dual-active RG0 primary falsely ACKed reused G0")
		}
		if got := s.stats.ConfigsStaleIgnored.Load(); got != 0 {
			t.Fatalf("ConfigsStaleIgnored = %d, want 0 for dual-active refusal", got)
		}
		if !errors.Is(ErrConfigSyncRejectedAuthority, ErrConfigSyncRejectedAuthority) {
			t.Fatal("sentinel check")
		}
	})
}

// TestPeerRebootRearmsOverdueSentMonoWithoutStranding18648 pins the Seat 2 P2/R3
// fix: when a rebooted peer discards Boot 1's ACK in notePeerBootIncarnation,
// lastSentConfigDebt16756.sentMono is re-armed to s.nowMono() so Boot 2 does
// not inherit Boot 1's stale overdue-ACK timestamp (no immediate spurious warn),
// STILL triggers PeerConfigAckOverdue after overdueBound even if no subsequent
// recordLastSentConfigGen runs, and preserves that timestamp across a
// same-incarnation capability re-send.
func TestPeerRebootRearmsOverdueSentMonoWithoutStranding18648(t *testing.T) {
	const g0 = uint64(45593887786014)
	const overdueBound = 10 * time.Second

	t.Run("re-armed timer fires without any further recordLastSentConfigGen", func(t *testing.T) {
		var clock int64 = int64(100 * time.Second)
		s, ac, oldBoot, newBoot := rebootedPeer18521(t)
		s.nowMonoFn = func() int64 { return clock }
		s.stats.Connected.Store(true)

		s.noteConnPeerCapabilities(ac, peerProcessIdentity{boot: oldBoot, epoch: 1})
		s.recordLastSentConfigGen(g0)
		ack18521(t, s, ac, g0)

		// 10 minutes later (t=700s), Boot 2 sends BulkStart(newBoot) after
		// OnPeerConnected/OnPeerCapabilitiesChanged already ran (no further
		// recordLastSentConfigGen follows).
		clock = int64(700 * time.Second)
		if !s.handleMessage(ac, syncMsgBulkStart, bulkStartPayload(1, &newBoot)) {
			t.Fatal("fixture: Boot 2 BulkStart was refused")
		}
		// Re-establish learned ACK capability on Boot 2's connection (models
		// capabilities already learned before BulkStart).
		s.peerSnaps.peerSnapshotProtocol.Store(8)
		s.peerIncarnationState().peerCapabilityFlags2.Store(uint32(capFlag2ConfigApplyAck))

		if stale, _ := s.PeerConfigStale(); !stale {
			t.Fatal("PeerConfigStale = false after Boot 2 discarded Boot 1 ACK, want true")
		}
		// Right at t=700s (age 0), MUST NOT fire immediately using Boot 1's timestamp.
		if _, _, overdue := s.PeerConfigAckOverdue(overdueBound); overdue {
			t.Fatal("PeerConfigAckOverdue fired immediately after peer reboot using Boot 1's old sentMono")
		}
		if got := s.configApplyDebtSnapshot16756().sentMono; got != clock {
			t.Fatalf("re-armed sentMono = %d, want %d", got, clock)
		}

		// Advancing clock past overdueBound WITH NO subsequent
		// recordLastSentConfigGen call MUST still trigger PeerConfigAckOverdue.
		clock = int64(711 * time.Second)
		gen, age, overdue := s.PeerConfigAckOverdue(overdueBound)
		if !overdue || gen != g0 || age != 11*time.Second {
			t.Fatalf("PeerConfigAckOverdue at t=711s without resend = (%d, %v, %v), want (%d, 11s, true)",
				gen, age, overdue, g0)
		}
	})

	t.Run("same-incarnation capability resend preserves re-armed sentMono", func(t *testing.T) {
		var clock int64 = int64(100 * time.Second)
		s, ac, oldBoot, newBoot := rebootedPeer18521(t)
		s.nowMonoFn = func() int64 { return clock }
		s.stats.Connected.Store(true)

		s.noteConnPeerCapabilities(ac, peerProcessIdentity{boot: oldBoot, epoch: 1})
		s.recordLastSentConfigGen(g0)
		ack18521(t, s, ac, g0)

		clock = int64(700 * time.Second)
		if !s.handleMessage(ac, syncMsgBulkStart, bulkStartPayload(1, &newBoot)) {
			t.Fatal("fixture: Boot 2 BulkStart was refused")
		}
		s.peerSnaps.peerSnapshotProtocol.Store(8)
		s.peerIncarnationState().peerCapabilityFlags2.Store(uint32(capFlag2ConfigApplyAck))

		// At t=705s (age 5s < 10s), still NOT overdue.
		clock = int64(705 * time.Second)
		if _, _, overdue := s.PeerConfigAckOverdue(overdueBound); overdue {
			t.Fatal("Boot 2 debt read overdue at age 5s (< 10s)")
		}

		// Same-incarnation capability re-send of G0 at t=706s MUST preserve
		// sentMono=700s (must not postpone overdue detection).
		clock = int64(706 * time.Second)
		s.recordLastSentConfigGen(g0)
		if got := s.configApplyDebtSnapshot16756().sentMono; got != int64(700*time.Second) {
			t.Fatalf("same-incarnation re-send overwrote sentMono to %d, want preserved %d", got, int64(700*time.Second))
		}

		// At t=711s (age 11s >= 10s), PeerConfigAckOverdue fires with exact age 11s.
		clock = int64(711 * time.Second)
		gen, age, overdue := s.PeerConfigAckOverdue(overdueBound)
		if !overdue || gen != g0 || age != 11*time.Second {
			t.Fatalf("PeerConfigAckOverdue at t=711s = (%d, %v, %v), want (%d, 11s, true)", gen, age, overdue, g0)
		}
	})
}
