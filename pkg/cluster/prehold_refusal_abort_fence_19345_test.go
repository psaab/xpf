package cluster

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestPreHoldRefusalClearsOnFreshPrimaryAndPromotesOnWeightZero19345 verifies
// #19345: when the owner refuses a targeted failover before demoting (returning
// (reqID, failoverAckFailed) or (reqID, failoverAckRejected) while staying
// StatePrimary), fresh PRIMARY heartbeats resolve the sawHold=false abort
// fence so a subsequent weight-0 failure promotes the standby immediately on
// the weight-0 heartbeat without waiting for the #18715 retry.
func TestPreHoldRefusalClearsOnFreshPrimaryAndPromotesOnWeightZero19345(t *testing.T) {
	for _, batch := range []bool{false, true} {
		shape, ids := "single", []int{1}
		if batch {
			shape, ids = "batch", []int{1, 2}
		}
		for _, status := range []struct {
			name string
			code uint8
		}{
			{"ack-failed", failoverAckFailed},
			{"ack-rejected", failoverAckRejected},
		} {
			for _, mode := range []string{"unidirectional", "echo-proven"} {
				t.Run(shape+"/"+status.name+"/"+mode, func(t *testing.T) {
					requester, owner := ackWireManagers16592(t, ids, false)
					const reqID = uint64(19345)
					stalePrimary := owner.buildHeartbeat()
					requester.handlePeerHeartbeat(stalePrimary)

					refuse := func(rgs []int) (uint64, error) {
						// Owner stays StatePrimary — never calls ManualFailover.
						return reqID, failoverAckError(rgs, failoverAck{
							status: status.code,
							detail: "pre-hook refused: cold prime owed",
						})
					}
					requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
						return refuse([]int{rgID})
					})
					requester.SetPeerFailoverBatchFunc(refuse)
					requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
					requester.SetPeerFailoverAbortBatchFunc(func([]int, uint64) error { return nil })
					requester.SetPeerFailoverCommitFunc(func(int, uint64) error {
						t.Error("commit must not be sent after pre-hold refusal")
						return nil
					})
					requester.SetPeerFailoverCommitBatchFunc(func([]int, uint64) error {
						t.Error("batch commit must not be sent after pre-hold refusal")
						return nil
					})

					var err error
					if batch {
						err = requester.RequestPeerFailoverBatch(ids)
					} else {
						err = requester.RequestPeerFailover(ids[0])
					}
					if err == nil {
						t.Fatal("RequestPeerFailover must return the owner refusal error")
					}

					// Immediately after refusal, fence is armed with sawHold=false.
					for _, id := range ids {
						requester.mu.RLock()
						gotReq, hasMarker := requester.abortedPeerTransferReqID[id]
						fence, hasFence := requester.abortedPeerTransferFence[id]
						requester.mu.RUnlock()
						if !hasMarker || gotReq != reqID || !hasFence || fence.sawHold || !fence.ackedFailure {
							t.Fatalf("rg %d after refusal: marker=%v reqID=%d fenced=%v sawHold=%v acked=%v",
								id, hasMarker, gotReq, hasFence, fence.sawHold, fence.ackedFailure)
						}
					}

					// Replaying the pre-refusal stale PRIMARY heartbeat must NOT clear it.
					requester.handlePeerHeartbeat(stalePrimary)
					for _, id := range ids {
						requester.mu.RLock()
						_, hasMarker := requester.abortedPeerTransferReqID[id]
						requester.mu.RUnlock()
						if !hasMarker {
							t.Fatalf("rg %d: stale pre-refusal PRIMARY heartbeat cleared fence", id)
						}
					}

					if mode == "echo-proven" {
						// One bidirectional exchange proves the owner emitted StatePrimary
						// strictly after the requester armed the fence.
						owner.handlePeerHeartbeat(requester.buildHeartbeat())
						requester.handlePeerHeartbeat(owner.buildHeartbeat())
					} else {
						// Unidirectional: a single fresh PRIMARY heartbeat (replayed twice)
						// must not clear on replay; a second strictly newer PRIMARY clears.
						hb1 := owner.buildHeartbeat()
						requester.handlePeerHeartbeat(hb1)
						requester.handlePeerHeartbeat(hb1)
						for _, id := range ids {
							requester.mu.RLock()
							_, hasMarker := requester.abortedPeerTransferReqID[id]
							requester.mu.RUnlock()
							if !hasMarker {
								t.Fatalf("rg %d: single fresh PRIMARY heartbeat (replayed) cleared fence prematurely", id)
							}
						}
						requester.handlePeerHeartbeat(owner.buildHeartbeat())
					}

					for _, id := range ids {
						requester.mu.RLock()
						_, hasMarker := requester.abortedPeerTransferReqID[id]
						_, hasFence := requester.abortedPeerTransferFence[id]
						requester.mu.RUnlock()
						if hasMarker || hasFence {
							t.Fatalf("rg %d: fresh PRIMARY heartbeats did not clear pre-hold refusal fence (marker=%v fenced=%v)",
								id, hasMarker, hasFence)
						}
						if requester.IsLocalPrimary(id) {
							t.Fatalf("rg %d: requester must stay secondary while owner is primary", id)
						}
					}

					// Now drop owner weight to 0 -> standby MUST promote immediately on
					// the weight-0 heartbeat without waiting for #18715 retry.
					weightZero := owner.buildHeartbeat()
					for i := range weightZero.Groups {
						weightZero.Groups[i].Weight = 0
						weightZero.Groups[i].State = uint8(StateSecondary)
					}
					requester.handlePeerHeartbeat(weightZero)
					for _, id := range ids {
						if !requester.IsLocalPrimary(id) {
							t.Fatalf("rg %d: standby failed to promote immediately on weight-0 heartbeat after pre-hold refusal resolved", id)
						}
					}
				})
			}
		}
	}
}

// TestPreHoldRefusalWireSessionSyncEndToEnd19345 exercises the real
// SessionSync.SendFailover{,Batch} <-> handleRemoteFailover{,Batch} wire path
// when the owner's ManualFailover{,Batch}ForRemoteTransfer refuses before
// demoting (pre-hook failure). Verifies owner stays primary, wire ack is
// failoverAckFailed, requester clears its fence on fresh PRIMARY heartbeats,
// and weight-0 takeover promotes immediately.
func TestPreHoldRefusalWireSessionSyncEndToEnd19345(t *testing.T) {
	for _, batch := range []bool{false, true} {
		name, ids := "single", []int{1}
		if batch {
			name, ids = "batch", []int{1, 2}
		}
		t.Run(name, func(t *testing.T) {
			requester, owner := ackWireManagers16592(t, ids, false)
			owner.SetPreManualFailoverHook(func(int) error {
				return errors.New("cold prime owed without pending outbound bulk")
			})

			reqSync := NewSessionSync(":0", "10.0.0.2:4785", nil)
			ownSync := NewSessionSync(":0", "10.0.0.1:4785", nil)
			t.Cleanup(func() { reqSync.Stop(); ownSync.Stop() })

			reqConn, ownConn := net.Pipe()
			t.Cleanup(func() { reqConn.Close(); ownConn.Close() })
			reqSync.mu.Lock()
			reqSync.conn0 = reqConn
			reqSync.stats.Connected.Store(true)
			reqSync.mu.Unlock()
			ownSync.mu.Lock()
			ownSync.conn0 = ownConn
			ownSync.stats.Connected.Store(true)
			ownSync.mu.Unlock()

			ownSync.OnRemoteFailover = func(rgID int, reqID uint64) error {
				_, err := owner.ManualFailoverForRemoteTransfer(rgID, reqID)
				return err
			}
			ownSync.OnRemoteFailoverBatch = func(rgIDs []int, reqID uint64) error {
				_, err := owner.ManualFailoverBatchForRemoteTransfer(rgIDs, reqID)
				return err
			}
			ownSync.OnRemoteFailoverAbort = owner.AbortRemoteTransferOut
			ownSync.OnRemoteFailoverAbortBatch = owner.AbortRemoteTransferOutBatch

			// Pump frames between reqSync and ownSync using their real
			// handleMessage without leaking goroutines when pipes close.
			var pumpWG sync.WaitGroup
			pump := func(src net.Conn, dst *SessionSync, dstConn net.Conn) {
				pumpWG.Add(1)
				go func() {
					defer pumpWG.Done()
					var hdr [syncHeaderSize]byte
					for {
						if _, err := io.ReadFull(src, hdr[:]); err != nil {
							return
						}
						plen := binary.LittleEndian.Uint32(hdr[8:12])
						pl := make([]byte, plen)
						if _, err := io.ReadFull(src, pl); err != nil {
							return
						}
						dst.handleMessage(dstConn, hdr[4], pl)
					}
				}()
			}
			pump(ownConn, ownSync, ownConn)
			pump(reqConn, reqSync, reqConn)
			t.Cleanup(func() {
				reqConn.Close()
				ownConn.Close()
				pumpWG.Wait()
			})

			requester.SetPeerFailoverFunc(reqSync.SendFailover)
			requester.SetPeerFailoverBatchFunc(reqSync.SendFailoverBatch)
			requester.SetPeerFailoverAbortFunc(reqSync.SendFailoverAbort)
			requester.SetPeerFailoverAbortBatchFunc(reqSync.SendFailoverAbortBatch)
			requester.SetPeerFailoverCommitFunc(reqSync.SendFailoverCommit)
			requester.SetPeerFailoverCommitBatchFunc(reqSync.SendFailoverCommitBatch)

			var err error
			if batch {
				err = requester.RequestPeerFailoverBatch(ids)
			} else {
				err = requester.RequestPeerFailover(ids[0])
			}
			if err == nil || !strings.Contains(err.Error(), "cold prime owed") {
				t.Fatalf("RequestPeerFailover err = %v, want pre-hook refusal", err)
			}
			for _, id := range ids {
				if !owner.IsLocalPrimary(id) {
					t.Fatalf("owner rg %d must remain primary after pre-hook refusal", id)
				}
			}

			// Feed two fresh PRIMARY heartbeats; fence must clear.
			requester.handlePeerHeartbeat(owner.buildHeartbeat())
			requester.handlePeerHeartbeat(owner.buildHeartbeat())
			for _, id := range ids {
				requester.mu.RLock()
				_, hasMarker := requester.abortedPeerTransferReqID[id]
				requester.mu.RUnlock()
				if hasMarker {
					t.Fatalf("rg %d: fence did not clear after wire pre-hold refusal + fresh PRIMARY HBs", id)
				}
			}

			// Drop owner weight to 0 -> immediate promotion.
			weightZero := owner.buildHeartbeat()
			for i := range weightZero.Groups {
				weightZero.Groups[i].Weight = 0
				weightZero.Groups[i].State = uint8(StateSecondary)
			}
			requester.handlePeerHeartbeat(weightZero)
			for _, id := range ids {
				if !requester.IsLocalPrimary(id) {
					t.Fatalf("rg %d: standby did not promote immediately on weight-0 heartbeat", id)
				}
			}
		})
	}
}

// TestPreHoldRefusalWithActiveSenderRejectsPreDemotionUDPReorder19345 verifies
// the production active-sender (m.hbSender != nil) guard:
//  1. Queued pre-demotion PRIMARY UDP frames arriving right after a post-
//     demotion failoverAckFailed (echo <= armedLocalSeq, before settle window)
//     do NOT clear the fence, so a higher-priority requester stays fenced when
//     the owner's Secondary restoration heartbeat arrives next.
//  2. Once the owner echoes a post-abort local heartbeat while StatePrimary,
//     the fence clears immediately.
//  3. Even with one-way echo loss (echo not advancing), once the settle window
//     elapses with >=2 fresh StatePrimary frames, the fence clears cleanly.
func TestPreHoldRefusalWithActiveSenderRejectsPreDemotionUDPReorder19345(t *testing.T) {
	t.Run("udp-reorder-before-secondary-stays-fenced", func(t *testing.T) {
		requester, owner := ackWireManagers16592(t, []int{1}, true) // requester outranks owner
		requester.mu.Lock()
		requester.hbSender = &heartbeatSender{} // production sender active
		requester.mu.Unlock()

		// Capture two pre-demotion PRIMARY heartbeats emitted BEFORE owner demotes.
		preDemote1 := owner.buildHeartbeat()
		preDemote2 := owner.buildHeartbeat()

		// Owner demotes, fence fails, owner restores to ordinary StateSecondary
		// (requester has higher priority) BEFORE requester sees any hold HB.
		const reqID = uint64(19346)
		requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
			if _, err := owner.ManualFailoverForRemoteTransfer(rgID, reqID); err != nil {
				return 0, err
			}
			if err := owner.AbortRemoteTransferOut(rgID, reqID); err != nil {
				return 0, err
			}
			return reqID, failoverAckError([]int{rgID}, failoverAck{
				status: failoverAckFailed,
				detail: "rg_active=false refused",
			})
		})
		requester.SetPeerFailoverAbortFunc(func(rgID int, id uint64) error {
			return owner.AbortRemoteTransferOut(rgID, id)
		})
		requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })

		if err := requester.RequestPeerFailover(1); err == nil {
			t.Fatal("expected failed failover")
		}
		if owner.IsLocalPrimary(1) {
			t.Fatal("fixture: lower-priority owner must be ordinary secondary after restore")
		}

		// Both queued pre-demotion PRIMARY frames arrive right after TCP ack:
		// neither echoes > armedLocalSeq and settle time has not elapsed -> MUST NOT clear.
		requester.handlePeerHeartbeat(preDemote1)
		requester.handlePeerHeartbeat(preDemote2)
		requester.mu.RLock()
		_, hasMarker := requester.abortedPeerTransferReqID[1]
		requester.mu.RUnlock()
		if !hasMarker {
			t.Fatal("pre-demotion reordered PRIMARY heartbeats cleared active-sender fence")
		}

		// Owner's real Secondary restoration heartbeat arrives -> requester must stay fenced!
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		if requester.IsLocalPrimary(1) {
			t.Fatal("higher-priority requester promoted after UDP-reordered pre-demotion PRIMARY frames")
		}
		requester.mu.RLock()
		_, hasMarker = requester.abortedPeerTransferReqID[1]
		requester.mu.RUnlock()
		if !hasMarker {
			t.Fatal("fence lost on owner Secondary restoration heartbeat")
		}
	})

	t.Run("active-sender-clears-on-post-abort-echo", func(t *testing.T) {
		requester, owner := ackWireManagers16592(t, []int{1}, false)
		requester.mu.Lock()
		requester.hbSender = &heartbeatSender{}
		requester.mu.Unlock()

		const reqID = uint64(19347)
		requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
			return reqID, failoverAckError([]int{rgID}, failoverAck{status: failoverAckFailed, detail: "busy"})
		})
		requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
		requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })

		if err := requester.RequestPeerFailover(1); err == nil {
			t.Fatal("expected refusal error")
		}
		// Un-echoed PRIMARY frames right after refusal do not clear while sender is active.
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.mu.RLock()
		_, hasMarker := requester.abortedPeerTransferReqID[1]
		requester.mu.RUnlock()
		if !hasMarker {
			t.Fatal("un-echoed PRIMARY frames cleared active-sender fence before settle window")
		}

		// Once owner receives a post-abort heartbeat from requester and echoes it
		// while still StatePrimary, the fence clears on that single frame.
		owner.handlePeerHeartbeat(requester.buildHeartbeat())
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.mu.RLock()
		_, hasMarker = requester.abortedPeerTransferReqID[1]
		requester.mu.RUnlock()
		if hasMarker {
			t.Fatal("post-abort echoed PRIMARY heartbeat must clear pre-hold refusal fence immediately")
		}
	})

	t.Run("active-sender-one-way-echo-settle-fallback", func(t *testing.T) {
		requester, owner := ackWireManagers16592(t, []int{1}, false)
		requester.mu.Lock()
		requester.hbSender = &heartbeatSender{}
		requester.hbInterval = 5 * time.Millisecond
		requester.hbThreshold = 2 // settle = 10ms
		requester.mu.Unlock()

		const reqID = uint64(19348)
		requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
			return reqID, failoverAckError([]int{rgID}, failoverAck{status: failoverAckFailed, detail: "busy"})
		})
		requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
		requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })

		if err := requester.RequestPeerFailover(1); err == nil {
			t.Fatal("expected refusal error")
		}
		// Pre-settle PRIMARY frames must NOT pre-accumulate primaryConfirmations.
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.mu.RLock()
		_, hasMarker := requester.abortedPeerTransferReqID[1]
		preConf := requester.abortedPeerTransferFence[1].primaryConfirmations
		requester.mu.RUnlock()
		if !hasMarker || preConf != 0 {
			t.Fatalf("pre-settle PRIMARY frames must not accumulate confirmations: marker=%v primaryConfirmations=%d",
				hasMarker, preConf)
		}

		// Backdate armedAt past the 10ms settle window (deterministic, no sleep).
		requester.mu.Lock()
		f := requester.abortedPeerTransferFence[1]
		f.armedAt = time.Now().Add(-time.Second)
		requester.abortedPeerTransferFence[1] = f
		requester.mu.Unlock()

		// 1st post-settle PRIMARY frame must NOT clear on its own (needs >=2 post-settle).
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.mu.RLock()
		_, hasMarker = requester.abortedPeerTransferReqID[1]
		requester.mu.RUnlock()
		if !hasMarker {
			t.Fatal("1st post-settle PRIMARY frame cleared fence prematurely (pre-settle frames must not count)")
		}

		// 2nd post-settle PRIMARY frame clears cleanly.
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.mu.RLock()
		_, hasMarker = requester.abortedPeerTransferReqID[1]
		requester.mu.RUnlock()
		if hasMarker {
			t.Fatal("active-sender one-way settle fallback did not clear fence after 2 post-settle PRIMARY frames")
		}
	})

	t.Run("active-sender-stopHeartbeat-teardown-does-not-downgrade", func(t *testing.T) {
		requester, owner := ackWireManagers16592(t, []int{1}, true)
		requester.mu.Lock()
		requester.hbSender = &heartbeatSender{}
		requester.mu.Unlock()

		const reqID = uint64(19354)
		requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
			return reqID, failoverAckError([]int{rgID}, failoverAck{status: failoverAckFailed, detail: "busy"})
		})
		requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
		requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })

		if err := requester.RequestPeerFailover(1); err == nil {
			t.Fatal("expected refusal error")
		}
		// Simulate stopHeartbeat()/RestartHeartbeat() nilling hbSender/hbReceiver
		// while queued UDP packets are still being drained.
		requester.mu.Lock()
		requester.hbSender = nil
		requester.hbReceiver = nil
		requester.mu.Unlock()

		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.mu.RLock()
		_, hasMarker := requester.abortedPeerTransferReqID[1]
		requester.mu.RUnlock()
		if !hasMarker {
			t.Fatal("stopHeartbeat() teardown downgraded armedWithSender fence to unidirectionalConfirmed")
		}
	})

	t.Run("spoofed-future-echo-sequence-does-not-clear", func(t *testing.T) {
		requester, owner := ackWireManagers16592(t, []int{1}, true)
		requester.mu.Lock()
		requester.hbSender = &heartbeatSender{}
		requester.mu.Unlock()

		const reqID = uint64(19355)
		requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
			return reqID, failoverAckError([]int{rgID}, failoverAck{status: failoverAckFailed, detail: "busy"})
		})
		requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
		requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })

		if err := requester.RequestPeerFailover(1); err == nil {
			t.Fatal("expected refusal error")
		}

		// Forge a PRIMARY heartbeat echoing a future local sequence > requester.hbCounter.
		spoofed := owner.buildHeartbeat()
		spoofed.PeerHeartbeatSession = requester.LocalProcessToken()
		spoofed.PeerHeartbeatSequence = requester.hbCounter.Load() + 100
		requester.handlePeerHeartbeat(spoofed)

		requester.mu.RLock()
		_, hasMarker := requester.abortedPeerTransferReqID[1]
		requester.mu.RUnlock()
		if !hasMarker {
			t.Fatal("corrupted/spoofed future heartbeatEchoSequence (> hbCounter) cleared fence")
		}
	})
}

// TestPreHoldRefusalDoesNotDeadlockMemberShimOrDualActive19345 verifies the
// two sibling consumers identified in #19345:
//  1. #19140 member-shim takeover recovers after an initial pre-hold refusal
//     (instead of permanently deadlocking behind abortedPeerTransferReqID).
//  2. Dual-active primaryship eligibility is no longer blocked once fresh
//     PRIMARY heartbeats resolve a pre-hold refusal.
func TestPreHoldRefusalDoesNotDeadlockMemberShimOrDualActive19345(t *testing.T) {
	t.Run("member-shim-takeover-recovers-after-prehold-refusal", func(t *testing.T) {
		fastShim19140(t, time.Millisecond, 5*time.Millisecond, 20*time.Millisecond)
		p := newShimPair19140(t, false)
		// Refuse the first attempt pre-hold (owner stays StatePrimary).
		preHookCalls := 0
		p.a.SetPreManualFailoverHook(func(int) error {
			preHookCalls++
			if preHookCalls == 1 {
				return errors.New("cold prime owed without pending outbound bulk")
			}
			return nil
		})
		chargeMemberShim19140(p.a, true)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !p.b.IsLocalPrimary(1) {
			p.rounds(1)
		}
		if !p.b.IsLocalPrimary(1) || p.a.IsLocalPrimary(1) {
			t.Fatalf("member-shim takeover deadlocked after pre-hold refusal: a=%v b=%v attempts=%d",
				p.a.IsLocalPrimary(1), p.b.IsLocalPrimary(1), p.ab.attempts)
		}
		if p.ab.attempts < 2 {
			t.Fatalf("expected >=2 takeover attempts (first refused pre-hold, second succeeded), got %d", p.ab.attempts)
		}
	})

	t.Run("dual-active-eligibility-unblocked", func(t *testing.T) {
		requester, owner := ackWireManagers16592(t, []int{1}, false)
		const reqID = uint64(19349)
		requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
			return reqID, failoverAckError([]int{rgID}, failoverAck{status: failoverAckFailed, detail: "busy"})
		})
		requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
		requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })
		if err := requester.RequestPeerFailover(1); err == nil {
			t.Fatal("expected refusal error")
		}
		// Resolve fence via fresh PRIMARY heartbeats.
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		requester.handlePeerHeartbeat(owner.buildHeartbeat())

		requester.mu.Lock()
		err := requester.dualActivePrimaryEligibleLocked(1, requester.groups[1], time.Now())
		requester.mu.Unlock()
		if err != nil {
			t.Fatalf("dualActivePrimaryEligibleLocked still blocked after pre-hold refusal resolved: %v", err)
		}
	})
}

// TestAmbiguousTimeoutAndDisconnectKeepFenceFailClosed19345 verifies that
// ambiguous failures where the owner never sent an explicit rejection/failure
// ACK (ack timeout or sync disconnect) MUST stay fail-closed while sawHold is
// false: fresh PRIMARY heartbeats must NOT clear the fence (the owner's
// pre-hook may still be running and demote later), and a delayed SecondaryHold
// or weight-0 heartbeat must NOT promote the requester. The fence clears only
// after SecondaryHold -> fresh PRIMARY (or ResetFailover / peer loss / commit).
func TestAmbiguousTimeoutAndDisconnectKeepFenceFailClosed19345(t *testing.T) {
	for _, batch := range []bool{false, true} {
		shape, ids := "single", []int{1}
		if batch {
			shape, ids = "batch", []int{1, 2}
		}
		for _, mode := range []string{"timeout", "disconnected"} {
			t.Run(shape+"/"+mode, func(t *testing.T) {
				requester, owner := ackWireManagers16592(t, ids, true)
				const reqID = uint64(19350)
				failFn := func(rgs []int) (uint64, error) {
					if mode == "timeout" {
						msgType := uint8(syncMsgFailover)
						if batch {
							msgType = syncMsgFailoverBatch
						}
						return reqID, errFailoverTimeoutFor(msgType, rgs)
					}
					return reqID, failoverAckError(rgs, failoverAck{
						status: failoverAckDisconnected,
						detail: "sync connection dropped",
					})
				}
				requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
					return failFn([]int{rgID})
				})
				requester.SetPeerFailoverBatchFunc(failFn)
				requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
				requester.SetPeerFailoverAbortBatchFunc(func([]int, uint64) error { return nil })
				requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })
				requester.SetPeerFailoverCommitBatchFunc(func([]int, uint64) error { return nil })

				var err error
				if batch {
					err = requester.RequestPeerFailoverBatch(ids)
				} else {
					err = requester.RequestPeerFailover(ids[0])
				}
				if err == nil {
					t.Fatal("expected timeout/disconnect error")
				}

				// Even echo-proven fresh PRIMARY heartbeats MUST NOT clear an ambiguous fence!
				for range 4 {
					owner.handlePeerHeartbeat(requester.buildHeartbeat())
					requester.handlePeerHeartbeat(owner.buildHeartbeat())
				}
				for _, id := range ids {
					requester.mu.RLock()
					_, hasMarker := requester.abortedPeerTransferReqID[id]
					fence, hasFence := requester.abortedPeerTransferFence[id]
					requester.mu.RUnlock()
					if !hasMarker || !hasFence || fence.ackedFailure || fence.sawHold {
						t.Fatalf("rg %d: ambiguous %s fence must remain armed with sawHold=false acked=false (marker=%v fenced=%v fence=%+v)",
							id, mode, hasMarker, hasFence, fence)
					}
				}

				// A weight-0 heartbeat while sawHold=false must NOT promote the
				// fenced requester or clear the ambiguous fence.
				weightZero := owner.buildHeartbeat()
				for i := range weightZero.Groups {
					weightZero.Groups[i].Weight = 0
					weightZero.Groups[i].State = uint8(StateSecondary)
				}
				requester.handlePeerHeartbeat(weightZero)
				for _, id := range ids {
					if requester.IsLocalPrimary(id) {
						t.Fatalf("rg %d: requester promoted on weight-0 heartbeat while ambiguous %s fence armed", id, mode)
					}
					requester.mu.RLock()
					_, hasMarker := requester.abortedPeerTransferReqID[id]
					requester.mu.RUnlock()
					if !hasMarker {
						t.Fatalf("rg %d: weight-0 heartbeat cleared ambiguous %s fence", id, mode)
					}
				}

				// Owner finishes slow pre-hook late and demotes to SecondaryHold:
				// requester MUST NOT promote, and sawHold flips true.
				if batch {
					if _, err := owner.ManualFailoverBatch(ids); err != nil {
						t.Fatal(err)
					}
				} else if _, err := owner.ManualFailover(ids[0]); err != nil {
					t.Fatal(err)
				}
				requester.handlePeerHeartbeat(owner.buildHeartbeat())
				for _, id := range ids {
					if requester.IsLocalPrimary(id) {
						t.Fatalf("rg %d: requester promoted on delayed SecondaryHold after ambiguous %s", id, mode)
					}
					requester.mu.RLock()
					fence := requester.abortedPeerTransferFence[id]
					requester.mu.RUnlock()
					if !fence.sawHold {
						t.Fatalf("rg %d: sawHold did not flip true on SecondaryHold", id)
					}
				}

				// Owner restores to StatePrimary -> now sawHold==true resolves on fresh PRIMARY!
				owner.mu.Lock()
				for _, id := range ids {
					owner.groups[id].ManualFailover = false
					owner.setLocalRGStateLocked(owner.groups[id], StatePrimary)
				}
				owner.mu.Unlock()
				requester.handlePeerHeartbeat(owner.buildHeartbeat())
				for _, id := range ids {
					requester.mu.RLock()
					_, hasMarker := requester.abortedPeerTransferReqID[id]
					requester.mu.RUnlock()
					if hasMarker {
						t.Fatalf("rg %d: sawHold->StatePrimary did not resolve ambiguous %s fence", id, mode)
					}
				}
			})
		}
	}
}

// TestPreHoldRefusalDoesNotDowngradeExistingAmbiguousTimeoutFence19345 verifies
// that if Request 1 timed out (leaving an ambiguous ackedFailure=false fence
// because the owner's pre-hook may still be running) and Request 2 is then
// refused pre-hold with failoverAckFailed ("failover already in progress"),
// Request 2 MUST NOT overwrite ackedFailure to true and let pre-demotion
// PRIMARY heartbeats clear the unresolved Request 1 fence.
func TestPreHoldRefusalDoesNotDowngradeExistingAmbiguousTimeoutFence19345(t *testing.T) {
	requester, owner := ackWireManagers16592(t, []int{1}, true)
	attempt := 0
	requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
		attempt++
		if attempt == 1 {
			return 101, errFailoverTimeoutFor(syncMsgFailover, []int{rgID})
		}
		return 102, failoverAckError([]int{rgID}, failoverAck{
			status: failoverAckFailed,
			detail: "failover already in progress for redundancy group 1",
		})
	})
	requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
	requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })

	if err := requester.RequestPeerFailover(1); err == nil {
		t.Fatal("attempt 1 must time out")
	}
	if err := requester.RequestPeerFailover(1); err == nil {
		t.Fatal("attempt 2 must fail with already-in-progress")
	}

	// Fresh echo-proven PRIMARY heartbeats must STILL not clear the fence!
	for range 3 {
		owner.handlePeerHeartbeat(requester.buildHeartbeat())
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
	}
	requester.mu.RLock()
	_, hasMarker := requester.abortedPeerTransferReqID[1]
	fence := requester.abortedPeerTransferFence[1]
	requester.mu.RUnlock()
	if !hasMarker || fence.ackedFailure {
		t.Fatalf("second pre-hold refusal downgraded ambiguous timeout fence: marker=%v fence=%+v", hasMarker, fence)
	}

	// Owner's slow Request 1 demotes to SecondaryHold -> requester stays secondary!
	if _, err := owner.ManualFailover(1); err != nil {
		t.Fatal(err)
	}
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	if requester.IsLocalPrimary(1) {
		t.Fatal("requester promoted on Request 1's late SecondaryHold after Request 2 pre-hold refusal")
	}

	// Once sawHold=true has been observed and the owner restored to ordinary
	// Secondary, a later explicit rejection (e.g. #18715 retry against an old
	// owner) keeps the fence held while Secondary, and still lets the fence
	// clear once the owner recovers to StatePrimary.
	owner.mu.Lock()
	owner.groups[1].ManualFailover = false
	owner.setLocalRGStateLocked(owner.groups[1], StateSecondary)
	owner.mu.Unlock()
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	if err := requester.RequestPeerFailover(1); err == nil {
		t.Fatal("attempt 3 must fail")
	}
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	if requester.IsLocalPrimary(1) {
		t.Fatal("requester must stay secondary while owner is ordinary secondary")
	}
	owner.mu.Lock()
	owner.setLocalRGStateLocked(owner.groups[1], StatePrimary)
	owner.mu.Unlock()
	owner.handlePeerHeartbeat(requester.buildHeartbeat())
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	requester.mu.RLock()
	_, hasMarker = requester.abortedPeerTransferReqID[1]
	requester.mu.RUnlock()
	if hasMarker {
		t.Fatal("fence did not clear when owner recovered to StatePrimary after sawHold + rejected retry")
	}
}

// TestPostDemotionFailedFenceSingleDelayedPrimaryDoesNotClear19345 verifies
// that even without an active hbSender (unit-test mode), a single delayed
// pre-demotion PRIMARY heartbeat arriving right after a post-demotion
// failoverAckFailed does NOT clear the fence before the owner's Secondary
// restoration heartbeat arrives — and when the owner later genuinely recovers
// to StatePrimary, the fence DOES clear even if the brief SecondaryHold
// heartbeat was never observed.
func TestPostDemotionFailedFenceSingleDelayedPrimaryDoesNotClear19345(t *testing.T) {
	requester, owner := ackWireManagers16592(t, []int{1}, true)
	delayedPrimary := owner.buildHeartbeat()

	const reqID = uint64(19351)
	requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
		if _, err := owner.ManualFailoverForRemoteTransfer(rgID, reqID); err != nil {
			return 0, err
		}
		if err := owner.AbortRemoteTransferOut(rgID, reqID); err != nil {
			return 0, err
		}
		return reqID, failoverAckError([]int{rgID}, failoverAck{status: failoverAckFailed, detail: "fence failed"})
	})
	requester.SetPeerFailoverAbortFunc(func(rgID int, id uint64) error {
		return owner.AbortRemoteTransferOut(rgID, id)
	})
	requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })

	if err := requester.RequestPeerFailover(1); err == nil {
		t.Fatal("expected failed fence error")
	}

	// 1 delayed pre-demotion PRIMARY heartbeat arrives before owner's Secondary HB.
	requester.handlePeerHeartbeat(delayedPrimary)
	requester.mu.RLock()
	_, hasMarker := requester.abortedPeerTransferReqID[1]
	requester.mu.RUnlock()
	if !hasMarker {
		t.Fatal("single delayed pre-demotion PRIMARY heartbeat cleared post-demotion fence")
	}

	// Owner's Secondary restoration heartbeats arrive -> primaryConfirmations resets,
	// higher-priority requester stays Secondary and fenced!
	for range 3 {
		requester.handlePeerHeartbeat(owner.buildHeartbeat())
		if requester.IsLocalPrimary(1) {
			t.Fatal("higher-priority requester promoted on owner Secondary restoration heartbeat")
		}
	}
	requester.mu.RLock()
	_, hasMarker = requester.abortedPeerTransferReqID[1]
	requester.mu.RUnlock()
	if !hasMarker {
		t.Fatal("fence cleared on owner Secondary heartbeats")
	}

	// Owner later recovers to StatePrimary -> 1st fresh PRIMARY frame must NOT
	// clear on its own; 2nd strictly newer PRIMARY resolves the fence!
	owner.mu.Lock()
	owner.setLocalRGStateLocked(owner.groups[1], StatePrimary)
	owner.mu.Unlock()
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	requester.mu.RLock()
	_, hasMarker = requester.abortedPeerTransferReqID[1]
	requester.mu.RUnlock()
	if !hasMarker {
		t.Fatal("1st recovery PRIMARY heartbeat cleared sawHold=false fence prematurely")
	}
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	requester.mu.RLock()
	_, hasMarker = requester.abortedPeerTransferReqID[1]
	requester.mu.RUnlock()
	if hasMarker {
		t.Fatal("fence did not clear after owner genuinely recovered to StatePrimary")
	}
}

// TestLocalOverrideSecondaryHoldDoesNotLatchSawHold19345 verifies that a
// locally substituted StateSecondaryHold (StateOverriddenLocally==true, e.g.
// from an unexpired peerTransferCommitGraceUntil window) does NOT latch
// sawHold=true when an ambiguous timeout fence is armed, so subsequent fresh
// PRIMARY heartbeats cannot prematurely clear the ambiguous timeout fence.
func TestLocalOverrideSecondaryHoldDoesNotLatchSawHold19345(t *testing.T) {
	requester, owner := ackWireManagers16592(t, []int{1}, true)
	requester.mu.Lock()
	pg := requester.peerGroups[1]
	pg.State = StateSecondaryHold
	pg.StateOverriddenLocally = true
	pg.OverrideReason = "transfer-commit grace"
	requester.peerGroups[1] = pg
	requester.mu.Unlock()

	const reqID = uint64(19356)
	requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
		return reqID, errFailoverTimeoutFor(syncMsgFailover, []int{rgID})
	})
	requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
	requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })

	if err := requester.RequestPeerFailover(1); err == nil {
		t.Fatal("expected timeout error")
	}
	requester.mu.RLock()
	fence, fenced := requester.abortedPeerTransferFence[1]
	requester.mu.RUnlock()
	if !fenced || fence.sawHold {
		t.Fatalf("locally overridden SecondaryHold latched sawHold=true: fenced=%v fence=%+v", fenced, fence)
	}

	// Fresh PRIMARY heartbeat must NOT clear the ambiguous timeout fence.
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	requester.mu.RLock()
	_, hasMarker := requester.abortedPeerTransferReqID[1]
	requester.mu.RUnlock()
	if !hasMarker {
		t.Fatal("ambiguous timeout fence cleared on PRIMARY heartbeat after local-override SecondaryHold")
	}
}

// TestStatusVisibilityOfActiveAbortFence19345 verifies that both FormatStatus
// and FormatInformation surface any active aborted-transfer promotion fence
// (even when the peer is still StatePrimary and no #18715 retry chain is
// active), preserve #8206 sub-line formatting, and drop the line once the
// fence clears.
func TestStatusVisibilityOfActiveAbortFence19345(t *testing.T) {
	requester, owner := ackWireManagers16592(t, []int{1}, false)

	// Baseline: no fence -> no Transfer fence line.
	if st := requester.FormatStatus(); strings.Contains(st, "Transfer fence:") {
		t.Fatalf("unexpected Transfer fence line before any abort:\n%s", st)
	}
	if info := requester.FormatInformation(); strings.Contains(info, "Transfer fence:") {
		t.Fatalf("unexpected Transfer fence line in FormatInformation before any abort:\n%s", info)
	}

	checkStatus := func(label, wantSub string) {
		t.Helper()
		st := requester.FormatStatus()
		if v := statusLayoutViolations(st); len(v) > 0 {
			t.Fatalf("%s FormatStatus violated #8206 layout contract: %v\n%s", label, v, st)
		}
		info := requester.FormatInformation()
		for _, surface := range []struct {
			name string
			out  string
		}{
			{"FormatStatus", st},
			{"FormatInformation", info},
		} {
			if !strings.Contains(surface.out, wantSub) {
				t.Fatalf("%s %s missing %q:\n%s", label, surface.name, wantSub, surface.out)
			}
			for _, line := range strings.Split(surface.out, "\n") {
				if strings.Contains(line, "Transfer fence:") && !strings.HasPrefix(line, "  Transfer fence: ") {
					t.Fatalf("%s %s Transfer fence line violates #8206 indentation: %q", label, surface.name, line)
				}
			}
		}
	}

	// 1. Pre-hold refusal (ackedFailure, sawHold=false) while owner stays StatePrimary.
	const reqRefused = uint64(19352)
	requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
		return reqRefused, failoverAckError([]int{rgID}, failoverAck{status: failoverAckFailed, detail: "busy"})
	})
	requester.SetPeerFailoverAbortFunc(func(int, uint64) error { return nil })
	requester.SetPeerFailoverCommitFunc(func(int, uint64) error { return nil })
	if err := requester.RequestPeerFailover(1); err == nil {
		t.Fatal("expected refusal error")
	}
	checkStatus("pre-hold refusal", "  Transfer fence: active (transfer 19352 refused/failed;")

	// Fresh PRIMARY heartbeats resolve the pre-hold refusal fence -> line disappears.
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	if st := requester.FormatStatus(); strings.Contains(st, "Transfer fence:") {
		t.Fatalf("FormatStatus still renders cleared pre-hold refusal fence:\n%s", st)
	}
	if info := requester.FormatInformation(); strings.Contains(info, "Transfer fence:") {
		t.Fatalf("FormatInformation still renders cleared pre-hold refusal fence:\n%s", info)
	}

	// 2. Ambiguous timeout (ackedFailure=false, sawHold=false) -> outcome unknown.
	const reqTimeout = uint64(19353)
	requester.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
		return reqTimeout, errFailoverTimeoutFor(syncMsgFailover, []int{rgID})
	})
	if err := requester.RequestPeerFailover(1); err == nil {
		t.Fatal("expected timeout error")
	}
	checkStatus("ambiguous timeout", "  Transfer fence: active (transfer 19353 outcome unknown;")

	// 3. Observed SecondaryHold (fence.sawHold=true) -> awaiting peer primary heartbeat.
	if _, err := owner.ManualFailover(1); err != nil {
		t.Fatal(err)
	}
	requester.handlePeerHeartbeat(owner.buildHeartbeat())
	checkStatus("sawHold", "  Transfer fence: active (transfer 19353 aborted; awaiting peer primary heartbeat")

	// ResetFailover clears the fence -> line disappears.
	if err := requester.ResetFailover(1); err != nil {
		t.Fatalf("ResetFailover: %v", err)
	}
	if st := requester.FormatStatus(); strings.Contains(st, "Transfer fence:") {
		t.Fatalf("FormatStatus still renders fence after ResetFailover:\n%s", st)
	}
	if info := requester.FormatInformation(); strings.Contains(info, "Transfer fence:") {
		t.Fatalf("FormatInformation still renders fence after ResetFailover:\n%s", info)
	}

	// 4. Post-ACK abort (!fenced) -> awaiting peer hold release.
	const reqPostAck = uint64(19357)
	requester.abortRequestedPeerFailover(1, reqPostAck, operatorHoldSnapshot{}, nil, false, false)
	checkStatus("post-ack unfenced", "  Transfer fence: active (transfer 19357 aborted post-ack; awaiting peer hold release")
	if err := requester.ResetFailover(1); err != nil {
		t.Fatalf("ResetFailover: %v", err)
	}
	if st := requester.FormatStatus(); strings.Contains(st, "Transfer fence:") {
		t.Fatalf("FormatStatus still renders post-ack fence after ResetFailover:\n%s", st)
	}
}
