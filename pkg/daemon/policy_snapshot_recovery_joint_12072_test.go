package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"golang.org/x/sync/semaphore"
)

type policySnapshotRecoveryDP12072 struct {
	*policyInvalTestDP
	manager *dpuserspace.Manager
}

func (d *policySnapshotRecoveryDP12072) Manager() *dpuserspace.Manager {
	return d.manager
}

func (d *policySnapshotRecoveryDP12072) ListSessionsByPolicy(
	req dpuserspace.SessionPolicyListRequest,
) (dpuserspace.ControlResponse, error) {
	return d.manager.ListSessionsByPolicy(req)
}

type policyIncompleteRealDP15162 struct {
	*policySnapshotRecoveryDP12072
	deleteCalls [][]dpuserspace.SessionPolicyMatch
}

func (d *policyIncompleteRealDP15162) DeletePolicySessions(
	matches []dpuserspace.SessionPolicyMatch,
) (dpuserspace.PolicyDeleteResult, error) {
	d.deleteCalls = append(d.deleteCalls, append([]dpuserspace.SessionPolicyMatch(nil), matches...))
	return dpuserspace.PolicyDeleteResult{Applied: len(matches)}, nil
}

// #15162: the daemon's commit-time capture over the REAL Manager must
// revoke the rows of a terminal incomplete READ (complete=false) instead
// of discarding them when ListSessionsByPolicy hard-errors.
func TestDaemonCaptureIncompleteReadDeletesPartial15162(t *testing.T) {
	dir, err := os.MkdirTemp("", "x15162")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "control.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	oldCfg := twoPolicyConfig([]string{"p-first", "tmp", "web"}, nil)
	newCfg := twoPolicyConfig([]string{"p-first", "web"}, nil)
	tmpID := dpuserspace.PolicyIDsByStableKey(oldCfg)["trust->untrust/tmp"]
	if tmpID == 0 {
		t.Fatal("precondition: tmp policy id must be non-zero")
	}
	mk := func(port uint16, id uint64) dpuserspace.SessionPolicyMatch {
		return dpuserspace.SessionPolicyMatch{
			AddrFamily: 4, PolicyID: tmpID, ExpectedRTFlowSessionID: id,
			Tuple: dpuserspace.SessionPolicyTuple{
				AddrFamily: 4, Protocol: 6, SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
				SrcPort: port, DstPort: 80,
			},
		}
	}
	want := []dpuserspace.SessionPolicyMatch{mk(40001, 0xA1), mk(40002, 0xB1), mk(40003, 0xC1)}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var req dpuserspace.ControlRequest
				if json.NewDecoder(conn).Decode(&req) != nil {
					return
				}
				resp := dpuserspace.ControlResponse{OK: true, SessionPolicyComplete: true}
				if req.SessionPolicyList != nil {
					resp = dpuserspace.ControlResponse{
						OK: true, SessionPolicyComplete: false,
						SessionPolicyMatches:         want,
						SessionPolicyPerWorkerErrors: []string{"worker-1:dead"},
					}
				}
				_ = json.NewEncoder(conn).Encode(resp)
			}()
		}
	}()

	fixture := dpuserspace.NewPolicySnapshotRecoveryFixtureForTest(oldCfg, newCfg, socket)
	base := &policySnapshotRecoveryDP12072{
		policyInvalTestDP: &policyInvalTestDP{appliedConfig: oldCfg},
		manager:           fixture.ManagerForTest(),
	}
	dp := &policyIncompleteRealDP15162{policySnapshotRecoveryDP12072: base}
	d := &Daemon{applySem: semaphore.NewWeighted(1)}
	d.setDataplane(dp)
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	defer d.applySem.Release(1)
	d.armPolicyInvalidationPlan(oldCfg, newCfg)
	d.capturePolicyInvalidationLocked(newCfg)
	capture := d.policyInvalidationCapture
	if capture == nil {
		t.Fatal("capture missing")
	}
	if capture.readErr == nil {
		t.Fatal("incomplete READ must surface readErr")
	}
	if len(capture.deleted.policy) != 3 {
		t.Fatalf("captured %d policy matches, want 3 (partial beats zero)", len(capture.deleted.policy))
	}
	if err := d.deleteInvalidatedSessions(capture.deleted, dataplane.DeleteReasonPolicyDeleted, "deleted"); err != nil {
		t.Fatalf("delete captured partial: %v", err)
	}
	if len(dp.deleteCalls) != 1 || len(dp.deleteCalls[0]) != 3 {
		t.Fatalf("DeletePolicySessions calls = %v, want one call with 3 matches", dp.deleteCalls)
	}
	for i, m := range dp.deleteCalls[0] {
		if m.ExpectedRTFlowSessionID != want[i].ExpectedRTFlowSessionID {
			t.Fatalf("deleted match %d id = %x, want %x", i, m.ExpectedRTFlowSessionID, want[i].ExpectedRTFlowSessionID)
		}
	}
}

// #19420: daemon prepublish capture + invalidation over the REAL Manager must
// reconstruct and delete >8192 matching sessions across 3+ rotated-token pages
// (4096 + 4096 + 808 = 9000) with zero error.
func TestDaemonCaptureMultiPage3PlusDeletesAll19420(t *testing.T) {
	dir, err := os.MkdirTemp("", "x19420")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "control.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	oldCfg := twoPolicyConfig([]string{"p-first", "tmp", "web"}, nil)
	newCfg := twoPolicyConfig([]string{"p-first", "web"}, nil)
	tmpID := dpuserspace.PolicyIDsByStableKey(oldCfg)["trust->untrust/tmp"]
	if tmpID == 0 {
		t.Fatal("precondition: tmp policy id must be non-zero")
	}
	const totalRows = 9000
	const pageRows = 4096
	all := make([]dpuserspace.SessionPolicyMatch, totalRows)
	for i := 0; i < totalRows; i++ {
		all[i] = dpuserspace.SessionPolicyMatch{
			AddrFamily: 4, PolicyID: tmpID, ExpectedRTFlowSessionID: uint64(i + 1),
			Tuple: dpuserspace.SessionPolicyTuple{
				AddrFamily: 4, Protocol: 6, SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
				SrcPort: uint16(10000 + i), DstPort: 80,
			},
		}
	}

	var pagesServed atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var req dpuserspace.ControlRequest
				if json.NewDecoder(conn).Decode(&req) != nil {
					return
				}
				resp := dpuserspace.ControlResponse{OK: true, SessionPolicyComplete: true}
				if req.SessionPolicyList != nil {
					pagesServed.Add(1)
					switch req.SessionPolicyList.Continuation {
					case "":
						resp = dpuserspace.ControlResponse{
							OK:                        true,
							SessionPolicyMatches:      all[:pageRows],
							SessionPolicyContinuation: "policy-0000000000000000",
						}
					case "policy-0000000000000000":
						resp = dpuserspace.ControlResponse{
							OK:                        true,
							SessionPolicyMatches:      all[pageRows : 2*pageRows],
							SessionPolicyContinuation: "policy-0000000000000001",
						}
					case "policy-0000000000000001":
						resp = dpuserspace.ControlResponse{
							OK:                    true,
							SessionPolicyMatches:  all[2*pageRows:],
							SessionPolicyComplete: true,
						}
					default:
						resp = dpuserspace.ControlResponse{
							OK:                           true,
							SessionPolicyComplete:        false,
							SessionPolicyPerWorkerErrors: []string{"stale-capture"},
						}
					}
				}
				_ = json.NewEncoder(conn).Encode(resp)
			}()
		}
	}()

	fixture := dpuserspace.NewPolicySnapshotRecoveryFixtureForTest(oldCfg, newCfg, socket)
	base := &policySnapshotRecoveryDP12072{
		policyInvalTestDP: &policyInvalTestDP{appliedConfig: oldCfg},
		manager:           fixture.ManagerForTest(),
	}
	dp := &policyIncompleteRealDP15162{policySnapshotRecoveryDP12072: base}
	d := &Daemon{applySem: semaphore.NewWeighted(1)}
	d.setDataplane(dp)
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	defer d.applySem.Release(1)
	d.armPolicyInvalidationPlan(oldCfg, newCfg)
	d.capturePolicyInvalidationLocked(newCfg)
	capture := d.policyInvalidationCapture
	if capture == nil {
		t.Fatal("capture missing")
	}
	if capture.readErr != nil {
		t.Fatalf("multi-page READ must succeed, got readErr=%v", capture.readErr)
	}
	if capture.deleted.enumFailed {
		t.Fatal("multi-page READ must not mark enumFailed")
	}
	if len(capture.deleted.policy) != totalRows {
		t.Fatalf("captured %d matches, want %d", len(capture.deleted.policy), totalRows)
	}
	if err := d.deleteInvalidatedSessions(capture.deleted, dataplane.DeleteReasonPolicyDeleted, "deleted"); err != nil {
		t.Fatalf("delete captured sessions: %v", err)
	}
	if len(dp.deleteCalls) != 1 {
		t.Fatalf("DeletePolicySessions got %d calls, want 1", len(dp.deleteCalls))
	}
	if len(dp.deleteCalls[0]) != totalRows {
		t.Fatalf("DeletePolicySessions deleted %d rows, want %d", len(dp.deleteCalls[0]), totalRows)
	}
	if got := pagesServed.Load(); got != 3 {
		t.Fatalf("helper served %d pages, want 3", got)
	}
}

func TestDeferredLostACKNeighborInterleavingFourCells12072(t *testing.T) {
	for _, debtGeneration := range []uint64{0, 7} {
		for _, neighborChange := range []bool{false, true} {
			t.Run(fmt.Sprintf("debt_%d_neighbor_change_%t", debtGeneration, neighborChange), func(t *testing.T) {
				sockdir, err := os.MkdirTemp("", "r5-")
				if err != nil {
					t.Fatal(err)
				}
				socket := filepath.Join(sockdir, "control.sock")
				ln, err := net.Listen("unix", socket)
				if err != nil {
					_ = os.RemoveAll(sockdir)
					t.Fatal(err)
				}
				var reads atomic.Int32
				serverDone := make(chan struct{})
				go func() {
					defer close(serverDone)
					for {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						var req dpuserspace.ControlRequest
						if json.NewDecoder(conn).Decode(&req) == nil {
							if req.SessionPolicyList != nil {
								reads.Add(1)
							}
							_ = json.NewEncoder(conn).Encode(dpuserspace.ControlResponse{
								OK: true, SessionPolicyComplete: true,
							})
						}
						_ = conn.Close()
					}
				}()
				t.Cleanup(func() {
					_ = ln.Close()
					<-serverDone
					_ = os.RemoveAll(sockdir)
				})

				oldCfg := twoPolicyConfig([]string{"p-first", "a", "web"}, nil)
				nextCfg := twoPolicyConfig([]string{"p-first", "web"}, nil)
				fixture := dpuserspace.NewPolicySnapshotRecoveryFixtureForTest(oldCfg, nextCfg, socket)
				d := &Daemon{applySem: semaphore.NewWeighted(1)}
				d.setDataplane(&policySnapshotRecoveryDP12072{
					policyInvalTestDP: &policyInvalTestDP{},
					manager:           fixture.ManagerForTest(),
				})

				if err := d.applySem.Acquire(context.Background(), 1); err != nil {
					t.Fatal(err)
				}
				d.armPolicyInvalidationPlan(oldCfg, nextCfg)
				d.capturePolicyInvalidationLocked(nextCfg)
				capture := d.policyInvalidationCapture
				if capture == nil || capture.readErr != nil || capture.v4Err != nil || capture.v6Err != nil ||
					capture.deleted.enumFailed || capture.modified.enumFailed || capture.deflt.enumFailed {
					d.applySem.Release(1)
					t.Fatalf("initial prepublish capture was incomplete: %+v", capture)
				}
				d.notePolicyInvalidationPublish(nextCfg, debtGeneration)
				d.applySem.Release(1)

				prepublishCalls, unknownCalls := 0, 0
				manager := fixture.ManagerForTest()
				manager.SetPolicySnapshotPrePublisher(func(generation uint64) error {
					prepublishCalls++
					if manager.PolicyReadConfig() == nil {
						unknownCalls++
					}
					return d.capturePolicyInvalidationBeforeDeferredPublish(generation)
				})
				fixture.ScriptLostNextApplyAckForTest()
				prepared, err := fixture.TickForTest()
				state := fixture.StateForTest()
				if !prepared || err == nil || state.Sends != 1 || !state.Unknown || !state.Pending ||
					!state.CtrlHeld || state.CtrlEnabled != 0 || state.Stamp != 7 || prepublishCalls != 1 {
					t.Fatalf("lost-ACK setup: prepared=%v err=%v state=%+v prepublish=%d",
						prepared, err, state, prepublishCalls)
				}

				beforeCaptures, beforeReads := prepublishCalls, reads.Load()
				if neighborChange {
					fixture.RegenerateNeighborForTest()
					state = fixture.StateForTest()
					if state.NeighborSends != 1 || state.Retained != 8 || state.Stamp != 7 {
						t.Fatalf("actual neighbor refresh did not advance retained generation: %+v", state)
					}
				}
				for turn := 1; turn <= 3; turn++ {
					prepared, err = fixture.TickForTest()
					if err != nil {
						t.Errorf("healthy recovery turn %d: prepared=%v err=%v", turn, prepared, err)
					}
				}

				state = fixture.StateForTest()
				wantGeneration := uint64(7)
				if neighborChange {
					wantGeneration = 8
				}
				if state.Sends != 2 || state.Unknown || state.Pending || state.CtrlHeld || state.CtrlEnabled != 1 ||
					state.Published != wantGeneration || state.Retained != wantGeneration ||
					manager.PolicyReadConfig() != nextCfg {
					t.Errorf("deferred snapshot did not recover: state=%+v policyAuthority=%p want=%p",
						state, manager.PolicyReadConfig(), nextCfg)
				}
				if got := reads.Load(); got != beforeReads {
					t.Errorf("recovery issued a fresh positional SessionPolicyList: reads %d -> %d", beforeReads, got)
				}
				if !neighborChange && (prepublishCalls != beforeCaptures || unknownCalls != 0) {
					t.Errorf("unchanged generation unexpectedly recaptured: calls %d -> %d, unknown calls %d",
						beforeCaptures, prepublishCalls, unknownCalls)
				}
			})
		}
	}
}
