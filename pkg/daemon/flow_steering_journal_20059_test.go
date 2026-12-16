package daemon

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"golang.org/x/sys/unix"
)

func TestFlowSteeringJournalCrashAndOverBudgetReclamation20059(t *testing.T) {
	t.Run("crash_orphans_reclaimed_while_operator_and_reused_slots_survive", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)
		journalPath := filepath.Join(t.TempDir(), "flow-steering-rules.json")

		// Preload a foreign operator-owned rule at slot 500 before xpfd starts.
		operatorTuple := flowSteerTuple{
			flowType: "tcp4",
			srcIP:    "192.0.2.10",
			dstIP:    "198.51.100.20",
			srcPort:  443,
			dstPort:  55555,
		}
		nic.mu.Lock()
		nic.activeRules["ge-0-0-1"] = map[uint32]fakeSteerRule{
			500: {iface: "ge-0-0-1", tuple: operatorTuple, queue: 0},
		}
		nic.mu.Unlock()

		now := time.Date(2026, 12, 16, 10, 45, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b1 := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b1.nowFn = func() time.Time { return now }
		b1.journalPath = journalPath
		b1.journalPIDFn = func() int { return 10001 }
		b1.journalProcStartFn = func(pid int) (uint64, error) {
			if pid == 10001 {
				return 11111, nil
			}
			return 0, os.ErrNotExist
		}
		b1.Reconcile(true, 2, []string{"ge-0-0-1"})

		// Install 2 daemon-owned rules (4 elephants on queue 0 -> 2 moved to queue 1).
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 47001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 47002, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 47003, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 47004, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b1.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 47001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 47002, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 47003, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 47004, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b1.tick(context.Background())

		// Expect 3 rules on NIC: operator rule 500 + 2 xpfd rules (100, 101).
		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 3 {
			t.Fatalf("expected 3 rules (1 operator + 2 xpfd), got %v", nic.activeRuleIDs("ge-0-0-1"))
		}

		// Simulate SIGKILL of b1 (never calls StopWithBudget). Before b2 starts,
		// suppose the operator manually replaced slot 101 with a different rule.
		reusedTuple := flowSteerTuple{
			flowType: "udp4",
			srcIP:    "203.0.113.1",
			dstIP:    "203.0.113.2",
			srcPort:  9000,
			dstPort:  9001,
		}
		nic.mu.Lock()
		nic.activeRules["ge-0-0-1"][101] = fakeSteerRule{iface: "ge-0-0-1", tuple: reusedTuple, queue: 0}
		nic.mu.Unlock()

		// Start b2 (different PID; b1 PID is dead) on the same NIC and journal path.
		b1.journalPIDFn = func() int { return 10001 }
		b1.journalProcStartFn = func(pid int) (uint64, error) {
			if pid == 10001 {
				return 11111, nil
			}
			return 0, os.ErrNotExist
		}
		b1.persistJournalSnapshot()

		b2 := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil), nil
		})
		b2.nowFn = func() time.Time { return now.Add(5 * time.Second) }
		b2.journalPath = journalPath
		b2.journalPIDFn = func() int { return 20002 }
		b2.journalProcStartFn = func(pid int) (uint64, error) {
			if pid == 20002 {
				return 22222, nil
			}
			return 0, os.ErrNotExist // PID 10001 is dead
		}
		b2.tick(context.Background())

		// Slot 100 (verified xpf orphan) MUST be deleted; slot 500 (operator) and
		// slot 101 (reused by operator with different tuple) MUST survive!
		ids := nic.activeRuleIDs("ge-0-0-1")
		if len(ids) != 2 || ids[0] != 101 || ids[1] != 500 {
			t.Fatalf("expected only slots [101, 500] to survive orphan recovery, got %v", ids)
		}
		if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
			t.Fatalf("expected empty journal removed after reconciliation, stat err=%v", err)
		}
	})

	t.Run("over_budget_stop_persists_cleanup_debt_for_next_daemon", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)
		journalPath := filepath.Join(t.TempDir(), "flow-steering-rules.json")

		now := time.Date(2026, 12, 16, 10, 50, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b1 := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b1.nowFn = func() time.Time { return now }
		b1.journalPath = journalPath
		b1.journalPIDFn = func() int { return 10001 }
		b1.journalProcStartFn = func(pid int) (uint64, error) {
			if pid == 10001 {
				return 11111, nil
			}
			return 0, os.ErrNotExist
		}
		b1.Reconcile(true, 2, []string{"ge-0-0-1"})

		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 48001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 48002, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b1.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 48001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 48002, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b1.tick(context.Background())

		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 1 {
			t.Fatalf("expected 1 rule installed, got %d", got)
		}

		// Simulate transient delete failure during shutdown cleanup so StopWithBudget
		// leaves the rule on the NIC: journal MUST retain the cleanup debt (#20059).
		nic.mu.Lock()
		nic.delErr = unix.EBUSY
		nic.mu.Unlock()
		_ = b1.StopWithBudget(time.Second)

		entries, err := loadFlowSteerJournal(journalPath)
		if err != nil || len(entries) != 1 {
			t.Fatalf("expected 1 retained debt rule in journal after failed stop delete, got %+v (err=%v)", entries, err)
		}

		// Clear transient error and start next daemon -> reclaims debt cleanly.
		nic.mu.Lock()
		nic.delErr = nil
		nic.mu.Unlock()

		b2 := newFlowSteeringBalancer(nic, nil)
		b2.nowFn = func() time.Time { return now.Add(5 * time.Second) }
		b2.journalPath = journalPath
		b2.journalPIDFn = func() int { return 20002 }
		b2.journalProcStartFn = func(pid int) (uint64, error) {
			if pid == 20002 {
				return 22222, nil
			}
			return 0, os.ErrNotExist // b1 (PID 10001) has exited
		}
		b2.tick(context.Background())

		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 0 {
			t.Fatalf("expected debt rule reclaimed by next daemon, active=%v", nic.activeRuleIDs("ge-0-0-1"))
		}
	})

	t.Run("ioctl_readRule_roundtrips_v4_v6_and_rejects_wildcard_operator_rule", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			tuple flowSteerTuple
			queue uint32
		}{
			{
				name:  "tcp4",
				tuple: flowSteerTuple{flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40001, dstPort: 5201},
				queue: 3,
			},
			{
				name:  "udp6",
				tuple: flowSteerTuple{flowType: "udp6", srcIP: "2001:db8::1", dstIP: "2001:db8::2", srcPort: 50001, dstPort: 5201},
				queue: 5,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				encoded, err := encodeRxNFCInsert(tc.tuple, tc.queue, 77)
				if err != nil {
					t.Fatalf("encodeRxNFCInsert: %v", err)
				}
				nic := &ioctlFlowSteerNIC{
					ioctlFn: func(_ string, payload []byte) (uintptr, error) {
						cmd := binary.NativeEndian.Uint32(payload[0:4])
						if cmd != ethtoolGRxClsRule {
							return 0, unix.EOPNOTSUPP
						}
						copy(payload[4:], encoded[4:])
						return 0, nil
					},
				}
				gotTup, gotQ, found, err := nic.readRule(context.Background(), "ge-0-0-1", 77)
				if err != nil || !found {
					t.Fatalf("readRule = (%+v, %d, %v, %v), want found", gotTup, gotQ, found, err)
				}
				if gotTup != tc.tuple || gotQ != tc.queue {
					t.Fatalf("readRule mismatch: got (%+v, %d) want (%+v, %d)", gotTup, gotQ, tc.tuple, tc.queue)
				}
			})
		}

		// A subnet-wildcarded operator rule (partial IP mask) MUST NOT decode as xpf-owned.
		encoded, err := encodeRxNFCInsert(flowSteerTuple{
			flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 40001, dstPort: 5201,
		}, 1, 88)
		if err != nil {
			t.Fatal(err)
		}
		encoded[ethtoolFSMUOff+ethtoolIP4SrcRelOff+3] = 0x00 // /24 wildcard mask
		if _, _, ok := decodeRxNFCRule(encoded); ok {
			t.Fatal("wildcard-masked operator rule must not match xpf exact 5-tuple decoder")
		}
	})

	t.Run("unreconciled_stop_preserves_crash_journal_and_empty_flowtype_fails_closed", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)
		journalPath := filepath.Join(t.TempDir(), "flow-steering-rules.json")

		now := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
		liveTuple := flowSteerTuple{
			flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 49001, dstPort: 5201,
		}
		opTuple := flowSteerTuple{
			flowType: "tcp4", srcIP: "198.51.100.1", dstIP: "198.51.100.2", srcPort: 443, dstPort: 12345,
		}
		nic.mu.Lock()
		nic.activeRules["ge-0-0-1"] = map[uint32]fakeSteerRule{
			100: {iface: "ge-0-0-1", tuple: liveTuple, queue: 1},
			101: {iface: "ge-0-0-1", tuple: opTuple, queue: 0},
		}
		nic.mu.Unlock()

		// Write a dead-owner journal with one valid orphan (100) and one
		// incomplete/empty-FlowType entry (101) that MUST fail closed.
		if err := saveFlowSteerJournal(journalPath, 10001, 11111, now, []flowSteerJournalRule{
			{
				Iface: "ge-0-0-1", RuleID: 100, FlowType: "tcp4",
				SrcIP: "10.0.1.10", SrcPort: 49001, DstIP: "10.0.2.20", DstPort: 5201, TargetQueue: 1,
			},
			{
				Iface: "ge-0-0-1", RuleID: 101, FlowType: "", TargetQueue: 0,
			},
		}); err != nil {
			t.Fatalf("saveFlowSteerJournal: %v", err)
		}

		// Calling StopWithBudget BEFORE reconcileJournalOrphans runs MUST NOT
		// wipe the on-disk crash journal (#20059).
		bEarlyStop := newFlowSteeringBalancer(nic, nil)
		bEarlyStop.journalPath = journalPath
		bEarlyStop.StopWithBudget(time.Second)

		entries, err := loadFlowSteerJournal(journalPath)
		if err != nil || len(entries) != 2 {
			t.Fatalf("unreconciled StopWithBudget wiped crash journal: entries=%+v err=%v", entries, err)
		}

		// Live-owner PID refusal: if PID 10001 with start 11111 is still alive,
		// bLive MUST refuse to delete either rule or clear the journal.
		bLive := newFlowSteeringBalancer(nic, nil)
		bLive.journalPath = journalPath
		bLive.journalPIDFn = func() int { return 20002 }
		bLive.journalProcStartFn = func(pid int) (uint64, error) {
			if pid == 10001 {
				return 11111, nil // owner still alive
			}
			return 22222, nil
		}
		bLive.tick(context.Background())
		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 2 {
			t.Fatalf("live-owner journal rules must not be deleted, active=%v", nic.activeRuleIDs("ge-0-0-1"))
		}

		// Once PID 10001 is dead, bDead reclaims ONLY verified slot 100 and
		// fails closed on empty-FlowType slot 101 (leaving slot 101 intact).
		bDead := newFlowSteeringBalancer(nic, nil)
		bDead.journalPath = journalPath
		bDead.journalPIDFn = func() int { return 20002 }
		bDead.journalProcStartFn = func(pid int) (uint64, error) {
			if pid == 20002 {
				return 22222, nil
			}
			return 0, os.ErrNotExist
		}
		bDead.tick(context.Background())
		ids := nic.activeRuleIDs("ge-0-0-1")
		if len(ids) != 1 || ids[0] != 101 {
			t.Fatalf("expected verified slot 100 reclaimed and incomplete slot 101 preserved (fail-closed), got %v", ids)
		}
	})

	t.Run("orphan_cleaner_preserves_same_process_live_journal_and_cas_rejects_stale_commit", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)
		journalPath := filepath.Join(t.TempDir(), "flow-steering-rules.json")
		now := time.Date(2026, 12, 16, 11, 20, 0, 0, time.UTC)

		liveTuple := flowSteerTuple{
			flowType: "tcp4", srcIP: "10.0.1.10", dstIP: "10.0.2.20", srcPort: 49501, dstPort: 5201,
		}
		orphanTuple := flowSteerTuple{
			flowType: "tcp4", srcIP: "10.0.1.11", dstIP: "10.0.2.21", srcPort: 49502, dstPort: 5201,
		}
		nic.mu.Lock()
		nic.activeRules["ge-0-0-1"] = map[uint32]fakeSteerRule{
			100: {iface: "ge-0-0-1", tuple: orphanTuple, queue: 1},
			200: {iface: "ge-0-0-1", tuple: liveTuple, queue: 1},
		}
		nic.mu.Unlock()

		// Part A: same-process live owner (PID 30003) owns the journal. A detached
		// orphanCleaner running in the SAME process MUST skip reclamation instead
		// of deleting live rules owned by d.flowSteering (#20059).
		if err := saveFlowSteerJournal(journalPath, 30003, 33333, now, []flowSteerJournalRule{
			{
				Iface: "ge-0-0-1", RuleID: 200, FlowType: "tcp4",
				SrcIP: "10.0.1.10", SrcPort: 49501, DstIP: "10.0.2.20", DstPort: 5201, TargetQueue: 1,
			},
		}); err != nil {
			t.Fatalf("saveFlowSteerJournal(live): %v", err)
		}

		sameProcCleaner := newFlowSteeringBalancer(nic, nil)
		sameProcCleaner.journalPath = journalPath
		sameProcCleaner.journalPIDFn = func() int { return 30003 }
		sameProcCleaner.journalProcStartFn = func(pid int) (uint64, error) {
			if pid == 30003 {
				return 33333, nil
			}
			return 0, os.ErrNotExist
		}
		sameProcCleaner.reconcileJournalOrphans(context.Background())

		if got := nic.activeRuleIDs("ge-0-0-1"); len(got) != 2 {
			t.Fatalf("same-process orphanCleaner deleted live-owned rules: active=%v", got)
		}
		entries, err := loadFlowSteerJournal(journalPath)
		if err != nil || len(entries) != 1 || entries[0].RuleID != 200 {
			t.Fatalf("same-process orphanCleaner disturbed live journal: entries=%+v err=%v", entries, err)
		}

		// Part B: orphanCleaner loads a dead-owner journal (PID 10001), and while
		// orphanCleaner is deleting slot 100, a live balancer overwrites the journal
		// with a newer (PID 30003, EpochNS) snapshot. The finishing CAS commit MUST
		// see the mismatch and preserve the newer live-owner journal (#20059).
		if err := saveFlowSteerJournal(journalPath, 10001, 11111, now, []flowSteerJournalRule{
			{
				Iface: "ge-0-0-1", RuleID: 100, FlowType: "tcp4",
				SrcIP: "10.0.1.11", SrcPort: 49502, DstIP: "10.0.2.21", DstPort: 5201, TargetQueue: 1,
			},
		}); err != nil {
			t.Fatalf("saveFlowSteerJournal(dead): %v", err)
		}

		racingNIC := &deleteHookFlowSteerNIC{
			fakeFlowSteerNIC: nic,
			onDelete: func(iface string, ruleID uint32) {
				if ruleID == 100 {
					_ = saveFlowSteerJournal(journalPath, 30003, 33333, now.Add(time.Second), []flowSteerJournalRule{
						{
							Iface: "ge-0-0-1", RuleID: 200, FlowType: "tcp4",
							SrcIP: "10.0.1.10", SrcPort: 49501, DstIP: "10.0.2.20", DstPort: 5201, TargetQueue: 1,
						},
					})
				}
			},
		}
		cleaner := newFlowSteeringBalancer(racingNIC, nil)
		cleaner.nowFn = func() time.Time { return now.Add(2 * time.Second) }
		cleaner.journalPath = journalPath
		cleaner.journalPIDFn = func() int { return 30003 }
		cleaner.journalProcStartFn = func(pid int) (uint64, error) {
			if pid == 30003 {
				return 33333, nil
			}
			return 0, os.ErrNotExist // PID 10001 is dead
		}
		cleaner.reconcileJournalOrphans(context.Background())

		// Dead orphan 100 was reclaimed, live rule 200 survives, AND the newer
		// live-owner journal (PID 30003, RuleID 200) was NOT wiped by CAS commit.
		ids := nic.activeRuleIDs("ge-0-0-1")
		if len(ids) != 1 || ids[0] != 200 {
			t.Fatalf("expected only live slot 200 remaining, got %v", ids)
		}
		jf, exists, err := loadFlowSteerJournalFile(journalPath)
		if err != nil || !exists || jf.PID != 30003 || len(jf.Rules) != 1 || jf.Rules[0].RuleID != 200 {
			t.Fatalf("expected newer live-owner journal preserved by CAS commit, got exists=%v jf=%+v err=%v", exists, jf, err)
		}
	})
}

type deleteHookFlowSteerNIC struct {
	*fakeFlowSteerNIC
	onDelete func(iface string, ruleID uint32)
}

func (h *deleteHookFlowSteerNIC) deleteRule(ctx context.Context, iface string, ruleID uint32) error {
	if h.onDelete != nil {
		h.onDelete(iface, ruleID)
	}
	return h.fakeFlowSteerNIC.deleteRule(ctx, iface, ruleID)
}
