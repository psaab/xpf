// Package daemon implements the xpf daemon lifecycle.
//
// This file implements crash-resilient ownership journaling and startup orphan
// reconciliation for hardware SIOCETHTOOL ntuple flow-steering rules (#20059).
// Because NIC ntuple rules survive xpfd SIGKILL/OOM or over-budget shutdown
// cleanup, persisting (iface, rule_id, 5-tuple, target_queue) alongside the
// owning (PID, PIDStart) under /run with cross-process flock and parent-dir
// fsync allows the next daemon to prove the prior owner is dead and verify
// exact slot ownership via ETHTOOL_GRXCLSRULE before reclaiming orphans while
// leaving operator rules untouched.
package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/nicjournal"
	"golang.org/x/sys/unix"
)

const (
	defaultFlowSteerJournalPath = "/run/xpf/flow-steering-rules.json"
	flowSteerJournalVersion     = 1
)

type flowSteerJournalRule struct {
	Iface       string `json:"iface"`
	RuleID      uint32 `json:"rule_id"`
	FlowType    string `json:"flow_type"`
	SrcIP       string `json:"src_ip"`
	SrcPort     uint16 `json:"src_port"`
	DstIP       string `json:"dst_ip"`
	DstPort     uint16 `json:"dst_port"`
	TargetQueue uint32 `json:"target_queue"`
}

func (r flowSteerJournalRule) tuple() flowSteerTuple {
	return flowSteerTuple{
		flowType: r.FlowType,
		srcIP:    r.SrcIP,
		dstIP:    r.DstIP,
		srcPort:  r.SrcPort,
		dstPort:  r.DstPort,
	}
}

// hasVerifiableIdentity returns true iff the journal record carries a complete
// 5-tuple identity that can be proven against ETHTOOL_GRXCLSRULE. Incomplete
// records fail closed so startup recovery can never blindly delete a foreign
// operator slot (#20059).
func (r flowSteerJournalRule) hasVerifiableIdentity() bool {
	return r.Iface != "" &&
		r.FlowType != "" &&
		r.SrcIP != "" &&
		r.DstIP != "" &&
		r.SrcPort != 0 &&
		r.DstPort != 0
}

type flowSteerJournalFile struct {
	Version   int                    `json:"version"`
	PID       int                    `json:"pid"`
	PIDStart  uint64                 `json:"pid_start,omitempty"`
	EpochNS   int64                  `json:"epoch_unix_ns"`
	UpdatedAt time.Time              `json:"updated_at"`
	Rules     []flowSteerJournalRule `json:"rules,omitempty"`
}

func readFlowSteerProcStartTime(pid int) (uint64, error) {
	if pid <= 0 {
		return 0, errors.New("invalid pid")
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	return nicjournal.ParseProcStatStartTime(string(b))
}

func withFlowSteerJournalLock(path string, exclusive bool, fn func() error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("flow-steering journal mkdir %q: %w", dir, err)
	}
	lockPath := path + ".lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("flow-steering journal open lock %q: %w", lockPath, err)
	}
	defer func() { _ = lf.Close() }()

	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if err := unix.Flock(int(lf.Fd()), how); err != nil {
		return fmt.Errorf("flow-steering journal flock %q: %w", lockPath, err)
	}
	defer func() { _ = unix.Flock(int(lf.Fd()), unix.LOCK_UN) }()
	return fn()
}

func syncFlowSteerJournalDir(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	return errors.Join(syncErr, closeErr)
}

func readFlowSteerJournalUnlocked(path string) (flowSteerJournalFile, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return flowSteerJournalFile{}, false, nil
	}
	if err != nil {
		return flowSteerJournalFile{}, false, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return flowSteerJournalFile{}, false, nil
	}
	var jf flowSteerJournalFile
	if err := json.Unmarshal(raw, &jf); err != nil {
		return flowSteerJournalFile{}, false, err
	}
	return jf, true, nil
}

func loadFlowSteerJournalFile(path string) (flowSteerJournalFile, bool, error) {
	if path == "" {
		return flowSteerJournalFile{}, false, nil
	}
	var (
		jf     flowSteerJournalFile
		exists bool
	)
	err := withFlowSteerJournalLock(path, false, func() error {
		var readErr error
		jf, exists, readErr = readFlowSteerJournalUnlocked(path)
		return readErr
	})
	return jf, exists, err
}

func loadFlowSteerJournal(path string) ([]flowSteerJournalRule, error) {
	jf, _, err := loadFlowSteerJournalFile(path)
	if err != nil {
		return nil, err
	}
	return jf.Rules, nil
}

func writeFlowSteerJournalUnlocked(path string, pid int, pidStart uint64, now time.Time, rules []flowSteerJournalRule) error {
	dir := filepath.Dir(path)
	if len(rules) == 0 {
		if err := os.Remove(path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		return syncFlowSteerJournalDir(dir)
	}
	sorted := append([]flowSteerJournalRule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Iface != sorted[j].Iface {
			return sorted[i].Iface < sorted[j].Iface
		}
		return sorted[i].RuleID < sorted[j].RuleID
	})
	jf := flowSteerJournalFile{
		Version:   flowSteerJournalVersion,
		PID:       pid,
		PIDStart:  pidStart,
		EpochNS:   now.UTC().UnixNano(),
		UpdatedAt: now.UTC(),
		Rules:     sorted,
	}
	data, err := json.MarshalIndent(jf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%d.%s", filepath.Base(path), os.Getpid(), hex.EncodeToString(rnd[:])))
	fd, err := unix.Open(tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncFlowSteerJournalDir(dir)
}

func saveFlowSteerJournal(path string, pid int, pidStart uint64, now time.Time, rules []flowSteerJournalRule) error {
	if path == "" {
		return nil
	}
	return withFlowSteerJournalLock(path, true, func() error {
		return writeFlowSteerJournalUnlocked(path, pid, pidStart, now, rules)
	})
}

// commitReconciledFlowSteerJournal atomically removes or replaces the journal
// under exclusive flock ONLY IF the on-disk (PID, PIDStart, EpochNS) still
// matches expected, preventing an asynchronous orphan cleaner from clobbering a
// newer journal written by a live balancer (#20059).
func commitReconciledFlowSteerJournal(path string, expected flowSteerJournalFile, pid int, pidStart uint64, now time.Time, rules []flowSteerJournalRule) (bool, error) {
	if path == "" {
		return false, nil
	}
	committed := false
	err := withFlowSteerJournalLock(path, true, func() error {
		cur, exists, err := readFlowSteerJournalUnlocked(path)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		if cur.PID != expected.PID || cur.PIDStart != expected.PIDStart || cur.EpochNS != expected.EpochNS {
			return nil
		}
		if err := writeFlowSteerJournalUnlocked(path, pid, pidStart, now, rules); err != nil {
			return err
		}
		committed = true
		return nil
	})
	return committed, err
}

func (b *flowSteeringBalancer) currentOwnerIdentity() (int, uint64) {
	pidFn := b.journalPIDFn
	if pidFn == nil {
		pidFn = os.Getpid
	}
	procFn := b.journalProcStartFn
	if procFn == nil {
		procFn = readFlowSteerProcStartTime
	}
	pid := pidFn()
	start, _ := procFn(pid)
	return pid, start
}

func (b *flowSteeringBalancer) journalOwnerAlive(pid int, recordedStart uint64) bool {
	if pid <= 0 || recordedStart == 0 {
		return false
	}
	procFn := b.journalProcStartFn
	if procFn == nil {
		procFn = readFlowSteerProcStartTime
	}
	nowStart, err := procFn(pid)
	if err != nil {
		return false
	}
	return nowStart == recordedStart
}

func (b *flowSteeringBalancer) snapshotJournalRulesLocked() []flowSteerJournalRule {
	type ruleKey struct {
		iface  string
		ruleID uint32
	}
	seen := make(map[ruleKey]struct{})
	var out []flowSteerJournalRule
	for iface, rules := range b.managedRules {
		for tup, rule := range rules {
			k := ruleKey{iface: iface, ruleID: rule.ruleID}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, flowSteerJournalRule{
				Iface:       iface,
				RuleID:      rule.ruleID,
				FlowType:    tup.flowType,
				SrcIP:       tup.srcIP,
				SrcPort:     tup.srcPort,
				DstIP:       tup.dstIP,
				DstPort:     tup.dstPort,
				TargetQueue: rule.targetQueue,
			})
		}
	}
	for _, del := range b.pendingDeletes {
		k := ruleKey{iface: del.iface, ruleID: del.ruleID}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, flowSteerJournalRule{
			Iface:       del.iface,
			RuleID:      del.ruleID,
			FlowType:    del.tuple.flowType,
			SrcIP:       del.tuple.srcIP,
			SrcPort:     del.tuple.srcPort,
			DstIP:       del.tuple.dstIP,
			DstPort:     del.tuple.dstPort,
			TargetQueue: del.targetQueue,
		})
	}
	return out
}

// persistJournalSnapshot writes all currently owned (managed + pending-delete)
// rules atomically to b.journalPath off stateMu (#20059). Refuses to overwrite
// or delete an on-disk journal before startup reconciliation has succeeded.
func (b *flowSteeringBalancer) persistJournalSnapshot() {
	if b == nil {
		return
	}
	b.stateMu.Lock()
	path := b.journalPath
	reconciled := b.journalReconciled
	if path == "" || !reconciled {
		b.stateMu.Unlock()
		return
	}
	rules := b.snapshotJournalRulesLocked()
	b.stateMu.Unlock()

	pid, pidStart := b.currentOwnerIdentity()
	b.journalMu.Lock()
	defer b.journalMu.Unlock()
	if err := saveFlowSteerJournal(path, pid, pidStart, b.now(), rules); err != nil {
		slog.Debug("flow-steering: failed to persist rule journal", "path", path, "err", err)
	}
}

// persistRemainingDeletes saves un-deleted rules after StopWithBudget times out
// or encounters transient delete errors so the next daemon reclaims them (#20059).
// Never wipes an un-reconciled prior crash journal if StopWithBudget runs
// before reconcileJournalOrphans completed.
func (b *flowSteeringBalancer) persistRemainingDeletes(remaining []pendingRuleDelete) {
	if b == nil {
		return
	}
	b.stateMu.Lock()
	path := b.journalPath
	reconciled := b.journalReconciled
	b.stateMu.Unlock()
	if path == "" || !reconciled {
		return
	}
	rules := make([]flowSteerJournalRule, 0, len(remaining))
	for _, del := range remaining {
		rules = append(rules, flowSteerJournalRule{
			Iface:       del.iface,
			RuleID:      del.ruleID,
			FlowType:    del.tuple.flowType,
			SrcIP:       del.tuple.srcIP,
			SrcPort:     del.tuple.srcPort,
			DstIP:       del.tuple.dstIP,
			DstPort:     del.tuple.dstPort,
			TargetQueue: del.targetQueue,
		})
	}
	pid, pidStart := b.currentOwnerIdentity()
	b.journalMu.Lock()
	defer b.journalMu.Unlock()
	if err := saveFlowSteerJournal(path, pid, pidStart, b.now(), rules); err != nil {
		slog.Warn("flow-steering: failed to persist shutdown cleanup debt", "path", path, "err", err)
	}
}

// reconcileJournalOrphans runs once on startup to verify and reclaim any ntuple
// rules left behind by a crashed or over-budget-stopped prior daemon (#20059).
// Verifies prior owner PID/PIDStart death under cross-process flock and proves
// exact (tuple, targetQueue) ownership via ETHTOOL_GRXCLSRULE before deleting,
// failing closed on incomplete entries or unreadable journals so operator rules
// and live sibling daemons are never disturbed.
func (b *flowSteeringBalancer) reconcileJournalOrphans(ctx context.Context) {
	if b == nil {
		return
	}
	b.stateMu.Lock()
	if b.journalReconciled || b.journalPath == "" {
		b.stateMu.Unlock()
		return
	}
	path := b.journalPath
	b.stateMu.Unlock()

	b.journalMu.Lock()
	jf, exists, err := loadFlowSteerJournalFile(path)
	b.journalMu.Unlock()
	if err != nil {
		slog.Warn("flow-steering: failed to load prior rule journal, retaining for retry", "path", path, "err", err)
		return
	}

	if exists && len(jf.Rules) > 0 && jf.PID > 0 && jf.PIDStart > 0 {
		if b.journalOwnerAlive(jf.PID, jf.PIDStart) {
			slog.Info("flow-steering: skipping rule journal owned by live process",
				"path", path, "owner_pid", jf.PID)
			return
		}
	}

	// Latch journalReconciled ONLY after the journal load succeeded and any
	// live foreign owner check cleared (#20059).
	b.stateMu.Lock()
	b.journalReconciled = true
	b.stateMu.Unlock()

	entries := jf.Rules
	if len(entries) == 0 {
		return
	}

	reader, canVerify := b.nic.(flowSteerRuleReader)
	var retryDeletes []pendingRuleDelete
	reclaimed := 0
	skippedForeign := 0
	skippedUnverifiable := 0

	for i, entry := range entries {
		if ctx != nil && ctx.Err() != nil {
			for _, rem := range entries[i:] {
				retryDeletes = append(retryDeletes, pendingRuleDelete{
					iface:       rem.Iface,
					ruleID:      rem.RuleID,
					tuple:       rem.tuple(),
					targetQueue: rem.TargetQueue,
				})
			}
			break
		}
		if !entry.hasVerifiableIdentity() || !canVerify {
			// Fail closed: never delete a NIC slot without a complete 5-tuple
			// identity and live ETHTOOL_GRXCLSRULE verification (#20059).
			skippedUnverifiable++
			slog.Warn("flow-steering: skipping unverifiable journaled ntuple entry (fail-closed)",
				"iface", entry.Iface, "rule_id", entry.RuleID, "can_verify", canVerify)
			continue
		}

		liveTuple, liveQueue, found, readErr := reader.readRule(ctx, entry.Iface, entry.RuleID)
		if readErr != nil {
			if isEthtoolPermanentUnsupportedErr(readErr) || isEthtoolRuleAbsentErr(readErr) {
				continue
			}
			// Transient read error: retain for retry without blindly deleting.
			retryDeletes = append(retryDeletes, pendingRuleDelete{
				iface:       entry.Iface,
				ruleID:      entry.RuleID,
				tuple:       entry.tuple(),
				targetQueue: entry.TargetQueue,
				retries:     1,
				nextAttempt: b.now().Add(flowSteerDeleteRetryInit),
			})
			continue
		}
		if !found {
			continue
		}
		if liveTuple != entry.tuple() || liveQueue != entry.TargetQueue {
			skippedForeign++
			slog.Info("flow-steering: skipping journaled ntuple slot now occupied by non-matching rule",
				"iface", entry.Iface, "rule_id", entry.RuleID)
			continue
		}

		delErr := b.nic.deleteRule(ctx, entry.Iface, entry.RuleID)
		if delErr == nil {
			reclaimed++
			continue
		}
		if isEthtoolRuleAbsentErr(delErr) || isEthtoolPermanentUnsupportedErr(delErr) {
			continue
		}
		retryDeletes = append(retryDeletes, pendingRuleDelete{
			iface:       entry.Iface,
			ruleID:      entry.RuleID,
			tuple:       entry.tuple(),
			targetQueue: entry.TargetQueue,
			retries:     1,
			nextAttempt: b.now().Add(flowSteerDeleteRetryInit),
		})
	}

	b.stateMu.Lock()
	if len(retryDeletes) > 0 {
		b.pendingDeletes = append(b.pendingDeletes, retryDeletes...)
	}
	remainingRules := b.snapshotJournalRulesLocked()
	b.stateMu.Unlock()

	pid, pidStart := b.currentOwnerIdentity()
	b.journalMu.Lock()
	committed, commitErr := commitReconciledFlowSteerJournal(path, jf, pid, pidStart, b.now(), remainingRules)
	b.journalMu.Unlock()
	if commitErr != nil {
		slog.Warn("flow-steering: failed to commit reconciled rule journal", "path", path, "err", commitErr)
	} else if !committed {
		slog.Info("flow-steering: skipped stale journal commit; newer owner updated journal", "path", path)
	}
	if reclaimed > 0 || skippedForeign > 0 || skippedUnverifiable > 0 || len(retryDeletes) > 0 {
		slog.Info("flow-steering: reconciled prior ntuple rule journal",
			"reclaimed", reclaimed,
			"skipped_foreign", skippedForeign,
			"skipped_unverifiable", skippedUnverifiable,
			"retry_debt", len(retryDeletes))
	}
}

var disabledFlowSteerOrphanCleanupActive atomic.Bool

// scheduleDisabledFlowSteerOrphanCleanup performs startup orphan reclamation
// asynchronously off d.applySem when flow steering starts disabled, serialized
// so concurrent reconciles never spawn overlapping cleanup ioctls (#20059).
func scheduleDisabledFlowSteerOrphanCleanup(parentCtx context.Context, journalPath string) {
	if journalPath == "" {
		return
	}
	info, err := os.Stat(journalPath)
	if err != nil || info.Size() == 0 {
		return
	}
	if !disabledFlowSteerOrphanCleanupActive.CompareAndSwap(false, true) {
		return
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	go func() {
		defer disabledFlowSteerOrphanCleanupActive.Store(false)
		ctx, cancel := context.WithTimeout(parentCtx, shutdownFlowSteeringStopCap)
		defer cancel()
		orphanCleaner := newFlowSteeringBalancer(newIoctlFlowSteerNIC(), nil)
		orphanCleaner.journalPath = journalPath
		orphanCleaner.reconcileJournalOrphans(ctx)
	}()
}
