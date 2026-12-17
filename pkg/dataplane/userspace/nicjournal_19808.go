package userspace

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/nicjournal"
)

// NICJournalOptions configures the userspace dataplane's NIC crash-recovery
// journal and lower-device GRO guard (#19808).
type NICJournalOptions struct {
	JournalPath string
	SysNetRoot  string
	NicOps      nicjournal.NicOps
	GROOps      nicjournal.LowerGROOps
}

type hitlessHandoffMarker struct {
	PID       int       `json:"pid"`
	PIDStart  uint64    `json:"pid_start"`
	WrittenAt time.Time `json:"written_at"`
}

// NICJournalController coordinates crash-recovery journaling, planned hitless
// handoff ownership transfer, and lower-device GRO/LRO enforcement across NIC
// attach, detach, startup recovery, and graceful shutdown transitions (#19808).
type NICJournalController struct {
	journal  *nicjournal.Journal
	groGuard *nicjournal.LowerGROGuard
	ops      nicjournal.NicOps

	mu           sync.Mutex
	attachedNICs map[string]string // ifname -> xdpMode
	ifindexNames map[int]string    // ifindex -> ifname (for detach lookup)
	lastFindings map[string][]nicjournal.LowerGROFinding

	genericXDPAttachedHook func() map[int]bool
	shutdownOnce           atomic.Bool
}

// NewNICJournalController opens the crash-recovery journal and constructs the
// paired lower-device GRO guard.
func NewNICJournalController(opts NICJournalOptions) (*NICJournalController, error) {
	path := strings.TrimSpace(opts.JournalPath)
	if path == "" {
		path = strings.TrimSpace(os.Getenv("XPF_NIC_JOURNAL_PATH"))
	}
	if path == "" {
		path = nicjournal.DefaultJournalPath
	}
	ops := opts.NicOps
	if ops == nil {
		ops = nicjournal.NewLinuxNicOps()
	}
	j, err := nicjournal.NewJournal(path, ops)
	if err != nil {
		return nil, err
	}
	groOps := opts.GROOps
	if groOps == nil {
		groOps = nicjournal.NewLinuxLowerGROOps()
	}
	return &NICJournalController{
		journal:      j,
		groGuard:     nicjournal.NewLowerGROGuard(opts.SysNetRoot, j, groOps),
		ops:          ops,
		attachedNICs: make(map[string]string),
		ifindexNames: make(map[int]string),
		lastFindings: make(map[string][]nicjournal.LowerGROFinding),
	}, nil
}

// Journal returns the underlying crash-recovery journal.
func (c *NICJournalController) Journal() *nicjournal.Journal {
	if c == nil {
		return nil
	}
	return c.journal
}

func (c *NICJournalController) hitlessMarkerPath() string {
	if c == nil || c.journal == nil {
		return ""
	}
	return c.journal.Path() + ".hitless"
}

// MarkHitlessHandoff writes an atomic planned-hitless-restart marker alongside
// the journal so the next daemon adopts existing journal entries and preserves
// pinned XDP links/NIC hardware state instead of detaching them (#19808).
func (c *NICJournalController) MarkHitlessHandoff() error {
	if c == nil || c.journal == nil {
		return nil
	}
	c.shutdownOnce.Store(true)
	pid := os.Getpid()
	pidStart, _ := c.ops.ProcStartTime(pid)
	marker := hitlessHandoffMarker{
		PID:       pid,
		PIDStart:  pidStart,
		WrittenAt: time.Now().UTC(),
	}
	data, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	markerPath := c.hitlessMarkerPath()
	dir := filepath.Dir(markerPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("nicjournal: mkdir for hitless marker: %w", err)
	}
	tmp := fmt.Sprintf("%s.tmp.%d", markerPath, pid)
	_ = os.Remove(tmp)
	fd, err := unix.Open(tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("nicjournal: create hitless marker: %w", err)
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
	if err := os.Rename(tmp, markerPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// consumeHitlessMarker reads and removes the planned hitless-handoff marker if
// present, returning (marker, true) when a planned hitless restart occurred.
func (c *NICJournalController) consumeHitlessMarker() (hitlessHandoffMarker, bool) {
	markerPath := c.hitlessMarkerPath()
	if markerPath == "" {
		return hitlessHandoffMarker{}, false
	}
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		return hitlessHandoffMarker{}, false
	}
	_ = os.Remove(markerPath)
	var m hitlessHandoffMarker
	if err := json.Unmarshal(raw, &m); err != nil {
		slog.Warn("nicjournal: ignoring corrupt hitless handoff marker", "path", markerPath, "err", err)
		return hitlessHandoffMarker{}, false
	}
	return m, true
}

// RecoverOnStartup restores any NIC settings left behind by a previously
// crashed daemon (dead PID/PIDStart) BEFORE new ports attach. When a planned
// hitless-handoff marker is present from the prior daemon's graceful hitless
// shutdown, existing entries are adopted into this daemon's PID instead of
// detaching pinned XDP links (#19808).
func (c *NICJournalController) RecoverOnStartup() []nicjournal.RestoreReport {
	if c == nil || c.journal == nil {
		return nil
	}
	if marker, ok := c.consumeHitlessMarker(); ok {
		adopted, err := c.journal.AdoptForHitless(marker.PID, marker.PIDStart)
		if err != nil {
			slog.Warn("nicjournal: hitless journal adoption failed; preserving live NICs",
				"prev_pid", marker.PID, "err", err)
			return nil
		}
		// Seed attachedNICs/ifindexNames from adopted entries so later non-hitless
		// teardown or detach releases them cleanly.
		c.mu.Lock()
		for ifname, snap := range c.journal.Snapshot() {
			c.attachedNICs[ifname] = "native"
			if snap.Ifindex > 0 {
				c.ifindexNames[snap.Ifindex] = ifname
			}
		}
		c.mu.Unlock()
		slog.Info("nicjournal: adopted journal entries across planned hitless restart",
			"prev_pid", marker.PID, "adopted", adopted)
		return nil
	}
	reports := c.journal.RecoverStale()
	for _, rep := range reports {
		switch rep.Action {
		case nicjournal.ActionRestored:
			slog.Info("nicjournal: recovered stale NIC state from prior crash", "ifname", rep.Ifname)
		case nicjournal.ActionFailed:
			slog.Warn("nicjournal: failed to recover stale NIC state",
				"ifname", rep.Ifname, "err", rep.Err, "hint", rep.Hint)
		case nicjournal.ActionSkippedAlive:
			slog.Debug("nicjournal: skipped journal entry owned by live process", "ifname", rep.Ifname)
		}
	}
	return reports
}

// BeforeAttach records pre-attachment NIC state in the crash-recovery journal
// and enforces the lower-device GRO/LRO guard for generic/skb XDP ports.
func (c *NICJournalController) BeforeAttach(ifName, xdpMode string, preState nicjournal.NicSnapshot) ([]nicjournal.LowerGROFinding, error) {
	if c == nil {
		return nil, nil
	}
	if preState.Ifname == "" {
		preState.Ifname = ifName
	}
	if c.journal != nil {
		if err := c.journal.Record(preState); err != nil {
			return nil, err
		}
	}
	var findings []nicjournal.LowerGROFinding
	mode := strings.ToLower(strings.TrimSpace(xdpMode))
	// #20038: pre-compile hooks pass "pending" before the actual attach mode is
	// known; do not release pre-existing lower-GRO holds during speculative
	// pre-attach so repeated compiles do not toggle GRO on-then-off and failed
	// compiles preserve active holds.
	if mode != "" && mode != "pending" {
		findings = c.CheckLowerGRO(ifName, xdpMode)
	}
	c.mu.Lock()
	if mode != "" && mode != "pending" {
		c.attachedNICs[ifName] = xdpMode
	}
	if preState.Ifindex > 0 {
		c.ifindexNames[preState.Ifindex] = ifName
	} else if c.ops != nil {
		if idx, err := c.ops.Ifindex(ifName); err == nil && idx > 0 {
			c.ifindexNames[idx] = ifName
		}
	}
	c.mu.Unlock()
	return findings, nil
}

// CheckLowerGRO runs the lower-device GRO/LRO guard for ifName under xdpMode,
// recording findings and emitting actionable warnings for operators.
func (c *NICJournalController) CheckLowerGRO(ifName, xdpMode string) []nicjournal.LowerGROFinding {
	if c == nil || c.groGuard == nil {
		return nil
	}
	findings := c.groGuard.Reconcile(ifName, xdpMode)
	c.mu.Lock()
	if len(findings) == 0 {
		delete(c.lastFindings, ifName)
	} else {
		copied := make([]nicjournal.LowerGROFinding, len(findings))
		copy(copied, findings)
		c.lastFindings[ifName] = copied
	}
	c.mu.Unlock()
	for _, f := range findings {
		slog.Warn("nicjournal: lower-device GRO guard finding",
			"port", f.Port,
			"lower_dev", f.LowerDev,
			"disabled", f.Disabled,
			"stuck", f.Stuck,
			"stranded", f.Stranded,
			"warning", f.Warning,
			"fix_cmd", f.FixCmd)
	}
	return findings
}

// AfterDetach releases any lower-device GRO holds for ifName and restores its
// journaled pre-attachment NIC state.
func (c *NICJournalController) AfterDetach(ifName string) nicjournal.RestoreReport {
	if c == nil {
		return nicjournal.RestoreReport{Ifname: ifName, Action: nicjournal.ActionDroppedRecreated}
	}
	if c.groGuard != nil {
		c.groGuard.Release(ifName)
	}
	c.mu.Lock()
	delete(c.attachedNICs, ifName)
	delete(c.lastFindings, ifName)
	for idx, name := range c.ifindexNames {
		if name == ifName {
			delete(c.ifindexNames, idx)
		}
	}
	c.mu.Unlock()
	if c.journal == nil {
		return nicjournal.RestoreReport{Ifname: ifName, Action: nicjournal.ActionDroppedRecreated}
	}
	return c.journal.Restore(ifName)
}

// AfterDetachIfindex looks up the tracked interface name for ifindex and
// releases/restores its journaled state.
func (c *NICJournalController) AfterDetachIfindex(ifindex int) (nicjournal.RestoreReport, bool) {
	if c == nil || ifindex <= 0 {
		return nicjournal.RestoreReport{}, false
	}
	c.mu.Lock()
	name, ok := c.ifindexNames[ifindex]
	c.mu.Unlock()
	if !ok || name == "" {
		return nicjournal.RestoreReport{}, false
	}
	return c.AfterDetach(name), true
}

// RestoreAllOnShutdown releases all held lower-device GRO overrides and
// restores every NIC entry owned by the current process on graceful shutdown.
// Idempotent across duplicate Teardown/daemon-shutdown callers (#19808).
func (c *NICJournalController) RestoreAllOnShutdown() []nicjournal.RestoreReport {
	return c.RestoreAllOnShutdownContext(context.Background())
}

// RestoreAllOnShutdownContext is the bounded-context form of RestoreAllOnShutdown.
func (c *NICJournalController) RestoreAllOnShutdownContext(ctx context.Context) []nicjournal.RestoreReport {
	if c == nil {
		return nil
	}
	if !c.shutdownOnce.CompareAndSwap(false, true) {
		return nil
	}
	c.mu.Lock()
	ifNames := make([]string, 0, len(c.attachedNICs))
	for name := range c.attachedNICs {
		ifNames = append(ifNames, name)
	}
	c.attachedNICs = make(map[string]string)
	c.ifindexNames = make(map[int]string)
	c.lastFindings = make(map[string][]nicjournal.LowerGROFinding)
	c.mu.Unlock()

	if c.groGuard != nil {
		for _, name := range ifNames {
			if ctx != nil && ctx.Err() != nil {
				break
			}
			_ = c.groGuard.ReleaseContext(ctx, name)
		}
	}
	if c.journal == nil {
		return nil
	}
	return c.journal.RestoreAllContext(ctx)
}

// RecordFeatures persists pre-mutation ethtool -K feature flags that were on
// before xpf disables them (such as rxvlan and rx-vlan-stag-hw-parse, #20270).
func (c *NICJournalController) RecordFeatures(ifName string, featuresOn []string) error {
	if c == nil || c.journal == nil || len(featuresOn) == 0 {
		return nil
	}
	return c.journal.Record(nicjournal.NicSnapshot{
		Ifname:     ifName,
		FeaturesOn: featuresOn,
	})
}

// ForgetFeatures clears specific feature flags from ifName's journal entry
// when a disable failed or the feature was explicitly restored (#20270).
func (c *NICJournalController) ForgetFeatures(ifName string, features []string) error {
	if c == nil || c.journal == nil || len(features) == 0 {
		return nil
	}
	return c.journal.ForgetFeatures(ifName, features)
}

// RecordCoalesce persists pre-mutation mlx5 interrupt-coalescence parameters
// before xpf modifies them via ethtool -C (#20270). Returns recordedNew=true
// only when no earlier Coalesce snapshot existed for ifName.
func (c *NICJournalController) RecordCoalesce(ifName string, state nicjournal.CoalesceState) (bool, error) {
	if c == nil || c.journal == nil {
		return false, nil
	}
	return c.journal.RecordCoalesce(ifName, state)
}

// ForgetCoalesce clears saved coalescence parameters from ifName's journal
// entry after graceful restoration succeeds (#20270).
func (c *NICJournalController) ForgetCoalesce(ifName string) error {
	if c == nil || c.journal == nil {
		return nil
	}
	return c.journal.ForgetCoalesce(ifName)
}

// LastFindings returns a snapshot of the most recent lower-device GRO findings.
func (c *NICJournalController) LastFindings() []nicjournal.LowerGROFinding {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []nicjournal.LowerGROFinding
	for _, list := range c.lastFindings {
		out = append(out, list...)
	}
	return out
}

// SetNICJournal attaches a crash-recovery NIC journal controller to Manager.
func (m *Manager) SetNICJournal(ctrl *NICJournalController) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.nicJournal = ctrl
	m.mu.Unlock()
}

// NICJournal returns the Manager's crash-recovery NIC journal controller.
func (m *Manager) NICJournal() *NICJournalController {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nicJournal
}

// ReconcileNICJournalForAttach records pre-attachment state and enforces the
// lower-device GRO guard when a NIC is bound to the userspace dataplane.
func (m *Manager) ReconcileNICJournalForAttach(ifName, xdpMode string, preState nicjournal.NicSnapshot) ([]nicjournal.LowerGROFinding, error) {
	ctrl := m.NICJournal()
	if ctrl == nil {
		return nil, nil
	}
	return ctrl.BeforeAttach(ifName, xdpMode, preState)
}

// ReleaseNICJournalOnDetach releases lower-device GRO holds and restores the
// journaled state for a detached NIC.
func (m *Manager) ReleaseNICJournalOnDetach(ifName string) nicjournal.RestoreReport {
	ctrl := m.NICJournal()
	if ctrl == nil {
		return nicjournal.RestoreReport{Ifname: ifName, Action: nicjournal.ActionDroppedRecreated}
	}
	return ctrl.AfterDetach(ifName)
}

// journalBeforeCompileAttach records pre-attach XDP ownership in the crash-recovery
// journal for every candidate data interface BEFORE CompileUserspaceShim attaches XDP.
func (m *Manager) journalBeforeCompileAttach(snap *ConfigSnapshot) {
	ctrl := m.NICJournal()
	if ctrl == nil || snap == nil {
		return
	}
	seen := make(map[string]struct{}, len(snap.Interfaces))
	for _, iface := range snap.Interfaces {
		name := strings.TrimSpace(iface.LinuxName)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		// #20038: pass "pending" so pre-attach records crash-recovery state
		// without releasing existing lower-device GRO holds before attach.
		if _, err := ctrl.BeforeAttach(name, "pending", nicjournal.NicSnapshot{
			Ifname:      name,
			Ifindex:     iface.Ifindex,
			XDPAttached: true,
		}); err != nil {
			slog.Debug("nicjournal: pre-attach record skipped", "ifname", name, "err", err)
		}
	}
}

// reconcileNICJournalAfterCompile enforces lower-device GRO checks for every
// attached interface after CompileUserspaceShim determines native vs generic XDP mode.
func (m *Manager) reconcileNICJournalAfterCompile(snap *ConfigSnapshot) {
	ctrl := m.NICJournal()
	if ctrl == nil || snap == nil {
		return
	}
	genericByIfindex := m.genericXDPAttached()

	seen := make(map[string]struct{}, len(snap.Interfaces))
	for _, iface := range snap.Interfaces {
		name := strings.TrimSpace(iface.LinuxName)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		mode := "native"
		if genericByIfindex[iface.Ifindex] || (iface.ParentIfindex > 0 && genericByIfindex[iface.ParentIfindex]) {
			mode = "generic"
		}
		ctrl.CheckLowerGRO(name, mode)
		ctrl.mu.Lock()
		ctrl.attachedNICs[name] = mode
		ctrl.mu.Unlock()
	}
}

// releaseNICJournalByIfindex releases lower-device GRO holds and restores
// journaled settings when an obsolete XDP link is detached during compile reconcile.
func (m *Manager) releaseNICJournalByIfindex(ifindex int) {
	ctrl := m.NICJournal()
	if ctrl == nil {
		return
	}
	_, _ = ctrl.AfterDetachIfindex(ifindex)
}
