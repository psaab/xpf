package daemon

import (
	"context"
	"log/slog"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/nicjournal"
)

// initAndRecoverNICJournal opens the daemon's NIC crash-recovery journal and
// either adopts entries across a planned hitless restart (when the prior
// daemon wrote the hitless-handoff marker) or restores stale NIC mutations
// left behind by a previously crashed daemon BEFORE new ports attach (#19808).
// Safe on non-root / test / container hosts: an unwritable default /run/xpf
// path logs a warning and degrades gracefully.
func (d *Daemon) initAndRecoverNICJournal() []nicjournal.RestoreReport {
	if d == nil {
		return nil
	}
	opts := d.nicJournalOpts
	ctrl, err := dpuserspace.NewNICJournalController(opts)
	if err != nil {
		slog.Warn("nicjournal: disabled (could not initialize journal)", "path", opts.JournalPath, "err", err)
		return nil
	}
	d.nicJournalMu.Lock()
	d.nicJournal = ctrl
	d.nicJournalMu.Unlock()

	dataplane.SetRxVlanJournalHooks(
		func(iface string, features []string) { _ = ctrl.RecordFeatures(iface, features) },
		func(iface string, features []string) { _ = ctrl.ForgetFeatures(iface, features) },
	)

	return ctrl.RecoverOnStartup()
}

func (d *Daemon) journalRecordFeatures(ifname string, features []string) {
	if ctrl := d.NICJournal(); ctrl != nil {
		if err := ctrl.RecordFeatures(ifname, features); err != nil {
			slog.Debug("nicjournal: feature record skipped", "ifname", ifname, "features", features, "err", err)
		}
	}
}

func (d *Daemon) journalForgetFeatures(ifname string, features []string) {
	if ctrl := d.NICJournal(); ctrl != nil {
		_ = ctrl.ForgetFeatures(ifname, features)
	}
}

func (d *Daemon) journalRecordCoalesce(ifname string, s mlx5CoalesceState) bool {
	if ctrl := d.NICJournal(); ctrl != nil {
		recordedNew, err := ctrl.RecordCoalesce(ifname, nicjournal.CoalesceState{
			AdaptiveRX: s.adaptiveRX,
			AdaptiveTX: s.adaptiveTX,
			RXUsecs:    s.rxUsecs,
			TXUsecs:    s.txUsecs,
		})
		if err != nil {
			slog.Debug("nicjournal: coalesce record skipped", "ifname", ifname, "err", err)
			return false
		}
		return recordedNew
	}
	return false
}

func (d *Daemon) journalForgetCoalesce(ifname string) {
	if ctrl := d.NICJournal(); ctrl != nil {
		_ = ctrl.ForgetCoalesce(ifname)
	}
}

// NICJournal returns the daemon's crash-recovery NIC journal controller.
func (d *Daemon) NICJournal() *dpuserspace.NICJournalController {
	if d == nil {
		return nil
	}
	d.nicJournalMu.Lock()
	defer d.nicJournalMu.Unlock()
	return d.nicJournal
}

// attachNICJournalToDataplane wires the daemon's NIC journal controller into a
// live userspace dataplane manager when constructed.
func (d *Daemon) attachNICJournalToDataplane(dp any) {
	if d == nil || dp == nil {
		return
	}
	ctrl := d.NICJournal()
	if ctrl == nil {
		return
	}
	if us := unwrapUserspaceManager(dp); us != nil {
		us.SetNICJournal(ctrl)
	}
}

// finishNICJournalOnShutdown either marks a planned hitless handoff (preserving
// pinned XDP links & NIC state so the next daemon adopts journal ownership) or
// runs bounded restoration on non-hitless graceful exit (#19808).
func (d *Daemon) finishNICJournalOnShutdown(ctx context.Context, hitless bool) []nicjournal.RestoreReport {
	if d == nil {
		return nil
	}
	ctrl := d.NICJournal()
	if ctrl == nil {
		return nil
	}
	if hitless {
		if err := ctrl.MarkHitlessHandoff(); err != nil {
			slog.Warn("shutdown: failed to write NIC journal hitless handoff marker", "err", err)
		}
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
	}
	return ctrl.RestoreAllOnShutdownContext(ctx)
}
