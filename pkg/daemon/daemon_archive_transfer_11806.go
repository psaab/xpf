package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

var (
	// scpArchiveTransferTimeout bounds a single remote archive transfer
	// attempt (#19264). Package var so tests can exercise timeout paths
	// without waiting 30s.
	scpArchiveTransferTimeout = 30 * time.Second
	// scpArchiveWaitDelay caps the post-SIGKILL pipe-drain window after
	// context cancellation (#1794/#19264).
	scpArchiveWaitDelay = 5 * time.Second
)

// archiveConfig transfers the active config to remote archive sites
// when system { archival { configuration { transfer-on-commit; } } } is set.
//
// #3867: the uploaded bytes are the CURRENT ACTIVE configuration serialized
// from the configstore — the same hierarchical text `show configuration`
// renders via Store.ShowActive() and the same source the local auto-archive
// (writeArchive) uses — NOT d.opts.ConfigFile. The boot file
// /etc/xpf/xpf.conf is written once at install and is never rewritten after
// the configstore became DB-canonical, so scp'ing it uploaded the day-0
// config on every commit: the DR/compliance archive silently diverged from
// the running config from the first commit onward while scp still logged
// success. We serialize the just-committed active config to a temp file and
// scp THAT, preserving the historical remote filename (the boot-file
// basename) and the scp transport.
func (d *Daemon) archiveConfig(cfg *config.Config) {
	var archival *config.ArchivalConfig
	if cfg != nil {
		archival = cfg.System.Archival
	}
	if archival == nil || !archival.TransferOnCommit || len(archival.ArchiveSites) == 0 {
		// A non-transfer-on-commit commit still owes periodic sites their
		// current-config copy. Retain only sites that remain configured for
		// periodic archival; otherwise the obligation has been withdrawn.
		var periodicSites []string
		if archival != nil && archival.TransferInterval > 0 {
			periodicSites = append([]string(nil), archival.ArchiveSites...)
		}
		d.enqueueArchive(func() { d.retainArchiveSites(periodicSites) })
		return
	}
	sites := append([]string(nil), archival.ArchiveSites...)
	d.enqueueArchive(func() {
		d.retainArchiveSites(sites)
		d.archiveToSites(sites)
	})
}

// enqueueArchive serializes lightweight archive control transitions without
// spawning unbounded queued goroutines or blocking behind remote transfers
// (#19264). Per-site upload ordering is enforced by per-site single-flight
// workers in dispatchArchiveSites.
func (d *Daemon) enqueueArchive(run func()) {
	d.archiveQueueMu.Lock()
	defer d.archiveQueueMu.Unlock()
	run()
}

func uniqueArchiveSites(sites []string) []string {
	seen := make(map[string]struct{}, len(sites))
	unique := make([]string, 0, len(sites))
	for _, site := range sites {
		if _, exists := seen[site]; exists {
			continue
		}
		seen[site] = struct{}{}
		unique = append(unique, site)
	}
	return unique
}

// archiveToSites schedules serialization of the CURRENT active configuration
// (Store.ShowActive) and its remote transfers. Each site runs in its own
// single-flight coalescing lane so an older asynchronous transfer to a site
// can never finish after a newer snapshot and overwrite the remote copy, while
// a black-holed site cannot stall or starve healthy sites (#11806/#19264).
func (d *Daemon) archiveToSites(sites []string) {
	unique := uniqueArchiveSites(sites)
	if len(unique) == 0 {
		return
	}
	// Use the construction-time backgroundApplyCtx rather than
	// applyCancelContext so boot-phase archiveConfig does not race
	// Daemon.Run()'s later write to applyCancelContext and still cancels on
	// startup abort and Tier-0 shutdown (#19264).
	d.dispatchArchiveSites(d.backgroundApplyCtx(), unique, true, 0)
}

// dispatchArchiveSites dispatches remote archive work across per-site lanes
// (#19264). When forceNewSnapshot is true (commit or periodic timer), each
// site either starts a fresh worker immediately or coalesces into the single
// pending slot on its running lane. When forceNewSnapshot is false (debt
// reassert), sites already running or within their consecutive-failure backoff
// window are skipped so repeated ticks never stack retries or spawn extra
// goroutines. Returns the number of newly spawned site workers.
func (d *Daemon) dispatchArchiveSites(parentCtx context.Context, sites []string, forceNewSnapshot bool, retryInterval time.Duration) int {
	if parentCtx == nil {
		parentCtx = d.backgroundApplyCtx()
	}
	if parentCtx.Err() != nil || d.backgroundApplyCtx().Err() != nil {
		return 0
	}
	d.archiveDebt.mu.Lock()
	defer d.archiveDebt.mu.Unlock()
	if d.archiveDebt.stopped {
		return 0
	}
	now := time.Now()
	started := 0
	for _, site := range sites {
		if !forceNewSnapshot {
			if _, owed := d.archiveDebt.pending[site]; !owed {
				continue
			}
			lane := d.archiveDebt.laneLocked(site)
			if lane.running {
				continue
			}
			if backoff := archiveRetryBackoff(lane.consecFailures, retryInterval); backoff > 0 && !lane.lastFailureAt.IsZero() && now.Sub(lane.lastFailureAt) < backoff {
				continue
			}
			gen := d.archiveDebt.beginSiteLocked(site)
			lane.running = true
			lane.pending = false
			lane.pendingCtx = nil
			d.archiveDebt.workers.Add(1)
			started++
			go d.runArchiveSiteWorker(parentCtx, site, gen)
			continue
		}
		gen := d.archiveDebt.beginSiteLocked(site)
		lane := d.archiveDebt.laneLocked(site)
		if lane.running {
			lane.pending = true
			lane.pendingCtx = parentCtx
			continue
		}
		lane.running = true
		lane.pending = false
		lane.pendingCtx = nil
		d.archiveDebt.workers.Add(1)
		started++
		go d.runArchiveSiteWorker(parentCtx, site, gen)
	}
	return started
}

// runArchiveSiteWorker owns one site's serialized upload lane, draining at
// most one coalesced follow-up snapshot after each attempt before exiting.
func (d *Daemon) runArchiveSiteWorker(parentCtx context.Context, site string, attempt uint64) {
	defer d.archiveDebt.workers.Done()
	curCtx := parentCtx
	curAttempt := attempt
	for {
		d.archiveSingleSiteAttempt(curCtx, site, curAttempt)

		d.archiveDebt.mu.Lock()
		lane := d.archiveDebt.lanes[site]
		if lane == nil || !lane.pending || d.archiveDebt.stopped {
			if lane != nil {
				lane.running = false
				lane.pending = false
				lane.pendingCtx = nil
				lane.cancelInFlight = nil
				if _, owed := d.archiveDebt.pending[site]; !owed && lane.consecFailures == 0 {
					delete(d.archiveDebt.lanes, site)
					delete(d.archiveDebt.siteGen, site)
				}
			}
			d.archiveDebt.mu.Unlock()
			return
		}
		nextCtx := lane.pendingCtx
		if nextCtx == nil {
			nextCtx = d.backgroundApplyCtx()
		}
		lane.pending = false
		lane.pendingCtx = nil
		if nextCtx.Err() != nil || d.backgroundApplyCtx().Err() != nil {
			lane.running = false
			lane.cancelInFlight = nil
			if _, owed := d.archiveDebt.pending[site]; !owed && lane.consecFailures == 0 {
				delete(d.archiveDebt.lanes, site)
				delete(d.archiveDebt.siteGen, site)
			}
			d.archiveDebt.mu.Unlock()
			return
		}
		curAttempt = d.archiveDebt.beginSiteLocked(site)
		curCtx = nextCtx
		d.archiveDebt.mu.Unlock()
	}
}

// archiveSingleSiteAttempt stages the CURRENT active configuration into a
// transient owner-only file and transfers it to one site under a bounded
// timeout and shutdown-aware context, removing the temp copy as soon as that
// site's attempt ends (#3867/#19264).
func (d *Daemon) archiveSingleSiteAttempt(parentCtx context.Context, site string, attempt uint64) {
	if parentCtx == nil {
		parentCtx = d.backgroundApplyCtx()
	}
	if parentCtx.Err() != nil {
		return
	}
	if daemonCtx := d.backgroundApplyCtx(); daemonCtx != nil && daemonCtx.Err() != nil {
		return
	}
	if d.store == nil {
		err := errors.New("no configuration store")
		slog.Warn("config archival skipped: no configuration store")
		d.archiveDebt.record(attempt, site, err)
		return
	}

	// #19524: fail closed before staging or transferring unredacted active
	// config while ssh_known_hosts convergence debt is outstanding. A failed
	// unlink/rewrite/fsync may leave a revoked host key on disk; keep the site
	// in archiveDebt so remoteArchiveDebtReassertLoop retries once trust
	// converges.
	if err := d.sshKnownHostsTrustError(); err != nil {
		redactedDest := config.RedactURL(site)
		slog.Warn("config archival failed", "destination", redactedDest, "err", err)
		d.archiveDebt.record(attempt, site, err)
		return
	}

	// Serialize the CURRENT active config (the just-committed tree) — the
	// same hierarchical text `show configuration` renders. This is the
	// config the operator expects the DR/compliance archive to reflect, not
	// the stale install-time boot file.
	active := d.store.ShowActive()
	if active == "" {
		err := errors.New("active configuration is empty")
		slog.Warn("config archival skipped: active configuration is empty")
		d.archiveDebt.record(attempt, site, err)
		return
	}

	// Write to a temp file whose basename matches the historical remote name
	// (the boot-file basename, default xpf.conf) so an archive-site directory
	// destination keeps the same archived filename as before this fix.
	base := filepath.Base(d.opts.ConfigFile)
	if base == "" || base == "." || base == string(filepath.Separator) {
		base = "xpf.conf"
	}
	tmpDir, err := os.MkdirTemp("", "xpf-archive-")
	if err != nil {
		slog.Warn("config archival failed: create temp dir", "err", err)
		d.archiveDebt.record(attempt, site, err)
		return
	}
	defer os.RemoveAll(tmpDir)

	srcPath := filepath.Join(tmpDir, base)
	// AtomicGeneratedConfig (#1894/#1916): the staged snapshot is a
	// regenerated config file, not durable state — it is deleted after the
	// SCP upload finishes, so power-loss durability (fsync) is neither
	// needed nor wanted on this transient copy. WriteFileAtomic writes a
	// ".<base>.tmp-*" sibling in tmpDir and renames to srcPath, so the
	// snapshot appears complete-or-not (a lister/reader never observes a
	// torn file) while preserving the historical remote basename.
	// 0600 — the active config may contain encrypted secrets; keep the
	// transient copy owner-only (MkdirTemp already made the dir 0700).
	if err := fsatomic.WriteFileAtomic(srcPath, []byte(active), 0600); err != nil {
		slog.Warn("config archival failed: write temp config", "err", err)
		d.archiveDebt.record(attempt, site, err)
		return
	}

	transfer := d.archiveTransfer
	if transfer == nil {
		transfer = d.scpArchiveTransfer
	}

	timeout := scpArchiveTransferTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	if daemonCtx := d.backgroundApplyCtx(); daemonCtx != nil && daemonCtx != parentCtx && daemonCtx.Done() != nil {
		stopWatch := context.AfterFunc(daemonCtx, cancel)
		defer stopWatch()
	}

	d.archiveDebt.mu.Lock()
	if d.archiveDebt.stopped || d.archiveDebt.siteGen[site] != attempt {
		// Shutdown latched, superseded by a newer commit, or withdrawn from
		// config before launch.
		d.archiveDebt.mu.Unlock()
		return
	}
	if lane := d.archiveDebt.lanes[site]; lane != nil {
		lane.cancelInFlight = cancel
	}
	d.archiveDebt.mu.Unlock()
	defer func() {
		d.archiveDebt.mu.Lock()
		if lane := d.archiveDebt.lanes[site]; lane != nil {
			lane.cancelInFlight = nil
		}
		d.archiveDebt.mu.Unlock()
	}()

	redactedDest := config.RedactURL(site)
	if err := d.sshKnownHostsTrustError(); err != nil {
		slog.Warn("config archival failed", "destination", redactedDest, "err", err)
		d.archiveDebt.record(attempt, site, err)
		return
	}
	slog.Info("archiving config", "destination", redactedDest)
	err = transfer(ctx, srcPath, site)
	d.archiveDebt.record(attempt, site, err)
	if err != nil {
		// scp output may echo argv; scrub the exact destination first.
		redactedErr := strings.ReplaceAll(err.Error(), site, redactedDest)
		slog.Warn("config archival failed", "destination", redactedDest, "err", redactedErr)
	} else {
		slog.Info("config archived successfully", "destination", redactedDest)
	}
}

// sshKnownHostsTrustError fails closed while SSH host-key trust convergence
// debt is outstanding (#19524). When applySSHKnownHosts failed to unlink,
// rewrite, or fsync sshKnownHostsPath, the on-disk file may still trust a
// revoked host key; config archival must refuse to upload the unredacted
// active config until trust convergence succeeds.
func (d *Daemon) sshKnownHostsTrustError() error {
	if d != nil && d.sshKnownHostsOwed() {
		return fmt.Errorf("config archival refused: SSH host-key trust file %s has pending convergence debt — refusing to trust potentially stale/revoked host keys", sshKnownHostsPath)
	}
	return nil
}

// scpArchiveTransfer is the Daemon-bound default remote-archive transport
// (#19524): refuses uploads fail-closed while SSH host-key trust convergence
// is owed, then delegates to scpArchiveTransfer.
func (d *Daemon) scpArchiveTransfer(ctx context.Context, srcPath, dest string) error {
	if err := d.sshKnownHostsTrustError(); err != nil {
		return err
	}
	return scpArchiveTransfer(ctx, srcPath, dest)
}

// scpArchiveTransfer is the default transfer-on-commit transport: scp the
// serialized active-config file to one archive site. It is split out of
// archiveConfig behind the Daemon.archiveTransfer seam so tests can inject a
// capturing transfer and assert archiveConfig serializes the CURRENT active
// config rather than the stale boot file (#3867).
//
// #10298: scp trusts only the rendered sshKnownHostsPath: StrictHostKeyChecking=yes,
// UserKnownHostsFile=<rendered>, and GlobalKnownHostsFile=/dev/null reject MITM
// and unapproved rotations; BatchMode=yes fails fast without prompting.
// Missing/empty trust fails closed before exec. Update security { ssh-known-hosts ... }
// and commit to trust a rotated key before the next transfer.
//
// #19264: ConnectTimeout + ServerAliveInterval/ServerAliveCountMax bound
// black-holed TCP SYN drops and stalled SSH sessions below the context timeout;
// Setpgid + process-group SIGKILL + WaitDelay ensure cancellation kills both
// scp and its forked ssh child and never blocks CombinedOutput on inherited
// pipes (#1794/#1880).
func scpArchiveTransfer(ctx context.Context, srcPath, dest string) error {
	if config.URLHasPassword(dest) {
		return fmt.Errorf("config archival refused: inline URL password is not supported; use SSH key authentication")
	}
	// #14691: require a remote destination before any exec. A colon-less
	// (or `:::` / `//host/path` local) destination makes OpenSSH scp perform
	// a LOCAL copy of the unredacted ShowActive() staging file as root —
	// overwriting an arbitrary local file and disclosing every secret in
	// it — and a local copy never consults SSH, so the #10298 known-hosts
	// gate below cannot stop it. The same shared validator carries the
	// #4589 leading-dash gate (including the user@-oProxyCommand form), so
	// a tolerant load or direct caller that bypasses the compiler gate is
	// still refused here. Validation runs before the trust-file stat so a
	// bad destination is rejected deterministically.
	if err := config.ArchiveDestinationError(dest); err != nil {
		return fmt.Errorf("config archival refused: %w", err)
	}
	knownHosts := sshKnownHostsPath
	if fi, err := os.Stat(knownHosts); err != nil || fi.Size() == 0 {
		if err == nil {
			return fmt.Errorf("config archival refused: SSH host-key trust file %s is empty — configure security { ssh-known-hosts { host <archive-host> { ...; }; }; } and commit", knownHosts)
		}
		if os.IsNotExist(err) {
			return fmt.Errorf("config archival refused: no SSH host-key trust at %s — configure security { ssh-known-hosts { host <archive-host> { ...; }; }; } and commit", knownHosts)
		}
		return fmt.Errorf("config archival refused: cannot stat SSH host-key trust file %s: %w", knownHosts, err)
	}
	// `--` ends scp option parsing (#4589 defense in depth): even a future
	// destination shape that slipped the validator cannot be re-read as an
	// scp option. Current OpenSSH scp accepts `--` before the operands.
	cmd := exec.CommandContext(ctx, "scp",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+knownHosts,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=3",
		"--", srcPath, dest,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil || cmd.Process.Pid <= 0 {
			return nil
		}
		// Negative pid targets the entire process group (scp + forked ssh
		// child) so an orphaned ssh cannot hold inherited stdout/stderr pipes
		// open after ctx expires (#19264).
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	waitDelay := scpArchiveWaitDelay
	if waitDelay <= 0 {
		waitDelay = 5 * time.Second
	}
	cmd.WaitDelay = waitDelay
	out, err := cmd.CombinedOutput()
	if err != nil {
		if trimmed := strings.TrimSpace(string(out)); trimmed != "" {
			trimmed = strings.ReplaceAll(trimmed, dest, config.RedactURL(dest))
			return fmt.Errorf("%w: %s", err, trimmed)
		}
		return err
	}
	return nil
}
