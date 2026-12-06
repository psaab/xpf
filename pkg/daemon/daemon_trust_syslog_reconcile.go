package daemon

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// Trust-file and syslog drop-in reconcilers with revocation closeout and
// convergence debt (#5112, #5111, #6800, #16770, #19524).
//
// Split out of daemon_system.go because both owners carry REVOCATION semantics
// and return errors that fail the commit closed on filesystem failure (unlink,
// rewrite, dir-read, or removal-dir fsync) while latching background retry
// debt in serviceReloadDebt.

// sshKnownHostsPath is the OpenSSH global known-hosts file xpfd owns and fully
// rewrites from security { ssh-known-hosts }. Overridable in tests so the
// write/remove side effects can be exercised against a temp dir.
var sshKnownHostsPath = "/etc/ssh/ssh_known_hosts"

// sshKnownHostsHeader marks the file as xpf-owned. Both the write path and the
// empty-desired-state removal path key off this exact string: the daemon
// rewrites the file only when it renders content, and removes it only when the
// on-disk file begins with this header — never a hand-maintained/foreign
// ssh_known_hosts.
const sshKnownHostsHeader = "# Managed by xpfd — do not edit\n"

// rsyslogConfDir is the directory holding the xpf-managed rsyslog drop-ins. A
// var rather than a literal so a test can reconcile against a temp dir instead
// of the host's real /etc/rsyslog.d.
var rsyslogConfDir = "/etc/rsyslog.d"

const rsyslogDropinPrefix = "10-xpf-"

// Unexported filesystem seams for hermetic fault-injection tests (#19524).
// Production always runs the stdlib/fsatomic implementations directly.
var (
	sshKnownHostsReadFileFn  = os.ReadFile
	sshKnownHostsWriteFileFn = func(path string, data []byte, perm os.FileMode) error {
		return fsatomic.WriteFileAtomic(path, data, perm)
	}
	sshKnownHostsRemoveFileFn = os.Remove
	sshKnownHostsSyncDirFn    = fsatomic.SyncDir

	syslogReadDirFn   = os.ReadDir
	syslogRemoveFn    = os.Remove
	syslogReadFileFn  = os.ReadFile
	syslogWriteFileFn = func(path string, data []byte, perm os.FileMode) error {
		return fsatomic.WriteFileAtomic(path, data, perm)
	}
)

// applySSHKnownHosts writes /etc/ssh/ssh_known_hosts from
// security { ssh-known-hosts { host ... } } config. When the desired trust is
// cleared (no configured hosts) the xpf-owned file is REMOVED, so a revoked or
// compromised host key can never outlive the config that trusted it (#5112):
// applied durable trust must not outlive desired trust. The removal is
// ownership-guarded — a file lacking the managed header is left untouched.
//
// #14692/#16770: every host/type/key is validated before rendering via the
// shared pkg/config validators (also enforced at strict commit, #16770).
// Wildcard or @cert-authority/@revoked hosts, negations, malformed
// [host]:port forms, unknown key types, type/key mismatches, and
// non-canonical key blobs are skipped fail-closed with a warning naming
// host and type (never the key). If entries were configured but none
// validate, the managed file is REMOVED (#16770, restoring #5112):
// keeping it would let a revoked key outlive the replacement config.
//
// #19524: filesystem failures on read-for-removal, unlink, parent-dir fsync,
// or atomic rewrite are returned (joined into the commit result fail-closed),
// latch sshKnownHosts convergence debt for serviceReloadDebtReassertLoop, and
// cause remote config archival (scpArchiveTransfer / archiveSingleSiteAttempt)
// to refuse uploads until trust convergence succeeds.
func (d *Daemon) applySSHKnownHosts(cfg *config.Config) error {
	if cfg == nil || len(cfg.Security.SSHKnownHosts) == 0 {
		_, err := d.applySSHKnownHostsDesired("")
		return err
	}
	var hosts []string
	for h := range cfg.Security.SSHKnownHosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var buf strings.Builder
	buf.WriteString(sshKnownHostsHeader)
	valid, skipped := 0, 0
	for _, host := range hosts {
		hostOK := config.ValidSSHKnownHostField(host)
		for _, key := range cfg.Security.SSHKnownHosts[host] {
			if !hostOK {
				skipped++
				slog.Warn("skipping ssh known-host entry with invalid host", "host", host, "type", key.Type)
				continue
			}
			sshType, blob, ok := config.ValidSSHKnownHostKey(key)
			if !ok {
				skipped++
				slog.Warn("skipping ssh known-host entry with invalid key", "host", host, "type", key.Type)
				continue
			}
			fmt.Fprintf(&buf, "%s %s %s\n", host, sshType, blob)
			valid++
		}
	}
	if valid == 0 {
		slog.Warn("ssh known hosts: no valid entries; removing managed file to revoke stale trust", "skipped", skipped)
		_, err := d.applySSHKnownHostsDesired("")
		return err
	}
	written, err := d.applySSHKnownHostsDesired(buf.String())
	if err != nil {
		return err
	}
	if written {
		slog.Info("SSH known hosts written", "hosts", len(cfg.Security.SSHKnownHosts), "entries", valid, "skipped", skipped)
	}
	return nil
}

// applySSHKnownHostsDesired reconciles sshKnownHostsPath to the rendered
// content (or removes the managed file when content is empty) and updates
// sshKnownHosts convergence debt. Shared by applySSHKnownHosts and the
// store-less fallback arm of reassertServiceReloadDebtOnce.
func (d *Daemon) applySSHKnownHostsDesired(content string) (bool, error) {
	path := sshKnownHostsPath
	if content == "" {
		syncDirOwed, err := removeManagedSSHKnownHosts(path, d.sshKnownHostsSyncDirOwed())
		d.noteSSHKnownHostsResult(err, syncDirOwed, "")
		return false, err
	}
	current, readErr := sshKnownHostsReadFileFn(path)
	if readErr == nil && string(current) == content {
		d.noteSSHKnownHostsResult(nil, false, "")
		return false, nil
	}
	// AtomicGeneratedConfig (D2b): regenerated from declarative config and
	// governs only outbound host-key verification — a torn/lost file
	// re-renders next apply; no power-loss durability needed.
	if err := sshKnownHostsWriteFileFn(path, []byte(content), 0644); err != nil {
		slog.Warn("failed to write ssh known hosts", "err", err)
		wrapped := fmt.Errorf("write ssh known hosts %s: %w", path, err)
		d.noteSSHKnownHostsResult(wrapped, d.sshKnownHostsSyncDirOwed(), content)
		return false, wrapped
	}
	d.noteSSHKnownHostsResult(nil, false, "")
	return true, nil
}

// removeManagedSSHKnownHosts removes the xpf-owned ssh_known_hosts file when
// the desired trust is empty. It deletes the file ONLY when the on-disk
// content begins with the managed header, so a hand-maintained or otherwise
// foreign ssh_known_hosts is never touched. An absent file is a no-op unless
// syncDirOwed is true (a prior unlink succeeded and only the parent-dir fsync
// failed, so the retry still owes that fsync).
//
// Unlike the write path (fsatomic.WriteFileAtomic — no fsync, because a
// lost-on-power-cut rewrite simply re-renders the SAME trust next apply), the
// removal is the DANGEROUS direction: a lost unlink would resurrect a revoked,
// now-untrusted host key on reboot. So the parent directory is fsynced after
// the unlink to make the removal durable across power loss (#5112/#19524).
func removeManagedSSHKnownHosts(path string, syncDirOwed bool) (bool, error) {
	current, err := sshKnownHostsReadFileFn(path)
	if err != nil {
		if os.IsNotExist(err) {
			if syncDirOwed {
				if syncErr := sshKnownHostsSyncDirFn(filepath.Dir(path)); syncErr != nil {
					slog.Warn("failed to fsync dir after ssh known hosts removal", "path", path, "err", syncErr)
					return true, fmt.Errorf("sync ssh known hosts dir %s: %w", filepath.Dir(path), syncErr)
				}
			}
			return false, nil
		}
		slog.Warn("failed to read ssh known hosts for removal", "path", path, "err", err)
		return syncDirOwed, fmt.Errorf("read ssh known hosts %s for removal: %w", path, err)
	}
	if !strings.HasPrefix(string(current), sshKnownHostsHeader) {
		// Foreign / hand-maintained file — not ours to delete.
		return false, nil
	}
	if err := sshKnownHostsRemoveFileFn(path); err != nil {
		if os.IsNotExist(err) {
			if syncDirOwed {
				if syncErr := sshKnownHostsSyncDirFn(filepath.Dir(path)); syncErr != nil {
					slog.Warn("failed to fsync dir after ssh known hosts removal", "path", path, "err", syncErr)
					return true, fmt.Errorf("sync ssh known hosts dir %s: %w", filepath.Dir(path), syncErr)
				}
			}
			return false, nil
		}
		slog.Warn("failed to remove ssh known hosts", "path", path, "err", err)
		return syncDirOwed, fmt.Errorf("remove ssh known hosts %s: %w", path, err)
	}
	if err := sshKnownHostsSyncDirFn(filepath.Dir(path)); err != nil {
		slog.Warn("failed to fsync dir after ssh known hosts removal", "path", path, "err", err)
		return true, fmt.Errorf("sync ssh known hosts dir %s: %w", filepath.Dir(path), err)
	}
	slog.Info("SSH known hosts cleared; managed file removed", "path", path)
	return false, nil
}

// applySyslogFiles writes rsyslog drop-in configs for system { syslog { file ... } }
// and system { syslog { user ... } } destinations.
//
// #19524: filesystem failures while enumerating, unlinking stale drop-ins, or
// writing desired drop-ins return a non-nil error (joined fail-closed into the
// commit result) and latch rsyslogFiles debt so serviceReloadDebtReassertLoop
// re-drives full file reconciliation + restart.
//
// #6800: once drop-in files converge cleanly, a transient `systemctl restart
// rsyslog` failure still latches rsyslogRestart debt for the retry owner and
// returns nil so a masked/restarting rsyslog unit does not reject an
// otherwise-correct commit.
func (d *Daemon) applySyslogFiles(cfg *config.Config) error {
	desired := syslogDropinContents(cfg, rsyslogDropinPrefix)
	return d.applySyslogDesiredDropins(desired)
}

func (d *Daemon) applySyslogDesiredDropins(desired map[string]string) error {
	confDir := rsyslogConfDir

	hadFilesDebt := d.rsyslogFilesOwed()
	changed, reconcileErr := reconcileSyslogDropins(confDir, rsyslogDropinPrefix, desired)
	d.noteRsyslogFilesResult(reconcileErr, desired)

	if reconcileErr != nil {
		// On-disk drop-ins did NOT converge (ReadDir, Remove, or WriteFileAtomic
		// failed). Never log "rsyslog file configs applied" or clear restart debt
		// against a stale unchanged drop-in set (#19524). If some OTHER drop-in
		// did change on disk, bounce rsyslog best-effort so landed changes take
		// effect while keeping rsyslogFiles debt latched for retry.
		if changed {
			out, restartErr := rsyslogRestartFn()
			d.noteRsyslogRestartResult(restartErr)
			if restartErr != nil {
				slog.Error("failed to restart rsyslog after partial drop-in reconcile — will retry",
					"err", restartErr, "output", strings.TrimSpace(string(out)))
			}
		}
		slog.Error("failed to reconcile rsyslog drop-in files — will retry", "err", reconcileErr)
		return reconcileErr
	}

	// #6800: the `changed` gate alone erased the debt of a FAILED restart. The
	// reconcile above converged the drop-ins, so once a restart failed, every
	// later apply compared desired against the converged files, saw no change,
	// skipped the restart, and rsyslog kept serving the previous ruleset —
	// records still flowing to a destination the operator removed — until an
	// unrelated syslog edit or a reboot. The retained debt (and hadFilesDebt,
	// in case a previously-failing file disappeared externally before retry)
	// joins the gate here and is re-driven by serviceReloadDebtReassertLoop.
	if changed || hadFilesDebt || d.rsyslogRestartOwed() {
		out, err := rsyslogRestartFn()
		d.noteRsyslogRestartResult(err)
		if err != nil {
			slog.Error("failed to restart rsyslog; the managed drop-ins are on disk "+
				"but rsyslog has not re-read them — will retry",
				"err", err, "output", strings.TrimSpace(string(out)))
		} else {
			slog.Info("rsyslog file configs applied", "files", len(desired))
		}
	}
	return nil
}

// reconcileSyslogDropins removes stale xpf-managed rsyslog drop-ins (any file
// under confDir whose name starts with prefix that is not present in desired)
// and writes the desired drop-ins. It returns (changed, err): `changed` is true
// when at least one on-disk managed drop-in was actually removed or written;
// `err` accumulates every filesystem failure (ReadDir, Remove, WriteFileAtomic)
// so the caller fails closed and latches file-convergence debt (#5111/#19524).
//
// #5111: a successful removal MUST count as a change, even when `desired` is
// empty. A no-op remove of an already-absent file (os.IsNotExist) does NOT
// count as a change or an error. A failed os.Remove does NOT set `changed`
// (nothing changed on disk; restarting rsyslog would reload the still-present
// removed rule and falsely clear restart debt) and returns a non-nil error.
func reconcileSyslogDropins(confDir, prefix string, desired map[string]string) (bool, error) {
	changed := false
	var errs []error

	// Remove stale xpf-managed files.
	entries, err := syslogReadDirFn(confDir)
	if err != nil {
		if !os.IsNotExist(err) || len(desired) > 0 {
			slog.Warn("failed to read rsyslog config directory", "dir", confDir, "err", err)
			errs = append(errs, fmt.Errorf("read rsyslog config dir %s: %w", confDir, err))
		}
	} else {
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), prefix) {
				continue
			}
			if _, keep := desired[e.Name()]; keep {
				continue
			}
			path := filepath.Join(confDir, e.Name())
			if err := syslogRemoveFn(path); err != nil {
				if os.IsNotExist(err) {
					// Already gone — nothing was actually removed, so no restart
					// is owed for this entry.
					continue
				}
				slog.Warn("failed to remove stale rsyslog config",
					"file", e.Name(), "err", err)
				errs = append(errs, fmt.Errorf("remove stale rsyslog config %s: %w", e.Name(), err))
				continue
			}
			changed = true
		}
	}

	// Write desired configs in deterministic filename order.
	names := make([]string, 0, len(desired))
	for name := range desired {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		content := desired[name]
		path := filepath.Join(confDir, name)
		current, readErr := syslogReadFileFn(path)
		if readErr != nil && !os.IsNotExist(readErr) {
			slog.Warn("failed to read existing rsyslog config", "file", name, "err", readErr)
		}
		if readErr != nil || string(current) != content {
			// AtomicGeneratedConfig: regenerated each apply.
			if err := syslogWriteFileFn(path, []byte(content), 0644); err != nil {
				slog.Warn("failed to write rsyslog config", "file", name, "err", err)
				errs = append(errs, fmt.Errorf("write rsyslog config %s: %w", name, err))
				continue
			}
			changed = true
		}
	}

	return changed, errors.Join(errs...)
}
