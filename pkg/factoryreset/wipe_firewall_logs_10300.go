package factoryreset

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ddns"
	"github.com/psaab/xpf/pkg/ipsec"
)

type abandonPublishedRecordsKey struct{}

// WithAbandonPublishedRecords returns a derived context instructing the
// coordinated factory-reset transaction (daemon.factoryReset) to skip remote
// DDNS wire withdrawal and abandon locally tracked DDNS ownership state
// (#19369). Default zeroize omits this marker and fails closed.
func WithAbandonPublishedRecords(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, abandonPublishedRecordsKey{}, true)
}

// AbandonPublishedRecordsFromContext reports whether ctx carries the explicit
// local-only DDNS abandon override (#19369).
func AbandonPublishedRecordsFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(abandonPublishedRecordsKey{}).(bool)
	return v
}

// ZeroizeLogInventory is the firewall-log wipe scope for a factory reset
// (#10300): the operator-configured log basenames the static legs cannot know.
// Both paths that drive the shared wipe (gRPC runZeroize and the console
// performConsoleZeroize) snapshot it from the store's ActiveConfig BEFORE the
// wipe runs — the config leg erases the very files the names come from, so
// resolving them after (or during) the wipe would find nothing and the reset
// would report clean with the prior tenant's logs intact. A zero value means
// "no configured names known" (no syslog/trace configured, or a store with no
// loaded config, e.g. console offline recovery): the static legs still run.
// LogInventory is the firewall-log wipe scope for a factory reset
// (formerly grpcapi.ZeroizeLogInventory, #16138).
type LogInventory = ZeroizeLogInventory

type ZeroizeLogInventory struct {
	// SyslogFiles are the `system syslog file <name>` destination basenames,
	// each written by rsyslog to /var/log/<name> (daemon applySyslogFiles).
	SyslogFiles []string
	// TraceFile is the `security flow traceoptions file <name>` basename,
	// written by logging.TraceWriter under /var/log/xpf-flow-trace/<name>
	// plus .<N> rotations (#16576). "" means persistent tracing was not
	// configured.
	TraceFile string
	// TailscaleStateDirs holds every configured persistent (non-ephemeral)
	// Tailscale state-dir whose owned node-identity.json and crash temps must
	// be erased before config removal (#20171). Nil when none is configured.
	TailscaleStateDirs []string `json:"tailscale_state_dirs,omitempty"`
}

// ZeroizeLogInventoryFromConfig derives the wipe inventory from a compiled
// config. It is nil-safe at every level: a nil config (or one with no syslog
// block / no traceoptions) yields the zero inventory, never a panic.
func ZeroizeLogInventoryFromConfig(cfg *config.Config) ZeroizeLogInventory {
	if cfg == nil {
		return ZeroizeLogInventory{}
	}
	inv := ZeroizeLogInventory{
		SyslogFiles:        cfg.SyslogLogFileNames(),
		TailscaleStateDirs: tailscaleStateDirsFromConfig(cfg),
	}
	if to := cfg.Security.Flow.Traceoptions; to != nil {
		inv.TraceFile = to.File
	}
	return inv
}

var (
	// wipeVarLogDir is the shared /var/log root the rsyslog-written syslog
	// outputs live directly under. A package var (not a const) only so tests
	// drive the wipe against a throwaway tree; production is always /var/log.
	wipeVarLogDir = "/var/log"
	// wipeSecurityLogDir holds the event-mode security log
	// (security.log plus .<N> rotations, logging.NewLocalLogWriter). Seamed
	// for the same hermeticity reason; production is always /var/log/xpf.
	wipeSecurityLogDir = "/var/log/xpf"
	// wipeFlowTraceDir is the dedicated flow-trace namespace
	// (cli.openTraceFile #5038; logging.TraceWriter since #16576). Every
	// entry in it is xpf-written flow telemetry. Seamed like the others;
	// production is always /var/log/xpf-flow-trace.
	wipeFlowTraceDir = "/var/log/xpf-flow-trace"
	// wipeRsyslogConfDir holds xpf's persistent rsyslog selectors. Leaving
	// these drop-ins behind lets a post-zeroize rsyslog restart recreate the
	// prior tenant's log outputs before the next config reconcile.
	wipeRsyslogConfDir = "/etc/rsyslog.d"
)

// wipeSecurityLogBase is the security-log basename (pkg/logging/locallog.go
// LocalLogConfig default; production writers always use the default — daemon
// applySyslogConfig and cli apply both pass LocalLogConfig{}).
const wipeSecurityLogBase = "security.log"

// wipeValidLogBaseName gates a configured log name before it is joined
// under a wipe root. The writers this mirrors (TraceWriter, applySyslogFiles,
// SyslogLogFilePath) all demand a bare basename; a leniently-loaded or
// peer-synced value that is not one was NEVER written (the writers fail safe),
// so refusing it here both matches what exists and keeps a hostile
// "../../etc/x" from steering the wipe outside /var/log. Invalid names are
// skipped with a warning, never an error: there is nothing to erase and a
// factory reset must not fail closed on a file that was never created.
func wipeValidLogBaseName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if name != filepath.Base(name) {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	return true
}

// stripLogCompressionSuffix removes one recognized host-logrotate compression
// extension (.gz, .xz, .bz2, .zst) from s (#19463).
func stripLogCompressionSuffix(s string) string {
	for _, suf := range []string{".gz", ".xz", ".bz2", ".zst"} {
		if trimmed, ok := strings.CutSuffix(s, suf); ok {
			return trimmed
		}
	}
	return s
}

// wipeIsLogGeneration reports whether entry is the active log file (base)
// or one of the rotated generations. xpf's writers use path.1, path.2, ...
// and host logrotate commonly adds either numeric/compressed forms
// (path.1.gz / .xz / .bz2 / .zst) or dateext forms (path-YYYYMMDD /
// path-YYYY-MM-DD, optionally compressed). The match is exact-base plus one
// recognized suffix, so a sibling such as "messages-other" or
// "frr-reload.log.keep" is never treated as xpf's log.
func wipeIsLogGeneration(entry, base string) bool {
	if entry == base {
		return true
	}
	rest, ok := strings.CutPrefix(entry, base+".")
	if ok {
		rest = stripLogCompressionSuffix(rest)
		if rest == "" {
			return false
		}
		for i := 0; i < len(rest); i++ {
			if rest[i] < '0' || rest[i] > '9' {
				return false
			}
		}
		return true
	}
	rest, ok = strings.CutPrefix(entry, base+"-")
	if !ok {
		return false
	}
	rest = stripLogCompressionSuffix(rest)
	switch len(rest) {
	case 8: // dateext -YYYYMMDD
		for i := 0; i < len(rest); i++ {
			if rest[i] < '0' || rest[i] > '9' {
				return false
			}
		}
		return true
	case 10: // dateformat -%Y-%m-%d
		for i, want := range []byte("0000-00-00") {
			if want == '-' {
				if rest[i] != '-' {
					return false
				}
				continue
			}
			if rest[i] < '0' || rest[i] > '9' {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// Test seams for deterministic directory-sync and listing verification
// (#20844, #20908). Production never mutates these.
var (
	wipeStat    = os.Stat
	wipeReadDir = os.ReadDir
)

// wipeSyncDirIfExists fsyncs dir when it exists as a directory, suppresses
// confirmed absence (os.ErrNotExist), and propagates any other Stat or sync
// error so a non-ENOENT lookup failure cannot silently skip required syncs
// (#20844).
func wipeSyncDirIfExists(dir string, fail func(error)) {
	st, err := wipeStat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		fail(err)
		return
	}
	if st.IsDir() {
		fail(wipeSyncDir(dir))
	}
}

// wipeRemoveSyslogGenerationsBatch enumerates dir once and removes every active
// or rotated generation matching any validated configured syslog basename
// (#20908). Overlapping basenames match each entry at most once; symlinks are
// refused as typed skips because rsyslog follows output links.
func wipeRemoveSyslogGenerationsBatch(dir string, bases []string, fail func(error), skipped *[]configstore.SymlinkedTarget, hardlinks *[]configstore.HardlinkedPath) {
	if len(bases) == 0 {
		return
	}
	entries, err := wipeReadDir(dir)
	if err != nil {
		fail(err)
		return
	}
	for _, e := range entries {
		matched := false
		for _, base := range bases {
			if wipeIsLogGeneration(e.Name(), base) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		path := filepath.Join(dir, e.Name())
		found, herr := configstore.CollectHardlinkedFiles(path, "")
		*hardlinks = append(*hardlinks, found...)
		fail(herr)
		if sk, isLink := configstore.SymlinkTarget(path); isLink {
			slog.Warn("zeroize: syslog output generation is a symlink; NOT erasing it",
				"path", sk.Path, "target", sk.Target)
			*skipped = append(*skipped, sk)
			continue
		}
		fail(os.Remove(path))
	}
}

// wipeRemoveSyslogGenerations is the single-basename wrapper around
// wipeRemoveSyslogGenerationsBatch.
func wipeRemoveSyslogGenerations(dir, base string, fail func(error), skipped *[]configstore.SymlinkedTarget, hardlinks *[]configstore.HardlinkedPath) {
	wipeRemoveSyslogGenerationsBatch(dir, []string{base}, fail, skipped, hardlinks)
}

// wipeRemoveLogGenerations removes the active log file plus every rotated
// generation under dir, and nothing else: entries are ReadDir-enumerated and
// only exact base / recognized rotation names are Removed, so host logs
// sharing the directory (auth.log, syslog, ...) are never touched. An absent
// dir is the goal state (os.ErrNotExist excluded by fail). Hardlinked files
// are removed at the managed name but reported so the surviving sibling
// cannot be mistaken for a clean wipe. A link at a log path is unlinked
// WITHOUT a #9013 refusal: both xpf writers open O_NOFOLLOW and verify a
// regular file, so a pre-planted link was never written through and its
// target holds no xpf log content — unlinking it erases everything xpf owns,
// and refusing would fail a factory reset over a file that is not ours.
// (The rsyslog-written syslog outputs below CANNOT take this branch: rsyslog
// follows links, so a link there may route tenant logs to the target volume.)
func wipeRemoveLogGenerations(dir, base string, fail func(error), hardlinks *[]configstore.HardlinkedPath) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		fail(err)
		return
	}
	for _, e := range entries {
		if !wipeIsLogGeneration(e.Name(), base) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		found, herr := configstore.CollectHardlinkedFiles(path, "")
		*hardlinks = append(*hardlinks, found...)
		fail(herr)
		fail(os.Remove(path))
	}
}

// wipeRemoveRsyslogDropins removes the xpf-owned output selectors so a
// daemon restart cannot recreate a configured log destination after zeroize.
// Only the exact generated `10-xpf-*.conf` shape is owned; neighboring
// distribution/operator drop-ins remain untouched.
func wipeRemoveRsyslogDropins(dir string, fail func(error), skipped *[]configstore.SymlinkedTarget, hardlinks *[]configstore.HardlinkedPath) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		fail(err)
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "10-xpf-") || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		found, herr := configstore.CollectHardlinkedFiles(path, "")
		*hardlinks = append(*hardlinks, found...)
		fail(herr)
		if sk, isLink := configstore.SymlinkTarget(path); isLink {
			slog.Warn("zeroize: rsyslog drop-in is a symlink; NOT erasing it",
				"path", sk.Path, "target", sk.Target)
			*skipped = append(*skipped, sk)
			continue
		}
		fail(os.Remove(path))
	}
}

// wipeFirewallLogs erases the prior tenant's firewall logs as part of a
// factory reset (#10300): without it `request system zeroize` returned a clean
// receipt while the session/policy/NAT forensics survived under /var/log for
// the next tenant (or disk owner) to read. Security-critical: any error is
// surfaced so a partial wipe is never reported as a clean factory reset.
//
// The wiped surface, enumerated from the logging paths (miss none):
//   - /var/log/xpf/security.log plus .<N> rotations (static default);
//   - /var/log/xpf-flow-trace/*, the whole dedicated flow-trace dir
//     (interactive monitor trace #5038 and, since #16576, the configured
//     persistent trace plus its rotations);
//   - /var/log/frr/frr-reload.log plus recognized rotated generations
//     (legacy cleartext routing-auth log residue, #19463 — erased narrowly
//     via dirfd/O_NOFOLLOW without touching other FRR daemon logs);
//   - /var/log/<name> and recognized host-rotation forms for each configured
//     `system syslog file` output;
//
// Explicitly NOT covered (receipt scope): journald copies and the remote
// syslog collector (the durable cross-wipe record lives there by design,
// #4108 F8). The console offline path with no loaded config cannot name
// custom syslog/trace destinations (same honest disposition as a custom
// archive dir there, #7173); its static xpf log surfaces are still erased.
func wipeFirewallLogs(inv ZeroizeLogInventory) error {
	var firstErr error
	fail := func(err error) {
		if err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	var skipped []configstore.SymlinkedTarget
	var hardlinks []configstore.HardlinkedPath

	// Static legs: the security log (fixed default path), the dedicated
	// interactive-trace namespace, and legacy FRR reload logs (#19463).
	// RemoveAll on a symlinked trace dir unlinks the LINK only and is honest
	// here: openTraceFile refuses a symlinked dir (#8482), so nothing xpf owns
	// was ever written through it.
	wipeRemoveLogGenerations(wipeSecurityLogDir, wipeSecurityLogBase, fail, &hardlinks)
	found, herr := configstore.CollectHardlinkedFiles(wipeFlowTraceDir, "")
	hardlinks = append(hardlinks, found...)
	fail(herr)
	fail(os.RemoveAll(wipeFlowTraceDir))
	wipeRemoveFRRReloadLogs(wipeVarLogDir, fail, &skipped, &hardlinks)

	// Configured persistent trace, plus the writer's rotated generations.
	// Since #16576 the persistent writer is confined to the same dedicated
	// xpf-flow-trace dir as the interactive monitor trace (RemoveAll above
	// already erases every entry there); this leg is the named-generation
	// backstop inside that dir. It must NOT resolve the basename under
	// /var/log itself: a host log sharing the name (auth.log, syslog) is
	// not xpf's and must survive a zeroize that names it only as a trace.
	if inv.TraceFile != "" {
		if !wipeValidLogBaseName(inv.TraceFile) {
			slog.Warn("zeroize: ignoring invalid flow-trace filename; the writer refuses it too, so no trace was written",
				"name", inv.TraceFile)
		} else {
			wipeRemoveLogGenerations(wipeFlowTraceDir, inv.TraceFile, fail, &hardlinks)
		}
	}

	// Configured syslog file outputs. Rsyslog itself does not rotate these
	// destinations (#7146), but host logrotate may leave numeric/compressed or
	// dateext generations. Validate all configured names once and enumerate
	// /var/log in a single ReadDir pass (#20908).
	seenSyslog := make(map[string]struct{}, len(inv.SyslogFiles))
	validSyslog := make([]string, 0, len(inv.SyslogFiles))
	for _, name := range inv.SyslogFiles {
		if err := config.ValidateSyslogFileName(name); err != nil {
			slog.Warn("zeroize: ignoring invalid syslog file name; no drop-in was rendered for it, so rsyslog wrote nothing",
				"name", name, "err", err)
			continue
		}
		if _, dup := seenSyslog[name]; dup {
			continue
		}
		seenSyslog[name] = struct{}{}
		validSyslog = append(validSyslog, name)
	}
	wipeRemoveSyslogGenerationsBatch(wipeVarLogDir, validSyslog, fail, &skipped, &hardlinks)

	// Remove xpf-owned rsyslog selectors as part of the same firewall-log
	// surface. This leg is independent of the config inventory because stale
	// selectors are exactly what can recreate configured outputs after the
	// config state has been erased.
	wipeRemoveRsyslogDropins(wipeRsyslogConfDir, fail, &skipped, &hardlinks)

	// Durability (#5197, #20844): make the unlinks stable before the reboot that
	// completes the reset. Confirmed absence needs no sync; any non-ENOENT Stat
	// or sync error is propagated via fail.
	wipeSyncDirIfExists(wipeSecurityLogDir, fail)
	wipeSyncDirIfExists(wipeVarLogDir, fail)
	wipeSyncDirIfExists(wipeRsyslogConfDir, fail)

	var result []error
	if len(skipped) > 0 {
		result = append(result, &configstore.FactoryResetSymlinkError{Skipped: skipped})
	}
	if len(hardlinks) > 0 {
		result = append(result, &configstore.FactoryResetHardlinkError{Paths: hardlinks})
	}
	if firstErr != nil {
		result = append(result, firstErr)
	}
	switch len(result) {
	case 0:
		return nil
	case 1:
		return result[0]
	default:
		return errors.Join(result...)
	}
}

// PerformZeroizeWipeWithLogInventory is the shared, crash-aware factory-reset
// primitive. It snapshots the inventory durably before erasing any leg,
// completes every external secret/log leg before removing the config state,
// and removes the marker only after every leg is durable.
func PerformZeroizeWipeWithLogInventory(configDir, configBase, archiveDir string, inv ZeroizeLogInventory) error {
	return performWipeWithLogInventory(configDir, configBase, archiveDir, inv, wipeComplete)
}

// Completion selects what a successful wipe records in the reset
// handoff flag. The daemon-gated paths (gRPC ZeroizeFn, console
// factoryResetFn) run daemon post-verification AFTER the wipe returns, so
// the wipe must record PENDING (with the pre-wipe helper path the daemon
// post-verify and boot repair need) and let the daemon flip the flag
// clean only after its verification passes — a crash between a clean
// write and daemon verification would otherwise open N+1 provisioning
// over unverified residue (#10769 d05-F6). The ungated paths (no daemon
// to verify) complete immediately, preserving the historical behavior.
// Exported (with PendingCompletion) so pkg/grpcapi's gated closure can
// construct the pending completion after the #16138 extraction;
// production callers otherwise use PerformZeroizeWipePending /
// PerformZeroizeWipeUngated instead of constructing one directly.
type Completion struct {
	// pending records ResetHandoffPending instead of clean, keeping the
	// daemon-verification outcome open.
	pending bool
	// helperPath is the pre-wipe effective helper state path, recorded
	// durably so boot repair sweeps it instead of re-deriving the
	// default from the (by then erased) config. "" when unknown.
	helperPath string
	// configDir is the resolved config root whose durable DHCP client lease
	// artifacts (dhcp-lease-* and crash temps) are re-verified at final
	// verification (#19263). Populated by performWipeWithLogInventory.
	configDir string
	// abandonDDNS enables the explicit local-only exit (#19369): skips the
	// empty-DDNS-store preflight and erases DDNS ownership stores plus
	// degraded/corrupt residue locally after logging abandoned records.
	abandonDDNS bool
	// tailscaleStateDirs carries the persistent Tailscale state-dirs captured
	// before config erasure for final verification (#20171).
	tailscaleStateDirs []string
}

// wipeComplete is the completion for legacy/test direct wipes with no
// known helper path: no daemon runs post-verification, so the wipe's own
// final verification grounds clean, minus the helper class it cannot name.
var wipeComplete = Completion{}

// PerformZeroizeWipePending runs the shared wipe but records a PENDING
// handoff (dirty until the caller flips it clean) instead of completing.
// Gated callers (daemon factoryReset) use it with the pre-wipe effective
// helper state path, then flip the flag clean after post-verification.
func PerformZeroizeWipePending(configDir, configBase, archiveDir string, inv ZeroizeLogInventory, helperPath string) error {
	return performWipeWithLogInventory(configDir, configBase, archiveDir, inv, Completion{pending: true, helperPath: helperPath})
}

// PerformZeroizeWipePendingAbandonDDNS is the local-only DDNS-abandon variant
// of PerformZeroizeWipePending (#19369).
func PerformZeroizeWipePendingAbandonDDNS(configDir, configBase, archiveDir string, inv ZeroizeLogInventory, helperPath string) error {
	return performWipeWithLogInventory(configDir, configBase, archiveDir, inv, Completion{pending: true, helperPath: helperPath, abandonDDNS: true})
}

// PerformZeroizeWipeUngated runs the shared wipe to completion for callers
// with no daemon post-verification (offline console recovery, NoDataplane
// gRPC fallback). Unlike the gated pending variant it must erase and verify
// the helper state file itself: no helper stop/sweep follows, so an
// unerased custom state file would otherwise survive under a clean
// receipt. helperPath is the pre-wipe effective path (never "").
func PerformZeroizeWipeUngated(configDir, configBase, archiveDir string, inv ZeroizeLogInventory, helperPath string) error {
	return performWipeWithLogInventory(configDir, configBase, archiveDir, inv, Completion{pending: false, helperPath: helperPath})
}

// PerformZeroizeWipeUngatedAbandonDDNS is the local-only DDNS-abandon variant
// of PerformZeroizeWipeUngated for offline/no-daemon recovery (#19369).
func PerformZeroizeWipeUngatedAbandonDDNS(configDir, configBase, archiveDir string, inv ZeroizeLogInventory, helperPath string) error {
	return performWipeWithLogInventory(configDir, configBase, archiveDir, inv, Completion{pending: false, helperPath: helperPath, abandonDDNS: true})
}

// Pending reports whether this completion records a PENDING handoff
// (gated path) rather than completing clean in-wipe.
func (c Completion) Pending() bool { return c.pending }

// HelperPath returns the pre-wipe effective helper state path recorded
// in the handoff ("" when unknown).
func (c Completion) HelperPath() string { return c.helperPath }

// PendingCompletion returns the gated completion: record PENDING (with
// the pre-wipe helper path) and let the daemon flip the flag clean only
// after its post-verification passes.
func PendingCompletion(helperPath string) Completion {
	return Completion{pending: true, helperPath: helperPath}
}

// PerformZeroizeWipePendingWithInventory runs the shared wipe with the
// gated PENDING completion (records pending with helperPath instead of
// completing clean). It is the production entry pkg/grpcapi's gated
// closure dispatches to; statically bound, never a variable.
func PerformZeroizeWipePendingWithInventory(configDir, configBase, archiveDir string, inv ZeroizeLogInventory, helperPath string) error {
	return performWipeWithLogInventory(configDir, configBase, archiveDir, inv, PendingCompletion(helperPath))
}

// performWipeWithLogInventory is the shared wipe implementation behind
// every exported Perform* entry. It is a plain function (#16138 fold-2):
// production wrappers call it directly and there is no dispatch variable
// for any caller — production or test — to swap.
func performWipeWithLogInventory(configDir, configBase, archiveDir string, inv ZeroizeLogInventory, completion Completion) error {
	// External cleanup authority must be proven empty before beginZeroize
	// writes a marker or any destructive leg can remove provider credentials.
	// Wrapped in the same sentinels as the inner erase legs so callers
	// classifying aborts with errors.Is see one shape from either layer.
	if completion.abandonDDNS {
		if err := wipeCheckDDNSStateErasableForAbandon(); err != nil {
			return fmt.Errorf("%w: %w", errWipeDDNSOwnership, err)
		}
	} else if err := wipeCheckDDNSStateEmpty(); err != nil {
		return fmt.Errorf("%w: %w (to proceed locally without withdrawing published DNS records, run %q)", errWipeDDNSOwnership, err, ddns.ZeroizeAbandonCommand)
	}
	if err := ipsec.CheckConnStateEmpty(wipeIPsecStatePath); err != nil {
		return fmt.Errorf("%w: %w", errWipeIPsecOwnership, err)
	}
	// #16443: a busy provisioned account must refuse BEFORE beginZeroize
	// writes the pending marker, so a refused zeroize leaves every surface
	// (including the day-0 loader gate) exactly as it was. performWipe
	// re-checks immediately before its destructive legs.
	if err := checkProvisionedAccountsIdle(); err != nil {
		return err
	}
	// #20171: capture any persistent Tailscale state-dirs from the active
	// config before beginZeroize persists the pending marker and before
	// wipeConfigDir erases the config root. On a crash retry, beginZeroize
	// reloads the persisted record's TailscaleStateDirs automatically.
	if discovered := discoverTailscaleStateDirs(configDir, configBase); len(discovered) > 0 {
		inv.TailscaleStateDirs = mergeTailscaleStateDirs(inv.TailscaleStateDirs, discovered)
	}
	record, err := beginZeroize(configDir, configBase, archiveDir, inv)
	if err != nil {
		return err
	}
	configDir, configBase, archiveDir, inv =
		record.ConfigDir, record.ConfigBase, record.ArchiveDir, record.LogInventory

	var errs []error
	if err := performWipeWithOptions(configDir, configBase, archiveDir, completion.abandonDDNS); err != nil {
		if errors.Is(err, errWipeDDNSOwnership) ||
			errors.Is(err, errWipeIPsecOwnership) ||
			errors.Is(err, errWipeKeaStop) {
			return err
		}
		errs = append(errs, err)
	}
	if err := wipeTailscaleStateDirs(inv.TailscaleStateDirs); err != nil {
		errs = append(errs, err)
	}
	if err := wipeFirewallLogs(inv); err != nil {
		errs = append(errs, err)
	}
	// Config state is last. A crash before or during this leg leaves the
	// pending marker intact, and every external credential/log surface has
	// already been attempted.
	if err := wipeConfigDir(configDir, configBase); err != nil {
		errs = append(errs, err)
	}
	// Ungated wipes erase helper and manager-owned persistent runtime state
	// themselves. Gated wipes wait for the daemon to stop writers and sweep
	// both files post-stop.
	if !completion.pending {
		if err := wipeEraseResetState(completion.helperPath); err != nil {
			errs = append(errs, err)
		}
	}
	// Final verification runs after every leg and immediately before the
	// markers may clear, so a fence-escaper write that landed after an
	// early per-leg check fails the wipe here with the boot gate intact.
	completion.configDir = configDir
	completion.tailscaleStateDirs = inv.TailscaleStateDirs
	if err := wipeFinalEraseVerification(completion); err != nil {
		errs = append(errs, err)
	}
	switch len(errs) {
	case 0:
		return completeZeroize(record, completion)
	case 1:
		return errs[0]
	default:
		return errors.Join(errs...)
	}
}
