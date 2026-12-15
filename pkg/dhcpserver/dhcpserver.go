// Package dhcpserver manages Kea DHCP server configuration and lifecycle.
package dhcpserver

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// systemctlTimeout bounds every systemctl shell-out. Apply/Clear run on
// the config-apply path under applyConfigLocked's applySem
// (daemon_apply.go d.dhcpServer.Apply), so a hung systemctl (dbus
// stall, wedged Kea stop job) would otherwise block every commit
// indefinitely. Mirrors the 15s FRR reload precedent
// (pkg/frr/manager.go reloadTimeout). #1794/#1800.
const systemctlTimeout = 15 * time.Second

// runSystemctl runs `systemctl <args...>` under systemctlTimeout. On
// failure the returned error includes the captured output, so callers
// that previously logged a bare exit status now surface the systemd
// diagnostic too.
func runSystemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), systemctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	// WaitDelay caps the post-SIGKILL pipe-drain window.
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// queryUnitState runs `systemctl is-active <unit>` and returns the recognized
// systemd unit state string ("active", "activating", "reloading",
// "deactivating", "inactive", "failed", "unknown", "maintenance"). An
// unrecognized/empty output, missing binary, or timeout returns a non-nil error
// so callers fail closed (#4870, #19760).
func queryUnitState(unit string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), systemctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", "is-active", unit)
	cmd.WaitDelay = 5 * time.Second
	out, runErr := cmd.Output()
	state := strings.TrimSpace(string(out))
	switch state {
	case "active", "activating", "reloading", "deactivating",
		"inactive", "failed", "unknown", "maintenance":
		// A recognized state string on stdout is authoritative regardless of
		// systemctl's non-zero exit code for non-active states.
		return state, nil
	}
	if runErr == nil {
		runErr = fmt.Errorf("unrecognized output %q", state)
	}
	return "", fmt.Errorf("systemctl is-active %s: %w", unit, runErr)
}

func unitStateActiveForStop(state string) (bool, error) {
	switch state {
	case "active", "activating", "reloading", "deactivating":
		// "deactivating" counts as active-for-stop (Codex review on PR #1835):
		// a previous daemon or external restart job can be mid-stop with a
		// queued start behind it — skipping stop here could let that queued
		// start resurrect Kea after config removal.
		return true, nil
	case "inactive", "failed", "unknown", "maintenance":
		return false, nil
	default:
		return false, fmt.Errorf("unrecognized systemd unit state %q", state)
	}
}

func unitStateHealthyForDesired(state string) (bool, error) {
	switch state {
	case "active", "reloading":
		return true, nil
	case "activating", "deactivating", "inactive", "failed", "unknown", "maintenance":
		// #19760: a "deactivating" unit is stopping with no guaranteed start
		// behind it, and an "activating" unit has not finished starting (and
		// includes crashed SubState=auto-restart units). Desired-service
		// reconciliation must NOT skip restart or publish healthy lease
		// authority unless the unit is actually "active" or "reloading".
		return false, nil
	default:
		return false, fmt.Errorf("unrecognized systemd unit state %q", state)
	}
}

const (
	// DefaultKea4ConfPath / DefaultKea6ConfPath are the Kea server config files
	// xpf renders. Exported so a factory-reset zeroize can erase them directly
	// (#4585) — xpf owns these whole files, so a wipe removes them outright.
	DefaultKea4ConfPath = "/etc/kea/kea-dhcp4.conf"
	DefaultKea6ConfPath = "/etc/kea/kea-dhcp6.conf"

	kea4Config = DefaultKea4ConfPath
	kea6Config = DefaultKea6ConfPath
	kea4Svc    = "kea-dhcp4-server"
	kea6Svc    = "kea-dhcp6-server"
	// Kea memfile lease databases hold prior clients' MAC, hostname, and IP
	// data. Export the defaults so factory reset can erase these exact files
	// only after both Kea units have been stopped.
	DefaultKeaLeaseFile4Path = "/var/lib/kea/kea-leases4.csv"
	DefaultKeaLeaseFile6Path = "/var/lib/kea/kea-leases6.csv"
	keaLeaseFile4            = DefaultKeaLeaseFile4Path
	keaLeaseFile6            = DefaultKeaLeaseFile6Path
)

// libDHCPLeaseCmdsPath is the absolute path of the lease_cmds hook library.
// The #2239 lease-sync read/seed path issues lease{4,6}-get-all and
// lease{4,6}-add over the control socket; both require this hook loaded in the
// generated Kea config. It ships in kea-common (live-verified 3.0.3), so no new
// apt package is needed; if the file is ever absent the read path falls back to
// the memfile parser.
const libDHCPLeaseCmdsPath = "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so"

// Manager manages Kea DHCP server processes.
//
// The manager is authoritative over the kea-dhcp{4,6}-server units
// (#1778): it reconciles against the ACTUAL systemd unit state
// (`systemctl is-active`) rather than process-local booleans, so a
// stale Kea left running by a previous xpfd instance is stopped when
// the current config has no matching dhcp-server stanza.
type Manager struct {
	mu        sync.Mutex
	confPath4 string
	confPath6 string

	// renderedConfig{4,6} are the bytes most recently written for each
	// family. appliedConfig{4,6} are the exact bytes last successfully loaded
	// into an active unit; unchanged, active families need no restart. Guarded
	// by mu.
	renderedConfig4 []byte
	renderedConfig6 []byte
	appliedConfig4  []byte
	appliedConfig6  []byte

	// Seams for tests (see test_seams.go). Production instances get
	// the package-level implementations from New().
	runSystemctl func(args ...string) error
	unitState    func(unit string) (string, error)
	unitActive   func(unit string) (bool, error)
	warn         func(msg string, args ...any)

	// Generation-ordered supersession (#1835 F2 redesign after the
	// Codex confirm on PR #1835 head dcd98cf8e). EVERY applier — sync
	// Apply, sync ApplyClusterCommit, and ApplyAsync — allocates a
	// monotonic generation at CALL ENTRY from applyGen. The shared
	// apply body skips any request whose gen is <= lastAppliedGen
	// (a newer desired state already won), so a queued async request
	// can never be applied over a later synchronous commit and vice
	// versa: allocation order == arrival order, and the final state
	// is always the newest caller's.
	applyGen atomic.Uint64
	// lastAppliedGen is the generation of the newest desired state
	// whose apply body ran (guarded by mu). Set even when the apply
	// errored: the newest state was ATTEMPTED, and replaying an older
	// state over a failed newer one would regress desired state.
	// lastAppliedGenAtomic mirrors lastAppliedGen for lock-free supersession
	// checks in applyAsyncWorker before invoking an async preApply hook.
	lastAppliedGen       uint64
	lastAppliedGenAtomic atomic.Uint64
	// shuttingDown latches at daemon shutdown (#6787). Once set, EVERY
	// applier — sync Apply, ApplyClusterCommit, and the async worker —
	// coerces its desired state to nil, so no late caller can restart Kea
	// after the node has begun relinquishing ownership.
	//
	// A latch rather than a second stop call, because the hazard is a race,
	// not a missed step: `Shutdown` runs BEFORE the priority-0 withdrawal so
	// this node stops serving before the peer starts, which leaves a window in
	// which a VRRP MASTER transition can still enqueue an ApplyAsync with a
	// HIGHER generation and re-arm the units. The supersession guard cannot
	// help there — the racing request is genuinely newer. Coercing rather than
	// REFUSING keeps the reconcile idempotent and convergent: a late applier
	// still runs, and still lands on "stopped".
	shuttingDown atomic.Bool
	// shutdownStopped and shutdownErr track the outcome of the most recent
	// post-latch stop attempt under mu (#19889) so a synchronous Shutdown
	// overtaken by a newer coerced apply propagates a failed stop instead of
	// returning nil on gen supersession, while still accepting a demonstrably
	// successful overtaking stop.
	shutdownStopped bool
	shutdownErr     error
	// afterShutdownGenForTest is a test-only barrier invoked in Shutdown after
	// latching shuttingDown and allocating gen, before acquiring mu (#19889).
	afterShutdownGenForTest func(gen uint64)
	// staleApplySkips counts apply bodies skipped as superseded
	// (observable by tests; useful telemetry if exported later).
	staleApplySkips atomic.Uint64

	// applyFailed records whether the most recently COMPLETED apply
	// attempt returned an error. #6535: in cluster mode the only trigger
	// for a Kea apply is the RG-transition EDGE (applyRethServicesForRG /
	// clearRethServicesForRG, both gated on tr.Changed) or an operator
	// commit — there is no periodic converger — so a failed apply is
	// simply lost. The node that should be serving stays dark, or the node
	// that should have stopped keeps serving, until the next transition or
	// commit: persistent dual-DHCP (or no-DHCP) after a failover. This flag
	// is the debt a converger can consume; it is advanced ONLY on a
	// completed attempt and cleared only by a successful one.
	//
	// A SUPERSEDED apply (gen <= lastAppliedGen) deliberately leaves it
	// alone: that request never ran, and the newer state that displaced it
	// owns the outcome.
	//
	// Guarded by retryMu, NOT mu. mu is held for the whole apply body,
	// which shells out to systemctl under a 15 s bound; a converger
	// running on the daemon's 2 s reconcile tick must be able to ask
	// "did the last attempt fail?" without blocking behind a restart
	// that is still running. Lock order is mu -> retryMu (only the tail
	// of apply takes both); ClaimApplyRetry takes retryMu alone.
	applyFailed bool
	// lastRetryClaim is when a converger last CLAIMED a retry, used to
	// space out retries. Kea applies shell out to systemctl with a 15 s
	// bound, so a permanently broken Kea must not be re-driven on every
	// 2 s reconcile tick. Guarded by retryMu.
	lastRetryClaim time.Time
	retryMu        sync.Mutex

	// ApplyAsync mailbox (#1835 F2): a mutex-guarded 1-slot pending
	// pointer plus a cap-1 wake channel, consumed by a single lazily
	// started worker goroutine, so VRRP transition callbacks never
	// block behind a 15s systemctl. (The first design used a cap-1
	// data channel with a send-after-drain retry loop; Codex showed
	// that loop is ABA-racy — an old producer could drain a newer
	// producer's request and land its older one. The pending slot is
	// overwritten only by a higher gen, so it is monotonic.)
	asyncOnce    sync.Once
	asyncMu      sync.Mutex
	pendingAsync *asyncApplyReq
	asyncNotify  chan struct{}
	// In-flight async apply tracking (#19268), guarded by asyncMu. Allows a
	// racing non-clear sync apply to wait for an already-popped preApply CSV
	// write so Kea never starts ahead of the pre-seed when the sync commit
	// supersedes the in-flight async request.
	inFlightAsyncGen    uint64
	inFlightPreSeedDone chan struct{}
	// asyncWorkerStarts counts worker goroutine launches; tests assert
	// the sync.Once keeps it at 1 across ApplyAsync bursts.
	asyncWorkerStarts atomic.Int32

	authorityMu      sync.Mutex
	authorityResults [2]leaseAuthorityResult

	// #2239 HA DHCP-server lease synchronization (PATH C). When
	// leaseSyncEnabled is set (cluster + `dhcp-lease-synchronization`
	// knob), the generated Kea config gains a unix control-socket and the
	// lease_cmds hook so leases can be read (lease{4,6}-get-all) and seeded
	// (lease{4,6}-add) without racing the memfile. The flag is set by the
	// daemon via SetLeaseSyncEnabled before an apply; standalone / knob-off
	// leaves the config bit-identical to pre-#2239.
	leaseSyncEnabled atomic.Bool

	// keaDial / ctrlSocket{4,6} / leaseFile{4,6} are test seams for the
	// lease-sync read/seed path (lease_sync.go). Production leaves them
	// zero, which selects net.Dial + the package-default paths.
	keaDial     keaSocketDialer
	ctrlSocket4 string
	ctrlSocket6 string
	leaseFile4  string
	leaseFile6  string

	// Kea runtime-user resolution for the memfile pre-seed (#2450). The
	// pre-seeded lease memfile must be chowned to the unprivileged Kea user
	// (_kea / kea) so Kea can open it RW on takeover; otherwise it fails to
	// start (EACCES) and DHCP goes dark. keaOwnerLookup is a test seam (nil
	// selects the real os/user lookup); the resolution is cached behind
	// keaOwnerOnce so the takeover path does not read /etc/passwd per
	// pre-seed.
	keaOwnerOnce   sync.Once
	keaOwnerLookup func() (uid, gid int, ok bool)
	keaOwnerUID    int
	keaOwnerGID    int
	keaOwnerOK     bool
	// keaOwnerWarnOnce guards the absent-user warning INDEPENDENTLY of
	// keaOwnerOnce (#16101 fold): the lookup cache may be populated
	// silently by a config render, so the pre-seed warning must key off
	// the resolution OUTCOME (unresolved) at pre-seed time, not off
	// which caller happened to run the lookup first.
	keaOwnerWarnOnce sync.Once
}

// SetLeaseSyncEnabled toggles emission of the Kea control-socket + lease_cmds
// hook in the generated config (#2239). It takes effect on the next apply; the
// daemon calls it from the config-apply path when the cluster
// `dhcp-lease-synchronization` knob is set.
func (m *Manager) SetLeaseSyncEnabled(enabled bool) {
	m.leaseSyncEnabled.Store(enabled)
}

// LeaseApplyAuthority binds one apply request to the ownership scopes that
// were used to generate its Kea configuration. Manager publishes the result
// only from the exact per-family apply branch, so receivers never infer
// authority from a later socket read or a newer config.
type LeaseApplyAuthority struct {
	Generation uint64
	Scopes4    []LeaseScopeAuthority
	Scopes6    []LeaseScopeAuthority
}

type leaseAuthorityResult struct {
	generation uint64
	scopes     []LeaseScopeAuthority
	applied    bool
}

// LeaseAuthorityResult returns the immutable result of the most recent
// authority-bearing apply for family 4 or 6.
func (m *Manager) LeaseAuthorityResult(family int) (generation uint64, scopes []LeaseScopeAuthority, applied bool) {
	if family != 4 && family != 6 {
		return 0, nil, false
	}
	m.authorityMu.Lock()
	defer m.authorityMu.Unlock()
	r := m.authorityResults[authorityResultIndex(family)]
	return r.generation, append([]LeaseScopeAuthority(nil), r.scopes...), r.applied
}

// PreSeedFunc runs takeover lease memfile pre-seeding on applyAsyncWorker (or
// ahead of a superseding non-clear sync apply) for the exact coalesced set of
// promoted RG IDs bound to that request, receiving the apply generation so
// withQuiescedPreSeedForGen can verify non-supersession under m.mu before
// issuing dhcp-disable (#19268).
type PreSeedFunc func(applyGen uint64, rgIDs []int)

// asyncApplyReq is one desired DHCP-server state for the ApplyAsync
// worker. gen orders it against every other applier (sync and async);
// reason is logging context only (which VRRP transition asked).
// Lease authority is optional for compatibility with callers outside HA DHCP.
// preApply and preSeedRGs, when non-nil/non-empty, run on applyAsyncWorker
// immediately before m.apply (or ahead of a superseding non-clear sync apply)
// so takeover lease pre-seeding executes off HA event loops without blocking
// on m.mu or systemctl (#19268).
type asyncApplyReq struct {
	gen        uint64
	cfg        *config.DHCPServerConfig
	reason     string
	authority  *LeaseApplyAuthority
	preApply   PreSeedFunc
	preSeedRGs map[int]struct{}
}

// New creates a new DHCP server manager.
func New() *Manager {
	return &Manager{
		confPath4:    kea4Config,
		confPath6:    kea6Config,
		runSystemctl: runSystemctl,
		unitState:    queryUnitState,
		warn:         slog.Warn,
	}
}

func (m *Manager) queryUnitActiveForStop(unit string) (bool, error) {
	if m.unitActive != nil {
		return m.unitActive(unit)
	}
	fn := m.unitState
	if fn == nil {
		fn = queryUnitState
	}
	state, err := fn(unit)
	if err != nil {
		return false, err
	}
	return unitStateActiveForStop(state)
}

func (m *Manager) queryUnitHealthyForDesired(unit string) (bool, error) {
	if m.unitActive != nil {
		return m.unitActive(unit)
	}
	fn := m.unitState
	if fn == nil {
		fn = queryUnitState
	}
	state, err := fn(unit)
	if err != nil {
		return false, err
	}
	return unitStateHealthyForDesired(state)
}

// Apply reconciles the Kea DHCP servers with the xpf DHCP server
// config. For each configured family it regenerates the Kea config and
// restarts unless the unit is active with the exact same config already
// loaded successfully. For each unconfigured family (including cfg == nil)
// it stops the unit if systemd reports it active — regardless of whether this
// process started it — and removes the generated config file.
//
// Fail-closed (#1778): a restart failure (or a failure to stop an
// active unit that is no longer in config) is returned to the caller
// so a config commit surfaces the failure instead of reporting
// success while no DHCP service is running. A nil return can also
// mean the request was superseded by a newer applier (gen ordering);
// being superseded is not a failure — the newer desired state won.
func (m *Manager) Apply(cfg *config.DHCPServerConfig) error {
	return m.applySyncWithPendingPreSeed(cfg)
}

// ApplyWithLeaseAuthority is the standalone synchronous counterpart to
// ApplyAsyncWithLeaseAuthority. The authority is committed only after each
// family's config/reconcile branch succeeds, so a config commit cannot leave
// a stale proof from the previous generation.
func (m *Manager) ApplyWithLeaseAuthority(cfg *config.DHCPServerConfig, authority LeaseApplyAuthority) error {
	return m.applySyncWithPendingPreSeed(cfg, &authority)
}

// ApplyClusterCommit reconciles for a cluster-mode config commit
// (#1835 F3, #19385). Callers pass the ownership-filtered desired config
// (mastered RG interfaces plus local node-local interfaces, or nil when
// nothing survives for a family). Configured families ALWAYS get a freshly
// generated config file and start/restart whenever the unit is inactive,
// failed, uncertain, or active with different config bytes — preserving the
// active + unchanged-bytes no-restart short-circuit (#10896) and coordinating
// with any queued or in-flight async takeover pre-seed (#19268). Unconfigured
// families (including cfg == nil on non-owner standby nodes) are cleared via
// clearFamilyLocked, so non-owner standbys stay stopped. Fail-closed like
// Apply: generate/restart/stop failures are returned so the commit surfaces
// them.
func (m *Manager) ApplyClusterCommit(cfg *config.DHCPServerConfig) error {
	return m.applySyncWithPendingPreSeed(cfg)
}

// ApplyClusterCommitWithLeaseAuthority is the cluster-commit variant that
// carries the daemon's current lease-authority generation into the worker.
func (m *Manager) ApplyClusterCommitWithLeaseAuthority(cfg *config.DHCPServerConfig, authority LeaseApplyAuthority) error {
	return m.applySyncWithPendingPreSeed(cfg, &authority)
}

// applySyncWithPendingPreSeed allocates gen and coordinates with any older
// queued or already-popped in-flight async takeover before running m.apply
// (#19268):
//   - For a non-clear apply (cfg != nil), if an older async takeover is
//     already executing preApply, waits for that preApply to finish writing
//     the CSV before calling m.apply; if an older queued preApply exists,
//     steals and runs it under this caller's gen so Kea never starts ahead
//     of the pre-seed when this sync commit supersedes the async request.
//   - For a clear apply (cfg == nil) or shutdown, drops any older queued
//     preApply without waiting on inFlightPreSeedDone (quiesceDHCPForReset
//     holds ddnsResetMu.Lock while calling Apply(nil), so clear must never
//     wait on a preApply that takes ddnsResetMu.RLock).
func (m *Manager) applySyncWithPendingPreSeed(cfg *config.DHCPServerConfig, authority ...*LeaseApplyAuthority) error {
	gen := m.applyGen.Add(1)
	if cfg == nil || m.shuttingDown.Load() {
		m.dropPendingPreSeed(gen)
		return m.apply(gen, cfg, authority...)
	}
	preApply, rgIDs, waitPreSeed := m.stealPendingOrInFlightPreSeed(gen)
	if waitPreSeed != nil {
		<-waitPreSeed
	}
	if preApply != nil && !m.shuttingDown.Load() {
		preApply(gen, rgIDs)
	}
	return m.apply(gen, cfg, authority...)
}

// ApplyAsyncWithLeaseAuthority is the HA transition entry point. The
// authority payload is copied into the request and published only when the
// corresponding family reaches its exact successful apply branch.
func (m *Manager) ApplyAsyncWithLeaseAuthority(cfg *config.DHCPServerConfig, reason string, authority LeaseApplyAuthority) {
	m.ApplyAsyncWithPreSeedAndLeaseAuthority(cfg, reason, authority, nil, 0)
}

// ApplyAsyncWithPreSeedAndLeaseAuthority is the HA takeover entry point whose
// optional preApply hook and scoped preSeedRG run on the singleton
// applyAsyncWorker immediately before m.apply (#19268). Running takeover
// memfile pre-seeding on the worker keeps direct-mode VIP takeover,
// watchClusterEvents, VRRP handlers, and the reconcile loop off m.mu and
// systemctl while preserving pre-seed-before-restart ordering.
func (m *Manager) ApplyAsyncWithPreSeedAndLeaseAuthority(cfg *config.DHCPServerConfig, reason string, authority LeaseApplyAuthority, preApply PreSeedFunc, preSeedRG int) {
	cp := authority
	cp.Scopes4 = append([]LeaseScopeAuthority(nil), authority.Scopes4...)
	cp.Scopes6 = append([]LeaseScopeAuthority(nil), authority.Scopes6...)
	var rgs map[int]struct{}
	if preApply != nil {
		rgs = map[int]struct{}{preSeedRG: {}}
	}
	m.enqueueAsync(&asyncApplyReq{
		gen:        m.applyGen.Add(1),
		cfg:        cfg,
		reason:     reason,
		authority:  &cp,
		preApply:   preApply,
		preSeedRGs: rgs,
	})
}

// PrunePendingPreSeedRG removes rgID from any queued async takeover pre-seed
// request so a rapid promote->demote skips pre-seeding that RG without touching
// Kea (#19268).
func (m *Manager) PrunePendingPreSeedRG(rgID int) {
	m.asyncMu.Lock()
	if m.pendingAsync != nil {
		delete(m.pendingAsync.preSeedRGs, rgID)
		if len(m.pendingAsync.preSeedRGs) == 0 {
			m.pendingAsync.preApply = nil
			m.pendingAsync.preSeedRGs = nil
		}
	}
	m.asyncMu.Unlock()
}

// apply is the shared reconcile body for every applier (sync Apply,
// sync ApplyClusterCommit, async worker). gen is the caller's
// generation, allocated at call entry; a request older than the
// newest applied desired state is skipped (superseded — Codex hole 2
// on PR #1835: without this, a queued async request could be applied
// OVER a later synchronous commit's fresh config). Each configured family
// is enforced whenever its unit is inactive, failed, uncertain, or active
// with different config bytes (#10896, #19385); unconfigured families are
// cleared via clearFamilyLocked.
func (m *Manager) apply(gen uint64, cfg *config.DHCPServerConfig, authority ...*LeaseApplyAuthority) error {
	return m.applyInternal(gen, cfg, false, authority...)
}

func (m *Manager) applyInternal(gen uint64, cfg *config.DHCPServerConfig, isShutdown bool, authority ...*LeaseApplyAuthority) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if gen <= m.lastAppliedGen {
		if !isShutdown {
			// A newer desired state has already been applied (or
			// attempted). Skipping is correct, not an error: the caller's
			// state was superseded before it reached the reconcile body.
			m.staleApplySkips.Add(1)
			slog.Debug("skipping superseded DHCP server apply",
				"gen", gen, "last_applied_gen", m.lastAppliedGen)
			return nil
		}
		// #19889: a synchronous Shutdown overtaken by a newer post-latch apply
		// may return nil ONLY when that overtaking stop demonstrably stopped
		// both units. If the overtaking stop failed, propagate its error so
		// daemon shutdown never reports false success while Kea is still active.
		if m.shutdownStopped {
			m.staleApplySkips.Add(1)
			slog.Debug("skipping superseded DHCP server shutdown after confirmed stop",
				"gen", gen, "last_applied_gen", m.lastAppliedGen)
			return nil
		}
		if m.shutdownErr != nil {
			return m.shutdownErr
		}
	}

	// #6787: once shutdown has latched, the only legal desired state is
	// "stopped". A VRRP MASTER transition racing the shutdown allocates a
	// NEWER generation than Shutdown's own apply, so the supersession guard
	// above cannot stop it re-arming Kea after this node has begun
	// relinquishing ownership — which is precisely how both nodes end up
	// serving DHCP on one segment.
	shuttingDown := m.shuttingDown.Load()
	if shuttingDown {
		cfg = nil
	}

	var errs []error
	var auth *LeaseApplyAuthority
	if len(authority) != 0 {
		auth = authority[0]
		if shuttingDown && auth != nil {
			cp := *auth
			cp.Scopes4 = append([]LeaseScopeAuthority(nil), auth.Scopes4...)
			cp.Scopes6 = append([]LeaseScopeAuthority(nil), auth.Scopes6...)
			for i := range cp.Scopes4 {
				cp.Scopes4[i].Served = false
			}
			for i := range cp.Scopes6 {
				cp.Scopes6[i].Served = false
			}
			auth = &cp
		}
	} else {
		m.clearLeaseAuthority()
	}
	want4 := cfg != nil && cfg.DHCPLocalServer != nil && len(cfg.DHCPLocalServer.Groups) > 0
	want6 := cfg != nil && cfg.DHCPv6LocalServer != nil && len(cfg.DHCPv6LocalServer.Groups) > 0

	var err4 error
	applied4 := !shuttingDown
	if want4 {
		if err4 = m.generateKea4Config(cfg); err4 != nil {
			err4 = fmt.Errorf("generate kea4 config: %w", err4)
		} else {
			err4, applied4 = m.reconcileFamilyRestart(kea4Svc, m.renderedConfig4, &m.appliedConfig4)
		}
		if err4 != nil {
			errs = append(errs, err4)
		}
	} else {
		err4 = m.clearFamilyLocked(kea4Svc, m.confPath4)
		if err4 != nil {
			errs = append(errs, err4)
		}
	}
	m.publishLeaseAuthority(4, auth, err4 == nil && applied4)

	var err6 error
	applied6 := !shuttingDown
	if want6 {
		if err6 = m.generateKea6Config(cfg); err6 != nil {
			err6 = fmt.Errorf("generate kea6 config: %w", err6)
		} else {
			err6, applied6 = m.reconcileFamilyRestart(kea6Svc, m.renderedConfig6, &m.appliedConfig6)
		}
		if err6 != nil {
			errs = append(errs, err6)
		}
	} else {
		err6 = m.clearFamilyLocked(kea6Svc, m.confPath6)
		if err6 != nil {
			errs = append(errs, err6)
		}
	}
	m.publishLeaseAuthority(6, auth, err6 == nil && applied6)

	if gen > m.lastAppliedGen {
		m.lastAppliedGen = gen
		m.lastAppliedGenAtomic.Store(gen)
	}
	err := errors.Join(errs...)
	if shuttingDown {
		m.shutdownStopped = err == nil
		m.shutdownErr = err
	}
	// #6535: remember whether a completed apply converged, so a
	// converger can re-drive it. lastAppliedGen deliberately still advances
	// on failure (see its doc comment) — a retry allocates a FRESH gen from
	// applyGen, so it is never blocked by the superseded guard, and leaving
	// the ordering invariant untouched keeps the #1835 coalescing reasoning
	// intact.
	m.noteApplyOutcome(err)
	return err
}
func (m *Manager) publishLeaseAuthority(family int, authority *LeaseApplyAuthority, applied bool) {
	if authority == nil || authority.Generation == 0 {
		return
	}
	var scopes []LeaseScopeAuthority
	switch family {
	case 4:
		scopes = authority.Scopes4
	case 6:
		scopes = authority.Scopes6
	default:
		return
	}
	cp := append([]LeaseScopeAuthority(nil), scopes...)
	for i := range cp {
		cp[i].Generation = authority.Generation
		cp[i].Applied = applied
	}
	m.authorityMu.Lock()
	defer m.authorityMu.Unlock()
	idx := authorityResultIndex(family)
	if authority.Generation < m.authorityResults[idx].generation {
		return
	}
	m.authorityResults[idx] = leaseAuthorityResult{
		generation: authority.Generation,
		scopes:     cp,
		applied:    applied,
	}
}

func authorityResultIndex(family int) int {
	if family == 6 {
		return 1
	}
	return 0
}

func (m *Manager) clearLeaseAuthority() {
	m.authorityMu.Lock()
	defer m.authorityMu.Unlock()
	m.authorityResults = [2]leaseAuthorityResult{}
}

// noteApplyOutcome records whether a completed apply converged. Separate from
// apply's body so the retry state lives under retryMu rather than mu.
func (m *Manager) noteApplyOutcome(err error) {
	m.retryMu.Lock()
	defer m.retryMu.Unlock()
	m.applyFailed = err != nil
}

// applyRetryInterval is the minimum spacing between converger-driven retries
// of a failed apply. A Kea apply regenerates config and shells out to
// systemctl under a 15 s bound; the reconcile loop that drives the retry ticks
// every 2 s, so retrying on every tick would keep a permanently broken Kea
// (missing binary, bad unit) in a continuous restart shell-out. 30 s heals a
// transient fault well inside an operator's notice without that.
const applyRetryInterval = 30 * time.Second

// ClaimApplyRetry reports whether a converger should re-drive the desired
// state because the last completed apply attempt failed, and CLAIMS the retry
// window when it says yes (#6535).
//
// It is a claim rather than a plain predicate for the same reason
// rgStateMachine.ShouldLogRetry is: the caller acts on the answer, and two
// passes must not both act. A caller that claims and then does not enqueue
// only loses one window — the next one re-claims, so it cannot wedge.
//
// The flag is cleared by the next SUCCESSFUL apply, not by the claim, so a
// retry that fails again stays claimable.
func (m *Manager) ClaimApplyRetry(now time.Time) bool {
	m.retryMu.Lock()
	defer m.retryMu.Unlock()
	if !m.applyFailed {
		return false
	}
	if !m.lastRetryClaim.IsZero() && now.Sub(m.lastRetryClaim) < applyRetryInterval {
		return false
	}
	m.lastRetryClaim = now
	return true
}

// Shutdown performs the authoritative DHCP-server stop for daemon shutdown
// (#6787) and is the ONLY stop on that path — before it, an orderly HA
// shutdown withdrew VRRP ownership, cleared rg_active, and stopped the
// heartbeat while leaving the Kea units RUNNING. The peer promoted and started
// its own Kea, so both nodes served DHCP on the same segment: duplicate
// OFFERs, and two lease databases handing out the same addresses with neither
// aware of the other.
//
// It is SYNCHRONOUS on purpose. ApplyAsync's mailbox is drained by a worker
// goroutine, so a stop enqueued during shutdown races process exit and is
// simply lost — the failure mode is "the fix is present and does nothing",
// which looks identical to working. The commit path already has a synchronous
// applier for exactly this reason.
//
// It also LATCHES (see shuttingDown). Shutdown runs before the priority-0
// withdrawal so this node stops serving before the peer starts serving, and
// that ordering leaves a window in which a VRRP MASTER transition can enqueue
// an apply with a NEWER generation. Stopping without latching would let that
// window re-arm the units after the stop had "succeeded".
//
// The error is returned rather than logged so a caller can report a Kea that
// refused to stop; the units are separate systemd services, so a failure here
// means they are still serving and the operator needs to know.
func (m *Manager) Shutdown() error {
	m.shuttingDown.Store(true)
	gen := m.applyGen.Add(1)
	m.dropPendingPreSeed(gen)
	if m.afterShutdownGenForTest != nil {
		m.afterShutdownGenForTest(gen)
	}
	return m.applyInternal(gen, nil, true)
}

// ApplyAsync enqueues an authoritative Apply for cfg and returns
// immediately (#1835 F2). The VRRP event loop calls the Kea manager on
// MASTER/BACKUP transitions; running Apply inline there would hold the
// loop for up to 15s per systemctl shell-out. Instead, desired states
// go through a 1-slot latest-wins mailbox drained by a single worker
// goroutine (started lazily, once per Manager).
//
// Latest-wins coalescing is correct because Apply is an idempotent
// reconcile to the desired state: when transitions arrive faster than
// systemctl completes, intermediate states may be skipped, but the
// newest desired state always wins — the mailbox slot is monotonic in
// gen, and the shared apply body skips any request superseded by a
// newer applier (sync OR async). Pass cfg == nil for an authoritative
// clear (same semantics as Apply(nil)). Errors are logged by the
// worker with the supplied reason; callers that need fail-closed
// errors (the commit path) use the synchronous Apply instead.
func (m *Manager) ApplyAsync(cfg *config.DHCPServerConfig, reason string) {
	m.enqueueAsync(&asyncApplyReq{
		gen:    m.applyGen.Add(1),
		cfg:    cfg,
		reason: reason,
	})
}

func mergePreSeedRGs(dst, src map[int]struct{}) map[int]struct{} {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[int]struct{}, len(src))
	}
	for rg := range src {
		dst[rg] = struct{}{}
	}
	return dst
}

func sortedPreSeedRGIDs(rgs map[int]struct{}) []int {
	if len(rgs) == 0 {
		return nil
	}
	out := make([]int, 0, len(rgs))
	for rg := range rgs {
		out = append(out, rg)
	}
	sort.Ints(out)
	return out
}

func (m *Manager) stealPendingOrInFlightPreSeed(gen uint64) (preApply PreSeedFunc, rgIDs []int, waitPreSeed <-chan struct{}) {
	m.asyncMu.Lock()
	defer m.asyncMu.Unlock()
	if m.inFlightPreSeedDone != nil && m.inFlightAsyncGen < gen {
		waitPreSeed = m.inFlightPreSeedDone
	}
	if m.pendingAsync != nil && m.pendingAsync.gen < gen &&
		m.pendingAsync.preApply != nil && len(m.pendingAsync.preSeedRGs) > 0 {
		preApply = m.pendingAsync.preApply
		rgIDs = sortedPreSeedRGIDs(m.pendingAsync.preSeedRGs)
		// The queued async request is superseded by gen; clear the slot so
		// applyAsyncWorker cannot run m.apply(oldGen) ahead of our preApply+m.apply.
		m.pendingAsync = nil
	}
	return preApply, rgIDs, waitPreSeed
}

func (m *Manager) dropPendingPreSeed(gen uint64) {
	m.asyncMu.Lock()
	if m.pendingAsync != nil && m.pendingAsync.gen < gen {
		m.pendingAsync.preApply = nil
		m.pendingAsync.preSeedRGs = nil
	}
	m.asyncMu.Unlock()
}

// enqueueAsync installs req in the pending slot iff it is the newest
// async request seen, then wakes the singleton worker. Split from
// ApplyAsync so tests can inject a request whose gen was allocated
// earlier (modeling a producer preempted between call entry and
// enqueue — the interleaving behind Codex hole 1).
//
// The gen guard on the overwrite (not unconditional) closes the
// async-vs-async ABA residue: two producers can allocate gens in one
// order and reach this mutex in the other; an unconditional overwrite
// would let the older gen replace the newer one, and with the newer
// gen never applied the lastAppliedGen check could not save it.
func (m *Manager) enqueueAsync(req *asyncApplyReq) {
	m.asyncOnce.Do(func() {
		m.asyncNotify = make(chan struct{}, 1)
		m.asyncWorkerStarts.Add(1)
		go m.applyAsyncWorker()
	})
	m.asyncMu.Lock()
	if m.pendingAsync == nil || req.gen > m.pendingAsync.gen {
		if req.cfg == nil {
			req.preApply = nil
			req.preSeedRGs = nil
		} else if m.pendingAsync != nil && len(m.pendingAsync.preSeedRGs) > 0 {
			// Latest-wins coalescing (#19268): merge any older pending takeover
			// RG set into the newer non-clear request so a DHCP-less RG
			// promotion or sibling RG demotion does not drop pending takeover
			// pre-seeding, while keeping pre-seed RGs strictly scoped to this
			// request.
			req.preSeedRGs = mergePreSeedRGs(req.preSeedRGs, m.pendingAsync.preSeedRGs)
			if req.preApply == nil {
				req.preApply = m.pendingAsync.preApply
			}
		}
		m.pendingAsync = req
	} else if req.preApply != nil && len(req.preSeedRGs) > 0 && m.pendingAsync.cfg != nil {
		// Preempted takeover producer reached asyncMu after a newer non-clear
		// producer; merge its RG set and preserve its preApply hook on the
		// winning pending slot.
		m.pendingAsync.preSeedRGs = mergePreSeedRGs(m.pendingAsync.preSeedRGs, req.preSeedRGs)
		if m.pendingAsync.preApply == nil {
			m.pendingAsync.preApply = req.preApply
		}
	}
	m.asyncMu.Unlock()
	// Non-blocking wake: a token already in flight covers this set
	// too (the worker re-reads pendingAsync after every wake).
	select {
	case m.asyncNotify <- struct{}{}:
	default:
	}
}

// applyAsyncWorker is the singleton consumer for ApplyAsync. It runs
// for the daemon's lifetime (the wake channel is never closed); each
// wake takes the pending desired state (leaving the slot empty) and
// runs the shared gen-checked apply body under the normal m.mu
// serialization with synchronous appliers.
func (m *Manager) applyAsyncWorker() {
	for range m.asyncNotify {
		m.asyncMu.Lock()
		req := m.pendingAsync
		m.pendingAsync = nil
		var preSeedDone chan struct{}
		runPreApply := false
		var rgIDs []int
		if req != nil && req.preApply != nil && len(req.preSeedRGs) > 0 && !m.shuttingDown.Load() && req.gen > m.lastAppliedGenAtomic.Load() {
			runPreApply = true
			rgIDs = sortedPreSeedRGIDs(req.preSeedRGs)
			preSeedDone = make(chan struct{})
			m.inFlightAsyncGen = req.gen
			m.inFlightPreSeedDone = preSeedDone
		}
		m.asyncMu.Unlock()
		if req == nil {
			continue
		}
		if runPreApply {
			func() {
				defer func() {
					m.asyncMu.Lock()
					if m.inFlightPreSeedDone == preSeedDone {
						m.inFlightPreSeedDone = nil
					}
					m.asyncMu.Unlock()
					close(preSeedDone)
				}()
				req.preApply(req.gen, rgIDs)
			}()
		}
		err := m.apply(req.gen, req.cfg, req.authority)
		if err != nil {
			slog.Warn("async DHCP server apply failed",
				"reason", req.reason, "gen", req.gen, "err", err)
		}
	}
}

// reconcileFamilyRestart ensures a Kea unit has loaded the config just
// regenerated. It returns whether the new config is active. Callers pass an
// ownership-filtered desired config, so every configured family must be
// running: an inactive, failed, uncertain, or config-changed unit is
// started/restarted, while an already-active unit with identical loaded bytes
// skips restart (#10896, #19385). Caller must hold m.mu.
//
// Fail-closed (#4870 A): if the `systemctl is-active` query itself fails
// (timeout/exec error, not a definitive "inactive"), the previous code
// mapped the uncertainty to "inactive" and SKIPPED the restart, so on a
// cluster commit a transient blip left the old Kea process serving stale
// policy while the commit returned success. Now an uncertain query is
// treated as needing enforcement: the unit is restarted (idempotent —
// this authoritatively loads the freshly generated config) AND the query
// error is surfaced so a synchronous commit does not report success on an
// unverified enforcement.
func (m *Manager) reconcileFamilyRestart(svc string, rendered []byte, appliedConfig *[]byte) (error, bool) {
	var errs []error
	healthy, qerr := m.queryUnitHealthyForDesired(svc)
	if qerr != nil {
		errs = append(errs, fmt.Errorf("query %s active state: %w", svc, qerr))
		slog.Warn("could not query Kea unit state; restarting to enforce config",
			"service", svc, "err", qerr)
	}

	// A sibling family's apply failure can cause the converger to retry this
	// family too, and an unchanged commit on a healthy active unit needs no
	// churn. Do not restart a healthy unit when its exact rendered config was
	// already loaded successfully; a deactivating, inactive, failed, or
	// uncertain unit still follows the enforcement path (#19385, #19760).
	if qerr == nil && healthy && bytes.Equal(rendered, *appliedConfig) {
		return nil, true
	}
	// #19888: invalidate cached loaded-byte proof before attempting a restart.
	// An ambiguous restart failure (e.g. systemctl timeout after systemd loaded
	// the new bytes) must not retain stale proof of the prior config, or a
	// rollback to those prior bytes would hit the fast path above while Kea is
	// still serving the newer config.
	*appliedConfig = nil
	if err := m.restartClearingStartLimit(svc); err != nil {
		errs = append(errs, err)
	} else {
		*appliedConfig = bytes.Clone(rendered)
	}
	return errors.Join(errs...), len(errs) == 0
}

// restartClearingStartLimit restarts svc, and if that fails, clears the
// unit's failed state with `systemctl reset-failed` and restarts it once more
// (#9601).
//
// systemd refuses a start once a unit has been started more than
// StartLimitBurst times within StartLimitIntervalSec ("start of the service was
// attempted too often") and keeps refusing until the interval passes or the
// failed state is reset. A node that takes several redundancy groups in one
// second enqueues one MASTER apply per edge, and each apply restarts Kea, so a
// burst can trip the limit on the node that must now serve DHCP. The #6535
// converger's retry then hit the same refusal a few seconds later, and Kea
// stayed down until an unrelated commit restarted it.
//
// The rate limit exists to stop a crash loop, and this controller already
// bounds its own retries (applyRetryInterval), so resetting it here trades
// nothing: a unit that fails for another reason fails the second restart too,
// the combined error is returned, and the apply stays failed and retryable.
// Exactly one reset and one extra restart per apply, never a loop.
func (m *Manager) restartClearingStartLimit(svc string) error {
	err := m.runSystemctl("restart", svc)
	if err == nil {
		return nil
	}
	first := fmt.Errorf("restart %s: %w", svc, err)
	if rerr := m.runSystemctl("reset-failed", svc); rerr != nil {
		return errors.Join(first, fmt.Errorf("reset-failed %s: %w", svc, rerr))
	}
	if err := m.runSystemctl("restart", svc); err != nil {
		return errors.Join(first, fmt.Errorf("restart %s after reset-failed: %w", svc, err))
	}
	slog.Info("Kea unit restarted after clearing its failed state", "service", svc, "first_error", err)
	return nil
}

// clearFamilyLocked stops one Kea unit if systemd reports it active
// and removes its generated config file. Caller must hold m.mu.
//
// Fail-closed (#4870 A): an is-active query failure no longer silently
// skips the stop (which would leave a removed subnet still served). On an
// uncertain query the stop is issued authoritatively (a stop on an
// already-inactive unit is harmless) and the query error is surfaced. The
// config-file unlink error is also surfaced now (a leftover generated
// config lets a later manual/boot start of Kea resurrect the removed
// subnet); an already-absent file is success.
func (m *Manager) clearFamilyLocked(svc, confPath string) error {
	if svc == kea4Svc {
		m.renderedConfig4 = nil
		m.appliedConfig4 = nil
	} else if svc == kea6Svc {
		m.renderedConfig6 = nil
		m.appliedConfig6 = nil
	}
	var errs []error
	active, qerr := m.queryUnitActiveForStop(svc)
	if qerr != nil {
		errs = append(errs, fmt.Errorf("query %s active state: %w", svc, qerr))
		slog.Warn("could not query Kea unit state; stopping to enforce removal",
			"service", svc, "err", qerr)
	}
	if active || qerr != nil {
		if e := m.runSystemctl("stop", svc); e != nil {
			errs = append(errs, fmt.Errorf("stop %s: %w", svc, e))
			slog.Warn("failed to stop Kea unit", "service", svc, "err", e)
		} else {
			slog.Info("stopped Kea unit not in current config", "service", svc)
		}
	}
	if e := os.Remove(confPath); e != nil && !os.IsNotExist(e) {
		errs = append(errs, fmt.Errorf("remove %s: %w", confPath, e))
	}
	return errors.Join(errs...)
}

// Clear stops both Kea units (if systemd reports them active) and
// removes the generated configs. Stop failures are logged at Warn by
// clearFamilyLocked; callers on the VRRP transition path (daemon_ha)
// cannot fail a state transition, so Clear keeps a void signature.
// Commit-path callers use Apply(nil) instead, which returns errors.
func (m *Manager) Clear() {
	// Delegate to Apply(nil) so a Clear participates in the same
	// generation ordering as every other applier (#1835 F2 redesign)
	// instead of silently bypassing supersession. Errors are already
	// logged at Warn by clearFamilyLocked.
	_ = m.Apply(nil)
}

// IsRunning returns true if any Kea server unit is active per systemd
// (authoritative — survives xpfd restarts, unlike the pre-#1778
// process-local booleans).
func (m *Manager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	// A query error is treated as not-running for this status reporter: a
	// unit whose state cannot be determined must not be reported as an
	// active DHCP server (#4870).
	a4, _ := m.queryUnitHealthyForDesired(kea4Svc)
	a6, _ := m.queryUnitHealthyForDesired(kea6Svc)
	return a4 || a6
}

// Lease represents a DHCP lease from Kea's lease database.
type Lease struct {
	Address    string
	HWAddress  string
	Hostname   string
	ValidLife  string
	ExpireTime string
	SubnetID   string
}

// leaseCSVAccum accumulates the lenient last-row-wins display disposition per
// address across the Kea LFC file set (#5796). An empty Lease is a tombstone
// meaning the latest row for that address was inactive or expired. order keeps
// first-appearance order so the display is stable and deterministic.
type leaseCSVAccum struct {
	latest map[string]Lease
	order  []string
	seen   map[string]struct{}
}

// parseLeaseCSVFileInto reads one Kea LFC-set file into acc using the display
// semantics. A genuinely missing file is skipped (nil); other read errors are
// returned to the source-aware display caller, which records degradation and
// continues with the readable files.
func parseLeaseCSVFileInto(path string, now time.Time, acc *leaseCSVAccum) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	// Read the memfile RECORD-BY-RECORD rather than with ReadAll so a
	// single torn/concurrent Kea append (Kea appends a row on every
	// renewal/release/decline/reclaim while we read) does not blank the
	// entire `show dhcp server leases` (#2154). ReadAll aborts on the
	// FIRST malformed record and returns (nil, err); the per-record loop
	// logs and SKIPS the bad row, keeping every valid lease around it.
	// This is the I/O-layer companion to #2085's per-record semantic
	// leniency (dedup/expire/state) — #2085 made the SEMANTICS lenient
	// but left the READ all-or-nothing.
	//
	// FieldsPerRecord = -1 means a short concurrent line is not even an
	// error; csv.Read() also RECOVERS after a *csv.ParseError (the next
	// Read returns the following valid record or io.EOF), so the skip
	// loop terminates naturally rather than spinning.
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1 // memfile rows can vary across Kea versions / torn appends
	r.Comment = '#'

	// cols maps header name -> column index; it stays nil until the
	// first successful record (the header) is read. field() reads a named
	// column out of a data row. cols is FILE-LOCAL: each LFC-set file
	// carries its own header.
	var cols map[string]int
	field := func(fields []string, name string) string {
		if idx, ok := cols[name]; ok && idx >= 0 && idx < len(fields) {
			return fields[idx]
		}
		return ""
	}
	nowUnix := now.Unix()

	for {
		fields, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// Torn/concurrent Kea append or an exotic malformed row.
			// Skip just this record and keep reading the rest (#2154);
			// csv.Read recovers on the next call. Debug, not Warn: a
			// persistently corrupt file is polled once per `show`, and
			// the issue mandates debug-level so a busy network does not
			// spam the log.
			slog.Debug("dhcpserver: skipping malformed lease row",
				"path", path, "err", err)
			continue
		}
		if cols == nil {
			// First successful record is the header; build the column
			// index map and move on (mirrors the old records[0]). A file
			// with no header at all contributes nothing (the lenient
			// display never errors on it).
			cols = make(map[string]int, len(fields))
			for i, h := range fields {
				cols[h] = i
			}
			continue
		}

		addr := field(fields, "address")
		if addr == "" {
			continue
		}
		if _, ok := acc.seen[addr]; !ok {
			acc.seen[addr] = struct{}{}
			acc.order = append(acc.order, addr)
		}

		// State filter (lenient): only Kea's default state (0 = active)
		// is displayable. A declined (1) or expired-reclaimed (2) lease
		// can still carry a FUTURE expire epoch, so this must precede the
		// expire check. An absent/unparseable state ⇒ active (Kea
		// default). A non-active row tombstones the address; a later
		// active append can still reclaim it.
		if s := field(fields, "state"); s != "" {
			if st, e := strconv.Atoi(s); e == nil && st != 0 {
				acc.latest[addr] = Lease{}
				continue
			}
		}

		// Expire filter (lenient): drop a lease whose expire epoch has
		// lapsed. Absent/unparseable/zero expire ⇒ keep (don't hide a
		// lease over an exotic value on a display).
		expireStr := field(fields, "expire")
		if expireStr != "" {
			if exp, e := strconv.ParseInt(expireStr, 10, 64); e == nil && exp > 0 && nowUnix >= exp {
				acc.latest[addr] = Lease{}
				continue
			}
		}

		acc.latest[addr] = Lease{
			Address:    addr,
			HWAddress:  field(fields, "hwaddr"),
			Hostname:   field(fields, "hostname"),
			ValidLife:  field(fields, "valid_lifetime"),
			ExpireTime: expireStr,
			SubnetID:   field(fields, "subnet_id"),
		}
	}

	return nil
}

// subnetInterface returns the per-subnet interface binding for a
// group. Kea allows at most ONE interface per subnet; for a
// single-interface group binding it explicitly is the most robust
// selection. For multi-interface groups the binding is omitted so Kea
// falls back to address-based subnet selection (matching the address
// of the receiving interface against the subnet prefix) — the
// pre-#1778 renderer silently bound only the first interface,
// breaking the others. All group interfaces are always listed in
// interfaces-config, so Kea listens on every one either way.
//
// #6520: the single-interface inference is only sound for a group whose member
// list is what the operator AUTHORED. A group narrowed at runtime by the
// chassis-cluster master-RG filter can arrive here as a singleton while still
// carrying the pools of the members that were removed, and binding those pools
// to the survivor cross-binds a foreign network onto it. There is no
// pool→member edge in the config model to filter the pools by, so a narrowed
// group falls back to address-based selection — the same mechanism every
// multi-interface group already uses, and correct for the pools that DO belong
// to the survivor.
func subnetInterface(group *config.DHCPServerGroup) string {
	if group.MembersFiltered {
		return ""
	}
	if len(group.Interfaces) == 1 {
		return group.Interfaces[0]
	}
	return ""
}

// warnAmbiguousV4SubnetSelection warns when two DIFFERENT groups render
// the same or overlapping v4 subnets while at least one of the involved
// groups emits no per-subnet interface selector (multi-interface groups,
// see subnetInterface). Kea's subnet selection is then ambiguous: a
// DISCOVER arriving on a shared interface can match either subnet, so
// which pool answers is undefined. This stays a WARNING, not an error —
// such configs were accepted before #1778 and must keep committing.
func (m *Manager) warnAmbiguousV4SubnetSelection(srv *config.DHCPLocalServerConfig) {
	type subnetRef struct {
		group    string
		subnet   string
		prefix   netip.Prefix
		selector bool // group emits a per-subnet interface selector
	}
	var refs []subnetRef
	for name, group := range srv.Groups {
		sel := subnetInterface(group) != ""
		for _, pool := range group.Pools {
			p, err := netip.ParsePrefix(pool.Subnet)
			if err != nil {
				continue // Kea rejects the malformed subnet itself
			}
			refs = append(refs, subnetRef{
				group: name, subnet: pool.Subnet,
				prefix: p.Masked(), selector: sel,
			})
		}
	}
	for i := 0; i < len(refs); i++ {
		for j := i + 1; j < len(refs); j++ {
			a, b := refs[i], refs[j]
			if a.group == b.group || (a.selector && b.selector) {
				continue
			}
			if a.prefix.Overlaps(b.prefix) {
				m.warn("ambiguous Kea subnet selection: overlapping subnets across groups without per-subnet interface selectors",
					"group_a", a.group, "subnet_a", a.subnet,
					"group_b", b.group, "subnet_b", b.subnet)
			}
		}
	}
}

// canonicalMAC normalizes a static-binding MAC to Kea's accepted
// colon-separated lowercase form (aa:bb:cc:dd:ee:ff). ValidateMAC at
// commit accepts Go's net.ParseMAC inputs, which include the Cisco
// dotted-triplet form (0011.2233.4455) and uppercase — but Kea's
// hw-address parser REJECTS the dotted form, so a config that commits
// clean would otherwise break the entire Kea Dhcp4/6 reconfigure (parse
// failure -> server down). Render canonically. The MAC was already
// validated at commit, so a parse error here is not expected; on the
// off chance it occurs we report it so the caller can skip the entry
// (consistent with the tolerant-load skip guard) rather than emit a
// malformed reservation.
func canonicalMAC(mac string) (string, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil {
		return "", false
	}
	return hw.String(), true
}

// Kea's hard maxima for the expired-leases-processing knobs (#16691).
// These mirror the commit-gate ranges in dhcpExpiredLeasesSchema
// (pkg/config/schema_system.go): the deployed Kea parser rejects a
// value above its bound and then refuses the whole family file, so the
// renderer must never emit one. They live here as untyped constants so
// both sides can be checked against each other in review; the schema
// ranges are pinned by TestDHCPExpiredLeasesSchemaRejectsAboveKeaMax
// and these by TestKeaExpiredLeasesOutOfRangeKnobsOmittedWithWarning.
const (
	maxKeaReclaimTimer     = 65535
	maxKeaFlushTimer       = 65535
	maxKeaHoldTime         = 4294967295
	maxKeaMaxReclaimLeases = 4294967295
	maxKeaMaxReclaimTime   = 10000
	maxKeaUnwarnedCycles   = 65535
)

// clampKeaExpiredLeaseKnob bounds one rendered knob to [min, max].
// An in-range value is returned unchanged with keep=true. An
// out-of-range value that arrived via the tolerant load / peer-sync
// path (where the schema gate only warns, invariant H7) is dropped
// with keep=false so Kea falls back to its default for that knob
// instead of refusing the whole family file; the caller warns naming
// the leaf, the value, and the bound. Dropping one knob keeps the
// rest of the block and every pool of the family serving (#16691).
func clampKeaExpiredLeaseKnob(v, min, max int) (int, bool) {
	if v < min || v > max {
		return 0, false
	}
	return v, true
}

// keaExpiredLeasesMap renders the per-family `expired-leases-processing`
// reclamation block (#1387 stale-lease-cleanup slice / Path S), or nil
// when the block is absent OR disabled. Returning nil makes the caller
// omit the key entirely, so the generated Kea config is BYTE-IDENTICAL to
// the pre-#1387 output (invariant H1, the cardinal compatibility
// invariant — the disabled/nil omit is UNCONDITIONAL).
//
// Each numeric field is emitted only when set, so an operator can tune one
// knob without pinning the rest to a value we invented. The two CAP knobs
// (max-reclaim-leases / max-reclaim-time) emit on the model's *Set bool,
// NOT on `> 0`, because 0 means UNLIMITED in Kea — a value distinct from
// "omit -> Kea default" (invariant H2).
//
// Out-of-range knobs (#16691) are omitted with a warning via warn
// rather than rendered: a stored or peer-synced config can carry a
// value the strict commit gate would now refuse (it only warns on the
// tolerant path), and rendering it verbatim would make Kea refuse the
// whole family file. warn may be nil (pure-render callers); the omit
// still happens.
//
// When Enabled is true but no knob is configured this returns a non-nil
// empty map, so the caller emits `"expired-leases-processing": {}` — Kea
// reads an empty block as "reclamation with built-in defaults," and
// surfacing the empty block lets an operator see the feature is on in the
// rendered config.
func keaExpiredLeasesMap(c *config.DHCPExpiredLeasesConfig, warn func(msg string, args ...any)) map[string]any {
	if c == nil || !c.Enabled {
		return nil
	}
	m := map[string]any{}
	emit := func(keaKey, leaf string, v, min, max int) {
		if cv, ok := clampKeaExpiredLeaseKnob(v, min, max); ok {
			m[keaKey] = cv
			return
		}
		if warn != nil {
			warn("omitting expired-leases-processing knob Kea would refuse (whole family file would be rejected)",
				"leaf", leaf, "value", v, "min", min, "max", max)
		}
	}
	if c.ReclaimTimerWait != 0 {
		emit("reclaim-timer-wait-time", "reclaim-timer", c.ReclaimTimerWait, 1, maxKeaReclaimTimer)
	}
	if c.FlushReclaimedTimerWait != 0 {
		emit("flush-reclaimed-timer-wait-time", "flush-timer", c.FlushReclaimedTimerWait, 1, maxKeaFlushTimer)
	}
	if c.HoldReclaimedTime != 0 {
		emit("hold-reclaimed-time", "hold-time", c.HoldReclaimedTime, 1, maxKeaHoldTime)
	}
	if c.MaxReclaimLeasesSet {
		emit("max-reclaim-leases", "max-leases", c.MaxReclaimLeases, 0, maxKeaMaxReclaimLeases) // 0 == unlimited, intentional (H2)
	}
	if c.MaxReclaimTimeSet {
		emit("max-reclaim-time", "max-time", c.MaxReclaimTime, 0, maxKeaMaxReclaimTime) // 0 == unlimited, intentional (H2)
	}
	if c.UnwarnedReclaimCycles != 0 {
		emit("unwarned-reclaim-cycles", "unwarned-cycles", c.UnwarnedReclaimCycles, 0, maxKeaUnwarnedCycles)
	}
	return m
}

// stableGroups returns the DHCP server groups in a DETERMINISTIC,
// reload-stable order (#2668). The config holds groups in a Go map whose
// iteration order is randomized, so assigning Kea subnet_id over a direct
// map range produced a different ID for the same subnet on every config
// regeneration. Sorting by the group name (the map key) gives the same
// subnet the same subnet_id across reloads of an unchanged config, which is
// what Kea needs to keep memfile leases bound to the right subnet. The map
// key is mirrored into DHCPServerGroup.Name by the compiler, but we sort on
// the authoritative map key so a (hypothetical) name/key mismatch cannot
// reintroduce nondeterminism.
func stableGroups(groups map[string]*config.DHCPServerGroup) []*config.DHCPServerGroup {
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]*config.DHCPServerGroup, 0, len(names))
	for _, name := range names {
		out = append(out, groups[name])
	}
	return out
}

// stablePools returns a group's pools in a deterministic order (#2668).
// Pools already arrive as a config-declared slice (stable across reloads of
// an unchanged config), but sorting by the pool subnet (then name) hardens
// the subnet_id assignment against a pool being reordered within a group:
// the subnet string is the natural key Kea uses to bind a lease, so a pool
// keeps its subnet_id even if its position in the group's list shifts. It
// returns a fresh slice — the caller's config is not mutated.
func stablePools(pools []*config.DHCPPool) []*config.DHCPPool {
	out := make([]*config.DHCPPool, len(pools))
	copy(out, pools)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Subnet != out[j].Subnet {
			return out[i].Subnet < out[j].Subnet
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// keaSubnetIDMax is the largest Kea subnet-id we assign. Kea subnet-ids are
// uint32 with two reserved sentinels: 0 (SUBNET_ID_UNUSED) and 0xFFFFFFFF
// (SUBNET_ID_GLOBAL). We therefore map into the closed range
// [1, 0xFFFFFFFE].
const keaSubnetIDMax = 0xFFFFFFFE

// #8597 K53: a COMPILE-TIME assertion that `int` is wide enough to hold
// keaSubnetIDMax, because stableSubnetID below returns `int` and its modulo can
// produce any value in [0, keaSubnetIDMax-1].
//
// On a 32-bit `int` (GOARCH=386, 32-bit arm) every result above 0x7FFFFFFF —
// roughly half of all subnets — wraps NEGATIVE, and a negative Kea subnet-id is
// not a diagnosable error: it is written into the generated Kea config and the
// daemon rejects or misfiles the subnet, on about half the subnets, chosen by a
// hash nobody can predict from the config.
//
// Today that cannot happen, and the reason is not a check — it is that this
// tree builds only amd64 and arm64, both LP64. So the arithmetic is correct
// because of a BUILD-TARGET property that nothing states. This line states it.
// `int(keaSubnetIDMax)` is a constant conversion: on a 64-bit target it is
// trivially fine, and on a 32-bit one the compiler refuses with
// "constant 4294967294 overflows int" — naming the constant, at build time, on
// the day someone adds the target rather than in the field afterwards.
//
// A range check here would be the wrong remedy: it would be dead code on every
// target we build, which is the dead-guard class #6780 exists to prevent.
const _ = int(keaSubnetIDMax)

// canonicalSubnetKey returns the canonical CIDR identity used by subnet-id
// hashing. Masking host bits makes respellings of one prefix stable (#10892).
func canonicalSubnetKey(subnet string) string {
	if p, err := netip.ParsePrefix(subnet); err == nil {
		return p.Masked().String()
	}
	return subnet
}

// stableSubnetID derives a DETERMINISTIC Kea subnet-id from the subnet's
// canonical CIDR identity (#5041). The prior scheme was a positional counter
// (subnetID := 1; subnetID++) over each node's list of subnets. In an HA
// cluster each node renders only its MASTER-filtered subset
// (filterDHCPConfigForMasterRGs), so the SAME logical subnet landed at a
// DIFFERENT position — and thus a DIFFERENT subnet_id — on the two nodes. A
// synced lease carries its subnet_id verbatim, so it misbound on the receiver
// (Kea rejected it or bound it to the wrong subnet), defeating the
// duplicate-allocation protection lease sync exists to provide.
//
// Hashing the canonical prefix returned by canonicalSubnetKey makes the id a
// pure function of subnet identity: the same subnet gets the same id on both
// nodes regardless of the MASTER-filtered subset, group ordering, or failover
// generation — the #5041 invariant. #2668 (stable across reloads of an
// unchanged config) is subsumed. v4 and v6 have separate Kea subnet_id spaces,
// so the family does not need to be part of the hash.
func stableSubnetID(subnet string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(canonicalSubnetKey(subnet)))
	// Fold uint32 into [1, keaSubnetIDMax].
	return int(h.Sum32()%keaSubnetIDMax) + 1
}

// subnetProbeStep derives a DETERMINISTIC probe step from the subnet CIDR
// ALONE, using a DIFFERENT FNV-1a seed than stableSubnetID (a fixed salt
// prefix). It is only consulted to resolve the astronomically unlikely case of
// two DISTINCT CIDRs in the SAME rendered config hashing to the same id
// (#5203). Because the step is a pure function of the CIDR — never of the
// node's MASTER-filtered subset — a colliding subnet walks the SAME probe
// sequence on both HA nodes, so it resolves to the SAME id regardless of which
// OTHER subnets each node masters. This is the completeness residual of #5041:
// the earlier +1 linear probe stepped through the node's render order, so the
// free id it found depended on the surrounding subnets and could differ across
// nodes under asymmetric mastering, reintroducing the #5041 cross-node misbind
// for the colliding pair.
//
// The step is forced coprime with keaSubnetIDMax so the linear probe over
// (base + k*step) visits every id in [1, keaSubnetIDMax] exactly once and thus
// always finds a free slot (there are always far fewer than keaSubnetIDMax
// subnets). keaSubnetIDMax == 0xFFFFFFFE == 2 * (2^31-1) with 2^31-1 prime, so
// an odd step is coprime unless it equals that prime factor; we bump that one
// residue.
func subnetProbeStep(subnet string) uint32 {
	h := fnv.New32a()
	// Distinct seed from stableSubnetID (which hashes the canonical prefix):
	// the salt makes this an INDEPENDENT hash so base and step do not
	// correlate. Both hashes canonicalize identically (#10892).
	_, _ = h.Write([]byte("xpf-subnet-probe\x00"))
	_, _ = h.Write([]byte(canonicalSubnetKey(subnet)))
	step := h.Sum32() % uint32(keaSubnetIDMax) // [0, keaSubnetIDMax-1]
	step |= 1                                  // odd -> coprime with the 2 factor
	if step == 0x7FFFFFFF {                    // == 2^31-1, the only odd non-coprime residue
		step += 2
	}
	return step
}

// resolveSubnetID returns the Kea subnet-id to assign to subnet given the ids
// already claimed by earlier subnets in the SAME rendered config (used). The
// common path is the direct stableSubnetID hit — no collision — returned
// unchanged so realistic deployments are bit-identical to #5041. On a genuine
// hash collision the loser walks a CIDR-DERIVED sequence base + k*step (folded
// into [1, keaSubnetIDMax]) until it finds a free id, skipping occupied ids in
// a CIDR-DETERMINED order rather than the set-position order the old +1 probe
// used. Two subnets on a single Kea instance must never share an id (Kea would
// misbind), and 0 / 0xFFFFFFFF (Kea's reserved sentinels) are never produced.
func resolveSubnetID(subnet string, used map[int]bool) int {
	id := stableSubnetID(subnet)
	if !used[id] {
		return id
	}
	m := uint64(keaSubnetIDMax)
	step := uint64(subnetProbeStep(subnet))
	cur := uint64(id - 1) // 0-based, in [0, keaSubnetIDMax-1]
	for k := uint64(1); k < m; k++ {
		cur += step
		if cur >= m {
			cur -= m // step < m, so cur < 2m: one subtraction re-folds
		}
		cand := int(cur) + 1
		if !used[cand] {
			return cand
		}
	}
	return id // unreachable: subnet count is always << keaSubnetIDMax
}

// keaPool and keaOpt are the Kea subnet pool / option-data JSON shapes,
// shared by the v4 and v6 renders (#16175). They were previously
// redeclared as local types inside each generator.
type keaPool struct {
	Pool string `json:"pool"`
}

type keaOpt struct {
	Name string `json:"name"`
	Data string `json:"data"`
}

// keaReservationBinding is the family-neutral form of one static host
// reservation: the v4 render marshals it as a scalar ip-address, the v6
// render as a one-element ip-addresses array.
type keaReservationBinding struct {
	HWAddress string
	IPAddress string
	Hostname  string
}

// renderedSubnet is the shared intermediate one claimed pool produces in
// the Kea subnet walk (#16175): the group and pool it came from, the
// stable subnet-id resolveSubnetID assigned it, and the family-neutral
// pieces (range pool, interface selector, canonical reservations) both
// family renders marshal. Family option-data is NOT pre-rendered here:
// the option names differ per family (routers/domain-name vs
// dns-servers/domain-search), so each render maps pool fields to its own
// keaOpt entries.
type renderedSubnet struct {
	group        *config.DHCPServerGroup
	pool         *config.DHCPPool
	id           int
	pools        []keaPool
	iface        string
	reservations []keaReservationBinding
}

// keaSubnetSkip describes a pool the walk skipped before any subnet-id
// was assigned, so the generators can keep their exact warnings while
// SubnetIDAssignments15694 stays silent.
type keaSubnetSkip struct {
	group *config.DHCPServerGroup
	pool  *config.DHCPPool
	kept  string // claiming pool, duplicate skips only (#9785)
	dup   bool
}

// keaWalkHooks carries the generators' warning seams into the shared
// walk. Any hook may be nil (SubnetIDAssignments15694 passes none).
type keaWalkHooks struct {
	skip   func(keaSubnetSkip)
	badMAC func(group *config.DHCPServerGroup, sb *config.DHCPStaticBinding)
	dupMAC func(group *config.DHCPServerGroup, pool *config.DHCPPool, sb *config.DHCPStaticBinding, hw, keptIP string)
}

// walkKeaSubnets is the ONE stable group/pool walk behind
// generateKea4Config, generateKea6Config, and
// SubnetIDAssignments15694 (#16175; the display walk is the third copy
// this extraction exists to fold in, so a skip/id rule can never drift
// between the rendered config and the displayed ids).
//
// It walks stableGroups -> stablePools, skips interface-less groups,
// subnet-less pools, and later duplicates of an already-claimed masked
// prefix (#9785, via claimPoolSubnet), and only then assigns an id via
// resolveSubnetID — so a skipped pool consumes no id. visit is called
// once per claimed pool, in walk order, with the assigned id; a visit
// error aborts the walk (the v6 multi-interface / narrowed-group render
// refusal rides this: the generators refuse, while
// SubnetIDAssignments15694's visit never errors, preserving its
// deliberate non-refusal — a refused v6 render writes no Kea config and
// no lease exists to correlate).
//
// #5041/#2668/#5203: the id is a stable hash of the subnet CIDR (see
// stableSubnetID), so it is identical on both HA nodes, across
// MASTER-filtered subsets and reloads; resolveSubnetID's CIDR-derived
// probe keeps even hash collisions node-independent.
func walkKeaSubnets(groups map[string]*config.DHCPServerGroup, hooks keaWalkHooks, visit func(renderedSubnet) error) error {
	usedIDs := make(map[int]bool)
	seenSubnets := make(map[netip.Prefix]string) // #9785: claimPoolSubnet
	for _, group := range stableGroups(groups) {
		if group == nil || len(group.Interfaces) == 0 {
			continue
		}
		for _, pool := range stablePools(group.Pools) {
			if pool == nil || pool.Subnet == "" {
				if hooks.skip != nil && pool != nil {
					hooks.skip(keaSubnetSkip{group: group, pool: pool})
				}
				continue
			}
			if kept, dup := claimPoolSubnet(seenSubnets, group.Name, pool); dup {
				if hooks.skip != nil {
					hooks.skip(keaSubnetSkip{group: group, pool: pool, kept: kept, dup: true})
				}
				continue
			}
			id := resolveSubnetID(pool.Subnet, usedIDs)
			usedIDs[id] = true
			rs := renderedSubnet{group: group, pool: pool, id: id, iface: subnetInterface(group)}
			if pool.RangeLow != "" && pool.RangeHigh != "" {
				rs.pools = append(rs.pools, keaPool{Pool: fmt.Sprintf("%s - %s", pool.RangeLow, pool.RangeHigh)})
			}
			// #2243/#19386: per-subnet static (fixed/reserved) host reservations.
			// Commit-time validation rejects a malformed MAC, an out-of-subnet
			// address, or a duplicate canonical MAC/address in the same pool.
			// On the tolerant load / peer-sync path (or an unvalidated config),
			// skip an unparseable MAC via badMAC and deduplicate by canonical
			// hw-address per subnet via dupMAC (first valid binding wins) so
			// Kea never sees duplicate hw-address reservations in one subnet
			// (which Kea rejects as DuplicateHost, refusing the whole family).
			var seenHW map[string]string
			if len(pool.StaticBindings) > 0 {
				seenHW = make(map[string]string, len(pool.StaticBindings))
			}
			for _, sb := range pool.StaticBindings {
				if sb == nil || sb.MACAddress == "" || sb.FixedAddress == "" {
					continue
				}
				hw, ok := canonicalMAC(sb.MACAddress)
				if !ok {
					if hooks.badMAC != nil {
						hooks.badMAC(group, sb)
					}
					continue
				}
				if keptIP, dup := seenHW[hw]; dup {
					if hooks.dupMAC != nil {
						hooks.dupMAC(group, pool, sb, hw, keptIP)
					}
					continue
				}
				seenHW[hw] = sb.FixedAddress
				rs.reservations = append(rs.reservations, keaReservationBinding{
					HWAddress: hw,
					IPAddress: sb.FixedAddress,
					Hostname:  sb.HostName,
				})
			}
			if err := visit(rs); err != nil {
				return err
			}
		}
	}
	return nil
}

// SubnetIDAssignments15694 returns, per family, the Kea subnet-id each
// rendered pool subnet receives, from the same walkKeaSubnets walk
// generateKea4Config / generateKea6Config use (#15694, #16175).
// The keys are the pool subnet CIDRs as authored. Pools the generators
// skip — subnet-less pools, pools in interface-less groups, and later
// duplicates of an already-claimed masked prefix (#9785) — take no id and
// are absent, mirroring resolveSubnetID being reached only after those
// skips. Display renderers use this to show the id beside each pool so an
// operator can correlate a lease's Subnet column with its pool; the id is
// a pure function of the rendered set (hash of the canonical CIDR, with
// the CIDR-derived collision probe), so both HA nodes compute the same
// map for the same committed config. The v6 multi-interface / narrowed-
// group render refusal is not reproduced here: it aborts the whole v6
// render, so no Kea config (and no lease) exists to correlate against.
func SubnetIDAssignments15694(cfg *config.DHCPServerConfig) (v4, v6 map[string]int) {
	v4 = make(map[string]int)
	v6 = make(map[string]int)
	if cfg == nil {
		return v4, v6
	}
	if srv := cfg.DHCPLocalServer; srv != nil {
		_ = walkKeaSubnets(srv.Groups, keaWalkHooks{}, func(rs renderedSubnet) error {
			v4[rs.pool.Subnet] = rs.id
			return nil
		})
	}
	if srv := cfg.DHCPv6LocalServer; srv != nil {
		_ = walkKeaSubnets(srv.Groups, keaWalkHooks{}, func(rs renderedSubnet) error {
			v6[rs.pool.Subnet] = rs.id
			return nil
		})
	}
	return v4, v6
}

func (m *Manager) generateKea4Config(cfg *config.DHCPServerConfig) error {
	type keaReservation struct {
		HWAddress string `json:"hw-address"`
		IPAddress string `json:"ip-address"`
		Hostname  string `json:"hostname,omitempty"`
	}
	type keaSubnet4 struct {
		ID            int              `json:"id"`
		Subnet        string           `json:"subnet"`
		Pools         []keaPool        `json:"pools,omitempty"`
		Interface     string           `json:"interface,omitempty"`
		OptionData    []keaOpt         `json:"option-data,omitempty"`
		ValidLifetime int              `json:"valid-lifetime,omitempty"`
		Reservations  []keaReservation `json:"reservations,omitempty"`
	}

	// #15206: a group left with no usable interface (every member was a
	// phantom the belt dropped) renders no subnets: its per-subnet
	// selector would otherwise name the phantom. Mixed groups keep
	// address-based selection via the surviving members.
	m.warnAmbiguousV4SubnetSelection(cfg.DHCPLocalServer)

	var subnets []keaSubnet4
	hooks := keaWalkHooks{
		skip: func(s keaSubnetSkip) {
			if s.dup {
				m.warn("skipping DHCP pool whose subnet duplicates one already rendered (Kea refuses a second subnet with the same prefix)",
					"group", s.group.Name, "pool", s.pool.Name, "subnet", s.pool.Subnet, "kept", s.kept)
			} else {
				m.warn("skipping subnet-less DHCP pool (Kea refuses an empty subnet and would stop serving every pool of the family)",
					"group", s.group.Name, "pool", s.pool.Name)
			}
		},
		badMAC: func(group *config.DHCPServerGroup, sb *config.DHCPStaticBinding) {
			m.warn("skipping DHCP static binding with unparseable MAC",
				"group", group.Name, "mac", sb.MACAddress)
		},
		dupMAC: func(group *config.DHCPServerGroup, pool *config.DHCPPool, sb *config.DHCPStaticBinding, hw, keptIP string) {
			m.warn("skipping duplicate DHCP static binding for hw-address already rendered in this subnet (Kea refuses duplicate hw-address reservations and stops serving every pool of the family)",
				"group", group.Name, "pool", pool.Name, "hw_address", hw, "mac", sb.MACAddress, "fixed_address", sb.FixedAddress, "kept_fixed_address", keptIP)
		},
	}
	if err := walkKeaSubnets(cfg.DHCPLocalServer.Groups, hooks, func(rs renderedSubnet) error {
		pool := rs.pool
		sub := keaSubnet4{ID: rs.id, Subnet: pool.Subnet, Pools: rs.pools, Interface: rs.iface}
		if pool.Router != "" {
			sub.OptionData = append(sub.OptionData, keaOpt{
				Name: "routers", Data: pool.Router,
			})
		}
		if len(pool.DNSServers) > 0 {
			sub.OptionData = append(sub.OptionData, keaOpt{
				Name: "domain-name-servers", Data: strings.Join(pool.DNSServers, ", "),
			})
		}
		if pool.Domain != "" {
			sub.OptionData = append(sub.OptionData, keaOpt{
				Name: "domain-name", Data: pool.Domain,
			})
		}
		if pool.LeaseTime > 0 {
			sub.ValidLifetime = pool.LeaseTime
		}
		for _, r := range rs.reservations {
			sub.Reservations = append(sub.Reservations, keaReservation{
				HWAddress: r.HWAddress, IPAddress: r.IPAddress, Hostname: r.Hostname,
			})
		}
		subnets = append(subnets, sub)
		return nil
	}); err != nil {
		return err
	}

	// Collect interfaces. Sorted group order (#2668) also keeps this list
	// deterministic across reloads.
	var ifaces []string
	for _, group := range stableGroups(cfg.DHCPLocalServer.Groups) {
		ifaces = append(ifaces, group.Interfaces...)
	}
	// #15028: a config that reached the renderer despite naming one kernel
	// device twice (tolerant load / peer-sync) must render each device
	// once — Kea refuses a duplicate in the interfaces list and then
	// loads nothing. Commit refuses the pair
	// (validateDHCPGroupInterfacesUniqueStrict).
	var droppedIfaces []string
	ifaces, droppedIfaces = dedupKeaInterfaces(ifaces)
	for _, dup := range droppedIfaces {
		m.warn("skipping duplicate DHCP interface in Kea interfaces list (Kea refuses a duplicate and stops serving every pool of the family)",
			"interface", dup)
	}

	// #7318: `dhcp-socket-type` is emitted ONLY when the operator selected one.
	// Omitting it is not the same as writing "raw" in the config file, but it
	// IS the same to Kea (raw is its documented default), and omitting keeps
	// every pre-#7318 config rendering byte-for-byte identically.
	ifacesCfg := map[string]any{
		"interfaces": ifaces,
	}
	if st := cfg.DHCPLocalServer.SocketType; st != "" {
		ifacesCfg["dhcp-socket-type"] = st
	}

	dhcp4 := map[string]any{
		"interfaces-config": ifacesCfg,
		"lease-database": map[string]any{
			"type": "memfile",
			"name": keaLeaseFile4,
		},
		"valid-lifetime": 86400,
		"subnet4":        subnets,
	}
	// #1387: opt-in expired-lease reclamation tuning. nil/disabled -> key
	// omitted -> byte-identical to pre-#1387 (H1).
	if elp := keaExpiredLeasesMap(cfg.DHCPLocalServer.ExpiredLeases, m.warn); elp != nil {
		dhcp4["expired-leases-processing"] = elp
	}
	m.addLeaseSyncStanza(dhcp4, 4)
	keaCfg := map[string]any{"Dhcp4": dhcp4}

	rendered, err := m.writeKeaConfig(m.confPath4, keaCfg)
	if err != nil {
		return err
	}
	m.renderedConfig4 = rendered
	return nil
}

func (m *Manager) generateKea6Config(cfg *config.DHCPServerConfig) error {
	// Kea DHCPv6 reservations bind an identity (hw-address / duid) to an
	// ARRAY of addresses (ip-addresses), unlike v4's scalar ip-address.
	// #2243 reserves by client hardware address with a single fixed
	// address.
	type keaReservation6 struct {
		HWAddress   string   `json:"hw-address"`
		IPAddresses []string `json:"ip-addresses"`
		Hostname    string   `json:"hostname,omitempty"`
	}
	type keaSubnet6 struct {
		ID            int               `json:"id"`
		Subnet        string            `json:"subnet"`
		Pools         []keaPool         `json:"pools,omitempty"`
		Interface     string            `json:"interface,omitempty"`
		OptionData    []keaOpt          `json:"option-data,omitempty"`
		ValidLifetime int               `json:"valid-lifetime,omitempty"`
		Reservations  []keaReservation6 `json:"reservations,omitempty"`
	}

	var subnets []keaSubnet6
	hooks := keaWalkHooks{
		skip: func(s keaSubnetSkip) {
			if s.dup {
				m.warn("skipping DHCP pool whose subnet duplicates one already rendered (Kea refuses a second subnet with the same prefix)",
					"group", s.group.Name, "pool", s.pool.Name, "subnet", s.pool.Subnet, "kept", s.kept)
			} else {
				m.warn("skipping subnet-less DHCP pool (Kea refuses an empty subnet and would stop serving every pool of the family)",
					"group", s.group.Name, "pool", s.pool.Name)
			}
		},
		badMAC: func(group *config.DHCPServerGroup, sb *config.DHCPStaticBinding) {
			m.warn("skipping DHCPv6 static binding with unparseable MAC",
				"group", group.Name, "mac", sb.MACAddress)
		},
		dupMAC: func(group *config.DHCPServerGroup, pool *config.DHCPPool, sb *config.DHCPStaticBinding, hw, keptIP string) {
			m.warn("skipping duplicate DHCPv6 static binding for hw-address already rendered in this subnet (Kea refuses duplicate hw-address reservations and stops serving every pool of the family)",
				"group", group.Name, "pool", pool.Name, "hw_address", hw, "mac", sb.MACAddress, "fixed_address", sb.FixedAddress, "kept_fixed_address", keptIP)
		},
	}
	if err := walkKeaSubnets(cfg.DHCPv6LocalServer.Groups, hooks, func(rs renderedSubnet) error {
		group, pool := rs.group, rs.pool
		// Kea v6 subnet selection cannot fall back to address
		// matching the way v4 can (clients talk from link-local
		// source addresses), so subnet6 REQUIRES the interface
		// selector — silently omitting it for a multi-interface
		// group would orphan the subnet (Codex review on PR
		// #1835). Reject loudly; the operator splits the group.
		if len(group.Interfaces) > 1 {
			return fmt.Errorf("DHCPv6 group spanning interfaces %v: Kea subnet6 requires a single interface selector — split the group per interface", group.Interfaces)
		}
		// #9122: a group NARROWED by the RG member filter must be refused
		// too, and it is a DIFFERENT state from the one above with a
		// different remedy, so it gets its own message rather than being
		// folded into that one.
		//
		// `subnetInterface` returns "" first on MembersFiltered, so the
		// check above no longer trips — it sees the FILTERED list, which is
		// a singleton — and the subnet renders with NO interface selector,
		// contradicting the invariant three lines up. Kea then cannot select
		// the subnet for a link-local SOLICIT: a silent, total DHCPv6 outage
		// for that group with no error anywhere.
		//
		// This is the STEADY STATE, not a failover transient.
		// filterDHCPConfigForMasterRGs is driven by the 2s periodic
		// converger as well as by RG edges, so for a v6 group spanning two
		// RGs in an active/active cluster BOTH nodes render it this way
		// continuously.
		//
		// #6520's remedy — fall back to address-based selection — is valid
		// for v4 and INVALID for v6 by this file's own comment: v6 clients
		// talk from link-local sources, so there is no address to match on.
		// The v4 suppression is deliberately left untouched.
		//
		// Emphatically NOT `group.Interfaces[0]`: that binds the REMOVED
		// member's pool to the survivor's interface, which is exactly the
		// cross-bind #6520 was filed to stop, re-opened for v6. Kea would
		// lease a foreign prefix on that link.
		if group.MembersFiltered {
			return fmt.Errorf("DHCPv6 group %q was narrowed to interfaces %v by redundancy-group membership: Kea subnet6 requires an interface selector and v6 has no address-based fallback, so the subnet would be unselectable — author one DHCPv6 group per redundancy group instead of one spanning several", group.Name, group.Interfaces)
		}
		sub := keaSubnet6{ID: rs.id, Subnet: pool.Subnet, Pools: rs.pools, Interface: rs.iface}
		if len(pool.DNSServers) > 0 {
			sub.OptionData = append(sub.OptionData, keaOpt{
				Name: "dns-servers", Data: strings.Join(pool.DNSServers, ", "),
			})
		}
		if pool.Domain != "" {
			sub.OptionData = append(sub.OptionData, keaOpt{
				Name: "domain-search", Data: pool.Domain,
			})
		}
		if pool.LeaseTime > 0 {
			sub.ValidLifetime = pool.LeaseTime
		}
		for _, r := range rs.reservations {
			sub.Reservations = append(sub.Reservations, keaReservation6{
				HWAddress:   r.HWAddress,
				IPAddresses: []string{r.IPAddress},
				Hostname:    r.Hostname,
			})
		}
		subnets = append(subnets, sub)
		return nil
	}); err != nil {
		return err
	}

	// Sorted group order (#2668) keeps this list deterministic across reloads.
	var ifaces []string
	for _, group := range stableGroups(cfg.DHCPv6LocalServer.Groups) {
		ifaces = append(ifaces, group.Interfaces...)
	}
	// #15028: render each kernel device once; see the v4 twin above.
	var droppedIfaces6 []string
	ifaces, droppedIfaces6 = dedupKeaInterfaces(ifaces)
	for _, dup := range droppedIfaces6 {
		m.warn("skipping duplicate DHCPv6 interface in Kea interfaces list (Kea refuses a duplicate and stops serving every pool of the family)",
			"interface", dup)
	}

	dhcp6 := map[string]any{
		"interfaces-config": map[string]any{
			"interfaces": ifaces,
		},
		"lease-database": map[string]any{
			"type": "memfile",
			"name": keaLeaseFile6,
		},
		"valid-lifetime": 86400,
		"subnet6":        subnets,
	}
	// #1387: opt-in expired-lease reclamation tuning. nil/disabled -> key
	// omitted -> byte-identical to pre-#1387 (H1).
	if elp := keaExpiredLeasesMap(cfg.DHCPv6LocalServer.ExpiredLeases, m.warn); elp != nil {
		dhcp6["expired-leases-processing"] = elp
	}
	m.addLeaseSyncStanza(dhcp6, 6)
	keaCfg := map[string]any{"Dhcp6": dhcp6}

	rendered, err := m.writeKeaConfig(m.confPath6, keaCfg)
	if err != nil {
		return err
	}
	m.renderedConfig6 = rendered
	return nil
}

// addLeaseSyncStanza injects the unix control-socket + lease_cmds hook into a
// generated Kea Dhcp{4,6} object when #2239 lease sync is enabled. When the
// knob is off (or standalone) it is a no-op, so the rendered config is
// bit-identical to pre-#2239. The control socket lets the #2239 push/seed path
// read (lease{4,6}-get-all) and write (lease{4,6}-add) the live lease set
// without racing the append-only memfile. The hook (libdhcp_lease_cmds.so)
// ships in kea-common; it is additive and does not change DHCP serving
// behavior.
func (m *Manager) addLeaseSyncStanza(dhcp map[string]any, family int) {
	if !m.leaseSyncEnabled.Load() {
		return
	}
	dhcp["control-socket"] = map[string]any{
		"socket-type": "unix",
		"socket-name": m.controlSocket(family),
	}
	dhcp["hooks-libraries"] = []map[string]any{
		{"library": libDHCPLeaseCmdsPath},
	}
}

// keaConfigPerm is the mode of every rendered Kea config (#16062). The
// config carries the full static-reservation inventory (MAC ↔ IP ↔
// hostname), harvestable by any local account for later spoofing, so it
// must never be world-readable: 0640 with group-read for the Kea runtime
// group, mirroring the configstore 0700/0600 discipline and the frr.conf
// 0640 discipline (#16046). fsatomic enforces this perm on EVERY write
// (the target inode is replaced), so a pre-existing 0644 file is
// tightened on the next render with no separate chmod.
const keaConfigPerm os.FileMode = 0o640

// keaConfigDirPerm is the mode writeKeaConfig requests for the config
// directory. Fresh dirs are created 0750 (no world traversal to even
// stat the config); a pre-existing dir keeps its mode (MkdirAll does not
// tighten), so the file perm above is the protective invariant.
const keaConfigDirPerm os.FileMode = 0o750

func (m *Manager) writeKeaConfig(path string, keaCfg map[string]any) ([]byte, error) {
	data, err := json.MarshalIndent(keaCfg, "", "  ")
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, keaConfigDirPerm); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	// AtomicGeneratedConfig (#1894): regenerated on apply; Kea must
	// never parse a torn file, but the apply path pays no fsync.
	//
	// #16062: 0640 root:_kea on every render, including tightening a
	// pre-existing 0644 file (fsatomic replaces the inode at this perm).
	// The group is the resolved Kea runtime user's primary gid (_kea on
	// the Debian appliance base, kea on RHEL-family — the same lookup the
	// memfile pre-seed uses, #2450), installed via WithOwner BEFORE the
	// rename so the file never appears root:root. When a group install is
	// not possible (non-root process, unresolved group, or a gid this
	// process may not chgrp to) the write is plain 0640: still never
	// world-readable, and a dev/test host without Kea has no reader to
	// strand. Production xpfd runs as root with Kea installed, so the
	// group always installs there.
	opts, err := m.keaConfigWriteOpts(path)
	if err != nil {
		return nil, err
	}
	if err := writeKeaConfigFile(path, data, keaConfigPerm, opts...); err != nil {
		return nil, err
	}
	return data, nil
}

// writeKeaConfigFile installs one rendered Kea config. It is a package
// var so a test can record the requested perm/owner without needing root
// to perform a real fchown to a foreign gid. Production is a thin
// fsatomic.WriteFileAtomic pass-through; the atomic-owner behavior
// itself is exercised by fsatomic's own WithOwner tests.
var writeKeaConfigFile = func(path string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
	return fsatomic.WriteFileAtomic(path, data, perm, opts...)
}

// keaConfigWriteOpts decides the ownership fsatomic installs for one Kea
// config write (#16062). It is the narrowed decision for a READ-ONLY
// config (Kea never writes it, unlike the RW memfile): there is exactly
// one service reader, the Kea runtime user, so the file needs only its
// primary group — never its uid.
//
//   - Existing file owned by the Kea uid, mode within 0640: pure
//     preserve — ownership untouched, mode capped at 0640 by fsatomic.
//   - Existing file owned by the Kea uid, wider than 0640: applied
//     mode-only, pure preserve in every sub-arm. When the group
//     already is the Kea group, or when this process may install it,
//     preserve suffices: fsatomic caps the mode and never re-stamps a
//     Kea-uid owner. When the group is foreign and this process may
//     NOT install the Kea group (non-root), the write is STILL pure
//     preserve (#16101 fold-2): the Kea uid reads via the OWNER arm
//     (capped 0640 keeps owner-read), so tightening cannot strand the
//     reader — failing the whole apply for a mode-only gain would
//     strand DHCP instead. Kea-uid files NEVER group-migrate in this
//     writer: their group, foreign or not, is left exactly as found.
//   - Otherwise (root- or foreign-owned), when the Kea group resolves
//     and this process may install it: explicit owner (euid, kea-gid)
//     — fresh files are root:_kea from first install (euid is 0 in
//     production), and a foreign-gid 0644 file migrates its group.
//   - Otherwise (non-root, unresolved, or foreign non-installable gid):
//     no owner pin — plain 0640; the file is still never world-readable.
//
// Installability is judged from the same single resolution: root can
// always chgrp; a non-root process only to its egid/supplementary
// groups, and fsatomic SKIPS the fchown entirely when the temp inode
// already carries the requested owner — so pinning (0, gid) as non-root
// (uid 0 ≠ process uid) would attempt a uid-changing fchown and fail
// EPERM even when gid == egid. The pin therefore carries the process
// euid (0 in production), which fsatomic then skips or installs as a
// pure group change.
func (m *Manager) keaConfigWriteOpts(path string) ([]fsatomic.Option, error) {
	uid, gid, ok := m.resolveKeaOwner()
	if !ok {
		return nil, nil
	}
	if fi, err := os.Stat(path); err == nil {
		st, isStat := keaConfigStatOwner(fi)
		if !isStat {
			// Cannot prove ownership: fail closed rather than risk
			// publishing 0640 root:root (Kea-unreadable) or reverting
			// an operator's _kea ownership. Linux appliance always
			// has Stat_t.
			return nil, fmt.Errorf("kea config %s: cannot determine existing ownership (no Stat_t); refusing to choose a write owner (#16062)", path)
		}
		if st.uid == uid {
			// Kea-uid-owned in every sub-arm: pure preserve. Mode
			// caps at 0640 (owner-read survives the cap, so the
			// reader is never stranded); ownership — including a
			// foreign group this process cannot migrate — is left
			// untouched rather than reverting the uid to root or
			// failing the apply (#16101 fold-2).
			return []fsatomic.Option{keaConfigPreserveOption()}, nil
		}
	}
	if !keaGIDInstallable(gid) {
		return nil, nil
	}
	// Root pins uid 0 (root:_kea); a non-root pin carries the process
	// uid so fsatomic skips the fchown or installs a pure group change
	// instead of attempting a uid change it must refuse (EPERM).
	return []fsatomic.Option{keaConfigOwnerOption(os.Geteuid(), gid)}, nil
}

// keaConfigOwnerID holds a file's owner uid/gid extracted from os.FileInfo.
type keaConfigOwnerID struct {
	uid int
	gid int
}

// Unexported seams so tests in a 1-UID user namespace (where foreign chown
// returns EINVAL) can observe the exact fsatomic option choice without
// weakening production ownership enforcement. Production never mutates these.
var (
	keaConfigOwnerOption    = fsatomic.WithOwner
	keaConfigPreserveOption = fsatomic.WithPreserveExisting
	keaConfigStatOwner      = func(fi os.FileInfo) (keaConfigOwnerID, bool) {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return keaConfigOwnerID{}, false
		}
		return keaConfigOwnerID{uid: int(st.Uid), gid: int(st.Gid)}, true
	}
)

// keaGIDInstallable reports whether this process may chgrp a file to
// gid: root, own egid, or a supplementary group.
func keaGIDInstallable(gid int) bool {
	if os.Geteuid() == 0 || gid == os.Getegid() {
		return true
	}
	groups, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if g == gid {
			return true
		}
	}
	return false
}
