// Package ipsec generates strongSwan (swanctl) configuration and queries SA status.
package ipsec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"

	"github.com/psaab/xpf/pkg/termsafe"
)

// swanctlTimeout bounds every swanctl shell-out. reload() runs on the
// config-apply path under applyConfigLocked's applySem (daemon_apply.go
// d.ipsec.Apply), so a hung swanctl (wedged charon, stuck vici socket)
// would otherwise block every commit indefinitely. The operator-RPC
// sites (--terminate / --initiate / --list-sas) hang the gRPC/CLI show
// and request paths the same way. Mirrors the 15s FRR reload precedent
// (pkg/frr/manager.go reloadTimeout). #1794/#1800.
const swanctlTimeout = 15 * time.Second

// charonProbeAttempts/Interval bound the post-failure generation probe
// (#17882): prior configuration is restored only when charon proves it
// still has the prior generation loaded.
const (
	charonProbeAttempts = 3
	charonProbeInterval = 200 * time.Millisecond
)

// runSwanctlSplit runs `swanctl <args...>` under swanctlTimeout and returns
// stdout and stderr SEPARATELY (#9068).
//
// It exists because one parser was fed by two different exec channels.
// `GetSAStatus` (ike.go) has always used a stdout-only buffer, with the comment
// "the parser needs stdout alone"; `liveConnNames` routed through
// CombinedOutput on the security-critical TEARDOWN path, and its in-place
// justification — "parseSAOutput ignores any unrecognized stderr lines
// CombinedOutput may fold in" — was asserted, never tested.
//
// The assertion is true for WHOLE stderr lines and false in the one direction
// that matters. An executed tolerance matrix on parseSAOutput: a whole stderr
// line before the IKE header preserves the name; a stderr line containing `": #"`
// yields a spurious extra name (harmless — it is not in removedSet); CRLF is
// tolerated; and a MID-LINE SPLICE into the IKE header LOSES the real name
// (`vpn-corp` becomes `vpn-cowarning`).
//
// A lost name is a fail-open, not a cosmetic error: terminateRemovedConns
// iterates `for name := range live`, so an affected connection ABSENT from
// `live` is neither terminated nor entered into teardown debt — and the SA
// keeps forwarding under stale settings with no retry.
//
// Whether swanctl can actually splice mid-line on a successful listing is NOT
// established (stdout to a pipe is block-buffered, stderr unbuffered, so it
// needs a large SA listing plus a concurrent stderr write). This removes the
// question rather than answering it: giving the parser the same stdout-only
// channel its sibling already uses costs less than the experiment and does not
// depend on its outcome.
func runSwanctlSplit(args ...string) (stdout, stderr []byte, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), swanctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "swanctl", args...)
	// Buffer-backed Stdout/Stderr are pipe-fed by the runtime, so the
	// post-SIGKILL drain window applies here too.
	cmd.WaitDelay = 5 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err = cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

// runSwanctl runs `swanctl <args...>` under swanctlTimeout and returns
// CombinedOutput, preserving the historical error-message shape at the
// call sites.
//
// #9068: this stays the channel for the NON-PARSED calls (`--load-all`,
// `--terminate --ike`), whose only consumer is an error message — folding
// stderr in is what makes those diagnostics useful. Only the call whose output
// is PARSED moved to runSwanctlSplit.
func runSwanctl(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), swanctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "swanctl", args...)
	// WaitDelay caps the post-SIGKILL pipe-drain window (a charon child
	// inheriting the pipe could otherwise hold CombinedOutput open).
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

const (
	// DefaultSwanctlDir is where swanctl reads conf.d snippets.
	DefaultSwanctlDir = "/etc/swanctl/conf.d"
	// BPFRXConfFile is the config file xpf manages.
	BPFRXConfFile = "xpf.conf"
	// LegacyBPFRXConfFile is the pre-rename (#16852) managed snippet name.
	// The bpfrx->xpf rename (b67f80edf9) stopped writing it but nothing
	// removed it; charon's `include conf.d/*.conf` keeps loading its
	// connections and `ike-*` secrets on every reload, so a deleted VPN
	// stays authorized (and can re-establish) and a cleartext PSK survives
	// factory reset. It is removed before every --load-all the Manager
	// drives (applyConfig/clearConfig) and is exported for the
	// factory-reset wipe leg (pkg/factoryreset) and operators.
	LegacyBPFRXConfFile = "bpfrx.conf"
)

// Manager handles strongSwan config generation and SA queries.
type Manager struct {
	configDir  string
	configPath string

	// mu guards the last successfully loaded connection set across concurrent
	// Apply callers (the ordered commit path and DHCP-rebind re-render both call
	// Apply).
	mu sync.Mutex
	// opMu serializes the EXTERNAL swanctl effects of TerminateConnectionGuarded
	// (exclusive Lock) against InitiateConnection (shared RLock) (#17858, #20324).
	// It is deliberately separate from mu: mu guards loaded-config bookkeeping
	// across Apply callers, while opMu orders initiate vs terminate execs.
	// Concurrent initiates may run in parallel during a failover wave while
	// any demotion sweep whose guard read a pre-failback epoch stays mutually
	// exclusive with every in-flight initiate — see TerminateConnectionGuarded.
	opMu sync.RWMutex
	// prevConnNames and prevConnHashes describe the rendered connections from
	// the most recent successful Apply. Departed names and same-name security
	// content changes both require stale live SAs to be torn down.
	// prevConnPassive and prevConnGen record fully-passive HA standby
	// connections and their configstore generation digest (#19272) so a pure
	// passive->active RG promotion under the same config generation lets
	// `swanctl --load-all` activate the tunnel without tearing down the fresh
	// SA it just initiated.
	prevConnNames   map[string]bool
	prevConnHashes  map[string]string
	prevConnPassive map[string]bool
	prevConnGen     string

	// pendingTerminate carries teardown debt for connections no longer loaded.
	// pendingChanged carries debt for same-name content changes: unlike removal
	// debt, it must still be retried while that name remains loaded.
	pendingTerminate map[string]bool
	pendingChanged   map[string]bool
	// pendingReinitiate defers restoring changed eager tunnels after an
	// indeterminate probe observes a live SA. The debt is persisted before
	// any teardown and remains until a proven candidate load and successful
	// teardown discharge it.
	pendingReinitiate map[string]bool
	// pendingInitiateChildren persists eligible eager child SA names whose
	// swanctl --initiate failed on a proven load so an unchanged subsequent
	// apply retries only the failed children (#19884).
	pendingInitiateChildren map[string]bool
	// pendingCandidateHashes carries candidate-only connection fingerprints
	// staged by an indeterminate apply until a later candidate load proves
	// them; without them the staged additions would be invisible to diffs.
	pendingCandidateHashes map[string]string

	// swanctl is the exec seam for shelling out to swanctl. Nil in
	// production and directly-constructed test Managers; sc() falls back to
	// the package-level runSwanctl. Tests that must observe/intercept the
	// swanctl invocations (e.g. the removed-connection terminate in #3941)
	// set this to a recording double.
	swanctl func(args ...string) ([]byte, error)

	// swanctlSplit is the stdout/stderr-separated exec seam (#9068), used by
	// the one call whose output is PARSED. Nil in production and in every
	// pre-#9068 test; scSplit then falls back to `swanctl` (treating its
	// output as stdout) or to runSwanctlSplit.
	swanctlSplit func(args ...string) (stdout, stderr []byte, err error)

	// statePath persists loaded names, rendered fingerprints, and teardown or
	// deferred re-initiation debt across xpfd restarts (#9687/#10878/#17882,
	// conn_state_9687.go). Empty disables persistence, which is what
	// NewWithConfigDir and directly-constructed Managers get; New sets
	// DefaultConnStatePath.
	statePath string
	// stateSeeded records that the persisted state was folded in, which
	// happens once, at this Manager's first promotion.
	stateSeeded bool
	// inflight counts affected connections a promotion handed to
	// terminateRemovedConns that have not settled. They are persisted as debt.
	inflight map[string]int

	// activeRemotePeers maps multi-address connection names to their currently
	// preferred initiator remote address (#19368), guarded by mu and persisted
	// across xpfd restarts so a healthy failed-over backup SA does not flap.
	activeRemotePeers map[string]string
	// failover holds per-connection multi-address health/backoff state (#19368).
	failover *peerFailoverTracker
}

// scSplit is the STDOUT-ONLY exec used by the parsed call (#9068).
//
// It falls back to the combined `swanctl` seam when only that one is set, and
// treats the double's output as STDOUT — which is what a double returns: canned
// listing text with no stderr to fold. That keeps every existing test double
// working unchanged while production stops mixing the two streams.
func (m *Manager) scSplit(args ...string) (stdout, stderr []byte, err error) {
	if m.swanctlSplit != nil {
		return m.swanctlSplit(args...)
	}
	if m.swanctl != nil {
		out, err := m.swanctl(args...)
		return out, nil, err
	}
	return runSwanctlSplit(args...)
}

// sc returns the swanctl exec function, defaulting to the package-level
// runSwanctl when the seam is unset. This keeps a zero-value / directly
// constructed Manager working while letting tests inject a double.
func (m *Manager) sc(args ...string) ([]byte, error) {
	if m.swanctl != nil {
		return m.swanctl(args...)
	}
	return runSwanctl(args...)
}

// New creates a new IPsec manager.
func New() *Manager {
	m := NewWithConfigDir(DefaultSwanctlDir)
	m.statePath = DefaultConnStatePath // #9687
	return m
}

// NewWithConfigDir creates an IPsec manager that writes its swanctl
// snippet under dir instead of the default /etc/swanctl/conf.d. It lets
// callers (and tests that must not touch the real swanctl tree) redirect
// the generated config to an arbitrary directory; reload() still shells
// out to the system swanctl.
func NewWithConfigDir(dir string) *Manager {
	return &Manager{
		configDir:  dir,
		configPath: filepath.Join(dir, BPFRXConfFile),
	}
}

// removeLegacySwanctlSnippet deletes the pre-rename conf.d/bpfrx.conf
// (#16852) from the Manager's conf.d, including any fsatomic crash temp
// staged for it (".bpfrx.conf.tmp-*"). It must run BEFORE `swanctl
// --load-all`, because charon globs conf.d/*.conf: leaving the file in
// place while the reload runs would let charon (re)load the stale
// connections/secrets and merge stale children into a same-named xpf
// connection even though the file is gone afterwards.
//
// Only the exact legacy basename and its temps are touched — a foreign
// operator conf.d/*.conf is never removed (charon loading it is the
// operator's explicit include). Identical-ness to the live snippet is
// deliberately not consulted: legacyConfigPath is always bpfrx.conf and
// configPath is always xpf.conf, so the two never alias.
//
// A removal failure (permission, a planted directory at the legacy path,
// a non-empty-directory temp, ...) is returned, never logged-and-continued:
// reporting reload success while the stale secret file still sits in
// conf.d would be exactly the #16852 fail-open. Absence is not an error.
func (m *Manager) removeLegacySwanctlSnippet() error {
	legacy := m.legacyConfigPath()
	if err := os.Remove(legacy); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove legacy swanctl snippet %s: %w", legacy, err)
	} else if err == nil {
		slog.Warn("removed legacy pre-rename swanctl snippet; its connections and secrets are no longer loaded (#16852)", "path", legacy)
	}
	// fsatomic crash temps staged for the legacy base: a daemon killed
	// between CreateTemp and the atomic rename left ".bpfrx.conf.tmp-*"
	// holding the full cleartext pre-rename render. No next write to that
	// base will ever self-heal them, so sweep them with the file itself.
	entries, err := os.ReadDir(m.configDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("list swanctl conf.d %s for legacy temp sweep: %w", m.configDir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, fsatomic.TempPrefix(LegacyBPFRXConfFile)) {
			continue
		}
		p := filepath.Join(m.configDir, name)
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove legacy swanctl crash temp %s: %w", p, err)
		}
		slog.Warn("removed legacy pre-rename swanctl crash temp (#16852)", "path", p)
	}
	return nil
}

// legacyConfigPath is the pre-rename snippet path inside the Manager's
// existing configDir seam, so tests using NewWithConfigDir redirect it
// with everything else.
func (m *Manager) legacyConfigPath() string {
	return filepath.Join(m.configDir, LegacyBPFRXConfFile)
}

// Apply generates swanctl config and reloads strongSwan.
//
// swanctl --load-all unloads a connection's config when it is removed but does
// not terminate its established IKE/child SAs (#3941). It also leaves SAs
// established when a connection survives under changed credentials, proposals,
// selectors, endpoints, identities, or lifetimes (#10878). Apply therefore
// compares the rendered security-effective content for each loaded connection
// and, after a successful reload, terminates live SAs for removed or changed
// connections. Cosmetic fields not emitted by the renderer do not cause teardown.
//
// The diff keys off the RENDERED set, not the raw VPN map keys (#5494). A VPN
// that is still present in the config but became UNRENDERABLE on the tolerant
// load / peer-sync path — an unresolvable gateway reference (#2074), a broken
// ike-policy chain (#2270), or a `protocol ah` proposal with no ESP render
// path (#4298) — is OMITTED from the render, so its connection is neither
// loaded nor validated by swanctl. Continuing to forward under that
// connection's now-unloaded (stale) selectors/credentials is a security
// fail-open, so such a VPN is treated as a removal and its child SA is torn
// down. This is the fail-closed invariant: after a SUCCESSFUL apply, every
// forwarding child SA must correspond to the rendered security-effective
// connection, or be actively terminated.
func (m *Manager) Apply(ipsecCfg *config.IPsecConfig) error {
	return m.ApplyNotifyLoaded(ipsecCfg, nil)
}

// ApplyNotifyLoaded is Apply, and additionally calls loaded (when non-nil) at the
// moment strongSwan has LOADED ipsecCfg: immediately after the newly loaded
// connection set is promoted, and BEFORE removed or changed connections are
// torn down (#9511/#10878).
//
// It is never called when the render, write, reload or clear fails, because the
// previous generation stays loaded. It IS called when the apply then returns
// teardown debt (#6542), because that error is returned after a successful reload.
// Calling it before the teardown matters because that teardown lists and terminates
// SAs through swanctl and can take tens of seconds, and during that time the new
// generation is already what charon runs. loaded runs on the caller's goroutine with
// no Manager lock held.
func (m *Manager) ApplyNotifyLoaded(ipsecCfg *config.IPsecConfig, loaded func()) error {
	return m.ApplyWithHooks(ipsecCfg, ApplyHooks{Loaded: loaded})
}

// ApplyHooks are the callbacks ApplyWithHooks runs at the two points where the
// swanctl config on disk and the generation charon runs can diverge.
type ApplyHooks struct {
	// Written runs once the on-disk swanctl config has CHANGED (the new file is
	// written, or the file is removed for an empty config) and BEFORE the reload.
	// From that moment until the reload succeeds or recovery completes
	// (#10712/#14589), charon runs a generation that is not the file on
	// disk. A total failure restores the prior file; a partial load is
	// reconciled to the set charon actually loaded (see applyConfig), so
	// once the apply returns an error the disk again matches what charon
	// runs — but Written has already fired and stays
	// fired (conservative: the caller re-validates rather than trusting a record
	// that may briefly have described the wrong generation). It does not run when
	// render or write fails, because the previous file is still on disk.
	Written func()
	// Loaded runs once strongSwan has LOADED the config: right after the newly
	// loaded connection set is promoted, before removed or changed connections
	// are torn down and changed live SAs are reinitiated.
	// It does not run on a failed reload. It does run when the apply then returns
	// teardown debt (#6542).
	Loaded func()
	// PassiveVPNs, when non-empty, names configured VPNs whose HA redundancy
	// group is currently NOT owned by this cluster node (#19272). Passive VPNs
	// still render their connection, children, traffic selectors, proposals,
	// and secrets (preserving ExpectedLoadedConns and BuildSANameIndex parity
	// across HA peers), while omitting start_action, close_action, and
	// connection keyingtries=0, forcing dpd_action = clear, and skipping eager
	// re-initiation in reinitiateChangedConnections.
	PassiveVPNs map[string]bool
}

// ApplyWithHooks is ApplyGeneration without a config-store generation digest.
func (m *Manager) ApplyWithHooks(ipsecCfg *config.IPsecConfig, hooks ApplyHooks) error {
	return m.ApplyGeneration(ipsecCfg, UnknownGeneration, hooks)
}

// ApplyGeneration is Apply with the ApplyHooks callbacks, and the file it writes names
// generation inside charon through the inert marker pool (#9641, generation.go).
// generation is a config digest the caller can look up later (the daemon passes the
// configstore digest of the active config it applies); otherwise the rendered IPsec
// config's digest identifies the marker, without claiming to be a config-store
// generation. Only a rendered config carries the marker: the empty-config clear path
// removes the file, so charon then lists no marker at all.
// A successful apply runs Written, then Loaded. A write followed by a total reload
// failure runs only Written: when charon proves the prior generation remains loaded,
// the prior file is restored (#10712); otherwise the candidate stays on disk and its
// set is promoted, so a charon restart loads the committed generation (#16853,
// #17882); a partial load runs only Written and is reconciled to charon's loaded set
// (#14589, changed immediately survivors re-initiated per #15129), so the disk again
// matches the generation charon still runs (or will load on its next start) in every
// case. A render or write failure runs neither.
// Both run on the caller's goroutine with no Manager lock held.
// reloadOutcome carries the post-reload settlement inputs for one
// reload, in the vocabulary settleAfterReload consumes. names/hashes
// are the set charon demonstrably runs after the reload (the candidate
// render on success, the recovered set on a partial load, the
// committed candidate/clear set on a committedCandidateError) and are
// never nil when err is nil, partial, or a committed candidate; err
// carries the reload failure for those shapes and is nil only on full
// success. indeterminate marks the one shape that must not promote:
// charon answered but neither complete render is proven, so the prior
// fingerprints stay authoritative. candidateProven gates re-initiation
// on committed-candidate outcomes: an unreachable charon has not
// proven a config under which deferred starts are safe.
type reloadOutcome struct {
	names               map[string]bool
	hashes              map[string]string
	passiveConns        map[string]bool
	generation          string
	appliedPeers        map[string]string
	validMultiAddrPeers map[string][]string
	clear               bool
	partial             bool
	indeterminate       bool
	candidateProven     bool
	err                 error
}

// ApplyResult reports post-reload settlement metadata from
// ApplyGenerationResult (#19883).
type ApplyResult struct {
	// CandidateProven is true when charon is proven to have loaded the full
	// candidate (or full clear), either via zero-error reload or via the live
	// post-failure probe (#17882). Partial subsets, indeterminate probes,
	// prior-proven rollbacks, unreachable charon, and pre-reload failures
	// leave it false.
	CandidateProven bool
}

type applySettleResult struct {
	promoted            bool
	candidateProven     bool
	fullCandidateProven bool
	promotedPeers       map[string]string
	failedTeardown      map[string]bool
}

// settleAfterReload is the single post-reload settlement shared by
// ApplyGeneration and Clear (#17048): promote the set charon runs (or,
// for an indeterminate probe, diff against it without promoting),
// fire the Loaded hook on full success only, terminate the departed
// SAs, record terminate debt, and re-initiate when the outcome allows
// it. Clear and the commit path previously wrote this sequence twice;
// the copies diverged once already (#15128, when ApplyGeneration
// promoted {} for a clear partial while Clear promoted the recovered
// set, so deleted VPNs' SAs were never terminated). hooks.Loaded is
// honoured only when out.err == nil, so Clear (no hooks) and every
// failure settlement leave it unfired.
func (m *Manager) settleAfterReload(out reloadOutcome, cfg *config.IPsecConfig, hooks ApplyHooks) error {
	_, err := m.settleAfterReloadWithResult(out, cfg, hooks)
	return err
}

func (m *Manager) settleAfterReloadWithResult(out reloadOutcome, cfg *config.IPsecConfig, hooks ApplyHooks) (applySettleResult, error) {
	if out.indeterminate {
		// Charon answered, but neither complete render is proven. Tear
		// down SAs changed by the candidate while keeping the old
		// fingerprints, so a later successful apply still observes the
		// change and converges under the candidate configuration.
		names, hs := out.names, out.hashes
		removed, changed := m.pendingConnDiff(names, hs)
		candidateNames := sortedConnNames(names)
		baselineKnown := append([]string{}, removed...)
		for _, name := range m.prevConnNamesSnapshot() {
			baselineKnown = append(baselineKnown, name)
		}
		candidateOnly := candidateOnlyConnNames(candidateNames, baselineKnown)
		deferredSeeds := append([]string{}, changed...)
		deferredSeeds = append(deferredSeeds, candidateOnly...)
		m.rememberDeferredReinitiation(deferredSeeds)
		m.rememberPendingCandidateConns(candidateOnly, hs)
		_, failed := m.terminateRemovedConns(removed)
		m.clearDeferredReinitiation(failed)
		if !out.clear {
			// Deferred debt must only survive for connections whose SA was
			// actually observed live. A successful teardown lists them via
			// the changed set; candidate-only additions with no SA keep
			// only their staged fingerprint (pendingCandidateHashes).
			// A clear passes names={}, so changed is always empty and
			// filtering would wipe the whole deferred set: parent Clear
			// never filtered, and a deferred eager tunnel must survive
			// a delete so an identical re-add can re-initiate it.
			m.filterDeferredReinitiation(changed)
		}
		termErr := m.recordTerminateDebtForNames(removed, failed, names)
		// Do not re-initiate from a config that this live probe failed
		// to prove; the durable deferred debt is discharged only after
		// a later candidate load is proven.
		return applySettleResult{}, errors.Join(out.err, termErr)
	}

	// #14589 partial loads promote only the recovered set charon
	// demonstrably runs; committed candidates and full successes
	// promote the candidate/clear set.
	var removed, changed []string
	var promotedPeers map[string]string
	if out.clear && out.partial {
		// #15128: a clear partial promotes the recovered set pae.names
		// carries (the set charon still runs), exactly as Clear does;
		// promoting {} here forgot VPNs charon still runs.
		removed, _, promotedPeers = m.promoteConnNames(out.names, out.hashes, nil, "", nil, out.validMultiAddrPeers)
	} else {
		removed, changed, promotedPeers = m.promoteConnNames(out.names, out.hashes, out.passiveConns, out.generation, out.appliedPeers, out.validMultiAddrPeers)
	}
	m.reconcileFailoverTrackerAfterPromotion(out, changed)
	isCommitted := out.err != nil && !out.partial
	// Persist deferred-start debt BEFORE termination on committed
	// candidates too: a crash between terminateRemovedConns and any
	// post-teardown persistence must not lose the obligation to
	// restore changed eager tunnels under the candidate charon will
	// load on restart.
	if isCommitted && !out.clear {
		m.rememberDeferredReinitiation(changed)
	}
	if out.err == nil && hooks.Loaded != nil {
		hooks.Loaded()
	}
	terminated, failed := m.terminateRemovedConns(removed)
	failedSet := make(map[string]bool, len(failed))
	for _, name := range failed {
		failedSet[name] = true
	}
	// The indeterminate arm returned above; every settlement reaching
	// here has promoted, so debt classifies against the promoted set.
	termErr := m.recordTerminateDebt(removed, failed)
	var initiateErr error
	switch {
	case out.err == nil:
		// Reload succeeded: a changed live connection is re-initiated
		// with its new configuration, forcing the peer to authenticate
		// again.
		deferred := m.pendingReinitiationNames()
		pendingChildren := m.pendingInitiateChildNames()
		if cfg != nil && !out.clear {
			initRes := m.reinitiateChangedConnections(cfg, out.names, changed, terminated, deferred, pendingChildren, failed, hooks.PassiveVPNs)
			initiateErr = initRes.err
			m.settlePendingInitiateChildren(initRes.succeeded, initRes.failed, initRes.eligible, true)
		} else if out.clear {
			m.clearPendingInitiateChildren()
		}
		m.clearDeferredReinitiation(failed)
		m.resolvePendingReinitiation(out.names, failed)
	case out.partial && !out.clear && cfg != nil:
		// #14589 partial survivors: re-initiate changed survivors the
		// recovered set still runs, minus any already deferred.
		deferred := m.pendingReinitiationNames()
		changed = excludingConnNames(changed, deferred)
		terminated = excludingConnNames(terminated, deferred)
		initRes := m.reinitiateChangedConnections(cfg, out.names, changed, terminated, nil, nil, nil, hooks.PassiveVPNs)
		initiateErr = initRes.err
		m.settlePendingInitiateChildren(initRes.succeeded, initRes.failed, initRes.eligible, false)
	case isCommitted && !out.clear:
		if out.candidateProven && cfg != nil {
			deferred := m.pendingReinitiationNames()
			pendingChildren := m.pendingInitiateChildNames()
			initRes := m.reinitiateChangedConnections(cfg, out.names, changed, terminated, deferred, pendingChildren, failed, hooks.PassiveVPNs)
			initiateErr = initRes.err
			m.settlePendingInitiateChildren(initRes.succeeded, initRes.failed, initRes.eligible, true)
			m.clearDeferredReinitiation(failed)
			m.resolvePendingReinitiation(out.names, failed)
		}
	case isCommitted && out.clear:
		m.clearPendingInitiateChildren()
		m.clearDeferredReinitiation(failed)
		m.resolvePendingReinitiation(out.names, failed)
	case out.clear:
		// Clear's partial settlement drops deferred-start debt for
		// failed teardown; ApplyGeneration's clear partial previously
		// left it to the next proven load (resolvePendingReinitiation).
		if len(out.names) == 0 {
			m.clearPendingInitiateChildren()
		}
		m.clearDeferredReinitiation(failed)
	}
	res := applySettleResult{
		promoted:            true,
		candidateProven:     out.err == nil || out.candidateProven,
		fullCandidateProven: out.err == nil || (!out.partial && !out.indeterminate && out.candidateProven),
		promotedPeers:       promotedPeers,
		failedTeardown:      failedSet,
	}
	if out.err != nil {
		return res, errors.Join(out.err, termErr, initiateErr)
	}
	return res, errors.Join(termErr, initiateErr)
}

func (m *Manager) ApplyGeneration(ipsecCfg *config.IPsecConfig, generation string, hooks ApplyHooks) error {
	_, err := m.ApplyGenerationResult(ipsecCfg, generation, hooks)
	return err
}

// ApplyGenerationResult is ApplyGeneration and additionally returns
// settlement metadata so callers can distinguish a proven candidate load
// (including committedCandidateError with candidateProven=true) from
// unproven or rolled-back failures independently of hooks.Loaded (#19883).
func (m *Manager) ApplyGenerationResult(ipsecCfg *config.IPsecConfig, generation string, hooks ApplyHooks) (ApplyResult, error) {
	res, err := m.applyGenerationWithPeerOverrides(ipsecCfg, generation, hooks, nil)
	return ApplyResult{CandidateProven: res.fullCandidateProven}, err
}

func (m *Manager) applyGenerationWithPeerOverrides(ipsecCfg *config.IPsecConfig, generation string, hooks ApplyHooks, peerOverrides map[string]string) (applySettleResult, error) {
	// loadedNames and loadedHashes describe the connections swanctl actually
	// loaded on this apply. For the render path they come from renderConfig;
	// for the empty-config clear path nothing is loaded, so both stay nil.
	var loadedNames map[string]bool
	var loadedHashes map[string]string
	var loadedPassive map[string]bool
	var validMultiAddr map[string][]string
	var applyErr error
	isClear := ipsecCfg == nil || len(ipsecCfg.VPNs) == 0
	if isClear {
		applyErr = m.clearConfig(hooks.Written)
	} else {
		loadedNames, loadedHashes, loadedPassive, validMultiAddr, applyErr = m.applyConfig(ipsecCfg, generation, hooks.Written, hooks.PassiveVPNs, peerOverrides)
	}

	// #4898: a proven prior generation keeps its fingerprints and skips
	// teardown; a later Apply/Clear recomputes the candidate diff. A live but
	// indeterminate set triggers stale-SA teardown without advancing that
	// baseline, so a successful retry still detects the change. Candidate-
	// proven or unreachable outcomes promote the candidate because it is the
	// committed file charon runs now or will load on restart. #14589 partial
	// loads promote only the recovered set charon demonstrably runs.
	if applyErr != nil {
		var ire *indeterminateReloadError
		if errors.As(applyErr, &ire) {
			names, hs := ire.names, ire.hashes
			if ire.clear || names == nil {
				names, hs = map[string]bool{}, map[string]string{}
			}
			return m.settleAfterReloadWithResult(reloadOutcome{names: names, hashes: hs, clear: ire.clear, indeterminate: true, err: applyErr}, ipsecCfg, hooks)
		}
		var cce *committedCandidateError
		if errors.As(applyErr, &cce) {
			// Candidate-loaded outcomes promote the committed set. An
			// unreachable charon keeps it for the next start but does not
			// prove a config under which deferred starts are safe.
			names, hs := cce.names, cce.hashes
			valid := cce.validMultiAddrPeers
			if cce.clear || names == nil {
				names, hs = map[string]bool{}, map[string]string{}
				valid = map[string][]string{}
			}
			return m.settleAfterReloadWithResult(reloadOutcome{
				names:               names,
				hashes:              hs,
				appliedPeers:        cce.appliedPeers,
				validMultiAddrPeers: valid,
				clear:               cce.clear,
				candidateProven:     cce.candidateProven,
				err:                 applyErr,
			}, ipsecCfg, hooks)
		}
		var pae *partialApplyError
		if errors.As(applyErr, &pae) {
			// #14589: a partial load was recovered so disk == charon.
			// Promote the recovered set (tearing down SAs that departed
			// it, e.g. the deleted b whose config charon unloaded),
			// do NOT fire Loaded (the candidate generation did not
			// load), and still return the partial error. pae.names is
			// never nil: every constructor supplies {} or the recovered
			// prior set (see partialApplyError).
			return m.settleAfterReloadWithResult(reloadOutcome{
				names:               pae.names,
				hashes:              pae.hashes,
				appliedPeers:        pae.appliedPeers,
				validMultiAddrPeers: pae.validMultiAddrPeers,
				clear:               pae.clear,
				partial:             true,
				candidateProven:     pae.candidateSubset,
				err:                 applyErr,
			}, ipsecCfg, hooks)
		}
		return applySettleResult{}, applyErr
	}

	// Reload succeeded: promote the loaded set and tear down departed
	// or changed SAs (settleAfterReload fires Loaded, then re-initiates).
	if isClear {
		return m.settleAfterReloadWithResult(reloadOutcome{names: map[string]bool{}, hashes: map[string]string{}, validMultiAddrPeers: map[string][]string{}, clear: true}, nil, hooks)
	}
	return m.settleAfterReloadWithResult(reloadOutcome{
		names:               loadedNames,
		hashes:              loadedHashes,
		passiveConns:        loadedPassive,
		generation:          generation,
		appliedPeers:        peerOverrides,
		validMultiAddrPeers: validMultiAddr,
	}, ipsecCfg, hooks)
}

// Clear removes the xpf config and reloads strongSwan, terminating the live
// SAs of every previously-applied connection.
func (m *Manager) Clear() error {
	if err := m.clearConfig(nil); err != nil {
		var ire *indeterminateReloadError
		if errors.As(err, &ire) && ire.clear {
			return m.settleAfterReload(reloadOutcome{names: map[string]bool{}, hashes: map[string]string{}, clear: true, indeterminate: true, err: err}, nil, ApplyHooks{})
		}
		var cce *committedCandidateError
		if errors.As(err, &cce) && cce.clear {
			return m.settleAfterReload(reloadOutcome{names: map[string]bool{}, hashes: map[string]string{}, validMultiAddrPeers: map[string][]string{}, clear: true, candidateProven: cce.candidateProven, err: err}, nil, ApplyHooks{})
		}
		var pae *partialApplyError
		if errors.As(err, &pae) && pae.clear {
			return m.settleAfterReload(reloadOutcome{names: pae.names, hashes: pae.hashes, validMultiAddrPeers: pae.validMultiAddrPeers, clear: true, partial: true, err: err}, nil, ApplyHooks{})
		}
		// A proven prior generation remains authoritative after this failure.
		return err
	}
	return m.settleAfterReload(reloadOutcome{names: map[string]bool{}, hashes: map[string]string{}, validMultiAddrPeers: map[string][]string{}, clear: true}, nil, ApplyHooks{})
}

// applyConfig renders + atomically writes the swanctl snippet and reloads.
// On success it returns the exact set of connection names renderConfig
// emitted into the loaded config and their rendered-content hashes. Apply
// compares both against the last successfully loaded state to detect removed
// and same-name changed connections.
//
// #9641: the written file ends with the generation marker pool naming generation. It
// is appended to the render rather than rendered inside it, so every other consumer of
// renderConfig (the SA name index, ExpectedLoadedConns) sees exactly
// the connections and secrets it always did.
func (m *Manager) applyConfig(ipsecCfg *config.IPsecConfig, generation string, written func(), passiveVPNs map[string]bool, peerOverrides map[string]string) (map[string]bool, map[string]string, map[string]bool, map[string][]string, error) {
	cfg, rendered, _, passiveConns, _, validMultiAddr, err := m.renderConfigDetailed(ipsecCfg, true, nil, passiveVPNs, peerOverrides)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	hashes, err := renderedConnectionHashes(cfg, rendered)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	markerGeneration := generationMarkerToken(generation, cfg)
	cfg += "\n" + renderGenerationMarker(markerGeneration)

	if err := os.MkdirAll(m.configDir, 0755); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create config dir: %w", err)
	}

	// #16852: the legacy snippet must be gone BEFORE the reload below,
	// because charon globs conf.d/*.conf and would otherwise load (or
	// merge) the stale pre-rename connections/secrets this apply is
	// meant to supersede. A removal failure aborts before any write:
	// xpf.conf still holds the prior generation on disk, matching what
	// charon still runs.
	if err := m.removeLegacySwanctlSnippet(); err != nil {
		return nil, nil, nil, nil, err
	}

	// #10712: snapshot the prior file BEFORE replacing it. reload() runs
	// `swanctl --load-all`, which reads this same live path, so the NEW file
	// must be on disk when the reload runs — but after a total reload failure
	// with charon ANSWERING, charon keeps the OLD generation while the NEW
	// file would stay on disk, and charon's own next start or reload
	// (strongswan.service ExecStartPost/ExecReload `swanctl --load-all`)
	// would then load a config that was never successfully loaded. The
	// snapshot lets the failure paths below restore the prior bytes (total
	// failure with charon up, #10712), keep the candidate when charon is
	// unreachable (#16853), or reconcile to charon's loaded subset
	// (partial load, #14589), so disk again matches what charon runs or
	// will load on its next start.
	prior, priorErr := os.ReadFile(m.configPath)
	havePrior := true
	if priorErr != nil {
		if !os.IsNotExist(priorErr) {
			return nil, nil, nil, nil, fmt.Errorf("read prior config: %w", priorErr)
		}
		havePrior = false
	}

	// AtomicGeneratedConfig (#1894): regenerated on every apply — a
	// torn file must never reach the strongSwan parser, but fsync is
	// deliberately skipped on this hot apply path.
	if err := fsatomic.WriteFileAtomic(m.configPath, []byte(cfg), 0600); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("write config: %w", err)
	}

	slog.Info("swanctl config written", "path", m.configPath)

	// #9511: the NEW file is on disk from here until the reload below succeeds
	// or the prior file is restored. Tell the caller before reloading, so it
	// stops trusting its record of the loaded generation. On a reload failure
	// the record stays cleared (conservative — attribution re-asks charon,
	// #9641) even though the restore below returns the disk to the generation
	// charon still runs.
	if written != nil {
		written()
	}
	if _, err := m.reloadResultWithExpectation19436(len(rendered) > 0, true); err != nil {
		var perr *partialReloadError
		if errors.As(err, &perr) {
			loadedNames, loadedHashes, candidateSubset, rerr := m.recoverPartialLoad14589(ipsecCfg, generation, rendered, hashes, prior, havePrior, perr, passiveVPNs, peerOverrides)
			if rerr != nil {
				return nil, nil, nil, nil, rerr
			}
			var appliedPeers map[string]string
			var subsetValid map[string][]string
			if candidateSubset {
				appliedPeers = filterPeerOverridesSubset(peerOverrides, loadedNames)
				subsetValid = filterValidMultiAddrSubset(validMultiAddr, loadedNames)
			}
			// Recovered: charon, disk and the returned set agree. Still
			// report the partial so the commit fails and the operator
			// fixes the refused VPN; the recovered set travels on the
			// partialApplyError for ApplyGeneration to promote.
			return loadedNames, loadedHashes, nil, subsetValid, &partialApplyError{
				err:                 err,
				names:               loadedNames,
				hashes:              loadedHashes,
				appliedPeers:        appliedPeers,
				validMultiAddrPeers: subsetValid,
				candidateSubset:     candidateSubset,
			}
		}
		var parseErr *parseFailureReloadError
		if errors.As(err, &parseErr) {
			slog.Warn("swanctl reload hit config parse failure; restoring and reloading prior config (#19436)", "err", err)
			if rbErr := m.rollbackReloadAfterParseFailure19436(prior, havePrior); rbErr != nil {
				return nil, nil, nil, nil, errors.Join(err, rbErr)
			}
			return nil, nil, nil, nil, err
		}
		// A complete prior-set match is the only failure outcome that restores
		// the prior bytes. An exact candidate match proves charon loaded this
		// file; an unreachable probe keeps the candidate for charon's restart;
		// a live mismatch keeps it without promoting candidate fingerprints.
		outcome := m.probeReload17882(prior, havePrior, []byte(cfg), markerGeneration)
		if outcome == probePriorProven17882 || outcome == probeNoPriorLoaded17882 {
			slog.Warn("swanctl reload failed; restoring the prior config after loaded-state proof", "err", err)
			if restoreErr := m.restoreConfigAfterFailedReload(prior, havePrior); restoreErr != nil {
				return nil, nil, nil, nil, errors.Join(err, restoreErr)
			}
			return nil, nil, nil, nil, err
		}
		slog.Warn("swanctl reload failed; prior generation not proven loaded, keeping candidate config", "err", err)
		if outcome == probeLiveIndeterminate17882 {
			return rendered, hashes, nil, nil, &indeterminateReloadError{err: err, names: rendered, hashes: hashes}
		}
		return rendered, hashes, nil, validMultiAddr, &committedCandidateError{
			err:                 err,
			names:               rendered,
			hashes:              hashes,
			appliedPeers:        peerOverrides,
			validMultiAddrPeers: validMultiAddr,
			candidateProven:     outcome == probeCandidateProven17882,
		}
	}

	return rendered, hashes, passiveConns, validMultiAddr, nil
}

// committedCandidateError is returned by applyConfig (and clearConfig) after a
// total reload failure when charon is unreachable or the candidate/empty set
// is proven loaded. The candidate (or removed clear file) stays on disk, so
// ApplyGeneration promotes that committed set and attempts stale-SA teardown.
// Only candidateProven permits deferred re-initiation; an unreachable charon
// loads the staged candidate later. Loaded stays unfired and the reload error
// still propagates.
// names/hashes describe an apply render and are nil for clear.
type committedCandidateError struct {
	err                 error
	names               map[string]bool
	hashes              map[string]string
	appliedPeers        map[string]string
	validMultiAddrPeers map[string][]string
	clear               bool
	candidateProven     bool
}

func (e *committedCandidateError) Error() string { return e.err.Error() }
func (e *committedCandidateError) Unwrap() error { return e.err }

// indeterminateReloadError is a live-but-unproven total reload failure. The
// candidate remains on disk, but the previous loaded fingerprints stay
// authoritative until a later successful reload proves convergence.
type indeterminateReloadError struct {
	err    error
	names  map[string]bool
	hashes map[string]string
	clear  bool
}

func (e *indeterminateReloadError) Error() string { return e.err.Error() }
func (e *indeterminateReloadError) Unwrap() error { return e.err }

type probeOutcome17882 uint8

const (
	probePriorProven17882 probeOutcome17882 = iota
	probeCandidateProven17882
	probeNoPriorLoaded17882
	probeLiveIndeterminate17882
	probeUnreachable17882
)

// probeReload17882 distinguishes prior-proven, candidate-proven,
// no-prior-loaded, live-indeterminate, and unreachable outcomes. The
// generation pool is only identity: prior/candidate proof also requires an
// exact LoadedConns.Equal match on connection names, children, and endpoints.
func (m *Manager) probeReload17882(prior []byte, havePrior bool, candidate []byte, candidateGeneration string) probeOutcome17882 {
	priorGeneration, hasPriorMarker := generationFromConfigText17882(prior, havePrior)
	priorExpected, priorComparable := loadedConnsFromConfigText17882(string(prior))
	candidateClear := len(candidate) == 0
	candidateExpected, candidateComparable := LoadedConns(nil), candidateClear
	if !candidateClear {
		candidateExpected, candidateComparable = loadedConnsFromConfigText17882(string(candidate))
	}
	sawLive := false
	for attempt := range charonProbeAttempts {
		if attempt > 0 {
			time.Sleep(charonProbeInterval)
		}
		loadedGeneration, markerErr := m.LoadedGeneration()
		markerAvailable := markerErr == nil
		markerAnswered := markerAvailable || errors.Is(markerErr, ErrNoGenerationMarker) ||
			errors.Is(markerErr, ErrAmbiguousGenerationMarker) ||
			(markerErr != nil && !strings.HasPrefix(markerErr.Error(), "swanctl --list-pools --raw:"))
		if markerAnswered {
			sawLive = true
		}
		out, _, err := m.scSplit("--list-conns", "--raw")
		if err != nil {
			continue
		}
		loaded, err := parseListConnsRaw(string(out))
		if err != nil {
			sawLive = true
			continue
		}
		sawLive = true
		markerIsPrior := markerAvailable && hasPriorMarker && loadedGeneration == priorGeneration
		markerIsCandidate := markerAvailable && candidateGeneration != "" && loadedGeneration == candidateGeneration
		priorMatches := havePrior && priorComparable && len(priorExpected) != 0 &&
			len(loaded) != 0 && loaded.Equal(priorExpected)
		candidateMatches := !candidateClear && candidateComparable && loaded.Equal(candidateExpected)

		// When both renders have the same config-store digest, loaded endpoint
		// equality disambiguates a DHCP rebind's prior and candidate local_addrs.
		// For a same-digest multi-address remote_addrs rotation (#19368),
		// multiset LoadedConns.Equal matches both prior and candidate, so
		// ordered RemoteAddrs equality disambiguates them instead of falsely
		// classifying a loaded rotation as prior-proven.
		rotationDiffers := priorMatches && candidateMatches && !remoteAddrsOrderEqual(priorExpected, candidateExpected)
		if rotationDiffers {
			orderedPrior := remoteAddrsOrderEqual(loaded, priorExpected)
			orderedCandidate := remoteAddrsOrderEqual(loaded, candidateExpected)
			if markerIsPrior && orderedPrior && !orderedCandidate {
				return probePriorProven17882
			}
			if markerIsCandidate && orderedCandidate && !orderedPrior {
				return probeCandidateProven17882
			}
			if havePrior && !hasPriorMarker && orderedPrior && !orderedCandidate {
				return probePriorProven17882
			}
			// Ambiguous ordered state: retry and fall through to indeterminate.
			continue
		}
		if markerIsPrior && priorMatches {
			return probePriorProven17882
		}
		if markerIsCandidate && candidateMatches {
			return probeCandidateProven17882
		}
		if candidateClear && len(loaded) == 0 {
			return probeCandidateProven17882
		}
		// A pre-marker prior has no pool identity, so exact rendered
		// connection equality is the only available proof.
		if havePrior && !hasPriorMarker && priorMatches {
			return probePriorProven17882
		}
		if !havePrior && len(loaded) == 0 && errors.Is(markerErr, ErrNoGenerationMarker) {
			return probeNoPriorLoaded17882
		}
		// A valid answer that matches neither complete render is live but
		// ambiguous; retry in case charon is still finishing its startup load.
	}
	if sawLive {
		return probeLiveIndeterminate17882
	}
	return probeUnreachable17882
}

// loadedConnsFromConfigText17882 projects the connection fields xpf renders
// that charon exposes in ListLoadedConns: connection/child names and endpoint
// lists. It deliberately ignores other swanctl settings and secrets.
func loadedConnsFromConfigText17882(text string) (LoadedConns, bool) {
	conns := make(LoadedConns)
	inConnections := false
	current := ""
	inChildren := false
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if trim == "" || (indent == 0 && strings.HasPrefix(trim, "#")) {
			continue
		}
		if !inConnections {
			if indent == 0 && trim == "connections {" {
				inConnections = true
			}
			continue
		}
		switch {
		case indent == 0 && trim == "}":
			return conns, current == ""
		case indent == 2 && strings.HasSuffix(trim, "{"):
			if current != "" {
				return nil, false
			}
			name := strings.TrimSpace(strings.TrimSuffix(trim, "{"))
			if name == "" || conns[name] != nil {
				return nil, false
			}
			current = name
			conns[name] = &LoadedConn{
				LocalAddrs:  []string{"%any"},
				RemoteAddrs: []string{"%any"},
			}
		case indent == 2 && trim == "}":
			if current == "" {
				return nil, false
			}
			current = ""
			inChildren = false
		case current != "" && indent == 4 && trim == "children {":
			if inChildren {
				return nil, false
			}
			inChildren = true
		case current != "" && indent == 4 && trim == "}" && inChildren:
			inChildren = false
		case current != "" && indent == 4 && strings.Contains(trim, "="):
			key, value, _ := strings.Cut(trim, "=")
			value = strings.TrimSpace(value)
			switch strings.TrimSpace(key) {
			case "local_addrs":
				conns[current].LocalAddrs = swanctlAddrList(value)
			case "remote_addrs":
				conns[current].RemoteAddrs = swanctlAddrList(value)
			}
		case current != "" && inChildren && indent == 6 && strings.HasSuffix(trim, "{"):
			child := strings.TrimSpace(strings.TrimSuffix(trim, "{"))
			if child == "" {
				return nil, false
			}
			conns[current].Children = append(conns[current].Children, child)
		}
	}
	return nil, false
}

// generationFromConfigText17882 returns the unique digest or legacy
// UnknownGeneration marker from the prior rendered file.
func generationFromConfigText17882(prior []byte, havePrior bool) (string, bool) {
	if !havePrior {
		return "", false
	}
	var generation string
	for _, field := range strings.Fields(string(prior)) {
		raw, ok := strings.CutPrefix(field, generationMarkerPrefix)
		if !ok {
			continue
		}
		if generation != "" || (raw != UnknownGeneration && !generationDigest.MatchString(raw)) {
			return "", false
		}
		generation = raw
	}
	return generation, generation != ""
}

// partialApplyError is returned by applyConfig (and clearConfig) when a
// partial load was recovered to a consistent state. ApplyGeneration
// promotes names/hashes and still returns the underlying partial error.
// For clearConfig, names is the recovered set charon runs: {} when the
// clear unloaded everything, the prior set when it was rolled back
// (#15128). names and hashes are never nil: every constructor supplies
// the recovered set ({} or priorSet14589's non-nil maps), so
// settleAfterReload promotes pae.names directly with no nil arm
// (#17048).
type partialApplyError struct {
	err                 error
	names               map[string]bool
	hashes              map[string]string
	appliedPeers        map[string]string
	validMultiAddrPeers map[string][]string
	candidateSubset     bool
	clear               bool
}

func (e *partialApplyError) Error() string { return e.err.Error() }
func (e *partialApplyError) Unwrap() error { return e.err }

// recoverPartialLoad14589 reconciles disk + charon after a partial
// --load-all (#14589). It asks charon what it actually loaded. If that
// set can be filed (subset of candidate or of prior), it writes that
// set's file and re-loads it (rollback re-load for a prior set, subset
// file for a candidate subset). If charon cannot be asked or the
// verification reload does not converge, it falls back to a true
// rollback: restore the prior file and re-load it. The returned set
// always describes what charon runs and what is on disk on success.
func (m *Manager) recoverPartialLoad14589(ipsecCfg *config.IPsecConfig, generation string, rendered map[string]bool, hashes map[string]string, prior []byte, havePrior bool, perr *partialReloadError, passiveVPNs map[string]bool, peerOverrides map[string]string) (map[string]bool, map[string]string, bool, error) {
	slog.Warn("swanctl partial load; reconciling disk with charon", "err", perr)
	loaded, lerr := m.ListLoadedConns()
	if lerr != nil {
		// Cannot discover the subset: true rollback.
		if rbErr := m.rollbackReload14589(prior, havePrior); rbErr != nil {
			return nil, nil, false, errors.Join(perr, rbErr)
		}
		names, hs := m.priorSet14589(prior, havePrior)
		return names, hs, false, nil
	}
	loadedSet := make(map[string]bool, len(loaded))
	for n := range loaded {
		loadedSet[n] = true
	}
	// Candidate subset (includes empty set when nothing loaded but
	// other loaders failed, and the full set when the summary lied /
	// raced to full). A full NAME-set match is NOT proof the candidate
	// loaded (#15141): when charon refuses a CHANGED EXISTING
	// connection (e.g. its new certificate fails), the connection
	// stays loaded under its OLD content, so ListLoadedConns still
	// reports its name and the name set equals the rendered set
	// while the content is the prior generation's. The old full-set
	// shortcut returned the refused candidate's hashes, so
	// prevConnHashes adopted a rotation charon never loaded and the
	// stale SA was never torn down (#10878 lost). Never shortcut on
	// names: the subset path re-files exactly what charon reports
	// and re-loads it. If charon really did load the full candidate,
	// the re-filed file is the candidate itself, so the verification
	// reload is a content no-op; the confirm step below then
	// compares loaded CONTENT before/after that reload (see
	// loadedContentStale15141) and only a content change — proof
	// charon had been running prior content for a same-name
	// connection — diverts to the true rollback.
	if isSubset14589(loadedSet, rendered) {
		text, _, ferr := m.renderSubsetFileWithPeers(ipsecCfg, generation, loadedSet, passiveVPNs, peerOverrides)
		if ferr != nil {
			if rbErr := m.rollbackReload14589(prior, havePrior); rbErr != nil {
				return nil, nil, false, errors.Join(perr, rbErr)
			}
			names, phs := m.priorSet14589(prior, havePrior)
			return names, phs, false, nil
		}
		if werr := fsatomic.WriteFileAtomic(m.configPath, []byte(text), 0600); werr != nil {
			return nil, nil, false, errors.Join(perr, fmt.Errorf("write reconciled config after partial load: %w", werr))
		}
		if _, rerr := m.reloadResultWithExpectation19436(len(loadedSet) > 0, true); rerr != nil {
			// Verification reload failed (possibly another partial):
			// fall back to a true rollback rather than leaving the
			// subset file unverified.
			if rbErr := m.rollbackReload14589(prior, havePrior); rbErr != nil {
				return nil, nil, false, errors.Join(perr, rerr, rbErr)
			}
			names, phs := m.priorSet14589(prior, havePrior)
			return names, phs, false, nil
		}
		// Confirm charon still reports the same set.
		if confirm, cerr := m.ListLoadedConns(); cerr == nil {
			cs := make(map[string]bool, len(confirm))
			for n := range confirm {
				cs[n] = true
			}
			if !sameBoolSet14589(cs, loadedSet) {
				if rbErr := m.rollbackReload14589(prior, havePrior); rbErr != nil {
					return nil, nil, false, errors.Join(perr, rbErr)
				}
				names, phs := m.priorSet14589(prior, havePrior)
				return names, phs, false, nil
			}
			// #15141: the NAME set agrees, but on a full-set
			// match name agreement is not content agreement.
			// If re-loading the candidate changed any loaded
			// connection's content, charon had been running
			// the prior generation's content for it (a refused
			// changed-existing connection): roll back to the
			// prior file so disk, charon, and the promoted
			// prior hashes agree, and the stale SA stays in
			// the diff for a later loadable generation.
			if len(loadedSet) == len(rendered) && loadedContentStale15141(loaded, confirm) {
				if rbErr := m.rollbackReload14589(prior, havePrior); rbErr != nil {
					return nil, nil, false, errors.Join(perr, rbErr)
				}
				names, phs := m.priorSet14589(prior, havePrior)
				return names, phs, false, nil
			}
		}
		subHashes := make(map[string]string, len(loadedSet))
		for n := range loadedSet {
			subHashes[n] = hashes[n]
		}
		return loadedSet, subHashes, true, nil
	}
	// Loaded set is not a candidate subset: it may be exactly the prior
	// set (secret/pool-only partial, connections untouched).
	priorNames, priorHashes := m.priorSet14589(prior, havePrior)
	if sameBoolSet14589(loadedSet, priorNames) {
		if rbErr := m.rollbackReload14589(prior, havePrior); rbErr != nil {
			return nil, nil, false, errors.Join(perr, rbErr)
		}
		return priorNames, priorHashes, false, nil
	}
	// Hybrid/unknown set charon runs that neither file describes.
	// Safest consistent state reachable is a true rollback.
	if rbErr := m.rollbackReload14589(prior, havePrior); rbErr != nil {
		return nil, nil, false, errors.Join(perr, rbErr)
	}
	return priorNames, priorHashes, false, nil
}

// loadedContentStale15141 reports whether the connection content
// charon reported BEFORE recovery (before) differs from what it
// reports AFTER the candidate subset file was written and re-loaded
// (after), for any name present in both (#15141). Before a
// refused-existing partial, charon runs the prior generation's
// content for the refused name; re-filing and re-loading the
// candidate replaces it with the candidate's content, so the two
// fingerprints differ. When the partial summary merely lied (charon
// had already loaded the full candidate), the re-load is a content
// no-op and the fingerprints agree. A name whose content is empty
// on either side (a listing that never went through the parser)
// cannot prove staleness and does not count.
func loadedContentStale15141(before, after LoadedConns) bool {
	for name, b := range before {
		if b == nil || b.Content == "" {
			continue
		}
		a, ok := after[name]
		if !ok || a == nil || a.Content == "" {
			continue
		}
		if a.Content != b.Content {
			return true
		}
	}
	return false
}

// rollbackReload14589 restores the prior file (or removes it) and
// re-loads it, so charon converges to the prior generation. A failed
// re-load is joined by the caller; disk still names the prior set,
// which is the best available consistent target and what the next
// charon restart will load.
func (m *Manager) rollbackReload14589(prior []byte, havePrior bool) error {
	if err := m.restoreConfigAfterFailedReload(prior, havePrior); err != nil {
		return err
	}
	expectConns, expectPool := priorReloadExpectations19436(prior, havePrior)
	if _, err := m.reloadResultWithExpectation19436(expectConns, expectPool); err != nil {
		return fmt.Errorf("rollback reload after partial load: %w", err)
	}
	return nil
}

// priorSet14589 derives the connection names/hashes the prior file
// describes. Names are parsed from the file; hashes are recomputed by
// matching against the current Manager state when the name was
// previously loaded (the common case) — otherwise the hash is left
// absent so promoteConnNames adopts the baseline without forcing a
// teardown (the #10878 legacy-adoption rule). Rendering the prior
// config is impossible (only its bytes survive), so an absent hash is
// the honest value.
func (m *Manager) priorSet14589(prior []byte, havePrior bool) (map[string]bool, map[string]string) {
	names := map[string]bool{}
	hashes := map[string]string{}
	if !havePrior {
		return names, hashes
	}
	for _, n := range connNamesInConfigText14589(string(prior)) {
		names[n] = true
		if h, ok := m.prevHashFor14589(n); ok {
			hashes[n] = h
		}
	}
	return names, hashes
}

func (m *Manager) prevHashFor14589(name string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// #15261: seed the persisted fingerprints before reading them.
	// Recovery (priorSet14589) runs before the first promoteConnNames
	// on a restarted Manager, so without this the in-memory map is
	// still empty and every prior hash comes back absent: promotion
	// then tears down every unchanged prior tunnel against the empty
	// hash and persists empty fingerprints, so a later rotation is
	// adopted silently under the #10878 legacy-adoption rule. Seeding
	// is once-only (stateSeeded); on a warm Manager this is a no-op.
	m.seedFromStateLocked()
	if m.prevConnHashes == nil {
		return "", false
	}
	h, ok := m.prevConnHashes[name]
	return h, ok
}

// renderSubsetFile14589 re-renders only the loaded subset. PSKs of
// refused connections are dropped with their VPN entry, so a restart
// cannot resurrect their secret.
func (m *Manager) renderSubsetFile14589(ipsecCfg *config.IPsecConfig, generation string, keep map[string]bool, passiveVPNs map[string]bool) (string, map[string]string, error) {
	return m.renderSubsetFileWithPeers(ipsecCfg, generation, keep, passiveVPNs, nil)
}

func (m *Manager) renderSubsetFileWithPeers(ipsecCfg *config.IPsecConfig, generation string, keep map[string]bool, passiveVPNs map[string]bool, peerOverrides map[string]string) (string, map[string]string, error) {
	connectionKeys := gatewayKeysFor(ipsecCfg)
	sub := filterIPsecCfg14589(ipsecCfg, keep, connectionKeys)
	text, rendered, _, _, _, _, err := m.renderConfigDetailed(sub, true, connectionKeys, passiveVPNs, peerOverrides)
	if err != nil {
		return "", nil, err
	}
	if !sameBoolSet14589(rendered, keep) {
		// A kept name fell out of the subset render (should not happen
		// for a set charon just loaded); treat as unrecoverable here.
		return "", nil, fmt.Errorf("subset render %v does not match loaded set %v", rendered, keep)
	}
	hs, err := renderedConnectionHashes(text, rendered)
	if err != nil {
		return "", nil, err
	}
	text += "\n" + renderGenerationMarker(generationMarkerToken(generation, text))
	return text, hs, nil
}

func filterIPsecCfg14589(src *config.IPsecConfig, keep map[string]bool, connectionKeys map[string]string) *config.IPsecConfig {
	if src == nil {
		return &config.IPsecConfig{VPNs: map[string]*config.IPsecVPN{}}
	}
	out := *src
	vpns := make(map[string]*config.IPsecVPN, len(keep))
	for name, vpn := range src.VPNs {
		// keep contains names from the candidate render; select each VPN
		// only by its assigned connection so a retained gateway name cannot
		// accidentally re-admit a refused VPN with the same raw name.
		if keep[connectionKeys[name]] {
			vpns[name] = vpn
		}
	}
	out.VPNs = vpns
	return &out
}

func isSubset14589(set, super map[string]bool) bool {
	for n := range set {
		if !super[n] {
			return false
		}
	}
	return true
}

func sameBoolSet14589(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for n := range a {
		if !b[n] {
			return false
		}
	}
	return true
}

// connNamesInConfigText14589 lists top-level connection names in a
// rendered swanctl file's connections{} section.
func connNamesInConfigText14589(text string) []string {
	var out []string
	inConns := false
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if trim == "connections {" {
			inConns = true
			continue
		}
		if !inConns {
			continue
		}
		if trim == "}" && !strings.HasPrefix(line, " ") {
			break
		}
		if strings.HasSuffix(trim, "{") && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") {
			out = append(out, strings.TrimSpace(strings.TrimSuffix(trim, "{")))
		}
		if trim == "}" && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") {
			// connection close; keep scanning
			continue
		}
	}
	return out
}

// clearConfig removes the xpf snippet and reloads strongSwan.
//
// #4898: the reload error is PROPAGATED, not swallowed. The empty-clear branch
// (Apply(nil)/Clear deleting the last VPN) previously did `_ = m.reload()` and
// returned nil, reporting success even when `swanctl --load-all` failed and
// charon kept the old connection loaded — a decommissioned/compromised peer
// would stay authorized and could re-initiate. This now mirrors applyConfig,
// which already propagates reload errors (the #4433 contract).
func (m *Manager) clearConfig(written func()) error {
	// #16852: remove the legacy pre-rename snippet BEFORE the reload
	// below, so deleting the last VPN (or Clear) actually unloads it —
	// charon globs conf.d/*.conf, so leaving bpfrx.conf in place while
	// reloading would keep its connections/secrets authorized even
	// though xpf.conf is gone. A removal failure aborts before any
	// mutation: xpf.conf still holds the prior generation on disk,
	// matching what charon still runs.
	if err := m.removeLegacySwanctlSnippet(); err != nil {
		return err
	}
	// #10712: snapshot the prior file BEFORE removing it, mirroring applyConfig:
	// if the reload fails and charon's marker still proves the prior generation
	// loaded, restore the old file — otherwise charon's own next start or reload
	// could load no xpf config while the old VPN remains active. If the prior
	// generation cannot be proven (#16853, #17882), the removed file stays removed.
	prior, priorErr := os.ReadFile(m.configPath)
	havePrior := true
	if priorErr != nil {
		if !os.IsNotExist(priorErr) {
			return fmt.Errorf("read prior config: %w", priorErr)
		}
		havePrior = false
	}
	if err := os.Remove(m.configPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove config: %w", err)
	}
	// #9511: the file is gone from here until the reload below succeeds or the
	// prior file is restored. Tell the caller before reloading, so it stops
	// trusting its record of the loaded generation (see applyConfig).
	if written != nil {
		written()
	}
	if _, err := m.reloadResult(); err != nil {
		var perr *partialReloadError
		if errors.As(err, &perr) {
			loaded, lerr := m.ListLoadedConns()
			if lerr == nil {
				loadedSet := make(map[string]bool, len(loaded))
				for n := range loaded {
					loadedSet[n] = true
				}
				if len(loadedSet) == 0 {
					return &partialApplyError{err: err, names: map[string]bool{}, hashes: map[string]string{}, validMultiAddrPeers: map[string][]string{}, clear: true}
				}
				if rbErr := m.rollbackReload14589(prior, havePrior); rbErr != nil {
					return errors.Join(err, rbErr)
				}
				names, hs := m.priorSet14589(prior, havePrior)
				return &partialApplyError{err: err, names: names, hashes: hs, clear: true}
			}
			if rbErr := m.rollbackReload14589(prior, havePrior); rbErr != nil {
				return errors.Join(err, rbErr)
			}
			names, hs := m.priorSet14589(prior, havePrior)
			return &partialApplyError{err: err, names: names, hashes: hs, clear: true}
		}
		// Keep the removed file only when a live probe proves the exact prior
		// render; a live mismatch remains indeterminate, while an empty loaded
		// set or unreachable charon commits the clear on disk.
		outcome := m.probeReload17882(prior, havePrior, nil, "")
		if outcome == probePriorProven17882 || outcome == probeNoPriorLoaded17882 {
			if restoreErr := m.restoreConfigAfterFailedReload(prior, havePrior); restoreErr != nil {
				return errors.Join(err, restoreErr)
			}
			return err
		}
		if outcome == probeLiveIndeterminate17882 {
			slog.Warn("swanctl clear reload failed; live loaded set is indeterminate", "err", err)
			return &indeterminateReloadError{err: err, clear: true}
		}
		slog.Warn("swanctl clear reload failed; keeping cleared config", "err", err)
		return &committedCandidateError{err: err, clear: true, candidateProven: outcome == probeCandidateProven17882}
	}
	return nil
}

// restoreConfigAfterFailedReload returns the swanctl snippet to its pre-apply
// state (#10712): the prior bytes when a file existed, or no file when the
// apply would have created one. It restores the FILE only; callers on the
// #14589 partial path additionally re-load it (rollbackReload14589), because
// after a partial load charon no longer runs the prior generation and a
// file-only restore would resurrect it on the next restart. reload() reads
// the live path, so the divergence window between the write and the restore
// cannot be closed further here — but it is synchronous and short.
func (m *Manager) restoreConfigAfterFailedReload(prior []byte, havePrior bool) error {
	if !havePrior {
		if err := os.Remove(m.configPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove unloaded config after failed reload: %w", err)
		}
		slog.Info("swanctl reload failed; removed unloaded config", "path", m.configPath)
		return nil
	}
	if err := fsatomic.WriteFileAtomic(m.configPath, prior, 0600); err != nil {
		return fmt.Errorf("restore prior config after failed reload: %w", err)
	}
	slog.Info("swanctl reload failed; restored prior config", "path", m.configPath)
	return nil
}

// partialLoadSummary is the parsed "loaded N of M ..., F failed to load"
// verdict swanctl --load-all prints for one loader (connections, pools,
// authorities). loaded < total (equivalently failed > 0) means charon
// accepted only part of the candidate (#14589).
type partialLoadSummary struct {
	loaded, total, failed int
	kind                  string
}

var partialLoadRe14589 = regexp.MustCompile(`loaded (\d+) of (\d+) (connections|pools|authorities), (\d+) failed to load`)

// parsePartialLoad14589 returns the first partial summary in output.
func parsePartialLoad14589(output string) (partialLoadSummary, bool) {
	m := partialLoadRe14589.FindStringSubmatch(output)
	if m == nil {
		return partialLoadSummary{}, false
	}
	loaded, _ := strconv.Atoi(m[1])
	total, _ := strconv.Atoi(m[2])
	failed, _ := strconv.Atoi(m[4])
	if failed == 0 && loaded >= total {
		return partialLoadSummary{}, false
	}
	return partialLoadSummary{loaded: loaded, total: total, failed: failed, kind: m[3]}, true
}

// partialReloadError reports a partial --load-all: charon loaded a
// subset of the candidate. The subset is not named by the summary;
// callers discover it via ListLoadedConns (#14589).
type partialReloadError struct {
	summary partialLoadSummary
	output  string
	err     error
}

func (e *partialReloadError) Error() string {
	if e.err != nil {
		return fmt.Sprintf("swanctl --load-all: partial load (%s): %v: %s", e.summary.kind, e.err, e.output)
	}
	return fmt.Sprintf("swanctl --load-all: partial load (%s): %s", e.summary.kind, e.output)
}

func (e *partialReloadError) Unwrap() error { return e.err }

// reload runs swanctl --load-all. A nil return means the candidate is
// what charon runs. A *partialReloadError means charon loaded only a
// subset (see #14589); a *parseFailureReloadError means swanctl hit a
// whole-file config parse/open failure or unloaded expected content
// despite exiting 0 (#19436); any other error means charon kept the prior
// config (vici/exec/total failure). swanctl may exit 0 on a partial or
// whole-file parse error, so the output text, not just the exit code, is
// the verdict (docs/ipsec-swanctl-load-proof.md).
func (m *Manager) reload() error {
	_, err := m.reloadResult()
	return err
}

func (m *Manager) reloadResult() (partialLoadSummary, error) {
	return m.reloadResultWithExpectation19436(false, false)
}

// pendingConnDiff computes removals and content changes without advancing the
// remembered loaded generation. It is used when charon answered a reload probe
// but its loaded set matches neither the prior nor candidate render. On this
// path names is the candidate render, so candidate-only connections are in
// removed but not changed: they are staged-only names neither loaded
// baseline knows (see connDiffLocked).
func (m *Manager) pendingConnDiff(newNames map[string]bool, newHashes map[string]string) (removed, changed []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seedFromStateLocked()
	return m.connDiffLocked(newNames, newHashes)
}

// rememberDeferredReinitiation records connections whose SAs an
// indeterminate or not-yet-proven reload path may destroy, and cannot
// safely be re-initiated yet. It MUST run (and persist) before any
// terminateRemovedConns call that could destroy their SAs: a crash between
// termination and persistence must leave the deferred-start debt on disk
// for the next Manager to discharge.
func (m *Manager) rememberDeferredReinitiation(changed []string) {
	if len(changed) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range changed {
		if m.pendingReinitiate == nil {
			m.pendingReinitiate = make(map[string]bool)
		}
		m.pendingReinitiate[name] = true
	}
	m.persistStateLocked()
}

// rememberPendingCandidateConns records candidate-only connection
// fingerprints staged by an indeterminate apply. A later proven candidate
// load still needs these names in the diff so their live SAs terminate and
// eager tunnels re-initiate; without them the staged candidate additions are
// invisible because the prior baseline never knew them.
func (m *Manager) rememberPendingCandidateConns(names []string, hashes map[string]string) {
	if len(names) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range names {
		hash, ok := hashes[name]
		if !ok {
			continue
		}
		if m.pendingCandidateHashes == nil {
			m.pendingCandidateHashes = make(map[string]string)
		}
		m.pendingCandidateHashes[name] = hash
	}
	m.persistStateLocked()
}

func (m *Manager) pendingReinitiationNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return sortedConnNames(m.pendingReinitiate)
}

// clearDeferredReinitiation drops deferred-start debt for connections whose
// teardown just failed: their stale SA may still forward, so they must not
// be re-initiated under any candidate until teardown succeeds.
func (m *Manager) clearDeferredReinitiation(failed []string) {
	if len(failed) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range failed {
		delete(m.pendingReinitiate, name)
	}
	if len(m.pendingReinitiate) == 0 {
		m.pendingReinitiate = nil
	}
	m.persistStateLocked()
}

func excludingConnNames(names, excluded []string) []string {
	if len(names) == 0 || len(excluded) == 0 {
		return names
	}
	excludedSet := make(map[string]bool, len(excluded))
	for _, name := range excluded {
		excludedSet[name] = true
	}
	filtered := make([]string, 0, len(names))
	for _, name := range names {
		if !excludedSet[name] {
			filtered = append(filtered, name)
		}
	}
	return filtered
}

// candidateOnlyConnNames returns candidate-render names not present in the
// known-baseline diff slices.
func candidateOnlyConnNames(candidateNames, baselineKnown []string) []string {
	baseline := make(map[string]bool, len(baselineKnown))
	for _, name := range baselineKnown {
		baseline[name] = true
	}
	var out []string
	for _, name := range candidateNames {
		if !baseline[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (m *Manager) prevConnNamesSnapshot() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return sortedConnNames(m.prevConnNames)
}

// filterDeferredReinitiation keeps deferred-start debt only for the named
// connections. Used on the non-clear indeterminate arm after teardown to
// drop seeds recorded for candidate-only additions that had no live SA
// (and therefore nothing to restore), while the persisted in-flight
// obligation still covered a crash during termination. Never called for
// a clear: its changed set is always empty, so filtering would wipe
// pre-existing deferred debt parent Clear preserved.
func (m *Manager) filterDeferredReinitiation(keepNames []string) {
	keep := make(map[string]bool, len(keepNames))
	for _, name := range keepNames {
		keep[name] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for name := range m.pendingReinitiate {
		if !keep[name] {
			delete(m.pendingReinitiate, name)
		}
	}
	if len(m.pendingReinitiate) == 0 {
		m.pendingReinitiate = nil
	}
	m.persistStateLocked()
}

// resolvePendingReinitiation settles deferred starts only after a proven
// candidate load. A teardown failure retains its deferred start for the next
// apply. A staged candidate fingerprint whose name remains in the proven
// candidate set is RETAINED: it is the only fingerprint record for a
// connection the prior baseline never loaded, so dropping it would make a
// later rotation of that now-loaded connection invisible. It is dropped
// only when the name leaves the proven set.
func (m *Manager) resolvePendingReinitiation(targetNames map[string]bool, failed []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pendingReinitiate) == 0 && len(m.pendingCandidateHashes) == 0 {
		return
	}
	failedSet := make(map[string]bool, len(failed))
	for _, name := range failed {
		failedSet[name] = true
	}
	for name := range m.pendingReinitiate {
		if !targetNames[name] || !failedSet[name] {
			delete(m.pendingReinitiate, name)
		}
	}
	for name := range m.pendingCandidateHashes {
		if !targetNames[name] {
			delete(m.pendingCandidateHashes, name)
		}
	}
	if len(m.pendingReinitiate) == 0 {
		m.pendingReinitiate = nil
	}
	if len(m.pendingCandidateHashes) == 0 {
		m.pendingCandidateHashes = nil
	}
	m.persistStateLocked()
}

func (m *Manager) connDiffLocked(newNames map[string]bool, newHashes map[string]string) (removed, changed []string) {
	seen := make(map[string]bool, len(m.prevConnNames)+len(m.pendingTerminate)+len(m.pendingChanged)+len(m.pendingCandidateHashes))
	for name := range m.prevConnNames {
		if !newNames[name] {
			removed = append(removed, name)
			seen[name] = true
			continue
		}
		// Old state files have no content hashes. Adopt the current baseline
		// without forcing every existing tunnel down during the first upgrade
		// apply; later content changes are fully tracked.
		if oldHash, known := m.prevConnHashes[name]; known && oldHash != newHashes[name] {
			removed = append(removed, name)
			changed = append(changed, name)
			seen[name] = true
		}
	}
	for name := range m.pendingTerminate {
		if !newNames[name] && !seen[name] {
			removed = append(removed, name)
			seen[name] = true
		}
	}
	for name := range m.pendingChanged {
		if !seen[name] {
			removed = append(removed, name)
			if newNames[name] {
				changed = append(changed, name)
			}
			seen[name] = true
		}
	}
	// #17882: candidate-only connections staged by an indeterminate apply
	// (pendingCandidateHashes) have no prior fingerprint. A later apply must
	// still see them when they change or depart: removal drops them from the
	// candidate render, so they surface here as removals; rotation compares
	// the staged candidate fingerprint against the new render and surfaces
	// them as changes. An UNCHANGED staged name still present in the
	// candidate must surface as NEITHER — otherwise every later apply would
	// terminate its (possibly re-established) SA again (perpetual flap).
	for name, stagedHash := range m.pendingCandidateHashes {
		if seen[name] {
			continue
		}
		seen[name] = true
		if !newNames[name] {
			removed = append(removed, name)
			continue
		}
		if newHashes[name] != stagedHash {
			removed = append(removed, name)
			changed = append(changed, name)
		}
	}
	sort.Strings(removed)
	sort.Strings(changed)
	return removed, changed
}

// promoteConnNames records newNames — the set of connections actually
// rendered and loaded — and their effective-content hashes. Promotion is
// reserved for reload success or a recovered partial/candidate-proven load.
// At promotion the staged candidate fingerprints are REFRESHED to the
// proven render (and dropped for names no longer present): after this the
// proven set is the baseline, so an identical later apply diffs clean.
func (m *Manager) promoteConnNames(newNames map[string]bool, newHashes map[string]string, newPassive map[string]bool, newGen string, appliedPeers map[string]string, validMultiAddrPeers map[string][]string) (removed, changed []string, promotedPeers map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seedFromStateLocked() // #9687
	removed, changed = m.connDiffLocked(newNames, newHashes)
	// #19272: on a pure HA passive -> active promotion under the SAME valid
	// configstore generation digest (and with no pending teardown debt),
	// `swanctl --load-all` has already installed the active traps and started
	// any `immediately` children. Suppressing teardown/reinitiate for that
	// connection avoids killing the brand-new SA charon just initiated or
	// stalling 5s on `--initiate --timeout 5`. Active -> passive demotions and
	// security-config changes (new digest) still run full teardown.
	if generationDigest.MatchString(newGen) && newGen == m.prevConnGen && len(m.prevConnPassive) > 0 {
		skipActivate := make(map[string]bool)
		for name := range m.prevConnPassive {
			if m.prevConnPassive[name] && !newPassive[name] && newNames[name] &&
				!m.pendingTerminate[name] && !m.pendingChanged[name] {
				skipActivate[name] = true
			}
		}
		if len(skipActivate) > 0 {
			removed = filterOutConnNames(removed, skipActivate)
			changed = filterOutConnNames(changed, skipActivate)
		}
	}
	m.prevConnNames = newNames
	m.prevConnHashes = newHashes
	promotedPeers = m.applyPromotedRemotePeersLocked(newNames, appliedPeers, validMultiAddrPeers)
	if len(newPassive) > 0 {
		m.prevConnPassive = make(map[string]bool, len(newPassive))
		for k, v := range newPassive {
			if v {
				m.prevConnPassive[k] = true
			}
		}
	} else {
		m.prevConnPassive = nil
	}
	if generationDigest.MatchString(newGen) {
		m.prevConnGen = newGen
	} else {
		m.prevConnGen = ""
	}
	m.pendingTerminate = nil
	m.pendingChanged = nil
	for name := range m.pendingCandidateHashes {
		if !newNames[name] {
			delete(m.pendingCandidateHashes, name)
		} else if hash, ok := newHashes[name]; ok {
			m.pendingCandidateHashes[name] = hash
		}
	}
	if len(m.pendingCandidateHashes) == 0 {
		m.pendingCandidateHashes = nil
	}
	// #9687: any removal/change is debt from here until recordTerminateDebt settles it.
	for _, name := range removed {
		if m.inflight == nil {
			m.inflight = make(map[string]int, len(removed))
		}
		m.inflight[name]++
	}
	m.persistStateLocked()
	return removed, changed, promotedPeers
}

func filterOutConnNames(names []string, skip map[string]bool) []string {
	if len(names) == 0 || len(skip) == 0 {
		return names
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if !skip[n] {
			out = append(out, n)
		}
	}
	return out
}

// recordTerminateDebt records connections whose teardown failed and returns
// the error Apply/Clear reports. The target names classify failures as
// changed (still loaded in the target) or removed. Only a matching promotion
// settles in-flight teardown accounting.
func (m *Manager) recordTerminateDebt(removed, failed []string) error {
	m.mu.Lock()
	return m.recordTerminateDebtLocked(removed, failed, m.prevConnNames, true)
}

func (m *Manager) recordTerminateDebtForNames(removed, failed []string, targetNames map[string]bool) error {
	m.mu.Lock()
	return m.recordTerminateDebtLocked(removed, failed, targetNames, false)
}

func (m *Manager) recordTerminateDebtLocked(removed, failed []string, targetNames map[string]bool, settleInflight bool) error {
	if settleInflight {
		for _, name := range removed {
			if m.inflight[name] <= 1 {
				delete(m.inflight, name)
			} else {
				m.inflight[name]--
			}
		}
	}
	for _, name := range failed {
		if targetNames[name] {
			if m.pendingChanged == nil {
				m.pendingChanged = make(map[string]bool)
			}
			m.pendingChanged[name] = true
		} else {
			if m.pendingTerminate == nil {
				m.pendingTerminate = make(map[string]bool)
			}
			m.pendingTerminate[name] = true
		}
	}
	m.persistStateLocked()
	m.mu.Unlock()
	if len(failed) == 0 {
		return nil
	}
	sort.Strings(failed)
	return fmt.Errorf("terminate stale IPsec SAs for removed or changed connection(s) "+
		"%s: teardown retried on next commit", strings.Join(failed, ", "))
}

// terminateRemovedConns tears down live IKE/child SAs for connections that
// departed or changed security-effective content. It returns names that had a
// live SA and were successfully terminated, followed by names whose terminate
// FAILED. It queries live SAs so an affected connection with no active SA is a
// clean no-op (#3941).
//
// #6542: a stale connection observed LIVE whose terminate errors is still
// forwarding under old configuration — the exact fail-open this teardown
// exists to close — so it becomes teardown debt the caller retries.
func (m *Manager) terminateRemovedConns(removed []string) (terminated, failed []string) {
	if len(removed) == 0 {
		return nil, nil
	}

	removedSet := make(map[string]bool, len(removed))
	for _, name := range removed {
		removedSet[name] = true
	}

	live, err := m.liveConnNames()
	if err != nil {
		// Could not enumerate live SAs (charon down / vici error). Fall back
		// to an unconditional, idempotent terminate of each affected name so a
		// stale SA is not left forwarding; swanctl no-ops when nothing matches.
		//
		// #6542: a failure here is ambiguous — it may be a genuine teardown
		// failure or merely "no matching SA" for a connection that was never
		// up. It is still carried as debt: the NEXT apply enumerates live SAs
		// and discharges the debt silently if the name is not live, so an
		// ambiguous failure self-clears in one reconcile instead of latching.
		slog.Warn("could not list SAs before terminating stale IPsec "+
			"connections; terminating unconditionally", "err", err)
		for _, name := range removed {
			if !m.terminateIKE(name) {
				failed = append(failed, name)
			}
		}
		return nil, failed
	}

	for name := range live {
		if removedSet[name] {
			if m.terminateIKE(name) {
				terminated = append(terminated, name)
			} else {
				failed = append(failed, name)
			}
		}
	}
	sort.Strings(terminated)
	return terminated, failed
}

// reinitiateChangedConnections brings back changed connections that had a
// live IKE SA before teardown. Removed connections and changed connections
// whose teardown failed are never initiated.
//
// Only a connection whose NEW rendered policy would itself eagerly
// initiate is reinitiated here (#14140). The renderer emits
// start_action = trap|start (with close_action = start and
// keyingtries = 0, #19272) only for establish-tunnels=immediately on a
// non-responder-only gateway, and trap (traffic-triggered, not eager)
// for on-traffic and for the absent Junos default (#14592). A
// responder-only gateway (remote_addrs = %any, gw.ResponderOnly) has
// no fixed peer to dial — swanctl --initiate against it fails or is
// meaningless — and an on-traffic / responder-only-mode / unset-mode
// VPN deliberately does not eagerly establish. Eagerly initiating
// those after a content change contradicted the rendered policy: it
// turned a config change that touched a live responder/on-traffic SA
// into a spurious Apply failure (the initiate error propagates) and
// attempted an outbound IKE the operator never asked for. Skipping is
// not leaving the tunnel down by accident: the new config is loaded,
// the peer (responder-only) or the first matching packet (trap)
// re-establishes under the new settings, exactly as on a fresh load.
//
// For #15024 gateway-grouped connections, tearing down the gateway IKE SA
// destroys every member VPN's child SAs, so re-initiation walks every
// surviving active eager member VPN on that gateway and deduplicates by
// child name rather than connection name (#19273).
func (m *Manager) reinitiateChangedConnections(ipsecCfg *config.IPsecConfig, targetNames map[string]bool, changed, terminated, deferred, pendingChildren, failed []string, passiveVPNs map[string]bool) reinitiateResult19884 {
	if ipsecCfg == nil || (len(changed) == 0 && len(deferred) == 0 && len(pendingChildren) == 0) {
		return reinitiateResult19884{}
	}
	changedSet := make(map[string]bool, len(changed)+len(deferred))
	for _, name := range changed {
		changedSet[name] = true
	}
	terminatedSet := make(map[string]bool, len(terminated)+len(deferred))
	for _, name := range terminated {
		terminatedSet[name] = true
	}
	failedSet := make(map[string]bool, len(failed))
	for _, name := range failed {
		failedSet[name] = true
	}
	for _, name := range deferred {
		if !failedSet[name] {
			changedSet[name] = true
			terminatedSet[name] = true
		}
	}
	pendingChildSet := make(map[string]bool, len(pendingChildren))
	for _, child := range pendingChildren {
		pendingChildSet[child] = true
	}
	if len(pendingChildSet) == 0 && (len(changedSet) == 0 || len(terminatedSet) == 0) {
		return reinitiateResult19884{}
	}
	// Membership is per-VPN (#15989 fold): a VPN the renderer skipped
	// (e.g. a gateway-less PSK, #10681 invalid bind-interface, or #19271
	// gateway PSK mismatch) must never initiate. A failed membership render
	// falls back to the name-only walk (prior behavior).
	var members map[string]bool
	if _, _, renderedMembers, err := (&Manager{}).renderConfigMembers(ipsecCfg); err == nil {
		members = renderedMembers
	}
	connectionKeys := gatewayKeysFor(ipsecCfg)
	var errs []error
	var succeeded []string
	var failedChildren []string
	eligible := make(map[string]bool)
	// #19273: terminateRemovedConns force-terminates a changed #15024
	// gateway-grouped connection whole (`--terminate --ike <gateway> --force`),
	// destroying every member VPN's child SAs. Deduplicate per child name
	// rather than per gateway connection so EVERY surviving active eager
	// member VPN's children on that gateway are re-initiated once each,
	// while passive/standby, non-eager, and render-skipped siblings are
	// never initiated and one child's error never drops remaining siblings.
	doneChild := make(map[string]bool)
	for _, name := range sortedVPNNames(ipsecCfg.VPNs) {
		if members != nil && !members[name] {
			continue
		}
		vpn := ipsecCfg.VPNs[name]
		connName := connectionKeys[name]
		if targetNames != nil && !targetNames[connName] {
			continue
		}
		if passiveVPNs[name] || !vpnEagerlyInitiates(ipsecCfg, vpn) {
			continue
		}
		connTriggered := changedSet[connName] && terminatedSet[connName]
		for _, child := range effectiveTrafficSelectors(name, vpn) {
			eligible[child.Name] = true
			childRetry := pendingChildSet[child.Name] && !failedSet[connName]
			if !connTriggered && !childRetry {
				continue
			}
			if doneChild[child.Name] {
				continue
			}
			doneChild[child.Name] = true
			if err := m.InitiateConnection(child.Name); err != nil {
				failedChildren = append(failedChildren, child.Name)
				errs = append(errs, fmt.Errorf("reinitiate changed IPsec connection %s child %s: %w",
					connName, child.Name, err))
			} else {
				succeeded = append(succeeded, child.Name)
			}
		}
	}
	return reinitiateResult19884{
		succeeded: sortedUniqueNames19884(succeeded),
		failed:    sortedUniqueNames19884(failedChildren),
		eligible:  eligible,
		err:       errors.Join(errs...),
	}
}

// vpnEagerlyInitiates reports whether the rendered child policy for vpn
// eagerly initiates: exactly the start_action = trap|start arm of the
// render in policy.go (#19272) — establish-tunnels=immediately on a
// gateway that is not responder-only. It resolves the gateway through the same
// resolveRemoteAddr the renderer uses, so a legacy inline-endpoint VPN
// (gw == nil, usable literal/hostname gateway) counts as initiable, a
// dangling/unrenderable gateway (ok == false — such a VPN is not in the
// loaded set and cannot be a changed+terminated candidate anyway) does
// not, and a defined responder-only gateway does not. Every other mode —
// on-traffic (trap), the absent Junos default (also trap, #14592),
// responder-only mode, and responder-only gateways — waits for the peer
// or for traffic, on reapply just as on first load (#14140).
func vpnEagerlyInitiates(ipsecCfg *config.IPsecConfig, vpn *config.IPsecVPN) bool {
	if vpn == nil || vpn.EstablishTunnels != "immediately" {
		return false
	}
	_, _, gw, ok := resolveRemoteAddr(ipsecCfg, vpn)
	if !ok {
		return false
	}
	return gw == nil || !responderOnlyGateway(gw)
}

// terminateIKE issues `swanctl --terminate --ike <name> --force` for a single
// connection and reports whether it succeeded. The error is logged here and
// converted to a false return so the caller can carry the teardown debt
// (#6542); it is deliberately not wrapped and propagated, because a single
// failure must not abort the teardown of the OTHER affected connections.
//
// --force (#16851 R3-B02-01): this is the fail-closed teardown on the commit
// and Clear paths for a connection that was REMOVED or security-changed, so
// the connection is no longer authorized and no peer acknowledgement is
// needed. A graceful delete waits for the peer's INFORMATIONAL DELETE ack;
// an unresponsive (or revoked, suspected-compromised) peer never sends it,
// so swanctl blocked until the 15 s swanctlTimeout killed it — stalling the
// commit under applySem for 15 s per such connection, returning a teardown-
// debt error, and leaving the SA in charon DELETING with its kernel XFRM
// states installed until charon's retransmits ran out (~165 s at defaults).
// Forcing the terminate closes the tunnel immediately, matching the HA
// TerminateConnection primitive (ike.go, #15194), which documents the same
// graceful-delete stall. The operator-initiated TerminateAllSAs (ike.go)
// deliberately stays graceful: it is not a de-authorization, and its caller
// reports per-SA failure to the operator instead of riding a commit.
func (m *Manager) terminateIKE(name string) bool {
	if out, err := m.sc("--terminate", "--ike", name, "--force"); err != nil {
		slog.Warn("swanctl terminate for stale IPsec VPN failed "+
			"(SA may already be down); teardown retried on next commit",
			"ike", name, "err", err, "output", string(out))
		return false
	}
	slog.Info("terminated live SAs for stale IPsec connection", "ike", name)
	return true
}

// liveConnNames returns the set of connection (IKE SA) names strongSwan
// currently reports via --list-sas. It routes through the swanctl exec seam
// (unlike GetSAStatus, which uses stdout only); parseSAOutput ignores any
// unrecognized stderr lines CombinedOutput may fold in.
func (m *Manager) liveConnNames() (map[string]bool, error) {
	// #9068: STDOUT ONLY. parseSAOutput must never see stderr — a mid-line
	// splice into an IKE header silently renames the connection, and a name
	// this function fails to report is one terminateRemovedConns cannot tear
	// down and cannot record as debt.
	out, errOut, err := m.scSplit("--list-sas")
	if err != nil {
		// stderr alone in the diagnostic, matching GetSAStatus: it is where the
		// failure is described, and stdout on a failed listing is noise.
		return nil, fmt.Errorf("swanctl --list-sas: %w: %s", err, termsafe.SanitizeForDisplay(string(errOut)))
	}
	names := make(map[string]bool)
	for _, sa := range parseSAOutput(string(out)) {
		conn := sa.ConnectionName
		if conn == "" {
			conn = sa.Name
		}
		if conn != "" {
			names[conn] = true
		}
	}
	return names, nil
}
