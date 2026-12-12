// Package networkd generates systemd-networkd .link and .network files
// for interfaces managed by xpfd.
package networkd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/rendersafe"
)

// networkctlTimeout bounds every networkctl shell-out. Apply runs on
// the config-apply path under applyConfigLocked's applySem
// (daemon_apply.go d.networkd.Apply), so a hung networkctl (dbus stall,
// wedged systemd-networkd) would otherwise block every commit
// indefinitely. Mirrors the 15s FRR reload precedent
// (pkg/frr/manager.go reloadTimeout). #1794/#1800.
const networkctlTimeout = 15 * time.Second

// runNetworkctl runs `networkctl <args...>` under networkctlTimeout. It is a
// package var so tests can stub the shell-out (the unit sandbox has no
// systemd-networkd) and assert Apply's success/error contract without
// depending on a real networkctl.
var runNetworkctl = func(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), networkctlTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "networkctl", args...).Run()
}

// networkdLinkState is the OPERATIONAL and SETUP state of a link reported by
// `networkctl list --no-legend --no-pager` (#18597, #18615).
type networkdLinkState struct {
	Operational string
	Setup       string
}

const (
	// configuringStuckMinAge is how long a managed link must be observed in
	// carrier-present SETUP=configuring before the narrowed activation tail
	// retries it (#18615). Well past ~1-2s IPv6 DAD and transient post-reload
	// setup measured on systemd 262.
	configuringStuckMinAge = 30 * time.Second
	// configuringRetryCooldown bounds how often a persistently stuck
	// configuring link is retried across rapid unrelated commits (#18615).
	configuringRetryCooldown = 60 * time.Second
)

// networkdOperationalHasCarrier reports whether a link's OPERATIONAL column
// indicates carrier is present (fail-closed whitelist of systemd's
// carrier-present LinkOperationalState values). Carrier-less static and HA
// peer links sit in `no-carrier` + `configuring` permanently on systemd 262,
// and any unknown/unrecognised operational state fails closed so it is never
// churned (#18615).
func networkdOperationalHasCarrier(operational string) bool {
	switch operational {
	case "carrier", "degraded-carrier", "degraded", "enslaved", "routable":
		return true
	default:
		return false
	}
}

// networkdLinkStates returns each link's OPERATIONAL and SETUP state from
// `networkctl list --no-legend --no-pager` (#18597, #18615).
//
// The plain table, not `--json=short`: the JSON form carries every link's
// routes (about 350 B per route, ManageForeignRoutes defaults to yes), so on a
// router holding a full BGP table it is hundreds of MB per commit and can hit
// the varlink message cap, which would turn every commit into a silent full
// pass. The table is one short line per link (536 B on tcp fw0 against 32.9 KB
// of JSON with a handful of routes). Format verified on systemd 259 (tcp fw0)
// and systemd 262: `IDX LINK TYPE OPERATIONAL SETUP`, whitespace separated.
var networkdLinkStates = queryNetworkdLinkStates

func queryNetworkdLinkStates() (map[string]networkdLinkState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), networkctlTimeout)
	defer cancel()
	out, err := runNetworkctlList(networkctlListCmd(ctx))
	if err != nil {
		return nil, fmt.Errorf("networkctl list: %w", err)
	}
	return parseNetworkdLinkStates(out)
}

// networkdFailedLinks is the legacy test seam from #18597, left nil in
// production so queryNetworkdLinkStatesForApply calls networkdLinkStates
// directly (one `networkctl list` invocation). Existing tests that override
// networkdFailedLinks directly are honoured without modification.
var networkdFailedLinks func() (map[string]bool, error)

func defaultNetworkdFailedLinks() (map[string]bool, error) {
	states, err := queryNetworkdLinkStates()
	if err != nil {
		return nil, err
	}
	failed := make(map[string]bool)
	for name, st := range states {
		if st.Setup == "failed" {
			failed[name] = true
		}
	}
	return failed, nil
}

// queryNetworkdLinkStatesForApply queries link states via a single
// `networkctl list` invocation in production. When a test overrides the legacy
// networkdFailedLinks seam directly (non-nil), Apply honors that stub so
// pre-existing #18597 unit tests keep full coverage without modification.
func queryNetworkdLinkStatesForApply() (map[string]networkdLinkState, error) {
	if fn := networkdFailedLinks; fn != nil {
		failed, err := fn()
		if err != nil {
			return nil, err
		}
		states := make(map[string]networkdLinkState, len(failed))
		for name, isFailed := range failed {
			if isFailed {
				states[name] = networkdLinkState{Setup: "failed"}
			}
		}
		return states, nil
	}
	return networkdLinkStates()
}

// runNetworkctlList executes the built link-state query. A package var so a
// test can observe the exact command — argv AND environment — that
// networkdLinkStates / networkdFailedLinks runs, which proves the query goes
// through networkctlListCmd and so carries SYSTEMD_COLORS=0.
var runNetworkctlList = func(cmd *exec.Cmd) ([]byte, error) { return cmd.Output() }

// networkctlListCmd builds the link-state query. SYSTEMD_COLORS=0 because
// networkctl colours the SETUP cell when it decides its output is a terminal
// (or when SYSTEMD_COLORS is set in the daemon's environment), and a coloured
// "failed" or "configuring" would fail exact comparison. The parser also
// refuses a cell carrying an escape, so a coloured table fails safe to the
// full pass either way.
func networkctlListCmd(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "networkctl", "list", "--no-legend", "--no-pager")
	cmd.Env = append(os.Environ(), "SYSTEMD_COLORS=0")
	return cmd
}

// parseNetworkdLinkStates parses `networkctl list --no-legend --no-pager`.
// Every non-empty line must be `IDX LINK TYPE OPERATIONAL SETUP` with a numeric
// IDX; anything else, or no lines at all (there is always at least lo), is an
// error rather than "nothing failed", so the caller falls back to the full
// reconfigure pass.
func parseNetworkdLinkStates(out []byte) (map[string]networkdLinkState, error) {
	states := make(map[string]networkdLinkState)
	rows := 0
	for _, line := range strings.Split(string(out), "\n") {
		if strings.ContainsRune(line, 0x1b) {
			return nil, fmt.Errorf("networkctl list: escape sequence in row %q (coloured output)", line)
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 5 {
			return nil, fmt.Errorf("networkctl list: unexpected row %q", line)
		}
		if _, err := strconv.Atoi(fields[0]); err != nil {
			return nil, fmt.Errorf("networkctl list: non-numeric IDX in row %q", line)
		}
		rows++
		states[fields[1]] = networkdLinkState{
			Operational: fields[3],
			Setup:       fields[4],
		}
	}
	if rows == 0 {
		return nil, errors.New("networkctl list: no links listed")
	}
	return states, nil
}

// parseNetworkdFailedLinks extracts SETUP=="failed" links from
// `networkctl list --no-legend --no-pager` via parseNetworkdLinkStates.
func parseNetworkdFailedLinks(out []byte) (map[string]bool, error) {
	states, err := parseNetworkdLinkStates(out)
	if err != nil {
		return nil, err
	}
	failed := make(map[string]bool)
	for name, st := range states {
		if st.Setup == "failed" {
			failed[name] = true
		}
	}
	return failed, nil
}

// networkFileEnablesDHCP reports whether the systemd .network file at path
// enables systemd-networkd's own DHCP client ([Network] DHCP=yes|ipv4|ipv6|...).
// xpf's generateNetwork never emits DHCP= (xpfd runs daemon-side pkg/dhcp), so
// this is a defensive belt against custom or legacy unit files: a link running
// networkd DHCP sits in SETUP=configuring while waiting for a lease and must
// not be churned by the #18615 stuck-configuring discriminator.
//
// Fail-safe: if the file cannot be read or carries an unrecognised non-empty
// DHCP= value, treat DHCP as enabled (return true) so the link is not retried.
func networkFileEnablesDHCP(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	inNetwork := false
	enabled := false
	rawLines := strings.Split(string(data), "\n")
	for i := 0; i < len(rawLines); i++ {
		raw := strings.TrimSuffix(rawLines[i], "\r")
		trimmedLeft := strings.TrimLeft(raw, " \t")
		if trimmedLeft == "" || strings.HasPrefix(trimmedLeft, "#") || strings.HasPrefix(trimmedLeft, ";") {
			continue
		}
		// Match systemd conf-parser.c: line continuation requires a literal
		// trailing backslash before trimming right-side whitespace.
		line := trimmedLeft
		for strings.HasSuffix(line, "\\") && i+1 < len(rawLines) {
			i++
			nextRaw := strings.TrimSuffix(rawLines[i], "\r")
			nextTrimmedLeft := strings.TrimLeft(nextRaw, " \t")
			if strings.HasPrefix(nextTrimmedLeft, "#") || strings.HasPrefix(nextTrimmedLeft, ";") {
				continue
			}
			line = strings.TrimSuffix(line, "\\") + " " + nextTrimmedLeft
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inNetwork = line == "[Network]"
			continue
		}
		if !inNetwork {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(key) != "DHCP" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "", "no", "false", "0", "off", "n", "f":
			enabled = false
		case "yes", "true", "1", "on", "y", "t", "ipv4", "ipv6":
			enabled = true
		default:
			enabled = true
		}
	}
	return enabled
}

// linkExists reports whether name resolves to a live kernel link. It is a
// package var so tests can model present/absent netdevs without depending
// on the sandbox's interfaces (#16791). The caller treats a non-nil error
// as "presumed present" (fail-open toward attempting the reconfigure):
// only a definitive (false, nil) absence may drop a name from the batch,
// so a transient lookup failure never silently skips address application
// for a real link.
var linkExists = func(name string) (bool, error) {
	if _, err := net.InterfaceByName(name); err != nil {
		if isNoSuchInterface(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// isNoSuchInterface reports whether err from net.InterfaceByName means the
// named netdev definitively does not exist, as opposed to a lookup failure
// that proves nothing about existence. On Linux the cgo/netlink lookup
// surfaces ENODEV; the message check covers the pure-Go resolver path,
// whose wording is "no such network interface" on every platform Go
// supports here.
func isNoSuchInterface(err error) bool {
	return errors.Is(err, syscall.ENODEV) ||
		strings.Contains(err.Error(), "no such network interface")
}

const (
	// DefaultNetworkDir is the systemd-networkd configuration directory.
	DefaultNetworkDir = "/etc/systemd/network"
	// FilePrefix distinguishes xpf-managed files from manually created ones.
	// Exported (#17042, R4-Q43-01) so pkg/daemon's boot/RETH writers build
	// the same 10-xpf-<name>.link path through RenderLink/WriteUnitIfChanged
	// instead of keeping a second literal for the shared namespace.
	FilePrefix = "10-xpf-"
)

// filePrefix is the unexported alias used throughout this package.
const filePrefix = FilePrefix

// InterfaceConfig describes a single interface for networkd generation.
type InterfaceConfig struct {
	Name               string   // interface name (trust0, untrust0, wan0, etc.)
	MACAddress         string   // hardware MAC address (from kernel)
	OriginalName       string   // kernel name before rename (for .link OriginalName= match)
	Addresses          []string // CIDR addresses (10.0.1.10/24, 2001:db8::1/64, etc.)
	PrimaryAddress     string   // IPv4 primary (listed first for source selection)
	PrimaryAddressV6   string   // IPv6 primary (#15653)
	PreferredAddress   string   // IPv4 preferred (first within its subnet)
	PreferredAddressV6 string   // IPv6 preferred (#15653)
	IsVLANParent       bool     // true = don't assign addresses (they go on sub-interface)
	DHCPv4             bool     // true = daemon runs DHCPv4 client (don't set static addr)
	DHCPv6             bool     // true = daemon runs DHCPv6 client
	// DHCPv6Stateless / DHCPv6IATypes refine DHCPv6 for the #14594 keep
	// decision: only a stateful client that owns an IA_NA address on THIS
	// interface has a lease address for networkd to preserve. A stateless
	// client and a PD-only client own no address here. DHCPv6IATypes nil
	// means the daemon default (IA_NA requested, mirroring pkg/dhcp).
	DHCPv6Stateless bool
	DHCPv6IATypes   []string
	// DHCPv6PDTarget is true when this interface is an enabled
	// update-router-advertisement target of a configured DHCPv6-PD client
	// (#19359). The daemon installs a PD-derived IPv6 router address (with
	// kernel lifetimes and IFA_PROTO=ProtoDHCPv6PD) via netlink; like a
	// daemon DHCP lease (#14594), it requires KeepConfiguration=yes so
	// networkctl reconfigure preserves both finite- and forever-lifetime
	// PD addresses across unrelated commits.
	DHCPv6PDTarget bool
	Unmanaged      bool   // true = not in config; keep down with no addresses
	Disable        bool   // true = administratively disabled (keep down)
	DADDisable     bool   // true = disable IPv6 Duplicate Address Detection
	Speed          string // Junos link speed, converted to numeric networkd BitsPerSecond
	Duplex         string // "full", "half", or "auto"
	MTU            int    // interface MTU (0 = default)
	Description    string // interface description (maps to .network [Network] Description)
	BondMaster     string // LAG parent: bind this interface to a bond master (ae0, etc.)
	IsBond         bool   // true = this is a bond/LAG device (needs .netdev file)
	BondMode       string // bond mode: "802.3ad" (default for ae interfaces)
	LACPRate       string // LACP transmit rate: "fast" or "slow" (default)
	MinLinks       int    // minimum active member links (0 = no minimum)
	KeepAddresses  bool   // true = KeepConfiguration=static (preserve external addresses across reload)
	// VRFName names the daemon-owned VRF master of this link (e.g.
	// "vrf-mgmt"). pkg/routing creates that VRF over netlink, not as a
	// networkd NetDev, so a `VRF=` line can never resolve: networkd logs
	// "NetDev could not be found, ignoring assignment", treats the link as
	// having NO master, and DETACHES it from the VRF on every reload or
	// reconfigure that touches it (a link DOWN/UP cycle plus address
	// removal, #18597). A non-empty VRFName therefore renders
	// `KeepMaster=yes`, which leaves IFLA_MASTER alone; the daemon's
	// BindInterfaceToVRF owns the binding. See README "VRF membership".
	VRFName      string
	BridgeMaster string // bridge device name to join (e.g. "br-bd0")
	IsBridge     bool   // true = this is a bridge device (needs .netdev file)

	// VLANParentAddresses are addresses a VLAN parent carries ITSELF. Addresses
	// is ignored for a VLAN parent, so a sub-interface's addresses cannot leak
	// onto it; this field is the explicit exception. Its producers are the
	// VRRP advert source of a VRRP-backed RETH whose untagged unit binds its
	// instance to the parent device (#9721) and the real addresses of
	// untagged units on a non-RETH parent, which the dataplane installs on
	// the parent device (#16795).
	VLANParentAddresses []string

	// KeepForeignStatic is true when an externally-owned static address
	// lives on this device but is NOT rendered as an Address= line by
	// this file — a standalone vrrp-group VIP that pkg/vrrp installs on
	// MASTER (#15061). KeepAddresses alone cannot express it: the static
	// class also requires a rendered Address= (hasRenderedStaticAddress),
	// which a foreign VIP never has. keepConfigurationValue treats this
	// as the static class so the VIP survives networkctl reconfigure.
	KeepForeignStatic bool

	// RequiredForOnline opts an active non-fxp0 management interface
	// (such as an explicit `system management-interface`) into keeping
	// systemd's default RequiredForOnline=yes instead of emitting
	// RequiredForOnline=no (#19356). Canonical fxp0 / fxp0.* rows already
	// stay eligible when active, enabled, non-VLAN-parent, and unenslaved.
	RequiredForOnline bool
}

// Manager handles systemd-networkd .link and .network file generation.
type Manager struct {
	networkDir string
	// protectedResolver returns the #1922 management protected set (logical
	// names). Files for these interfaces (10-xpf-<name>.{link,network}) are
	// NEVER swept by Apply even when the interface is absent from the
	// compiled config — sweeping them would delete the live management NIC's
	// rename + addressing and lock the operator out (#1956 AGY r3 CRITICAL,
	// also the #1922 lifeline invariant). nil => no exemption (legacy).
	protectedResolver func() map[string]bool

	// mu guards the activation-debt fields below. Apply runs serialized under
	// the daemon's applySem today, but the debt is process-durable state that
	// outlives a single call, so it is locked defensively.
	//
	// The `networkctl reload` debt itself is NOT here — it is process-scoped
	// (see the reloadDebt holder below). Only the per-interface reconfigure
	// debt is Manager state, because `networkctl reconfigure <ifaces>` names
	// the interfaces this Manager generated files for; no other reload owner
	// in the process issues one.
	mu sync.Mutex
	// reconfigurePending mirrors the reload debt for the per-interface
	// `networkctl reconfigure` address-application follow-up (bonds / VLANs),
	// which was warn-only and likewise never retried. It holds the logical
	// interface names that still owe a reconfigure; the next activation pass
	// retries them and clears the set on success.
	reconfigurePending map[string]bool
	// activationPending records that THIS Manager began an activation pass and
	// did not finish it. It is deliberately NOT the process-wide reload debt.
	//
	// #5718 fold r4 BLOCKER 2: making the reload debt process-scoped collapsed
	// two different obligations into one flag. "The kernel re-read the
	// directory" is genuinely global — any owner's successful `networkctl
	// reload` discharges it. But Apply's activation pass has a TAIL that only
	// Apply can run: the per-interface `networkctl reconfigure` that applies
	// bond/VLAN addresses, and restoreSlowPathRPFilter, which re-disables
	// rp_filter on the userspace dataplane's slow-path TUN after networkd
	// resets it. Both sit behind `needReload`.
	//
	// So when Apply's own reload FAILED (it returns early, before the tail, and
	// therefore never records reconfigure debt) and pkg/daemon then ran a
	// SUCCESSFUL reload of its own, the global debt cleared — and the next
	// Apply with byte-identical files saw changed==false, no reload debt and no
	// reconfigure debt, skipped the whole block, and returned nil. The kernel
	// had re-read the files, but the addresses were never reconfigured and
	// rp_filter was left at networkd's default, silently dropping
	// locally-originated traffic via the TUN. An external owner discharged a
	// postcondition it had no way to perform.
	//
	// This flag is set when Apply enters its activation pass and cleared only
	// once that pass completes its tail, so no other owner can discharge it.
	activationPending bool
	// now supplies the clock for stuck-configuring dwell/cooldown tracking
	// (#18615); nil defaults to time.Now.
	now func() time.Time
	// configuringSince records the first observation timestamp of a managed,
	// non-DHCP link seen in carrier-present SETUP=configuring (#18615). Purely
	// observation-driven: cleared whenever the link leaves carrier-present
	// configuring, is removed from the managed set, or is reconfigured.
	configuringSince map[string]time.Time
	// configuringLastRetry records when a link was last retried specifically
	// for being stuck in SETUP=configuring, enforcing configuringRetryCooldown
	// so rapid unrelated commits cannot churn a persistently failing link.
	configuringLastRetry map[string]time.Time
}

// reloadDebt is the #4954 `networkctl reload` activation debt: a reload that
// FAILED after generated files were already written to (or removed from) disk.
// Because the files are already on disk, a later Apply with byte-identical
// content sees no change (writeIfChanged → changed=false) and would otherwise
// SKIP the reload and return nil — masking a config the kernel never activated
// as a green commit (route leak / stranded NIC / management lockout persists).
// The debt forces the next activation pass to re-run the idempotent reload
// even with unchanged files, and is cleared only once a reload succeeds.
//
// #5718 fold F2 — ONE holder, EVERY owner. The debt is PROCESS-scoped, not
// Manager-scoped, because `networkctl reload` acts on the single
// systemd-networkd instance for the whole host and this Manager is not its
// only owner. pkg/daemon shells out to `networkctl reload` directly through
// its own networkctlReload helper from FIVE production call sites —
// linksetup's post-rename reload (warn-only, linksetup.go), the device-map
// rename and teardown reloads (device_map.go, via networkctlReloadFn), and the
// bootstrap teardown and lifeline reloads (bootstrap.go) — all writing or
// removing the same 10-xpf-* files this package generates. With a per-Manager bool those
// owners could disagree with the Manager, and the disagreement resolves in the
// dangerous direction: a daemon-side reload that fails leaves the files on
// disk unactivated while the Manager's flag stays false, so the next Apply
// takes the `changed==false && !reloadDebt` branch, skips the reload, and
// reports the very #4954 false success the debt exists to prevent. Every
// reload owner in the process now records into this holder — pkg/networkd via
// noteReloadFailed / noteReloadSucceeded, pkg/daemon via the exported
// BeginReload / NoteReloadResult pair.
//
// #5718 fold F4 — the clear is EPOCH-GUARDED, never a blind store. `epoch`
// increments every time debt is RECORDED, and a successful reload may only
// discharge the debt state it observed before it started. Without the guard a
// concurrent owner's failure is silently lost:
//
//	owner B calls reload; the syscall returns success
//	owner A writes new generated files
//	owner A calls reload; it FAILS; A records the debt
//	owner B resumes and blind-stores pending=false  ← A's debt is gone
//
// B's reload re-read the directory BEFORE A's files existed, so it cannot have
// activated them, yet the operator is told the next identical Apply succeeded.
// A debt cleared whose work never ran is a silent skip of a reload the system
// believes it performed. With the guard, B's epoch snapshot no longer matches
// and its clear is refused, so A's debt survives to force the retry.
var reloadDebt struct {
	mu      sync.Mutex
	pending bool
	epoch   uint64
	// tailPending records that a reload run by an EXTERNAL owner SUCCEEDED
	// (#6912). The kernel really did re-read the directory, so the reload
	// obligation is genuinely discharged and `pending` is correctly false —
	// but the activation TAIL was not run, and only Apply can run it. Without
	// this the next unchanged Apply sees changed==false, no reload debt, no
	// reconfigure debt and no activationPending, skips the whole block, and
	// returns nil having silently left addresses unreconfigured and the
	// slow-path TUN's rp_filter at networkd's default.
	//
	// Process-scoped for the same reason `pending` is: pkg/daemon runs
	// `networkctl reload` from several sites of its own, and a Manager-scoped
	// flag could not record what they did.
	tailPending bool
}

// reloadDebtEpoch snapshots the debt epoch. Callers take it immediately BEFORE
// running `networkctl reload` and hand it back to noteReloadSucceeded.
func reloadDebtEpoch() uint64 {
	reloadDebt.mu.Lock()
	defer reloadDebt.mu.Unlock()
	return reloadDebt.epoch
}

// reloadDebtOutstanding reports whether an activation is still owed.
func reloadDebtOutstanding() bool {
	reloadDebt.mu.Lock()
	defer reloadDebt.mu.Unlock()
	return reloadDebt.pending
}

// noteExternalReloadRanWithoutTail records that an external owner's reload
// succeeded, so the activation tail is owed even though no reload is (#6912).
func noteExternalReloadRanWithoutTail() {
	reloadDebt.mu.Lock()
	defer reloadDebt.mu.Unlock()
	reloadDebt.tailPending = true
}

// externalTailOutstanding reports whether an external reload has discharged a
// reload obligation without the activation tail having run since.
func externalTailOutstanding() bool {
	reloadDebt.mu.Lock()
	defer reloadDebt.mu.Unlock()
	return reloadDebt.tailPending
}

// clearExternalTailDebt is called only after the tail has actually completed.
func clearExternalTailDebt() {
	reloadDebt.mu.Lock()
	defer reloadDebt.mu.Unlock()
	reloadDebt.tailPending = false
}

// noteReloadFailed records the activation debt and advances the epoch so any
// reload already in flight cannot clear it.
func noteReloadFailed() {
	reloadDebt.mu.Lock()
	defer reloadDebt.mu.Unlock()
	reloadDebt.pending = true
	reloadDebt.epoch++
}

// noteReloadSucceeded discharges the debt observed at epoch. If another owner
// recorded debt while this reload was in flight the epoch has moved, and this
// reload provably cannot have activated that owner's files — so the clear is
// refused and the debt survives for the next activation pass.
func noteReloadSucceeded(epoch uint64) {
	reloadDebt.mu.Lock()
	defer reloadDebt.mu.Unlock()
	if reloadDebt.epoch != epoch {
		return
	}
	reloadDebt.pending = false
}

// BeginReload snapshots the #4954 activation-debt epoch before a `networkctl
// reload` that this package does not run itself. Pair every call with
// NoteReloadResult; see the reloadDebt holder for why the debt is
// process-scoped rather than owned by a Manager.
func BeginReload() uint64 { return reloadDebtEpoch() }

// NoteReloadResult records the outcome of a `networkctl reload` executed
// outside this package (pkg/daemon's linksetup, device-map and bootstrap
// paths). epoch must come from the BeginReload that preceded the reload.
func NoteReloadResult(epoch uint64, err error) {
	if err != nil {
		noteReloadFailed()
		return
	}
	noteReloadSucceeded(epoch)
	// #6912: a SUCCESSFUL external reload discharges the reload obligation but
	// performs none of the activation tail — the per-interface `networkctl
	// reconfigure` that applies bond/VLAN addresses, and restoreSlowPathRPFilter.
	// An external owner cannot run those, so record that they are owed.
	//
	// Armed at this EXTERNAL entry point (BeginReload/NoteReloadResult exist
	// for reloads this package does not run itself) rather than in the shared
	// noteReloadSucceeded. That choice is about keeping the flag's meaning true
	// to its name, NOT about preventing a defect: arming on the shared path was
	// measured equivalent, because Apply's own reload runs the tail in the same
	// pass and clears the flag before returning. It would simply add a pointless
	// write on every Apply.
	//
	// Likewise the failure branch above does not arm it, and does not need to:
	// noteReloadFailed sets the reload debt, so debtOwed already forces the next
	// Apply through the tail. Measured — arming there as well changes nothing.
	noteExternalReloadRanWithoutTail()
}

// ReloadDebtOutstanding reports whether a `networkctl reload` activation is
// still owed process-wide. It exists so the other reload owners can assert the
// POSTCONDITION of their reporting — a failure is carried forward, a success
// discharges — rather than the proxy of whether the debt epoch happened to
// move, which is unchanged both when a success is reported correctly and when
// reporting it is omitted entirely.
//
// It does NOT report a Manager's own activation debt: `networkctl reconfigure`
// and the slow-path rp_filter restore are Manager-scoped obligations no
// external reload owner performs. See Manager.activationPending.
func ReloadDebtOutstanding() bool { return reloadDebtOutstanding() }

// ResetReloadDebtForTest clears process-scoped reload state for external
// package tests. Production code must never call this: it would erase a real
// activation obligation.
func ResetReloadDebtForTest() {
	reloadDebt.mu.Lock()
	defer reloadDebt.mu.Unlock()
	reloadDebt.pending = false
	reloadDebt.epoch = 0
	reloadDebt.tailPending = false
}

// SetProtectedResolver registers the management protected-set provider so
// Apply can exempt the lifeline's files from the stale-file sweep. Called once
// at daemon init alongside the dataplane protected resolver.
func (m *Manager) SetProtectedResolver(fn func() map[string]bool) {
	m.protectedResolver = fn
}

// New creates a new networkd manager.
func New() *Manager {
	return NewInDir(DefaultNetworkDir)
}

// NewInDir creates a networkd manager rooted at networkDir. Production callers
// use New(); tests and offline renderers use this to avoid touching /etc.
func NewInDir(networkDir string) *Manager {
	if networkDir == "" {
		networkDir = DefaultNetworkDir
	}
	return &Manager{
		networkDir: networkDir,
	}
}

// Apply writes .link and .network files for all interfaces,
// then calls networkctl reload if any files changed.
// Interfaces with existing non-xpf networkd configs (e.g. management
// interface) are skipped to avoid conflicts.
func (m *Manager) Apply(interfaces []InterfaceConfig) error {
	return m.ApplyWithPreserved(interfaces, nil)
}

// ApplyWithPreserved behaves like Apply while also exempting each interface in
// preserved from the stale-file sweep (keeping its existing
// 10-xpf-<name>.{link,network} files on disk). Used by the daemon to preserve
// #5309/#19414 fail-closed device-map teardown retry-debt markers across the
// Step 2.5 stale-file sweep when rename-back or PrepareLinkCycle fails.
func (m *Manager) ApplyWithPreserved(interfaces []InterfaceConfig, preserved map[string]bool) error {
	// An empty desired set is NOT a no-op (#2988): if the last xpf-managed
	// interface is removed, the stale `10-xpf-*` sweep below must still run
	// so old .network/.link/.netdev snippets do not resurrect addresses,
	// bonds, bridges, or renames on the next reload. The expected set ends up
	// holding only the protected-resolver's lifeline files, so everything
	// else xpf owns is swept and a reload is requested.

	// Discover interfaces with existing non-xpf networkd .network files.
	// Only skip unmanaged interfaces that have external configs (e.g.
	// management interface). Configured interfaces always get xpf files
	// even if old external files exist — xpf takes ownership.
	external := m.findExternallyManaged()

	// Declared here, ahead of its main use below, because the #9886 belt in
	// the filter loop already appends refusals. A refused name fails the
	// Apply exactly like a #2987 write failure.
	var writeErrs []error

	var filtered []InterfaceConfig
	for _, ifc := range interfaces {
		if ifc.Unmanaged && external.MatchesForApply(ifc.Name, ifc.MACAddress) {
			slog.Debug("skipping externally managed interface", "name", ifc.Name)
			continue
		}
		// #9886: refuse a name that is not render-safe — not exactly one
		// [Match] pattern, or carrying control bytes. The generators below
		// interpolate ifc.Name raw into Name=, and systemd reads [Match]
		// Name= as a WHITESPACE-SEPARATED LIST OF GLOBS — so a name with a
		// space never configures its own device and claims other ones
		// instead. Control bytes are refused alongside
		// (rendersafe.SafeInterfaceName): what systemd makes of a raw control
		// byte in a unit file is version-dependent and unanalyzed. No
		// substitution is safe here (see ValidateInterfaceName's "strictly
		// worse than rendering raw" rule), so the renderer refuses, writing
		// no file for the interface.
		//
		// Placed BEFORE the expected set is built, not beside the #9494
		// check in the write loop, deliberately: a name refused here must
		// behave exactly like a DELETED interface, so a poisoned unit a
		// previous apply rendered is SWEPT by the stale-file pass below
		// rather than pinned in `expected` and kept on disk forever. A
		// slash-name (#9494) cannot be a filename, so that check has no
		// stale-poison case and stays where it is. Skip-first ordering is
		// load-bearing too: an externally-managed interface is never
		// rendered by xpf, so it must never trip this belt either.
		//
		// Two non-obvious interactions, pinned by tests: a refused name that
		// is ALSO in the protected set keeps its files (the lifeline
		// exemption re-adds them to `expected` below — lifeline wins over
		// the sweep) while the refusal still fails the commit; and a name
		// failing BOTH this predicate and confinedInterfaceName (slash plus
		// space) is refused exactly ONCE, here, never reaching #9494.
		//
		// Both rendered slots are checked for #9886 whitespace/control
		// hazards: Name= carries ifc.Name everywhere, and the .link carries
		// ifc.OriginalName in [Match] OriginalName= — itself a
		// whitespace-separated match list. First hazard wins, so a row is
		// refused at most once. An empty OriginalName is unset, not a name,
		// and skips the check. Glob metacharacters in either match-list value
		// are checked separately below for #10089; a leading '!' — systemd's
		// list-inversion prefix — is checked for #15079; the [Link] Name=
		// target is literal, non-match syntax.
		//
		// Accepted exotic: a kernel device hand-named with control bytes
		// (legal to dev_valid_name, never minted by udev/systemd) arrives as
		// an unmanaged row and trips this belt, failing the Apply loudly
		// until renamed. Loud beats writing unanalyzed bytes into a
		// root-owned unit file.
		if !rendersafe.SafeInterfaceName(ifc.Name) {
			writeErrs = append(writeErrs, fmt.Errorf("networkd: refusing interface name %q: it must be exactly one [Match] Name= pattern and may not contain control bytes or end in a backslash (systemd line continuation) (#9886/#10718)", ifc.Name))
			continue
		}
		if glob := rendersafe.FirstGlobMetacharacter(ifc.Name); glob != "" {
			writeErrs = append(writeErrs, fmt.Errorf("networkd: refusing interface name %q: glob metacharacter %q in [Match] Name= would be interpreted as a shell-style glob and claim every matching interface (#10089)", ifc.Name, glob))
			continue
		}
		if rendersafe.IsNegatedMatchPattern(ifc.Name) {
			writeErrs = append(writeErrs, fmt.Errorf("networkd: refusing interface name %q: a leading '!' in [Match] Name= inverts the match list, so the unit would claim every interface except the named one (#15079)", ifc.Name))
			continue
		}
		if ifc.OriginalName != "" && !rendersafe.SafeInterfaceName(ifc.OriginalName) {
			writeErrs = append(writeErrs, fmt.Errorf("networkd: refusing OriginalName %q for interface %q: it must be exactly one [Match] OriginalName= pattern and may not contain control bytes or end in a backslash (systemd line continuation) (#9886/#10718)", ifc.OriginalName, ifc.Name))
			continue
		}
		if glob := rendersafe.FirstGlobMetacharacter(ifc.OriginalName); ifc.OriginalName != "" && glob != "" {
			writeErrs = append(writeErrs, fmt.Errorf("networkd: refusing OriginalName %q for interface %q: glob metacharacter %q in [Match] OriginalName= would be interpreted as a shell-style glob and claim every matching interface (#10089)", ifc.OriginalName, ifc.Name, glob))
			continue
		}
		if rendersafe.IsNegatedMatchPattern(ifc.OriginalName) {
			writeErrs = append(writeErrs, fmt.Errorf("networkd: refusing OriginalName %q for interface %q: a leading '!' in [Match] OriginalName= inverts the match list, so the unit would claim every interface except the named one (#15079)", ifc.OriginalName, ifc.Name))
			continue
		}
		// #10718: every other string sink must remain one systemd token without
		// controls or a trailing line-continuation backslash. Refuse the entire
		// interface before it joins `filtered`, so poisoned files from an earlier
		// apply are swept below instead of preserved in the expected-file set.
		if err := renderedUnitTokenError(ifc); err != nil {
			writeErrs = append(writeErrs, err)
			continue
		}

		filtered = append(filtered, ifc)
	}
	interfaces = filtered

	// Build set of expected filenames.
	// .link files are only for managed physical interfaces (have MAC address,
	// not unmanaged). Unmanaged interfaces are named by the daemon at startup.
	// .netdev files are for bond (LAG) and bridge devices.
	// VLAN sub-interfaces (wan0.50) only get .network files.
	expected := make(map[string]bool)
	for _, ifc := range interfaces {
		if ifc.MACAddress != "" && !ifc.Unmanaged {
			expected[filePrefix+ifc.Name+".link"] = true
		}
		if ifc.IsBond || ifc.IsBridge {
			expected[filePrefix+ifc.Name+".netdev"] = true
		}
		expected[filePrefix+ifc.Name+".network"] = true
	}

	// #1956 AGY r3 CRITICAL: never sweep the management protected set's files.
	// A protected interface (the lifeline / fxp0 / mgmt leaf) is exempt from
	// the unmanaged bring-down and is therefore absent from `interfaces`, so
	// the stale-file sweep below would otherwise delete its 10-xpf-*.link and
	// .network — instantly stripping the live mgmt NIC's rename + addressing
	// on reload. Add its files to `expected` so the sweep preserves them.
	if m.protectedResolver != nil {
		for name := range m.protectedResolver() {
			if name == "" {
				continue
			}
			expected[filePrefix+name+".link"] = true
			expected[filePrefix+name+".network"] = true
		}
	}
	// #19414: preserve fail-closed device-map teardown retry-debt markers
	// retained by Step 2.45 so the stale-file sweep below cannot destroy the
	// durable record that the next commit must retry the rename-back (#5309).
	for name, keep := range preserved {
		if !keep || name == "" {
			continue
		}
		expected[filePrefix+name+".link"] = true
		expected[filePrefix+name+".network"] = true
	}

	changed := false

	// Remove stale xpf-managed files. #4900: a remove FAILURE is aggregated
	// (mirroring the #2987 write-failure handling) and fails the commit —
	// best-effort still attempts every delete, but a stale 10-xpf-* unit that
	// cannot be removed (read-only /etc, immutable bit, EACCES) must NOT survive
	// a "successful" commit and silently re-apply the removed address / VRF /
	// bond / bridge / rename on the next reload or reboot. The prior warn-only
	// path let such a file survive with no error and, if no other file changed,
	// no reload either.
	var removeErrs []error
	matches, _ := filepath.Glob(filepath.Join(m.networkDir, filePrefix+"*"))
	for _, path := range matches {
		base := filepath.Base(path)
		if !expected[base] {
			if err := os.Remove(path); err != nil {
				slog.Warn("failed to remove stale networkd file", "path", path, "err", err)
				removeErrs = append(removeErrs, fmt.Errorf("remove stale %s: %w", base, err))
			} else {
				slog.Info("removed stale networkd file", "path", path)
				changed = true
			}
		}
	}

	// Write .netdev, .link, and .network files. Write failures are
	// aggregated (#2987): we still attempt every generated file so a single
	// blocked path does not silently skip the rest, then fail the Apply at
	// the end so the commit cannot succeed against stale kernel state.
	// changedIfaces records WHICH interfaces had a generated file rewritten in
	// this call (#18597): the activation tail below reconfigures only those,
	// so a commit that changes one interface no longer reconfigures every
	// other managed link.
	changedIfaces := make(map[string]bool)
	write := func(name, path, content string) {
		ch, err := writeIfChanged(path, content)
		if err != nil {
			writeErrs = append(writeErrs, err)
			return
		}
		if ch {
			changed = true
			changedIfaces[name] = true
		}
	}
	for _, ifc := range interfaces {
		// #9494: ifc.Name becomes a path component under m.networkDir, and
		// filepath.Join Cleans, so a name carrying a separator would write
		// outside the managed directory as root while Apply reported success.
		// Refuse it as a write failure: the Apply fails and nothing is written
		// for that interface. This is the belt behind the schema gate, for
		// names that reach Apply through a tolerant load, peer sync or rollback.
		if err := confinedInterfaceName(ifc.Name); err != nil {
			writeErrs = append(writeErrs, err)
			continue
		}
		// .netdev file: for bond/LAG devices and bridge devices. A .netdev
		// change also marks the interface changed (#18597), although networkd
		// does not apply .netdev changes to an existing device; the reconfigure
		// is harmless and keeps the old tail's behaviour for that row.
		if ifc.IsBond {
			netdevPath := filepath.Join(m.networkDir, filePrefix+ifc.Name+".netdev")
			write(ifc.Name, netdevPath, m.generateNetdev(ifc))
		}
		if ifc.IsBridge {
			netdevPath := filepath.Join(m.networkDir, filePrefix+ifc.Name+".netdev")
			write(ifc.Name, netdevPath, m.generateBridgeNetdev(ifc))
		}

		// .link file: only for managed physical interfaces with a MAC address.
		// Skip unmanaged interfaces — the daemon's linksetup handles their
		// naming at startup. Writing .link files for unmanaged interfaces would
		// override the FPC-aware naming (e.g. ge-7-0-X on node1).
		if ifc.MACAddress != "" && !ifc.Unmanaged {
			linkPath := filepath.Join(m.networkDir, filePrefix+ifc.Name+".link")
			write(ifc.Name, linkPath, m.generateLink(ifc))
		}

		// .network file: for all interfaces
		networkPath := filepath.Join(m.networkDir, filePrefix+ifc.Name+".network")
		write(ifc.Name, networkPath, m.generateNetwork(ifc))
	}

	if len(writeErrs) > 0 || len(removeErrs) > 0 {
		// Fail the commit (#2987 write failures, #4900 stale-remove failures).
		// Still reload if some files changed so the kernel reflects whatever did
		// get written/removed, but surface the error so the operator is not told
		// a config was committed while a stale unit survives on disk.
		nWrite, nRemove := len(writeErrs), len(removeErrs)
		// #5718 fold r7 BLOCKER 1: this branch owes the Manager tail and never
		// armed it. `activationPending` had exactly one assignment — in the
		// success path below — so an Apply that failed a write or a stale
		// removal returned from here with the tail NEVER ARMED, not merely
		// skipped. The reload attempted just below is not the tail: the
		// per-interface `networkctl reconfigure` and (on a failed reload)
		// `restoreSlowPathRPFilter` are Manager-only work that no other reload
		// owner performs.
		//
		// That matters because the GLOBAL debt this branch arms is discharged
		// by ANY reload owner. A device-map teardown that removes the offending
		// stale marker and reloads successfully (daemon/linksetup.go) clears the
		// global debt while doing neither tail operation; the byte-identical
		// Apply that follows then sees no change, no global debt, no
		// reconfigure debt and no activation debt, and returns success having
		// skipped the tail entirely — bond/VLAN addresses unapplied and
		// `xpf-usp0`'s rp_filter left at 2, silently dropping slow-path traffic.
		//
		// Armed BEFORE the reload, like the success path, so an early return
		// still records the obligation. Deliberately NOT cleared when the reload
		// below succeeds: that reload is only the first half, and the
		// reconfigure half has still not run.
		m.mu.Lock()
		m.activationPending = true
		m.mu.Unlock()
		if changed {
			epoch := reloadDebtEpoch()
			if err := runNetworkctl("reload"); err != nil {
				// #4954: a failed reload here also owes activation debt so a
				// later identical retry re-attempts it rather than reporting a
				// false success.
				noteReloadFailed()
				writeErrs = append(writeErrs, fmt.Errorf("networkctl reload: %w", err))
			} else {
				noteReloadSucceeded(epoch)
				restoreSlowPathRPFilter()
			}
		}
		allErrs := append(append([]error{}, removeErrs...), writeErrs...)
		return fmt.Errorf("networkd: %d generated file(s) failed to write, %d stale file(s) failed to remove: %w",
			nWrite, nRemove, errors.Join(allErrs...))
	}

	// #4954: an Apply must (re)activate whenever files changed this call OR a
	// prior Apply left reload/reconfigure debt. Because the generated files are
	// already on disk, an identical retry after a failed activation sees no
	// change (changed==false) yet the kernel still runs the pre-failure config;
	// without the debt the retry would skip the networkctl commands and return
	// a false success. The debt is cleared only when the idempotent command
	// finally succeeds.
	debtOwed := reloadDebtOutstanding()
	m.mu.Lock()
	reconfDebt := len(m.reconfigurePending) > 0
	reconfDebtNames := make(map[string]bool, len(m.reconfigurePending))
	for name := range m.reconfigurePending {
		reconfDebtNames[name] = true
	}
	activationOwed := m.activationPending
	m.mu.Unlock()
	externalTailOwed := externalTailOutstanding()
	// #18597: the per-interface reconfigure below is scoped to the interfaces
	// whose generated files changed in THIS call, plus names still owed from a
	// failed reconfigure. A pass that inherits an obligation from an earlier
	// call — a failed reload (debtOwed), an unfinished tail (activationOwed),
	// or an external reload that skipped the tail (#6912) — cannot know which
	// files changed back then, so it reconfigures every managed interface as
	// before.
	reconfigureAll := debtOwed || activationOwed || externalTailOwed

	needReload := changed || debtOwed
	// #5718 fold r4 BLOCKER 2: activationOwed keeps this Manager's own tail —
	// the per-interface reconfigure and restoreSlowPathRPFilter — reachable
	// even when another reload owner discharged the global debt on our behalf.
	// Without it, an external successful reload turns the next unchanged Apply
	// into a no-op that skips postconditions only Apply can perform.
	// #6912: externalTailOutstanding() covers the case none of the others can —
	// a successful EXTERNAL reload, no failed Apply anywhere, and byte-identical
	// files. changed is false, the reload debt was correctly discharged, no
	// reconfigure failed and this Manager never started a pass, so every other
	// term is false while the tail has still never run.
	if needReload || reconfDebt || activationOwed || externalTailOwed {
		// Mark the pass in flight BEFORE the reload can fail out, so an early
		// return leaves the obligation recorded.
		m.mu.Lock()
		m.activationPending = true
		m.mu.Unlock()
		if needReload {
			if changed {
				slog.Info("networkd config updated, reloading", "interfaces", len(interfaces))
			} else {
				slog.Info("networkd re-running deferred reload after a prior failed reload",
					"interfaces", len(interfaces))
			}
			epoch := reloadDebtEpoch()
			if err := runNetworkctl("reload"); err != nil {
				noteReloadFailed()
				return fmt.Errorf("networkctl reload: %w", err)
			}
			noteReloadSucceeded(epoch)
		}
		// Dynamically created interfaces (bonds, VLANs) may not get their
		// addresses applied by reload alone, so the interfaces whose files
		// changed are reconfigured explicitly.
		// Skip bond member interfaces — reconfigure can eject them from
		// their bond. Their Bond= directive is picked up by reload.
		//
		// #18597: NOT every managed interface any more. Reconfiguring a link
		// whose files did not change is not free: before KeepMaster=yes it
		// detached every vrf-mgmt member (em0, the cluster control link,
		// included) on every commit, cycling the link and removing its
		// addresses, and it still re-runs networkd's whole configuration
		// machine for a link nothing asked to change. reload already applies
		// a changed .network to its link; an unchanged link is left alone.
		//
		// A link networkd has marked "failed" is reconfigured too, even with
		// unchanged files: the old every-link tail retried it on any changed
		// commit, and the narrowed tail must not lose that. Likewise, a managed
		// non-DHCP link observed in carrier-present "configuring" for at least
		// configuringStuckMinAge (subject to configuringRetryCooldown) is
		// retried (#18615). Queried after the reload, which can itself re-run a
		// changed link's setup. A query that fails or cannot be parsed falls
		// back to the full pass rather than assume nothing failed.
		eligible := make(map[string]bool, len(interfaces))
		for _, ifc := range interfaces {
			if ifc.Unmanaged || ifc.Disable || ifc.BondMaster != "" {
				continue
			}
			eligible[ifc.Name] = true
		}
		linkStates := map[string]networkdLinkState{}
		var stuckConfiguring map[string]bool
		if !reconfigureAll {
			if states, err := queryNetworkdLinkStatesForApply(); err != nil {
				slog.Warn("networkd link-state query failed; reconfiguring every managed interface",
					"err", err)
				reconfigureAll = true
			} else {
				linkStates = states
				stuckConfiguring = m.selectStuckConfiguring(eligible, linkStates, changedIfaces, reconfDebtNames, m.currentTime())
			}
		}
		if reconfigureAll {
			m.resetConfiguringStateOnFullPass(eligible, changedIfaces)
		}
		var reconf, stuckNames []string
		for _, ifc := range interfaces {
			if ifc.Unmanaged || ifc.Disable || ifc.BondMaster != "" {
				continue
			}
			if stuckConfiguring[ifc.Name] {
				stuckNames = append(stuckNames, ifc.Name)
			}
			if reconfigureAll || changedIfaces[ifc.Name] || reconfDebtNames[ifc.Name] ||
				linkStates[ifc.Name].Setup == "failed" || stuckConfiguring[ifc.Name] {
				reconf = append(reconf, ifc.Name)
			}
		}
		if len(stuckNames) > 0 {
			slog.Info("networkd retrying links stuck in configuring",
				"interfaces", stuckNames, "min_age", configuringStuckMinAge)
		}
		if len(reconf) > 0 {
			slog.Info("networkd reconfiguring interfaces",
				"interfaces", reconf, "all", reconfigureAll)
			// `--` ENDS OPTION PARSING (#9885). Interface names occupy argv
			// slots here, and a name beginning with `-` would be read by
			// networkctl as an OPTION rather than as a link. The damage is not
			// that it errors — it is that `--help` and `--version` exit 0
			// WITHOUT acting, so ONE badly named interface leaves EVERY
			// interface in this batch unconfigured while the branch below
			// reads success and clears the retry debt. A name like `-x` would
			// at least fail noisily.
			//
			// `ValidateInterfaceName` now refuses a leading `-` at commit, so
			// this is the belt to that suspenders: it also covers a name that
			// predates the validator or arrives from a path that does not run
			// it. Same treatment the repo already gives scp (#4589).
			//
			// Verified against networkctl (systemd 261) rather than assumed:
			// `networkctl list -- lo` and `networkctl list lo` produce
			// identical output, so the separator is accepted and inert.
			// #16791: reconfigure PER INTERFACE, and skip names that
			// definitively resolve to no live link. The single-batch form
			// let ONE absent netdev — an unzoned VLAN unit such as
			// `ge-0-0-1.60` (a managed row whose kernel child was never
			// created), an over-IFNAMSIZ `br-*` row, or a transiently
			// absent dynamically-created device — fail resolution for the
			// WHOLE argv (`Failed to resolve interface ...: No such
			// device`, rc=1, nothing reconfigured), so the forced
			// reconfigure was lost box-wide and the #4954 debt recorded
			// for every name could never clear while the absent row
			// persisted. Per-interface calls isolate a failure to its own
			// name, and absent names are dropped from the debt entirely:
			// there is no link to apply addresses to, so nothing is owed
			// for them — when the link later appears, its creating Apply
			// (changed files) runs the tail for it then. An inconclusive
			// existence lookup is NOT absence: the name is attempted and,
			// on failure, kept in debt like any other failure.
			var pending, absent, attempted []string
			for _, name := range reconf {
				exists, lookupErr := linkExists(name)
				if lookupErr == nil && !exists {
					absent = append(absent, name)
					continue
				}
				attempted = append(attempted, name)
				if err := runNetworkctl("reconfigure", "--", name); err != nil {
					pending = append(pending, name)
					slog.Warn("networkctl reconfigure failed",
						"interface", name, "err", err)
				}
			}
			m.recordConfiguringReconfigured(attempted, absent, stuckConfiguring, m.currentTime())
			if len(absent) > 0 {
				slog.Warn("networkctl reconfigure skipped: managed interface has no live link",
					"interfaces", absent)
			}
			// Best-effort (reload above already applied the files), but a
			// failure is no longer silent AND no longer forgotten: record
			// the debt for exactly the attempted-and-failed names so the
			// next Apply retries them even with unchanged files (#4954).
			// Succeeded and absent names carry no debt.
			m.setReconfigurePending(pending)
		} else {
			// Nothing managed to reconfigure — clear any stale debt.
			m.setReconfigurePending(nil)
		}
		restoreSlowPathRPFilter()
		// The tail completed, so this Manager owes nothing further. Cleared
		// LAST and only here: every early return above leaves it set.
		m.mu.Lock()
		m.activationPending = false
		m.mu.Unlock()
		// #6912: and the tail an external reload left owed has now been paid.
		// Cleared at the same point and for the same reason — only a completed
		// tail discharges it, so every early return above preserves it.
		clearExternalTailDebt()
	}

	return nil
}

// setReconfigurePending records the set of interface names that still owe a
// `networkctl reconfigure` (#4954), or clears the debt when names is empty.
func (m *Manager) setReconfigurePending(names []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(names) == 0 {
		m.reconfigurePending = nil
		return
	}
	m.reconfigurePending = make(map[string]bool, len(names))
	for _, n := range names {
		m.reconfigurePending[n] = true
	}
}

func (m *Manager) currentTime() time.Time {
	m.mu.Lock()
	fn := m.now
	m.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

// selectStuckConfiguring updates observation state for links in carrier-present
// SETUP=configuring and returns the subset eligible for a #18615 retry.
//
// Observation-only (no speculative seeding at reconfigure time): a link must be
// observed in carrier-present configuring across an interval of at least
// configuringStuckMinAge, must not have a networkd DHCP client enabled in its
// .network file, and must respect configuringRetryCooldown since its last
// stuck-configuring retry.
func (m *Manager) selectStuckConfiguring(
	eligible map[string]bool,
	linkStates map[string]networkdLinkState,
	changedIfaces, reconfDebtNames map[string]bool,
	now time.Time,
) map[string]bool {
	// Read .network files outside m.mu, and ONLY for unchanged eligible links
	// actually observed in carrier-present configuring.
	dhcpEnabled := make(map[string]bool)
	for name := range eligible {
		if changedIfaces[name] || reconfDebtNames[name] {
			continue
		}
		st, ok := linkStates[name]
		if !ok || st.Setup != "configuring" || !networkdOperationalHasCarrier(st.Operational) {
			continue
		}
		networkPath := filepath.Join(m.networkDir, filePrefix+name+".network")
		if networkFileEnablesDHCP(networkPath) {
			dhcpEnabled[name] = true
		}
	}

	stuck := make(map[string]bool)
	m.mu.Lock()
	defer m.mu.Unlock()

	for name := range m.configuringSince {
		if !eligible[name] {
			delete(m.configuringSince, name)
		}
	}
	for name := range m.configuringLastRetry {
		if !eligible[name] {
			delete(m.configuringLastRetry, name)
		}
	}

	for name := range eligible {
		if changedIfaces[name] {
			delete(m.configuringSince, name)
			delete(m.configuringLastRetry, name)
			continue
		}
		if reconfDebtNames[name] {
			delete(m.configuringSince, name)
			continue
		}
		st, ok := linkStates[name]
		if !ok || st.Setup != "configuring" || !networkdOperationalHasCarrier(st.Operational) {
			delete(m.configuringSince, name)
			delete(m.configuringLastRetry, name)
			continue
		}
		if dhcpEnabled[name] {
			delete(m.configuringSince, name)
			delete(m.configuringLastRetry, name)
			continue
		}
		since, seen := m.configuringSince[name]
		if !seen || now.Before(since) {
			if m.configuringSince == nil {
				m.configuringSince = make(map[string]time.Time)
			}
			m.configuringSince[name] = now
			continue
		}
		if now.Sub(since) < configuringStuckMinAge {
			continue
		}
		if lastRetry, retried := m.configuringLastRetry[name]; retried {
			if now.Before(lastRetry) {
				delete(m.configuringLastRetry, name)
			} else if now.Sub(lastRetry) < configuringRetryCooldown {
				continue
			}
		}
		stuck[name] = true
	}
	return stuck
}

// resetConfiguringStateOnFullPass clears stale configuring observation state
// when Apply falls back to a full reconfigure pass (debt, external reload, or
// link-state query failure) so a link just reconfigured starts a fresh dwell
// window on subsequent narrowed passes.
func (m *Manager) resetConfiguringStateOnFullPass(eligible, changedIfaces map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name := range m.configuringSince {
		delete(m.configuringSince, name)
	}
	for name := range m.configuringLastRetry {
		if !eligible[name] || changedIfaces[name] {
			delete(m.configuringLastRetry, name)
		}
	}
}

// recordConfiguringReconfigured clears configuringSince for reconfigured or
// absent links and stamps configuringLastRetry for links retried specifically
// by the #18615 stuck-configuring discriminator.
func (m *Manager) recordConfiguringReconfigured(attempted, absent []string, stuckConfiguring map[string]bool, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range absent {
		delete(m.configuringSince, name)
		delete(m.configuringLastRetry, name)
	}
	for _, name := range attempted {
		delete(m.configuringSince, name)
		if stuckConfiguring[name] {
			if m.configuringLastRetry == nil {
				m.configuringLastRetry = make(map[string]time.Time)
			}
			m.configuringLastRetry[name] = now
		}
	}
}

// procSysNetRoot is the root of the IPv4 sysctl tree. It is a package var
// (not a const) so tests can point the slow-path rp_filter handling at a
// temp-file fixture instead of the live /proc.
var procSysNetRoot = "/proc/sys/net/ipv4"

// restoreSlowPathRPFilter re-disables rp_filter on the userspace dataplane's
// slow-path TUN device after a networkctl reload. networkd resets sysctls to
// defaults (rp_filter=2) on all interfaces during reload, which breaks
// locally-originated traffic delivery via the TUN (the kernel drops packets
// whose source route doesn't point at the TUN interface).
//
// The kernel computes the effective rp_filter for a packet as
// max(conf/all/rp_filter, conf/<dev>/rp_filter), so the per-device 0 we write
// here is ignored if conf/all/rp_filter is non-zero (a common Debian/Ubuntu
// default). We do NOT mutate the host-global conf/all knob — instead, when it
// is non-zero, we emit a one-time operator-visible warning that slow-path
// reinjection will be dropped until it is lowered (#2378). This runs only on
// the reload/clear path, never per-packet.
func restoreSlowPathRPFilter() {
	// #9637 operator narrowing + #19214 reply-only TUN: delegated and host-reply
	// outlets need the same rp_filter=0 treatment — a strict filter would
	// silently drop reinjects on ingress. Names MUST stay equal to
	// nftables.HostInboundDelegatedIfname / HostInboundReplyIfname (kept as
	// literals here: importing that package would cycle networkd→nftables→
	// dataplane→networkd).
	for _, tunName := range []string{"xpf-usp0", "xpf-usp1", "xpf-usp2"} {
		restoreSlowPathRPFilterOn(tunName)
	}
}

func restoreSlowPathRPFilterOn(tunName string) {
	path := fmt.Sprintf("%s/conf/%s/rp_filter", procSysNetRoot, tunName)
	// BestEffortKernelKnob (#1894): procfs has no rename, so the
	// fsatomic writers are impossible here by construction — the direct
	// write is correct, not an oversight.
	if err := os.WriteFile(path, []byte("0"), 0644); err != nil {
		if os.IsNotExist(err) {
			// TUN may not exist (userspace DP not active) — not an error.
			return
		}
		slog.Warn("failed to restore rp_filter on slow-path TUN", "path", path, "err", err)
	}
	warnIfAllRPFilterOverrides(tunName)
}

// warnIfAllRPFilterOverrides emits a loud warning when net.ipv4.conf.all.rp_filter
// is non-zero. The kernel uses max(conf/all/rp_filter, conf/<dev>/rp_filter), so
// a non-zero conf/all knob silently drops slow-path reinjected IPv4 packets
// regardless of the per-device value (#2378). The message states the hazard from
// the all-knob directly and does NOT assert that the per-device write above
// succeeded — so it stays accurate when the per-device write failed (in which
// case the drop hazard is in fact MORE acute, and suppressing the warning would
// hide a still-relevant signal). A missing or unparsable conf/all/rp_filter is
// treated as "cannot determine" and stays quiet so a read failure never produces
// a spurious warning.
func warnIfAllRPFilterOverrides(tunName string) {
	allPath := fmt.Sprintf("%s/conf/all/rp_filter", procSysNetRoot)
	raw, err := os.ReadFile(allPath)
	if err != nil {
		return
	}
	val, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || val == 0 {
		return
	}
	slog.Warn("net.ipv4.conf.all.rp_filter is non-zero; kernel uses max(all,dev) "+
		"so slow-path reinjected IPv4 packets will be SILENTLY DROPPED until "+
		"'sysctl -w net.ipv4.conf.all.rp_filter=0' is set",
		"tun", tunName, "all_rp_filter", val, "issue", 2378)
}

// ExternalMatchSet describes non-xpf networkd [Match] rules that must remain
// outside xpf's unmanaged teardown. Apply uses a conservative supported-key
// match when other predicates are unknown; the compiler uses Matches so it
// never skips teardown based on an incomplete conjunction.
type ExternalMatchSet struct {
	rules []externalNetworkMatch
}

type externalNetworkMatch struct {
	namePatterns []string
	macPatterns  []string
	typePatterns []string
	hasName      bool
	hasMAC       bool
	hasType      bool
	unsupported  bool
}

// Matches reports whether a rule can be proven to match using only Name= and
// MACAddress=. Rules with unknown predicates are not treated as matches.
func (m ExternalMatchSet) Matches(name, mac string) bool {
	return m.matches(name, mac, false)
}

// MatchesForApply conservatively preserves the durable protection Apply had
// before external matching was shared with the compiler. When supported
// predicates match, unknown additional [Match] keys do not cause xpf to write
// an always-down unit over a potentially-owned interface.
func (m ExternalMatchSet) MatchesForApply(name, mac string) bool {
	return m.matches(name, mac, true)
}

// MatchesChildByName reports whether any external rule matches VLAN childName
// (with mac) via a child-specific positive Name= predicate (#19454). Like
// MatchesForApply, unknown [Match] keys (e.g. Driver=8021q, Path=, Kind=vlan)
// are tolerated conservatively so operator-managed VLANs are not deleted,
// while Type= is evaluated against "vlan" when present. Requiring both an
// overall Name= match (honoring !child vetoes) and at least one positive
// pattern matching childName but not parentName accepts explicit/wildcard
// child rules (Name=ge-0-0-1.999, Name=ge-0-0-1.*, Name=*.999,
// Name=ge-0-0-1 ge-0-0-1.999) while rejecting negated-parent catch-alls
// (Name=!ge-0-0-1, Name=* !ge-0-0-1) and parent-MAC-only rules.
func (m ExternalMatchSet) MatchesChildByName(childName, parentName, mac string) bool {
	for _, rule := range m.rules {
		if !rule.hasName {
			continue
		}
		if rule.hasType && !externalPatternListMatches(rule.typePatterns, "vlan") {
			continue
		}
		if !externalPatternListMatches(rule.namePatterns, childName) {
			continue
		}
		if !externalPatternListHasChildSpecificPositive(rule.namePatterns, childName, parentName) {
			continue
		}
		if rule.hasMAC && !externalMACAddressListMatches(rule.macPatterns, mac) {
			continue
		}
		return true
	}
	return false
}

func externalPatternListHasChildSpecificPositive(patterns []string, childName, parentName string) bool {
	for _, pattern := range patterns {
		if strings.HasPrefix(pattern, "!") {
			continue
		}
		if fnmatchInterfaceName(pattern, childName) && !fnmatchInterfaceName(pattern, parentName) {
			return true
		}
	}
	return false
}

func (m ExternalMatchSet) matches(name, mac string, allowUnknown bool) bool {
	for _, rule := range m.rules {
		if (rule.unsupported || rule.hasType) && !allowUnknown {
			continue
		}
		if !rule.hasName && !rule.hasMAC {
			continue
		}
		if rule.hasName && !externalPatternListMatches(rule.namePatterns, name) {
			continue
		}
		if rule.hasMAC && !externalMACAddressListMatches(rule.macPatterns, mac) {
			continue
		}
		return true
	}
	return false
}

// FindExternallyManaged reads non-xpf .network files and retains supported
// [Match] predicates. systemd applies all predicates in a section together;
// Apply conservatively ignores additional unknown keys only when at least one
// supported predicate matches, while Matches requires the complete supported
// rule to be sufficient.
//
// systemd ignores a file whose effective [Match] has no valid settings
// (#14593): an empty section, a Name=/MACAddress= reset that clears the
// last predicate, or a MACAddress= whose words are all unparseable leaves
// nothing to match, so the rule is dropped rather than treated as
// match-all. The explicit match-all spelling is Name=* (a real Name
// predicate). An all-unparsed MACAddress= is marked unsupported so
// MatchesForApply stays conservative exactly like an unknown key.
func FindExternallyManaged(dir string) ExternalMatchSet {
	var result ExternalMatchSet
	entries, err := os.ReadDir(dir)
	if err != nil {
		return result
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, filePrefix) || !strings.HasSuffix(name, ".network") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var rule externalNetworkMatch
		inMatch := false
		for _, rawLine := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				inMatch = line == "[Match]"
				continue
			}
			if !inMatch {
				continue
			}
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			switch strings.TrimSpace(key) {
			case "Name":
				if value == "" {
					rule.namePatterns = nil
					rule.hasName = false
					continue
				}
				lineNegated := strings.HasPrefix(value, "!")
				if lineNegated {
					value = value[1:]
				}
				for _, pattern := range strings.Fields(value) {
					if lineNegated {
						pattern = "!" + pattern
					}
					rule.namePatterns = append(rule.namePatterns, pattern)
				}
				rule.hasName = len(rule.namePatterns) > 0
			case "MACAddress":
				if value == "" {
					rule.macPatterns = nil
					rule.hasMAC = false
					continue
				}
				// Words are filtered with the same parser systemd
				// uses (config_parse_hw_addrs → parse_hw_addr_full
				// with expected_len 0): unparseable words are
				// dropped, IPv4/IPv6 literals are kept as 4/16-byte
				// tunnel hardware addresses (#16797). The #14701
				// per-assignment rebuild is retained: a later
				// assignment whose words are all dropped empties
				// macPatterns, so hasMAC clears and the reset is
				// visible to the gates below (systemd's set only
				// grows across non-empty assignments — its
				// reset-by-invalid-assignment shape is xpf's
				// conservative choice, kept and pinned).
				rule.macPatterns = nil
				validWords := 0
				for _, pattern := range strings.Fields(value) {
					if _, ok := parseExternalMACAddress(pattern); ok {
						rule.macPatterns = append(rule.macPatterns, pattern)
						validWords++
					}
				}
				rule.hasMAC = len(rule.macPatterns) > 0
				if validWords == 0 && !rule.hasName {
					// No valid setting remains yet: systemd would
					// ignore the file unless a later line adds a
					// valid predicate (#14593). Keep the rule
					// unsupported so Matches cannot claim it; the
					// hasName/hasMAC gate drops it if nothing
					// valid follows. An invalid MAC beside a valid
					// Name stays inert, matching master.
					rule.unsupported = true
				}
			case "Type":
				if value == "" {
					rule.typePatterns = nil
					rule.hasType = false
					continue
				}
				lineNegated := strings.HasPrefix(value, "!")
				if lineNegated {
					value = value[1:]
				}
				for _, pattern := range strings.Fields(value) {
					if lineNegated {
						pattern = "!" + pattern
					}
					rule.typePatterns = append(rule.typePatterns, pattern)
				}
				rule.hasType = len(rule.typePatterns) > 0
			default:
				rule.unsupported = true
			}
		}
		// No valid supported predicate remains: systemd ignores the
		// file, so it must not exempt any interface from teardown.
		if rule.hasName || rule.hasMAC {
			result.rules = append(result.rules, rule)
		}
	}
	return result
}

// externalPatternListMatches implements systemd's net_condition_test_strv
// (v262 src/shared/net-condition.c): exactly one leading "!" is the
// negation marker (invert = *q == '!'; q += invert) — a pattern stored
// as "!!eth1" is a NEGATED pattern "!eth1", not a veto of eth1. Any
// matching negative pattern vetoes; otherwise a positive must match if
// one exists, and an all-negative or empty pattern set matches by
// default. #16797: the #14701 "run of ! collapses" rule was wrong — the
// parser already prefixes "!" onto every word of a line-negated Name=
// (config_parse_match_ifnames), so Name=!eth0 !eth1 is stored as
// ["!eth0", "!!eth1"]; stripping one "!" leaves "!eth1", which fnmatches
// no real interface name, so eth1 is NOT vetoed and (all-negative) the
// file matches it — exactly what real networkd 262 does.
func externalPatternListMatches(patterns []string, value string) bool {
	hasPositive, positiveMatched := false, false
	for _, pattern := range patterns {
		negative := strings.HasPrefix(pattern, "!")
		if negative {
			pattern = pattern[1:]
		}
		if !negative {
			hasPositive = true
		}
		if !fnmatchInterfaceName(pattern, value) {
			continue
		}
		if negative {
			return false
		}
		positiveMatched = true
	}
	return !hasPositive || positiveMatched
}

type fnmatchNameTokenKind uint8

const (
	fnmatchNameNever fnmatchNameTokenKind = iota
	fnmatchNameLiteral
	fnmatchNameAny
	fnmatchNameStar
	fnmatchNameCharClass
)

type fnmatchNameToken struct {
	kind    fnmatchNameTokenKind
	literal rune
	class   fnmatchNameClass
}

type fnmatchNameClass struct {
	pattern      string
	contentStart int
	end          int
	negated      bool
}

// fnmatchInterfaceName implements libc fnmatch(..., flags=0) for interface
// name patterns. It deliberately does not route character classes through
// path.Match: fnmatch's first-position ] and edge-position - differ there.
func fnmatchInterfaceName(pattern, value string) bool {
	patternIndex, valueIndex := 0, 0
	starPattern, starValue := -1, -1
	for valueIndex < len(value) {
		token, next := fnmatchNameTokenAt(pattern, patternIndex)
		if token.kind == fnmatchNameStar {
			starPattern, starValue = next, valueIndex
			patternIndex = next
			continue
		}
		valueRune, valueSize := utf8.DecodeRuneInString(value[valueIndex:])
		matched := false
		switch token.kind {
		case fnmatchNameLiteral:
			matched = token.literal == valueRune
		case fnmatchNameAny:
			matched = true
		case fnmatchNameCharClass:
			var valid bool
			matched, valid = token.class.matches(valueRune)
			if !valid {
				return false
			}
		}
		if matched {
			patternIndex = next
			valueIndex += valueSize
			continue
		}
		if starPattern < 0 || starValue >= len(value) {
			return false
		}
		_, size := utf8.DecodeRuneInString(value[starValue:])
		starValue += size
		valueIndex = starValue
		patternIndex = starPattern
	}
	for patternIndex < len(pattern) {
		token, next := fnmatchNameTokenAt(pattern, patternIndex)
		if token.kind != fnmatchNameStar {
			return false
		}
		patternIndex = next
	}
	return true
}

func fnmatchNameTokenAt(pattern string, start int) (fnmatchNameToken, int) {
	if start >= len(pattern) {
		return fnmatchNameToken{kind: fnmatchNameNever}, start
	}
	switch pattern[start] {
	case '*':
		next := start + 1
		for next < len(pattern) && pattern[next] == '*' {
			next++
		}
		return fnmatchNameToken{kind: fnmatchNameStar}, next
	case '?':
		return fnmatchNameToken{kind: fnmatchNameAny}, start + 1
	case '\\':
		if start+1 >= len(pattern) {
			return fnmatchNameToken{kind: fnmatchNameNever}, len(pattern)
		}
		r, size := utf8.DecodeRuneInString(pattern[start+1:])
		return fnmatchNameToken{kind: fnmatchNameLiteral, literal: r}, start + 1 + size
	case '[':
		class, next, ok := parseFnmatchNameClass(pattern, start)
		if ok {
			return fnmatchNameToken{kind: fnmatchNameCharClass, class: class}, next
		}
		if fnmatchUnterminatedTrailingHyphenClass(pattern, start) {
			return fnmatchNameToken{kind: fnmatchNameNever}, len(pattern)
		}
		return fnmatchNameToken{kind: fnmatchNameLiteral, literal: '['}, start + 1
	default:
		r, size := utf8.DecodeRuneInString(pattern[start:])
		return fnmatchNameToken{kind: fnmatchNameLiteral, literal: r}, start + size
	}
}

func parseFnmatchNameClass(pattern string, start int) (fnmatchNameClass, int, bool) {
	i := start + 1
	class := fnmatchNameClass{pattern: pattern}
	if i < len(pattern) && (pattern[i] == '!' || pattern[i] == '^') {
		class.negated = true
		i++
	}
	class.contentStart = i
	first := true
	for i < len(pattern) {
		if pattern[i] == ']' {
			if first {
				i++
				first = false
				continue
			}
			class.end = i
			return class, i + 1, true
		}
		if pattern[i] == '\\' {
			i++
			if i >= len(pattern) {
				break
			}
			_, size := utf8.DecodeRuneInString(pattern[i:])
			i += size
			first = false
			continue
		}
		if pattern[i] == '[' && i+1 < len(pattern) && strings.ContainsRune(":.=", rune(pattern[i+1])) {
			if end := fnmatchBracketTermEnd(pattern, i, len(pattern), pattern[i+1]); end >= 0 {
				i = end + 2
				first = false
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(pattern[i:])
		i += size
		first = false
	}
	return fnmatchNameClass{}, start + 1, false
}

// glibc treats an unterminated range with no upper endpoint as no-match.
func fnmatchUnterminatedTrailingHyphenClass(pattern string, start int) bool {
	end := len(pattern) - 1
	if end-start < 2 || pattern[end] != '-' {
		return false
	}
	backslashes := 0
	for i := end - 1; i > start && pattern[i] == '\\'; i-- {
		backslashes++
	}
	if backslashes%2 != 0 {
		return false
	}
	contentStart := start + 1
	if contentStart < end && (pattern[contentStart] == '!' || pattern[contentStart] == '^') {
		contentStart++
	}
	return contentStart < end
}

func fnmatchBracketTermEnd(pattern string, start, limit int, marker byte) int {
	for i := start + 2; i+1 < limit; i++ {
		if pattern[i] == marker && pattern[i+1] == ']' {
			return i
		}
	}
	return -1
}

type fnmatchClassAtomKind uint8

const (
	fnmatchClassLiteral fnmatchClassAtomKind = iota
	fnmatchClassNamed
	fnmatchClassCollating
)

type fnmatchClassAtom struct {
	kind    fnmatchClassAtomKind
	value   rune
	start   int
	end     int
	escaped bool
}

func (class fnmatchNameClass) matches(value rune) (bool, bool) {
	matched := false
	for i := class.contentStart; i < class.end; {
		atom, next, ok := fnmatchClassAtomAt(class, i)
		if !ok {
			return false, false
		}
		if atom.kind == fnmatchClassLiteral && atom.value == '-' && !atom.escaped {
			matched = matched || value == '-'
			i = next
			continue
		}
		if atom.kind == fnmatchClassLiteral {
			hyphen, afterHyphen, hasHyphen := fnmatchClassAtomAt(class, next)
			if hasHyphen && hyphen.kind == fnmatchClassLiteral && hyphen.value == '-' && !hyphen.escaped {
				high, afterHigh, hasHigh := fnmatchClassAtomAt(class, afterHyphen)
				if hasHigh {
					if high.kind != fnmatchClassLiteral {
						return false, false
					}
					if atom.value <= high.value {
						matched = matched || atom.value <= value && value <= high.value
					}
					i = afterHigh
					continue
				}
			}
		}
		atomMatches, valid := atom.matches(class.pattern, value)
		if !valid {
			return false, false
		}
		matched = matched || atomMatches
		i = next
	}
	if class.negated {
		return !matched, true
	}
	return matched, true
}

func fnmatchClassAtomAt(class fnmatchNameClass, start int) (fnmatchClassAtom, int, bool) {
	if start >= class.end {
		return fnmatchClassAtom{}, start, false
	}
	pattern := class.pattern
	if pattern[start] == '\\' {
		start++
		if start >= class.end {
			return fnmatchClassAtom{}, start, false
		}
		value, size := utf8.DecodeRuneInString(pattern[start:])
		return fnmatchClassAtom{kind: fnmatchClassLiteral, value: value, escaped: true}, start + size, true
	}
	if pattern[start] == '[' && start+1 < class.end && strings.ContainsRune(":.=", rune(pattern[start+1])) {
		marker := pattern[start+1]
		if end := fnmatchBracketTermEnd(pattern, start, class.end, marker); end >= 0 {
			kind := fnmatchClassCollating
			if marker == ':' {
				kind = fnmatchClassNamed
			}
			return fnmatchClassAtom{kind: kind, start: start + 2, end: end}, end + 2, true
		}
	}
	value, size := utf8.DecodeRuneInString(pattern[start:])
	return fnmatchClassAtom{kind: fnmatchClassLiteral, value: value}, start + size, true
}

func (atom fnmatchClassAtom) matches(pattern string, value rune) (bool, bool) {
	switch atom.kind {
	case fnmatchClassLiteral:
		return atom.value == value, true
	case fnmatchClassNamed:
		return fnmatchPOSIXCharacterClass(pattern[atom.start:atom.end], value)
	case fnmatchClassCollating:
		content := pattern[atom.start:atom.end]
		r, size := utf8.DecodeRuneInString(content)
		if size == len(content) {
			return r == value, true
		}
		return false, false
	default:
		return false, false
	}
}

func fnmatchPOSIXCharacterClass(name string, value rune) (bool, bool) {
	if value < 0 || value > 0x7f {
		return false, true
	}
	c := byte(value)
	alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	digit := c >= '0' && c <= '9'
	switch name {
	case "alnum":
		return alpha || digit, true
	case "alpha":
		return alpha, true
	case "blank":
		return c == ' ' || c == '\t', true
	case "cntrl":
		return c < 0x20 || c == 0x7f, true
	case "digit":
		return digit, true
	case "graph":
		return c >= 0x21 && c <= 0x7e, true
	case "lower":
		return c >= 'a' && c <= 'z', true
	case "print":
		return c >= 0x20 && c <= 0x7e, true
	case "punct":
		return c >= 0x21 && c <= 0x7e && !alpha && !digit, true
	case "space":
		return c == ' ' || c >= '\t' && c <= '\r', true
	case "upper":
		return c >= 'A' && c <= 'Z', true
	case "xdigit":
		return digit || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F', true
	default:
		return false, false
	}
}

// externalMACAddressListMatches compares parsed hardware addresses.
// Unlike Name=, systemd's MACAddress= accepts address lists, not shell
// globs. Both the pattern words and the interface's address string go
// through parseExternalMACAddress, so an IPv4/IPv6 literal on either
// side compares as its raw 4/16 bytes (systemd parses MACAddress= with
// parse_hw_addr_full(word, 0, ...) — ltype 0 — which accepts the IP
// forms for tunnel hardware addresses, #16797).
func externalMACAddressListMatches(patterns []string, address string) bool {
	actual, ok := parseExternalMACAddress(address)
	if !ok {
		return false
	}
	for _, pattern := range patterns {
		candidate, ok := parseExternalMACAddress(pattern)
		if ok && bytes.Equal(candidate, actual) {
			return true
		}
	}
	return false
}

// parseExternalMACAddress parses one MACAddress= word (or an interface's
// hardware-address string) the way systemd 262's parse_hw_addr_full
// with expected_len 0 does (config_parse_hw_addrs, ltype 0): an IPv4 or
// IPv6 literal is a 4- or 16-byte hardware address (tunnel local
// addresses, e.g. ipgre's "192.0.2.1" shown by networkctl as
// c0:00:02:01); otherwise exactly 4/6/16/20-byte colon/hyphen forms, or
// the 6-byte dotted form of three variable-width 16-bit fields. Like
// systemd, a word that parses to any other length (separator-less hex)
// is dropped; the 8-group colon spelling is claimed by the IPv6 branch
// below as 16 bytes, never as 8 single bytes. A mixed-separator word
// is invalid. Negated "!" words never parse (systemd has no negation
// for MACAddress=), so they stay inert.
func parseExternalMACAddress(value string) ([]byte, bool) {
	// IPv4 literals ARE hardware addresses for tunnels: parse_hw_addr_full
	// tries in_addr_from_string(AF_INET) first when expected_len is 0,
	// so "192.0.2.1" is the 4-byte address [192 0 2 1] — the same bytes
	// as the colon form "c0:00:02:01" networkctl displays for gre1.
	// IPv6 likewise: inet_pton accepts EIGHT colon-separated hex groups
	// without "::" too — each group a 16-bit field, so
	// "52:54:00:aa:bb:cc:dd:ee" is a 16-byte IPv6-form address, not the
	// 8 single bytes its groups suggest. Return the 16 raw bytes; the
	// colon-group parser below independently accepts the same bytes
	// spelled as 16 single-byte groups, and a 6-byte caller's string
	// can never equal either form.
	if ip := net.ParseIP(value); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return []byte(ip4), true
		}
		return []byte(ip.To16()), true
	}
	// net.ParseMAC accepts separator-less hex and 8-byte EUI-64 values, but
	// systemd's MACAddress= does not accept either form. Require a separator.
	// Parse one- or two-digit colon/hyphen groups as systemd does.
	if !strings.ContainsAny(value, ":-.") {
		return nil, false
	}
	if hw, err := net.ParseMAC(value); err == nil && (len(hw) == 6 || len(hw) == 20) {
		return []byte(hw), true
	}
	// The six-byte dotted form groups bytes into three variable-width 16-bit fields.
	if strings.Contains(value, ".") {
		groups := strings.Split(value, ".")
		if len(groups) != 3 {
			return nil, false
		}
		hw := make([]byte, 6)
		for i, group := range groups {
			if len(group) == 0 || len(group) > 4 {
				return nil, false
			}
			for _, digit := range group {
				if !((digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f') || (digit >= 'A' && digit <= 'F')) {
					return nil, false
				}
			}
			n, err := strconv.ParseUint(group, 16, 16)
			if err != nil {
				return nil, false
			}
			hw[i*2] = byte(n >> 8)
			hw[i*2+1] = byte(n)
		}
		return hw, true
	}
	separator := byte(':')
	if strings.Contains(value, "-") {
		separator = '-'
	}
	groups := strings.Split(value, string(separator))
	// systemd accepts exactly 4 (IPv4 tunnel colon form, e.g.
	// c0:00:02:01), 6 (EUI-48), 16 (IPv6 tunnel colon form) or 20
	// (IPoIB) single-byte groups; every other count is dropped.
	if len(groups) != 4 && len(groups) != 6 && len(groups) != 16 && len(groups) != 20 {
		return nil, false
	}
	hw := make([]byte, len(groups))
	for i, group := range groups {
		if len(group) == 0 || len(group) > 2 {
			return nil, false
		}
		for _, digit := range group {
			if !((digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f') || (digit >= 'A' && digit <= 'F')) {
				return nil, false
			}
		}
		n, err := strconv.ParseUint(group, 16, 8)
		if err != nil {
			return nil, false
		}
		hw[i] = byte(n)
	}
	return hw, true
}

func (m *Manager) findExternallyManaged() ExternalMatchSet {
	return FindExternallyManaged(m.networkDir)
}

// sanitizeUnitValue replaces every ASCII control byte (C0 and DEL) with a
// SPACE and neutralizes a trailing backslash before a value is interpolated
// into a generated systemd unit line. Render-side belt for #1798/#10718: a
// description like "lan\nDHCP=ipv4" must not inject a directive, and a value
// ending in `\` must not continue its line into the next unit directive even
// if the commit-time validation layer were bypassed (e.g. a persisted value
// reaching the renderer ahead of the load-time sanitizer).
//
// # The consuming grammar, and why a space is the right substitute here (#6833)
//
// systemd.syntax(7) concatenates every line ending in a backslash with the
// following line, replacing the backslash and newline with a SPACE. That
// continuation is the other load-bearing byte besides NEWLINE: it can merge
// the next directive into this value.
//
// Replacing controls and a trailing backslash with a space is safe because this
// belt is applied only to free-text `Description=` fields, which systemd treats
// as text. Every structured unit field instead uses a single-token/no-control/
// no-continuation refusal before Apply builds its expected-file set; changing
// a name, address, enum or match value could bind different network state. The
// inventory test records all interpolation sinks, and behavioral #10718 cells
// pin refusal plus stale-file sweeping.
func sanitizeUnitValue(s string) string {
	s = rendersafe.ReplaceControlBytes(s, ' ')
	if strings.HasSuffix(s, "\\") {
		s = strings.TrimRight(s, "\\") + " "
	}
	return s
}

// unitTokenError reports a render-side refusal for systemd fields whose value
// must occupy exactly one whitespace-free token. Unlike descriptions, these
// fields have no safe replacement byte: changing a name, address or enum can
// silently bind different network state. The caller must refuse the interface
// before expected filenames are built so any old poisoned units are swept.
func unitTokenError(field, value string) error {
	if rendersafe.SafeUnitToken(value) {
		return nil
	}
	return fmt.Errorf("networkd: refusing %s=%q: value is not one systemd token, has control bytes, or ends in a line-continuation backslash (#10718)", field, value)
}

// renderedUnitTokenError returns the first unsafe single-token field actually
// emitted for ifc. It mirrors generator conditions: link fields are checked
// only when a .link file will be generated; bond .netdev fields are checked
// even on disabled/unmanaged rows; reference and address fields are checked
// only when the .network generator reaches them.
//
// #18605: VRFName is an internal marker for KeepMaster=yes, not a rendered
// token. pkg/routing owns the actual VRF device via netlink; do not validate
// this marker as a systemd VRF= value.
func renderedUnitTokenError(ifc InterfaceConfig) error {
	if ifc.MACAddress != "" && !ifc.Unmanaged {
		if ifc.OriginalName == "" {
			if err := unitTokenError("MACAddress", ifc.MACAddress); err != nil {
				return err
			}
		}
		if normalized := strings.ToLower(strings.TrimSpace(ifc.Speed)); normalized != "" && normalized != "auto" {
			if err := unitTokenError("BitsPerSecond", ifc.Speed); err != nil {
				return err
			}
		}
		if speed := junosSpeedToNetworkd(ifc.Speed); speed != "" {
			if err := unitTokenError("BitsPerSecond", speed); err != nil {
				return err
			}
		}
		if ifc.Duplex != "" {
			if err := unitTokenError("Duplex", ifc.Duplex); err != nil {
				return err
			}
		}
	}

	if ifc.IsBond {
		mode := ifc.BondMode
		if mode == "" {
			mode = "802.3ad"
		}
		if err := unitTokenError("Mode", mode); err != nil {
			return err
		}
		if mode != "active-backup" {
			rate := ifc.LACPRate
			if rate == "" {
				rate = "fast"
			}
			if err := unitTokenError("LACPTransmitRate", rate); err != nil {
				return err
			}
		}
	}

	if ifc.Unmanaged || ifc.Disable {
		return nil
	}
	if ifc.BondMaster != "" {
		if err := unitTokenError("Bond", ifc.BondMaster); err != nil {
			return err
		}
	}
	if ifc.BridgeMaster != "" {
		if err := unitTokenError("Bridge", ifc.BridgeMaster); err != nil {
			return err
		}
	}

	if ifc.IsVLANParent {
		for _, addr := range ifc.VLANParentAddresses {
			if err := unitTokenError("Address", addr); err != nil {
				return err
			}
		}
		return nil
	}
	for _, addr := range ifc.Addresses {
		isIPv6 := addressIsIPv6(addr)
		if (isIPv6 && ifc.DHCPv6) || (!isIPv6 && ifc.DHCPv4) {
			continue
		}
		if err := unitTokenError("Address", addr); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) generateNetdev(ifc InterfaceConfig) string {
	var b strings.Builder
	b.WriteString("# Managed by xpfd — do not edit\n")
	b.WriteString("[NetDev]\n")
	fmt.Fprintf(&b, "Name=%s\n", ifc.Name)
	b.WriteString("Kind=bond\n")
	if ifc.Description != "" {
		fmt.Fprintf(&b, "Description=%s\n", sanitizeUnitValue(ifc.Description))
	}
	if ifc.MTU > 0 {
		fmt.Fprintf(&b, "MTUBytes=%d\n", ifc.MTU)
	}
	b.WriteString("\n[Bond]\n")
	mode := ifc.BondMode
	if mode == "" {
		mode = "802.3ad"
	}
	fmt.Fprintf(&b, "Mode=%s\n", mode)
	if mode == "active-backup" {
		// Active-backup uses MII monitoring, no LACP
		b.WriteString("MIIMonitorSec=100ms\n")
	} else {
		// LACP modes (802.3ad, balance-xor, etc.)
		rate := ifc.LACPRate
		if rate == "" {
			rate = "fast"
		}
		fmt.Fprintf(&b, "LACPTransmitRate=%s\n", rate)
		b.WriteString("TransmitHashPolicy=layer3+4\n")
	}
	if ifc.MinLinks > 0 {
		fmt.Fprintf(&b, "MinLinks=%d\n", ifc.MinLinks)
	}
	return b.String()
}

func (m *Manager) generateBridgeNetdev(ifc InterfaceConfig) string {
	var b strings.Builder
	b.WriteString("# Managed by xpfd — do not edit\n")
	b.WriteString("[NetDev]\n")
	fmt.Fprintf(&b, "Name=%s\n", ifc.Name)
	b.WriteString("Kind=bridge\n")
	if ifc.Description != "" {
		fmt.Fprintf(&b, "Description=%s\n", sanitizeUnitValue(ifc.Description))
	}
	if ifc.MTU > 0 {
		fmt.Fprintf(&b, "MTUBytes=%d\n", ifc.MTU)
	}
	return b.String()
}

// LinkSpec is the pure input to RenderLink (#17042, R4-Q43-01). It carries
// exactly the fields generateLink renders, so pkg/daemon's boot-time and
// RETH rename-recovery writers — which run when no InterfaceConfig exists —
// render through the same code instead of their own stripped copies.
type LinkSpec struct {
	Name         string // [Link] Name= target
	OriginalName string // [Match] OriginalName= when non-empty
	MACAddress   string // [Match] MACAddress= when OriginalName is empty
	MTU          int    // MTUBytes= when > 0
	Speed        string // Junos speed, converted to BitsPerSecond=
	Duplex       string // "full"/"half" -> Duplex=; "auto" -> AutoNegotiation=yes
	Description  string // Description= when non-empty (control-sanitized)
}

// validateLinkSpec owns the guard ladder for both rendered .link slots
// (#17042): Name is checked as a [Match] Name= value (SafeInterfaceName +
// glob + negation), OriginalName as a [Match] OriginalName= value (same
// three, with empty meaning unset), and the MAC/speed/duplex tokens via
// renderedUnitTokenError's link arm. generateLink and RenderLink share it
// so a future belt lands once. [Link] Name= as a directive is literal
// non-match syntax, but the name ALSO becomes a [Match] Name= in the
// .network unit and a file-name component, so the match-list ladder
// applies — exactly as Apply's filter loop already enforces.
func validateLinkSpec(spec LinkSpec) error {
	if !rendersafe.SafeInterfaceName(spec.Name) {
		return fmt.Errorf("networkd: refusing interface name %q: it must be exactly one [Match] Name= pattern and may not contain control bytes or end in a backslash (systemd line continuation) (#9886/#10718)", spec.Name)
	}
	if glob := rendersafe.FirstGlobMetacharacter(spec.Name); glob != "" {
		return fmt.Errorf("networkd: refusing interface name %q: glob metacharacter %q in [Match] Name= would be interpreted as a shell-style glob and claim every matching interface (#10089)", spec.Name, glob)
	}
	if rendersafe.IsNegatedMatchPattern(spec.Name) {
		return fmt.Errorf("networkd: refusing interface name %q: a leading '!' in [Match] Name= inverts the match list, so the unit would claim every interface except the named one (#15079)", spec.Name)
	}
	if spec.OriginalName != "" && !rendersafe.SafeInterfaceName(spec.OriginalName) {
		return fmt.Errorf("networkd: refusing OriginalName %q for interface %q: it must be exactly one [Match] OriginalName= pattern and may not contain control bytes or end in a backslash (systemd line continuation) (#9886/#10718)", spec.OriginalName, spec.Name)
	}
	if spec.OriginalName != "" {
		if glob := rendersafe.FirstGlobMetacharacter(spec.OriginalName); glob != "" {
			return fmt.Errorf("networkd: refusing OriginalName %q for interface %q: glob metacharacter %q in [Match] OriginalName= would be interpreted as a shell-style glob and claim every matching interface (#10089)", spec.OriginalName, spec.Name, glob)
		}
		if rendersafe.IsNegatedMatchPattern(spec.OriginalName) {
			return fmt.Errorf("networkd: refusing OriginalName %q for interface %q: a leading '!' in [Match] OriginalName= inverts the match list, so the unit would claim every interface except the named one (#15079)", spec.OriginalName, spec.Name)
		}
	}
	if err := renderedUnitTokenError(InterfaceConfig{
		Name: spec.Name, OriginalName: spec.OriginalName, MACAddress: spec.MACAddress,
		Speed: spec.Speed, Duplex: spec.Duplex,
	}); err != nil {
		return err
	}
	return confinedInterfaceName(spec.Name)
}

// renderLinkBody renders the .link content for spec. The caller must have
// validated spec (generateLink's callers do so in Apply's filter loop;
// RenderLink does so itself).
func renderLinkBody(spec LinkSpec) string {
	var b strings.Builder
	b.WriteString("# Managed by xpfd — do not edit\n")
	b.WriteString("[Match]\n")
	if spec.OriginalName != "" {
		// RETH members: match by kernel name (PCI-based, stable across
		// reboots) because the MAC alternates between physical and virtual.
		fmt.Fprintf(&b, "OriginalName=%s\n", spec.OriginalName)
	} else {
		fmt.Fprintf(&b, "MACAddress=%s\n", spec.MACAddress)
	}
	b.WriteString("\n[Link]\n")
	fmt.Fprintf(&b, "Name=%s\n", spec.Name)
	if spec.MTU > 0 {
		fmt.Fprintf(&b, "MTUBytes=%d\n", spec.MTU)
	}
	if speed := junosSpeedToNetworkd(spec.Speed); speed != "" {
		fmt.Fprintf(&b, "BitsPerSecond=%s\n", speed)
	}
	switch spec.Duplex {
	case "full", "half":
		fmt.Fprintf(&b, "Duplex=%s\n", spec.Duplex)
	case "auto":
		b.WriteString("AutoNegotiation=yes\n")
	}
	if spec.Description != "" {
		fmt.Fprintf(&b, "Description=%s\n", sanitizeUnitValue(spec.Description))
	}
	return b.String()
}

// RenderLink validates spec and returns the exact .link content
// generateLink writes for the equivalent InterfaceConfig (#17042,
// R4-Q43-01). Pure: no I/O. This is the single renderer for the
// 10-xpf-<name>.link unit; pkg/daemon's boot writer calls it with only
// Name+OriginalName, which is also why its output gains the trailing
// newline generateLink always emitted.
func RenderLink(spec LinkSpec) (string, error) {
	if spec.OriginalName == "" && spec.MACAddress == "" {
		return "", fmt.Errorf("networkd: refusing .link for interface %q: neither OriginalName nor MACAddress is set, so the [Match] section would match nothing (#17042)", spec.Name)
	}
	if err := validateLinkSpec(spec); err != nil {
		return "", err
	}
	return renderLinkBody(spec), nil
}

// WriteUnitIfChanged writes content to dir/FilePrefix+name+suffix only if
// it differs from the existing file (#17042). It is writeIfChanged with
// the managed path built from the exported prefix, so daemon writers
// share networkd's read-compare-write instead of a second copy. For
// .link writes the error is re-prefixed "write .link" — the daemon's
// old writer returned "write .link <path>: …" and the #12718/#5842
// cells pin that substring on the fail-closed channel; other suffixes
// keep writeIfChanged's error verbatim. Returns (changed, err).
func WriteUnitIfChanged(dir, name, suffix, content string) (bool, error) {
	if err := confinedInterfaceName(name); err != nil {
		return false, err
	}
	path := filepath.Join(dir, FilePrefix+name+suffix)
	changed, err := writeIfChanged(path, content)
	if err != nil && suffix == ".link" {
		return false, fmt.Errorf("write .link %s: %w", path, errors.Unwrap(err))
	}
	return changed, err
}

func (m *Manager) generateLink(ifc InterfaceConfig) string {
	return renderLinkBody(LinkSpec{
		Name: ifc.Name, OriginalName: ifc.OriginalName, MACAddress: ifc.MACAddress,
		MTU: ifc.MTU, Speed: ifc.Speed, Duplex: ifc.Duplex, Description: ifc.Description,
	})
}

func (m *Manager) generateNetwork(ifc InterfaceConfig) string {
	var b strings.Builder
	b.WriteString("# Managed by xpfd — do not edit\n")
	b.WriteString("[Match]\n")
	fmt.Fprintf(&b, "Name=%s\n", ifc.Name)

	if ifc.Unmanaged || ifc.Disable {
		b.WriteString("\n[Link]\n")
		b.WriteString("ActivationPolicy=always-down\n")
		b.WriteString("RequiredForOnline=no\n")
		b.WriteString("\n[Network]\n")
		// The daemon binds management-class rows regardless of disable, so
		// disabled and unmanaged VRF members still need KeepMaster (#18607).
		// Keep the Bond=/Bridge= exclusion from the normal path below.
		if ifc.VRFName != "" && ifc.BondMaster == "" && ifc.BridgeMaster == "" {
			b.WriteString("KeepMaster=yes\n")
		}
		b.WriteString("DHCP=no\n")
		b.WriteString("IPv6AcceptRA=no\n")
		b.WriteString("LinkLocalAddressing=no\n")
		return b.String()
	}
	// #19356: all non-management xpf-managed .network files opt out of
	// wait-online. Active out-of-band management interfaces (fxp0 / fxp0.*
	// or explicit RequiredForOnline) stay at systemd's default
	// RequiredForOnline=yes so dedicated non-baked .deb (xpf-appliance)
	// hosts where xpf manages every NIC still have an eligible link for
	// systemd-networkd-wait-online.service (avoiding the 120s zero-link
	// timeout in systemd#31186), matching bootstrap 10-xpf-fxp0.network.
	// Data/transit links, VLAN parents, bond/bridge members, and HA
	// control/fabric links (em*, fab*) all emit RequiredForOnline=no.
	needLinkRequiredNo := !isManagementOnlineInterface(ifc)
	// VLAN/logical interfaces without a MAC-backed .link or .netdev file
	// carry their configured MTU in the .network unit. Physical interfaces
	// and generated bond/bridge devices keep their existing MTU writers.
	needLinkMTU := ifc.MTU > 0 && ifc.MACAddress == "" && !ifc.IsVLANParent && !ifc.IsBond && !ifc.IsBridge
	if needLinkRequiredNo || needLinkMTU {
		b.WriteString("\n[Link]\n")
		if needLinkRequiredNo {
			b.WriteString("RequiredForOnline=no\n")
		}
		if needLinkMTU {
			fmt.Fprintf(&b, "MTUBytes=%d\n", ifc.MTU)
		}
	}

	b.WriteString("\n[Network]\n")
	b.WriteString("IPv6AcceptRA=no\n")

	if ifc.IsVLANParent {
		b.WriteString("DHCP=no\n")
	}

	// Preserve externally-added addresses across networkctl reload /
	// reconfigure. Two owners add addresses networkd does not know about:
	// VRRP VIPs / the RETH link-local base (KeepAddresses, static class)
	// and the daemon DHCP client's lease (#14594). The daemon lease is
	// written only by pkg/dhcp applyAddress (AddrReplace with the
	// lease's kernel lifetimes, #15071), so without a keep directive an
	// ordinary reconfigure of every managed interface strips it until
	// at least T1.
	// KeepConfiguration accepts one value. A DHCP row must emit `yes`,
	// NOT `dhcp`: live systemd 262 netns probes (docs/log/14594.md)
	// show the `dhcp` class preserves only finite-lifetime foreign
	// addresses and strips a forever-lifetime one (an infinite lease
	// installs as forever, and a zero/expired lifetime installs with
	// no cacheinfo = permanent), while `static` does the mirror image.
	// Only `yes` (static+dynamic) preserves the lease in both shapes.
	if keep := keepConfigurationValue(ifc); keep != "" {
		fmt.Fprintf(&b, "KeepConfiguration=%s\n", keep)
	}

	b.WriteString("LinkLocalAddressing=ipv6\n")

	// VRF membership (#18597). The VRF is a daemon-created netlink device, so
	// `VRF=` cannot resolve and networkd would detach the link on every
	// reconfigure. KeepMaster=yes tells networkd not to touch IFLA_MASTER;
	// pkg/routing owns the binding. KeepMaster also makes networkd ignore
	// Bond=/Bridge=, so a row that names a networkd-owned bond or bridge
	// master keeps that directive instead: networkd must enslave it.
	if ifc.VRFName != "" && ifc.BondMaster == "" && ifc.BridgeMaster == "" {
		b.WriteString("KeepMaster=yes\n")
	}

	// Bond member: bind to bond master
	if ifc.BondMaster != "" {
		fmt.Fprintf(&b, "Bond=%s\n", ifc.BondMaster)
	}

	// Bridge member: bind to bridge device
	if ifc.BridgeMaster != "" {
		fmt.Fprintf(&b, "Bridge=%s\n", ifc.BridgeMaster)
	}

	// Disable IPv6 Duplicate Address Detection if configured
	if ifc.DADDisable {
		b.WriteString("IPv6DuplicateAddressDetection=0\n")
	}

	// Write static Address= lines for VLAN-parent-exempt interfaces, gating
	// each family independently on its own DHCP flag (#2986). DHCP is a
	// per-family property on the wire (DHCPv4 vs DHCPv6/PD), so a static
	// address must be suppressed ONLY for the family whose DHCP client owns
	// it — not the opposite family. The common WAN shape DHCPv4 + static
	// IPv6 (and the mirror static IPv4 + DHCPv6) previously dropped the
	// static address of the non-DHCP family because the gate keyed on
	// whole-interface (!DHCPv4 && !DHCPv6).
	if !ifc.IsVLANParent {
		// #15653: order each family's primary first within its subnet.
		// Legacy single-slot callers keep Primary first overall.
		ordered := ifc.Addresses
		if ifc.PrimaryAddressV6 != "" || ifc.PreferredAddressV6 != "" {
			ordered = orderPreferredFirstPerSubnet(ordered, ifc.PrimaryAddress)
			ordered = orderPreferredFirstPerSubnet(ordered, ifc.PrimaryAddressV6)
		} else {
			ordered = orderAddresses(ordered, ifc.PrimaryAddress)
		}
		addrs := make([]string, 0, len(ordered))
		for _, addr := range ordered {
			if addressIsIPv6(addr) {
				if ifc.DHCPv6 {
					continue
				}
			} else if ifc.DHCPv4 {
				continue
			}
			addrs = append(addrs, addr)
		}
		// #15222: preferred first within its subnet (per family, #15653).
		addrs = orderPreferredFirstPerSubnet(addrs, ifc.PreferredAddress)
		if ifc.PreferredAddressV6 != "" {
			addrs = orderPreferredFirstPerSubnet(addrs, ifc.PreferredAddressV6)
		}
		for _, addr := range addrs {
			fmt.Fprintf(&b, "Address=%s\n", addr)
		}
	}

	// #9721: a VLAN parent's OWN addresses, the VRRP advert source of a
	// VRRP-backed RETH whose untagged unit binds its instance to this device.
	// Addresses stays ignored above for a VLAN parent; only this explicit
	// field renders on one.
	if ifc.IsVLANParent {
		for _, addr := range ifc.VLANParentAddresses {
			fmt.Fprintf(&b, "Address=%s\n", addr)
		}
	}

	return b.String()
}

// isManagementOnlineInterface reports whether ifc is an active out-of-band
// management interface that should stay at systemd's default
// RequiredForOnline=yes (#19356). Unmanaged/disabled links, VLAN parents,
// bond/bridge members, data/transit links, and HA control/fabric links
// (em*, fab*) all return false and emit RequiredForOnline=no.
func isManagementOnlineInterface(ifc InterfaceConfig) bool {
	if ifc.Unmanaged || ifc.Disable || ifc.IsVLANParent || ifc.BondMaster != "" || ifc.BridgeMaster != "" {
		return false
	}
	if ifc.RequiredForOnline {
		return true
	}
	return ifc.Name == "fxp0" || strings.HasPrefix(ifc.Name, "fxp0.")
}

// keepConfigurationValue returns the single KeepConfiguration value for
// ifc, or "" when no externally-owned address needs preserving (#14594).
//
// Static class: KeepAddresses (VRRP VIPs, the RETH link-local base, a
// VLAN parent's advert source) plus any Address= line this file itself
// renders. Rendering is per-family DHCP-gated (#2986), so the
// surviving set is recomputed exactly as generateNetwork renders it; a
// DHCP-suppressed address does not count.
//
// Daemon-DHCP class: a lease address on THIS interface — DHCPv4
// always, DHCPv6 only when the client is stateful and requests IA_NA
// (nil IATypes = daemon default, which requests IA_NA). Stateless and
// PD-only DHCPv6 own no address here and must not widen the keep.
//
// Any row owning a daemon lease emits `yes`, even with no static
// class: the lease's kernel shape is lifetime-dependent (finite
// remaining lifetime, or forever for an infinite/zero lifetime), and
// neither `dhcp` nor `static` alone preserves both shapes across
// `networkctl reconfigure` (executed on systemd 262, see
// docs/log/14594.md). `yes` is the only value that covers both, and
// it also covers any static class present, so the classes compose to
// the same value.
func keepConfigurationValue(ifc InterfaceConfig) string {
	dynamic := ifc.DHCPv4 || dhcpv6OwnsAddress(ifc) || ifc.DHCPv6PDTarget
	if dynamic {
		return "yes"
	}
	static := (ifc.KeepAddresses && hasRenderedStaticAddress(ifc)) || ifc.KeepForeignStatic
	if static {
		return "static"
	}
	return ""
}

// hasRenderedStaticAddress reports whether generateNetwork renders at
// least one static Address= for ifc.
func hasRenderedStaticAddress(ifc InterfaceConfig) bool {
	if ifc.IsVLANParent {
		return len(ifc.VLANParentAddresses) > 0
	}
	for _, addr := range ifc.Addresses {
		if addressIsIPv6(addr) {
			if ifc.DHCPv6 {
				continue
			}
		} else if ifc.DHCPv4 {
			continue
		}
		return true
	}
	return false
}

// dhcpv6OwnsAddress reports whether ifc's DHCPv6 client installs an
// IA_NA address on this interface (pkg/dhcp parseV6Reply wantNA rule).
func dhcpv6OwnsAddress(ifc InterfaceConfig) bool {
	if !ifc.DHCPv6 || ifc.DHCPv6Stateless {
		return false
	}
	if len(ifc.DHCPv6IATypes) == 0 {
		return true
	}
	for _, t := range ifc.DHCPv6IATypes {
		if t == "ia-na" {
			return true
		}
	}
	return false
}

// junosSpeedToNetworkd converts the shared Junos Mbps value to networkd's
// numeric BitsPerSecond representation. `auto` and unsupported values have
// no fixed rate and intentionally produce no directive.
func junosSpeedToNetworkd(speed string) string {
	mbps, ok := config.InterfaceSpeedMbps(speed)
	if !ok {
		return ""
	}
	return strconv.FormatUint(mbps*1_000_000, 10)
}

// addressIsIPv6 reports whether a CIDR address string (e.g.
// "2001:db8::1/64" or "10.0.1.10/24") is IPv6. An IPv6 literal always
// contains a colon and an IPv4 literal never does, so a colon test
// classifies the family without a full netip parse — keeping the static
// render allocation-free and tolerant of zone-id suffixes.
func addressIsIPv6(addr string) bool {
	return strings.Contains(addr, ":")
}

// orderAddresses returns a copy of addrs with primaryAddr first (if set and present).
func orderAddresses(addrs []string, primaryAddr string) []string {
	if primaryAddr == "" || len(addrs) <= 1 {
		return addrs
	}
	ordered := make([]string, 0, len(addrs))
	found := false
	for _, a := range addrs {
		if a == primaryAddr {
			found = true
		} else {
			ordered = append(ordered, a)
		}
	}
	if found {
		ordered = append([]string{primaryAddr}, ordered...)
	}
	return ordered
}

// subnetKey15222 returns the masked network of a CIDR address, or "" when
// the address cannot be parsed (such addresses keep config order and
// never match a preferred subnet).
func subnetKey15222(addr string) string {
	_, ipNet, err := net.ParseCIDR(addr)
	if err != nil || ipNet == nil {
		return ""
	}
	return ipNet.String()
}

// orderPreferredFirstPerSubnet returns addrs with preferred moved to the
// front of its own subnet group, preserving every other address's
// relative order (#15222). Primary ordering has already run, so a
// primary that is also preferred stays first overall; a distinct
// primary keeps the global head and the preferred leads only its subnet.
func orderPreferredFirstPerSubnet(addrs []string, preferred string) []string {
	if preferred == "" || len(addrs) <= 1 {
		return addrs
	}
	key := subnetKey15222(preferred)
	if key == "" {
		return addrs
	}
	idx := -1
	firstInSubnet := -1
	for i, a := range addrs {
		if subnetKey15222(a) != key {
			continue
		}
		if firstInSubnet < 0 {
			firstInSubnet = i
		}
		if a == preferred {
			idx = i
		}
	}
	if idx < 0 || idx == firstInSubnet {
		return addrs
	}
	ordered := make([]string, 0, len(addrs))
	ordered = append(ordered, addrs[:firstInSubnet]...)
	ordered = append(ordered, preferred)
	for i, a := range addrs[firstInSubnet:] {
		if firstInSubnet+i == idx {
			continue
		}
		ordered = append(ordered, a)
	}
	return ordered
}

// writeIfChanged writes content to path only if the content differs from
// the existing file. It returns (changed, err): changed is true when the
// file was actually written, and err is non-nil when the write failed.
//
// A write failure (read-only /etc, full disk, EACCES, blocked path) MUST
// propagate so Apply can fail the commit (#2987) — fail-closed posture.
// Previously the error was logged and swallowed as changed=false, which a
// caller could not distinguish from "nothing changed", so the commit
// succeeded while the kernel kept stale link/address/VRF state.
func writeIfChanged(path, content string) (bool, error) {
	existing, err := os.ReadFile(path)
	if err == nil && string(existing) == content {
		return false, nil
	}

	// AtomicGeneratedConfig (#1894): .link/.network snippets are
	// regenerated on boot/apply — keep them un-torn for networkd, but
	// never pay an fsync on this hot apply path (many small files per
	// reconcile).
	if err := fsatomic.WriteFileAtomic(path, []byte(content), 0644); err != nil {
		slog.Warn("failed to write networkd file", "path", path, "err", err)
		return false, fmt.Errorf("write %s: %w", path, err)
	}

	slog.Info("wrote networkd file", "path", path)
	return true, nil
}

// confinedInterfaceName reports whether name can stand as a single file-name
// component under the managed networkd directory (#9494). An empty name, or one
// containing a path separator or NUL, cannot.
func confinedInterfaceName(name string) error {
	if name == "" || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("networkd: refusing interface name %q: it cannot be a file name inside the managed directory (#9494)", name)
	}
	return nil
}
