package daemon

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/vishvananda/netlink"
)

// #5275 — the transit-forwarding fail-closed gate.
//
// THE DEFECT. A successful config COMPILE followed by a dataplane ARM
// failure used to leave the box an open router. #1960/#1993 fail closed on
// a compile failure only; an arm failure (`rt.Start` → LoadUserspaceShim,
// or a retired-backend construction error) took a different branch that
// logged "running in config-only mode", cleared the dataplane cell, and
// fell through to transit forwarding ON regardless: the original unconditional
// writer and apply-tail writer opened the kernel before XDP attachment was
// proven. With the AF_XDP shim absent or detached, nothing adjudicates
// transit — and this repo installs no nftables `hook forward` chain at all
// (the host-inbound tables are `hook input`), so the kernel routed transit
// under no policy whatsoever. A firewall whose dataplane failed to arm became
// a plain Linux router, and a booting dataplane briefly did the same.
//
// THE GATE. Kernel transit forwarding is conditional on BOTH the dataplane
// having successfully started and the kernel reporting at least one live XDP
// link. `ip_forward` / `ipv6.conf.all.forwarding` are 1 only while that
// predicate is true. The periodic kernel-truth tick is authoritative; writer
// notifications only wake an earlier recount.
//
// The gate closes on every arm failure, deliberate non-arm, detach, and
// uncertain count. A successful Start therefore leaves forwarding closed
// until a fresh kernel count proves an XDP link; this prevents the boot window
// addressed by #9725 while preserving a live dataplane's kernel paths.
//
// WHAT IS *NOT* CLOSED. Management stays up on purpose (#1960 no-brick):
// `ip_forward` governs FORWARDED packets only, so locally-terminated
// traffic — SSH, the gRPC/REST/CLI surfaces, the cluster heartbeat, DHCP —
// is untouched, as is the `hook input` host-inbound enforcement. The
// FRR/VRRP/RG-ownership half of #5275 (an unarmed node should also
// relinquish routing adjacencies and RG mastership) is HA-coupled, owes a
// `test-failover` smoke, and is deliberately NOT in this gate; likewise the
// full transit barrier in docs/research/5275-arm-failclosed/plan.md §6
// (inet FORWARD drop + bridge-family barrier + flowtable disable).
//
// #7191 added the nftables legs. The closed gate has BOTH the `ip_forward=0`
// sysctl and an unconditional forward-hook DROP in the inet AND bridge
// families (pkg/nftables/transit_barrier.go). #10302 extends the same owning
// boundary to the armed/open state: the forward hook remains policy-DROP and
// admits only the runtime-owned XDP links plus the daemon-owned adjudicated
// reinjection TUN. The bridge leg matters because `ip_forward` does not govern
// bridged frames at all, and this repo creates bridge domains.
//
// The plan's third leg, a flowtable disable, is a NO-OP today and is
// deliberately unwritten: xpf creates no flowtable, so there is nothing to
// flush. TestNoFlowtableIsEverCreated7191 pins that assumption so this
// sentence cannot rot into a false claim.
//
// The armed fence is installed before the transit sysctls are raised. If the
// fence cannot be installed, the sysctls remain zero. A closed-gate transition
// always restores the unconditional barrier before closing sysctls, so a stale
// pinhole set cannot survive a detach race.
//
// #19355 IPv6 Router-flag preservation: writing 0 to
// /proc/sys/net/ipv6/conf/all/forwarding clears idev->cnf.forwarding on every
// interface, making the Linux kernel answer solicited NUD Neighbor
// Solicitations with Router=0 so RFC 4861 §7.2.5 hosts delete the firewall
// from their Default Router List until the next unsolicited RA (up to 600s).
// During temporary runtime closed-gate windows while the dataplane is armed
// (helper restart/respawn or transient zero attached XDP links), once the
// unconditional inet+bridge nftables forward-DROP barrier is installed without
// error, ip_forward is driven to 0 while ipv6.conf.all.forwarding is preserved
// (never raised while closed) so Router=1 NAs continue while zero IPv6 transit
// can forward. Disarmed/unarmed/boot/shutdown states and any barrier install
// failure (including missing bridge family or nil installer) still fail closed
// to ipv6.conf.all.forwarding=0. Whenever ipv6.conf.all.forwarding transitions
// 0 -> 1 on reopen, d.ra.ResendBurst() runs outside transitGateMu so hosts
// recover their default route immediately.
//
// #7191 added the post-attach arm-coverage proof. Coverage still gates the
// arm bit, while #9725 additionally requires a fresh kernel XDP-link census
// before opening the transit knobs.
//
// The AF_XDP fast path does not need `ip_forward` at all — measured in
// docs/image-validation.md ("Discriminator — this is the xpf dataplane, not the
// guest kernel"): with the transit sysctls at 0 on the appliance, ping stayed
// at 0% loss and iperf3 moved 4.29 Gbit/s (v4) / 3.02 Gbit/s (v6). The only
// kernel-forwarded pinholes are the explicit ownership paths above; route-based
// XFRM plaintext and arbitrary leave-alone transit remain dropped.
// ipv4ForwardSysctlPath / ipv6ForwardSysctlPath are the two kernel knobs
// that decide whether the kernel routes TRANSIT packets. They are the ONLY
// two sysctls the arm gate owns — host posture (accept_ra, l3mdev_accept,
// accept_local) does not admit transit on its own and stays unconditional.
//
// Package vars, not consts, for the same reason sshKnownHostsPath is one
// (daemon_system.go): tests drive the gate against a temp dir instead of
// /proc. Never reassigned in production.

// attachedXDPIfindexSource is the provenance-bearing runtime capability used
// by the armed forward fence. It intentionally exposes the tracked xpf link
// set, not a global netlink "any XDP" scan: an unrelated XDP program on a
// leave-alone NIC is not an xpf policy proof.
type attachedXDPIfindexSource interface {
	AttachedXDPIfindexes() []int
}

type attachedXDPFenceLease interface {
	WithAttachedXDPFence(func([]int) error) error
}

// transitFenceLinkList is a test seam around the kernel name lookup. Production
// uses netlink's live list; tests supply links whose ifindexes and types model
// owned, unmanaged, and lookalike devices without changing kernel state.
var transitFenceLinkList = netlink.LinkList

// armedTransitFenceSpec resolves the only ingress pinholes permitted while
// armed:
//   - tracked runtime XDP links whose kernel names still resolve;
//   - the daemon-owned xpf-usp1 delegated slow-path TUN, but only when the
//     queue classifier has set the adjudicated skb mark.
//
// xpf-usp1 is a deliberate residual: both adjudicated xfrm reinjects and
// delegated traffic arrive with the same iifname. The queue-index classifier
// marks only the adjudicated queue; the fence always requires the interface
// and exact mark conjunction. xpf-usp0 is LocalDelivery/gated-only and is not
// a FORWARD pinhole.
//
// Missing capability, an unknown ifindex alongside another resolved ifindex, or
// a mismatched link type all produce fewer pinholes, never a broader one. If
// every supplied tracked ifindex is unknown, or kernel link enumeration fails,
// arming is fatal and leaves the gate closed. Direct route-based IPsec plaintext
// arrives on its daemon-owned xfrmi and remains absent from the allowlist;
// kernel-XFRM reinjection instead arrives through the marked xpf-usp1 queue.
func (d *Daemon) armedTransitFenceSpec() (xnft.ForwardFenceSpec, error) {
	var ifindexes []int
	if src, ok := d.dataplane().(attachedXDPIfindexSource); ok && src != nil {
		ifindexes = src.AttachedXDPIfindexes()
	}
	return d.armedTransitFenceSpecForIfindexes(ifindexes)
}

func (d *Daemon) armedTransitFenceSpecForIfindexes(ifindexes []int) (xnft.ForwardFenceSpec, error) {
	tracked := make(map[int]struct{}, len(ifindexes))
	for _, ifindex := range ifindexes {
		if ifindex > 0 {
			tracked[ifindex] = struct{}{}
		}
	}
	links, err := transitFenceLinkList()
	if err != nil {
		return xnft.ForwardFenceSpec{}, fmt.Errorf("resolve armed transit fence interfaces: %w", err)
	}
	names := make([]string, 0, len(tracked))
	marked := make([]xnft.ForwardFenceMark, 0, 1)
	resolvedTracked := false
	for _, link := range links {
		if link == nil || link.Attrs() == nil {
			continue
		}
		attrs := link.Attrs()
		if _, ok := tracked[attrs.Index]; ok {
			if attrs.Name != xnft.HostInboundDelegatedIfname {
				names = append(names, attrs.Name)
			}
			delete(tracked, attrs.Index)
			resolvedTracked = true
		}
		if attrs.Name != xnft.HostInboundDelegatedIfname {
			continue
		}
		tun, ok := link.(*netlink.Tuntap)
		if ok && tun.Mode == netlink.TUNTAP_MODE_TUN {
			marked = append(marked, xnft.ForwardFenceMark{
				Ifname: attrs.Name,
				Mark:   xnft.AdjudicatedTransitMark,
				Mask:   xnft.AdjudicatedTransitMarkMask,
			})
		}
	}
	if len(ifindexes) > 0 && !resolvedTracked {
		return xnft.ForwardFenceSpec{}, fmt.Errorf(
			"resolve armed transit interfaces: none of %d tracked XDP ifindexes found",
			len(ifindexes))
	}
	sort.Strings(names)
	out := names[:0]
	for _, name := range names {
		if name == "" || (len(out) > 0 && out[len(out)-1] == name) {
			continue
		}
		out = append(out, name)
	}
	return xnft.ForwardFenceSpec{AllowedIfnames: out, AllowedMarks: marked}, nil
}

var (
	ipv4ForwardSysctlPath = "/proc/sys/net/ipv4/ip_forward"
	ipv6ForwardSysctlPath = "/proc/sys/net/ipv6/conf/all/forwarding"
	// transitOwnershipRecordFile records, durably, that this host's transit
	// forwarding posture is xpf-owned (#14620) together with the sysctl
	// values observed just before the gate first wrote them. It lives in
	// /var/lib/xpf (package-derived runtime state, purged by postrm) and
	// NOT in /etc/xpf, which postrm never touches. postrm restores the
	// recorded priors ONLY when this file is present; on a host where the
	// daemon never latched ownership the file never exists and postrm
	// leaves the sysctls untouched. A package var for tests.
	transitOwnershipRecordFile = "/var/lib/xpf/transit-gate-owned"
)

// transitForwardSysctlPaths is the single source of truth for the gated
// knob set. The gate is the sole writer of these transit knobs; host posture
// remains separate and is applied by applyHostForwardingPosture.
func transitForwardSysctlPaths() []string {
	return []string{ipv4ForwardSysctlPath, ipv6ForwardSysctlPath}
}

// transitGatePriorValues reads the current transit sysctls for the
// ownership record. Missing/unreadable knobs record "1": postrm's restore
// is best-effort and an unknown prior must not strand transit CLOSED on an
// owned host after package removal (the pre-#14620 behaviour there).
func transitGatePriorValues() (ipv4, ipv6 string) {
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			return "1"
		}
		if v := strings.TrimSpace(string(b)); v == "0" || v == "1" {
			return v
		}
		return "1"
	}
	return read(ipv4ForwardSysctlPath), read(ipv6ForwardSysctlPath)
}

// recordTransitGateOwnership persists the #14620 ownership record the first
// time ownership latches in this daemon lifetime. It MUST run before the
// gate's first sysctl write so the recorded priors are the host's own
// pre-xpf values. Best-effort: a failed write is logged and the gate still
// actuates (fail-closed posture outranks removal-time restoration); an
// existing record is never overwritten, so priors survive restarts.
func recordTransitGateOwnership() {
	if _, err := os.Stat(transitOwnershipRecordFile); err == nil {
		return
	}
	v4, v6 := transitGatePriorValues()
	content := fmt.Sprintf("ipv4=%s\nipv6=%s\n", v4, v6)
	if err := fsatomic.WriteFileDurable(transitOwnershipRecordFile, []byte(content), 0o644); err != nil {
		slog.Warn("failed to record transit-gate ownership for postrm restore",
			"path", transitOwnershipRecordFile, "err", err)
	}
}

// shouldManageTransitGate limits the persistent kernel forwarding fence to
// appliance images and hosts with a committed xpf configuration. A package
// install on a foreign, never-committed host must leave its existing kernel
// forwarding posture alone. Once ownership is established it remains latched
// for this daemon lifetime so a first-commit rollback cannot re-open transit.
func (d *Daemon) shouldManageTransitGate() bool {
	if d == nil {
		return false
	}
	if d.transitGateOwned.Load() {
		return true
	}
	if _, err := os.Stat(applianceMarkerFile); err == nil {
		d.transitGateOwned.Store(true)
		recordTransitGateOwnership()
		return true
	}
	if d.store != nil && d.store.FirstCommitTeardownOwed() {
		d.transitGateOwned.Store(true)
		recordTransitGateOwnership()
		return true
	}
	if d.store != nil && d.store.EverCommitted() {
		d.transitGateOwned.Store(true)
		recordTransitGateOwnership()
		return true
	}
	if d.dataplaneArmed.Load() {
		d.transitGateOwned.Store(true)
		recordTransitGateOwnership()
		return true
	}
	return false
}

// removeUnownedBootTransitBarrier15147 releases a boot-installed transit
// barrier on a host xpf does not own (#15147). The pre-networkd unit
// installs the forward DROP unconditionally, but on a foreign,
// never-committed host that barrier would otherwise drop all routed and
// bridged forwarding for the whole uptime: the daemon's #10733 gate never
// actuates there, so nothing ever removes it. Called once during bring-up,
// before the transit policy is applied; it acts only when the daemon does
// not manage the gate AND the read-only on-disk probe confirms no durable
// ownership either. Any installer failure is logged, never fatal: the
// daemon brings up management regardless (#1960 no-brick).
func (d *Daemon) removeUnownedBootTransitBarrier15147() {
	if d == nil || d.shouldManageTransitGate() {
		return
	}
	configFile := ""
	if d.store != nil {
		configFile = d.store.ConfigPath()
	}
	if configstore.TransitGateOwnedOnDisk(configFile) {
		return
	}
	if nftInst() == nil {
		return
	}
	if err := nftInst().RemoveTransitBarrier(); err != nil {
		slog.Warn("failed to remove unowned boot transit barrier; foreign-host forwarding stays fenced until the barrier is removed",
			"err", err)
		return
	}
	slog.Info("removed boot transit barrier on unowned host; existing kernel forwarding posture preserved")
}

// InputGateOwnedOnDisk reports, READ-ONLY, whether durable on-disk state
// proves xpf owns this host's input posture (#16458): the appliance marker
// file, or a committed/history-bearing config DB under the store's
// .configdb directory. Unlike TransitGateOwnedOnDisk (a transit-posture
// probe over a raw config path), this probe is store-based because the
// bootstrap input path already holds the loaded store. It never creates,
// chmods, or sweeps the .configdb directory. Absent state reads unowned;
// a present-but-unreadable marker or an unreadable committed bit reads
// owned (fail-closed), mirroring TransitGateOwnedOnDisk.
func InputGateOwnedOnDisk(d *Daemon) bool {
	if d == nil {
		return false
	}
	if _, err := os.Stat(applianceMarkerFile); err == nil {
		return true
	}
	if d.store == nil {
		return false
	}
	configFile := d.store.ConfigPath()
	if configFile == "" {
		return false
	}
	return configstore.TransitGateOwnedOnDisk(configFile)
}

// ownsInputBarrier16458 reports whether xpf owns the early-input barrier on
// this host (#16458), reusing the #10733 transit-ownership predicate
// (shouldManageTransitGate latch) plus the read-only on-disk probe. An
// owned host must keep the #10751 fail-closed bootstrap posture: the boot
// barrier and its lifeline-admitting variant belong to the appliance/
// committed box, not to external state to release.
func (d *Daemon) ownsInputBarrier16458() bool {
	if d == nil {
		return false
	}
	if d.shouldManageTransitGate() {
		return true
	}
	if d.store != nil && d.store.FirstCommitTeardownOwed() {
		return true
	}
	return InputGateOwnedOnDisk(d)
}

// removeUnownedBootInputBarrier16458 releases the boot-installed early
// input barrier on a host xpf does not own (#16458), the input twin of
// removeUnownedBootTransitBarrier15147. The pre-networkd unit
// (xpf-input-closed.service) installs the inet input DROP before networkd
// on every boot and debian/xpf.postinst enables it --now on fresh install;
// on a foreign, never-committed host the daemon's bootstrap lifeline guard
// admits only em0/fab0/fab1/fxp0 plus the default-route NIC, dropping new
// inbound connections to host services on every other NIC, bridge and VPN
// interface persistently across reboots. Nothing else releases the input
// barrier on an unowned host, so during bring-up it is removed instead of
// swapped for the lifeline guard when the host reads unowned. An owned
// host (appliance marker, a committed store, or durable ownership on disk)
// keeps the existing fail-closed posture. Any removal failure is logged,
// never fatal: the daemon brings up management regardless (#1960
// no-brick); the release is attempted once per bootstrap entry and never
// falls back to installing the guard.
func (d *Daemon) removeUnownedBootInputBarrier16458() bool {
	removed, _ := d.removeUnownedBootInputBarrier16458Status()
	return removed
}

func (d *Daemon) removeUnownedBootInputBarrier16458Status() (bool, error) {
	if d == nil || d.ownsInputBarrier16458() || nftInst() == nil {
		return false, nil
	}
	if err := nftInst().RemoveEarlyInputBarrier(); err != nil {
		if errors.Is(err, errHostAuthStaleOwner14969) {
			return false, err
		}
		slog.Warn("failed to remove unowned boot input barrier; foreign-host services on non-lifeline NICs stay fenced until the barrier is removed",
			"err", err)
		return false, err
	}
	slog.Info("removed boot input barrier on unowned host; existing host input posture preserved")
	return true, nil
}

// writeTransitForwardSysctlsTracked drives the kernel transit-forwarding
// sysctls and reports whether ipv6.conf.all.forwarding transitioned 0 -> 1.
// When on is false and preserveIPv6 is true (permitted only while armed with
// an active unconditional inet+bridge forward-DROP barrier, #19355),
// ipv4 ip_forward is still driven to 0 while ipv6.conf.all.forwarding is left
// untouched so solicited NUD NAs keep Router=1 without allowing IPv6 transit.
//
// BestEffortKernelKnob per docs/engineering-style.md "Persistence classes":
// procfs has no rename, so the atomic writers are impossible by construction
// and the write goes through fsatomic.WriteKernelKnob (#17068), whose
// read-compare is load-bearing, not an optimisation: writing
// /proc/sys/net/ipv4/ip_forward resets the per-device configuration
// parameters to their forwarding-dependent defaults, so a no-op rewrite on
// every apply tail would clobber knobs a previous step set.
//
// A write failure is logged and skipped rather than propagated: this runs on
// boot and apply-tail paths that must not brick management, and the caller
// has already made the arm decision. The failure direction that matters is
// "could not close transit", which is why it is a Warn on a line that names
// the value it failed to set.
func writeTransitForwardSysctlsTracked(on, preserveIPv6 bool) (ipv6Raised bool) {
	want := "0"
	if on {
		want = "1"
	}
	for _, path := range transitForwardSysctlPaths() {
		if !on && preserveIPv6 && path == ipv6ForwardSysctlPath {
			continue
		}
		changed, err := fsatomic.WriteKernelKnob(path, want)
		if err != nil {
			slog.Warn("failed to set kernel transit-forwarding sysctl",
				"path", path, "value", want, "err", err)
			continue
		}
		if on && path == ipv6ForwardSysctlPath && changed {
			ipv6Raised = true
		}
	}
	applyNoRedirectsPosture()
	return ipv6Raised
}

// writeTransitForwardSysctls drives both transit knobs to on/off.
func writeTransitForwardSysctls(on bool) {
	writeTransitForwardSysctlsTracked(on, false)
}

// transitGateRABurstFn triggers an immediate unsolicited RA burst after
// ipv6.conf.all.forwarding transitions 0 -> 1 so RFC 4861 hosts that saw a
// Router=0 NA during a fail-closed window restore their default route without
// waiting up to 600s (#19355). Package var so unit tests can observe reopen
// bursts without opening real ICMPv6 sockets.
var transitGateRABurstFn = func(d *Daemon) {
	if d != nil && d.ra != nil {
		d.ra.ResendBurst()
	}
}

func (d *Daemon) resendRABurstAfterTransitReopen(stage string) {
	if d == nil || !d.dataplaneArmed.Load() || d.directVIPShuttingDown.Load() {
		return
	}
	slog.Info("transit gate reopened IPv6 forwarding; triggering RA burst", "stage", stage)
	transitGateRABurstFn(d)
}

// dataplaneDisarmOrigin classifies why dataplaneArmed is false (#19118).
// Only dataplaneDisarmApplyCoverage is eligible for apply-boundary recovery;
// boot/Start failures, deliberate not-armed states, rxvlan quarantines, and
// the initial never-armed zero value stay strictly latched against apply
// recovery.
type dataplaneDisarmOrigin uint32

const (
	dataplaneDisarmNone dataplaneDisarmOrigin = iota
	dataplaneDisarmStartOrFatal
	dataplaneDisarmNotArmed
	dataplaneDisarmRxVlan
	dataplaneDisarmApplyCoverage
)

// DataplaneArmed reports whether the runtime dataplane has been successfully
// started in this daemon's lifetime. Kernel transit additionally requires a
// kernel-truth XDP-link count and, for userspace runtimes, a live helper
// supervisor; transit_gate_tick_9725.go continuously re-evaluates both.
func (d *Daemon) DataplaneArmed() bool { return d.dataplaneArmed.Load() }

// markDataplaneArmedLocked sets the armed state and re-evaluates the transit
// gate and synthetic RG election debt. Caller holds d.transitGateMu and must
// invoke resendRABurstAfterTransitReopen outside the lock when ipv6Raised is
// true (#19355).
func (d *Daemon) markDataplaneArmedLocked(stage string) (opened, ipv6Raised bool) {
	d.dataplaneArmed.Store(true)
	d.dataplaneDisarmOrigin.Store(uint32(dataplaneDisarmNone))
	kernelReady := d.attachedXDPLinks() > 0
	helperRunning, crashLooping := d.helperSupervisorState()
	notReady := d.helperElectionNotReady()
	opened, ipv6Raised = d.writeTransitGateStatusLocked(stage, kernelReady && helperRunning)
	// F2: a dead non-looping helper must not wipe a fenced arm debt (the
	// old `!helperRunning || opened` disjunct reported dataplaneReady=true
	// whenever the helper was down — fail-open). Preserve the arm bit, but
	// only for an intentional stop: since #18697 an unexpected exit, or a
	// helper not yet armed and healthy after one, or a wedge (#18685),
	// installs debt.
	if !helperRunning && !crashLooping && !notReady {
		d.applyTransitElectionDebtKeepArm(false, false, true)
	} else {
		d.applyTransitElectionDebt(kernelReady && opened && !notReady, crashLooping)
	}
	return opened, ipv6Raised
}

// markDataplaneArmed records a successful Start (or owning-boundary recovery).
// It leaves the transit gate closed until both the kernel proves a live XDP
// link and any userspace helper is alive; first ApplyConfig or the
// supervisor/link wake opens it.
func (d *Daemon) markDataplaneArmed(stage string) {
	if d == nil || !d.shouldManageTransitGate() {
		return
	}
	d.transitGateMu.Lock()
	opened, ipv6Raised := d.markDataplaneArmedLocked(stage)
	d.transitGateMu.Unlock()
	if ipv6Raised {
		d.resendRABurstAfterTransitReopen(stage)
	}
	slog.Info("dataplane armed; transit gate re-evaluated", "stage", stage,
		"kernel_transit_open", opened)
}

// rearmDataplaneFromApply re-arms a node whose disarm came ONLY from an
// apply-stage coverage failure (#19118). Re-verifies the disarm origin and ALL
// apply-boundary re-arm preconditions atomically under transitGateMu (every
// check is lock-free or leaf-locked, never acquiring userspace Manager.mu) so
// a concurrent shutdown, reset, Start failure, rxvlan quarantine, helper exit,
// XSK reset, or member-shim loss cannot race past the gate.
func (d *Daemon) rearmDataplaneFromApply(stage string) bool {
	if d == nil || !d.shouldManageTransitGate() {
		return false
	}
	d.transitGateMu.Lock()
	if d.dataplaneArmed.Load() ||
		dataplaneDisarmOrigin(d.dataplaneDisarmOrigin.Load()) != dataplaneDisarmApplyCoverage {
		d.transitGateMu.Unlock()
		return false
	}
	if ok, reason := d.applyRearmPreconditionsMet(); !ok {
		d.transitGateMu.Unlock()
		slog.Info("apply re-arm withheld under transit gate lock",
			"stage", stage, "reason", reason)
		return false
	}
	opened, ipv6Raised := d.markDataplaneArmedLocked(stage)
	d.transitGateMu.Unlock()
	if ipv6Raised {
		d.resendRABurstAfterTransitReopen(stage)
	}
	slog.Info("dataplane armed; transit gate re-evaluated", "stage", stage,
		"kernel_transit_open", opened)
	return true
}

// applyTransitElectionDebt mirrors kernel dataplane readiness and persistent
// helper crash-loop state into their independent synthetic monitor debts.
// Kernel/XDP-not-ready debt remains sub-total (weight 1) so standalone nodes
// stay eligible; a helper crash loop uses full debt to resign even a
// non-preempt incumbent. With arm debt on a data RG (RG0 is excluded), a
// greater-raw-weight peer that wins receiver effective-priority/node-ID
// ordering can take over (#12164). Both
// transitions share one RG snapshot per gate pass.
// MAJOR-2: RG0 (config authority, no data VIP) is EXCLUDED from crash-loop
// resignation. Full debt on every GroupState incl. RG0 → weight 0 →
// secondary everywhere → ConfirmPendingOnDemotion + SetClusterReadOnly →
// EnterConfigure read-only + pending commit-confirmed auto-confirm; on a
// lone node that locks config with no owner anywhere (dual-crash-loop:
// neither node owns anything). RG0 stays primary/writable so the operator
// can always repair the loop in-band; data RGs still resign.
func (d *Daemon) applyTransitElectionDebt(dataplaneReady, crashLooping bool) {
	d.applyTransitElectionDebtKeepArm(dataplaneReady, crashLooping, false)
}

// applyTransitElectionDebtKeepArm is applyTransitElectionDebt with the arm-debt
// bit preserved when keepArm is set (F2: a non-looping dead helper must leave
// unrelated arm debt exactly as it is — neither install nor wipe). The
// crash-loop bit always follows its input.
func (d *Daemon) applyTransitElectionDebtKeepArm(dataplaneReady, crashLooping, keepArm bool) {
	if d.cluster == nil {
		return
	}
	// #19169: monitor failures only, so no transfer-readiness callbacks. This
	// debt is what moves the RGs off a sick helper; it must not wait on
	// routing and FRR probes.
	for _, rg := range d.cluster.MonitorFailuresByGroup() {
		hasArmDebt, hasCrashLoopDebt := false, false
		for _, iface := range rg.MonitorFails {
			switch iface {
			case cluster.DataplaneArmMonitorIface:
				hasArmDebt = true
			case cluster.HelperCrashLoopMonitorIface:
				hasCrashLoopDebt = true
			}
		}
		if !keepArm {
			wantArmDebt := !dataplaneReady
			if hasArmDebt != wantArmDebt {
				d.cluster.SetMonitorWeight(rg.GroupID, cluster.DataplaneArmMonitorIface,
					wantArmDebt, cluster.DataplaneArmMonitorCost)
			}
		}
		wantCrashLoopDebt := crashLooping && rg.GroupID != 0
		if hasCrashLoopDebt != wantCrashLoopDebt {
			d.cluster.SetMonitorWeight(rg.GroupID, cluster.HelperCrashLoopMonitorIface,
				wantCrashLoopDebt, cluster.HelperCrashLoopMonitorCost)
		}
	}
}

// markDataplaneArmFailed records a non-apply arm FAILURE (boot/Start failure,
// retired backend, etc.) and closes kernel transit forwarding. It stamps
// dataplaneDisarmStartOrFatal so the node stays strictly one-way latched
// against apply-boundary recovery (#19118).
//
// The daemon deliberately does NOT exit — management/CLI/gRPC must stay
// reachable so the operator can correct the config in-band (#1960 no-brick).
func (d *Daemon) markDataplaneArmFailed(stage, remediation string, err error) {
	d.markDataplaneArmFailedWithOrigin(dataplaneDisarmStartOrFatal, stage, remediation, err)
}

// markDataplaneArmFailedWithOrigin is the single writer for arm-failure
// transitions, recording origin under transitGateMu alongside dataplaneArmed=false.
func (d *Daemon) markDataplaneArmFailedWithOrigin(origin dataplaneDisarmOrigin, stage, remediation string, err error) {
	if d == nil || !d.shouldManageTransitGate() {
		return
	}
	d.transitGateMu.Lock()
	if origin == dataplaneDisarmApplyCoverage && !d.dataplaneArmed.Load() {
		// #19118: never downgrade an existing non-apply (Start/boot, NotArmed,
		// RxVlan) or never-armed (None) state into an apply-recoverable origin,
		// and do not emit duplicate Error lines for an already-closed box.
		d.transitGateMu.Unlock()
		return
	}
	d.dataplaneArmed.Store(false)
	d.dataplaneDisarmOrigin.Store(uint32(origin))
	// #7191: install the nft barrier FIRST on the closing path. Both legs
	// close, so the order only affects how early closure is complete.
	_ = d.writeTransitGateLocked(stage, false)
	_, crashLooping := d.helperSupervisorState()
	d.applyTransitElectionDebt(false, crashLooping)
	d.transitGateMu.Unlock()
	slog.Error("dataplane arm FAILED; kernel transit forwarding DISABLED (fail-closed, degraded): "+
		"nothing adjudicates transit on this node, so it forwards none — management (SSH/CLI/gRPC/REST) "+
		"stays up so the config can be corrected in-band",
		"stage", stage, "err", err, "remediation", remediation)
}

// markDataplaneNotArmed records a DELIBERATE not-armed state and closes
// kernel transit forwarding only when xpf owns the host's transit posture.
// A foreign host with no committed configuration is not an appliance and
// the package install must preserve the host's existing forwarding state.
//
// Appliance factory bootstrap and any previously committed host still close:
// neither has a policy it can currently enforce, and sysctls outlive the
// daemon process. Once marked by the appliance marker or a committed config,
// ownership remains latched for this daemon lifetime so a first-commit
// rollback can close before detaching the dataplane.
func (d *Daemon) markDataplaneNotArmed(stage, reason string) {
	if d == nil || !d.shouldManageTransitGate() {
		return
	}
	d.transitGateMu.Lock()
	d.dataplaneArmed.Store(false)
	d.dataplaneDisarmOrigin.Store(uint32(dataplaneDisarmNotArmed))
	d.writeTransitGateLocked(stage, false)
	// #7178: DELIBERATE and FAILED are the same fact to a peer — this node
	// forwards no transit either way, so it must not outbid one that does. The
	// distinction is why this logs at Info while the failure path logs at Error.
	_, crashLooping := d.helperSupervisorState()
	d.applyTransitElectionDebt(false, crashLooping)
	d.transitGateMu.Unlock()
	slog.Info("dataplane not armed; kernel transit forwarding disabled (fail-closed)",
		"stage", stage, "reason", reason)
}

func (d *Daemon) openTransitGateLocked() error {
	_, err := d.openTransitGateStatusLocked()
	return err
}

func (d *Daemon) openTransitGateStatusLocked() (bool, error) {
	if nftInst() == nil {
		return writeTransitForwardSysctlsTracked(true, false), nil
	}
	if lease, ok := d.dataplane().(attachedXDPFenceLease); ok && lease != nil {
		var ipv6Raised bool
		err := lease.WithAttachedXDPFence(func(ifindexes []int) error {
			if len(ifindexes) == 0 {
				return fmt.Errorf("armed transit fence has no kernel-proven XDP links")
			}
			spec, err := d.armedTransitFenceSpecForIfindexes(ifindexes)
			if err != nil {
				return err
			}
			if err := nftInst().InstallArmedTransitFence(spec); err != nil {
				if xnft.IsTransitBarrierBridgeUnsupportedOnly(err) {
					// #10725 A7-F4: no degraded open. ip_forward does not govern
					// bridged frames at all, so a missing bridge leg behind an
					// open gate is transit under zero policy, not a loss of
					// defence-in-depth. Keep the gate closed until the kernel
					// provides the bridge family.
					slog.Error("armed transit fence missing bridge leg; keeping kernel transit forwarding disabled",
						"err", err)
				}
				return err
			}
			ipv6Raised = writeTransitForwardSysctlsTracked(true, false)
			return nil
		})
		return ipv6Raised, err
	}
	if err := d.applyTransitBarrier(true); err != nil {
		return false, err
	}
	return writeTransitForwardSysctlsTracked(true, false), nil
}

// applyTransitBarrier drives the nftables forward fence from the same arm
// state that drives the sysctls. An armed state installs a policy DROP with
// provenance-scoped XDP_PASS pinholes; an unarmed state installs the existing
// unconditional DROP. It never removes the forward fence while the gate is
// being opened.
func (d *Daemon) applyTransitBarrier(armed bool) error {
	if nftInst() == nil {
		return nil
	}
	if armed {
		spec, err := d.armedTransitFenceSpec()
		if err != nil {
			slog.Error("failed to resolve the armed transit forward fence; "+
				"kernel transit will remain closed", "err", err)
			return err
		}
		if err := nftInst().InstallArmedTransitFence(spec); err != nil {
			if xnft.IsTransitBarrierBridgeUnsupportedOnly(err) {
				// #10725 A7-F4: no degraded open. ip_forward does not govern
				// bridged frames at all, so a missing bridge leg behind an
				// open gate is transit under zero policy, not a loss of
				// defence-in-depth. Keep the gate closed until the kernel
				// provides the bridge family.
				slog.Error("armed transit fence missing bridge leg; keeping kernel transit forwarding disabled",
					"err", err)
				return err
			}
			slog.Error("failed to install the armed transit forward fence; "+
				"kernel transit will remain closed", "err", err)
			return err
		}
		return nil
	}
	if err := nftInst().InstallTransitBarrier(); err != nil {
		slog.Warn("failed to install the unarmed transit barrier; ip_forward=0 still "+
			"closes transit, so this is a loss of defence-in-depth rather than an "+
			"open forwarding path", "err", err)
		return err
	}
	return nil
}
