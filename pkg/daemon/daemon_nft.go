// Package daemon implements the xpf daemon lifecycle.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// nftApplyPayload runs `nft -f -` with the supplied ruleset payload on stdin.
//
// #6387 PR-3: production NO LONGER calls this — the host-inbound / lo0 / fence
// install and teardown go through the netlink nftInst() seam
// (daemon_nft_netlink.go / daemon_nft.go), dropping the `nft` BINARY dependency. This var and
// the build*Payload text builders are RETAINED as the exec-`nft` ORACLE the T1
// ruleset-parity CI diffs the netlink build against (daemon_nft_netlink_parity_
// test.go), plus the payload-shape tests (TestNftDeleteTable*IdempotentAddDelete).
//
// It is a package var so the retained-idiom tests can exercise it without a real
// nft. The 5s context + WaitDelay mirror the established inline apply sites
// (#1794): an `-f -` payload loads atomically, so on failure the kernel retains
// the PREVIOUS table untouched rather than a half-applied ruleset.
var nftApplyPayload = func(payload string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = strings.NewReader(payload)

	return cmd.CombinedOutput()
}

// nftDeleteTable idempotently removes an nft table using only the universally
// available `add` / `delete` verbs (NOT `nft destroy`). `destroy` is a recent
// nftables verb and the project does not pin a minimum nftables version
// (debian/control depends on UNVERSIONED `nftables`, with no preflight), so a
// `destroy` dependency would raise "unknown command" on any non-floor base —
// and, now that teardown failures propagate (#3333), that would fail EVERY
// commit. Instead emit a two-line `nft -f -` payload: `add table` makes the
// table exist (a no-op when it already does), so the following `delete table`
// always has a target whether or not the table pre-existed — idempotent without
// `destroy`. A genuine failure (permissions / kernel) still surfaces on either
// line. This mirrors the established in-tree `delete table` idiom (applyLo0Filter
// below, scripts/migrate-bpfrx-to-xpf.sh) and reuses the atomic nftApplyPayload
// runner. Package var for test failure injection.
var nftDeleteTable = func(family, name string) ([]byte, error) {
	payload := "add table " + family + " " + name + "\n" +
		"delete table " + family + " " + name + "\n"
	return nftApplyPayload(payload)
}

// guardedNftInstaller14969 wraps nftInstallerImpl so EVERY mutating
// install/delete/fence operation re-checks the calling goroutine's host-auth
// generation immediately before the netlink transaction (#15539/#17319; the
// nftInstallerGuard14969 the #14969 docs named). It embeds xnft.Installer so
// read-only probes (EarlyInputBarrierPresent, VerifyHostInboundOverlay,
// TableEnforcing, TableDropsInput, VerifyIpsecQuarantineGuard) pass through
// without hand-forwarding boilerplate, while every mutator is explicitly
// overridden to check checkHostAuthSeam14969() first.
//
// TestGuardedNftInstallerCoversAllMethods17319 reflects over the complete
// xnft.Installer method set and inspects this type's AST so any new method
// added to xnft.Installer must be explicitly classified as a guarded mutator
// override or a read-only probe — a new mutator can never silently bypass the
// fence. Mutating methods refuse a superseded owner with
// errHostAuthStaleOwner14969; for uncaptured goroutines (the normal tail and
// every non-host-auth installer user) the guard never refuses.
type guardedNftInstaller14969 struct {
	xnft.Installer
}

func (g guardedNftInstaller14969) InstallEarlyInputBarrier() error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.InstallEarlyInputBarrier()
}

func (g guardedNftInstaller14969) RemoveEarlyInputBarrier() error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.RemoveEarlyInputBarrier()
}

func (g guardedNftInstaller14969) InstallEarlyInputBarrierWithLifelineAdmit(lifelines []string) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.InstallEarlyInputBarrierWithLifelineAdmit(lifelines)
}

func (g guardedNftInstaller14969) InstallHostInbound(spec xnft.HostInboundSpec) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.InstallHostInbound(spec)
}

func (g guardedNftInstaller14969) InstallColdBootFence(spec xnft.FenceSpec) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.InstallColdBootFence(spec)
}

func (g guardedNftInstaller14969) InstallLo0ColdBootFence(spec xnft.FenceSpec) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.InstallLo0ColdBootFence(spec)
}

func (g guardedNftInstaller14969) InstallGapFence(spec xnft.GapFenceSpec) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.InstallGapFence(spec)
}

func (g guardedNftInstaller14969) InstallLo0(spec xnft.Lo0FilterSpec) (int, error) {
	if err := checkHostAuthSeam14969(); err != nil {
		return 0, err
	}
	return g.Installer.InstallLo0(spec)
}

func (g guardedNftInstaller14969) DeleteTable(name string) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.DeleteTable(name)
}

func (g guardedNftInstaller14969) InstallIpsecDivert(spec xnft.IpsecDivertSpec) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.InstallIpsecDivert(spec)
}

func (g guardedNftInstaller14969) RemoveIpsecDivert() error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.RemoveIpsecDivert()
}

func (g guardedNftInstaller14969) InstallTransitBarrier() error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.InstallTransitBarrier()
}

func (g guardedNftInstaller14969) InstallArmedTransitFence(spec xnft.ForwardFenceSpec) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.InstallArmedTransitFence(spec)
}

func (g guardedNftInstaller14969) RemoveTransitBarrier() error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.Installer.RemoveTransitBarrier()
}

// Optional IPsec installer capability forwarding through guardedNftInstaller14969
// (#17319): preserves production-vs-fake capability detection without exposing
// raw nftInstallerImpl outside nftInst(), while fencing every optional mutator.
// UsesDurableIpsecIdentity9506 is a read-only bool query; the three optional
// mutator interfaces (ipsecIdentityRemover9506, ipsecCaptureQuarantineInstaller,
// ipsecCaptureGuardedInstaller) are each exposed via a capability-preserving
// helper returning (guardedWrapper, ok) so fakes that do not implement an
// optional interface still report ok=false.

func (g guardedNftInstaller14969) UsesDurableIpsecIdentity9506() bool {
	installer, ok := g.Installer.(ipsecDurableIdentityInstaller9506)
	return ok && installer.UsesDurableIpsecIdentity9506()
}

type guardedIpsecIdentityRemover14969 struct {
	inner ipsecIdentityRemover9506
}

func (g guardedIpsecIdentityRemover14969) RemoveIpsecDivertWithIdentity9506(req xnft.IpsecDivertRemovalIdentity9506) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.inner.RemoveIpsecDivertWithIdentity9506(req)
}

func nftInstIpsecIdentityRemover() (ipsecIdentityRemover9506, bool) {
	inst := nftInst()
	g, ok := inst.(guardedNftInstaller14969)
	if !ok {
		return nil, false
	}
	inner, ok := g.Installer.(ipsecIdentityRemover9506)
	if !ok {
		return nil, false
	}
	return guardedIpsecIdentityRemover14969{inner: inner}, true
}

type guardedIpsecQuarantineInstaller14969 struct {
	inner ipsecCaptureQuarantineInstaller
}

func (g guardedIpsecQuarantineInstaller14969) InstallIpsecQuarantineGuard(spec xnft.IpsecDivertSpec) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.inner.InstallIpsecQuarantineGuard(spec)
}

func nftInstIpsecQuarantineInstaller() (ipsecCaptureQuarantineInstaller, bool) {
	inst := nftInst()
	g, ok := inst.(guardedNftInstaller14969)
	if !ok {
		return nil, false
	}
	inner, ok := g.Installer.(ipsecCaptureQuarantineInstaller)
	if !ok {
		return nil, false
	}
	return guardedIpsecQuarantineInstaller14969{inner: inner}, true
}

type guardedIpsecCaptureInstaller14969 struct {
	inner ipsecCaptureGuardedInstaller
}

func (g guardedIpsecCaptureInstaller14969) InstallIpsecDivertWithDrain(spec xnft.IpsecDivertSpec, drain func() error) error {
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	return g.inner.InstallIpsecDivertWithDrain(spec, drain)
}

// nftInstIpsecGuarded returns the optional guarded-drain IPsec installer
// capability wrapped in the #14969/#17319 host-auth generation fence,
// preserving false when the active backing installer does not support it.
func nftInstIpsecGuarded() (ipsecCaptureGuardedInstaller, bool) {
	inst := nftInst()
	g, ok := inst.(guardedNftInstaller14969)
	if !ok {
		return nil, false
	}
	inner, ok := g.Installer.(ipsecCaptureGuardedInstaller)
	if !ok {
		return nil, false
	}
	return guardedIpsecCaptureInstaller14969{inner: inner}, true
}

// nftInst is the SINGLE production accessor for the package's nftables
// installer seam (#17319). It always wraps nftInstallerImpl in
// guardedNftInstaller14969 (returning nil when nftInstallerImpl is nil) so no
// production call site can bypass the host-auth generation fence.
func nftInst() xnft.Installer {
	if nftInstallerImpl == nil {
		return nil
	}
	return guardedNftInstaller14969{Installer: nftInstallerImpl}
}

// Base-chain hook-input priorities for the two daemon-generated local-delivery
// nftables tables (#3364). Both register `type filter hook input`, but at
// DISTINCT priorities so their inter-chain evaluation order is a deterministic
// product invariant rather than implementation-defined. With two base chains at
// an IDENTICAL hook/priority, netfilter's order between them is unspecified, so
// which chain's reject/log/counter fires for a packet both would act on could
// vary silently across nft/kernel versions (a `drop` stays terminal regardless,
// so this was never a permit bypass — only an observability/determinism gap).
//
// Ordering: xpf_lo0 evaluates BEFORE xpf_hostinbound (lo0 has the strictly lower
// priority number). The lo0.0 input filter is the operator's explicit, named,
// RE-wide control-plane firewall — the authoritative statement of what is
// permitted to the box, written with explicit accept/reject/discard verdicts.
// The zone host-inbound-traffic admission is the coarser Junos default-deny
// backstop. Running the explicit lo0 filter first lets its operator-authored
// verdicts (and their reject messages / per-term effects) take observable
// precedence, with host-inbound governing whatever lo0 did not already
// terminate — the Junos lo0-filter-then-zone ordering. nftApplyPriorityInvariant
// (nft_chain_priority_test.go) pins nftLo0FilterPriority < nftHostInboundPriority
// so the spread cannot silently regress back to a shared priority.
const (
	// nftHostReplyGuardPriority is the `hook input` priority of the #19214
	// reply-only TUN guard chain inside xpf_hostinbound. It evaluates after
	// conntrack (-200) and strictly before xpf_lo0 (0) and xpf_hostinbound
	// `chain input` (10).
	nftHostReplyGuardPriority = -5
	// nftLo0FilterPriority is the `hook input` priority of xpf_lo0. It evaluates
	// before host-inbound filtering.
	nftLo0FilterPriority = 0
	// nftHostInboundPriority is the `hook input` priority of xpf_hostinbound.
	nftHostInboundPriority = 10
	// nftHostInboundGapPriority is the additive coverage-gap table priority.
	nftHostInboundGapPriority = 11
	// nftHostInboundPreActivationPriority keeps temporary address drops last,
	// after the early barrier at 12.
	nftHostInboundPreActivationPriority = 13
)

// applyLo0Filter applies loopback filter rules for host-bound traffic.
// Implements "interfaces lo0 unit 0 family inet filter input <name>" by
// generating nftables rules from the named firewall filter.
//
// Fail-closed (#3392, mirroring the host-inbound #3333 fix): both the apply and
// the teardown surface their failure as a returned error instead of a swallowed
// WARN. applyConfigLocked joins this into the commit result, so a committed lo0
// input filter that did not reach the kernel reports commit FAILURE rather than
// silent success (the lo0 filter is host-protection control-plane enforcement,
// the same class of fail-open #3333 closed for host-inbound). The retained
// kernel state is always the more- or equally-restrictive prior state: an `-f -`
// apply loads atomically (the previous table is kept untouched on failure), and
// a failed teardown leaves the existing filter in place — neither relaxes
// enforcement silently. Boot / DHCP re-applies go through applyConfig(), which
// only logs the error, so a transient nft failure cannot brick startup; the next
// clean commit re-renders.
//
// Cold-boot fail-closed fence (#6476, mirroring the host-inbound #5644 fence):
// on COLD BOOT both nft tables are absent — there is no prior lo0 generation to
// retain — so a failed real InstallLo0 would leave the host input path OPEN with
// only a WARN (the boot apply only logs+discards the error), publishing host
// services / VIP / HA-ready over an unenforced RE-protection path. The fence-skip
// gate keys on lo0Enforced — whether a REAL operator filter is currently
// loaded — NOT on "any protecting table exists": a fence is `policy accept` and
// drops only its snapshot's addresses, so a retained FENCE does not cover a
// later-appearing address (#6489). When no real filter is loaded, a failed
// InstallLo0 (re-)installs a fail-closed fence rendered from the CURRENT
// firewall-local snapshot (minus lifelines) — so a fence -> new-address -> real
// install fails sequence re-fences and covers the new address instead of leaving
// it open through the stale fence. Only on a DAY-2 failure with a REAL filter
// loaded (lo0Enforced true) is no fence installed: the atomic replaceTable
// retained the operator's filter, which — unlike the per-destination-address
// host-inbound table — is not per-address scoped and still governs every local
// address (the deliberate divergence from the #5789 gap fence).
func (d *Daemon) applyLo0Filter(cfg *config.Config) (retErr error) {
	// #14969: a superseded abandoned closeout owner abstains before
	// rendering/installing stale lo0 state over a newer authority.
	if seamErr := checkHostAuthSeam14969(); seamErr != nil {
		return seamErr
	}
	// #10751/B1: publish this apply's lo0 outcome for the host-inbound
	// handoff gate. The tail runs lo0 before host-inbound, so by the time
	// the host-inbound branches decide on barrier removal this flag is fresh.
	// #17319: a superseded owner abstaining must not corrupt live state.
	defer func() {
		if !errors.Is(retErr, errHostAuthStaleOwner14969) && !hostAuthSeamStale14969() {
			d.lo0LastFailed.Store(retErr != nil)
		}
	}()
	filterV4 := cfg.System.Lo0FilterInputV4
	filterV6 := cfg.System.Lo0FilterInputV6
	if filterV4 == "" && filterV6 == "" {
		// No lo0 filter configured — remove any stale table. DeleteTable is
		// idempotent (absent -> nil, the common no-lo0-filter case), so a non-nil
		// error here is a REAL teardown failure that left a stale lo0 input filter in
		// the kernel: surface it so the commit fails closed rather than reporting that
		// the lo0 filter was removed when it was not (#6387 PR-3: via netlink).
		if err := nftInst().DeleteTable(xnft.Lo0TableName); err != nil {
			if errors.Is(err, errHostAuthStaleOwner14969) {
				return fmt.Errorf("delete stale lo0 nftables table: %w", err)
			}
			// Teardown FAILED: a stale xpf_lo0 table (real filter OR a prior fence)
			// may still be installed. Surface the failure (fail closed) and do NOT
			// clear lo0Enforced — if a real filter was the live table it may
			// still be there, so keep the flag (mirrors the host-inbound #5790
			// teardown semantics).
			err = tagNftInstallErr(err)
			slog.Warn("failed to delete stale lo0 filter table", "err", err)
			return fmt.Errorf("delete stale lo0 nftables table: %w", err)
		}
		if err := checkHostAuthSeam14969(); err != nil {
			return err
		}
		// Teardown SUCCEEDED: no xpf_lo0 table is installed now, so no real filter is
		// loaded. Clear the gate so a later generation whose first real load fails
		// takes the cold-boot fence path rather than assuming a retained table
		// (#5790 parity).
		d.lo0Enforced.Store(false)
		return nil
	}
	// #9883 GPT-HIGH: a lo0 hook naming a filter that is NOT DEFINED must NOT
	// install an empty `policy accept` shell. toNftLo0Spec's map lookup silently
	// yields no terms for a missing filter (a quarantined unknown-family filter
	// on the tolerant boot/peer-sync path, or any typo'd hook downgraded by
	// opts.lenientFirewallRefs), and InstallLo0 would otherwise commit that empty
	// shell SUCCESSFULLY — atomically REPLACING a live real filter (existing-state)
	// or leaving cold-boot open. The #9883 pre-check rejects this dangling shape
	// before the installer: existing-state retains the prior table, and cold-start
	// installs the #6476 fence before returning the commit-visible error.
	//
	// #9940's preflight below applies the same fail-closed rule to DEFINED filters
	// whose lowering produces zero rules. It runs BEFORE InstallLo0, so
	// existing-state keeps its real table and cold-start installs the #6476
	// fence; no empty policy-accept shell is ever installed. Since #18728 a
	// filter with no terminal catch-all (including one with no terms or only
	// match-nothing terms) renders its family's implicit final discard, so it
	// is NOT zero-rule: it installs and drops all host-bound traffic of that
	// family except the exempt netdevs (the Junos empty-filter semantic).
	//
	// The rendered-rule count remains a defensive post-install drift guard only:
	// if the installer reports zero after a non-empty preflight, the atomic
	// replacement has already happened and the daemon must fence the now-empty
	// table before returning the renderer-parity error.
	if (filterV4 != "" && !lo0FilterDefined(cfg, filterV4, false)) ||
		(filterV6 != "" && !lo0FilterDefined(cfg, filterV6, true)) {
		var missing []string
		if filterV4 != "" && !lo0FilterDefined(cfg, filterV4, false) {
			missing = append(missing, fmt.Sprintf("v4 %q", filterV4))
		}
		if filterV6 != "" && !lo0FilterDefined(cfg, filterV6, true) {
			missing = append(missing, fmt.Sprintf("v6 %q", filterV6))
		}
		err := fmt.Errorf("lo0 input filter %s not defined (dangling reference — refusing to install an empty policy-accept shell)", strings.Join(missing, ", "))
		slog.Warn("lo0 input filter dangles; refusing to install an empty policy-accept shell",
			"missing", strings.Join(missing, ", "),
			"v4", filterV4, "v6", filterV6,
			"v4_defined", lo0FilterDefined(cfg, filterV4, false),
			"v6_defined", lo0FilterDefined(cfg, filterV6, true))
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		if !d.lo0Enforced.Load() {
			views := dpuserspace.BuildZoneHostInboundViews(cfg)
			sets := dpuserspace.BuildFenceAddrSets(cfg, views)
			wgZonePorts := hostInboundWireGuardZonePorts(cfg, views)
			if fenceErr := d.installLo0ColdBootFence(sets, wgZonePorts); fenceErr != nil {
				return errors.Join(err, fenceErr)
			}
		}
		return err
	}

	// Preflight the daemon's retained text-oracle lowering before invoking the
	// installer. InstallLo0 atomically replaces the live table in one netlink
	// Flush, so checking its returned rule count would be too late: an empty
	// result would already have replaced a real RE-protection table with a
	// policy-accept shell. The oracle and netlink builder are parity-tested; this
	// check is deliberately daemon-side so the empty swap is refused before any
	// kernel transaction.
	expectedRules := lo0RenderedRuleCount(cfg, filterV4, filterV6)
	if expectedRules == 0 {
		err := fmt.Errorf("lo0 input filter renders no rules (empty or match-nothing; refusing to replace the live table with an empty policy-accept shell)")
		slog.Warn("lo0 input filter renders no rules; refusing to replace the live table with an empty policy-accept shell",
			"v4", filterV4, "v6", filterV6,
			"v4_defined", lo0FilterDefined(cfg, filterV4, false),
			"v6_defined", lo0FilterDefined(cfg, filterV6, true))
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		if !d.lo0Enforced.Load() {
			views := dpuserspace.BuildZoneHostInboundViews(cfg)
			sets := dpuserspace.BuildFenceAddrSets(cfg, views)
			wgZonePorts := hostInboundWireGuardZonePorts(cfg, views)
			if fenceErr := d.installLo0ColdBootFence(sets, wgZonePorts); fenceErr != nil {
				return errors.Join(err, fenceErr)
			}
		}
		return err
	}

	// #6387 PR-3: install via netlink (the google/nftables Installer) instead of
	// exec-`nft`. toNftLo0Spec re-derives the SAME per-term inputs buildLo0Filter
	// Payload feeds the oracle; the netlink build is parity-proven equivalent (T1
	// CI). An unrepresentable port/DSCP token fails the build CLOSED (the installer
	// returns an error and installs nothing), mirroring the oracle's nft rejection.
	spec := toNftLo0Spec(cfg, filterV4, filterV6)
	rules, err := nftInst().InstallLo0(spec)
	if err != nil {
		if errors.Is(err, errHostAuthStaleOwner14969) {
			return fmt.Errorf("apply lo0 nftables filter: %w", err)
		}
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		err = tagNftInstallErr(err)
		slog.Warn("failed to apply lo0 filter", "err", err)
		// #6476 cold-boot fail-closed fence. Install (or re-install) a fence UNLESS a
		// REAL operator filter is currently loaded. Keying on lo0Enforced (not
		// "any protecting table") is the #6489 fix: a retained FENCE is `policy accept`
		// and covers only its own snapshot, so if the live table is a fence a failed
		// real install must RE-FENCE from the CURRENT snapshot to cover any address
		// that appeared since — otherwise the new address falls through the stale
		// fence's policy-accept (fail-open). Only a retained REAL filter is trusted to
		// govern every local address (unlike the address-scoped host-inbound table), so
		// with lo0Enforced true no fence is installed.
		if !d.lo0Enforced.Load() {
			// #6492: the fence's drop scope is NOT the real ruleset's scope. It
			// withholds any address shared with a lifeline interface (the fence has
			// no per-service accepts to let management back in) and it covers every
			// firewall-local address, including on a router that declares no
			// security zone at all — where the zone-model builders return nothing
			// and the fence would otherwise be an empty `policy accept` shell.
			views := dpuserspace.BuildZoneHostInboundViews(cfg)
			sets := dpuserspace.BuildFenceAddrSets(cfg, views)
			wgZonePorts := hostInboundWireGuardZonePorts(cfg, views)
			if fenceErr := d.installLo0ColdBootFence(sets, wgZonePorts); fenceErr != nil {
				return errors.Join(fmt.Errorf("apply lo0 nftables filter: %w", err), fenceErr)
			}
		}
		return fmt.Errorf("apply lo0 nftables filter: %w", err)
	}
	if rules == 0 {
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		// The daemon preflight and the netlink builder are parity-tested, so this
		// is a renderer-drift guard rather than the normal empty-render path.
		// InstallLo0 has already completed its atomic transaction here: the live
		// table is now an empty policy-accept shell, whether this was cold start
		// or a day-2 replacement of a real table. Clear the real-filter latch and
		// install a current-snapshot #6476 fence in BOTH cases; cold-start drift
		// must fail closed because there is no safe table to retain.
		err := fmt.Errorf("lo0 installer rendered no rules after non-empty daemon preflight; refusing to report an empty policy-accept shell as success")
		d.lo0Enforced.Store(false)
		slog.Error("lo0 installer rendered no rules after daemon preflight; renderer parity is broken and the live table may be an empty policy-accept shell",
			"v4", filterV4, "v6", filterV6)
		views := dpuserspace.BuildZoneHostInboundViews(cfg)
		sets := dpuserspace.BuildFenceAddrSets(cfg, views)
		wgZonePorts := hostInboundWireGuardZonePorts(cfg, views)
		if fenceErr := d.installLo0ColdBootFence(sets, wgZonePorts); fenceErr != nil {
			return errors.Join(err, fenceErr)
		}
		return err
	}
	if seamErr := checkHostAuthSeam14969(); seamErr != nil {
		return seamErr
	}
	// A real lo0 filter is now the live table. Record it so a later failed install
	// retains this generation and skips the fence (the intended day-2 divergence).
	d.lo0Enforced.Store(true)
	slog.Info("lo0 filter applied", "v4", filterV4, "v6", filterV6, "rules", rules)
	return nil
}

// logFenceWithheld reports the firewall-local addresses the #6492 Finding-A
// lifeline guard removed from a cold-boot fence's drop set: an address that is
// ALSO configured on a lifeline interface (fxp0 or an explicitly configured
// chassis-cluster control/fabric link). The fence is the real table with every
// per-service ACCEPT stripped and its drop rule carries no `iifname`, so fencing such an
// address renders a bare `ip daddr <mgmt-ip> drop` that kills every NEW
// management connection to it for the whole fence window. Withholding it trades
// fence coverage for the lifeline, which is the standing #1960 / #3277 order of
// priorities — but it is a real coverage hole while the fence is up, so it is
// logged at WARN rather than silently applied. Silent when nothing was withheld
// (the overwhelmingly common case: no address is shared with a lifeline).
func logFenceWithheld(table string, sets dpuserspace.FenceAddrSets) {
	if len(sets.WithheldV4) == 0 && len(sets.WithheldV6) == 0 {
		return
	}
	slog.Warn("cold-boot fence withheld firewall-local addresses that are also configured on a lifeline interface; "+
		"the fence has no per-service accepts and its drop carries no iifname, so fencing them would drop new management connections. "+
		"They stay unfenced until a real ruleset loads",
		"table", table, "withheld_v4", sets.WithheldV4, "withheld_v6", sets.WithheldV6)
}

// lo0FilterDefined reports whether the named lo0 input filter exists in cfg.
// It is used by the dangling/empty-render diagnostics; an empty name is
// "not configured" and is reported as defined so it does not read as the
// cause.
func lo0FilterDefined(cfg *config.Config, name string, v6 bool) bool {
	if name == "" {
		return true
	}
	filters := cfg.Firewall.FiltersInet
	if v6 {
		filters = cfg.Firewall.FiltersInet6
	}
	_, ok := filters[name]
	return ok
}

// lo0RenderedRuleCount mirrors the retained text-oracle lowering used by
// buildLo0FilterPayload and counts only non-empty emitted rules. It is a
// daemon-side preflight because InstallLo0's count is returned only after its
// atomic replaceTable transaction has already swapped the live table. The
// netlink builder is parity-tested against this oracle, including the
// match-nothing address-scope disposition.
func lo0RenderedRuleCount(cfg *config.Config, filterV4, filterV6 string) int {
	prefixLists := cfg.PolicyOptions.PrefixLists
	countFilter := func(f *config.FirewallFilter, family string) int {
		if f == nil {
			return 0
		}
		count := 0
		for _, term := range f.Terms {
			for _, rule := range nftRulesFromTerm(term, family, prefixLists) {
				if rule != "" {
					count++
				}
			}
		}
		return count
	}

	// #18728: a defined filter with no terminal catch-all also renders its
	// family's implicit final discard, so an empty or match-nothing filter now
	// enforces (drop all but the exempt netdevs, the Junos empty-filter
	// semantic) instead of rendering an empty policy-accept shell.
	// Built-in exemptions (#18729 internal-traffic accepts, #18728/#18786
	// VRF-local self-traffic accepts, and the #18786 output-hook mark rule)
	// are excluded here just like nlPlan.operatorRules() so an accept-only
	// shell never masks a zero-rule operator render (#6529/#18746).
	implicit := func(f *config.FirewallFilter) int {
		if f == nil || config.FirewallFilterHasCatchAll(f) {
			return 0
		}
		return 1
	}
	count := 0
	if filterV4 != "" {
		f := cfg.Firewall.FiltersInet[filterV4]
		count += countFilter(f, "ip") + implicit(f)
	}
	if filterV6 != "" {
		f := cfg.Firewall.FiltersInet6[filterV6]
		count += countFilter(f, "ip6") + implicit(f)
	}
	return count
}

// installLo0ColdBootFence installs the #6476 lo0 cold-boot fail-closed fence: a
// minimal xpf_lo0 table that DENIES host-bound traffic to every firewall-local
// address in its rendered snapshot (views + the addressed-but-unzoned set),
// admitting only the mandatory L3 / return traffic (established/related, raw
// ESP+AH, IPv6 ND, v4/v6 PMTUD+error, and the configured WireGuard listen
// port(s)). It is the lo0-table analogue of installHostInboundColdBootFence and
// shares the SAME FenceSpec + fence builder, differing only in the target table
// (xpf_lo0 at lo0FilterPriority). It is attempted whenever a real lo0 install
// failed and no real filter is currently loaded (lo0Enforced false). Like the
// host-inbound fence it carries the DHCP backstop sets (#14135): an interface
// that is unleased in this snapshot has no address for the destination drops
// to match, so the interface-scoped FIB-local/anycast drops (plus the DHCPv6
// reply admits that keep leasing alive) are what deny a later-leased local
// address in the lo0 table alone, independent of whether xpf_hostinbound is
// also present and healthy.
//
// Scope: the fence drops to the SAME dpuserspace.BuildFenceAddrSets scope the
// host-inbound fence uses (#6492) — lifeline INTERFACES excluded, addresses
// shared with a lifeline interface WITHHELD (the fence strips every per-service
// accept, so an unqualified `ip daddr <mgmt-ip> drop` would kill new management
// connections to a shared address), and every firewall-local address covered
// including on a zone-less router.
//
// State that guarantee exactly, because it is narrower than "management is
// safe": no address configured on — or shared with — a lifeline interface is
// ever dropped here. It is NOT a claim that no management traffic is affected.
// An operator who reaches the box on a non-lifeline address that is not also on
// a lifeline has that address fenced like any other for the fence window; the
// mandatory ct established,related admit keeps an already-open session up, and
// the drop is destination-address-only with no iifname (#3718), so the ingress
// path cannot exempt it. See docs/host-inbound-service-matrix.md,
// "Lifeline exclusion is by address VALUE, in the fence and the real table". It carries no named counters
// (a fence is transient).
//
// A fence deliberately does NOT set lo0Enforced — that flag is set true ONLY by
// a successful real InstallLo0, so it means exactly "a real operator lo0 filter is
// loaded". A fence is NOT a real filter (its chain is `policy accept` and drops
// only THIS snapshot's addresses). The normal failed-install path calls this
// helper only when `!lo0Enforced`; the renderer-drift guard also calls it after
// an atomic zero-rule replacement, when even an existing real table is gone and
// the latch has already been cleared. In either case it stays false and a
// subsequent failed real install RE-RENDERS the whole-table fence from the
// then-current snapshot — covering any address that appeared after this fence
// — rather than trusting the stale fence (#6489). This subsumes the zero-drop
// case: an addressless snapshot yields a policy-accept shell, still not a real
// filter, so a later failure re-fences from a possibly-now-addressed snapshot.
// On failure (nft itself is broken) the error is returned and joined into the commit
// result; the daemon has done all it can.
func (d *Daemon) installLo0ColdBootFence(sets dpuserspace.FenceAddrSets, wgZonePorts map[string][]uint16) error {
	views, unzonedV4, unzonedV6 := sets.Views, sets.UnzonedV4, sets.UnzonedV6
	fenceHasScopedDrop := len(unzonedV4) > 0 || len(unzonedV6) > 0 ||
		len(sets.UnleasedV4) > 0 || len(sets.UnleasedV6) > 0
	for _, view := range views {
		if len(view.V4Addrs) > 0 || len(view.V6Addrs) > 0 {
			fenceHasScopedDrop = true
			break
		}
	}
	logFenceWithheld(xnft.Lo0TableName, sets)
	spec := xnft.FenceSpec{
		Views:                    toNftViews(views),
		UnzonedV4:                unzonedV4,
		UnzonedV6:                unzonedV6,
		WGZonePorts:              wgZonePorts,
		UnleasedV4:               sets.UnleasedV4,
		UnleasedV6:               sets.UnleasedV6,
		UnleasedVRFSlavesV4:      sets.UnleasedVRFSlavesV4,
		UnleasedVRFSlavesV6:      sets.UnleasedVRFSlavesV6,
		DHCPv6Admit:              sets.AdmitV6,
		DHCPv6AdmitVRFSlaves:     sets.AdmitVRFSlavesV6,
		NoIPv6RejectZeroHopLimit: sets.NoIPv6RejectZeroHopLimit,
	}
	if err := nftInst().InstallLo0ColdBootFence(spec); err != nil {
		if errors.Is(err, errHostAuthStaleOwner14969) {
			return fmt.Errorf("install lo0 cold-boot fail-closed fence: %w", err)
		}
		err = tagNftInstallErr(err)
		slog.Error("COLD-BOOT FAIL-OPEN GUARD: lo0 install failed AND the fail-closed "+
			"fence could not be installed; host-bound services may be reachable without "+
			"the lo0 RE-protection filter until the next successful commit re-renders it",
			"err", err)
		return fmt.Errorf("install lo0 cold-boot fail-closed fence: %w", err)
	}
	// lo0Enforced is intentionally NOT set here (a fence is not a real filter).
	if fenceHasScopedDrop {
		slog.Warn("lo0 real install failed; installed an address-scoped fail-closed fence for the current snapshot (re-rendered on each later failure until a real filter loads)",
			"fenced_zones", len(views), "fenced_unzoned_v4", len(unzonedV4),
			"fenced_unzoned_v6", len(unzonedV6))
	} else {
		slog.Warn("lo0 real install failed; installed a zero-drop fence shell (no firewall-local addresses in this snapshot); re-rendered on each later failure until a real filter loads",
			"fenced_zones", len(views), "fenced_unzoned_v4", len(unzonedV4),
			"fenced_unzoned_v6", len(unzonedV6))
	}
	return nil
}

// buildLo0FilterPayload assembles the exact nft ruleset payload that
// applyLo0Filter feeds to `nft -f -`. It is split out as a pure function so
// tests can capture and parse-check the full payload (#2069) without invoking
// nft or the daemon apply path. Callers pass the already-resolved v4/v6 filter
// names so the payload reflects exactly what applyLo0Filter would send.
//
// The leading two lines are the atomic delete+recreate idiom shared with the
// host-inbound table: `add table` makes the table exist (idempotent), so the
// following `delete table` always has a target whether or not it pre-existed,
// removing the old chain AND its named counter OBJECTS; then a fresh
// `table { ... }` body redeclares everything. This REPLACES the pre-#3445
// create/`flush table`/redefine idiom because `flush table` empties rules but
// does NOT delete named counter objects (#3445 attaches a named counter per
// `then count`), so redeclaring them on the next commit would collide
// ("File exists"); delete+recreate guarantees each counter is declared exactly
// once and leaves no stale counter for a removed term. A consequence is that the
// lo0 counters reset to zero on every rebuild (every commit / DHCP re-render);
// since #4422 they are scraped as xpf_lo0_counter_hits_total (pkg/nftables
// ReadLo0Counters → pkg/api collectLo0Counters), and Prometheus rate() handles
// the reset the same way it does for the host-inbound deny counters. nft parses an `-f -`
// payload atomically, so a syntax error on any line rejects the ENTIRE payload.
// (The pre-#2069 `flush ruleset inet xpf_lo0` was NOT valid nft and made the
// filter fail OPEN; the delete+recreate idiom is unconditionally valid.)
func buildLo0FilterPayload(cfg *config.Config, filterV4, filterV6 string) string {
	prefixLists := cfg.PolicyOptions.PrefixLists

	// Render the per-term rules first so the pre-pass can collect the named
	// counter objects every `then count` rule references. nft requires each
	// counter to be DECLARED in the table body before the chain references it, so
	// the declarations are emitted ahead of the chain (mirroring the host-inbound
	// table's pre-pass). Dedup on the object name so a counter shared by several
	// terms (or by both the v4 and v6 lo0 filters, which land in the same inet
	// table) is declared exactly once.
	var ruleLines []string
	var counters []string
	seenCounter := map[string]bool{}
	emit := func(f *config.FirewallFilter, family string) {
		for _, term := range f.Terms {
			for _, r := range nftRulesFromTerm(term, family, prefixLists) {
				if r != "" {
					ruleLines = append(ruleLines, "    "+r)
				}
			}
			if term != nil && term.Count != "" {
				cn := xnft.Lo0CounterName(term.Count)
				if !seenCounter[cn] {
					seenCounter[cn] = true
					counters = append(counters, cn)
				}
			}
		}
	}
	// #18728: each family's authored rules are followed by that family's
	// implicit final discard when its filter has no terminal catch-all.
	var implicitCounters []string
	var outputRuleLines []string
	exempt := config.Lo0ImplicitDiscardExemptNetdevs(cfg)
	exemptErr := config.ValidateLo0ImplicitDiscardExempt(exempt, config.Lo0ImplicitDiscardRequiredNetdevs(cfg))
	emitImplicit := func(f *config.FirewallFilter, family, cfgFamily string) {
		if config.FirewallFilterHasCatchAll(f) {
			return
		}
		if exemptErr != nil {
			// Fail closed (#18728 incident): an unvalidated exemption must
			// never be installed. The refusal bareword makes `nft -f`
			// reject the whole payload, exactly like the netlink builder's
			// plan failure.
			ruleLines = append(ruleLines, "    "+nftRefuseLo0ImplicitExempt)
			return
		}
		implicitCounters = append(implicitCounters, xnft.Lo0ImplicitDiscardCounterName(cfgFamily))
		ruleLines = append(ruleLines, "    "+lo0ImplicitDiscardRule(family, cfgFamily, exempt))
	}
	hasV4, hasV6 := false, false
	if filterV4 != "" {
		if f, ok := cfg.Firewall.FiltersInet[filterV4]; ok {
			hasV4 = true
			emit(f, "ip")
			emitImplicit(f, "ip", "inet")
		}
	}
	if filterV6 != "" {
		if f, ok := cfg.Firewall.FiltersInet6[filterV6]; ok {
			hasV6 = true
			emit(f, "ip6")
			emitImplicit(f, "ip6", "inet6")
		}
	}
	// #18729/#18786: ordered internal-traffic and VRF-local self-traffic
	// exemptions ahead of all operator lo0 filter terms (right after the
	// #16841 zero-hop-limit drop), matching buildLo0InternalExemptNetlink and
	// buildLo0VRFLocalMarkOutputV6.
	var internalExemptLines []string
	masters := config.Lo0ImplicitDiscardVRFMasters(cfg)
	if hasV4 || hasV6 {
		if exemptErr != nil {
			internalExemptLines = append(internalExemptLines, "    "+nftRefuseLo0ImplicitExempt)
		} else {
			for _, r := range lo0InternalExemptRules(exempt, masters) {
				internalExemptLines = append(internalExemptLines, "    "+r)
			}
			if len(masters) > 0 {
				if hasV4 {
					internalExemptLines = append(internalExemptLines, "    "+lo0VRFLocalAcceptRule(masters))
				}
				if hasV6 {
					internalExemptLines = append(internalExemptLines, "    "+lo0VRFLocalAcceptV6Rule(masters))
					outputRuleLines = append(outputRuleLines, "    "+lo0VRFLocalMarkOutputV6Rule(masters))
				}
			}
		}
	}
	counters = append(counters, implicitCounters...)

	var rules []string
	rules = append(rules, "add table inet xpf_lo0")
	rules = append(rules, "delete table inet xpf_lo0")
	rules = append(rules, "table inet xpf_lo0 {")
	for _, cn := range counters {
		// The DECLARATION must be UNQUOTED (#3578): nft v1.1.6 rejects a quoted
		// name in a counter declaration. Lo0CounterName returns a bare-safe nft
		// identifier, so the unquoted declaration parses and matches the (quoted)
		// reference object name byte-for-byte.
		rules = append(rules, "  counter "+cn+" {")
		rules = append(rules, "  }")
	}
	rules = append(rules, "  chain input {")
	// #3364: explicit distinct priority so lo0 evaluates BEFORE xpf_hostinbound.
	rules = append(rules, fmt.Sprintf("    type filter hook input priority %d; policy accept;", nftLo0FilterPriority))
	if cfg.System.InternetOptions == nil || !cfg.System.InternetOptions.NoIPv6RejectZeroHopLimit {
		if drop := zeroHopLimitLocalDropText(false); drop != "" {
			rules = append(rules, drop)
		}
	}
	rules = append(rules, internalExemptLines...)
	rules = append(rules, ruleLines...)
	rules = append(rules, "  }")
	if len(outputRuleLines) > 0 {
		rules = append(rules, "  chain output {")
		rules = append(rules, fmt.Sprintf("    type filter hook output priority %d; policy accept;", nftLo0FilterPriority))
		rules = append(rules, outputRuleLines...)
		rules = append(rules, "  }")
	}
	rules = append(rules, "}")

	return strings.Join(rules, "\n") + "\n"
}

// lo0ImplicitDiscardRule renders the Junos implicit final discard for one
// family's lo0 filter (#18728): the rule after that family's authored rules,
// reached only by a packet no authored term terminated. family is the oracle
// pass ("ip" / "ip6"), cfgFamily the config family that names the counter
// ("inet" / "inet6"). The nfproto guard keeps it to its family (the chain is
// inet, and the other family's filter may be absent or permit-by-default);
// the iifname exemption (config.Lo0ImplicitDiscardExemptNetdevs: loopback,
// cluster control link, fabric) keeps internal traffic off this drop. It is
// matched on iifname AND sdifname: a VRF slave (xpfd puts fxp/em/fab in
// vrf-mgmt) shows the VRF master as iifname and itself only as sdifname, so
// iifname alone missed the control link and fabric (#18728 loss incident).
// The netlink mirror is buildLo0ImplicitDiscardNetlink.
// nftRefuseLo0ImplicitExempt is the constant refusal line the lo0 oracle
// emits when the implicit discard's exemption fails
// config.ValidateLo0ImplicitDiscardExempt: not valid nft, so the atomic load
// fails and the prior table stays.
const nftRefuseLo0ImplicitExempt = `comment "lo0 implicit-discard exemption invalid" __xpf_refuse_lo0_implicit_exempt__`

// lo0VRFLocalAcceptRule renders the input-hook accept placed ahead of all
// operator lo0 terms (#18728, #18729) for IPv4 traffic the box generates
// inside a VRF: the input hook reports the VRF MASTER as both iifname and
// sdifname for it (measured; sdif is not 0). A packet received on a VRF slave
// carries the slave as sdifname, so fxp0 traffic is not exempted. The VRF
// analogue of the `lo` exemption; netlink mirror buildLo0VRFLocalAccept. IPv6
// uses the sibling output-hook mark discriminator (lo0VRFLocalAcceptV6Rule /
// lo0VRFLocalMarkOutputV6Rule, #18786) because IPv6 VRF-local traffic carries
// the address-owning slave as sdifname. Invariant: only a frame transmitted
// INTO the VRF device (local transmit, a raw AF_PACKET send on the master, a
// tc/XDP redirect to it, a VRF as a bridge port) shows iif = sdif = the
// master, and xpf builds none but the first.
func lo0VRFLocalAcceptRule(masters []string) string {
	return "meta nfproto ipv4 iifname " + nftIifnameSet(masters) +
		" meta sdifname " + nftIifnameSet(masters) + " accept"
}

// lo0InternalExemptRules renders the #18729 ordered internal-traffic exemption
// placed strictly ahead of all operator lo0 filter terms (right after the
// #16841 zero-hop-limit drop), mirroring buildLo0InternalExemptNetlink:
//
//  1. `iifname { lo, <control>, <fabric> } accept` (loopback IPC, non-VRF
//     cluster links, and #16861 IPv6 NDISC on VRF-enslaved cluster links).
//  2. When cluster control/fabric links exist: `iifname {VRF masters} meta
//     sdifname { <control>, <fabric> } accept` (VRF-enslaved cluster links;
//     fxp0 is excluded and stays subject to all operator lo0 terms).
func lo0InternalExemptRules(exempt, vrfMasters []string) []string {
	if len(exempt) == 0 {
		return nil
	}
	out := []string{"iifname " + nftIifnameSet(exempt) + " accept"}
	var clusterDevs []string
	for _, n := range exempt {
		if n != "lo" {
			clusterDevs = append(clusterDevs, n)
		}
	}
	if len(clusterDevs) > 0 {
		if len(vrfMasters) > 0 {
			out = append(out, "iifname "+nftIifnameSet(vrfMasters)+" meta sdifname "+nftIifnameSet(clusterDevs)+" accept")
		} else {
			out = append(out, "meta sdifname "+nftIifnameSet(clusterDevs)+" accept")
		}
	}
	return out
}

// lo0VRFLocalAcceptV6Rule renders the input-hook accept ahead of all operator
// lo0 terms for locally generated IPv6 traffic inside a VRF (#18786, #18729).
// Netlink mirror: buildLo0VRFLocalAcceptV6.
func lo0VRFLocalAcceptV6Rule(masters []string) string {
	return fmt.Sprintf("meta nfproto ipv6 iifname %s meta mark & %#x == %#x accept",
		nftIifnameSet(masters), xnft.Lo0VRFLocalMarkBit, xnft.Lo0VRFLocalMarkBit)
}

// lo0VRFLocalMarkOutputV6Rule renders the output-hook rule in `inet xpf_lo0`
// that sets the reserved bit (Lo0VRFLocalMarkBit) on unmarked locally
// generated IPv6 packets exiting any VRF master (#18786, #18729). Requiring
// `meta mark 0x00000000` keeps pre-marked sockets (such as exact-match RPM
// fwmark pins 0x1000..0x1031) untouched on `vrf_process_v6_outbound`. Netlink
// mirror: buildLo0VRFLocalMarkOutputV6.
func lo0VRFLocalMarkOutputV6Rule(masters []string) string {
	return fmt.Sprintf("meta nfproto ipv6 oifname %s meta mark 0x00000000 meta mark set %#x",
		nftIifnameSet(masters), xnft.Lo0VRFLocalMarkBit)
}

func lo0ImplicitDiscardRule(family, cfgFamily string, exempt []string) string {
	nfproto := "ipv4"
	if family == "ip6" {
		nfproto = "ipv6"
	}
	return "meta nfproto " + nfproto + " iifname != " + nftIifnameSet(exempt) +
		" meta sdifname != " + nftIifnameSet(exempt) +
		` counter name "` + xnft.Lo0ImplicitDiscardCounterName(cfgFamily) + `" drop`
}

// applyHostInboundFilter is the KERNEL-nftables PRIMARY enforcement of
// `security zones <z> host-inbound-traffic` (#3070). Ordinary host-bound
// traffic to a firewall interface IP / VRRP VIP (SSH, ping, OSPF/BGP to the
// box — exactly what host-inbound-traffic governs) is shunted to the Linux
// kernel by the XDP shim before it reaches userspace-dp, so the userspace
// LocalDelivery check (forwarding/host_inbound.rs) only catches the narrow
// subset that actually reaches the XSK. This kernel chain enforces the
// host-inbound set for the rest, mirroring the lo0-filter precedent.
//
// Safety: #3405 — EVERY configured security zone gets a rule (Junos default-deny
// parity). A zone with no `host-inbound-traffic` stanza is treated as an empty
// stanza: its firewall-local addresses get a catch-all DROP, denying every
// host-bound service/protocol not explicitly permitted. Lifeline interfaces
// (fxp0 and explicitly configured chassis-cluster control/fabric links) are
// excluded from the address sets by BuildZoneHostInboundViews.
//
// That exclusion is by INTERFACE, not by address VALUE, so it does NOT
// guarantee management survives (#7284). An address that is ALSO configured on
// a zoned interface still enters the drop set through that interface, and the
// deny carries no `iifname` — so a management IP shared onto a no-stanza zone
// is denied by this table on an ordinary healthy commit, and the #5566
// reconcile records it with an empty admit set and flushes its established
// entries. Established sessions and IPv6 ND / PMTUD control messages are
// accepted before any deny, which protects a live session only where the zone
// admits the service at all.
//
// Fail-closed (#3333): both the apply and the teardown surface their failure as
// a returned error instead of a swallowed WARN. applyConfigLocked joins this
// into the commit result, so a committed host-inbound deny that did not reach
// the kernel reports commit FAILURE rather than silent success. A failed `-f -`
// apply retains only the exact prior kernel generation, if one exists; its rules
// cover only the destinations represented in that generation (#5789). A failed
// teardown likewise leaves the existing generation in place. Boot / DHCP full
// applies use applyConfig(), which only logs the error, and get a host-inbound
// retry opportunity only when they reach this function. hostInboundEnforced is
// a historical fallback gate, not proof of current table presence or current-
// address coverage (#5789, #5790).
func (d *Daemon) applyHostInboundFilter(cfg *config.Config) error {

	return d.applyHostInboundFilterWithOverlay(cfg, d.activeHostInputFenceOverlay())
}

// applyHostInboundPreNetworkdAddressFence closes the day-2 publication window
// for new static addresses. The dataplane snapshot is applied before
// networkd activates interface addresses, while the normal host-inbound render
// is in the apply tail; an address added by this config would otherwise be
// locally deliverable under the previous nft generation in between. The
// config-backed snapshot includes static unit addresses before networkd brings
// them up. Install only additive drops for destinations the retained table
// does not cover; the normal successful host-inbound install retires this
// separate temporary table without replacing an active coverage-gap fence.
func (d *Daemon) applyHostInboundPreNetworkdAddressFence(cfg *config.Config) error {
	if cfg == nil {
		return nil
	}
	snaps := sampleHostInboundSnapshots(cfg)
	views := dpuserspace.BuildZoneHostInboundViewsFromSnapshots(cfg, snaps)
	unzonedV4, unzonedV6 := dpuserspace.BuildUnzonedHostInboundAddrsFromSnapshots(cfg, snaps)
	uncoveredV4, uncoveredV6 := hostInboundUncoveredDropAddrs(views, unzonedV4, unzonedV6, d.hostInboundCoveredAddrs)
	withheld := dpuserspace.BuildFenceAddrSetsFromSnapshots(cfg, snaps, views)
	sharedV4 := intersectHostInboundAddresses(uncoveredV4, withheld.WithheldV4)
	sharedV6 := intersectHostInboundAddresses(uncoveredV6, withheld.WithheldV6)
	lifelines := dpuserspace.HostInboundLifelineIngressNetdevs(cfg)
	if previous := d.hostInboundPreActivationFence; previous != nil {
		uncoveredV4 = mergeHostInboundAddressLists(uncoveredV4, previous.UncoveredV4)
		uncoveredV6 = mergeHostInboundAddressLists(uncoveredV6, previous.UncoveredV6)
		sharedV4 = mergeHostInboundAddressLists(sharedV4, previous.SharedV4)
		sharedV6 = mergeHostInboundAddressLists(sharedV6, previous.SharedV6)
		lifelines = mergeHostInboundAddressLists(lifelines, previous.LifelineNetdevs)
	}
	if len(uncoveredV4)+len(uncoveredV6) == 0 {
		return nil
	}
	spec := xnft.GapFenceSpec{
		PreActivation:            true,
		UncoveredV4:              uncoveredV4,
		UncoveredV6:              uncoveredV6,
		SharedV4:                 sharedV4,
		SharedV6:                 sharedV6,
		LifelineNetdevs:          lifelines,
		NoIPv6RejectZeroHopLimit: cfg.System.InternetOptions != nil && cfg.System.InternetOptions.NoIPv6RejectZeroHopLimit,
	}
	if err := d.installHostInboundGapFence(spec); err != nil {
		d.noteHostInboundGapApplyResult(err)
		d.noteHostInboundApplyFailed(time.Now())
		return err
	}
	d.hostInboundPreActivationFence = &spec
	d.hostInboundGapFenceActive.Store(true)
	return nil
}

func mergeHostInboundAddressLists(first, second []string) []string {
	if len(second) == 0 {
		return first
	}
	seen := make(map[string]struct{}, len(first)+len(second))
	out := make([]string, 0, len(first)+len(second))
	add := func(values []string) {
		for _, value := range values {
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			out = append(out, value)
		}
	}
	add(first)
	add(second)
	sort.Strings(out)
	return out
}

func (d *Daemon) applyHostInboundFilterWithOverlay(cfg *config.Config, overlay *xnft.HostInputFenceOverlay) (retErr error) {
	// #14969: a superseded abandoned closeout owner abstains before
	// rendering/installing stale host-inbound state (see applyLo0Filter).
	if seamErr := checkHostAuthSeam14969(); seamErr != nil {
		return seamErr
	}
	// #10751: converge the pre-handoff lifeline guard before doing anything
	// else. Replaces any unit-installed global form (or heals a flush) so
	// every later retention in this process admits recovery; fails the
	// apply closed when the guard cannot install. Post-handoff this is a
	// no-op atomic check.
	if err := d.requireEarlyInputProtectionPreApply(cfg); err != nil {
		return err
	}

	// #20001: sample pdHostInboundSeq BEFORE taking the kernel address snapshot
	// below so a concurrent PD address install during this apply stays pending
	// for a follow-up rebuild, while any change already present in snaps1 is
	// discharged when this apply returns nil.
	pdSeq := d.pdHostInboundSeq.Load()
	defer func() {
		if retErr == nil {
			d.markPDHostInboundApplied(pdSeq)
		}
	}()

	// #10751 R4-2: ONE address snapshot feeds the install inputs (views,
	// unzoned, fence scope) AND the handoff checks below. Sampling piecemeal
	// let a lease landing mid-apply skew the installed ruleset against the
	// retention verdict; the handoff re-sample plus newcomer check closes it.
	snaps1 := sampleHostInboundSnapshots(cfg)
	views := dpuserspace.BuildZoneHostInboundViewsFromSnapshots(cfg, snaps1)
	// zone. xpfd applies an interface's address regardless of zone membership,
	// but the per-zone views above scope the default-deny to ZONED addresses
	// only, so host-bound traffic to an addressed-but-unzoned interface would
	// fall through the chain's `policy accept` and reach the host stack with no
	// host-inbound admission (fail-open; Junos passes no traffic on an unzoned
	// interface). These get their own catch-all DROP below. The builder excludes
	// lifeline INTERFACES and subtracts zoned addresses, so this never conflicts with
	// a zone rule — and since #7284 it also subtracts lifeline address VALUES. A
	// management address additionally configured on an UNZONED interface used to
	// land here with an EMPTY admit set, so the real table dropped new management
	// connections to it and the #5566 reconcile — fed from this same set — flushed
	// the established ones. See docs/host-inbound-service-matrix.md,
	// "Lifeline exclusion is by address VALUE, in the fence and the real table".
	unzonedV4, unzonedV6 := dpuserspace.BuildUnzonedHostInboundAddrsFromSnapshots(cfg, snaps1)
	unzonedIngressNetdevs, unzonedIngressVRFSlaves := dpuserspace.BuildUnzonedHostInboundIngressNetdevsFromSnapshots(cfg, snaps1, views)
	// #10751/#11577: preserve the unzoned no-lease guard and add persistent
	// per-family guards for DHCP units in enforcing zones. A zoned guard remains
	// installed while DHCP intent remains, until intent is removed or effective
	// host-inbound policy becomes the `any-service` full admit.
	dhcpBackstops := dpuserspace.BuildDHCPHostInboundBackstopNetdevs(cfg, snaps1)
	unleasedV4, unleasedV6 := dhcpBackstops.V4, dhcpBackstops.V6
	// #3698: surface the transition in address-scoped policy publication. A
	// configured zone whose non-lifeline interfaces have no resolvable address
	// yet has no destination set for its unicast default-deny; ingress-scoped
	// catalog multicast policy still applies. DHCP units in enforcing zones
	// additionally carry the #11577 interface backstop below, so these logs
	// describe address publication, not the full set of installed protection.
	// The transition logs do not imply nft installation success.
	d.logHostInboundAddresslessTransitions(cfg)
	// #3710: the zone-level signal above collapses a MIXED zone (some interfaces
	// addressed, some not; or one family up before the other) to "scoped" the
	// moment ANY interface resolves ANY address, hiding the per-interface /
	// per-family fail-open windows that enforcement (per-daddr, per-family) can
	// still leave open. Log those at unit+family granularity so the operator sees
	// WHICH interface/family is in the window, not just that a whole zone is.
	d.logHostInboundAddresslessIfaceTransitions(cfg)
	// #3718 (Option B): a firewall-local address reachable from >1 zone with
	// DIFFERING host-inbound sets makes the kernel destination-address-only
	// verdict order-dependent (and can disagree with the ingress-scoped
	// userspace-dp path). The strict commit gate rejects this, but a tolerant /
	// peer-synced load can slip one through, and it is NOT self-healing — so log
	// the state transition and export it as xpf_host_inbound_ambiguous_addresses.
	d.logHostInboundAmbiguousTransitions(cfg)
	d.logHostInboundAmbiguousIngressTransitions(views)
	// #4146: the effective `to-zone junos-host` DENY programs, projected per
	// ingress zone and scoped by kernel iifname. This is the fine-grained
	// per-source / per-application host-inbound DENY the coarse per-zone
	// permit-by-service gate below cannot express — enforced on the DIRECT
	// host-bound path (the kernel delivers those packets; userspace-dp never sees
	// them). Only representable programs that resolve to >=1 non-lifeline netdev
	// are returned; the un-representable remainder keeps the #4168 commit warning.
	programs := dpuserspace.BuildJunosHostPrograms(cfg)
	if overlay == nil && !hostInboundHasIngressScope(views, unzonedIngressNetdevs, unzonedIngressVRFSlaves) &&
		len(unzonedV4) == 0 && len(unzonedV6) == 0 &&
		len(programs) == 0 && len(unleasedV4) == 0 && len(unleasedV6) == 0 {
		// No zoned or unzoned ingress scope, address scope, junos-host DENY
		// program (#4146), or DHCP backstop interface (#10751/#11577) — nothing
		// to enforce. Remove any stale table.
		// DeleteTable is idempotent (absent -> nil, the common case), so a non-nil
		// error here is a REAL teardown failure that left a stale deny in the kernel:
		// surface it so the commit fails closed rather than reporting that
		// host-inbound was relaxed when it was not (#6387 PR-3: via netlink).
		// A first-confirm rollback restores bootstrap mode after the first
		// apply already handed off the early input barrier. Re-arm its
		// lifeline-admitting form BEFORE deleting the abandoned ruleset, and
		// keep the bootstrap handoff pending: removing this guard here would
		// leave a bootstrap daemon without its management/data ingress fence.
		if d.inBootstrap() && d.earlyInputHandoffDone.Load() {
			if err := d.rearmEarlyInputBootstrapGuard(); err != nil {
				if errors.Is(err, errHostAuthStaleOwner14969) {
					return err
				}
				d.noteHostInboundApplyFailed(time.Now())
				return fmt.Errorf("%w; preserving host-inbound tables", err)
			}
		}
		if err := nftInst().DeleteTable(xnft.HostInboundTableName); err != nil {
			if errors.Is(err, errHostAuthStaleOwner14969) {
				return fmt.Errorf("delete stale host-inbound nftables table: %w", err)
			}
			// Teardown FAILED: a stale xpf_hostinbound table may still be installed
			// in the kernel. Surface the failure (fail closed) and — critically — do
			// NOT clear hostInboundEnforced: the flag's meaning ("a real load or
			// a scoped fallback established host-inbound coverage") may still hold
			// for the table this delete could not remove, so a later failed install
			// must keep retaining it rather than fencing over a live table (#5790).
			err = tagNftInstallErr(err)
			slog.Warn("failed to delete stale host-inbound filter table", "err", err)
			return fmt.Errorf("delete stale host-inbound nftables table: %w", err)
		}
		// #5789: also remove any additive gap fence. With the main table gone there
		// is nothing for the gap to backstop, and a lingering gap deny would fence
		// an address that is no longer enforced. A failed gap delete is treated like
		// the main teardown failure above: a table the delete could not remove may
		// still be installed, so KEEP the coverage/enforced state and surface the
		// error (fail closed) rather than clearing state over a live gap table.
		if err := nftInst().DeleteTable(xnft.HostInboundGapTableName); err != nil {
			if errors.Is(err, errHostAuthStaleOwner14969) {
				return fmt.Errorf("delete stale host-inbound gap fence nftables table: %w", err)
			}
			err = tagNftInstallErr(err)
			slog.Warn("failed to delete stale host-inbound gap fence table", "err", err)
			return fmt.Errorf("delete stale host-inbound gap fence nftables table: %w", err)
		}
		if err := nftInst().DeleteTable(xnft.HostInboundPreActivationTableName); err != nil {
			if errors.Is(err, errHostAuthStaleOwner14969) {
				return fmt.Errorf("delete stale host-inbound preactivation fence nftables table: %w", err)
			}
			err = tagNftInstallErr(err)
			slog.Warn("failed to delete stale host-inbound preactivation fence table", "err", err)
			return fmt.Errorf("delete stale host-inbound preactivation fence nftables table: %w", err)
		}
		// #17319: if superseded during the final DeleteTable, abstain before
		// mutating daemon enforcement state or attempting barrier handoff.
		if err := checkHostAuthSeam14969(); err != nil {
			return err
		}
		d.hostInboundGapFenceSpec = nil
		d.hostInboundPreActivationFence = nil
		// Teardown SUCCEEDED: no xpf_hostinbound (or gap) table is installed now.
		// Clear the historical gate (#5790) AND the coverage set (#5789): with no
		// table installed nothing is covered. Leaving hostInboundEnforced sticky-true
		// is FAIL-OPEN: if a later generation becomes enforceable and its FIRST real
		// load fails, the stale true would take the day-2 retention branch — which
		// assumes a retained table still protects the addresses — and SKIP the
		// cold-boot/fresh-install fence, leaving newly reachable local addresses
		// unprotected. Clearing the coverage set keeps the two in agreement (a stale
		// covered set would falsely report the torn-down addresses as still covered).
		d.hostInboundEnforced.Store(false)
		// #16823: teardown also clears the sticky established bit, so the
		// next episode's probe gate and Established projection start from
		// the torn-down (nothing-established) state, exactly as before.
		d.hostInboundEstablished15264.Store(false)
		// #7181: both tables are gone, so no gap fence stands and the last
		// attempt succeeded. Leaving staleness set would render teardown as failure.
		d.hostInboundGapFenceActive.Store(false)
		d.noteHostInboundGapApplyResult(nil)
		d.hostInboundLastApplyFailed.Store(false)
		d.hostInboundLastFailureUnixNano.Store(0)
		d.hostInboundCoveredAddrs = nil
		d.hostInboundDHCPRetainedAddrs = nil
		// Serialized under applySem with the Store(true) sites and every later apply,
		// so this cannot race a subsequent install.
		if d.inBootstrap() {
			// The xpf host-inbound tables are retired, but bootstrap remains
			// pre-handoff. Keep the lifeline-admitting guard installed until a
			// later successful configured apply proves enforcement is ready.
			return nil
		}
		// Enforcement is intentionally absent; only now may the pre-networkd
		// barrier hand off to the configured no-enforcement posture — unless
		// another intended protection is still outstanding. Both gates below
		// apply ONLY before the first handoff: day-2 behavior is unchanged.
		if !d.earlyInputHandoffDone.Load() {
			// B1: lo0 failed in this apply (the tail runs lo0 first, so the
			// flag is fresh). An intended lo0-only policy must not lose its
			// only backstop to an independent host-inbound teardown; the
			// lo0 error already fails the commit, and the next successful
			// apply hands off. #17854: this hold is UNBOUNDED — a failed
			// lo0 install has no substitute once the barrier is gone, so
			// the #16785 pending bound must never time it out.
			if d.lo0LastFailed.Load() {
				if err := checkHostAuthSeam14969(); err != nil {
					return err
				}
				d.noteEarlyInputBarrierRetained("lo0")
				slog.Warn("retaining early host-input barrier: lo0 protection failed in this apply", "barrier_retained", true, "pending", "lo0")
				return nil
			}
			// #10751 R5-B: re-sample at handoff and prove coverage. The
			// teardown above deleted on the install sample's premise
			// (nothing to enforce); a fresh desired destination not
			// covered by the (empty) installed set aborts the handoff so
			// the next apply installs with it covered. Tables already
			// deleted + barrier retained + retry is the fail-closed
			// ordering. Rendered destinations, not raw rows: only an
			// actually-denied destination counts.
			freshSnaps := sampleHostInboundSnapshots(cfg)
			if err := checkHostAuthSeam14969(); err != nil {
				return err
			}
			// #17854: unbounded like the lo0 hold above — an uncovered
			// destination is a coverage gap, not a DHCP wait; only a
			// re-render that covers it may hand off.
			if newcomers := hostInboundCoverageNewcomers(cfg, nil, freshSnaps); len(newcomers) > 0 {
				d.noteEarlyInputBarrierRetained("addresses-changed:" + strings.Join(newcomers, ","))
				slog.Warn("retaining early host-input barrier: addresses changed during apply; retry",
					"newcomers", strings.Join(newcomers, ","), "barrier_retained", true)
				d.noteHostInboundApplyFailed(time.Now())
				return fmt.Errorf("host-inbound addresses changed during apply; retry: %s", strings.Join(newcomers, ","))
			}
			// B3/F3-A: 'nothing resolved now' is not 'operator requested no
			// enforcement' — at zone AND interface/family granularity
			// (mixed zones, sequential v4/v6 acquisition), decided over the
			// handoff re-sample. #16785 alone is bounded (#17854): the
			// pending unit keeps its #11577 per-interface backstop after
			// handoff; the holds above do not.
			if hostInboundHasPendingEnforcingIntentFromSnapshots(cfg, freshSnaps) {
				detail := hostInboundPendingDetail(cfg, freshSnaps)
				expired := d.noteEarlyInputPendingRetained(detail)
				slog.Warn("retaining early host-input barrier: enforcing scopes have no address yet", "barrier_retained", !expired, "pending", detail, "handoff_bound_expired", expired)
				if !expired {
					return nil
				}
				slog.Warn("early host-input barrier handoff bound expired; handing off with per-interface backstop", "bound", earlyInputPendingHandoffBound.String(), "pending", detail)
			}
		}
		if err := d.removeEarlyInputBarrierAtHandoff(cfg, nil, nil); err != nil {
			if errors.Is(err, errHostAuthStaleOwner14969) {
				return fmt.Errorf("remove early host-input barrier after host-inbound teardown: %w", err)
			}
			err = tagNftInstallErr(err)
			slog.Warn("failed to remove early host-input barrier after no-enforcement teardown", "err", err)
			// The tables are gone but the handoff is incomplete: record the
			// failure so applied state and commit result agree (B9).
			d.noteHostInboundApplyFailed(time.Now())
			return fmt.Errorf("remove early host-input barrier after host-inbound teardown: %w", err)
		}
		if err := d.setEarlyInputHandoffDone(); err != nil {
			if errors.Is(err, errHostAuthStaleOwner14969) {
				return fmt.Errorf("record early-input handoff after host-inbound teardown: %w", err)
			}
			d.noteHostInboundApplyFailed(time.Now())
			return fmt.Errorf("record early-input handoff after host-inbound teardown: %w", err)
		}
		if err := checkHostAuthSeam14969(); err != nil {
			return err
		}
		d.clearEarlyInputBarrierRetained()
		return nil
	}
	// #11574: the flat listen-port set bounds every host-local WG daddr, while
	// admission is keyed to the outer source address's unique owner zone.
	wgListenPorts := cfg.WireGuardListenPorts()
	wgZonePorts := hostInboundWireGuardZonePorts(cfg, views)
	// #5789: the exact firewall-local destination set this generation wants a
	// catch-all DROP for. Compared on failure against the retained generation's
	// covered set to detect addresses that appeared after that generation loaded.
	desiredDrop := hostInboundDesiredDropAddrs(views, unzonedV4, unzonedV6)
	var overlayConntrackReq *hostInputFenceConntrackRequest
	overlayConntrackChanged := false
	if overlay != nil {
		destinations, addrErr := hostInputFenceConntrackDestinations(cfg, views, unzonedV4, unzonedV6)
		if addrErr != nil {
			if seamErr := checkHostAuthSeam14969(); seamErr != nil {
				return seamErr
			}
			d.noteHostInboundApplyFailed(time.Now())
			return fmt.Errorf("capture host-input fence destinations: %w", addrErr)
		}
		req := hostInputFenceConntrackRequestForOverlay(*overlay, destinations)
		oldReq := d.hostInputFenceConntrackActive.Load()
		if oldReq == nil || !hostInputFenceConntrackRequestEqual(*oldReq, req) {
			if oldReq != nil {
				if seamErr := checkHostAuthSeam14969(); seamErr != nil {
					return seamErr
				}
				if oldErr := flushHostInputFenceConntrack(*oldReq); oldErr != nil {
					if seamErr := checkHostAuthSeam14969(); seamErr != nil {
						return seamErr
					}
					d.noteHostInputFenceConntrack(*oldReq, oldErr)
					d.noteHostInboundApplyFailed(time.Now())
					return fmt.Errorf("revoke prior host-input fence conntrack: %w", oldErr)
				}
				if seamErr := checkHostAuthSeam14969(); seamErr != nil {
					return seamErr
				}
				d.noteHostInputFenceConntrack(*oldReq, nil)
			}
			overlayConntrackChanged = true
		}
		if (len(overlay.MasterSet) > 0 || len(overlay.SlaveSet) > 0 || len(overlay.MasterSlavePairs) > 0) && overlayConntrackChanged {
			overlayConntrackReq = &req
		}
	}
	// #6387 PR-3: install via netlink. toNftHostInboundSpec re-derives the SAME
	// inputs buildHostInboundFilterPayload feeds the oracle; the netlink build is
	// parity-proven equivalent (T1 CI). A failed install still fails the commit
	// closed below (invariant H7) and, at cold boot, drives the fail-closed fence.
	// #9637-D1: the reinject accept renders only when the dataplane runs this
	// generation's snapshot (hostInboundDataplaneFresh, set where this
	// generation's snapshot is published, read here ahead of the tail). An
	// ordinary ApplyConfig failure still runs this tail (#5679) with the flag
	// clear, so it installs the destination rules WITHOUT the accept: an
	// address the dataplane never authorized meets the owner-zone deny
	// instead of the exemption, and a previously installed accept is removed
	// by that successful install. A failure of THIS install instead retains
	// the previous table (pre-existing #5789 staleness, commit fails closed
	// via H7); the flag is untouched and the next call-site outcome re-drives
	// it — see hostInboundDataplaneFresh for the full transition table.
	spec := toNftHostInboundSpecWithUnzonedIngress(views, unzonedV4, unzonedV6, unzonedIngressNetdevs, unzonedIngressVRFSlaves, programs, wgListenPorts, wgZonePorts, d.hostInboundDataplaneFresh.Load(), overlay)
	spec.NoIPv6RejectZeroHopLimit = cfg.System.InternetOptions != nil && cfg.System.InternetOptions.NoIPv6RejectZeroHopLimit
	spec.UnleasedV4, spec.UnleasedV6 = unleasedV4, unleasedV6
	spec.UnleasedVRFSlavesV4, spec.UnleasedVRFSlavesV6 = dhcpBackstops.VRFSlavesV4, dhcpBackstops.VRFSlavesV6
	spec.DHCPv6Admit, spec.DHCPv6AdmitVRFSlaves = dhcpBackstops.AdmitV6, dhcpBackstops.AdmitVRFSlavesV6
	if err := nftInst().InstallHostInbound(spec); err != nil {
		if errors.Is(err, errHostAuthStaleOwner14969) {
			return fmt.Errorf("apply host-inbound nftables filter: %w", err)
		}
		err = tagNftInstallErr(err)
		slog.Warn("failed to apply host-inbound filter", "err", err)
		// #5644 (M37) cold-boot fail-closed fence. The atomic `-f -` load leaves
		// the exact PREVIOUS table untouched on failure, so day-2 its existing
		// rules and destinations remain in the kernel. But on COLD BOOT both tables
		// are absent — there is no prior
		// generation to retain — so a failed install here would leave the host
		// input path OPEN: host-bound services to firewall-local addresses become
		// reachable with NO host-inbound default-deny (fail-open), and the boot
		// apply only logs+discards this error (applyConfig), so the daemon proceeds
		// to publish host service / VIP / HA-ready over an unenforced input path.
		// A false hostInboundEnforced means no successful real load or scoped
		// cold-boot fallback (local-address or ingress-scoped multicast deny)
		// has been published; it can coexist with an installed but zero-scope shell.
		// Gate the fallback on that historical state and render it from this
		// invocation's exact address snapshot. When it has destinations, the
		// fallback denies every non-lifeline firewall-local address while admitting
		// only mandatory L3 / return traffic. The requested real apply still fails
		// (we return its error). Another opportunity requires a later failed real
		// invocation reaching this function while state is still false.
		// #10751 R6-A: record whether THIS apply installed the cold-boot
		// fence: its coverage (lifeline-shared withheld) is the correct
		// handoff baseline, not the larger real desired scope.
		// #10751 R7-C: record this apply's gap destinations for the joint
		// baseline below.
		fenceInstalledThisApply := false
		var gapV4ThisApply, gapV6ThisApply []string
		if !d.hostInboundEnforced.Load() {
			// #6492: fence-only scope — lifeline-shared addresses withheld (the
			// fence strips every per-service ACCEPT, so a bare `daddr <mgmt-ip>
			// drop` would lock out management), and every firewall-local address
			// covered rather than only the zone-model ones.
			sets := dpuserspace.BuildFenceAddrSetsFromSnapshots(cfg, snaps1, views)
			if fenceErr := d.installHostInboundColdBootFence(sets, wgListenPorts, wgZonePorts); fenceErr != nil {
				if errors.Is(fenceErr, errHostAuthStaleOwner14969) {
					return errors.Join(fmt.Errorf("apply host-inbound nftables filter: %w", err), fenceErr)
				}
				// The real install failed AND no fallback stands: record the
				// staleness — the worst applied state — alongside the error.
				d.noteHostInboundApplyFailed(time.Now())
				return errors.Join(fmt.Errorf("apply host-inbound nftables filter: %w", err), fenceErr)
			}
			fenceInstalledThisApply = true
		} else {
			// #5789 day-2 COVERAGE gap. hostInboundEnforced is true, so the cold-boot
			// fence is skipped on the premise that the retained (atomic-untouched)
			// generation still protects the addresses. But that generation only covers
			// the destinations PRESENT when it loaded — a static/DHCP/SLAAC address (or
			// the first address on a program-only generation) that appeared afterward
			// has NO deny in the retained table, so this failed rerender leaves it
			// fail-open. Compare the desired drop set against what the retained
			// generation covers and, for any UNCOVERED destination, install an ADDITIVE
			// gap fence (a separate xpf_hostinbound_gap table at a later hook priority)
			// that denies only those addresses WITHOUT disturbing the retained table's
			// valid accepts/denies. hostInboundCoveredAddrs is unchanged (the retained
			// real table's coverage still stands); the gap is torn down by the next
			// successful real install. A gap install failure joins the commit error so
			// the newly reachable address is never silently left fail-open.
			uncoveredV4, uncoveredV6 := hostInboundUncoveredDropAddrs(views, unzonedV4, unzonedV6, d.hostInboundCoveredAddrs)
			retainedV4, retainedV6 := hostInboundCoveredFamilyAddrs(d.hostInboundDHCPRetainedAddrs)
			// #10751 M1: ingress-aware gap scope (supersedes the R7-C
			// global withhold for the install — withholding shared values
			// outright left them fail-open post-handoff, when no barrier
			// stands behind the gap). Shared values stay IN the uncovered
			// DROP (denied on data ingress) with a preceding
			// lifeline-ingress exception ACCEPT. The handoff baseline
			// below still excludes shared (conditionally denied, not
			// unconditionally), so pre-handoff refusal is unchanged.
			var sharedV4, sharedV6 []string
			if len(uncoveredV4)+len(uncoveredV6) > 0 {
				withheld := dpuserspace.BuildFenceAddrSetsFromSnapshots(cfg, snaps1, views)
				sharedV4 = intersectHostInboundAddresses(uncoveredV4, withheld.WithheldV4)
				sharedV6 = intersectHostInboundAddresses(uncoveredV6, withheld.WithheldV6)
			}
			hasDHCPBackstop := len(unleasedV4)+len(unleasedV6)+len(dhcpBackstops.VRFSlavesV4)+len(dhcpBackstops.VRFSlavesV6) > 0
			if len(uncoveredV4) > 0 || len(uncoveredV6) > 0 || hasDHCPBackstop {
				spec := xnft.GapFenceSpec{
					Views:                    toNftViews(views),
					UncoveredV4:              uncoveredV4,
					UncoveredV6:              uncoveredV6,
					WGListenPorts:            wgListenPorts,
					WGZonePorts:              wgZonePorts,
					UnleasedV4:               unleasedV4,
					UnleasedV6:               unleasedV6,
					UnleasedVRFSlavesV4:      dhcpBackstops.VRFSlavesV4,
					UnleasedVRFSlavesV6:      dhcpBackstops.VRFSlavesV6,
					DHCPv6Admit:              dhcpBackstops.AdmitV6,
					DHCPv6AdmitVRFSlaves:     dhcpBackstops.AdmitVRFSlavesV6,
					SharedV4:                 sharedV4,
					SharedV6:                 sharedV6,
					LifelineNetdevs:          dpuserspace.HostInboundLifelineIngressNetdevs(cfg),
					RetainedV4:               retainedV4,
					RetainedV6:               retainedV6,
					NoIPv6RejectZeroHopLimit: cfg.System.InternetOptions != nil && cfg.System.InternetOptions.NoIPv6RejectZeroHopLimit,
				}
				if gapErr := d.installHostInboundGapFence(spec); gapErr != nil {
					// A day-2 double failure has no protecting fence for the
					// newcomer. Latch exactly this state so the scoped 30s owner
					// can re-drive the active config after nftables recovers.
					joinedErr := errors.Join(fmt.Errorf("apply host-inbound nftables filter: %w", err), gapErr)
					if errors.Is(gapErr, errHostAuthStaleOwner14969) {
						return joinedErr
					}
					d.noteHostInboundGapApplyResult(joinedErr)
					d.noteHostInboundApplyFailed(time.Now())
					return joinedErr
				}
				// Baseline records the UNCONDITIONALLY-denied subset:
				// shared is conditionally denied (data ingress only),
				// so it stays out and pre-handoff refusal is preserved
				// (F7-C regression retained).
				gapV4ThisApply, gapV6ThisApply = hostInboundWithoutAddrs(uncoveredV4, sharedV4), hostInboundWithoutAddrs(uncoveredV6, sharedV6)
				if staleErr := checkHostAuthSeam14969(); staleErr != nil {
					return errors.Join(fmt.Errorf("apply host-inbound nftables filter: %w", err), staleErr)
				}
				// #7181: a gap fence is now standing beside the retained real
				// table. Part of the applied truth -- this box enforces through
				// TWO tables until the next successful real install.
				d.hostInboundGapFenceActive.Store(true)
			}
		}
		var barrierHandoffErr error
		if d.hostInboundEnforced.Load() {
			// The real table or a successful cold-boot/gap fence has established
			// some host-inbound scope. A multicast-only cold-boot fence does not
			// necessarily cover a pending local address, so the coverage and
			// pending-intent checks below still decide whether to remove the barrier.
			// B1: pre-handoff, a failed lo0 in this apply also retains the
			// barrier — the fence covers only the host-inbound scope.
			// #10751 R6-A/R7-C: handoff re-sample against the ACTUALLY
			// INSTALLED coverage. A cold-boot fence installed this apply
			// withholds lifeline-shared destinations, so its recorded set
			// — not the larger real desired scope — is the baseline.
			// Otherwise (gap branch) the baseline is JOINT ACTUAL:
			// retained coverage UNION this apply's gap destinations.
			// Either way a stable shared address the installed
			// fallback never drops must refuse (barrier lifeline-admits
			// it; data stays DROP-closed), not hand off.
			fallbackBaseline := desiredDrop
			if fenceInstalledThisApply {
				fallbackBaseline = d.hostInboundCoveredAddrs
			} else {
				joint := make(map[string]struct{}, len(d.hostInboundCoveredAddrs)+len(gapV4ThisApply)+len(gapV6ThisApply))
				for k := range d.hostInboundCoveredAddrs {
					joint[k] = struct{}{}
				}
				for _, a := range gapV4ThisApply {
					joint[hostInboundDropAddrKey('4', a)] = struct{}{}
				}
				for _, a := range gapV6ThisApply {
					joint[hostInboundDropAddrKey('6', a)] = struct{}{}
				}
				fallbackBaseline = joint
			}
			var freshSnaps []dpuserspace.InterfaceSnapshot
			var snapshotChanged []string
			if !d.earlyInputHandoffDone.Load() {
				freshSnaps = sampleHostInboundSnapshots(cfg)
				snapshotChanged = hostInboundCoverageNewcomers(cfg, fallbackBaseline, freshSnaps)
			}
			if staleErr := checkHostAuthSeam14969(); staleErr != nil {
				return errors.Join(fmt.Errorf("apply host-inbound nftables filter: %w", err), staleErr)
			}
			// #17854: only the pending-DHCP hold is bounded (#16785).
			// The lo0 and uncovered-destination holds keep the barrier —
			// the fence covers the host-inbound scope only, and neither
			// has a substitute backstop once the barrier is gone.
			pendingExpired := d.earlyInputPendingExpired()
			if !d.earlyInputHandoffDone.Load() && d.lo0LastFailed.Load() {
				d.noteEarlyInputBarrierRetained("lo0")
				slog.Warn("retaining early host-input barrier after fenced fallback: lo0 protection failed in this apply", "barrier_retained", true, "pending", "lo0")
			} else if len(snapshotChanged) > 0 {
				d.noteEarlyInputBarrierRetained("addresses-changed:" + strings.Join(snapshotChanged, ","))
				slog.Warn("retaining early host-input barrier after fenced fallback: destinations not covered by installed fallback; retry",
					"newcomers", strings.Join(snapshotChanged, ","), "barrier_retained", true)
				barrierHandoffErr = fmt.Errorf("host-inbound destinations not covered by installed fallback; retry: %s", strings.Join(snapshotChanged, ","))
			} else if !d.earlyInputHandoffDone.Load() && hostInboundHasPendingEnforcingIntentFromSnapshots(cfg, freshSnaps) && !pendingExpired {
				detail := hostInboundPendingDetail(cfg, freshSnaps)
				d.noteEarlyInputPendingRetained(detail)
				slog.Warn("retaining early host-input barrier after fenced fallback: enforcing scopes have no address yet", "barrier_retained", true, "pending", detail)
			} else if barrierErr := d.removeEarlyInputBarrierAtHandoff(cfg, hostInboundHandoffExpectedTables(d.hostInboundGapFenceActive.Load()), fallbackBaseline); barrierErr != nil {
				if !errors.Is(barrierErr, errHostAuthStaleOwner14969) {
					barrierErr = tagNftInstallErr(barrierErr)
					slog.Warn("failed to remove early host-input barrier after fenced fallback", "err", barrierErr)
				}
				barrierHandoffErr = fmt.Errorf("remove early host-input barrier after host-inbound fallback: %w", barrierErr)
			} else if err := d.setEarlyInputHandoffDone(); err != nil {
				if !errors.Is(err, errHostAuthStaleOwner14969) {
					slog.Warn("failed to record early-input handoff after fenced fallback", "err", err)
				}
				barrierHandoffErr = fmt.Errorf("record early-input handoff after host-inbound fallback: %w", err)
			} else if staleErr := checkHostAuthSeam14969(); staleErr != nil {
				barrierHandoffErr = staleErr
			} else {
				d.clearEarlyInputBarrierRetained()
			}
		}
		if errors.Is(barrierHandoffErr, errHostAuthStaleOwner14969) {
			return errors.Join(fmt.Errorf("apply host-inbound nftables filter: %w", err), barrierHandoffErr)
		}
		if staleErr := checkHostAuthSeam14969(); staleErr != nil {
			return errors.Join(fmt.Errorf("apply host-inbound nftables filter: %w", err), staleErr)
		}
		// #7181: the retained generation is unchanged and may still be
		// protecting, so this marks the applied state STALE rather than
		// clearing Established -- exactly the distinction a sticky bool cannot
		// express.
		d.noteHostInboundApplyFailed(time.Now())
		return errors.Join(fmt.Errorf("apply host-inbound nftables filter: %w", err), barrierHandoffErr)
	}
	// The real table just loaded (this boot, this process): record first-apply
	// ownership for `ensure` (best-effort; absence only makes it install).
	noteHostInboundInstalled()
	if overlay != nil {
		if verifyErr := nftInst().VerifyHostInboundOverlay(*overlay); verifyErr != nil {
			if seamErr := checkHostAuthSeam14969(); seamErr != nil {
				return seamErr
			}
			verifyErr = tagNftInstallErr(verifyErr)
			d.noteHostInboundApplyFailed(time.Now())
			if errors.Is(verifyErr, xnft.ErrGenerationChanged) {
				return &hostInboundOverlayGenRaceError{err: verifyErr}
			}
			return fmt.Errorf("verify host-input fence overlay: %w", verifyErr)
		}
	}
	if overlayConntrackReq != nil {
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		ctReq := *overlayConntrackReq
		ctErr := flushHostInputFenceConntrack(ctReq)
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		if ctErr != nil {
			// The verified head DROP is already fail-closed. Retain the exact
			// candidate as active and let the 30s debt owner retry conntrack;
			// only an old-set ACK failure blocks replacement.
			d.noteHostInputFenceConntrack(ctReq, ctErr)
			slog.Warn("host-input fence installed but conntrack revocation is owed; retaining exact retry debt", "err", ctErr)
		} else {
			d.noteHostInputFenceConntrack(ctReq, nil)
		}
		d.hostInputFenceConntrackActive.Store(&ctReq)
	}
	// The real table now covers every desired destination, so any additive gap
	// fence from a prior failed rerender is obsolete — a lingering gap would keep
	// denying an address the real table now serves. DeleteTable is idempotent
	// (a no-op when absent, the common case). #15221 (A36-03): a delete error
	// here means the gap table may STILL be installed and dropping, so track it
	// exactly like the pre-activation delete below: retain the fence spec and
	// OR the retention into GapFenceActive instead of swallowing the error into
	// a Current report with no fence standing. Traffic stays fail-closed (the
	// lingering fence only over-denies); the next successful real install
	// retries the delete and clears the marker.
	gapFenceRetained := false
	if err := nftInst().DeleteTable(xnft.HostInboundGapTableName); err != nil {
		if errors.Is(err, errHostAuthStaleOwner14969) {
			return err
		}
		slog.Warn("failed to delete obsolete host-inbound gap fence after successful real install",
			"err", err)
		gapFenceRetained = true
	} else {
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		d.hostInboundGapFenceSpec = nil
	}
	preActivationFenceRetained := false
	if err := nftInst().DeleteTable(xnft.HostInboundPreActivationTableName); err != nil {
		if errors.Is(err, errHostAuthStaleOwner14969) {
			return err
		}
		slog.Warn("failed to delete obsolete host-inbound preactivation fence after successful real install",
			"err", err)
		preActivationFenceRetained = true
	} else {
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		d.hostInboundPreActivationFence = nil
	}
	// #10751/B9: hand the early barrier off BEFORE recording applied-success.
	// The recorded generation and the commit result must agree: recording
	// success and then returning a handoff error claims a fresh policy the box
	// does not serve (it serves the real table PLUS the stale barrier). On a
	// removal failure the real table still stands, so enforcement is recorded
	// as established-but-STALE and the next apply retries the removal.
	var barrierHandoffErr error
	// B1: pre-handoff, a failed lo0 in this apply retains the barrier even
	// though the host-inbound scope installed cleanly — the barrier backstops
	// both scopes, and the lo0 error already fails the commit. The next
	// successful apply hands off.
	lo0RetainsBarrier := !d.earlyInputHandoffDone.Load() && d.lo0LastFailed.Load()
	// #10751 R5-B: re-sample at handoff over the SAME snapshot discipline
	// as the install, and prove coverage: a fresh desired destination NOT
	// in the just-installed scope means the ruleset does not cover it —
	// retain the barrier and fail so the next apply re-renders with it
	// covered. Rendered destinations, not raw rows, so lifeline-withheld
	// rows can neither hide a real newcomer nor force a spurious retry.
	// A removal needs no action (installed rules over-deny harmlessly).
	var freshSnaps []dpuserspace.InterfaceSnapshot
	var snapshotChanged []string
	if !d.earlyInputHandoffDone.Load() {
		freshSnaps = sampleHostInboundSnapshots(cfg)
		snapshotChanged = hostInboundCoverageNewcomers(cfg, desiredDrop, freshSnaps)
	}
	pendingRetainsBarrier := !d.earlyInputHandoffDone.Load() && hostInboundHasPendingEnforcingIntentFromSnapshots(cfg, freshSnaps)
	snapshotChangedRetainsBarrier := len(snapshotChanged) > 0
	// #16785/#17854: bound the PENDING hold alone. Once that bound
	// expires, a hold that is pending-only hands off anyway — the
	// #11577 per-interface backstop already installed with this render
	// plus the lease-triggered re-apply cover the pending unit, exactly
	// the post-handoff steady state the design already accepts. The lo0
	// and changed-address holds are NOT bounded (#17854): neither has a
	// substitute backstop, so both keep the barrier until a successful
	// apply hands off — and the changed hold already fails the commit to
	// drive exactly that retry.
	detail := ""
	if pendingRetainsBarrier {
		detail = hostInboundPendingDetail(cfg, freshSnaps)
	} else if snapshotChangedRetainsBarrier {
		detail = "addresses-changed:" + strings.Join(snapshotChanged, ",")
	} else if lo0RetainsBarrier {
		detail = "lo0"
	}
	if seamErr := checkHostAuthSeam14969(); seamErr != nil {
		return seamErr
	}
	if lo0RetainsBarrier {
		d.noteEarlyInputBarrierRetained(detail)
		slog.Warn("retaining early host-input barrier after real install: lo0 protection failed in this apply", "barrier_retained", true, "pending", detail)
	}
	if snapshotChangedRetainsBarrier {
		d.noteEarlyInputBarrierRetained(detail)
		slog.Warn("retaining early host-input barrier after real install: addresses changed during apply; retry",
			"newcomers", strings.Join(snapshotChanged, ","), "barrier_retained", true, "pending", detail)
		barrierHandoffErr = fmt.Errorf("host-inbound addresses changed during apply; retry: %s", strings.Join(snapshotChanged, ","))
	}
	pendingBoundExpired := false
	if pendingRetainsBarrier {
		pendingBoundExpired = d.noteEarlyInputPendingRetained(detail)
		slog.Warn("retaining early host-input barrier after real install: enforcing scopes have no address yet",
			"barrier_retained", !pendingBoundExpired, "pending", detail, "handoff_bound_expired", pendingBoundExpired)
	}
	effectiveLo0 := lo0RetainsBarrier
	effectivePending := pendingRetainsBarrier && !pendingBoundExpired
	effectiveChanged := snapshotChangedRetainsBarrier
	holdsBarrier := effectiveLo0 || effectivePending || effectiveChanged
	if !holdsBarrier {
		if pendingBoundExpired {
			slog.Warn("early host-input barrier handoff bound expired; handing off after real install", "bound", earlyInputPendingHandoffBound.String(), "pending", detail)
		}
		if barrierErr := d.removeEarlyInputBarrierAtHandoff(cfg, []string{xnft.HostInboundTableName}, desiredDrop); barrierErr != nil {
			if errors.Is(barrierErr, errHostAuthStaleOwner14969) {
				return fmt.Errorf("remove early host-input barrier after host-inbound install: %w", barrierErr)
			}
			barrierErr = tagNftInstallErr(barrierErr)
			slog.Warn("failed to remove early host-input barrier after real install", "err", barrierErr)
			barrierHandoffErr = fmt.Errorf("remove early host-input barrier after host-inbound install: %w", barrierErr)
		}
	}
	if seamErr := checkHostAuthSeam14969(); seamErr != nil {
		return seamErr
	}
	// #10752: the nft install guarantees conntrack is loaded, so re-establish
	// loose=0 here to close the early-boot race where the boot-time write hit
	// an unloaded module. Verified + counted; a manual revert converges on
	// the next successful apply.
	d.reassertTCPloosePosture()
	if seamErr := checkHostAuthSeam14969(); seamErr != nil {
		return seamErr
	}
	// #5566: reconcile Linux netfilter conntrack against the just-applied
	// host-inbound set. The early reply-direction established accept precedes
	// the per-zone coarse drops, while original-direction established traffic
	// is re-evaluated by ingress rules before the residual established accept.
	// Table replacement does not flush conntrack, so an EXISTING direct-kernel
	// connection admitted under a looser prior config could otherwise keep that
	// authorization after a service is removed. Flush the now-denied host-directed
	// entries so the next original-direction packet is re-evaluated against the
	// current rules — mirroring the Rust userspace local-delivery per-hit
	// re-eval/teardown. Best effort (see the function doc):
	// enforcement for NEW connections is already in place, so a flush failure never
	// fails the commit.
	// #6802: record the outcome as retry DEBT. Still not a commit failure — the
	// rationale above holds — but before #6802 a failure left no return value, no
	// dirty flag, no counter and no retry owner, so a now-denied host-inbound
	// flow kept its old authorization until it closed or timed out, with nothing
	// to notice or re-drive it.
	ctReq := hostInboundConntrackFlushRequest{
		views:         views,
		unzonedV4:     unzonedV4,
		unzonedV6:     unzonedV6,
		wgListenPorts: wgListenPorts,
	}
	d.noteHostInboundConntrackFlush(ctReq,
		d.flushDeniedHostInboundConntrack(views, unzonedV4, unzonedV6, wgListenPorts))
	if barrierHandoffErr != nil {
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		// The real table stands but the handoff is incomplete: established,
		// covering exactly the desired set, but STALE — never recorded as a
		// fresh success alongside a failing commit result.
		d.hostInboundEnforced.Store(true)
		d.hostInboundEstablished15264.Store(true)
		d.hostInboundCoveredAddrs = desiredDrop
		d.hostInboundDHCPRetainedAddrs = hostInboundDestinationWideDropAddrs(views, unzonedV4, unzonedV6)
		d.hostInboundGapFenceActive.Store(gapFenceRetained || preActivationFenceRetained)
		d.noteHostInboundApplyFailed(time.Now())
		return barrierHandoffErr
	}
	if seamErr := checkHostAuthSeam14969(); seamErr != nil {
		return seamErr
	}
	// A real host-inbound table is now installed and handed off. Record the
	// historical success; a later failed install retains that exact generation
	// and therefore skips the cold-boot fallback. This does not prove current
	// table presence (#5790).
	d.hostInboundEnforced.Store(true)
	d.hostInboundEstablished15264.Store(true)
	// #7181: advance the applied generation and clear the staleness flag and any
	// gap-fence marker -- the real table now covers the desired set on its own.
	d.noteHostInboundApplySucceeded()
	// A successful real ruleset supersedes any prior failed gap-only attempt.
	d.noteHostInboundGapApplyResult(nil)
	d.hostInboundGapFenceActive.Store(gapFenceRetained || preActivationFenceRetained)
	// #5789: the retained generation now covers EXACTLY this desired drop set.
	// Record it so a later failed rerender can tell which destinations a
	// subsequently-appeared address left uncovered.
	d.hostInboundCoveredAddrs = desiredDrop
	d.hostInboundDHCPRetainedAddrs = hostInboundDestinationWideDropAddrs(views, unzonedV4, unzonedV6)
	// B1/F3-A: a retained barrier is not a handoff — the next successful
	// apply removes it. The host-inbound scope itself installed cleanly,
	// so applied-success is still recorded.
	if !effectiveLo0 && !effectivePending && !effectiveChanged {
		if err := d.setEarlyInputHandoffDone(); err != nil {
			if errors.Is(err, errHostAuthStaleOwner14969) {
				return fmt.Errorf("record early-input handoff after host-inbound install: %w", err)
			}
			// The real table stands covering desiredDrop but the handoff
			// is incomplete without a durable marker: established-
			// but-STALE, and the next apply retries the marker.
			d.hostInboundEnforced.Store(true)
			d.hostInboundEstablished15264.Store(true)
			d.hostInboundCoveredAddrs = desiredDrop
			d.hostInboundDHCPRetainedAddrs = hostInboundDestinationWideDropAddrs(views, unzonedV4, unzonedV6)
			d.hostInboundGapFenceActive.Store(gapFenceRetained || preActivationFenceRetained)
			d.noteHostInboundApplyFailed(time.Now())
			return fmt.Errorf("record early-input handoff after host-inbound install: %w", err)
		}
		if seamErr := checkHostAuthSeam14969(); seamErr != nil {
			return seamErr
		}
		d.clearEarlyInputBarrierRetained()
	}
	slog.Info("host-inbound filter applied", "zones", len(views),
		"unzoned_deny_v4", len(unzonedV4), "unzoned_deny_v6", len(unzonedV6),
		"junos_host_deny_programs", len(programs))
	return nil
}

// installHostInboundGapFence installs the #5789 ADDITIVE gap fence for the
// supplied uncovered firewall-local addresses via nftApplyPayload. It is a
// SEPARATE xpf_hostinbound_gap table (a distinct input-hook base chain at
// nftHostInboundGapPriority, strictly after the main xpf_hostinbound table), so
// it denies only the newly-appeared destinations the retained generation does not
// cover WITHOUT replacing that generation — the retained table's per-service
// accepts for already-covered addresses stay intact. It is attempted on a failed
// day-2 rerender when hostInboundCoveredAddrs is missing a desired destination
// or a new DHCP backstop target appeared. A load failure returns the error (joined
// into the commit result by the caller) so new targets are never silently left
// without host-inbound protection. Caller guarantees an uncovered address or
// DHCP backstop target.
func (d *Daemon) installHostInboundGapFence(spec xnft.GapFenceSpec) error {
	if !spec.PreActivation {
		spec = mergeHostInboundGapFenceSpecs(d.hostInboundGapFenceSpec, spec)
	}
	// #6387 PR-3: install via netlink (parity-proven equivalent to the exec-`nft`
	// buildHostInboundGapFencePayload oracle).
	if err := nftInst().InstallGapFence(spec); err != nil {
		if errors.Is(err, errHostAuthStaleOwner14969) {
			return fmt.Errorf("install host-inbound coverage-gap fence: %w", err)
		}
		err = tagNftInstallErr(err)
		slog.Error("COVERAGE-GAP FAIL-OPEN GUARD: host-inbound real install failed AND the additive "+
			"gap fence for newly-appeared local addresses could not be installed; those addresses "+
			"may be reachable without host-inbound enforcement until the next successful commit",
			"err", err,
			"uncovered_v4", len(spec.UncoveredV4), "uncovered_v6", len(spec.UncoveredV6))
		return fmt.Errorf("install host-inbound coverage-gap fence: %w", err)
	}
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	if !spec.PreActivation {
		d.hostInboundGapFenceSpec = &spec
	}
	if spec.PreActivation {
		// This address fence is an anticipatory networkd handoff guard; no
		// real host-inbound install failed to warrant the coverage-gap warning.
		slog.Info("host-inbound pre-activation gap fence installed",
			"gap_v4", len(spec.UncoveredV4), "gap_v6", len(spec.UncoveredV6))
	} else {
		slog.Warn("host-inbound real install failed; retained generation does not cover newly-appeared "+
			"local addresses — installed an additive gap fence denying them (retained accepts preserved)",
			"gap_v4", len(spec.UncoveredV4), "gap_v6", len(spec.UncoveredV6))
	}
	return nil
}

func mergeHostInboundGapFenceSpecs(previous *xnft.GapFenceSpec, next xnft.GapFenceSpec) xnft.GapFenceSpec {
	if previous == nil {
		return next
	}
	next.UncoveredV4 = mergeHostInboundAddressLists(next.UncoveredV4, previous.UncoveredV4)
	next.UncoveredV6 = mergeHostInboundAddressLists(next.UncoveredV6, previous.UncoveredV6)
	next.UnleasedV4 = mergeHostInboundAddressLists(next.UnleasedV4, previous.UnleasedV4)
	next.UnleasedV6 = mergeHostInboundAddressLists(next.UnleasedV6, previous.UnleasedV6)
	next.UnleasedVRFSlavesV4 = mergeHostInboundAddressLists(next.UnleasedVRFSlavesV4, previous.UnleasedVRFSlavesV4)
	next.UnleasedVRFSlavesV6 = mergeHostInboundAddressLists(next.UnleasedVRFSlavesV6, previous.UnleasedVRFSlavesV6)
	next.DHCPv6Admit = mergeHostInboundAddressLists(next.DHCPv6Admit, previous.DHCPv6Admit)
	next.DHCPv6AdmitVRFSlaves = mergeHostInboundAddressLists(next.DHCPv6AdmitVRFSlaves, previous.DHCPv6AdmitVRFSlaves)
	next.SharedV4 = mergeHostInboundAddressLists(next.SharedV4, previous.SharedV4)
	next.SharedV6 = mergeHostInboundAddressLists(next.SharedV6, previous.SharedV6)
	next.LifelineNetdevs = mergeHostInboundAddressLists(next.LifelineNetdevs, previous.LifelineNetdevs)
	return next
}

// installHostInboundColdBootFence installs the #5644 (M37) cold-boot
// fail-closed host-inbound fence: a minimal xpf_hostinbound table that DENIES
// every host-bound service to firewall-local addresses in its rendered
// snapshot, admitting only mandatory L3 / return traffic (established/related,
// raw ESP+AH for host-terminated IPsec, IPv6 ND, v4/v6 PMTUD+error) and
// per-zone-scoped WireGuard listen ports. It is attempted only when the real
// host-inbound ruleset failed to load and hostInboundEnforced is false. False
// can coexist with a successfully loaded zero-drop table shell; it does not
// prove table absence.
//
// WHY THE FENCE SURFACE IS NOT A SEPARATE FILE (#7714 Seam A, measured and
// declined). The fence functions look like a cluster — 9 of them, 333 lines,
// in 4 runs — and their scope difference below reads like a seam. It is not one,
// because the file boundary would not carry the property:
//
//   - the scope is CHOSEN BY THE CALLERS, not by the fences.
//     `dpuserspace.BuildFenceAddrSets` is invoked inside `applyLo0Filter` and
//     `applyHostInboundFilter` — the REAL-ruleset functions — and the result is
//     passed in as `sets dpuserspace.FenceAddrSets`. The divergence is visible
//     precisely because the choice sits next to the scope it diverges from.
//   - the two surfaces share address-set helpers with distinct scopes.
//     `hostInboundDestinationWideDropAddrs` records the cold-boot fence's
//     destination-only coverage and the retained DHCP-backstop exclusions;
//     `hostInboundDesiredDropAddrs` / `hostInboundUncoveredDropAddrs` describe
//     the real table, including ingress-scoped deny destinations.
//
// So moving the fences out would separate the receivers from the choosers and
// from the helpers they share with the real path — making the relationship this
// comment exists to explain HARDER to see, not easier. The property is stated
// here instead, which is where a reader asking the question already is.
//
// Scope: the fence is the real table with every service ACCEPT removed, so its
// drop scope is NOT the real ruleset's scope — dpuserspace.BuildFenceAddrSets
// (#6492) derives it. Lifeline INTERFACES are excluded by the view builders as
// before, and any address that is ALSO configured on a lifeline interface is
// additionally WITHHELD: without the per-service accepts the fence's unqualified
// `ip daddr <addr> drop` would kill new management connections to a shared
// management IP. Conversely the fence covers every firewall-local address, not
// only the zone-model ones, so a zone-less router is fenced instead of getting an
// empty `policy accept` shell.
//
// The guarantee is narrower than "management is safe": no address configured on
// — or shared with — a lifeline interface is ever dropped here. A non-lifeline
// address the operator happens to manage the box on IS fenced for the fence
// window, with only the mandatory ct established,related admit keeping an open
// session up. See docs/host-inbound-service-matrix.md,
// "Lifeline exclusion is by address VALUE, in the fence and the real table". It carries no named counters (a fence is
// transient) so
// it has fewer moving parts than the real payload and is more likely to load when
// the real one hit a payload-specific nft error.
// After successful nft completion, hostInboundEnforced is set true whenever
// the fence contains a scoped drop: local-address, ingress-multicast-catalog, or
// a DHCP-backstop drop. A successful zero-scope shell leaves false so a later
// failed real invocation can try again with its snapshot.
// On failure (nft itself is broken) the error is returned and joined into the
// commit result; the caller logs it and the daemon has done all it can short of
// holding forwarding.
//
// On a successful fence, the whole-table fence IS the retained enforcement.
// Its address-local drop set — derived from sets, not from the real ruleset's
// desiredDrop, which #6492 made a different set in both directions — becomes
// hostInboundCoveredAddrs. That map tracks unicast-address coverage only;
// catalog-multicast drops are tracked by the retained ruleset itself.
func (d *Daemon) installHostInboundColdBootFence(sets dpuserspace.FenceAddrSets, wgListenPorts []uint16, wgZonePorts map[string][]uint16) error {
	views, unzonedV4, unzonedV6 := sets.Views, sets.UnzonedV4, sets.UnzonedV6
	fenceHasScopedDrop := hostInboundHasIngressScope(views, sets.UnzonedIngressNetdevs, sets.UnzonedIngressVRFSlaves) ||
		len(unzonedV4) > 0 || len(unzonedV6) > 0 ||
		len(sets.UnleasedV4) > 0 || len(sets.UnleasedV6) > 0
	logFenceWithheld(xnft.HostInboundTableName, sets)
	// #6492: the fence's own coverage, not the real ruleset's desired-drop set.
	// The two now differ in BOTH directions (lifeline-shared addresses withheld,
	// zone-less / unzoned-VIP addresses added), and hostInboundCoveredAddrs must
	// describe what the RETAINED enforcement — this fence — actually drops.
	destinationWide := hostInboundDestinationWideDropAddrs(views, unzonedV4, unzonedV6)
	// #6387 PR-3: install via netlink (parity-proven equivalent to the exec-`nft`
	// buildHostInboundFencePayload oracle).
	spec := xnft.FenceSpec{
		Views:                    toNftViews(views),
		UnzonedV4:                unzonedV4,
		UnzonedV6:                unzonedV6,
		WGListenPorts:            wgListenPorts,
		WGZonePorts:              wgZonePorts,
		UnleasedV4:               sets.UnleasedV4,
		UnleasedV6:               sets.UnleasedV6,
		UnleasedVRFSlavesV4:      sets.UnleasedVRFSlavesV4,
		UnleasedVRFSlavesV6:      sets.UnleasedVRFSlavesV6,
		DHCPv6Admit:              sets.AdmitV6,
		DHCPv6AdmitVRFSlaves:     sets.AdmitVRFSlavesV6,
		UnzonedIngressNetdevs:    sets.UnzonedIngressNetdevs,
		UnzonedIngressVRFSlaves:  sets.UnzonedIngressVRFSlaves,
		NoIPv6RejectZeroHopLimit: sets.NoIPv6RejectZeroHopLimit,
	}
	if err := nftInst().InstallColdBootFence(spec); err != nil {
		if errors.Is(err, errHostAuthStaleOwner14969) {
			return fmt.Errorf("install host-inbound cold-boot fail-closed fence: %w", err)
		}
		err = tagNftInstallErr(err)
		slog.Error("COLD-BOOT FAIL-OPEN GUARD: host-inbound install failed AND the fail-closed "+
			"fence could not be installed; host-bound services may be reachable without "+
			"host-inbound enforcement until the next successful commit re-renders the ruleset",
			"err", err)
		return fmt.Errorf("install host-inbound cold-boot fail-closed fence: %w", err)
	}
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	// Table live (scoped or shell): record first-apply ownership for `ensure`.
	noteHostInboundInstalled()
	if fenceHasScopedDrop {
		d.hostInboundEnforced.Store(true)
		d.hostInboundEstablished15264.Store(true)
		// #5789: the fence retains its address and ingress scopes; record its
		// destination coverage separately for the day-2 address handoff check.
		d.hostInboundCoveredAddrs = destinationWide
		d.hostInboundDHCPRetainedAddrs = destinationWide
		slog.Warn("host-inbound real install failed; fallback succeeded with address- and ingress-scoped DROPs for its rendered snapshot",
			"fenced_zones", len(views), "fenced_unzoned_v4", len(unzonedV4),
			"fenced_unzoned_v6", len(unzonedV6))
	} else {
		slog.Warn("host-inbound real install failed; fallback succeeded with zero address- and ingress-scoped DROPs; hostInboundEnforced remains false and another fallback requires a later failed real invocation reaching host-inbound while false",
			"fenced_zones", len(views), "fenced_unzoned_v4", len(unzonedV4),
			"fenced_unzoned_v6", len(unzonedV6))
	}
	return nil
}

// buildHostInboundFencePayload assembles the #5644 cold-boot fail-closed fence
// payload (see installHostInboundColdBootFence). It is the atomic-replace
// xpf_hostinbound table reduced to the scope-independent mandatory accepts,
// per-zone scoped WG accepts, and catch-all address DROPs, plus catalog-group
// DROPs on every represented ingress. It emits NO per-service accepts or named
// counters. Empty address inputs can still produce ingress group drops; a truly
// empty scope produces a zero-drop table shell. Split out as a pure function so
// tests can parse-check the full payload without invoking nft. A syntax error
// rejects the WHOLE payload and retains only the exact prior generation, if any.
func buildHostInboundFencePayload(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, wgListenPorts []uint16, wgZonePorts map[string][]uint16, unleasedV4, unleasedV6 []string, vrfBackstop dhcpBackstopLists) string {
	return buildHostInboundFencePayloadWithIngress(views, unzonedV4, unzonedV6, wgListenPorts, wgZonePorts, unleasedV4, unleasedV6, nil, nil, vrfBackstop)
}

func buildHostInboundFencePayloadWithIngress(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, wgListenPorts []uint16, wgZonePorts map[string][]uint16, unleasedV4, unleasedV6, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string, vrfBackstop dhcpBackstopLists) string {
	return buildFenceTablePayload(xnft.HostInboundTableName, nftHostInboundPriority, views, unzonedV4, unzonedV6, wgListenPorts, wgZonePorts, unleasedV4, unleasedV6, true, unzonedIngressNetdevs, unzonedIngressVRFSlaves, vrfBackstop)
}

// buildLo0FencePayload assembles the #6476 lo0 cold-boot fail-closed fence
// payload (see installLo0ColdBootFence). It shares mandatory admits,
// address-scoped drops, and the DHCP backstop sets (#14135) with the
// host-inbound fence, but deliberately omits the host-inbound stale-reply
// guard: lo0 protects a different policy surface and must preserve its
// established-flow admit. The fence is rendered into the xpf_lo0 table at
// the lo0 filter priority (0), the same slot the real lo0 RE-protection
// filter occupies, so a later successful InstallLo0 atomically replaces it.
// Used by the T1 parity gate to prove the netlink InstallLo0ColdBootFence
// is bit-equivalent. Empty address/backstop inputs intentionally produce a
// zero-drop shell.
func buildLo0FencePayload(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, wgZonePorts map[string][]uint16, unleasedV4, unleasedV6 []string, vrfBackstop dhcpBackstopLists) string {
	return buildFenceTablePayload(xnft.Lo0TableName, nftLo0FilterPriority, views, unzonedV4, unzonedV6, nil, wgZonePorts, unleasedV4, unleasedV6, false, nil, nil, vrfBackstop)
}

// buildFenceTablePayload renders a fail-closed cold-boot fence into the named
// inet table at the given hook-input priority: optionally the host-inbound
// stale-reply guard, then shared mandatory admits, scoped per-zone WG accepts,
// and catch-all DROPs for every firewall-local address the real ruleset would
// scope — per host-inbound-configured zone (default-deny parity, #3405) and the
// addressed-but-unzoned set (#4420 HI-2). These sets exclude lifeline INTERFACES,
// not lifeline address VALUES: a management address shared onto a non-lifeline
// interface is denied here like any other, and the drop carries no iifname
// (#6492 Finding A). During the fence window even a `system-services all` zone
// is denied (maximally fail-closed); the next clean commit restores the accepts.
// The shared mandatory/address rules cannot drift between host-inbound and lo0;
// only the host-inbound fence additionally drops catalog groups and non-unicast
// destinations on represented ingress before established accepts. Empty address
// inputs still permit those ingress-scoped drops; a truly empty scope emits no drops.
func buildFenceTablePayload(tableName string, priority int, views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, wgListenPorts []uint16, wgZonePorts map[string][]uint16, unleasedV4, unleasedV6 []string, guardStaleReplies bool, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string, vrfBackstop dhcpBackstopLists) string {
	var rules []string
	rules = append(rules, "add table inet "+tableName)
	rules = append(rules, "delete table inet "+tableName)
	rules = append(rules, "table inet "+tableName+" {")
	rules = append(rules, "  chain input {")
	rules = append(rules, fmt.Sprintf("    type filter hook input priority %d; policy accept;", priority))
	if drop := zeroHopLimitLocalDropText(false); drop != "" {
		rules = append(rules, drop)
	}
	if guardStaleReplies {
		rules = append(rules, hostInboundStaleReplyGuardText(
			xnft.HostInboundStaleReplyFenceRules(toNftViews(views), unzonedV4, unzonedV6, wgListenPorts),
		)...)
	}
	mandatory := hostInboundFenceMandatoryAdmitsViews(views)
	if guardStaleReplies {
		rules = append(rules, mandatory[0])
		emitHostInboundMulticastFenceDrops(&rules, views, unzonedIngressNetdevs, unzonedIngressVRFSlaves)
		rules = append(rules, mandatory[1:]...)
		rules = append(rules, "    ip6 daddr ff02::/16 icmpv6 type { 130, 131, 132, 143 } return")
		emitHostInboundNonUnicastFenceDrops(&rules, views, unzonedIngressNetdevs, unzonedIngressVRFSlaves)
		rules = append(rules, "    icmp type redirect drop")
		rules = append(rules, "    ct state established,related accept")
	} else {
		rules = append(rules, mandatory...)
		rules = append(rules, "    icmp type redirect drop")
		rules = append(rules, "    ct state established,related accept")
	}
	emitHostInboundFenceWGAdmits(&rules, views, wgZonePorts)
	emitDHCPBackstopAdmits(&rules, vrfBackstop)
	for _, v := range views {
		if len(v.V4Addrs) > 0 {
			rules = append(rules, "    ip daddr "+nftAddrSet(v.V4Addrs)+" drop")
		}
		if len(v.V6Addrs) > 0 {
			rules = append(rules, "    ip6 daddr "+nftAddrSet(v.V6Addrs)+" drop")
		}
	}
	if len(unzonedV4) > 0 {
		rules = append(rules, "    ip daddr "+nftAddrSet(unzonedV4)+" drop")
	}
	if len(unzonedV6) > 0 {
		rules = append(rules, "    ip6 daddr "+nftAddrSet(unzonedV6)+" drop")
	}
	emitDHCPBackstopHostInboundDeny(&rules, unleasedV4, unleasedV6, vrfBackstop)
	if guardStaleReplies {
		emitHostInboundLinkLocalFenceDrops(&rules, views, unzonedIngressNetdevs, unzonedIngressVRFSlaves)
	}
	rules = append(rules, "  }")
	if guardStaleReplies {
		emitHostReplyGuardChain(&rules)
	}
	rules = append(rules, "}")
	return strings.Join(rules, "\n") + "\n"
}

// hostInboundViewNDPDefaultText reports whether this view retains the
// ND default (#15931): no `ndp except` in its effective except set.
// Mirrors xnft's per-view helper.
func hostInboundViewNDPDefaultText(v dpuserspace.ZoneHostInboundView) bool {
	return !ndpTextExcluded(v.ProtocolsExcept)
}

// hostInboundAnyNDPDefaultText reports whether any view retains the ND
// default. With no views at all (no config) the mandatory admit holds.
func hostInboundAnyNDPDefaultText(views []dpuserspace.ZoneHostInboundView) bool {
	if len(views) == 0 {
		return true
	}
	for _, v := range views {
		if hostInboundViewNDPDefaultText(v) {
			return true
		}
	}
	return false
}

func ndpTextExcluded(except []string) bool {
	for _, tok := range except {
		if tok == "ndp" {
			return true
		}
	}
	return false
}

// emitHostInboundNDPAcceptsText appends the ND (133-136) accepts scoped
// to each retaining view's ingress (#15931), in the same shape the
// netlink builder emits (emitHostInboundNDPAcceptsNetlink) so T1 parity
// holds. Per retaining view: (a) an ingress-scoped admit covering BOTH
// the zone unicast destination union and link-scope multicast
// (ff02::/16 — solicited-node NS, RS to ff02::2, RA to ff02::1), so
// multicast ND is admitted for every retaining view (empty-token
// included) exactly as unicast; (b) a destination fallback for views
// with no ingress scope, even when a sibling view has ingress.
// Any-service retaining views skip counted steady-state admits unless their
// zone has a junos-host program; those scopes need ND before the program's
// fine terminal drops. Fence mode (counted=false) emits scoped any-service
// ND because it has no full-service admit. Excluding views emit nothing:
// their ingress/destination catch-alls deny ND. Unzoned and ambiguous ingress
// emit nothing (fail-closed).
// The unscoped accept is emitted ONLY when no view carries any scope
// at all (no views / no retaining ingress or address anywhere; e.g.
// the config-less fence) OR no view excludes ndp. When at least one
// sibling excludes, an empty/scopeless retaining view must NOT
// reinstate an unscoped accept: its ND arrives on sibling ingresses,
// whose excluding catch-alls deny it (Codex F1).
// counted attaches the aggregate counter name
// "xpfhia_icmp6_nd" to every emitted ND accept (steady state; fence
// callers pass false — fence tables declare no counter objects, #5719).
func emitHostInboundNDPAcceptsText(rules *[]string, views []dpuserspace.ZoneHostInboundView, counted bool, programs []dpuserspace.JunosHostProgram) {
	if !hostInboundAnyNDPDefaultText(views) {
		return
	}
	_, zoneIngressV6 := hostInboundZoneIngressDestinations(views)
	anyExcludes := false
	for _, v := range views {
		if !hostInboundViewNDPDefaultText(v) {
			anyExcludes = true
			break
		}
	}
	ndRule := "icmpv6 type { 133, 134, 135, 136 }"
	if counted {
		ndRule += " counter name \"" + xnft.HostInboundAcceptCounterName(xnft.HostInboundAcceptICMP6ND) + "\""
	}
	ndRule += " accept"
	anyScope := false
	for _, v := range views {
		if !hostInboundViewNDPDefaultText(v) {
			continue
		}
		if hostInboundAllowsAll(v) && counted {
			hasFineProgram := false
			for _, program := range programs {
				if program.Zone == v.Zone {
					hasFineProgram = true
					break
				}
			}
			if !hasFineProgram {
				continue
			}
		}
		direct := hostInboundDirectIngressNetdevs(v)
		scoped := false
		emitIngress := func(prefix string) {
			scoped = true
			// Unicast union dests plus link-local (#19269) and link-scope
			// multicast (multicast and late link-local dests may be absent
			// from the unicast union).
			if len(zoneIngressV6) > 0 {
				*rules = append(*rules, "    "+prefix+"ip6 daddr "+nftAddrSet(zoneIngressV6)+" "+ndRule)
			}
			*rules = append(*rules, "    "+prefix+"ip6 daddr fe80::/10 "+ndRule)
			*rules = append(*rules, "    "+prefix+"ip6 daddr ff02::/16 "+ndRule)
		}
		if len(direct) > 0 {
			emitIngress("iifname " + nftIifnameSet(direct) + " ")
		}
		for _, scope := range v.IngressVRFScopes {
			if scope.Master == "" || len(scope.Slaves) == 0 {
				continue
			}
			emitIngress(hostInboundVRFIngressPrefix(scope.Master, scope.Slaves))
			// #16861: NDISC keeps the member as iifname with sdif
			// unset (vrf_ip6_rcv), so the master+sdif pair above
			// never matches NA/NS to the firewall. Admit members by
			// their own iifname as well (not the master).
			emitIngress("iifname " + nftIifnameSet(scope.Slaves) + " ")
		}
		if scoped {
			anyScope = true
			continue
		}
		// Destination fallback (per view, even if a sibling has ingress).
		var addrs []string
		seen := map[string]bool{}
		for _, a := range append(append([]string{}, v.V6Addrs...), v.IngressDenyV6...) {
			if !seen[a] {
				seen[a] = true
				addrs = append(addrs, a)
			}
		}
		if len(addrs) > 0 {
			anyScope = true
			*rules = append(*rules, "    ip6 daddr "+nftAddrSet(addrs)+" "+ndRule)
		}
	}
	if anyScope {
		return
	}
	if anyExcludes {
		// No retaining scope exists, but a sibling exclusion does: an
		// unscoped accept would re-admit ND on the excluding view's
		// ingress/addresses. Emit nothing (fail-closed).
		return
	}
	*rules = append(*rules, "    "+ndRule)
}

// hostInboundFenceMandatoryAdmits returns the scope-independent
// (non-ND) mandatory admits plus the established accept, for tests
// comparing fence postures. ND is no longer scope-independent
// (#15931): it is emitted per retaining view by
// emitHostInboundNDPAcceptsText, so it is not listed here.
func hostInboundFenceMandatoryAdmits() []string {
	return []string{
		"    meta l4proto { 50, 51 } accept",
		"    icmpv6 type { 1, 2, 3, 4 } accept",
		"    icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
		"    icmp type redirect drop",
		"    ct state established,related accept",
	}
}

// hostInboundFenceMandatoryAdmitsViews: the fence's mandatory admits.
// ND admits are scoped per retaining view (#15931); nil views (no
// config) keep the unscoped mandatory ND admit. The established accept
// is NOT in this list: fence builders place it after their drops
// (cold-boot) or immediately after these admits (gap).
func hostInboundFenceMandatoryAdmitsViews(views []dpuserspace.ZoneHostInboundView) []string {
	out := []string{
		// Raw ESP (50) / AH (51) remains globally admitted before the
		// catalog-group drops.
		"    meta l4proto { 50, 51 } accept",
		"    icmpv6 type { 1, 2, 3, 4 } accept",
	}
	emitHostInboundNDPAcceptsText(&out, views, false, nil)
	out = append(out,
		"    icmp type { destination-unreachable, time-exceeded, parameter-problem } accept")
	return out
}

// emitHostInboundFenceWGAdmits scopes the whole-table cold-boot/lo0 fence's
// WireGuard exception exactly like the steady-state chain: it reuses the
// #12846 zone mapping, so lifeline-shared addresses withheld into
// IngressDenyV4/V6 (#12959) keep their unique-owner zone admit during a fence
// window, while ambiguous or unknown sources stay denied. Zones without a
// configured listener gain no ports, so no global port exception is possible.
func emitHostInboundFenceWGAdmits(rules *[]string, views []dpuserspace.ZoneHostInboundView, wgZonePorts map[string][]uint16) {
	ingress := hostInboundWireGuardZoneIngress(views)
	for _, family := range [...]string{"ip", "ip6"} {
		zones, addresses, _ := hostInboundWireGuardZoneAddresses(views, family)
		for _, zone := range zones {
			emitHostInboundWGIngressAccepts(rules, ingress[zone], family, addresses[zone], wgZonePorts[zone])
		}
	}
}

// emitHostInboundGapFenceWGAdmits scopes the additive gap fence's WireGuard
// exception with the same steady-state mapping (#12959), narrowed to the gap's
// uncovered destination set — a gap accept must never extend beyond it.
func emitHostInboundGapFenceWGAdmits(rules *[]string, views []dpuserspace.ZoneHostInboundView, uncoveredV4, uncoveredV6 []string, wgZonePorts map[string][]uint16) {
	ingress := hostInboundWireGuardZoneIngress(views)
	for _, family := range [...]string{"ip", "ip6"} {
		uncovered := uncoveredV4
		if family == "ip6" {
			uncovered = uncoveredV6
		}
		zones, addresses, _ := hostInboundWireGuardZoneAddresses(views, family)
		for _, zone := range zones {
			emitHostInboundWGIngressAccepts(rules, ingress[zone], family,
				intersectHostInboundAddresses(addresses[zone], uncovered), wgZonePorts[zone])
		}
	}
}

// hostInboundStaleReplyGuardText renders the #10752/#10764 catalog drops before
// the broad reply-direction accepts. The netlink renderer consumes the same
// StaleReplyGuardRule rows; T1 parity proves both enforcement paths agree.
// Per-ingress rules carry `iifname <set>`; a multi-VRF guard expands to one
// rule per master/slave scope. The uncovered-ingress fallback carries
// `iifname != <covered+reinject>` so trusted reinjects keep their exemption;
// fence guards carry no iifname predicate.
func hostInboundStaleReplyGuardText(guards []xnft.StaleReplyGuardRule) []string {
	out := make([]string, 0, len(guards))
	for _, guard := range guards {
		proto := "tcp"
		if guard.Proto == config.HostInboundProtoUDP {
			proto = "udp"
		}
		ports := make([]config.PortRange, len(guard.Ports))
		for i, port := range guard.Ports {
			ports[i] = config.PortRange{Lo: port, Hi: port}
		}
		vrfScopes := guard.IngressVRFScopes
		hasVRFScopes := len(vrfScopes) > 0
		if !hasVRFScopes {
			vrfScopes = []config.HostInboundVRFIngressScope{{}}
		}
		for _, vrf := range vrfScopes {
			scope := ""
			if len(guard.Ingress) > 0 {
				if guard.IngressNegated {
					scope = "iifname != " + nftIifnameSet(guard.Ingress) + " "
				} else {
					scope = "iifname " + nftIifnameSet(guard.Ingress) + " "
				}
			}
			if hasVRFScopes {
				scope += "iifname " + nftIifnameSet([]string{vrf.Master}) + " "
				if guard.IngressVRFNegated {
					scope += "meta sdifname != " + nftIifnameSet(vrf.Slaves) + " "
				} else {
					scope += "meta sdifname " + nftIifnameSet(vrf.Slaves) + " "
				}
			}
			out = append(out, fmt.Sprintf(
				"    ct state established,related ct direction reply %s%s daddr %s %s dport %s drop",
				scope, guard.Family, nftAddrSet(guard.Addresses), proto, renderHostInboundPortSpec(ports),
			))
		}
	}
	return out
}

// hostInboundDropAddrKey canonicalizes a firewall-local destination address into
// the coverage-set key "<fam>|<addr>" (fam '4' or '6', #5789). The address text
// is used verbatim (the builders already emit bare host addresses).
func hostInboundDropAddrKey(fam byte, addr string) string {
	return string(fam) + "|" + addr
}

// hostInboundCoveredFamilyAddrs returns syntactically valid, family-matched
// destination-wide addresses allowed to exempt the DHCP backstop from its
// additive local-address drop. Invalid keys cannot exempt traffic.
func hostInboundCoveredFamilyAddrs(covered map[string]struct{}) (v4, v6 []string) {
	seenV4, seenV6 := map[string]struct{}{}, map[string]struct{}{}
	for key := range covered {
		family, rawAddr, ok := strings.Cut(key, "|")
		if !ok || rawAddr == "" {
			continue
		}
		addr, err := netip.ParseAddr(rawAddr)
		if err != nil || addr.Zone() != "" {
			continue
		}
		switch family {
		case "4":
			if !addr.Is4() {
				continue
			}
			if _, exists := seenV4[rawAddr]; !exists {
				seenV4[rawAddr] = struct{}{}
				v4 = append(v4, rawAddr)
			}
		case "6":
			if !addr.Is6() || addr.Is4In6() {
				continue
			}
			if _, exists := seenV6[rawAddr]; !exists {
				seenV6[rawAddr] = struct{}{}
				v6 = append(v6, rawAddr)
			}
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

// hostInboundDesiredDropAddrs returns the set of firewall-local DESTINATION
// addresses the REAL host-inbound payload would install a catch-all DROP for in
// THIS snapshot (#5789): the union of every zone view's V4/V6 addresses and the
// addressed-but-unzoned sets, keyed by hostInboundDropAddrKey. This is the exact
// destination-coverage set compared against the retained generation's covered set
// to find an address that appeared AFTER the retained table was installed.
// IngressDenyV4/V6 are included: although withheld from destination-only policy,
// the real ruleset renders them as fail-closed ingress-scoped destination drops.
// junos-host PROGRAM (iifname) scopes are deliberately excluded: a program is
// address-independent, so a new ADDRESS on a program-covered interface surfaces
// here as a new destination key — precisely the #5789 path-2 gap.
func hostInboundDesiredDropAddrs(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string) map[string]struct{} {
	set := map[string]struct{}{}
	add := func(fam byte, addrs []string) {
		for _, a := range addrs {
			set[hostInboundDropAddrKey(fam, a)] = struct{}{}
		}
	}
	for _, v := range views {
		add('4', v.V4Addrs)
		add('6', v.V6Addrs)
		add('4', v.IngressDenyV4)
		add('6', v.IngressDenyV6)
	}
	add('4', unzonedV4)
	add('6', unzonedV6)
	return set
}

// hostInboundDestinationWideDropAddrs returns only unicast addresses protected
// by destination-wide rules. IngressDeny addresses are ingress-netdev scoped and
// must not exempt a different DHCP backstop interface from its local-address drop.
func hostInboundDestinationWideDropAddrs(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string) map[string]struct{} {
	set := map[string]struct{}{}
	for _, view := range views {
		for _, addr := range view.V4Addrs {
			set[hostInboundDropAddrKey('4', addr)] = struct{}{}
		}
		for _, addr := range view.V6Addrs {
			set[hostInboundDropAddrKey('6', addr)] = struct{}{}
		}
	}
	for _, addr := range unzonedV4 {
		set[hostInboundDropAddrKey('4', addr)] = struct{}{}
	}
	for _, addr := range unzonedV6 {
		set[hostInboundDropAddrKey('6', addr)] = struct{}{}
	}
	return set
}

// hostInboundAddrMatchesFamily reports whether a is a syntactically valid
// bare address of fam ('4' or '6'). A 4-in-6 literal is neither: it renders
// as ::ffff:a.b.c.d, which neither the text oracle's `ip`/`ip6 daddr` nor
// the netlink payload compare can express as a host address of one family.
func hostInboundAddrMatchesFamily(fam byte, a string) bool {
	addr, err := netip.ParseAddr(a)
	if err != nil || addr.Zone() != "" {
		return false
	}
	switch fam {
	case '4':
		return addr.Is4()
	case '6':
		return addr.Is6() && !addr.Is4In6()
	}
	return false
}

// hostInboundUncoveredDropAddrs returns the desired-drop addresses (v4, v6, bare,
// de-duplicated, sorted) that are NOT in `covered` — the destinations the
// retained generation has no deny for (#5789). Empty covered (cold boot) makes
// every desired address uncovered. The returned lists feed
// buildHostInboundGapFencePayload.
//
// #15977 audit: production producers split by family via
// strings.Contains(host, ":") on hostIPFromCIDR output (which re-renders
// through net.ParseIP, so a v6 literal always contains ':' and a v4 literal
// never does) — mis-family cannot arise there today. The filter below keeps
// that guarantee at THIS boundary regardless of producer: a wrong-family or
// malformed literal is dropped rather than emitted as `ip daddr <v6>` /
// `ip6 daddr <v4>` (the text oracle copies literals verbatim via nftAddrSet;
// the netlink builder fails the whole plan on the same token — a divergent,
// fail-closed-but-loud outcome this filter makes unreachable from here).
func hostInboundUncoveredDropAddrs(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, covered map[string]struct{}) (v4, v6 []string) {
	seen4, seen6 := map[string]struct{}{}, map[string]struct{}{}
	consider := func(fam byte, addrs []string, seen map[string]struct{}, out *[]string) {
		for _, a := range addrs {
			if !hostInboundAddrMatchesFamily(fam, a) {
				continue
			}
			if _, dup := seen[a]; dup {
				continue
			}
			if _, ok := covered[hostInboundDropAddrKey(fam, a)]; ok {
				continue
			}
			seen[a] = struct{}{}
			*out = append(*out, a)
		}
	}
	for _, view := range views {
		consider('4', view.V4Addrs, seen4, &v4)
		consider('6', view.V6Addrs, seen6, &v6)
		consider('4', view.IngressDenyV4, seen4, &v4)
		consider('6', view.IngressDenyV6, seen6, &v6)
	}
	consider('4', unzonedV4, seen4, &v4)
	consider('6', unzonedV6, seen6, &v6)
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

// hostInboundWithoutAddrs returns addrs minus any bare address present in
// drop, preserving order. A new slice is always returned (never mutates
// the inputs). Used to withhold lifeline-shared values from the gap drop
// set (#10751 R7-C).
func hostInboundWithoutAddrs(addrs, drop []string) []string {
	if len(addrs) == 0 || len(drop) == 0 {
		return addrs
	}
	omit := make(map[string]bool, len(drop))
	for _, a := range drop {
		omit[a] = true
	}
	var out []string
	for _, a := range addrs {
		if !omit[a] {
			out = append(out, a)
		}
	}
	return out
}

// intersectHostInboundAddresses returns the exact-string intersection of two
// address lists in the first list's order without mutating either input. The
// gap fence uses it for lifeline-shared exceptions and per-zone WG scope.
func intersectHostInboundAddresses(addrs, candidates []string) []string {
	if len(addrs) == 0 || len(candidates) == 0 {
		return nil
	}
	keep := make(map[string]bool, len(candidates))
	for _, a := range candidates {
		keep[a] = true
	}
	var out []string
	for _, a := range addrs {
		if keep[a] {
			out = append(out, a)
		}
	}
	return out
}

// buildHostInboundGapFencePayload assembles the #5789 ADDITIVE gap fence: a
// SEPARATE inet xpf_hostinbound_gap table at nftHostInboundGapPriority (strictly
// AFTER the main xpf_hostinbound table) that installs explicit address DROPs
// for supplied uncovered firewall-local addresses plus family-scoped DHCP
// interface backstops that exclude valid retained destinations. It admits the
// same mandatory L3 / return traffic and per-zone-scoped WG ports only for
// addresses included in the gap. Unlike the whole-table cold-boot fence it does
// NOT replace xpf_hostinbound, so the retained generation's per-service ACCEPTS
// for already-covered addresses stay intact: the main table (prio 10) keeps
// deciding those addresses, while newly-appeared uncovered or same-interface
// newcomer addresses are dropped by the gap backstop. An empty retained family
// set keeps that family's DHCP backstop unconditional. Lifeline-shared address
// VALUES stay IN the uncovered lists (bare DROP on data ingress) with a preceding
// lifeline-ingress exception ACCEPT (#10751 M1 ingress-aware scope): a bare gap
// DROP carries no per-service accepts, but withholding shared values outright
// left them fail-open post-handoff, when no barrier stands behind the gap
// (supersedes the R7-C global withhold for the install; the handoff baseline still
// excludes shared, so pre-handoff refusal is unchanged). Callers must only invoke
// this with a non-empty uncovered set (an all-empty payload would be a pointless
// zero-drop shell); an empty set instead deletes the table.
func buildHostInboundGapFencePayload(views []dpuserspace.ZoneHostInboundView, uncoveredV4, uncoveredV6 []string, wgListenPorts []uint16, wgZonePorts map[string][]uint16, unleasedV4, unleasedV6, sharedV4, sharedV6, lifelineNetdevs []string, vrfBackstop dhcpBackstopLists, retainedV4, retainedV6 []string) string {
	return buildHostInboundGapFencePayloadForTable(
		xnft.HostInboundGapTableName, nftHostInboundGapPriority,
		views, uncoveredV4, uncoveredV6, wgListenPorts, wgZonePorts,
		unleasedV4, unleasedV6, sharedV4, sharedV6, lifelineNetdevs,
		vrfBackstop, retainedV4, retainedV6,
	)
}

func buildHostInboundPreActivationFencePayload(spec xnft.GapFenceSpec) string {
	return buildHostInboundGapFencePayloadForTable(
		xnft.HostInboundPreActivationTableName, nftHostInboundPreActivationPriority,
		nil, spec.UncoveredV4, spec.UncoveredV6, nil, nil,
		nil, nil, spec.SharedV4, spec.SharedV6, spec.LifelineNetdevs,
		dhcpBackstopLists{}, nil, nil,
	)
}

func buildHostInboundGapFencePayloadForTable(tableName string, priority int, views []dpuserspace.ZoneHostInboundView, uncoveredV4, uncoveredV6 []string, wgListenPorts []uint16, wgZonePorts map[string][]uint16, unleasedV4, unleasedV6, sharedV4, sharedV6, lifelineNetdevs []string, vrfBackstop dhcpBackstopLists, retainedV4, retainedV6 []string) string {
	var rules []string
	rules = append(rules, "add table inet "+tableName)
	rules = append(rules, "delete table inet "+tableName)
	rules = append(rules, "table inet "+tableName+" {")
	rules = append(rules, "  chain input {")
	rules = append(rules, fmt.Sprintf("    type filter hook input priority %d; policy accept;", priority))
	if drop := zeroHopLimitLocalDropText(false); drop != "" {
		rules = append(rules, drop)
	}
	rules = append(rules, hostInboundStaleReplyGuardText(
		xnft.HostInboundStaleReplyGuardRules(nil, uncoveredV4, uncoveredV6, wgListenPorts, false),
	)...)
	rules = append(rules, hostInboundFenceMandatoryAdmitsViews(views)...)
	rules = append(rules, "    icmp type redirect drop")
	rules = append(rules, "    ct state established,related accept")
	emitHostInboundGapFenceWGAdmits(&rules, views, uncoveredV4, uncoveredV6, wgZonePorts)
	emitDHCPBackstopAdmits(&rules, vrfBackstop)
	// #10751 M1/Opus9: admit shared values on lifeline ingress ahead of
	// the bare DROP (mirrors the netlink builder; parity-pinned). Two
	// rules per family: iifname for unenslaved lifelines, meta sdifname
	// for VRF-enslaved members (LOCAL_IN shows the master) — no
	// vrf-mgmt blanket, so non-lifeline members stay denied.
	if len(lifelineNetdevs) > 0 {
		if len(sharedV4) > 0 {
			rules = append(rules, "    iifname "+nftIifnameSet(lifelineNetdevs)+" ip daddr "+nftAddrSet(sharedV4)+" accept")
			rules = append(rules, "    meta sdifname "+nftIifnameSet(lifelineNetdevs)+" ip daddr "+nftAddrSet(sharedV4)+" accept")
		}
		if len(sharedV6) > 0 {
			rules = append(rules, "    iifname "+nftIifnameSet(lifelineNetdevs)+" ip6 daddr "+nftAddrSet(sharedV6)+" accept")
			rules = append(rules, "    meta sdifname "+nftIifnameSet(lifelineNetdevs)+" ip6 daddr "+nftAddrSet(sharedV6)+" accept")
		}
	}
	if len(uncoveredV4) > 0 {
		rules = append(rules, "    ip daddr "+nftAddrSet(uncoveredV4)+" drop")
	}
	if len(uncoveredV6) > 0 {
		rules = append(rules, "    ip6 daddr "+nftAddrSet(uncoveredV6)+" drop")
	}
	emitDHCPBackstopGapHostInboundDeny(&rules, unleasedV4, unleasedV6, vrfBackstop, retainedV4, retainedV6)
	rules = append(rules, "  }")
	rules = append(rules, "}")
	return strings.Join(rules, "\n") + "\n"
}

// hostInboundFailOpenState groups the four previous-apply host-inbound
// fail-open / ambiguity sets used purely for low-noise state-transition
// logging. All maps are written and read only under applySem via
// applyHostInboundFilter.
type hostInboundFailOpenState struct {
	// addresslessZones is the set of configured host-inbound-enforcing zones
	// observed in the transient unicast local-address fail-open window on the
	// PREVIOUS apply (#3698): at least one non-lifeline interface has no
	// resolvable address, so its unicast destination default-deny cannot be scoped.
	addresslessZones map[string]bool

	// addresslessIfaces is the set of {zone, interface-unit, family} unicast
	// local-address fail-open windows observed on the PREVIOUS apply (#3710),
	// keyed as "<zone>|<iface>|<family>". This refines addresslessZones: a
	// DHCP/DHCPv6 client on a non-lifeline unit has no resolved address in that
	// family yet, which the zone-level signal hides beside a statically-addressed
	// sibling or on one side of a dual-stack edge.
	addresslessIfaces map[string]bool

	// ambiguousAddrs is the set of firewall-local addresses observed on the
	// PREVIOUS apply that are host-inbound-reachable from more than one security
	// zone with DIFFERING host-inbound service/protocol sets (#3718 Option B),
	// keyed as "<family>|<addr>". The kernel host-inbound chain matches
	// destination address only, so such an address's admission verdict is decided
	// order-dependently by whichever zone sorts first (and can disagree with the
	// ingress-scoped userspace-dp path). The strict commit gate rejects this; a
	// tolerant / peer-synced load (#1960) can slip one through, and unlike the
	// addressless window it is NOT self-healing.
	ambiguousAddrs map[string]bool

	// ambiguousIngress is the set of effective VRF netdevs observed on the
	// PREVIOUS apply whose claims span multiple host-inbound views (#10431). The
	// kernel cannot distinguish their ingress zones; destination-owner service
	// rights precede a counted fail-closed catch-all.
	ambiguousIngress map[string]bool
}

// logHostInboundAddresslessTransitions emits a state-transition log whenever a
// configured host-inbound-enforcing zone ENTERS or LEAVES the transient
// unicast local-address fail-open window (#3698) — a non-lifeline interface has
// no resolvable address yet, so its local-address default-deny cannot be scoped.
// It compares the current addressless set against the set observed on the
// previous apply (d.hostInboundFailOpen.addresslessZones) so a zone that stays addressless
// across repeated commits / DHCP renewals is logged once (on entry), not every
// apply — the low-noise contract for an address-snapshot transition. Recovery
// is observed before the nft transaction below, so the log is not publication
// proof. Runs under applySem
// (the sole caller, applyHostInboundFilter, is invoked from applyConfigLocked),
// so the map access needs no extra locking. The current window is also exported
// as the xpf_host_inbound_addressless_zones gauge (pkg/api), which is scraped
// from the active config independently of this log.
func (d *Daemon) logHostInboundAddresslessTransitions(cfg *config.Config) {
	current := make(map[string]bool)
	for _, z := range dpuserspace.AddresslessEnforcingZones(cfg) {
		current[z.Zone] = true
		if !d.hostInboundFailOpen.addresslessZones[z.Zone] {
			slog.Warn("host-inbound zone has no address yet — local-address default-deny NOT enforced until an address appears (transient fail-open window); catalog multicast remains ingress-gated",
				"zone", z.Zone, "interfaces", strings.Join(z.Interfaces, ","))
		}
	}
	for zone := range d.hostInboundFailOpen.addresslessZones {
		if !current[zone] {
			// This reports snapshot recovery before nftApplyPayload runs; installation
			// success is determined later in applyHostInboundFilter.
			slog.Info("host-inbound zone now has an address — local-address default-deny can be scoped (fail-open window closed)",
				"zone", zone)
		}
	}
	d.hostInboundFailOpen.addresslessZones = current
}

// logHostInboundAddresslessIfaceTransitions emits a state-transition log whenever
// a {zone, interface-unit, family} ENTERS or LEAVES the transient local-address
// fail-open window at per-interface/per-family granularity (#3710). The
// zone-level logHostInboundAddresslessTransitions above marks a zone scoped (and
// stays silent) as soon as ANY of its interfaces resolves ANY address in EITHER
// family, so a MIXED zone hides the gap: a DHCP-pending interface beside a
// statically-addressed sibling, or the IPv6 side of a dual-stack edge whose v6
// lease lands after its v4. Unicast enforcement is per destination address and
// family, so those finer local-address gaps remain even while multicast groups
// are gated by ingress. The current set is compared with the previous apply to
// avoid repeated logs. Runs under applySem, and the set is exported as the
// xpf_host_inbound_addressless_interfaces gauge (pkg/api).
func (d *Daemon) logHostInboundAddresslessIfaceTransitions(cfg *config.Config) {
	current := make(map[string]bool)
	for _, i := range dpuserspace.AddresslessEnforcingInterfaces(cfg) {
		key := i.Zone + "|" + i.Interface + "|" + i.Family
		current[key] = true
		if !d.hostInboundFailOpen.addresslessIfaces[key] {
			slog.Warn("host-inbound interface has no address in this family yet — local-address default-deny NOT enforced until a lease arrives (transient fail-open window); catalog multicast remains ingress-gated",
				"zone", i.Zone, "interface", i.Interface, "family", i.Family, "reason", i.Reason)
		}
	}
	for key := range d.hostInboundFailOpen.addresslessIfaces {
		if !current[key] {
			// This reports snapshot recovery before nftApplyPayload runs; installation
			// success is determined later in applyHostInboundFilter.
			slog.Info("host-inbound interface now has an address in this family — local-address default-deny can be scoped (fail-open window closed)",
				"key", key)
		}
	}
	d.hostInboundFailOpen.addresslessIfaces = current
}

// logHostInboundAmbiguousTransitions emits a state-transition log whenever a
// firewall-local address ENTERS or LEAVES the #3718 ambiguity set — an address
// host-inbound-reachable from more than one security zone with DIFFERING
// host-inbound service/protocol sets. The kernel host-inbound chain matches on
// destination address only (no ingress predicate) over a single global input
// chain, so such an address's admission verdict is order-dependent (the
// earlier-sorting zone decides the packet) and can disagree with the
// ingress-scoped userspace-dp path — a zone-isolation failure. The strict commit
// gate (config.validateDuplicateHostLocalAddressStrict) rejects this; a tolerant
// / peer-synced load (#1960) can slip one through, and unlike the addressless
// window it does NOT self-heal, so the warning stands until the operator fixes
// the config. It compares against the set observed on the previous apply
// (d.hostInboundFailOpen.ambiguousAddrs) so a persisting ambiguity is logged once (on
// entry), not every apply. Runs under applySem (via applyHostInboundFilter), so
// the map access needs no extra locking. The current set is also exported as the
// xpf_host_inbound_ambiguous_addresses gauge (pkg/api), scraped independently.
func (d *Daemon) logHostInboundAmbiguousTransitions(cfg *config.Config) {
	current := make(map[string]bool)
	for _, a := range dpuserspace.AmbiguousHostInboundAddresses(cfg) {
		key := a.Family + "|" + a.Address
		current[key] = true
		if !d.hostInboundFailOpen.ambiguousAddrs[key] {
			slog.Warn("host-inbound address is reachable from multiple zones with differing host-inbound sets — the kernel destination-address-only verdict is order-dependent and may disagree with the ingress-scoped userspace path (zone-isolation failure); assign the address to one zone or make the host-inbound sets identical (#3718)",
				"address", a.Address, "family", a.Family, "zones", strings.Join(a.Zones, ","))
		}
	}
	for key := range d.hostInboundFailOpen.ambiguousAddrs {
		if !current[key] {
			slog.Info("host-inbound address ambiguity resolved — the address no longer has an order-dependent host-inbound verdict",
				"address", key)
		}
	}
	d.hostInboundFailOpen.ambiguousAddrs = current
}

// logHostInboundAmbiguousIngressTransitions warns when a shared effective
// netdev enters or leaves the ambiguous-claim set. The renderer applies
// destination-owner service rights before a counted fail-closed drop; log only
// state transitions so repeated config applies do not flood the operator.
func (d *Daemon) logHostInboundAmbiguousIngressTransitions(views []dpuserspace.ZoneHostInboundView) {
	current := make(map[string]bool)
	for _, netdev := range hostInboundAmbiguousIngressNetdevs(views) {
		current[netdev] = true
		if !d.hostInboundFailOpen.ambiguousIngress[netdev] {
			slog.Warn("host-inbound effective VRF netdev has ambiguous zone ownership — applying destination-owner service rights before a counted fail-closed drop (#11331)",
				"netdev", netdev, "counter_zone", dpuserspace.UnzonedHostInboundZoneLabel)
		}
	}
	for netdev := range d.hostInboundFailOpen.ambiguousIngress {
		if !current[netdev] {
			slog.Info("host-inbound ambiguous VRF netdev ownership resolved — zone-scoped ingress rules restored",
				"netdev", netdev)
		}
	}
	d.hostInboundFailOpen.ambiguousIngress = current
}

// hostInboundHasEnforceableView reports whether a view carries a local address
// or ingress scope. Addressless ingress views remain significant because the
// multicast catalog gate applies before any local address is configured;
// legacy/manual address-only views remain supported.
func hostInboundHasEnforceableView(views []dpuserspace.ZoneHostInboundView) bool {
	for _, v := range views {
		if len(v.V4Addrs) > 0 || len(v.V6Addrs) > 0 || len(v.IngressNetdevs) > 0 ||
			len(v.IngressVRFScopes) > 0 || len(v.IngressDenyNetdevs) > 0 {
			return true
		}
	}
	return false
}

// hostInboundHasIngressScope also includes unzoned physical and VRF ingress,
// which needs a table-level catalog-group default-deny despite having no
// address set.
func hostInboundHasIngressScope(views []dpuserspace.ZoneHostInboundView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) bool {
	return hostInboundHasEnforceableView(views) || len(unzonedIngressNetdevs) > 0 || len(unzonedIngressVRFSlaves) > 0
}

// buildHostInboundFilterPayload assembles the exact `nft -f -` payload for the
// host-inbound kernel chain. Split out as a pure function so tests can
// parse-check the full payload without invoking nft. A syntax error on any line
// rejects the WHOLE payload (atomic load), so the chain fails closed-as-absent
// rather than half-applied.
//
// Atomic replace idiom: `add table` (create if absent), `delete table` (now
// always has a target -> removes the old chain AND its stateful objects), then a
// fresh `table { ... }` body. This replaces the plain create/flush/redefine used
// by lo0: `flush table` empties rules but does NOT delete named counter objects,
// so redeclaring the per-zone DROP counters (below) on the next commit would
// collide ("File exists"). delete+recreate guarantees the named counters are
// declared exactly once and never leaves a stale counter for a removed zone.
// (A consequence: the host-inbound deny counters reset to zero on every
// rebuild — every commit and every DHCP/DHCPv6 address change that re-renders
// the table. Prometheus rate() handles the reset; documented on the metric.)
//
// Layout of `chain input` (type filter hook input priority 10; policy accept —
// distinct from the xpf_lo0 chain's priority 0 so this host-inbound backstop
// evaluates AFTER the lo0 input filter, #3364):
//
//  1. meta l4proto { 50, 51 } accept — raw ESP/AH exemption for
//     host-terminated IPsec (mirrors the userspace
//     stage_ipsec_passthrough_check); the kernel XFRM stack decrypts before
//     any host-inbound deny can apply.
//
//  2. icmp type redirect drop (#19494) followed by
//     ct state established,related ct direction reply accept — ICMPv4 Redirect
//     (type 5) is dropped before conntrack accepts RELATED replies, and only
//     firewall-originated reply traffic is admitted before ingress judgement;
//     original-direction established traffic is intentionally re-evaluated.
//
//  3. icmpv6 ND + error/PMTUD accept, icmp error/PMTUD accept — IPv6 Neighbor
//     Discovery and v4/v6 PMTUD/error control messages (dest-unreachable,
//     packet-too-big, time-exceeded, parameter-problem) are mandatory link
//     operation, never a "service" exposure; accepted globally so a host-inbound
//     set omitting `ping` does not black-hole PMTUD/ND/error delivery. This set
//     is mirrored by the userspace host-inbound exemption (#3171) so kernel and
//     XSK LocalDelivery agree. Echo-request stays gated on the `ping` service.
//     3b. #11076: when WireGuard is configured, each serving zone admits its
//     own listen ports only to that zone's local destination addresses. The XDP
//     shim steers local-destination UDP to the kernel WG socket, so restricted
//     zones retain fresh passive-handshake access without a global or unzoned
//     port exception; all other host-bound addresses keep default-deny.
//
//  4. VRF slave names with no surviving zone are denied by `meta sdifname`
//     before any zone rule scoped to their shared LOCAL_IN master. Ingress-zone
//     service rules judge each view's policy against every zone-owned and
//     lifeline-withheld destination; ambiguous effective targets retain owner-
//     specific admits plus a counted catch-all drop.
//
//  5. Other known unzoned physical ingress is denied by iifname before
//     `ct state established,related accept`, which preserves established traffic
//     only for ingress that survived source-zone adjudication.
//
//  6. Per host-inbound-configured zone, per family with addresses:
//     - if `any-service`: <fam> daddr <addrs> accept (and no deny — the
//     operator opened the zone to all services). NOT `all`: #3226 narrowed
//     `all` to the named union, so it flows through the per-match path below.
//     - else: one accept per listed service/protocol scoped to the zone addrs
//     (`protocols all` expands to the routing-protocol set — #3199, NOT a
//     blanket accept), then a catch-all
//     `<fam> daddr <addrs> counter name "<n>" drop` (Junos default-deny to the
//     host is a silent drop). The named counter `<n>` is declared at the top of
//     the table body and scraped per zone/family into the
//     xpf_host_inbound_kernel_denies_total metric (#3361) — distinct from the
//     userspace-dp xpf_host_inbound_denies_total path (#3326).
//
//     dataplaneFresh is the #9637-D1 pre-landing fail-closed gate: true iff the
//     userspace dataplane runs this generation's snapshot (set at the single
//     ApplyConfig call site, consulted here). When false the render omits the
//     reinject accept below — byte-identical to the pre-#9637 ruleset — so a
//     #5679 deferred-error generation (nft at N+1, dataplane at N) cannot admit a
//     fresh address the dataplane never authorized, and a post-install failure
//     removes an installed accept on the next render. The F3 window is closed by
//     construction, not by probe.
func buildHostInboundFilterPayload(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, programs []dpuserspace.JunosHostProgram, wgZonePorts map[string][]uint16, dataplaneFresh bool) string {
	return buildHostInboundFilterPayloadWithAdmit(views, unzonedV4, unzonedV6, programs, wgZonePorts, dataplaneFresh, false)
}

func buildHostInboundFilterPayloadWithAdmit(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, programs []dpuserspace.JunosHostProgram, wgZonePorts map[string][]uint16, dataplaneFresh bool, admitZeroHop bool) string {
	return buildHostInboundFilterPayloadWithUnzonedIngress(views, unzonedV4, unzonedV6, nil, nil, programs, wgZonePorts, dataplaneFresh, nil, nil, nil, dhcpBackstopLists{}, admitZeroHop)
}

func buildHostInboundFilterPayloadWithOverlay(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, programs []dpuserspace.JunosHostProgram, wgZonePorts map[string][]uint16, dataplaneFresh bool, overlay *xnft.HostInputFenceOverlay, unleasedV4, unleasedV6 []string, vrfBackstop dhcpBackstopLists) string {
	return buildHostInboundFilterPayloadWithUnzonedIngress(views, unzonedV4, unzonedV6, nil, nil, programs, wgZonePorts, dataplaneFresh, overlay, unleasedV4, unleasedV6, vrfBackstop, false)
}

func buildHostInboundFilterPayloadWithUnzonedIngress(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string, programs []dpuserspace.JunosHostProgram, wgZonePorts map[string][]uint16, dataplaneFresh bool, overlay *xnft.HostInputFenceOverlay, unleasedV4, unleasedV6 []string, vrfBackstop dhcpBackstopLists, admitZeroHop ...bool) string {
	// #11076: the stale-reply guards are scope-independent (port set only);
	// derive the flat set from the zone map. Nothing else in this builder
	// may use flat ports — WireGuard admission is per-zone below.
	wgListenPorts := flatWireGuardPorts(wgZonePorts)
	screenFloodRules := xnft.HostInboundScreenFloodRules(toNftViews(views))
	// Pre-pass: collect the named DROP counters the chain will reference, so they
	// can be declared at the top of the table body BEFORE the chain. A counter is
	// emitted exactly when emitHostInboundZone emits a catch-all drop
	// (hostInboundEmitsDrop) — the two MUST agree on that condition or nft rejects
	// the load (reference to an undeclared counter / declared-but-unused is fine,
	// but an undeclared reference is a hard error).
	//
	// The counter name is keyed only on (zone, family) — and so is the DROP rule
	// that references it (emitHostInboundZone). With per-interface host-inbound
	// overrides (#3362) a single zone can yield MULTIPLE views sharing the same
	// v.Zone (an override view plus the zone-default view), each emitting its own
	// catch-all DROP that references the same "<zone>_<fam>" counter. That is the
	// intended aggregation (one per-zone/family kernel-deny counter the #3361
	// scraper reads back via ParseHostInboundDenyCounterName), but the declaration
	// must be emitted EXACTLY ONCE: nft rejects `counter <name> {}` declared
	// twice in the same table body ("File exists"). Dedup the declarations on the
	// counter NAME so each is declared once no matter how many views share a zone;
	// the per-view DROP rules below still all reference it.
	var counters []string
	seenCounter := map[string]bool{}
	addCounter := func(name string) {
		if seenCounter[name] {
			return
		}
		seenCounter[name] = true
		counters = append(counters, name)
	}
	if overlay != nil {
		addCounter(xnft.HostInputFenceOverlayCounterName(*overlay))
	}
	// #4759: the GLOBAL ICMP-error / ND accept rules emitted below carry named
	// nft counters so the host-inbound admit path is observable per type-class
	// (ICMPv6 ND, ICMPv6 error/PMTUD, ICMPv4 error/PMTUD). Those accept rules are
	// UNCONDITIONAL (they precede every per-zone rule and are always present), so
	// declare all three counter objects up front — declaration and reference
	// always agree, no matter how many zones exist. The counters are AGGREGATE
	// (the accept rules are global, not per-zone).
	for _, typ := range xnft.HostInboundAcceptCounterTypes {
		addCounter(xnft.HostInboundAcceptCounterName(typ))
	}
	for _, floodRule := range screenFloodRules {
		if floodRule.AggregateThreshold > 0 {
			addCounter(xnft.HostInboundScreenFloodCounterName(floodRule, false))
		}
		if floodRule.SourceThreshold > 0 {
			addCounter(xnft.HostInboundScreenFloodCounterName(floodRule, true))
		}
	}
	// Ingress-zone rules reference the per-zone/family counter across every
	// judged destination, including withheld lifeline values and families with
	// no address in that view.
	ingressV4, ingressV6 := hostInboundIngressDestinations(views, unzonedV4, unzonedV6)
	zoneIngressV4, zoneIngressV6 := hostInboundZoneIngressDestinations(views)
	for _, v := range views {
		if hostInboundEmitsDrop(v, v.V4Addrs) || hostInboundEmitsIngressDrop(v, zoneIngressV4) ||
			hostInboundEmitsWireGuardGuard(v.V4Addrs, wgListenPorts) ||
			hostInboundEmitsWireGuardGuard(v.IngressDenyV4, wgListenPorts) {
			addCounter(xnft.HostInboundDenyCounterName(v.Zone, "ip"))
		}
		if hostInboundEmitsDrop(v, v.V6Addrs) || hostInboundEmitsIngressDrop(v, zoneIngressV6) ||
			hostInboundEmitsLinkLocalIngressDrop(v) ||
			hostInboundEmitsWireGuardGuard(v.V6Addrs, wgListenPorts) ||
			hostInboundEmitsWireGuardGuard(v.IngressDenyV6, wgListenPorts) {
			addCounter(xnft.HostInboundDenyCounterName(v.Zone, "ip6"))
		}
	}
	if hostInboundEmitsWireGuardGuard(unzonedV4, wgListenPorts) ||
		hostInboundEmitsWireGuardGuard(hostInboundWGAmbiguousAddresses(views, "ip"), wgListenPorts) {
		addCounter(xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip"))
	}
	if hostInboundEmitsWireGuardGuard(unzonedV6, wgListenPorts) ||
		hostInboundEmitsWireGuardGuard(hostInboundWGAmbiguousAddresses(views, "ip6"), wgListenPorts) {
		addCounter(xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip6"))
	}
	// Ambiguous ingress drops share the reserved junos-host counter with
	// addressed-but-unzoned drops; both lack a unique zone attribution.
	if hostInboundEmitsAmbiguousIngressDrop(views, ingressV4) {
		addCounter(xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip"))
	}
	if len(hostInboundAmbiguousIngressNetdevs(views)) > 0 {
		addCounter(xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip6"))
	}
	if hostInboundEmitsUnzonedIngressDrop(unzonedIngressNetdevs, ingressV4) ||
		hostInboundEmitsUnzonedIngressDrop(unzonedIngressVRFSlaves, ingressV4) {
		addCounter(xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip"))
	}
	if len(unzonedIngressNetdevs) > 0 || len(unzonedIngressVRFSlaves) > 0 {
		addCounter(xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip6"))
	}
	// #9637 residual: the reinject-accept counter is declared exactly when the
	// accept rules below render (fresh + addressed views) — the deny-counter
	// declaration discipline, not the unconditional ICMP-accept one. A stale
	// render declares nothing reinject-related.
	reinjectV4, reinjectV6 := hostInboundReinjectDestinations(views)
	if dataplaneFresh && (len(reinjectV4) > 0 || len(reinjectV6) > 0) {
		addCounter(xnft.HostInboundAcceptCounterName(xnft.HostInboundAcceptReinject))
	}
	// #4420 HI-2: the addressed-but-unzoned catch-all DROP references its own
	// named counter under the reserved junos-host sentinel label (declared here
	// exactly once, matching the per-zone declaration contract above).
	if len(unzonedV4) > 0 {
		addCounter(xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip"))
	}
	if len(unzonedV6) > 0 {
		addCounter(xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, "ip6"))
	}
	// #4146: pre-declare the junos-host DENY counters. A distinct-prefix counter
	// (xnft.HostInboundJunosHostDenyCounterName) is referenced once per family
	// that a program renders a drop rule for; multiple drop rules of the same
	// (zone, family) share the ONE declaration (matching the multi-reference
	// contract above), so declare each unique name exactly once.
	for _, p := range programs {
		if len(p.RulesV4) > 0 {
			addCounter(xnft.HostInboundJunosHostDenyCounterName(p.Zone, "ip"))
		}
		if len(p.RulesV6) > 0 {
			addCounter(xnft.HostInboundJunosHostDenyCounterName(p.Zone, "ip6"))
		}
	}

	var rules []string
	rules = append(rules, "add table inet xpf_hostinbound")
	rules = append(rules, "delete table inet xpf_hostinbound")
	rules = append(rules, "table inet xpf_hostinbound {")
	for _, cn := range counters {
		// The DECLARATION must be UNQUOTED (#3578): nft v1.1.6 rejects a quoted
		// name in a counter declaration (`counter "<n>" {}` -> "syntax error,
		// unexpected quoted string"), even though it accepts a quoted name in the
		// REFERENCE below. cn is sanitized to a bare-safe nft identifier by
		// HostInboundDenyCounterName, so the unquoted declaration always parses and
		// matches the (quoted) reference object name byte-for-byte.
		rules = append(rules, "  counter "+cn+" {")
		rules = append(rules, "  }")
	}
	for _, floodRule := range screenFloodRules {
		for _, reply := range []bool{true, false} {
			if floodRule.SourceThreshold > 0 {
				sourceType := "ipv4_addr"
				if floodRule.Family == "ip6" {
					sourceType = "ipv6_addr"
				}
				appendHostInboundScreenFloodSet(&rules, xnft.HostInboundScreenFloodSetName(floodRule, reply), sourceType, xnft.HostInboundScreenFloodMeterSize)
			}
			if floodRule.AggregateThreshold > 0 {
				appendHostInboundScreenFloodSet(&rules, xnft.HostInboundScreenFloodAggregateSetName(floodRule, reply), "mark", 1)
			}
		}
	}
	rules = append(rules, "  chain input {")
	// #3364: explicit distinct priority so host-inbound evaluates AFTER xpf_lo0.
	rules = append(rules, fmt.Sprintf("    type filter hook input priority %d; policy accept;", nftHostInboundPriority))
	if drop := zeroHopLimitLocalDropText(len(admitZeroHop) > 0 && admitZeroHop[0]); drop != "" {
		rules = append(rules, drop)
	}
	if overlay != nil {
		canonical := xnft.CanonicalHostInputFenceOverlay(*overlay)
		for _, pair := range canonical.MasterSlavePairs {
			rules = append(rules, "    iifname "+strconv.Quote(pair.Master)+" meta sdifname "+strconv.Quote(pair.Slave)+" counter name \""+xnft.HostInputFenceOverlayCounterName(canonical)+"\" drop")
		}
		if len(canonical.MasterSet) > 0 {
			quoted := make([]string, 0, len(canonical.MasterSet))
			for _, master := range canonical.MasterSet {
				quoted = append(quoted, strconv.Quote(master))
			}
			rules = append(rules, "    iifname { "+strings.Join(quoted, ", ")+" } counter name \""+xnft.HostInputFenceOverlayCounterName(canonical)+"\" drop")
		}
	}
	// #4146: when a `to-zone junos-host` DENY program is enforced, the chain
	// runs the genuinely pre-fine-exempt accepts (ESP/AH + firewall-originated
	// reply-direction established) first. #16862: the mandatory L3 admits
	// (ICMPv6 error 1-4, per-view ND 133-136 honouring `ndp except`, ICMPv4
	// 3/11/12) run BEFORE the fine junos-host jumps — a restricted permit's
	// #11065 terminal `meta nfproto ipv6 drop` (including the v6 terminal a
	// v4-only permit adds) or an `application any` deny must not drop
	// NS/NA/RS/RA or PMTUD errors, or IPv6 neighbour resolution breaks on
	// that zone. Echo and other ICMP stay subject to authored denies.
	// Original-direction established traffic is still re-evaluated by the
	// fine program and the ingress rules before the residual established
	// accept. Both chain shapes keep the reply-direction split.
	if len(programs) > 0 {
		// (1) Raw ESP (50) / AH (51) — GENUINELY fine-exempt: the userspace IPsec
		// passthrough stage returns before the fine junos-host policy, and the
		// kernel XFRM stack decrypts host-terminated IPsec before any deny.
		rules = append(rules, "    meta l4proto { 50, 51 } accept")
		rules = append(rules, hostInboundStaleReplyGuardText(
			xnft.HostInboundStaleReplyGuardRules(toNftViews(views), unzonedV4, unzonedV6, wgListenPorts, dataplaneFresh && (len(reinjectV4) > 0 || len(reinjectV6) > 0)),
		)...)
		emitHostInboundWireGuardMismatchDrops(&rules, views, unzonedV4, "ip", wgListenPorts, wgZonePorts)
		emitHostInboundWireGuardMismatchDrops(&rules, views, unzonedV6, "ip6", wgListenPorts, wgZonePorts)
		emitHostInboundScreenFloodText(&rules, screenFloodRules, xnft.HostInboundScreenFloodReplyDirection)
		emitJunosHostMulticastProgramJumps(&rules, programs)
		emitHostInboundMulticastIngressGuards(&rules, views, unzonedIngressNetdevs, unzonedIngressVRFSlaves)
		// (2) Drop ICMPv4 Redirect (type 5) before accepting RELATED replies
		// (#19494), then admit firewall-ORIGINATED reply traffic (host-OUTBOUND
		// flow return). junos-host governs host-INBOUND original-direction only,
		// so only the reply direction is admitted ahead of the fine DROP; the
		// denied source's original-direction established inbound falls through
		// to the DROP below.
		rules = append(rules, "    icmp type redirect drop")
		rules = append(rules, "    ct state established,related ct direction reply accept")
		// (3) #16862: mandatory L3 admits before the fine jumps (see above).
		emitHostInboundScreenFloodText(&rules, screenFloodRules, xnft.HostInboundScreenFloodOriginalICMP)
		emitHostInboundICMPAccepts(&rules, views, programs)
		// (4) Fine junos-host programs: per ingress zone, the retained ident-RST
		// shield and an iifname-scoped jump to the zone's first-match subchain
		// (#9504).
		for i, p := range programs {
			emitJunosHostProgramJump(&rules, i, p)
		}
		emitHostInboundScreenFloodText(&rules, screenFloodRules, xnft.HostInboundScreenFloodOriginalNonICMP)
		// #11574: selected-port mismatch guards ran before the reply-direction
		// accept; exact same-owner ingress/destination admits follow the fine
		// junos-host jumps below.
	} else {
		// Raw ESP (50) / AH (51) are exempt from host-inbound enforcement so the
		// kernel XFRM stack can decrypt host-terminated IPsec — mirroring the
		// userspace stage_ipsec_passthrough_check, which runs BEFORE
		// host_inbound_admits (poll_descriptor mod.rs). Standard vSRX configures
		// the IPsec external zone with host-inbound `system-services { ike; }`
		// (IKE alone; ESP implicitly permitted): the `ike` token already accepts
		// udp 500/4500 (so IKE and NAT-T survive), and this exempts the raw ESP/AH
		// data plane (typical site-to-site). Without it a scoped `daddr <wan-ip>
		// drop` would black-hole the tunnel AFTER IKE succeeds — a silent upgrade
		// regression once #3070 turns a previously-no-op `ike` stanza into real
		// enforcement.
		rules = append(rules, "    meta l4proto { 50, 51 } accept")
		rules = append(rules, hostInboundStaleReplyGuardText(
			xnft.HostInboundStaleReplyGuardRules(toNftViews(views), unzonedV4, unzonedV6, wgListenPorts, dataplaneFresh && (len(reinjectV4) > 0 || len(reinjectV6) > 0)),
		)...)
		emitHostInboundWireGuardMismatchDrops(&rules, views, unzonedV4, "ip", wgListenPorts, wgZonePorts)
		emitHostInboundWireGuardMismatchDrops(&rules, views, unzonedV6, "ip6", wgListenPorts, wgZonePorts)
		emitHostInboundScreenFloodText(&rules, screenFloodRules, xnft.HostInboundScreenFloodReplyDirection)
		emitJunosHostMulticastProgramJumps(&rules, programs)
		emitHostInboundMulticastIngressGuards(&rules, views, unzonedIngressNetdevs, unzonedIngressVRFSlaves)
		// Drop ICMPv4 Redirect (type 5) before accepting RELATED replies
		// (#19494), then accept firewall-ORIGINATED reply traffic before
		// ingress adjudication; original-direction established traffic reaches
		// the residual accept only after the ingress-zone rules below.
		rules = append(rules, "    icmp type redirect drop")
		rules = append(rules, "    ct state established,related ct direction reply accept")
		emitHostInboundScreenFloodText(&rules, screenFloodRules, xnft.HostInboundScreenFloodOriginal)
		emitHostInboundICMPAccepts(&rules, views, nil)
		// #11574: selected-port mismatch guards ran before the reply-direction
		// accept; exact same-owner ingress/destination admits follow the fine
		// junos-host jumps below.
	}
	// #10751 F8-A: admit the DHCP client's own replies before the
	// destination drops. Backstop members include unzoned pending-lease units
	// and DHCP families in enforcing zones; the VRF variant matches sdifname.
	// stale-reply guards — DHCP client ports are catalog-exempt (#10752),
	// so no guard can shadow an acquisition reply.
	emitDHCPBackstopAdmits(&rules, vrfBackstop)
	// #9637 residual: the userspace-adjudicated reinject exemption. After the
	// global accepts and the junos-host program jumps (both chain shapes) and
	// before the ingress-zone rules. Omitted unless the dataplane runs this
	// generation's snapshot (dataplaneFresh — the D1 fail-closed gate).
	if dataplaneFresh {
		emitHostInboundReinjectAccept(&rules, "ip", reinjectV4)
		emitHostInboundReinjectAccept(&rules, "ip6", reinjectV6)
	}
	emitHostInboundNonUnicastIngressGuards(&rules, views, unzonedIngressNetdevs, unzonedIngressVRFSlaves)
	// #11409: VRF slave-name guards precede rules scoped to the shared
	// LOCAL_IN master, so a zoned sibling cannot admit the unzoned member.
	emitHostInboundUnzonedVRFIngressDrop(&rules, unzonedIngressVRFSlaves, "ip", ingressV4)
	emitHostInboundUnzonedVRFIngressDrop(&rules, unzonedIngressVRFSlaves, "ip6", ingressV6)
	emitHostInboundUnzonedVRFIngressDrop(&rules, unzonedIngressVRFSlaves, "ip6", []string{"fe80::/10"})
	// #11574: exact accepts follow the counted mismatch drops emitted before
	// stateful and service admits; only the unique same-zone ingress/daddr tuple
	// reaches these accepts.
	emitHostInboundWireGuardIngressAccepts(&rules, views, "ip", wgListenPorts, wgZonePorts)
	emitHostInboundWireGuardIngressAccepts(&rules, views, "ip6", wgListenPorts, wgZonePorts)
	// #9637/#12229/#19269: each unambiguous ingress scope judges every
	// zone-owned and lifeline-withheld destination plus IPv6 link-locals
	// (fe80::/10) using that view's service policy. Ambiguous scopes retain
	// destination-owner service admits and their counted catch-all.
	for _, v := range views {
		emitHostInboundZoneIngress(&rules, v, "ip", zoneIngressV4)
		emitHostInboundZoneIngress(&rules, v, "ip6", zoneIngressV6)
		emitHostInboundZoneLinkLocalIngress(&rules, v)
	}
	emitHostInboundAmbiguousIngressAccepts(&rules, views, "ip")
	emitHostInboundAmbiguousIngressDrop(&rules, views, "ip", ingressV4)
	emitHostInboundAmbiguousIngressAccepts(&rules, views, "ip6")
	emitHostInboundAmbiguousIngressDrop(&rules, views, "ip6", ingressV6)
	emitHostInboundAmbiguousIngressDrop(&rules, views, "ip6", []string{"fe80::/10"})
	// #11409/#19269: unzoned ingress cannot reach a zoned destination's
	// service fallback or the residual established accept. Non-physical
	// reinjection devices intentionally retain destination policy.
	emitHostInboundUnzonedIngressDrop(&rules, unzonedIngressNetdevs, "ip", ingressV4)
	emitHostInboundUnzonedIngressDrop(&rules, unzonedIngressNetdevs, "ip6", ingressV6)
	emitHostInboundUnzonedIngressDrop(&rules, unzonedIngressNetdevs, "ip6", []string{"fe80::/10"})
	// Preserve the broad established-flow behavior for ingress not otherwise
	// adjudicated; both source guards above run first.
	rules = append(rules, "    ct state established,related accept")
	for _, v := range views {
		emitHostInboundZone(&rules, v, "ip", v.V4Addrs)
		emitHostInboundZone(&rules, v, "ip6", v.V6Addrs)
	}
	// #4420 HI-2: catch-all DROP for firewall-local addresses on interfaces in NO
	// security zone. Zone-ingress rules omit these addresses, and they are
	// subtracted from zone views, so a NEW packet reaches this deny rather than a
	// zone service accept. Established/global exceptions remain ahead of it.
	// BuildUnzonedHostInboundAddrs excludes lifeline interfaces and lifeline
	// address values, preserving management access.
	emitUnzonedHostInboundDeny(&rules, "ip", unzonedV4)
	emitUnzonedHostInboundDeny(&rules, "ip6", unzonedV6)
	emitDHCPBackstopHostInboundDeny(&rules, unleasedV4, unleasedV6, vrfBackstop)
	rules = append(rules, "  }")
	// #9504: the junos-host subchains the input chain jumps to.
	for i, p := range programs {
		emitJunosHostProgramChain(&rules, i, p)
	}
	emitHostReplyGuardChain(&rules)
	rules = append(rules, "}")
	return strings.Join(rules, "\n") + "\n"
}

// emitHostReplyGuardChain renders the #19214 reply-only base chain inside
// `inet xpf_hostinbound` at `hook input priority -5` (strictly after conntrack
// at -200 and strictly before `xpf_lo0` at 0 and `xpf_hostinbound` `chain
// input` at 10). Mirrors emitHostReplyGuardChainNetlink in pkg/nftables.
func emitHostReplyGuardChain(rules *[]string) {
	*rules = append(*rules,
		"  chain host_reply_guard {",
		fmt.Sprintf("    type filter hook input priority %d; policy accept;", nftHostReplyGuardPriority),
		"    iifname != \""+xnft.HostInboundReplyIfname+"\" accept",
		"    icmp type redirect drop",
		"    ct state established,related ct direction reply accept",
		"    drop",
		"  }",
	)
}

// zeroHopLimitLocalDropText is the #16841 Junos default rejection for
// the text oracle: hop-limit-0 IPv6 to a firewall-local destination is
// dropped before any accept. Empty when the knob admits it.
func zeroHopLimitLocalDropText(admit bool) string {
	if admit {
		return ""
	}
	return "    ip6 hoplimit 0 fib daddr type { local, anycast } drop"
}

// emitHostInboundICMPAccepts appends the GLOBAL IPv6 ND + v4/v6 PMTUD/error
// control-message accepts — admitted regardless of the host-inbound set and,
// since #16862, ahead of every junos-host program jump so enforcement never
// breaks core L3 operation. The ICMP error subtypes accepted here MUST stay
// in lock-step with the userspace host-inbound exemption
// (`is_icmp_host_inbound_global_accept` in
// userspace-dp/.../forwarding/host_inbound.rs, #3171) so the kernel chain and
// the XSK LocalDelivery classifier agree on a configured ping-less zone.
// ICMPv6 error types 1-4 and Neighbor Discovery types 133-136 are accepted;
// Redirect 137 is intentionally excluded because it can install a route
// exception for firewall-originated traffic.
// ICMPv4 destination-unreachable (3, PMTUD frag-needed code 4), time-exceeded
// (11), and parameter-problem (12). Echo-request is NOT here — it stays gated
// per-zone `ping` system-service. #4759: each accept carries a named AGGREGATE
// counter (global rules, not per-zone). Factored out (#4146) so the payload
// builder can place it before the fine junos-host jumps in both chain shapes.
func emitHostInboundICMPAccepts(rules *[]string, views []dpuserspace.ZoneHostInboundView, programs []dpuserspace.JunosHostProgram) {
	*rules = append(*rules, "    icmpv6 type { 1, 2, 3, 4 } counter name \""+xnft.HostInboundAcceptCounterName(xnft.HostInboundAcceptICMP6Error)+"\" accept")
	// #15931: ND default accept, scoped to each retaining view's ingress.
	emitHostInboundNDPAcceptsText(rules, views, true, programs)
	*rules = append(*rules, "    icmp type { destination-unreachable, time-exceeded, parameter-problem } counter name \""+xnft.HostInboundAcceptCounterName(xnft.HostInboundAcceptICMP4Error)+"\" accept")
}

// emitHostInboundMulticastIngressGuards scopes routing multicast admission to
// the unambiguous zone ingress and default-denies every other catalog group.
// This runs before established/related accepts so old conntrack state cannot
// bypass the current host-inbound gate. Lifeline interfaces are absent from all
// supplied ingress sets; ambiguous and unzoned ingress gets drops only.
func emitHostInboundMulticastIngressGuards(rules *[]string, views []dpuserspace.ZoneHostInboundView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	for _, family := range []string{"ip", "ip6"} {
		groups := config.HostInboundMulticastGroupsForFamily(family)
		if len(groups) == 0 {
			continue
		}
		if len(unzonedIngressVRFSlaves) > 0 {
			scope := "meta sdifname " + nftIifnameSet(unzonedIngressVRFSlaves) + " " + family + " daddr "
			*rules = append(*rules, "    "+scope+nftAddrSet(groups)+" drop")
			// #18767 F1: NDISC member-iifname twin (sdif unset).
			iifScope := "iifname " + nftIifnameSet(unzonedIngressVRFSlaves) + " " + family + " daddr "
			*rules = append(*rules, "    "+iifScope+nftAddrSet(groups)+" drop")
		}
		if len(unzonedIngressNetdevs) > 0 {
			scope := "iifname " + nftIifnameSet(unzonedIngressNetdevs) + " " + family + " daddr "
			*rules = append(*rules, "    "+scope+nftAddrSet(groups)+" drop")
		}
		for _, v := range views {
			direct := hostInboundDirectIngressNetdevs(v)
			if len(direct) > 0 {
				emitHostInboundMulticastScope(rules, v, "iifname "+nftIifnameSet(direct)+" ", family, groups)
			}
			for _, vrf := range v.IngressVRFScopes {
				if vrf.Master != "" && len(vrf.Slaves) > 0 {
					emitHostInboundMulticastScope(rules, v, hostInboundVRFIngressPrefix(vrf.Master, vrf.Slaves), family, groups)
					// #18767 F2 / #16861: NDISC presents the VRF member as iifname with sdif unset.
					emitHostInboundMulticastScope(rules, v, "iifname "+nftIifnameSet(vrf.Slaves)+" ", family, groups)
				}
			}
		}
		if len(ambiguous) > 0 {
			scope := hostInboundAmbiguousIngressPrefix(ambiguous, ambiguousLifelineSlaves) + family + " daddr "
			*rules = append(*rules, "    "+scope+nftAddrSet(groups)+" drop")
		}
	}
}

func emitHostInboundMulticastScope(rules *[]string, v dpuserspace.ZoneHostInboundView, prefix, family string, groups []string) {
	scope := prefix + family + " daddr "
	if hostInboundAllowsAll(v) {
		*rules = append(*rules, "    "+scope+nftAddrSet(groups)+" accept")
	} else {
		multicastRules := v.MulticastRules
		if len(multicastRules) == 0 {
			multicastRules = config.HostInboundMulticastRules(v.Protocols)
		}
		for _, multicastRule := range multicastRules {
			if multicastRule.Family != family {
				continue
			}
			for _, match := range hostInboundProtocolMatches(multicastRule.Protocol, family) {
				*rules = append(*rules, "    "+scope+multicastRule.Group+" "+match+" accept")
			}
		}
	}
	*rules = append(*rules, "    "+scope+nftAddrSet(groups)+" drop")
}

// emitHostInboundNonUnicastIngressGuards extends per-zone host-inbound
// enforcement to limited broadcast and IPv6 link-scope multicast. Ordinary
// zone rules are daddr-scoped to local unicast destinations, so these destinations
// otherwise reach the input chain's policy accept. These rules precede the
// residual established accept; catalog multicast is handled separately above.
func emitHostInboundNonUnicastIngressGuards(rules *[]string, views []dpuserspace.ZoneHostInboundView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	// MLD must retain its previous fall-through behavior under the chain's
	// accept policy, without becoming a global ACCEPT that bypasses policy.
	*rules = append(*rules, "    ip6 daddr ff02::/16 icmpv6 type { 130, 131, 132, 143 } return")
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	classes := []struct {
		family string
		addrs  []string
	}{
		{family: "ip", addrs: []string{"255.255.255.255"}},
		{family: "ip6", addrs: []string{"ff02::/16"}},
	}
	for _, class := range classes {
		family := class.family
		addrs := class.addrs
		if len(unzonedIngressVRFSlaves) > 0 {
			*rules = append(*rules, "    meta sdifname "+nftIifnameSet(unzonedIngressVRFSlaves)+" "+family+" daddr "+nftAddrSet(addrs)+" drop")
			// #18767 F1: NDISC member-iifname twin (sdif unset).
			*rules = append(*rules, "    iifname "+nftIifnameSet(unzonedIngressVRFSlaves)+" "+family+" daddr "+nftAddrSet(addrs)+" drop")
		}
		if len(unzonedIngressNetdevs) > 0 {
			*rules = append(*rules, "    iifname "+nftIifnameSet(unzonedIngressNetdevs)+" "+family+" daddr "+nftAddrSet(addrs)+" drop")
		}
		for _, v := range views {
			direct := hostInboundDirectIngressNetdevs(v)
			if len(direct) > 0 {
				emitHostInboundNonUnicastScope(rules, v, "iifname "+nftIifnameSet(direct)+" ", family, addrs)
			}
			for _, vrf := range v.IngressVRFScopes {
				if vrf.Master != "" && len(vrf.Slaves) > 0 {
					emitHostInboundNonUnicastScope(rules, v, hostInboundVRFIngressPrefix(vrf.Master, vrf.Slaves), family, addrs)
					// #18767 F2 / #16861: NDISC presents the VRF member as iifname with sdif unset.
					emitHostInboundNonUnicastScope(rules, v, "iifname "+nftIifnameSet(vrf.Slaves)+" ", family, addrs)
				}
			}
		}
		if len(ambiguous) > 0 {
			*rules = append(*rules, "    "+hostInboundAmbiguousIngressPrefix(ambiguous, ambiguousLifelineSlaves)+family+" daddr "+nftAddrSet(addrs)+" drop")
		}
	}
}

func emitHostInboundNonUnicastScope(rules *[]string, v dpuserspace.ZoneHostInboundView, prefix, family string, addrs []string) {
	// #15931: the ND default is judged once, by the scoped ND admits
	// ahead of this guard. A default-retaining view (or an explicit ndp
	// token) must not have its multicast NS/NA dropped here merely
	// because its positive set is not any-service.
	if family == "ip6" && hostInboundNDPMulticastAdmitsText(v) {
		*rules = append(*rules, "    "+prefix+"ip6 daddr "+nftAddrSet(addrs)+" icmpv6 type { 133, 134, 135, 136 } counter name \""+xnft.HostInboundAcceptCounterName(xnft.HostInboundAcceptICMP6ND)+"\" accept")
	}
	scope := prefix + family + " daddr " + nftAddrSet(addrs)
	if hostInboundAllowsAll(v) {
		*rules = append(*rules, "    "+scope+" accept")
		return
	}
	for _, match := range hostInboundMatchSet(v, family) {
		*rules = append(*rules, "    "+scope+" "+match.match+" "+match.action)
	}
	*rules = append(*rules, "    "+scope+" drop")
}

// emitHostInboundMulticastFenceDrops keeps the cold-boot fence fail-closed for
// catalog groups. Ingress scopes exclude lifelines; every VRF view is scoped by
// its exact local members.
func emitHostInboundMulticastFenceDrops(rules *[]string, views []dpuserspace.ZoneHostInboundView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	for _, family := range []string{"ip", "ip6"} {
		groups := config.HostInboundMulticastGroupsForFamily(family)
		if len(groups) == 0 {
			continue
		}
		if len(unzonedIngressVRFSlaves) > 0 {
			*rules = append(*rules, "    meta sdifname "+nftIifnameSet(unzonedIngressVRFSlaves)+" "+family+" daddr "+nftAddrSet(groups)+" drop")
			*rules = append(*rules, "    iifname "+nftIifnameSet(unzonedIngressVRFSlaves)+" "+family+" daddr "+nftAddrSet(groups)+" drop")
		}
		if len(ambiguous) > 0 {
			*rules = append(*rules, "    "+hostInboundAmbiguousIngressPrefix(ambiguous, ambiguousLifelineSlaves)+family+" daddr "+nftAddrSet(groups)+" drop")
		}
		if len(unzonedIngressNetdevs) > 0 {
			*rules = append(*rules, "    iifname "+nftIifnameSet(unzonedIngressNetdevs)+" "+family+" daddr "+nftAddrSet(groups)+" drop")
		}
		for _, v := range views {
			direct := hostInboundDirectIngressNetdevs(v)
			if len(direct) > 0 {
				*rules = append(*rules, "    iifname "+nftIifnameSet(direct)+" "+family+" daddr "+nftAddrSet(groups)+" drop")
			}
			for _, vrf := range v.IngressVRFScopes {
				if vrf.Master != "" && len(vrf.Slaves) > 0 {
					scope := hostInboundVRFIngressPrefix(vrf.Master, vrf.Slaves)
					*rules = append(*rules, "    "+scope+family+" daddr "+nftAddrSet(groups)+" drop")
					*rules = append(*rules, "    iifname "+nftIifnameSet(vrf.Slaves)+" "+family+" daddr "+nftAddrSet(groups)+" drop")
				}
			}
		}
	}
}

// emitHostInboundNonUnicastFenceDrops blocks non-unicast host destinations
// until the current host-inbound generation is active. It runs after mandatory
// ND admits and link-scope MLD fall-through, before the broad established accept.
func emitHostInboundNonUnicastFenceDrops(rules *[]string, views []dpuserspace.ZoneHostInboundView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	for _, class := range []struct {
		family string
		addrs  []string
	}{
		{family: "ip", addrs: []string{"255.255.255.255"}},
		{family: "ip6", addrs: []string{"ff02::/16"}},
	} {
		family, addrs := class.family, class.addrs
		if len(unzonedIngressVRFSlaves) > 0 {
			*rules = append(*rules, "    meta sdifname "+nftIifnameSet(unzonedIngressVRFSlaves)+" "+family+" daddr "+nftAddrSet(addrs)+" drop")
			*rules = append(*rules, "    iifname "+nftIifnameSet(unzonedIngressVRFSlaves)+" "+family+" daddr "+nftAddrSet(addrs)+" drop")
		}
		if len(unzonedIngressNetdevs) > 0 {
			*rules = append(*rules, "    iifname "+nftIifnameSet(unzonedIngressNetdevs)+" "+family+" daddr "+nftAddrSet(addrs)+" drop")
		}
		for _, v := range views {
			direct := hostInboundDirectIngressNetdevs(v)
			ndExempt := family == "ip6" && hostInboundNDPMulticastAdmitsText(v)
			if len(direct) > 0 {
				if ndExempt {
					*rules = append(*rules, "    iifname "+nftIifnameSet(direct)+" ip6 daddr "+nftAddrSet(addrs)+" icmpv6 type { 133, 134, 135, 136 } accept")
				}
				*rules = append(*rules, "    iifname "+nftIifnameSet(direct)+" "+family+" daddr "+nftAddrSet(addrs)+" drop")
			}
			for _, vrf := range v.IngressVRFScopes {
				if vrf.Master != "" && len(vrf.Slaves) > 0 {
					scope := hostInboundVRFIngressPrefix(vrf.Master, vrf.Slaves)
					if ndExempt {
						*rules = append(*rules, "    "+scope+"ip6 daddr "+nftAddrSet(addrs)+" icmpv6 type { 133, 134, 135, 136 } accept")
						// #16861: NDISC member-iifname twin (sdif unset).
						*rules = append(*rules, "    iifname "+nftIifnameSet(vrf.Slaves)+" ip6 daddr "+nftAddrSet(addrs)+" icmpv6 type { 133, 134, 135, 136 } accept")
					}
					*rules = append(*rules, "    "+scope+family+" daddr "+nftAddrSet(addrs)+" drop")
					// #16861: member-iifname traffic reaches this
					// drop with no sdif; judge it here.
					*rules = append(*rules, "    iifname "+nftIifnameSet(vrf.Slaves)+" "+family+" daddr "+nftAddrSet(addrs)+" drop")
				}
			}
		}
		if len(ambiguous) > 0 {
			*rules = append(*rules, "    "+hostInboundAmbiguousIngressPrefix(ambiguous, ambiguousLifelineSlaves)+family+" daddr "+nftAddrSet(addrs)+" drop")
		}
	}
}

// emitHostInboundLinkLocalFenceDrops mirrors
// emitHostInboundLinkLocalFenceDropsNetlink (#19269): denies IPv6 link-local
// destinations on every non-lifeline ingress scope during a host-inbound
// cold-boot fence after mandatory ND, established, and DHCPv6 reply admits.
func emitHostInboundLinkLocalFenceDrops(rules *[]string, views []dpuserspace.ZoneHostInboundView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	if len(unzonedIngressVRFSlaves) > 0 {
		*rules = append(*rules, "    meta sdifname "+nftIifnameSet(unzonedIngressVRFSlaves)+" ip6 daddr fe80::/10 drop")
		*rules = append(*rules, "    iifname "+nftIifnameSet(unzonedIngressVRFSlaves)+" ip6 daddr fe80::/10 drop")
	}
	if len(unzonedIngressNetdevs) > 0 {
		*rules = append(*rules, "    iifname "+nftIifnameSet(unzonedIngressNetdevs)+" ip6 daddr fe80::/10 drop")
	}
	for _, v := range views {
		direct := hostInboundDirectIngressNetdevs(v)
		if len(direct) > 0 {
			*rules = append(*rules, "    iifname "+nftIifnameSet(direct)+" ip6 daddr fe80::/10 drop")
		}
		for _, vrf := range v.IngressVRFScopes {
			if vrf.Master != "" && len(vrf.Slaves) > 0 {
				*rules = append(*rules, "    "+hostInboundVRFIngressPrefix(vrf.Master, vrf.Slaves)+"ip6 daddr fe80::/10 drop")
				*rules = append(*rules, "    iifname "+nftIifnameSet(vrf.Slaves)+" ip6 daddr fe80::/10 drop")
			}
		}
	}
	if len(ambiguous) > 0 {
		*rules = append(*rules, "    "+hostInboundAmbiguousIngressPrefix(ambiguous, ambiguousLifelineSlaves)+"ip6 daddr fe80::/10 drop")
	}
}
func appendHostInboundScreenFloodSet(rules *[]string, name, keyType string, size int) {
	timeoutSeconds := int64(xnft.HostInboundScreenFloodMeterTimeout / time.Second)
	*rules = append(*rules,
		"  set "+name+" {",
		"    type "+keyType,
		"    flags dynamic",
		"    timeout "+strconv.FormatInt(timeoutSeconds, 10)+"s",
		"    size "+strconv.Itoa(size),
		"  }",
	)
}

// emitHostInboundScreenFloodText mirrors the netlink screen phases: reply
// screens precede the reply accept, original ICMP screens precede mandatory
// ICMP accepts, and other original screens remain after fine junos-host policy.
func emitHostInboundScreenFloodText(rules *[]string, screens []xnft.HostInboundScreenFloodRule, phase xnft.HostInboundScreenFloodPhase) {
	for _, screen := range screens {
		isICMP := screen.Protocol == "icmp" || screen.Protocol == "icmpv6"
		if phase == xnft.HostInboundScreenFloodOriginalICMP && !isICMP {
			continue
		}
		if phase == xnft.HostInboundScreenFloodOriginalNonICMP && isICMP {
			continue
		}
		reply := phase == xnft.HostInboundScreenFloodReplyDirection
		prefix := ""
		if reply {
			prefix = "ct state established,related ct direction reply "
		}
		emit := func(base string) {
			if base == "" {
				return
			}
			if screen.SourceThreshold > 0 {
				source := prefix + base + " update @" + xnft.HostInboundScreenFloodSetName(screen, reply) +
					" { " + screen.Family + " saddr limit rate over " + strconv.FormatUint(uint64(screen.SourceThreshold), 10) +
					"/second burst " + strconv.FormatUint(uint64(screen.SourceThreshold), 10) + " packets } counter name \"" +
					xnft.HostInboundScreenFloodCounterName(screen, true) + "\""
				if screen.AlarmWithoutDrop {
					source += " limit rate 1/second burst 1 packets log prefix " +
						strconv.Quote(xnft.HostInboundScreenFloodAlarmPrefix(screen, true)) + " level warn"
				} else {
					source += " drop"
				}
				*rules = append(*rules, "    "+source)
			}
			if screen.AggregateThreshold > 0 {
				global := prefix + base + " update @" + xnft.HostInboundScreenFloodAggregateSetName(screen, reply) +
					" { 0 limit rate over " + strconv.FormatUint(uint64(screen.AggregateThreshold), 10) +
					"/second burst " + strconv.FormatUint(uint64(screen.AggregateThreshold), 10) + " packets } counter name \"" +
					xnft.HostInboundScreenFloodCounterName(screen, false) + "\""
				if screen.AlarmWithoutDrop {
					global += " limit rate 1/second burst 1 packets log prefix " +
						strconv.Quote(xnft.HostInboundScreenFloodAlarmPrefix(screen, false)) + " level warn"
				} else {
					global += " drop"
				}
				*rules = append(*rules, "    "+global)
			}
		}
		if len(screen.IngressNetdevs) > 0 || len(screen.IngressVRFScopes) == 0 {
			emit(hostInboundScreenFloodMatchesText(screen, nil))
		}
		for _, scope := range screen.IngressVRFScopes {
			if scope.Master != "" && len(scope.Slaves) > 0 {
				emit(hostInboundScreenFloodMatchesText(screen, &scope))
			}
		}
		if (len(screen.IngressNetdevs) > 0 || len(screen.IngressVRFScopes) > 0) && len(screen.Addresses) > 0 {
			fallback := screen
			fallback.IngressNetdevs = nil
			fallback.IngressVRFScopes = nil
			emit(hostInboundScreenFloodMatchesText(fallback, nil))
		}
	}
}

func hostInboundScreenFloodMatchesText(screen xnft.HostInboundScreenFloodRule, vrfScope *config.HostInboundVRFIngressScope) string {
	parts := make([]string, 0, 4)
	if vrfScope != nil {
		parts = append(parts,
			"iifname "+nftIifnameSet([]string{vrfScope.Master}),
			"meta sdifname "+nftIifnameSet(vrfScope.Slaves),
			"meta nfproto "+junosHostNfproto(screen.Family))
	} else if len(screen.IngressNetdevs) > 0 {
		names := make([]string, 0, len(screen.IngressNetdevs))
		for _, name := range screen.IngressNetdevs {
			names = append(names, strconv.Quote(name))
		}
		if len(names) == 1 {
			parts = append(parts, "iifname "+names[0])
		} else {
			parts = append(parts, "iifname { "+strings.Join(names, ", ")+" }")
		}
		parts = append(parts, "meta nfproto "+junosHostNfproto(screen.Family))
	} else {
		parts = append(parts, screen.Family+" daddr "+nftAddrSet(screen.Addresses))
	}
	switch screen.Protocol {
	case "udp":
		parts = append(parts, "meta l4proto 17")
	case "icmp":
		parts = append(parts, "icmp type != { 3, 11, 12 }")
	case "icmpv6":
		parts = append(parts, "icmpv6 type != { 1, 2, 3, 4, 133, 134, 135, 136 }")
	case "tcp-syn":
		parts = append(parts, "tcp flags & (syn | ack) == syn")
	default:
		return ""
	}
	return strings.Join(parts, " ")
}

// renderWireGuardPortSpec renders the WireGuard listen-port set as an nft
// destination-port value: a single port ("51820") or an anonymous set
// ("{ 51820, 51821 }"). Ports arrive sorted+deduped from the zone-map builder.
func renderWireGuardPortSpec(ports []uint16) string {
	if len(ports) == 1 {
		return strconv.Itoa(int(ports[0]))
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(int(p))
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// emitJunosHostProgramJump appends one ingress zone's entry into its fine
// `to-zone junos-host` program (#4146): the ident exemption shield (ahead of an
// `application any` deny-class rule), then an iifname-scoped jump to the zone's
// subchain. There is deliberately NO IKE shield (#10524): the fine DENY governs
// denied sources' IKE, and non-denied IKE reaches the coarse gate below via the
// subchain's implicit return. The subchain holds the first-match rules and a
// permit RETURNS from it (#9504), so no fine accept is ever emitted and the
// coarse host-inbound gate below stays the sole admit authority (Rust
// poll_descriptor/mod.rs:138).
func emitJunosHostProgramJump(rules *[]string, index int, p dpuserspace.JunosHostProgram) {
	// #10524: NO IKE shield here. The pre-fix code emitted an `iifname
	// <IKEExemptNetdevs> udp dport { 500, 4500 } accept` whenever the program
	// held an `application any` deny and the coarse gate admitted IKE.
	// IKEExemptNetdevs is a subset of IngressIfnames with no src/dst guard, so
	// the shield matched a subset of the jump below and its terminal accept
	// silently re-admitted denied IKE before the fine DROP could run — an
	// explicit-deny bypass, and a fine accept violating the no-fine-accept
	// invariant. Deleted, not reordered: below the jump it would be dead (the
	// subchain drops first). Overlap of an app-any deny with coarse IKE
	// admission draws a commit warning (the #10524 advisory in
	// validateJunosHostDirectDeliveryWarnings).
	if p.HasApplicationAnyDeny && p.CoarseIdentResets {
		// #10524 disposition — ident shield KEPT. Same subset/terminal shape as
		// the deleted IKE shield, but its verdict is `reject with tcp reset`,
		// which still REFUSES the connection: unlike an accept it cannot
		// re-admit traffic to the host stack, so the deny's security property
		// holds either way. It preserves the coarse-advertised RST for TCP/113
		// (ident-reset set AND not all/any-service); deleting it would remap
		// denied ident from RST to silent drop, a verdict-shape change outside
		// the #10524 accept-bypass scope. #5565: scope to IdentResetNetdevs
		// (the interfaces that configured ident-reset), never the whole zone.
		if len(p.IdentResetNetdevs) > 0 {
			*rules = append(*rules, "    iifname "+nftIifnameSet(p.IdentResetNetdevs)+" tcp dport 113 reject with tcp reset")
		}
		for _, scope := range p.IdentResetVRFScopes {
			if scope.Master != "" && len(scope.Slaves) > 0 {
				*rules = append(*rules, "    "+hostInboundVRFIngressPrefix(scope.Master, scope.Slaves)+"tcp dport 113 reject with tcp reset")
			}
		}
	}
	chain := xnft.HostInboundJunosHostChainName(index, p.Zone)
	if len(p.IngressIfnames) > 0 {
		*rules = append(*rules, "    iifname "+nftIifnameSet(p.IngressIfnames)+" jump "+chain)
	}
	for _, scope := range p.IngressVRFScopes {
		if scope.Master != "" && len(scope.Slaves) > 0 {
			*rules = append(*rules, "    "+hostInboundVRFIngressPrefix(scope.Master, scope.Slaves)+"jump "+chain)
		}
	}
}

// emitJunosHostMulticastProgramJumps applies explicit `to-zone junos-host`
// source/destination denies to catalog-group packets before the coarse
// multicast accept/drop gate. The fine program returns on permits, leaving
// host-inbound protocol policy as the sole admission authority.
func emitJunosHostMulticastProgramJumps(rules *[]string, programs []dpuserspace.JunosHostProgram) {
	for i, p := range programs {
		if len(p.IngressIfnames) == 0 && len(p.IngressVRFScopes) == 0 {
			continue
		}
		chain := xnft.HostInboundJunosHostChainName(i, p.Zone)
		for _, family := range []string{"ip", "ip6"} {
			groups := config.HostInboundMulticastGroupsForFamily(family)
			if len(groups) == 0 {
				continue
			}
			if len(p.IngressIfnames) > 0 {
				*rules = append(*rules, "    iifname "+nftIifnameSet(p.IngressIfnames)+" "+family+" daddr "+nftAddrSet(groups)+" jump "+chain)
			}
			for _, scope := range p.IngressVRFScopes {
				if scope.Master != "" && len(scope.Slaves) > 0 {
					*rules = append(*rules, "    "+hostInboundVRFIngressPrefix(scope.Master, scope.Slaves)+family+" daddr "+nftAddrSet(groups)+" jump "+chain)
				}
			}
		}
	}
}

// emitJunosHostProgramChain appends a zone's subchain (#9504): every projected
// rule in first-match order, IPv4 then IPv6. Each rule carries its family, so an
// IPv6 packet never meets an IPv4 rule of a later term. The chain's end returns,
// as the runtime delivers a host-bound packet no junos-host policy matches.
func emitJunosHostProgramChain(rules *[]string, index int, p dpuserspace.JunosHostProgram) {
	*rules = append(*rules, "  chain "+xnft.HostInboundJunosHostChainName(index, p.Zone)+" {")
	for _, r := range p.RulesV4 {
		emitJunosHostRule(rules, p.Zone, r)
	}
	for _, r := range p.RulesV6 {
		emitJunosHostRule(rules, p.Zone, r)
	}
	*rules = append(*rules, "  }")
}

// emitJunosHostRule renders one projected rule: one nft rule per L4 fragment, or
// one for `application any`. A `reject` verdict that answers TCP with a RST
// renders an `application any` rule as two, the TCP rule first. Zone `tcp-rst`
// does not alter host-bound policy denies. A return carries no counter: the
// counter counts denies.
func emitJunosHostRule(rules *[]string, zone string, r config.JunosHostDenyRule) {
	head := "    meta nfproto " + junosHostNfproto(r.Family)
	preds := junosHostSrcPredicate(r) + junosHostDstPredicate(r)
	cn := xnft.HostInboundJunosHostDenyCounterName(zone, r.Family)
	if len(r.L4) == 0 {
		if r.Verdict.SplitsTCP() {
			*rules = append(*rules, head+" meta l4proto tcp"+preds+junosHostVerdictText(r.Verdict, cn, true))
		}
		*rules = append(*rules, head+preds+junosHostVerdictText(r.Verdict, cn, false))
		return
	}
	for _, f := range r.L4 {
		line := head
		if l4 := renderJunosHostL4(f, r.Family); l4 != "" {
			line += " " + l4
		}
		*rules = append(*rules, line+preds+junosHostVerdictText(r.Verdict, cn, f.Proto == config.HostInboundProtoTCP))
	}
}

// junosHostVerdictText renders a rule's counter and verdict. tcp says the rule
// matches only TCP, which selects the RST for a verdict that answers TCP with
// one.
func junosHostVerdictText(v config.JunosHostVerdict, counter string, tcp bool) string {
	c := " counter name \"" + counter + "\""
	switch {
	case v == config.JunosHostReturn:
		return " return"
	case v.SplitsTCP() && tcp:
		return c + " reject with tcp reset"
	case v == config.JunosHostReject:
		return c + " reject with icmpx type admin-prohibited"
	default:
		return c + " drop"
	}
}

// junosHostNfproto is the `meta nfproto` value for a rule family.
func junosHostNfproto(family string) string {
	if family == "ip6" {
		return "ipv6"
	}
	return "ipv4"
}

// junosHostSrcPredicate builds the leading-space source predicate for a
// junos-host rule: the positive/excluded/any source match. Returns "" for an
// unconstrained source (the rule matches every source of its family).
func junosHostSrcPredicate(r config.JunosHostDenyRule) string {
	var b strings.Builder
	switch {
	case r.SrcExcluded && len(r.Src) > 0:
		b.WriteString(" " + r.Family + " saddr != " + nftAddrSet(r.Src))
	case r.SrcAny || (r.SrcExcluded && len(r.Src) == 0):
		// match every source (no positive saddr predicate)
	default:
		if len(r.Src) > 0 {
			b.WriteString(" " + r.Family + " saddr " + nftAddrSet(r.Src))
		}
	}
	return b.String()
}

// junosHostDstPredicate builds the leading-space destination predicate for a
// DROP rule from an explicit `match destination-address` (#4146 destination
// slice). Returns "" for `destination-address any` — the case every pre-slice
// program rendered — so an unscoped deny is byte-identical to before.
//
// The chain hooks the INPUT path, so every packet it evaluates is already
// host-destined; a `daddr` predicate here narrows the deny to the firewall
// address(es) the operator authored. It is NEVER the zone scope — that stays
// `iifname` (a daddr-only scope both under- and over-denies across zones, plan
// §3.2).
func junosHostDstPredicate(r config.JunosHostDenyRule) string {
	switch {
	case r.DstExcluded && len(r.Dst) > 0:
		return " " + r.Family + " daddr != " + nftAddrSet(r.Dst)
	case r.DstAny || (r.DstExcluded && len(r.Dst) == 0):
		// match every destination (no daddr predicate)
		return ""
	default:
		if len(r.Dst) > 0 {
			return " " + r.Family + " daddr " + nftAddrSet(r.Dst)
		}
	}
	return ""
}

// renderJunosHostL4 renders one L4 match fragment for a family. Returns "" only
// for a degenerate fragment (should not occur for a representable deny).
func renderJunosHostL4(f config.JunosHostDenyL4, family string) string {
	switch f.Proto {
	case config.HostInboundProtoTCP, config.HostInboundProtoUDP:
		kw := "tcp"
		if f.Proto == config.HostInboundProtoUDP {
			kw = "udp"
		}
		var parts []string
		if len(f.Ports) > 0 {
			parts = append(parts, kw+" dport "+renderHostInboundPortSpec(f.Ports))
		}
		if len(f.SourcePorts) > 0 {
			parts = append(parts, kw+" sport "+renderHostInboundPortSpec(f.SourcePorts))
		}
		if len(parts) == 0 {
			return "meta l4proto " + strconv.Itoa(int(f.Proto))
		}
		return strings.Join(parts, " ")
	case config.HostInboundProtoICMP, config.HostInboundProtoICMPv6:
		kw := "icmp"
		if f.Proto == config.HostInboundProtoICMPv6 {
			kw = "icmpv6"
		}
		if f.ICMPType == nil {
			return "meta l4proto " + strconv.Itoa(int(f.Proto))
		}
		s := kw + " type " + strconv.Itoa(int(*f.ICMPType))
		if f.ICMPCode != nil {
			s += " " + kw + " code " + strconv.Itoa(int(*f.ICMPCode))
		}
		return s
	default:
		return "meta l4proto " + strconv.Itoa(int(f.Proto))
	}
}

// nftIifnameSet renders an iifname predicate value: a single quoted name or an
// nft anonymous set of quoted names. Interface names carry '.' (VLAN units), so
// each name is quoted for the nft parser.
func nftIifnameSet(names []string) string {
	if len(names) == 1 {
		return "\"" + names[0] + "\""
	}
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = "\"" + n + "\""
	}
	return "{ " + strings.Join(quoted, ", ") + " }"
}

// emitUnzonedHostInboundDeny appends the #4420 HI-2 catch-all DROP for the given
// family's addressed-but-unzoned firewall-local addresses. It is a pure
// destination-scoped silent drop (Junos default-deny to the host) counted under
// the reserved junos-host sentinel label, so the #3361 kernel-deny scraper picks
// it up as zone="junos-host". No-op when the family has no unzoned address.
func emitUnzonedHostInboundDeny(rules *[]string, family string, addrs []string) {
	if len(addrs) == 0 {
		return
	}
	cn := xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, family)
	*rules = append(*rules, "    "+family+" daddr "+nftAddrSet(addrs)+" counter name \""+cn+"\" drop")
}

type dhcpBackstopLists struct {
	v4         []string
	v6         []string
	admitV6    []string
	admitVRFV6 []string
}

// emitDHCPBackstopHostInboundDeny appends per-family LAST-placed DHCP
// interface drops. Unzoned units are included only before their lease; DHCP
// units in enforcing zones stay included after address appearance until DHCP
// intent is removed or effective policy is the `any-service` full admit.
// interfaces use iifname; configured VRF slaves use sdifname because LOCAL_IN
// exposes the VRF master as iifname. Classify firewall-local unicast and
// anycast destinations from the L3 FIB type rather than sender-controlled
// Ethernet packet type; genuine IP multicast/broadcast retains its fall-through behavior.
func emitDHCPBackstopHostInboundDeny(rules *[]string, backstopV4, backstopV6 []string, vrfBackstop dhcpBackstopLists) {
	if len(backstopV4) > 0 {
		*rules = append(*rules, "    iifname "+nftIifnameSet(backstopV4)+" meta nfproto ipv4 fib daddr type { local, anycast } drop")
	}
	if len(vrfBackstop.v4) > 0 {
		*rules = append(*rules, "    meta sdifname "+nftIifnameSet(vrfBackstop.v4)+" meta nfproto ipv4 fib daddr type { local, anycast } drop")
		*rules = append(*rules, "    iifname "+nftIifnameSet(vrfBackstop.v4)+" meta nfproto ipv4 fib daddr type { local, anycast } drop")
	}
	if len(backstopV6) > 0 {
		*rules = append(*rules, "    iifname "+nftIifnameSet(backstopV6)+" meta nfproto ipv6 fib daddr type { local, anycast } drop")
	}
	if len(vrfBackstop.v6) > 0 {
		*rules = append(*rules, "    meta sdifname "+nftIifnameSet(vrfBackstop.v6)+" meta nfproto ipv6 fib daddr type { local, anycast } drop")
		*rules = append(*rules, "    iifname "+nftIifnameSet(vrfBackstop.v6)+" meta nfproto ipv6 fib daddr type { local, anycast } drop")
		// VRF-strict link-local route lookup can be unreachable even when the
		// destination is assigned to this slave; do not let that failed FIB
		// classification open the DHCP backstop.
		*rules = append(*rules, "    meta sdifname "+nftIifnameSet(vrfBackstop.v6)+" meta nfproto ipv6 ip6 daddr fe80::/10 drop")
		*rules = append(*rules, "    iifname "+nftIifnameSet(vrfBackstop.v6)+" meta nfproto ipv6 ip6 daddr fe80::/10 drop")
	}
}

// emitDHCPBackstopGapHostInboundDeny excludes retained local and anycast
// coverage from the later gap chain. Its L3 destination-type guard catches
// unicast and anycast IP destinations regardless of the Ethernet destination;
// genuine multicast/broadcast still falls through. The direct VRF link-local
// fallback preserves the same retained-address exclusion.
func emitDHCPBackstopGapHostInboundDeny(rules *[]string, backstopV4, backstopV6 []string, vrfBackstop dhcpBackstopLists, retainedV4, retainedV6 []string) {
	emitDrop := func(scope, family string, retained []string) {
		scope += " fib daddr type { local, anycast }"
		if len(retained) > 0 {
			scope += " " + family + " daddr != " + nftAddrSet(retained)
		}
		*rules = append(*rules, "    "+scope+" drop")
	}
	if len(backstopV4) > 0 {
		emitDrop("iifname "+nftIifnameSet(backstopV4)+" meta nfproto ipv4", "ip", retainedV4)
	}
	if len(vrfBackstop.v4) > 0 {
		emitDrop("meta sdifname "+nftIifnameSet(vrfBackstop.v4)+" meta nfproto ipv4", "ip", retainedV4)
		emitDrop("iifname "+nftIifnameSet(vrfBackstop.v4)+" meta nfproto ipv4", "ip", retainedV4)
	}
	if len(backstopV6) > 0 {
		emitDrop("iifname "+nftIifnameSet(backstopV6)+" meta nfproto ipv6", "ip6", retainedV6)
	}
	if len(vrfBackstop.v6) > 0 {
		emitDrop("meta sdifname "+nftIifnameSet(vrfBackstop.v6)+" meta nfproto ipv6", "ip6", retainedV6)
		emitDrop("iifname "+nftIifnameSet(vrfBackstop.v6)+" meta nfproto ipv6", "ip6", retainedV6)
		// The VRF-strict link-local lookup can be unreachable, so apply this
		// narrow fallback independently of the FIB predicate but preserve
		// destinations already covered by the retained main table.
		for _, prefix := range []string{
			"meta sdifname " + nftIifnameSet(vrfBackstop.v6),
			"iifname " + nftIifnameSet(vrfBackstop.v6),
		} {
			scope := prefix + " meta nfproto ipv6 ip6 daddr fe80::/10"
			if len(retainedV6) > 0 {
				scope += " ip6 daddr != " + nftAddrSet(retainedV6)
			}
			*rules = append(*rules, "    "+scope+" drop")
		}
	}
}

// emitDHCPBackstopAdmits admits server replies only to IPv6 link-local
// destinations on clients whose effective policy permits dhcpv6. The
// ff02::1:2 destination is used by client Solicit traffic, not server replies
// to UDP/546. DHCPv4 reception uses AF_PACKET and bypasses this input chain.
func emitDHCPBackstopAdmits(rules *[]string, vrfBackstop dhcpBackstopLists) {
	emit := func(scope string) {
		*rules = append(*rules, "    "+scope+" meta nfproto ipv6 ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept")
	}
	if len(vrfBackstop.admitV6) > 0 {
		emit("iifname " + nftIifnameSet(vrfBackstop.admitV6))
	}
	if len(vrfBackstop.admitVRFV6) > 0 {
		emit("meta sdifname " + nftIifnameSet(vrfBackstop.admitVRFV6))
	}
}

// hostInboundEmitsDrop reports whether emitHostInboundZone will emit a catch-all
// DROP (and therefore a named DROP counter) for this zone/family. A drop is
// emitted whenever the family has at least one address AND the zone is not opened
// to all services (`any-service`; NOT `system-services all`, narrowed to the
// named union by #3226). buildHostInboundFilterPayload
// uses this to pre-declare the matching counter objects, so the two sites cannot
// diverge on which (zone, family) pairs get a counter.
func hostInboundEmitsDrop(v dpuserspace.ZoneHostInboundView, addrs []string) bool {
	return len(addrs) > 0 && !hostInboundAllowsAll(v)
}
func hostInboundEmitsWireGuardGuard(addrs []string, wgListenPorts []uint16) bool {
	return len(addrs) > 0 && len(wgListenPorts) > 0
}

// emitHostInboundZone appends the accept(+drop) rules for one zone/family to
// rules. No-op when the zone has no address in this family.
func emitHostInboundZone(rules *[]string, v dpuserspace.ZoneHostInboundView, family string, addrs []string) {
	if len(addrs) == 0 {
		return
	}
	daddr := family + " daddr " + nftAddrSet(addrs)
	// Only `any-service` fully opens the zone: accept everything to its
	// addresses, emit no deny. `system-services all` does NOT — #3226 scoped it
	// to the named service union, so it takes the per-match path. `protocols all` is scoped to
	// the routing-protocol set (#3199) and flows through the per-match path
	// below, so it still gets a catch-all drop for non-routing traffic.
	if hostInboundAllowsAll(v) {
		*rules = append(*rules, "    "+daddr+" accept")
		return
	}
	rulesSet := hostInboundMatchSet(v, family)
	// Zero recognized service/protocol matches for this configured zone — a zone
	// with NO `host-inbound-traffic` stanza (#3405 default-deny parity), an empty
	// `host-inbound-traffic { }` stanza (#3200), or (on the tolerant load path) a
	// zone whose every token was an unrecognized typo that commit-time validation
	// downgraded to a warning rather than rejected. Fall through to emit ONLY the
	// catch-all drop below: the operator opened nothing, so Junos denies all
	// host-bound traffic to the zone, and the Rust AF_XDP classifier already fails
	// CLOSED for the same case (host_inbound_admits returns deny when the zone is
	// configured but matches nothing). Emitting nothing here would fail OPEN and leave the
	// kernel and Rust paths in disagreement — the #3200 split-brain. Management
	// / cluster-control lifeline interfaces are excluded from v.V4Addrs /
	// v.V6Addrs by BuildZoneHostInboundViews, and the established / ESP-AH / ND
	// / PMTUD accepts precede this drop, so a zero-match zone cannot strand
	// management or break HA. The strict commit path rejects unknown tokens
	// outright (validateHostInboundTokensStrict), so this zero-match branch is
	// normally reachable only for a genuinely empty stanza.
	// Each recognized service/protocol match is emitted with its per-token
	// nft verdict. Almost every host-inbound token is a plain `accept`;
	// `system-services ident-reset` is the lone exception (#3310): Junos
	// ident-reset actively RESETS inbound ident (auth/TCP-113) probes rather
	// than admitting them, so its rule carries `reject with tcp reset`. The
	// reject rule is emitted here, BEFORE the catch-all drop below, so a fresh
	// ident SYN (no `established` state) hits it; the residual established
	// accept and the global ND/ESP/ICMP accepts precede it (a fresh probe is a
	// SYN, so this is fine).
	for _, m := range rulesSet {
		*rules = append(*rules, "    "+daddr+" "+m.match+" "+m.action)
	}
	// Catch-all deny for anything else destined to this zone's addresses
	// (Junos default-deny to the host is a silent drop). Attach a named counter
	// (declared at the top of the table body by buildHostInboundFilterPayload) so
	// the kernel host-inbound drops are scrapeable per zone/family (#3361) — the
	cn := xnft.HostInboundDenyCounterName(v.Zone, family)
	*rules = append(*rules, "    "+daddr+" counter name \""+cn+"\" drop")
}

// flatWireGuardPorts unions a zone->ports map into the sorted flat port set
// for scope-independent consumers (stale-reply guards).
func flatWireGuardPorts(wgZonePorts map[string][]uint16) []uint16 {
	seen := make(map[uint16]bool)
	for _, ports := range wgZonePorts {
		for _, p := range ports {
			seen[p] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]uint16, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// hostInboundAllowsAll reports whether the zone's system-services contains
// `any-service` (full admit). Despite the name it does NOT match
// `system-services all` — #3226 narrowed that to the named union; the
// predicate is config.HostInboundFullAdmitService. `protocols all` is deliberately NOT a
// full admit (#3199): in Junos it means all ROUTING protocols, not all
// system-services and not a blanket accept. `protocols all` is expanded to the
// concrete routing-protocol match set by hostInboundProtocolMatches instead, so
// it never opens SSH/HTTPS/SNMP/NETCONF on the box.
func hostInboundAllowsAll(v dpuserspace.ZoneHostInboundView) bool {
	for _, s := range v.SystemServices {
		if config.HostInboundFullAdmitService(s) {
			return true
		}
	}
	return false
}

// hostInboundReject is the nft verdict for `system-services ident-reset`: a
// TCP reset (RST) for inbound ident (auth/TCP-113) probes, not an admit (#3310).
// nftables synthesizes an RFC-correct RST (RST|ACK with seq/ack reflecting the
// inbound SYN) for the matched TCP packet, exactly Junos ident-reset semantics.
// This is the only host-inbound token that emits a `reject` rather than
// `accept`. Validated to parse on the appliance nft (v1.1.x) in an `inet`
// filter input chain by TestHostInboundFilterIdentResetPayloadParses.
const hostInboundReject = "reject with tcp reset"

// hostInboundAccept is the default host-inbound verdict (admit the service to
// the host stack). Every recognized system-service / protocol uses it except
// ident-reset (see hostInboundServiceAction).
const hostInboundAccept = "accept"

// hostInboundRule pairs an nft match fragment (WITHOUT the leading daddr) with
// the nft verdict to apply to it. Almost every host-inbound token is an
// `accept`; ident-reset resets TCP/113 (#3310), so the verdict must travel with
// the match rather than being a uniform trailing `accept`.
type hostInboundRule struct {
	match  string // nft match fragment, e.g. "tcp dport 22"
	action string // nft verdict, e.g. "accept" or "reject with tcp reset"
}

// hostInboundServiceAction returns the nft verdict for a `system-services`
// token. Junos `ident-reset` actively RESETS inbound ident (TCP/113) probes
// rather than permitting the service (#3310), so it maps to
// `reject with tcp reset`; every other recognized service is a plain admit.
// Protocols (routing) are always admits, so they do not consult this.
func hostInboundServiceAction(token string) string {
	if token == "ident-reset" {
		return hostInboundReject
	}
	return hostInboundAccept
}

// hostInboundMatchSet returns the de-duplicated nft match fragments — each
// paired with its nft verdict (hostInboundRule) — admitted (or, for
// ident-reset, reset) by the zone's system-services + protocols for the given
// family ("ip" / "ip6"). The match clause carries NO leading daddr or trailing
// verdict; emitHostInboundZone prepends the daddr and appends rule.action.
//
// This is the Go/nftables MIRROR of the Rust classifier in
// userspace-dp/src/afxdp/forwarding/host_inbound.rs — keep the two token sets
// in sync (the recognized-token SSOT is config.KnownHostInboundSystemServices /
// config.KnownHostInboundProtocols; TestHostInboundNftMatchesKnownTokens
// asserts this matcher's domain equals that SSOT). An unrecognised token
// contributes nothing here; if it leaves the zone with zero recognized matches,
// emitHostInboundZone emits a catch-all drop (fail CLOSED, matching the Rust
// classifier). Strict commit-time rejection of unknown tokens lands in
// validateHostInboundTokensStrict (#3200), so a zero-match zone normally only
// arises from a genuinely empty `host-inbound-traffic { }` stanza.
//
// #3310 note: ident-reset carries the `reject with tcp reset` verdict on the
// kernel (primary) path. The Rust AF_XDP secondary path does NOT admit TCP/113
// (host_inbound.rs ident-reset arm is a no-op for the admit set), so the rare
// AF_XDP-reached ident packet is dropped there rather than reset — a documented
// divergence (the AF_XDP path is reached only by DNAT/static-NAT-to-113, an
// edge of an edge; the kernel chain carries ~100% of real ident probes). Both
// layers stop the prior plain-admit of 113.
func hostInboundMatchSet(v dpuserspace.ZoneHostInboundView, family string) []hostInboundRule {
	var out []hostInboundRule
	seen := map[string]bool{}
	add := func(m, action string) {
		if m == "" {
			return
		}
		// Dedup on the match fragment: no two host-inbound tokens map to the
		// same match with different verdicts (ident-reset's `tcp dport 113` is
		// unique — pgm's proto-113 is `meta l4proto 113`, a different match), so
		// match-keyed dedup cannot drop or shadow a reject rule.
		if seen[m] {
			return
		}
		seen[m] = true
		out = append(out, hostInboundRule{match: m, action: action})
	}
	// #3226: expand each authored token to the concrete services it stands for
	// (`all` → the named-service union; everything else → itself) and take the
	// verdict from the CONCRETE token. The verdict must not be keyed on the
	// AUTHORED token: `all` expands to a set that includes `ident-reset`, whose
	// rule is `reject with tcp reset`, and hostInboundServiceAction("all") is a
	// plain accept — so keying on the authored token would render
	// `tcp dport 113 accept` and ADMIT ident probes that the per-token form
	// resets. Expanding here makes `system-services all` render byte-identically
	// to the operator having listed the expansion explicitly.
	for _, s := range v.SystemServices {
		for _, sub := range config.HostInboundServiceTokenExpansion(s) {
			action := hostInboundServiceAction(sub)
			for _, m := range renderHostInboundMatches(config.HostInboundServiceMatchWithPCPPort(sub, family, v.PCPListenPort), family) {
				add(m, action)
			}
		}
	}
	for _, p := range v.Protocols {
		for _, m := range hostInboundProtocolMatches(p, family) {
			add(m, hostInboundAccept)
		}
	}
	return out
}

// hostInboundServiceMatches maps a Junos `system-services` token to nft match
// fragments for the given family. Returns nil for `any-service` (handled by
// hostInboundAllowsAll) and for unrecognised tokens (fail-closed). NOT for
// `system-services all`: #3226 narrowed that to the named union, so it is
// expanded token-by-token through this function like any other list.
//
// #3627 B1a: the token->tuple truth now lives in the structured SSOT
// config.HostInboundServiceMatch (shared with the match-policies host-inbound
// classifier); this function RENDERS those tuples to nft match fragments. The
// render is byte-identical to the pre-#3627 hand-written switch — proven by
// TestHostInboundNftRenderGoldenByteIdentical — so the nft kernel mirror is
// unchanged. The family gate (dhcp=v4, dhcpv6=v6, ...) is applied inside
// HostInboundServiceMatch via config.HostInboundServiceFamily.
func hostInboundServiceMatches(token, family string) []string {
	return renderHostInboundMatches(config.HostInboundServiceMatch(token, family), family)
}

// hostInboundProtocolMatches maps a Junos `protocols` (routing-protocol) token
// to nft match fragments. `all` expands to the full routing-protocol set
// (#3199) — NOT a blanket accept (that would open every system-service). Returns
// nil for unrecognised tokens (fail-closed).
//
// #3627 B1a: renders the structured SSOT config.HostInboundProtocolMatch (which
// owns the `all` expansion, the #3225 family gating, and the #3311 L2 no-op) to
// byte-identical nft fragments.
func hostInboundProtocolMatches(token, family string) []string {
	return renderHostInboundMatches(config.HostInboundProtocolMatch(token, family), family)
}

// renderHostInboundMatches renders a slice of structured host-inbound L4 match
// tuples (config.L4Match, the #3627 B1a SSOT) into nft match fragments,
// preserving the authored per-token order. The render is byte-identical to the
// pre-#3627 hand-written strings (guarded by
// TestHostInboundNftRenderGoldenByteIdentical):
//
//   - TCP/UDP -> "tcp dport <spec>" / "udp dport <spec>" (renderHostInboundPortSpec)
//   - ICMP/ICMPv6 -> "icmp type <spec>" / "icmpv6 type <spec>", coalescing
//     consecutive same-proto ICMP tuples into ONE type set so router-discovery
//     stays `icmp type { 9, 10 }` (one rule) rather than two
//   - a bare IP protocol -> "meta l4proto <n>"
//
// The Reject marker (ident-reset) does not affect the match fragment — the nft
// VERDICT is applied separately by hostInboundServiceAction — so this render is
// verdict-agnostic.
func renderHostInboundMatches(ms []config.L4Match, family string) []string {
	var out []string
	for i := 0; i < len(ms); {
		m := ms[i]
		switch m.Proto {
		case config.HostInboundProtoICMP, config.HostInboundProtoICMPv6:
			kw := "icmp"
			if m.Proto == config.HostInboundProtoICMPv6 {
				kw = "icmpv6"
			}
			var types []uint8
			for i < len(ms) && ms[i].Proto == m.Proto && ms[i].ICMPType != nil {
				types = append(types, *ms[i].ICMPType)
				i++
			}
			if len(types) == 0 {
				// Defensive: a degenerate entry (nil ICMPType on the FIRST
				// unconsumed ICMP/ICMPv6 match) advances zero iterations in
				// the loop above. The documented SSOT invariant (nil
				// ICMPType is never emitted for an ICMP proto,
				// config.L4Match doc comment) means every reachable caller
				// avoids this today, but nothing in the type system
				// enforces it — without this guard i never advances and
				// the outer loop spins on the same index forever (#4813).
				// There is no valid ICMP type to render, so skip emitting a
				// match fragment for this entry rather than rendering a
				// malformed empty nft set ("icmp type {  }").
				i++
				continue
			}
			out = append(out, kw+" type "+renderHostInboundICMPSpec(types, m.Proto))
		case config.HostInboundProtoTCP:
			out = append(out, "tcp dport "+renderHostInboundPortSpec(m.Ports))
			i++
		case config.HostInboundProtoUDP:
			out = append(out, "udp dport "+renderHostInboundPortSpec(m.Ports))
			i++
		default:
			out = append(out, "meta l4proto "+strconv.Itoa(int(m.Proto)))
			i++
		}
	}
	return out
}

// renderHostInboundPortSpec renders a TCP/UDP destination-port spec: a single
// port ("22"), a contiguous range ("33434-33523"), or an nft anonymous set of
// multiple ports ("{ 67, 68 }").
func renderHostInboundPortSpec(ports []config.PortRange) string {
	if len(ports) == 1 {
		return renderHostInboundPort(ports[0])
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = renderHostInboundPort(p)
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func renderHostInboundPort(p config.PortRange) string {
	if p.Lo == p.Hi {
		return strconv.Itoa(int(p.Lo))
	}
	return strconv.Itoa(int(p.Lo)) + "-" + strconv.Itoa(int(p.Hi))
}

// renderHostInboundICMPSpec renders an ICMP/ICMPv6 type spec. A single
// echo-request type (v4 8 / v6 128) renders as the nft named type
// "echo-request" — the only named ICMP type the per-token host-inbound rules
// use; every other type renders numerically ("{ 9, 10 }" for router-discovery).
func renderHostInboundICMPSpec(types []uint8, proto uint8) string {
	if len(types) == 1 {
		if (proto == config.HostInboundProtoICMP && types[0] == 8) ||
			(proto == config.HostInboundProtoICMPv6 && types[0] == 128) {
			return "echo-request"
		}
		return strconv.Itoa(int(types[0]))
	}
	parts := make([]string, len(types))
	for i, t := range types {
		parts[i] = strconv.Itoa(int(t))
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// nftAddrSet renders a single address as a bare token or multiple as an nft
// anonymous set.
func nftAddrSet(addrs []string) string {
	if len(addrs) == 1 {
		return addrs[0]
	}
	return "{ " + strings.Join(addrs, ", ") + " }"
}

// nftFamilyAddrs keeps only the addresses belonging to the chain's family
// ("ip" -> IPv4, "ip6" -> IPv6), dropping the empty / "any" placeholders and the
// wrong-family literals. Dropping a WRONG-FAMILY literal mirrors the userspace
// matcher's per-family vectors (parse_address classifies each entry into
// source_v4 / source_v6, and the inet / inet6 chain only ever consults the
// matching family), so a v4 CIDR carried in an inet6 filter (#3433 H02) leaves
// THIS family's vector empty, which the matcher treats as the empty
// positive/except set. Each kept entry is re-rendered in its canonical form so a
// bare host IP and a CIDR are both valid nft right-hand sides.
//
// #6512: a MALFORMED token is kept VERBATIM instead of being silently dropped.
// The dropped-token behavior installed a NARROWED rule from a partially-
// malformed positive list (a discard/reject term then enforced a smaller address
// set than the operator wrote) and a WIDENED one from an except list — an
// all-malformed except list emptied and nftAddrPredicate's empty-except arm
// dropped the predicate entirely, leaving the direction unconstrained. Emitting
// the raw token makes `nft -f -` REJECT the whole ruleset and retain the prior
// generation, which is exactly the fail-closed posture this oracle already has
// for an unresolvable port / DSCP token (#6405) — and it keeps this oracle in
// agreement with filterFamilyAddrs in pkg/nftables/netlink_lo0.go, the
// production builder, which errors on the same token.
func nftFamilyAddrs(family string, addrs []string) []string {
	wantV6 := family == "ip6"
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a == "" || a == "any" {
			continue
		}
		if pfx, err := netip.ParsePrefix(a); err == nil {
			if pfx.Addr().Is6() == wantV6 {
				out = append(out, pfx.String())
			}
			continue
		}
		if ip, err := netip.ParseAddr(a); err == nil {
			if ip.Is6() == wantV6 {
				out = append(out, ip.String())
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// nftAddrPredicate lowers one direction (saddr / daddr) of a firewall-filter
// term's address scope into an nft predicate, mirroring nets_match_v4/v6 in
// userspace-dp filter/engine/matching.rs so the kernel lo0 chain enforces the
// SAME verdict as the userspace matcher (#3433). It returns the predicate string
// (empty == no constraint, i.e. match ALL for this direction) and
// matchesNothing == true when the direction is constrained but resolves to no
// prefix of this family with a POSITIVE (non-except) scope — the Junos
// empty-positive-set semantic (match NOTHING). The caller skips the whole rule in
// that case (a term that matches nothing contributes no enforcement). Semantics,
// per family F:
//   - !constrained                         -> "" (no scope -> match ALL)
//   - constrained, no F-prefix, except     -> "" (match every addr NOT in {} = ALL)
//   - constrained, no F-prefix, positive   -> matchesNothing (match addr in {} = none)
//   - constrained, F-prefixes,  positive   -> "<fam> <field> { prefixes }"
//   - constrained, F-prefixes,  except     -> "<fam> <field> != { prefixes }"
func nftAddrPredicate(field, family string, addrs []string, except, constrained bool) (pred string, matchesNothing bool) {
	if !constrained {
		return "", false
	}
	famAddrs := nftFamilyAddrs(family, addrs)
	if familyAddrsIncludeAnyText(family, addrs) {
		if except {
			// Excluding the whole family leaves no matching address.
			return "", true
		}
		// A positive match on the whole family needs no predicate.
		return "", false
	}
	if len(famAddrs) == 0 {
		if except {
			// Empty except set -> "match every address NOT in {}" = match ALL ->
			// no predicate. Mirrors nets_match returning `except` for an empty set.
			return "", false
		}
		// Empty positive set -> "match addresses in {}" = match NOTHING. Fail
		// closed: the term matches no packet (the caller skips the rule).
		return "", true
	}
	op := family + " " + field + " "
	if except {
		op = family + " " + field + " != "
	}
	return op + nftAddrSet(famAddrs), false
}

// familyAddrsIncludeAnyText reports a valid match-any token for one nft family.
// A malformed token must still reach nft so the atomic load fails closed.
func familyAddrsIncludeAnyText(family string, addrs []string) bool {
	wantV6 := family == "ip6"
	hasAny := false
	for _, a := range addrs {
		if a == "" {
			continue
		}
		if a == "any" {
			hasAny = true
			continue
		}
		if pfx, err := netip.ParsePrefix(a); err == nil {
			if pfx.Addr().Is6() == wantV6 {
				if pfx.Bits() == 0 {
					hasAny = true
				}
			}
			continue
		}
		if _, err := netip.ParseAddr(a); err == nil {
			continue
		}
		return false
	}
	return hasAny
}

// joinNftFields joins the space-separated fragments of one nft rule (match
// predicates, non-terminating modifier statements, and the trailing verdict),
// skipping the empty fragments so a term with no match / no modifier renders as
// a clean `<verdict>` rather than carrying stray leading spaces.
func joinNftFields(fields ...string) string {
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f != "" {
			out = append(out, f)
		}
	}
	return strings.Join(out, " ")
}

// nftLo0LogPrefix builds the `log prefix` string for a mirrored `then log` /
// `then syslog` modifier (#3445). It carries the term name so an operator can
// correlate a kernel lo0-filter log line with the configured term, stripping the
// quote / backslash bytes that would break the quoted nft string and bounding
// the length to stay within nft's log-prefix limit.
func nftLo0LogPrefix(term string) string {
	const maxLen = 64
	safe := strings.NewReplacer(`"`, "", `\`, "").Replace(term)
	p := "xpf-lo0 " + safe + ": "
	if len(p) > maxLen {
		p = p[:maxLen]
	}
	return p
}

// nftTCPFlagOrder lists the TCP flag bits in canonical low-to-high bit order
// with their nftables symbolic names. The bit values match config.tcpFlagBits
// (the SSOT consumed by ParseTCPFlagsExpression) and userspace-dp/src/tcp_flags.rs.
var nftTCPFlagOrder = []struct {
	bit  uint8
	name string
}{
	{0x01, "fin"},
	{0x02, "syn"},
	{0x04, "rst"},
	{0x08, "psh"},
	{0x10, "ack"},
	{0x20, "urg"},
}

// nftTCPFlagNames renders a TCP-flags bit mask as the nftables symbolic flag
// list joined with " | " (e.g. 0x12 -> "syn | ack"). An empty mask renders as
// the numeric "0x0" so it is a valid right-hand side for the `== 0` (all-clear)
// case.
func nftTCPFlagNames(mask uint8) string {
	var names []string
	for _, f := range nftTCPFlagOrder {
		if mask&f.bit != 0 {
			names = append(names, f.name)
		}
	}
	if len(names) == 0 {
		return "0x0"
	}
	return strings.Join(names, " | ")
}

// nftTCPFlagsMatch renders the canonical nftables masked-equality TCP-flags
// match for a required/forbidden mask pair, the form that expresses the Junos
// AND-conjunction semantics (a segment matches when (flags & required) ==
// required && (flags & forbidden) == 0):
//
//	tcp flags & (<required|forbidden flag names>) == <required flag names>
//
// Both sides are parenthesized when they name more than one flag so nft's `|`
// precedence cannot reassociate the right-hand side across the `==`. A single
// flag, or the all-clear "0x0" right-hand side, needs no parentheses.
func nftTCPFlagsMatch(required, forbidden uint8) string {
	mask := required | forbidden
	maskExpr := nftTCPFlagNames(mask)
	if mask&(mask-1) != 0 { // more than one bit set
		maskExpr = "(" + maskExpr + ")"
	}
	reqExpr := nftTCPFlagNames(required)
	if required&(required-1) != 0 { // more than one bit set
		reqExpr = "(" + reqExpr + ")"
	}
	return "tcp flags & " + maskExpr + " == " + reqExpr
}

// nftIntSet renders an int slice as a single nft scalar (e.g. "8") or an nft
// anonymous set (e.g. "{ 8, 13 }") for multi-value match criteria (#2545).
func nftIntSet(vals []int) string {
	if len(vals) == 1 {
		return strconv.Itoa(vals[0])
	}
	strs := make([]string, len(vals))
	for i, v := range vals {
		strs[i] = strconv.Itoa(v)
	}
	return "{ " + strings.Join(strs, ", ") + " }"
}

// nftIntSetWithRaw renders the resolved ICMP bytes together with any raw token
// the compiler could NOT resolve (#6806).
//
// The raw token is deliberately emitted verbatim into the nft right-hand side.
// It is not valid nft, and that is the point: `nft -f -` loads the lo0 table
// atomically, so an invalid token REJECTS the whole ruleset and the prior
// generation stays installed — the fail-closed posture this oracle already has
// for an unresolvable port / DSCP token (#6405) and a malformed address
// literal (#6512). Rendering only the resolved bytes would silently widen the
// term instead, which is the #6806 fail-open.
//
// A cold boot has no prior generation to retain, and that case is covered:
// applyLo0Filter installs the #6476 cold-boot fail-closed fence whenever an
// install fails with no real filter enforced (#6489/#6492 keep the fence keyed
// on lo0Enforced and rebuilt from the CURRENT snapshot).
//
// With no unresolved tokens this is exactly nftIntSet, so a term that resolves
// cleanly renders byte-identically to before.
func nftIntSetWithRaw(vals []int, raw []string) string {
	if len(raw) == 0 {
		return nftIntSet(vals)
	}
	strs := make([]string, 0, len(vals)+len(raw))
	for _, v := range vals {
		strs = append(strs, strconv.Itoa(v))
	}
	strs = append(strs, raw...)
	if len(strs) == 1 {
		return strs[0]
	}
	return "{ " + strings.Join(strs, ", ") + " }"
}

// nftDSCPValue converts a firewall-filter DSCP / traffic-class match token to a
// numeric nft dscp token, resolving code-point NAMES through the
// dataplane.DSCPValues SSOT (#3436). The pre-fix pass-through was wrong on two
// counts that nft rejects atomically (failing the whole lo0 load) or that
// silently stop the kernel mirror matching:
//
//   - Case: the commit gate (filterDSCPResolvable) and the userspace matcher
//     (pkg/dataplane/userspace/filters.go, via strings.ToLower) accept names
//     case-insensitively, so `from dscp EF` reaches here as "EF" — but nft's
//     DSCP names are lowercase only, so `ip dscp EF` is a parse error.
//   - Name coverage: xpf accepts `be` (best-effort) as a code point, but nft
//     has NO `be` DSCP name at all — `ip dscp be` is unloadable.
//
// Resolving to the numeric value yields an unconditionally nft-safe token that
// matches the SAME code point as userspace (which resolves the identical table).
// A numeric 0..63 token passes through as-is. An unresolvable token is
// unreachable for a committed config (filterDSCPResolvable gates it); it is
// lower-cased as a best-effort fallback rather than emitted with stray case.
func nftDSCPValue(name string) string {
	if val, ok := dataplane.DSCPValues[strings.ToLower(strings.TrimSpace(name))]; ok {
		return strconv.Itoa(int(val))
	}
	if v, err := strconv.Atoi(strings.TrimSpace(name)); err == nil && v >= 0 && v <= 63 {
		return strconv.Itoa(v)
	}
	return strings.ToLower(strings.TrimSpace(name))
}

// lo0FlexMatchUnrepresentable reports whether a term's flexible-match-range
// cannot be rendered faithfully (#6804): more than one named range (#5823), an
// unparseable numeric token (UnknownFlexMatch), a load width outside 1..4
// bytes, or a match-start other than "", "layer-3" or "layer-4" (#14394 —
// any other base has no faithful rendering and must not re-base to layer-3).
//
// The width rule mirrors the userspace snapshot builder exactly: a zero
// bit-length defaults to 4 (32-bit) and an oversized width is NOT capped —
// capping would compare only the truncated window and BROADEN the match, which
// is the #3406 fail-open.
func lo0FlexMatchUnrepresentable(term *config.FirewallFilterTerm) bool {
	if len(term.FlexMatchRangeNames) > 1 || len(term.UnknownFlexMatch) > 0 || !config.FlexMatchValid(term.FlexMatch) {
		return true
	}
	if term.FlexMatch == nil {
		return false
	}
	if lo0FlexMatchStartUnrepresentable(term.FlexMatch) {
		return true
	}
	n := nftFlexMatchByteLen(term.FlexMatch.BitLength)
	return n < 1 || n > 4
}

// nftFlexMatchByteLen is the payload load width in bytes for a bit length,
// matching the userspace snapshot builder (0 -> 4, else ceil(bits/8)).
func nftFlexMatchByteLen(bits uint8) int {
	if bits == 0 {
		return 4
	}
	return (int(bits) + 7) / 8
}

// nftFlexMatchExpr renders `@nh,<bitoff>,<bitlen> & <mask> == <value>` for
// layer-3 (and the empty default) and `@th,...` for layer-4 (#14394).
//
// The load width is whole BYTES (nft loads byte-aligned), so the bit length in
// the expression is the byte width times 8 — the sub-byte narrowing is carried
// by the mask, exactly as the userspace matcher does it. The expected value is
// pre-masked for the same reason the netlink builder pre-masks it: nft compares
// the MASKED load, so a value carrying bits outside the mask would never match,
// and a silent never-match is a different fail direction but just as quiet.
//
// #14634: the field starts at the byte-offset (bit-offset 0, MSB-first), so
// the field pair is left-shifted into the TOP bits of the ceil-byte window
// before rendering — the same alignment the userspace snapshot builder
// applies. Pre-fix the right-aligned pair compared the LOW bits of the last
// window byte (`bit-length 4 range 0x4` read the IHL nibble of 0x45, not the
// version nibble). Byte-aligned lengths shift by 0 (unchanged). The trailing
// truncation to the window width is retained for hand-built pairs whose mask
// carries bits above the field.
func nftFlexMatchExpr(fm config.FlexMatchConfig) string {
	n := nftFlexMatchByteLen(fm.BitLength)
	bits := int(fm.BitLength)
	if bits == 0 {
		bits = 32
	}
	shift := uint(n*8 - bits)
	mask := fm.Mask << shift
	value := (fm.Value & fm.Mask) << shift
	if n < 4 {
		trunc := uint32(1)<<(uint(n)*8) - 1
		mask &= trunc
		value &= trunc
	}
	base := "@nh"
	if fm.MatchStart == "layer-4" {
		base = "@th"
	}
	return fmt.Sprintf("%s,%d,%d & 0x%x == 0x%x", base, int(fm.ByteOffset)*8, n*8, mask, value)
}

// hostInboundNDPMulticastAdmitsText: multicast ND (ff02::/16) in the
// non-unicast guard. Every default-retaining view keeps multicast ND
// (solicited-node NS, RS, RA), including empty-token (no-stanza)
// views — matching Rust and the parent unscoped admit. Only an
// `ndp except` view loses it. The accept carries the ND counter.
func hostInboundNDPMulticastAdmitsText(v dpuserspace.ZoneHostInboundView) bool {
	return hostInboundViewNDPDefaultText(v)
}
