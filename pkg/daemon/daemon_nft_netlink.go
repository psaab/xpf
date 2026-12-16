package daemon

// daemon_nft_netlink.go is the #6387 PR-3 CUTOVER: it wires the daemon's
// host-inbound / lo0 / cold-boot-fence / gap-fence installation and table
// teardown to the PR-2 pkg/nftables netlink Installer, dropping the exec-`nft`
// dependency. Production installs every ruleset through the google/nftables
// netlink API (invariant H9: the kernel nf_tables MODULE is still required, only
// the userspace `nft` BINARY is not). The exec-`nft` package vars nftApplyPayload
// / nftDeleteTable and the build*Payload text builders in daemon_nft.go are
// RETAINED as the parity-test ORACLE (the T1 CI proves netlink == exec-nft);
// production no longer feeds them.
//
// The converters below copy the daemon's dpuserspace views / junos-host programs
// / lo0 terms into the self-contained pkg/nftables input specs field-for-field.
// They were authored test-only by PR-2 (daemon_nft_netlink_parity_test.go) and
// are promoted here to production, unchanged, exactly as the PR-2 plan noted.

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// nftInstallerImpl is the raw netlink host-inbound / lo0 / fence installer
// backing seam (#6387 PR-3, privatized in #17319). Production installs every
// host-inbound / lo0 / cold-boot-fence / gap-fence ruleset AND every table
// teardown through the google/nftables netlink API, so a node needs only the
// kernel nf_tables MODULE — never the `nft` BINARY (the #6387 fw1 trap).
//
// Production code MUST NOT reference nftInstallerImpl directly; every call
// site goes through nftInst() (daemon_nft.go), which wraps it in
// guardedNftInstaller14969 so no mutating nftables operation can bypass the
// #14969/#15539/#17319 host-auth generation fence. Only nftInst() and unit
// tests (for failure injection via fakeNftInstaller) touch this package var;
// TestNftInstallerSingleGuardedAccessor17319 enforces this at the AST level.
var nftInstallerImpl xnft.Installer = xnft.NewNetlinkInstaller()

// nftProbeAvailable functionally probes whether the kernel nf_tables subsystem is
// usable (#6387 §12.5). It is a package var so tests can force "available" and
// keep the failure classification deterministic without opening a real netlink
// socket. In production it is the real functional probe (a benign netlink LIST
// that permits normal kernel autoload of a modular nf_tables).
var nftProbeAvailable = xnft.ProbeNFTablesAvailable

// nftUnavailableLogOnce guards the one-time DISTINCT "nf_tables subsystem
// unavailable" operator log (#6387 §12.5), so a persistent unavailability across
// repeated applies (commit / DHCP re-render) logs once rather than per apply.
var nftUnavailableLogOnce sync.Once

// tagNftInstallErr classifies a netlink install/teardown failure (#6387 §12.5).
// When the failure is because the kernel nf_tables subsystem is unavailable (the
// module is absent and not autoloadable), it emits a one-time DISTINCT operator
// log and wraps the error with ErrNFTablesUnavailable so BOTH the returned commit
// error AND the derived Config-Sync (CF) monitor-failure reason
// (cluster.Manager.SetConfigSyncHealth is fed applyErr.Error() by PR-1) name the
// TRUE cause instead of a generic per-ruleset apply error. It NEVER downgrades
// the fail-closed contract (invariant H7): the (possibly wrapped) error is always
// returned so the commit still fails closed; the probe only classifies WHY. A
// nil err returns nil.
func tagNftInstallErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errHostAuthStaleOwner14969) {
		return err
	}
	if !nftSubsystemUnavailable(err) {
		return err
	}
	nftUnavailableLogOnce.Do(func() {
		slog.Error("nf_tables subsystem unavailable: the kernel nf_tables module is absent or not "+
			"autoloadable, so host-inbound / lo0 / fence rulesets cannot be installed via netlink — "+
			"the commit fails closed and Config-Sync reports a monitor-failure until the subsystem is "+
			"available (install/enable the nf_tables kernel module)", "err", err)
	})
	return fmt.Errorf("%w: %w", xnft.ErrNFTablesUnavailable, err)
}

// nftSubsystemUnavailable reports whether err (or a fresh functional probe)
// indicates the kernel nf_tables subsystem is unavailable. The netlink install
// error is generically wrapped, so on any failure a benign LIST probe classifies
// WHY: a genuine subsystem-absent verdict tags the error, while a per-ruleset
// kernel rejection (subsystem present) does not. The probe is a classification
// aid only — it NEVER masks or replaces the real failure.
func nftSubsystemUnavailable(err error) bool {
	if xnft.IsNFTablesUnavailable(err) {
		return true
	}
	return xnft.IsNFTablesUnavailable(nftProbeAvailable())
}

// --- converters (daemon/dpuserspace -> pkg/nftables spec) -------------------
//
// Promoted verbatim from the PR-2 parity test (daemon_nft_netlink_parity_test.go)
// per the plan §5.1/§12.4 "the field-copy PR-3 will promote to production". Each
// copies daemon values into the self-contained pkg/nftables input spec (declared
// in netlink_spec.go to avoid the dpuserspace<->nftables import cycle).

func toNftViews(views []dpuserspace.ZoneHostInboundView) []xnft.HostInboundZoneView {
	out := make([]xnft.HostInboundZoneView, 0, len(views))
	for _, v := range views {
		out = append(out, xnft.HostInboundZoneView{
			Zone:                 v.Zone,
			SystemServices:       v.SystemServices,
			Protocols:            v.Protocols,
			ProtocolsExcept:      v.ProtocolsExcept,
			PCPListenPort:        v.PCPListenPort,
			MulticastRules:       v.MulticastRules,
			V4Addrs:              v.V4Addrs,
			V6Addrs:              v.V6Addrs,
			IngressDenyV4:        v.IngressDenyV4,
			IngressDenyV6:        v.IngressDenyV6,
			ICMPFloodThreshold:   v.ICMPFloodThreshold,
			UDPFloodThreshold:    v.UDPFloodThreshold,
			SYNFloodThreshold:    v.SYNFloodThreshold,
			SYNFloodSrcThreshold: v.SYNFloodSrcThreshold,
			AlarmWithoutDrop:     v.AlarmWithoutDrop,
			IngressNetdevs:       v.IngressNetdevs,
			IngressVRFScopes:     v.IngressVRFScopes,
			IngressDenyNetdevs:   v.IngressDenyNetdevs,
			LifelineNetdevs:      v.LifelineNetdevs,
			LifelineVRFScopes:    v.LifelineVRFScopes,
		})
	}
	return out
}

func toNftHostInboundSpec(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, programs []dpuserspace.JunosHostProgram, wg []uint16, wgZonePorts map[string][]uint16, dataplaneFresh bool) xnft.HostInboundSpec {
	return toNftHostInboundSpecWithOverlay(views, unzonedV4, unzonedV6, programs, wg, wgZonePorts, dataplaneFresh, nil)
}

func toNftHostInboundSpecWithOverlay(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, programs []dpuserspace.JunosHostProgram, wg []uint16, wgZonePorts map[string][]uint16, dataplaneFresh bool, overlay *xnft.HostInputFenceOverlay) xnft.HostInboundSpec {
	return toNftHostInboundSpecWithUnzonedIngress(views, unzonedV4, unzonedV6, nil, nil, programs, wg, wgZonePorts, dataplaneFresh, overlay)
}

func toNftHostInboundSpecWithUnzonedIngress(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string, programs []dpuserspace.JunosHostProgram, wg []uint16, wgZonePorts map[string][]uint16, dataplaneFresh bool, overlay *xnft.HostInputFenceOverlay) xnft.HostInboundSpec {
	spec := xnft.HostInboundSpec{
		Views:                   toNftViews(views),
		UnzonedV4:               unzonedV4,
		UnzonedV6:               unzonedV6,
		UnzonedIngressNetdevs:   unzonedIngressNetdevs,
		UnzonedIngressVRFSlaves: unzonedIngressVRFSlaves,
		WGListenPorts:           wg,
		WGZonePorts:             wgZonePorts,
		DataplaneFresh:          dataplaneFresh,
		Overlay:                 overlay,
	}
	for _, p := range programs {
		spec.Programs = append(spec.Programs, toNftProgram(p))
	}
	return spec
}

func toNftProgram(p dpuserspace.JunosHostProgram) xnft.JunosHostProgram {
	return xnft.JunosHostProgram{
		Zone:                  p.Zone,
		IngressIfnames:        p.IngressIfnames,
		IngressVRFScopes:      p.IngressVRFScopes,
		RulesV4:               toNftDenyRules(p.RulesV4),
		RulesV6:               toNftDenyRules(p.RulesV6),
		CoarseAdmitsIKE:       p.CoarseAdmitsIKE,
		CoarseIdentResets:     p.CoarseIdentResets,
		HasApplicationAnyDeny: p.HasApplicationAnyDeny,
		IKEExemptNetdevs:      p.IKEExemptNetdevs,
		IdentResetNetdevs:     p.IdentResetNetdevs,
		IKEExemptVRFScopes:    p.IKEExemptVRFScopes,
		IdentResetVRFScopes:   p.IdentResetVRFScopes,
	}
}

func toNftDenyRules(rules []config.JunosHostDenyRule) []xnft.JunosHostDenyRule {
	out := make([]xnft.JunosHostDenyRule, 0, len(rules))
	for _, r := range rules {
		nr := xnft.JunosHostDenyRule{
			Family:      r.Family,
			SrcAny:      r.SrcAny,
			SrcExcluded: r.SrcExcluded,
			Src:         r.Src,
			Verdict:     r.Verdict,
			DstAny:      r.DstAny,
			DstExcluded: r.DstExcluded,
			Dst:         r.Dst,
		}
		for _, l4 := range r.L4 {
			nr.L4 = append(nr.L4, xnft.JunosHostDenyL4{
				Proto:       l4.Proto,
				Ports:       toNftPortRanges(l4.Ports),
				SourcePorts: toNftPortRanges(l4.SourcePorts),
				ICMPType:    l4.ICMPType,
				ICMPCode:    l4.ICMPCode,
			})
		}
		out = append(out, nr)
	}
	return out
}

func toNftPortRanges(prs []config.PortRange) []xnft.PortRange {
	out := make([]xnft.PortRange, 0, len(prs))
	for _, pr := range prs {
		out = append(out, xnft.PortRange{Lo: pr.Lo, Hi: pr.Hi})
	}
	return out
}

func toNftLo0Spec(cfg *config.Config, filterV4, filterV6 string) xnft.Lo0FilterSpec {
	var spec xnft.Lo0FilterSpec
	spec.NoIPv6RejectZeroHopLimit = cfg.System.InternetOptions != nil && cfg.System.InternetOptions.NoIPv6RejectZeroHopLimit
	pl := cfg.PolicyOptions.PrefixLists
	hasV4, hasV6 := false, false
	if filterV4 != "" {
		if f, ok := cfg.Firewall.FiltersInet[filterV4]; ok {
			hasV4 = true
			for _, term := range f.Terms {
				spec.V4Terms = append(spec.V4Terms, toNftLo0Term(term, pl))
			}
			// #18728: Junos implicit final discard (see lo0ImplicitDiscardRule).
			spec.ImplicitDiscardV4 = !config.FirewallFilterHasCatchAll(f)
		}
	}
	if filterV6 != "" {
		if f, ok := cfg.Firewall.FiltersInet6[filterV6]; ok {
			hasV6 = true
			for _, term := range f.Terms {
				spec.V6Terms = append(spec.V6Terms, toNftLo0Term(term, pl))
			}
			spec.ImplicitDiscardV6 = !config.FirewallFilterHasCatchAll(f)
		}
	}
	if hasV4 || hasV6 {
		// #18729: ordered internal-traffic exemption ahead of operator terms
		// so explicit `then discard` terms never drop loopback IPC or cluster
		// control/fabric links (VRF-aware).
		spec.InternalExemptNetdevs = config.Lo0ImplicitDiscardExemptNetdevs(cfg)
		spec.InternalRequiredNetdevs = config.Lo0ImplicitDiscardRequiredNetdevs(cfg)
		spec.InternalVRFMasters = config.Lo0ImplicitDiscardVRFMasters(cfg)
	}
	if spec.ImplicitDiscardV4 || spec.ImplicitDiscardV6 {
		spec.ImplicitDiscardExemptNetdevs = config.Lo0ImplicitDiscardExemptNetdevs(cfg)
		spec.ImplicitDiscardRequiredNetdevs = config.Lo0ImplicitDiscardRequiredNetdevs(cfg)
		spec.ImplicitDiscardVRFMasters = config.Lo0ImplicitDiscardVRFMasters(cfg)
	}
	return spec
}

func toNftLo0Term(term *config.FirewallFilterTerm, pl map[string]*config.PrefixList) xnft.Lo0FilterTerm {
	src, srcEx, srcC := dpuserspace.ResolveFilterPrefixListAddrs(
		term.SourceAddresses, term.SourcePrefixLists, pl, "", term.Name, "source", string(term.Action))
	dst, dstEx, dstC := dpuserspace.ResolveFilterPrefixListAddrs(
		term.DestAddresses, term.DestPrefixLists, pl, "", term.Name, "destination", string(term.Action))
	return xnft.Lo0FilterTerm{
		Name:              term.Name,
		SrcAddrs:          src,
		SrcExcept:         srcEx,
		SrcConstrained:    srcC,
		DstAddrs:          dst,
		DstExcept:         dstEx,
		DstConstrained:    dstC,
		Protocols:         term.Protocols,
		SourcePorts:       term.SourcePorts,
		DestinationPorts:  term.DestinationPorts,
		SourcePortsExcept: term.SourcePortsExcept,
		DestPortsExcept:   term.DestPortsExcept,
		DSCPs:             term.DSCPs,
		ICMPTypes:         term.ICMPTypes,
		ICMPCodes:         term.ICMPCodes,
		// #6806: ICMPTypes/ICMPCodes above are the RESOLVED bytes only, so an
		// unresolvable `from icmp-type` / `icmp-code` token vanishes at this
		// boundary unless its marker is carried too. Without these two lines the
		// mirror rendered the term with NO ICMP predicate — matching every ICMP
		// type in its scope — while the userspace mirror set the identically
		// named wire fields and failed the snapshot closed. Mirrors the
		// FlexMatchUnrepresentable line below (#6804).
		ICMPTypeUnrepresentable: len(term.UnknownICMPTypes) > 0,
		ICMPCodeUnrepresentable: len(term.UnknownICMPCodes) > 0,
		// #9875/#11334/#11451/#11896/#14132: an unrecognized `from` leaf
		// (term.UnknownFrom, #3307), an unsupported literal-address `except`
		// construct (#11334), ANY unresolved prefix-list — except (#11451)
		// or positive (#14132) — a value-bearing leaf written with NO
		// operand (term.ValuelessFrom, #8480), OR conflicting terminal
		// actions (#11896). A missing `from` constraint would widen the
		// term; a terminal conflict must not install the lenient compiler's
		// conservative discard as a new drop. Carry the marker shared with
		// the userspace snapshot so the netlink builder refuses the whole
		// plan and retains prior-good state.
		FromUnrepresentable: len(term.UnknownFrom) > 0 || len(term.ValuelessFrom) > 0 ||
			len(config.Lo0KernelUnsupportedMatchDimensions(term)) > 0 ||
			lo0HasUnresolvedPrefixListRef(term, pl) ||
			term.UncoveredFamilyExcept16001 ||
			(term.FlexMatch != nil && !config.FlexMatchValid(term.FlexMatch)) ||
			config.FilterHasConflictingTerminalActions(term.TerminalActions),
		TCPFlags: term.TCPFlags,
		// #6804: carry the flexible-match-range so the kernel mirror renders the
		// term's narrowing. Before this the spec had no field for it, so the
		// predicate was dropped at this boundary and the term rendered WIDER
		// than configured — a control-plane fail-open on the chain that is the
		// PRIMARY enforcement for host traffic.
		FlexMatch:                lo0FlexMatch(term.FlexMatch),
		FlexMatchUnrepresentable: len(term.FlexMatchRangeNames) > 1 || len(term.UnknownFlexMatch) > 0 || lo0FlexMatchStartUnrepresentable(term.FlexMatch) || !config.FlexMatchValid(term.FlexMatch),
		IsFragment:               term.IsFragment,
		Log:                      term.Log,
		Count:                    term.Count,
		Action:                   string(term.Action),
		NextTerm:                 term.NextTerm,
		RoutingInstance:          term.RoutingInstance,
	}
}

// lo0FlexMatch converts a compiled flexible-match-range into the mirror's
// transport type (#6804). nil in, nil out: a term with no flex-match carries no
// predicate and must render exactly as before.
//
// The conversion is deliberately field-for-field with no interpretation — the
// byte width, the mask application and the endianness all live in the netlink
// builder, so the two renderers cannot disagree about what the same config
// means.
func lo0FlexMatch(fm *config.FlexMatchConfig) *xnft.Lo0FlexMatch {
	if fm == nil {
		return nil
	}
	return &xnft.Lo0FlexMatch{
		MatchStart: fm.MatchStart,
		ByteOffset: fm.ByteOffset,
		BitLength:  fm.BitLength,
		Value:      fm.Value,
		Mask:       fm.Mask,
	}
}

// lo0FlexMatchStartUnrepresentable reports whether a flex-match's
// match-start has no faithful kernel rendering (#14394). Only "",
// "layer-3" and "layer-4" are representable; anything else (e.g. the
// validator-rejected "payload" arriving via a tolerant load) must fail
// the term closed rather than silently re-base to layer-3.
func lo0FlexMatchStartUnrepresentable(fm *config.FlexMatchConfig) bool {
	if fm == nil {
		return false
	}
	switch fm.MatchStart {
	case "", "layer-3", "layer-4":
		return false
	default:
		return true
	}
}
