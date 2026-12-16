package userspace

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/ipsec"
)

func buildSnapshot(cfg *config.Config, ucfg config.UserspaceConfig, generation uint64, fibGeneration uint32) (*ConfigSnapshot, error) {
	return buildSnapshotWithSchedulerState(cfg, ucfg, generation, fibGeneration, nil, nil, nil)
}

// CaptureEpochProvider is the optional S4/P-MECH authority feed used while a
// capture pipeline is active. It is deliberately a callback so the userspace
// builder does not import daemon (which would create a package cycle).
//
// The requested config/FIB generations let the daemon refresh the packet
// descriptor authority on every successful snapshot build. The third result
// is the immutable capture-generation stamp for the per-admitted-tunnel rows;
// it must not be confused with ConfigSnapshot.Generation, which advances on
// ordinary config/FIB publishes even when NFQUEUE handles are unchanged.
type CaptureEpochProvider func(configGeneration uint64, fibGeneration uint32) (
	permitEpoch uint64,
	queueEpochs []QueueEpochSnapshot,
	tunnelSnapshotGeneration uint64,
	tunnelRows []IpsecTunnelRowSnapshot,
)

// SetCaptureEpochProvider wires the live S4/P-MECH authority feed into every
// full snapshot compiled by this manager. A nil provider clears the feed and
// preserves the pre-capture zero/nil wire fields.
func (m *Manager) SetCaptureEpochProvider(provider CaptureEpochProvider) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.captureEpochProvider = provider
	m.mu.Unlock()
}

// SetCaptureAuthorityCommitter wires the success-boundary callback used by
// full and FIB-only applies. It is separate from CaptureEpochProvider because
// preparing a snapshot must not mutate the currently active packet authority
// before the helper acknowledges that snapshot.
func (m *Manager) SetCaptureAuthorityCommitter(committer func(uint64, *ConfigSnapshot)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.captureAuthorityCommitter = committer
	m.mu.Unlock()
}

// SetAppliedConfigCommitter wires a callback that runs when a full snapshot
// becomes the applied-config authority. It does not run for FIB-only updates.
// The callback runs under Manager.mu and MUST NOT re-enter the manager.
func (m *Manager) SetAppliedConfigCommitter(committer func(uint64, *config.Config)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.appliedConfigCommitter = committer
	m.mu.Unlock()
}

// SetPolicySnapshotCommitter wires the callback that runs after a full policy
// snapshot has been acknowledged. Unlike capture-authority commits, this
// excludes FIB-only generation bumps.
func (m *Manager) SetPolicySnapshotCommitter(committer func(configGeneration uint64)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.policySnapshotCommitter = committer
	m.mu.Unlock()
}

// SetPolicySnapshotPublishFailure wires notification of an in-band rejection
// while the status loop is trying to land a deferred full snapshot. The callback
// may run with Manager.mu held and must be non-blocking.
func (m *Manager) SetPolicySnapshotPublishFailure(callback func(uint64, error)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.policySnapshotPublishFailure = callback
	m.mu.Unlock()
}

// SetPolicySnapshotPrePublisher wires a callback run by the status loop just
// before it publishes a deferred full snapshot. The callback runs without
// Manager.mu held because daemon-side candidate capture may issue a helper
// session READ through this Manager. A generation check after the callback
// ensures the status loop does not publish a snapshot that changed meanwhile.
func (m *Manager) SetPolicySnapshotPrePublisher(callback func(uint64) error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.policySnapshotPrePublisher = callback
	m.mu.Unlock()
}

// stampCaptureAuthority applies one provider result to a snapshot, then
// freezes the matching P-MECH route inventory and policy identity. Keeping
// this operation shared prevents full Compile and retained-snapshot refresh
// from drifting on coupled authority fields.
func stampCaptureAuthority(snap *ConfigSnapshot, provider CaptureEpochProvider) {
	stampCaptureAuthorityWithRoutes(snap, provider, nil)
}

// stampCaptureAuthorityWithRoutes is stampCaptureAuthority with a main-table
// dump taken earlier without the manager lock. Its ordinary builder callers
// may fall back to a fresh dump when the prefetch is stale.
func stampCaptureAuthorityWithRoutes(snap *ConfigSnapshot, provider CaptureEpochProvider,
	prefetch *pmechRoutePrefetch) {
	stampCaptureAuthorityWithRoutesMode(snap, provider, prefetch, true)
}

// stampCaptureAuthorityWithRoutesNoFallback consumes only a matching prefetch
// and withholds authority on mismatch; it is for manager-locked callers.
func stampCaptureAuthorityWithRoutesNoFallback(snap *ConfigSnapshot, provider CaptureEpochProvider,
	prefetch *pmechRoutePrefetch) {
	stampCaptureAuthorityWithRoutesMode(snap, provider, prefetch, false)
}

func stampCaptureAuthorityWithRoutesMode(snap *ConfigSnapshot, provider CaptureEpochProvider,
	prefetch *pmechRoutePrefetch, allowRouteDump bool) {
	if snap == nil || provider == nil {
		return
	}
	// #16153 (P4): the four capture fields are stamped through the shared
	// capture-authority helper so this builder stamp and the retained-
	// snapshot refresh (refreshCaptureAuthorityLocked) cannot drift on
	// which fields a stamp writes or how the slices are detached.
	fields := captureAuthorityFromProvider(snap, provider)
	fields.applyTo(snap)
	if allowRouteDump {
		stampPMechInventoryWithPrefetch(snap, prefetch)
	} else if len(snap.IpsecTunnelRows) == 0 || prefetch.matches(snap) {
		stampPMechInventoryWithPrefetch(snap, prefetch)
	} else {
		stampPMechInventoryWithoutRouteDump(snap, fmt.Errorf("P-MECH route prefetch did not match locked snapshot"))
	}
}

// refreshCaptureAuthorityLocked refreshes capture epochs and tunnel identities
// on a retained snapshot without issuing netlink requests under m.mu. Route
// inventory is reused only when its config, tunnel identities, and FIB
// generation still match; otherwise this refresh withholds P-MECH authority
// until an unlocked full build or FIB prefetch can replace it.
func (m *Manager) refreshCaptureAuthorityLocked(snap *ConfigSnapshot) {
	if m == nil || snap == nil || m.captureEpochProvider == nil {
		return
	}
	// #16153 (P4): same shared stamp as the builder path — see
	// stampCaptureAuthorityWithRoutesMode.
	captureAuthorityFromProvider(snap, m.captureEpochProvider).applyTo(snap)
	refreshPMechInventoryLocked(snap)
}

// buildSnapshotWithEpochProvider is the additive epoch-aware entry point.
// Existing callers keep the zero/nil authority fields; the daemon can supply
// a supervisor-backed provider when the pipeline is active.
func buildSnapshotWithEpochProvider(cfg *config.Config, ucfg config.UserspaceConfig, generation uint64, fibGeneration uint32, provider CaptureEpochProvider) (*ConfigSnapshot, error) {
	snap, err := buildSnapshot(cfg, ucfg, generation, fibGeneration)
	if err != nil {
		return snap, err
	}
	stampCaptureAuthority(snap, provider)
	return snap, nil
}

func buildSnapshotWithSchedulerState(cfg *config.Config, ucfg config.UserspaceConfig, generation uint64, fibGeneration uint32, activeState map[string]bool, routeOverlay []config.RouteOverlayEntry, feedOverlay map[string][]string) (*ConfigSnapshot, error) {
	return buildSnapshotWithSchedulerStateAndRGPrimary(cfg, ucfg, generation, fibGeneration, activeState, routeOverlay, feedOverlay, nil, false, nil)
}

func buildSnapshotWithSchedulerStateAndRGPrimary(cfg *config.Config, ucfg config.UserspaceConfig, generation uint64, fibGeneration uint32, activeState map[string]bool, routeOverlay []config.RouteOverlayEntry, feedOverlay map[string][]string, natCounterIDs map[string]uint32, failClosed bool, provider RGPrimaryProvider) (*ConfigSnapshot, error) {
	return buildSnapshotWithSchedulerStateAndNATCountersAndFailClosedProvider(cfg, ucfg, generation, fibGeneration, activeState, routeOverlay, feedOverlay, natCounterIDs, failClosed, provider)
}

func buildSnapshotWithSchedulerStateAndNATCounters(cfg *config.Config, ucfg config.UserspaceConfig, generation uint64, fibGeneration uint32, activeState map[string]bool, routeOverlay []config.RouteOverlayEntry, feedOverlay map[string][]string, natCounterIDs map[string]uint32) (*ConfigSnapshot, error) {
	return buildSnapshotWithSchedulerStateAndNATCountersAndFailClosedProvider(cfg, ucfg, generation, fibGeneration, activeState, routeOverlay, feedOverlay, natCounterIDs, false, nil)
}

// buildSnapshotWithSchedulerStateAndNATCountersAndFailClosed carries the
// scheduler's action-aware stale-republish disposition through full lowering.
func buildSnapshotWithSchedulerStateAndNATCountersAndFailClosed(cfg *config.Config, ucfg config.UserspaceConfig, generation uint64, fibGeneration uint32, activeState map[string]bool, routeOverlay []config.RouteOverlayEntry, feedOverlay map[string][]string, natCounterIDs map[string]uint32, failClosed bool) (*ConfigSnapshot, error) {
	return buildSnapshotWithSchedulerStateAndNATCountersAndFailClosedProvider(cfg, ucfg, generation, fibGeneration, activeState, routeOverlay, feedOverlay, natCounterIDs, failClosed, nil)
}

func buildSnapshotWithSchedulerStateAndNATCountersAndFailClosedProvider(cfg *config.Config, ucfg config.UserspaceConfig, generation uint64, fibGeneration uint32, activeState map[string]bool, routeOverlay []config.RouteOverlayEntry, feedOverlay map[string][]string, natCounterIDs map[string]uint32, failClosed bool, provider RGPrimaryProvider) (*ConfigSnapshot, error) {
	if cfg == nil {
		return &ConfigSnapshot{
			Version:                 ProtocolVersion,
			Generation:              generation,
			FIBGeneration:           0,
			GeneratedAt:             time.Now().UTC(),
			Capabilities:            deriveUserspaceCapabilities(nil),
			MapPins:                 userspaceMapPins(),
			Userspace:               ucfg,
			schedulerActiveState:    copyPolicySchedulerActiveState(activeState),
			schedulerActiveStateSet: true,
			schedulerFailClosed:     failClosed,
			builtRouteOverlay:       cloneRouteOverlay(routeOverlay),
		}, nil
	}
	// ONE kernel xfrm sample for the whole snapshot (#6691 round 10). The
	// interface rows and the fabric parents are both judged against it, and a
	// second dump could disagree with the first about the same device — which
	// would put a netdev's owners on opposite sides of the unanimity rule for
	// no reason but sampling.
	liveXfrm, xfrmDumpFailed := sampleLiveXfrmNetdevs()
	interfaces := buildInterfaceSnapshotsFrom(cfg, liveXfrm)
	// #2514 / #1606: build the address-book IDs and rows once, then share the
	// IDs with policy lowering. A collision remains a build error so the apply
	// path retains the prior dataplane state (fail-closed).
	addressBooks, nameToID, err := buildAddressBookTableWithFeeds(cfg, feedOverlay)
	if err != nil {
		return nil, err
	}
	policies, err := buildPolicySnapshotsWithAddressBookAndFailClosed(cfg, activeState, feedOverlay, nameToID, failClosed)
	if err != nil {
		return nil, err
	}
	// Build the zone rows once; quarantine and policy refusal checks share this view.
	zones := buildZoneSnapshots(cfg)
	caps := deriveUserspaceCapabilities(cfg)
	// #3438: a BuildCatalog fault (overflow / malformed application-set) fails
	// the snapshot closed rather than shipping an empty catalog that would
	// silently degrade all session naming to UNKNOWN.
	appCatalog, err := buildAppCatalogSnapshot(cfg)
	if err != nil {
		return nil, err
	}
	// #3772 (M9): a kernel ip-rule enumeration failure fails the snapshot
	// closed so the apply path retains the prior dataplane state rather
	// than shipping a snapshot missing every route-leak route.
	routes, learnedRoutesCapped, err := buildRouteSnapshotsWithRGPrimary(cfg, interfaces, routeOverlay, provider)
	if err != nil {
		return nil, err
	}
	interfaces = markConnectedRGPeerOwned(cfg, interfaces, provider)
	bridgeDomains := buildBridgeDomainSnapshots(cfg, interfaces)
	l2Filters := buildL2FilterSnapshots(cfg)
	mirrorConfigs, mirrorExclusions := buildMirrorConfigSnapshots(cfg, interfaces)
	synCookieKey, synCookieKeyRing := buildSYNCookieKeys(cfg, synCookieNow())
	bindlessSelectorRows := buildBindlessSelectorRows(cfg)
	_, forwardingTables := forwardingInstanceRouteTables(cfg)
	routeTableIdentities, err := routeTableIdentitySnapshots(cfg)
	if err != nil {
		return nil, err
	}
	snap := &ConfigSnapshot{
		Version:                      ProtocolVersion,
		Generation:                   generation,
		FIBGeneration:                fibGeneration,
		GeneratedAt:                  time.Now().UTC(),
		BindlessSelectorFenceEnabled: len(bindlessSelectorRows) > 0,
		BindlessSelectorRows:         bindlessSelectorRows,
		Capabilities:                 caps,
		MapPins:                      userspaceMapPins(),
		Userspace:                    ucfg,
		schedulerActiveState:         copyPolicySchedulerActiveState(activeState),
		schedulerActiveStateSet:      true,
		schedulerFailClosed:          failClosed,
		// #6311: the chassis-cluster node id becomes the high bit of every
		// worker's session-id namespace on the helper. Read from the compiled
		// config's cluster stanza; absent/standalone leaves it 0, which is the
		// pre-#6311 layout bit for bit.
		NodeID:               clusterNodeID(cfg),
		Zones:                zones,
		Interfaces:           interfaces,
		Fabrics:              buildFabricSnapshotsFrom(cfg, liveXfrm),
		wgFanUpBaseRows:      wgFanUpBaseRows(cfg),
		TunnelEndpoints:      buildTunnelEndpointSnapshots(cfg, interfaces),
		Neighbors:            buildNeighborSnapshotsWithInterfaces(cfg, interfaces),
		ForwardingTables:     forwardingTables,
		RouteTableIdentities: routeTableIdentities,
		Routes:               routes,
		// #9054: the helper needs to know the FIB it just received is
		// DELIBERATELY incomplete. See ConfigSnapshot.LearnedRouteImportCapped.
		LearnedRouteImportCapped: learnedRoutesCapped,
		Flow:                     buildFlowSnapshot(cfg),
		DefaultPolicy:            policyActionString(cfg.Security.DefaultPolicy),
		// #3534: thread the implicit-default-policy RT_FLOW log selection to the
		// dataplane so a default-PERMIT session emits session-init/close records.
		DefaultLogSessionInit:  cfg.Security.DefaultPolicyLogSessionInit,
		DefaultLogSessionClose: cfg.Security.DefaultPolicyLogSessionClose,
		// #16841: `system internet-options no-ipv6-reject-zero-hop-limit`
		// admits hop-limit-0 IPv6 to local addresses (default: drop).
		NoIPv6RejectZeroHopLimit: cfg.System.InternetOptions != nil && cfg.System.InternetOptions.NoIPv6RejectZeroHopLimit,
		PCPListenPort:            configPCPListenPort(cfg),
		Policies:                 policies,
		PolicyRematchExtensive:   cfg.Security.PolicyRematchExtensive,
		// #3303: thread feedOverlay into the NAT builders so a NAT rule scoped
		// to a feed-backed `match {source,destination}-address-name` resolves the
		// live feed prefixes, exactly as the policy/address-book path does. Static
		// NAT has no address-name match, so it needs no overlay.
		SourceNAT:             buildSourceNATSnapshotsWithFeeds(cfg, natCounterIDs, feedOverlay),
		StaticNAT:             buildStaticNATSnapshots(cfg, natCounterIDs),
		DestinationNAT:        buildDestinationNATSnapshotsWithFeeds(cfg, natCounterIDs, feedOverlay),
		NAT64:                 buildNAT64SnapshotsWithFeeds(cfg, feedOverlay),
		Nptv6:                 buildNptv6Snapshots(cfg),
		Screens:               buildScreenSnapshots(cfg),
		ScreenMissingProfiles: buildScreenMissingProfileRefs(cfg),
		ScreenInertProfiles:   buildScreenInertProfileRefs(cfg),
		SYNCookieMasterKey:    synCookieKey,
		SYNCookieKeyRing:      synCookieKeyRing,
		Filters:               buildFirewallFilterSnapshots(cfg),
		Policers:              buildPolicerSnapshots(cfg),
		ThreeColorPolicers:    buildThreeColorPolicerSnapshots(cfg),
		ClassOfService:        buildClassOfServiceSnapshot(cfg),
		MPLS:                  buildMplsSnapshot(cfg),
		FlowExport:            buildFlowExportSnapshot(cfg),
		MirrorConfigs:         mirrorConfigs,
		BridgeDomains:         bridgeDomains,
		L2Filters:             l2Filters,
		MirrorExclusions:      mirrorExclusions,
		AddressBooks:          addressBooks,
		AppCatalog:            appCatalog,
		Config:                cfg,
		Summary: SnapshotSummary{
			HostName:      cfg.System.HostName,
			DataplaneType: cfg.System.DataplaneType,
			// #16056: InterfaceCount/ZoneCount count the BUILT sections
			// the helper installs (interfaces is every published row,
			// including unit and bind-only tunnel rows; zones is the
			// pre-quarantine build, reconciled to post-quarantine below
			// whenever a collision drops a zone). The helper refuses a
			// summary/section mismatch, so the counts must describe the
			// sections, not the authored config maps.
			InterfaceCount: len(interfaces),
			ZoneCount:      len(zones),
			// #3625: PolicyCount is the total number of policy RULES the
			// dataplane will enforce — one per built PolicyRuleSnapshot,
			// spanning every zone-pair set's rules plus global policies.
			// It was len(cfg.Security.Policies), the number of zone-pair
			// policy SETS, so a global-only config reported 0 and a set
			// holding N rules reported 1. Deriving it from the built
			// `policies` slice also keeps the summary count equal to the
			// object count the Rust plane decodes (snapshot-integrity).
			PolicyCount:    len(policies),
			SchedulerCount: len(cfg.Schedulers),
			HAEnabled:      cfg.Chassis.Cluster != nil,
		},
	}
	// #3719: enforce the StableZoneID zone-isolation invariant BEFORE the
	// snapshot is published. On the lenient / HA-sync / pre-#3075-persisted
	// path two zone names can fold to the same numeric id; publishing both
	// merges two security zones in the dataplane. quarantineCollidingZones
	// drops the later-sorting colliding zone (and unzones its interfaces / drops
	// its policies so no dangling reference bricks the helper preflight),
	// leaving the rest of the config intact (#1960 no-brick). The stashed
	// collisions ride up to ApplyConfig, which fires the operator alarm and
	// stamps the status/metric.
	// #9587: the SELECTED steered WireGuard listen-port set, derived from the
	// configuration — never from snap.TunnelEndpoints, which drop a tunnel whose
	// netdev is absent. See ConfigSnapshot.WgSteeredListenPorts.
	_, snap.WgSteeredListenPorts, _ = config.SplitSteeredPorts(config.SteeredWireGuardListenPorts(cfg))
	snap.DPIConfig = buildDPIConfigSnapshot(cfg)
	snap.xfrmDumpFailed = xfrmDumpFailed
	snap.builtRouteOverlay = cloneRouteOverlay(routeOverlay)
	snap.zoneIDCollisions = quarantineCollidingZones(snap)
	// Removed-zone derivation is valid only for a populated, collision-free
	// producer snapshot. A quarantined collision intentionally leaves the
	// published set reduced, so Rust must not mistake that reduction for a
	// committed zone removal.
	snap.ZoneSetValidated = len(snap.Zones) > 0 && len(snap.zoneIDCollisions) == 0
	// Compute policy refusal reasons and per-rule quarantine diagnostics from
	// the exact post-quarantine policy/zone sets published to the helper, not
	// intermediates that may contain removed rules or resolvable zones omitted.
	snap.Capabilities.PolicyContentRejected = append(snap.Capabilities.PolicyContentRejected,
		collectPolicyContentDiagnostics(snap.Policies)...)
	snap.Capabilities.PolicyContentRejected = append(snap.Capabilities.PolicyContentRejected,
		collectPolicyZoneRejections(snap.Policies, snap.Zones)...)
	snap.Capabilities.PolicyContentRejected = append(snap.Capabilities.PolicyContentRejected,
		collectPolicyIdentityRejections(snap.Policies)...)
	snap.Capabilities.PolicyContentRejected = append(snap.Capabilities.PolicyContentRejected,
		collectAddressBookFamilyRejections(addressBooks)...)
	snap.Capabilities.PolicyContentRejected = append(snap.Capabilities.PolicyContentRejected,
		collectAddressBookCIDRMaskRejections(addressBooks)...)
	snap.Capabilities.PolicyContentRejected = append(snap.Capabilities.PolicyContentRejected,
		collectPolicyCIDRMaskRejections(snap.Policies)...)
	snap.Capabilities.PolicyContentRejected = append(snap.Capabilities.PolicyContentRejected,
		collectStaticRouteCIDRMaskRejections(cfg)...)
	snap.Capabilities.PolicyContentRejected = append(snap.Capabilities.PolicyContentRejected,
		collectBindlessSelectorCIDRMaskRejections(cfg)...)
	// #16056: reconcile every summary count to the post-quarantine
	// sections actually published, unconditionally — not only when a
	// collision dropped a zone. The helper refuses a summary/section
	// mismatch, so a count left at its pre-quarantine value would refuse
	// a legitimate quarantined snapshot. Interface rows are not mutated
	// by quarantine (only unzoned in place), so len(interfaces) already
	// equals len(snap.Interfaces); re-deriving it here keeps the summary
	// welded to the published sections at the single post-quarantine
	// point.
	snap.Summary.InterfaceCount = len(snap.Interfaces)
	snap.Summary.ZoneCount = len(snap.Zones)
	snap.Summary.PolicyCount = len(snap.Policies)
	// HARDENING (#15742/#15937): a full snapshot whose published policies
	// disagree with the effective POST-QUARANTINE policy set is the
	// 670274c712 defect shape — rules vanish between lowering and the
	// literal, and the helper would install an empty/short policy set
	// while the commit reports success. Refuse the build (compile ERROR
	// keeps the prior snapshot enforced, fail closed). The check runs
	// AFTER quarantineCollidingZones and its Summary resync, and the
	// ground truth (expectedPolicyCount) applies the same scrub, so a
	// build whose rules were ALL legitimately quarantined expects zero
	// and passes (0 == 0 == 0); a raw authored-rule count here would
	// false-fire on exactly that supported no-brick posture.
	if err := validateSnapshotPolicyInvariant(snap, cfg); err != nil {
		return nil, err
	}
	// #15937: this struct is a full build — the send-site stamp arm
	// exempts it (builder invariant above is its ground-truth check).
	snap.fullBuild = true
	// #7717: report (do NOT foreclose) a NAT pool overlapping an interface-mode
	// SNAT egress address that is only knowable at snapshot build — a DHCP or
	// netlink-learned address the commit-time gate cannot see. Quarantining the
	// pool here is what §5.7 specifies, and it ships with the drain, in one
	// change, because the merged config gate says marking a pool unusable with
	// nothing draining strands live sessions.
	reportInterfaceSNATPoolOverlaps(snap)

	return snap, nil
}
func buildBindlessSelectorRows(cfg *config.Config) []IpsecBindlessSelectorSnapshot {
	var rows []IpsecBindlessSelectorSnapshot
	forEachBindlessSelectorRow(cfg, func(vpn string) {
		slog.Warn("bindless VPN skipped by swanctl render gets no fence rows; its selectors are unfenced until the render failure is fixed",
			"vpn", vpn)
	}, func(_ string, row IpsecBindlessSelectorSnapshot) {
		rows = append(rows, row)
	})
	return rows
}

// forEachBindlessSelectorRow visits, in VPN-name order, each bind-less selector
// fence row the snapshot publishes, with the VPN that owns it. skipped (may be
// nil) is told about a bind-less VPN the swanctl render skips. The #12507
// refusal collector walks the same rows without logging.
func forEachBindlessSelectorRow(cfg *config.Config, skipped func(vpn string),
	visit func(vpn string, row IpsecBindlessSelectorSnapshot)) {
	if cfg == nil || len(cfg.Security.IPsec.VPNs) == 0 {
		return
	}
	// #11083: fence only VPNs the swanctl render would load. A skipped
	// (unrenderable gateway / unresolved IKE / malformed selectors) VPN
	// gets no rows — fencing it would drop its selectors' cleartext for
	// SAs that will never establish. Nil set (render error) keeps the
	// previous fail-closed behavior: emit for shape-valid VPNs.
	rendered := ipsec.RenderedVPNSet(cfg)
	names := make([]string, 0, len(cfg.Security.IPsec.VPNs))
	for name := range cfg.Security.IPsec.VPNs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		vpn := cfg.Security.IPsec.VPNs[name]
		if vpn == nil || vpn.BindInterface != "" {
			continue
		}
		if rendered != nil {
			if !rendered[name] {
				if skipped != nil {
					skipped(name)
				}
				continue
			}
		}
		for _, selector := range ipsec.EffectiveTrafficSelectors(name, vpn) {
			if !config.IsTrafficSelectorShape(selector.LocalTS) ||
				!config.IsTrafficSelectorShape(selector.RemoteTS) {
				continue
			}
			visit(name, IpsecBindlessSelectorSnapshot{
				LocalTS:  selector.LocalTS,
				RemoteTS: selector.RemoteTS,
			})
		}
	}
}

// snapshotContentHash computes a SHA-256 hash over the stable content of a
// snapshot, excluding volatile snapshot and P-MECH inventory generation fields
// (Generation, FIBGeneration, GeneratedAt) that change on every build even when
// the forwarding-relevant content is identical. Used to skip redundant control-socket publishes, and since #9520
// as ConfigSnapshot.ContentDigest, the content identity the helper compares
// when an apply_snapshot reuses its installed generation. Config is excluded
// because the helper never reads it; a helper change that starts reading it
// must bring it back into this hash.
// snapshotContentHashCalls counts snapshotContentHash invocations so tests
// can pin the per-publish hash budget (#15955). It is not a metrics export:
// the dedup is enforced by the publish-path call sites, and this counter is
// the regression seam that fails if a third hash creeps back in.
var snapshotContentHashCalls atomic.Uint64

func snapshotContentHash(snap *ConfigSnapshot) ([32]byte, bool) {
	snapshotContentHashCalls.Add(1)
	// Create a shallow copy with volatile fields zeroed, then JSON-encode.
	// This is cheaper than a custom hasher and reuses the existing JSON tags.
	tmp := *snap
	tmp.Generation = 0
	tmp.FIBGeneration = 0
	tmp.GeneratedAt = time.Time{}
	// #9520: the digest is stamped onto the snapshot it describes, so it must
	// not be an input to itself.
	tmp.ContentDigest = ""
	tmp.Config = nil // exclude raw config from content hash to avoid churn from non-forwarding metadata
	// #9173: on a keyed cluster the SYN-cookie keys derive from the cluster
	// authentication-key (elsewhere from synCookieProcessSecret), and this digest
	// reaches state.json and conflict logs. Hashed raw it would be an offline
	// oracle for a weak PSK: rebuild the rest of the snapshot, then test guesses.
	// Each key enters only as an HMAC under a per-daemon-start random salt, so the
	// digest still moves exactly when a key changes and cannot be recomputed
	// without that salt.
	tmp.SYNCookieMasterKey = synCookieDigestFingerprint(snap.SYNCookieMasterKey)
	tmp.SYNCookieKeyRing = synCookieRingDigestFingerprint(snap.SYNCookieKeyRing)
	// #1197 (Copilot review): hash only PUBLISHABLE neighbors so
	// the dedup compares against what userspace-dp actually sees.
	// Filtered-out rows (state="none", malformed MAC) never reach
	// the dataplane, so churn in them must not shift the hash.
	tmp.Neighbors = filterPublishableNeighbors(snap.Neighbors)
	// P-MECH inventory generations identify the snapshot that carries the
	// inventory, not its forwarding content. Leaving them in the digest defeats
	// dedup on every FIB/config generation change, even when the inventory rows
	// are identical. Preserve all semantic inventory fields in the digest.
	if inventory := snap.PMechInventory; inventory != nil {
		normalized := *inventory
		normalized.Generation = 0
		normalized.FIBGeneration = 0
		normalized.TunnelRows = append([]IpsecPMechTunnelRowSnapshot(nil), inventory.TunnelRows...)
		for i := range normalized.TunnelRows {
			normalized.TunnelRows[i].InventoryGeneration = 0
			normalized.TunnelRows[i].FIBGeneration = 0
		}
		tmp.PMechInventory = &normalized
	}
	data, err := json.Marshal(&tmp)
	if err != nil {
		slog.Warn("snapshotContentHash: marshal failed, skipping dedup", "err", err)
		return [32]byte{}, false
	}
	return sha256.Sum256(data), true
}

// snapshotHasClearMarker reports whether any single-use authorized-clear
// wire marker is currently set on snap (#15937/#19349). Because these
// markers are helper-visible content (not hash-zeroed) and are spent by the
// send site after stamping, postPublishHash must recompute over the spent
// struct whenever any of them was in force before the send.
func snapshotHasClearMarker(snap *ConfigSnapshot) bool {
	return snap != nil && (snap.ClearPolicies || snap.ClearZones || snap.ClearInterfaces)
}

// snapshotContentHashWithClears hashes snap exactly as snapshotContentHash
// does, except the caller supplies the ClearPolicies / ClearZones /
// ClearInterfaces values the hash must describe (#15955/#19349).
func snapshotContentHashWithClears(snap *ConfigSnapshot, clearPolicies, clearZones, clearInterfaces bool) ([32]byte, bool) {
	tmp := *snap
	tmp.ClearPolicies = clearPolicies
	tmp.ClearZones = clearZones
	tmp.ClearInterfaces = clearInterfaces
	return snapshotContentHash(&tmp)
}

// snapshotContentHashWithClear hashes snap exactly as snapshotContentHash
// does, except the caller supplies the ClearPolicies value the hash must
// describe (#15955). ClearPolicies is deliberately NOT zeroed by
// snapshotContentHash (it is helper-visible content: it authorizes the
// helper to empty its installed policy set), so the digest stamped before
// the send — when the marker is still set — differs from a post-send hash
// computed after requestApplySnapshotPreparedLocked spent the marker. A
// publisher that computed its dedup hash before the send MUST therefore
// thread the pre-send marker value into its post-publish bookkeeping
// through this variant, or it would record the spent-marker hash and the
// next dedup compare would miss the content the helper actually holds.
func snapshotContentHashWithClear(snap *ConfigSnapshot, clear bool) ([32]byte, bool) {
	return snapshotContentHashWithClears(snap, clear, snap.ClearZones, snap.ClearInterfaces)
}

// postPublishHash returns the hash to record as lastSnapshotHash after a
// successful prehashed publish (#15955/#19349). publishSnap has been through
// the send, so its clear markers are the SPENT values (false). When no clear
// marker was in force before the send (the common case) nothing the hash
// covers changed across the send — ContentDigest and Generation are
// zeroed inside snapshotContentHash — so the pre-send publishHash IS the
// post-publish hash and no recompute is needed. When any clear marker WAS in
// force, the stamped digest described marker-in-force content while the
// recorded hash must describe the spent struct (exactly what the
// pre-#15955 post-send snapshotContentHash computed), so recompute once
// with all clear markers cleared. That recompute happens only on the
// authorized-clear path.
func postPublishHash(publishSnap *ConfigSnapshot, publishHash [32]byte, publishHashOK bool, preSendClear bool) ([32]byte, bool) {
	if !preSendClear {
		return publishHash, publishHashOK
	}
	return snapshotContentHashWithClears(publishSnap, false, false, false)
}

func userspaceMapPins() UserspaceMapPins {
	return UserspaceMapPins{
		Ctrl:        dataplane.UserspaceCtrlPinPath(),
		CtrlGen:     dataplane.UserspaceCtrlGenPinPath(),
		Bindings:    dataplane.UserspaceBindingsPinPath(),
		Heartbeat:   dataplane.UserspaceHeartbeatPinPath(),
		XSK:         dataplane.UserspaceXSKMapPinPath(),
		LocalV4:     dataplane.UserspaceLocalV4PinPath(),
		LocalV6:     dataplane.UserspaceLocalV6PinPath(),
		Sessions:    dataplane.UserspaceSessionsPinPath(),
		ConntrackV4: dataplane.ConntrackV4PinPath(),
		ConntrackV6: dataplane.ConntrackV6PinPath(),
		Trace:       dataplane.UserspaceTracePinPath(),
	}
}

// clusterNodeID reports the chassis-cluster node id from the compiled config,
// or 0 when the node is standalone or has no cluster stanza (#6311).
//
// The id is bounded to 0..1 upstream — parseNodeIDFileContent rejects anything
// else when reading /etc/xpf/node-id, the config compiler validates the `chassis
// cluster node` leaf, and cluster.IsSupportedClusterNodeID pins the two-node
// topology. Narrowing here is defence in depth for the wire field, not a policy
// decision: the helper uses the value as a single discriminator BIT, so folding
// an impossible third node onto 0 is what it would do anyway.
func clusterNodeID(cfg *config.Config) uint8 {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return 0
	}
	if cfg.Chassis.Cluster.NodeID <= 0 {
		return 0
	}
	return 1
}

// configPCPListenPort returns the configured `security nat pcp listen-port`
// when PCP is enabled and not disabled, or 0 for default UDP/5351 (#20011).
func configPCPListenPort(cfg *config.Config) uint16 {
	if cfg == nil || cfg.Security.NAT.PCP == nil || !cfg.Security.NAT.PCP.Enabled || cfg.Security.NAT.PCP.Disable {
		return 0
	}
	if cfg.Security.NAT.PCP.ListenPort <= 0 || cfg.Security.NAT.PCP.ListenPort > 65535 {
		return 0
	}
	return uint16(cfg.Security.NAT.PCP.ListenPort)
}
