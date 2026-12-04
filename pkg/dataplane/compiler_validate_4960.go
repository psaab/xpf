package dataplane

// #4960 / #17301: single-pass validate-before-mutate table compilation.
//
// CompileConfig runs at APPLY time, after the commit has already succeeded --
// `pkg/configstore` has zero imports of `pkg/dataplane`, so `commit check`
// validates only the pure `pkg/config.CompileConfig` and never reaches this
// one (the two share a name, which is much of why this reads as safer than it
// is). Phase 2 `compileZones` then performs the FIRST and ONLY destructive host
// netlink mutation in the whole function -- `ensureVLANSubInterface` creates and
// links up VLAN devices, `reconcileInterfaceAddresses` deletes and adds
// addresses -- and every later phase has no undo path. An input that passes
// config-compile and trips a later phase would therefore leave VLANs created
// and addresses reconciled on the live host while the control plane reports
// failure and the dataplane stays on the old snapshot.
//
// #17301 collapses the former two-pass `#4960` pre-pass into a SINGLE PASS:
// CompileConfig runs Phases 1/1.5 and the 11 host-pure table phases ONCE,
// against the real `*CompileResult` and `discardingDataPlane{}` (no-op legacy
// eBPF map setters), BEFORE Phase 2 (`compileZones`) touches the host. That
// same `*CompileResult` is passed directly to `beforeMutation`, its pre-Phase-2
// interface/link caches are cleared via `resetLinkCaches()`, and only the
// Phase-2-dependent phases (`compileZones`, `compileFirewallFilters`,
// `compileFlowConfig` with real lo0 filter IDs, `compilePortMirroring`,
// `natStaging.commit()`, and the FIB generation bump) run after `beforeMutation`.
//
// Persistent-NAT pool registrations are staged against `dp.GetPersistentNAT()`
// during the single pre-Phase-2 pass (`natStaging`) and committed atomically
// ONLY after every post-Phase-2 compile phase succeeds (#14679, #17301).
//
// Why `compileFirewallFilters` and `compilePortMirroring` stay after Phase 2:
// both resolve VLAN sub-interface names that exist only because Phase 2 created
// them, and a lookup miss there is a soft skip (`slog.Warn(...); continue`) --
// running them ahead of `compileZones` would leave firewall filters and mirror
// bindings unassigned on a newly created VLAN. `compileFlowConfig` stays right
// after `compileFirewallFilters` so it reads and logs the real lo0 filter IDs
// once rather than logging the sentinel before filters run.
//
// Scope: this is NOT the apply-transaction redesign. Making the Go and Rust
// planes re-converge on a dataplane NACK is a separate half of #4960. Three
// fallible steps still run AFTER `compileZones` has mutated the host and BEFORE
// the new snapshot is published:
//
//   - `preflightCheckIfindexCaps` (loader.go, #5836): consumes
//     `result.pendingXDP`, which only `compileZones` populates.
//   - `attachUserspaceShimXDP` (loader.go): ordinary XDP attach failure on a
//     driver that rejects attach.
//   - `buildSnapshotWithSchedulerStateAndNATCounters`
//     (userspace/manager_compile.go) on post-Phase-2 live-host state.
//
// For NPTv6 (#6894 r9 F1 / #7077 / #7078): `compileNPTv6` rejects the exact
// per-rule prefix faults and cross-rule overlaps that the Rust helper's
// `Nptv6State::try_from_snapshots` refuses whole, while keeping warn-and-skip
// for rules the snapshot builder drops or the helper accepts (`/+48` mask).
// Because `pkg/dataplane` is not in `pkg/configstore`'s import closure
// (`go list -deps ./pkg/configstore` has 0 `pkg/dataplane` edges), a rejection
// here can never brick `Store.Load` or `Store.SyncApply`.

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
)

// discardingDataPlane satisfies DataPlane for the single pre-Phase-2 table
// compilation pass. It embeds the interface and overrides only the legacy eBPF
// map setters/deleters that the 11 host-pure table phases call.
//
// Leaving the embedded interface NIL is deliberate (#6894 r1 F5): any
// un-overridden method panics rather than silently touching a real dataplane.
// `TestPrePassShimCoversTheCalledSurface_4960` drives the 11 table phases over
// `idProbeConfig` so a newly added dp call surfaces as a test panic.
//
// Since #6420 / #7268, NAT record construction in `compiler_nat.go` is deleted
// and `TestNATCompilerCallsNoDataplaneNATWriter_6420` asserts those retired NAT
// writers stay uncalled.
type discardingDataPlane struct{ DataPlane }

func (discardingDataPlane) IsLoaded() bool                                                { return true }
func (discardingDataPlane) SetZonePairPolicy(fromZone, toZone uint32, ps PolicySet) error { return nil }
func (discardingDataPlane) SetPolicyRule(policySetID uint32, ruleIndex uint32, rule PolicyRule) error {
	return nil
}
func (discardingDataPlane) SetDefaultPolicy(action uint8) error                     { return nil }
func (discardingDataPlane) SetAddressBookEntry(cidr string, addressID uint32) error { return nil }
func (discardingDataPlane) SetAddressMembership(resolvedID, setID uint32) error     { return nil }
func (discardingDataPlane) ClearAddressBookV4() error                               { return nil }
func (discardingDataPlane) ClearAddressBookV6() error                               { return nil }
func (discardingDataPlane) ClearAddressMembership() error                           { return nil }
func (discardingDataPlane) SetApplication(protocol uint8, dstPort uint16, appID uint32, timeout uint32, algType uint8, srcPortLow, srcPortHigh uint16) error {
	return nil
}
func (discardingDataPlane) SetAppRange(index uint32, entry AppRangeEntry) error { return nil }

func (discardingDataPlane) SetScreenConfig(profileID uint32, cfg ScreenConfig) error { return nil }
func (discardingDataPlane) SetFlowTimeout(idx, seconds uint32) error                 { return nil }
func (discardingDataPlane) SetFlowConfig(FlowConfigValue) error                      { return nil }
func (discardingDataPlane) DeleteStaleZonePairPolicies(written map[ZonePairKey]bool) {}
func (discardingDataPlane) DeleteStaleApplications(written map[AppKey]bool)          {}

func (discardingDataPlane) DeleteStaleStaticNAT(writtenV4 map[StaticNATKeyV4]bool, writtenV6 map[StaticNATKeyV6]bool) {
}
func (discardingDataPlane) ZeroStaleScreenConfigs(maxID uint32) {}
func (discardingDataPlane) GetPersistentNAT() *PersistentNATTable {
	var z *PersistentNATTable
	return z
}

// compileTablePhasesBeforeMutation runs Phases 1 / 1.5 and the 11 host-pure
// table phases ONCE into result before Phase 2 (`compileZones`) touches the
// host (#4960, #17301), then finalizes authoritative per-rule NAT counter IDs
// (#5099). Production (`CompileConfig`) passes `discardingDataPlane{}` for dp,
// the real `result` that will also be handed to `beforeMutation` and returned,
// and a `natStaging` bound to the caller's live persistent-NAT table (committed
// only after all post-Phase-2 phases succeed).
//
// Excluded from this pre-Phase-2 block: `compileFirewallFilters` (except its
// cfg-pure prefix `validateFilterProtocols`, which runs as row 11 here),
// `compileFlowConfig` (runs once right after `compileFirewallFilters` so lo0
// filter IDs are populated), `compilePortMirroring` (resolves Phase-2 VLAN
// names), and the post-recompile FIB generation bump.
func compileTablePhasesBeforeMutation(dp DataPlane, cfg *config.Config, result *CompileResult, natStaging *natPersistentStaging) error {
	if cfg == nil {
		return nil
	}

	// Phases 1 / 1.5 are pure and produce the IDs the later phases read.
	assignZoneIDs(result, cfg)
	assignScreenIDs(result, cfg)

	for _, phase := range validationPhases(dp, cfg, result, natStaging) {
		if err := phase.run(); err != nil {
			return fmt.Errorf("validate %s: %w", phase.name, err)
		}
	}

	// SNAT, DNAT, and static NAT have now recorded every per-rule counter key.
	// Re-derive the authoritative counter IDs in a stable sorted order so a
	// distinct-key hash collision resolves identically regardless of rule
	// compile order (#5099).
	finalizeNATCounterIDs(result)
	return nil
}

// validationPhase is one entry in the single-pass pre-Phase-2 table.
// `TestValidationPhaseTableMatchesDocumentedCoverage_4960` pins index -> name
// and `TestEachValidationPhaseRowRunsItsOwnCompiler_4960` pins name -> body.
type validationPhase struct {
	name string
	run  func() error
}

// validationPhases lists the 11 host-pure table phases executed once before
// Phase 2 (`compileZones`). This table IS the single production execution order
// for these phases inside CompileConfig (#17301); no phase in this table is run
// a second time after Phase 2.
//
// #17316: dangling zone -> screen-profile references are intentionally NOT a
// row here. Strict commits reject them in pkg/config; on the tolerant/lenient
// apply path, buildZoneConfig and mapZoneInterface resolve missing profiles to
// 0 (infallible, preserving #4960) and the userspace snapshot builder
// (userspace/screens.go) is the single owner that records ScreenMissingProfiles
// for the #7168 conservative default.
func validationPhases(dp DataPlane, cfg *config.Config, result *CompileResult, natStaging *natPersistentStaging) []validationPhase {
	if natStaging == nil {
		natStaging = newNATPersistentStaging(dp)
	}
	return []validationPhase{
		{"address book", func() error { return compileAddressBook(dp, cfg, result) }},
		{"applications", func() error { return compileApplications(dp, cfg, result) }},
		{"policies", func() error { return compilePolicies(dp, cfg, result) }},
		{"nat", func() error { return compileNATWithStaging(dp, cfg, result, natStaging) }},
		{"static nat", func() error { return compileStaticNAT(dp, cfg, result) }},
		{"nat64", func() error { return compileNAT64WithStaging(dp, cfg, result, natStaging) }},
		{"nptv6", func() error { return compileNPTv6(dp, cfg) }},
		{"screen profiles", func() error { return compileScreenProfiles(dp, cfg, result) }},
		{"default policy", func() error { return compileDefaultPolicy(dp, cfg) }},
		{"flow timeouts", func() error { return compileFlowTimeouts(dp, cfg) }},
		// #6894 r1 F2: pure config-shape protocol check hoisted ahead of
		// Phase 2 so a bad filter protocol from a tolerant load fails before
		// compileZones mutates the host.
		{"firewall filter protocols", func() error { return validateFilterProtocols(cfg) }},
	}
}

// newValidationResult builds a zero-valued CompileResult with every map
// allocated.
func newValidationResult() *CompileResult {
	return &CompileResult{
		ZoneIDs:             make(map[string]uint32),
		screenIDs:           make(map[string]uint16),
		addrIDs:             make(map[string]uint32),
		AppIDs:              make(map[string]config.AssignedAppID),
		poolIDs:             make(map[string]uint8),
		implicitSets:        make(map[string]uint32),
		NATCounterIDs:       make(map[string]uint32),
		filterSpans:         make(map[string]FilterCounterSpan),
		lo0FilterV4:         0xFFFFFFFF, // sentinel: no lo0 filter
		lo0FilterV6:         0xFFFFFFFF,
		ifCache:             make(map[string]*net.Interface),
		linkCache:           make(map[string]netlink.Link),
		linkIdxMap:          make(map[int]netlink.Link),
		rxTagStripOffCache:  make(map[string]bool),
		ethtoolApplied:      make(map[string]bool),
		genericXDPIfindexes: make(map[int]bool),
	}
}
