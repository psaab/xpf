package config

// compileOpts carries per-call compilation policy plus the computed
// inputs compileTree derives before expansion (physicalInterfaces,
// zoneQuarantineNames, currentClusterPrimary16025,
// currentClusterAccepted16858, nodeID). It is threaded into
// compileExpanded so the strict commit path and the tolerant
// load/peer-sync path can share the identical compile + group-expansion
// pipeline while differing on narrow validator severities. Outputs are
// NOT carried here (#17157): every phase result returns as an ordinary
// return value (runPreWalkGates returns preWalkResult); compileOpts has
// no pointer-to-map out-parameters.
type compileOpts struct {
	// #8690 TEST SEAM. When true, the brace-elided normalizer
	// (compact_normalize_8662.go) is not run.
	//
	// It exists because the normalizer ERASES the evidence for its own safety
	// rule. A site may only be normalized once its elided spelling compiles to
	// the EMPTY stanza — a positive measurement that no reader consumes the
	// packed tail. Once the pass is in scope for that site, elided and braced
	// compile identically by construction, so the measurement can no longer be
	// taken through the compile path, and the safety claim degrades into "it
	// was true when someone checked".
	//
	// With this flag the claim is re-derived on every run by
	// TestCompactNormalizeScopePreservesCompiledResult8690, so a future widening that
	// admits a tail somebody reads is caught rather than reasoned about.
	// Production never sets it.
	skipCompactNormalize bool
	// packedTailGateEligible18771 is true only for the configstore promotion
	// compile and its peer views. Both constructors deliberately leave it zero.
	packedTailGateEligible18771 bool
	// skipPackedTailGate18771 suppresses gate re-entry on a B_i/R_i twin.
	skipPackedTailGate18771 bool
	// igpIdentityExcused16810 is set by compileTree after the
	// pre-expansion AST check finds distinct per-node IGP identities
	// (the ${node} groups idiom, #16810); runUniformGates then skips
	// the cluster IGP identity gate instead of re-deriving node views
	// from the already-expanded tree. Internal only.
	igpIdentityExcused16810 bool

	// tolerant (#17153) is the explicit tolerant-path mode bit: true
	// ONLY in the compileOpts built by lenientCompileOpts() (tolerant
	// load / peer-sync / peer-display), false on every strict commit /
	// commit-check path. Code that needs to know "is this the tolerant
	// path?" — as opposed to "is this one gate downgraded?" — reads
	// this field, never an unrelated gate's lenient*/sanitize* flag
	// (the tunnel-ID collision gate formerly borrowed
	// sanitizeFreeTextControlChars, and the Junos host-warning deferral
	// was a four-flag OR written twice). Per-gate severity downgrades
	// keep their own lenient* flags; this bit governs exactly:
	// validateTunnelEndpointIDCollisionAST (compiler.go),
	// deferJunosHostWarnings (the Junos host direct-delivery warning
	// deferral), and the tolerant-path suppression in
	// appendUserspaceRxMTUAdvisoryLocked and
	// appendUserspaceMgmtZoneAdvisoryLocked. The contested-trunk and
	// shared-device advisories keep their dedicated co-set suppressor
	// suppressContestedTrunkZoneAdvisory, which lenientCompileOpts()
	// sets together with this bit — they do not read tolerant. The
	// #16166 completeness test pins it true in lenientCompileOpts().
	tolerant bool

	// lenientUnknownTopLevelStanza lets tolerant compilation retain an operator-
	// visible warning while ignoring a root stanza the compiler does not model.
	lenientUnknownTopLevelStanza bool

	// #1830 (e): the former lenientEqualFlowWorkerCap flag (#1733) is
	// retired along with validateEqualFlowWorkerCapStrict — the
	// dataplane no longer caps equal-flow-enforcement at 32 workers, so
	// there is no severity to downgrade. The lenient compile entry
	// points remain for the flags below.

	// sanitizeFreeTextControlChars (#1798) downgrades the control-
	// character gate from a hard compile error to sanitize-in-place
	// plus a cfg.Warnings entry. The strict commit / commit-check path
	// rejects any value or annotation containing ASCII control
	// characters — the lexer maps "\n" inside a quoted string to a
	// real newline, which injects arbitrary directives into generated
	// networkd/FRR/strongSwan files. The tolerant load / peer-sync /
	// peer-display paths must instead scrub the value and keep going
	// so an already-persisted bad config cannot blackout-boot a node
	// or alarm-loop HA config sync. This check deliberately does NOT
	// live in SchemaValidate: the tolerant paths need the value scrubbed
	// in place, which the read-only schema walk cannot do (and since
	// #1319 PR 2 SchemaValidate violations are themselves downgraded to
	// warnings on the tolerant paths — see configstore.compileTreeLenient).
	// See freetext.go for the full three-layer design.
	sanitizeFreeTextControlChars bool

	// lenientVRRPTrackDuplicates (#1814) downgrades the duplicate
	// `track-interface` gate (more than one track-interface statement
	// inside a single vrrp-group) from a hard compile error to a
	// cfg.Warnings entry with deterministic first-wins pruning of the
	// extras. Set ONLY on the tolerant load / peer-sync paths
	// (CompileConfigLenient / CompileConfigForNodeLenient) so an
	// already-persisted or peer-synced config still boots; candidate
	// commit / commit-check stay strict and hard-reject new operator
	// edits. Like the other lenient gates, this check deliberately does
	// NOT live in SchemaValidate: pruning the duplicates is an AST-level
	// compile decision the read-only schema walk cannot make (and since
	// #1319 PR 2 SchemaValidate violations only warn on tolerant paths).
	lenientVRRPTrackDuplicates bool

	// lenientVRRPAuthentication (#4288) downgrades the VRRP authentication
	// reject (a vrrp-group carrying authentication-type / authentication-key)
	// from a hard compile error to a cfg.Warnings entry. The native dataplane
	// is RFC 5798 VRRPv3, which REMOVED authentication — the auth config is
	// parsed but never enforced, so silently accepting it lets an operator
	// believe adverts are authenticated when they are not (a rogue host can
	// hijack mastership). Strict (commit / commit-check): hard-reject so the
	// operator is not misled into a false-security posture. Set ONLY on the
	// tolerant load / peer-sync paths so an already-persisted or peer-synced
	// config an older binary silently accepted still boots (#1960).
	lenientVRRPAuthentication bool
	// lenientVRRPGroupChildren15046 (#15046) downgrades the unknown
	// vrrp-group child gate (validateVRRPGroupChildrenAST15046) from a
	// hard compile error to a cfg.Warnings entry on the tolerant load /
	// peer-sync paths, so a persisted or peer-synced config carrying an
	// undeclared child (or the Junos spellings an older binary dropped)
	// still boots (#1960). Commit / commit-check stay strict.
	lenientVRRPGroupChildren15046 bool
	// lenientJunos9Secret15051 downgrades the #15051 malformed Junos
	// `$9$` routing authentication-key rejection to a warning on
	// the tolerant load / peer-sync paths. A config an older binary
	// accepted (it installed the blob verbatim) must still BOOT
	// (#1960); the blob is kept undecoded and the render belts treat
	// it as an ordinary key. Commit / commit-check stay strict.
	lenientJunos9Secret15051 bool

	// lenientRenderUnsafeInterfaceNames (#9886) turns the render-unsafe
	// interface-name gate (validateRenderUnsafeInterfaceNamesAST) from a hard
	// compile error into DROP-plus-warning: a top-level `interfaces` or
	// `bridge-domains` member, a `chassis device-map interface` entry, or a
	// `fabric-options member-interfaces` reference whose post-sanitize name is
	// not render-safe is pruned from the AST with a loud cfg.Warnings entry
	// naming the name, the #1798 scrub, and the remedy. Set ONLY on the
	// tolerant load / peer-sync paths. Hard-erroring the whole compile here
	// would safe-state Load and alarm-loop SyncApply for one never-usable name
	// (store.go's stated loop); dropping matches the #5834 VRRP-auth shape for
	// a fail-closed security property on lenient.
	lenientRenderUnsafeInterfaceNames bool

	// lenientDeviceMap (#1956 V-1) downgrades the cross-entry device-map
	// validator (validateDeviceMapStrict) from a hard compile error to a
	// cfg.Warnings entry. Set ONLY on the tolerant load / peer-sync paths
	// (CompileConfigLenient / CompileConfigForNodeLenient): an active node's
	// strict commit validates only ITS OWN node section against its own
	// hardware (R-8 pre-flight does the live-hardware half), but it cannot
	// fail on the PEER node's section (different box, structural rules like
	// FPC/node alignment differ per node). The peer's SyncApply compiles
	// leniently, so a peer-section structural finding warns rather than
	// stalling the whole config sync. The narrow management-lockout class
	// that lenient must NOT swallow is handled by the daemon's passive-node
	// SyncApply admission gate (V-1), not by this compile flag.
	lenientDeviceMap bool

	// lenientTCPMSSRange (#1979 Layer B Tier 3) downgrades the tcp-mss
	// commit-time range gate (validateTCPMSSRanges) from a hard compile
	// error to a cfg.Warnings entry. Set ONLY on the tolerant load /
	// peer-sync paths (CompileConfigLenient / CompileConfigForNodeLenient):
	// a persisted or peer-synced config carrying an out-of-range MSS value
	// an OLDER binary accepted (before this gate existed) must still boot,
	// not blackout the upgraded node — the dataplane coerces it safely
	// (Layer A, flow.go coerceWireU16) and the operator's next strict commit
	// rejects it loudly. Same doctrine as lenientVRRPTrackDuplicates. Like
	// the other lenient gates this is an AST-level compile decision (the MSS
	// value can live in two positions) and deliberately does NOT live in
	// SchemaValidate (tcp-mss stays opaque there).
	lenientTCPMSSRange bool

	// lenientLogStreamPort (#3349) downgrades the security-log stream port
	// range gate (validateSecurityLogStreamPortsAST) from a hard compile
	// error to a cfg.Warnings entry. Set ONLY on the tolerant load /
	// peer-sync paths: a persisted or peer-synced config carrying a
	// non-numeric / out-of-range `stream port` (or nested `host { port }`)
	// that an older binary accepted — and that the compiler still maps to the
	// default 514 — must still boot, not blackout the upgraded node (#1960
	// fail-closed-on-load class). Like the tcp-mss gate this is an AST-level
	// compile decision (the port value can live in two positions) and so does
	// NOT live in SchemaValidate. Same doctrine as lenientTCPMSSRange.
	lenientLogStreamPort bool

	// lenientLogTLSProfile (#3350) downgrades the security-log stream
	// tls-profile gate (validateSecurityLogStreamTLSProfileAST) from a hard
	// compile error to a cfg.Warnings entry. Set ONLY on the tolerant load /
	// peer-sync paths: a persisted or peer-synced config naming a
	// `transport tls-profile` that an older binary accepted (and that the
	// runtime silently ignored, falling back to system CA roots) must still
	// boot, not blackout the upgraded node (#1960 / #3261 fail-closed-on-load
	// class). The profile was never applied either way, so a leniently-loaded
	// value is inert. Like the port gate this is an AST-level compile decision
	// (the token lives under the `transport` block) and so does NOT live in
	// SchemaValidate. Same doctrine as lenientLogStreamPort.
	lenientLogTLSProfile bool

	// lenientFlowTraceFile (#3420) downgrades the flow-trace file path-traversal
	// gate (validateFlowTraceFileAST) from a hard compile error to a
	// cfg.Warnings entry. Set ONLY on the tolerant load / peer-sync paths: a
	// persisted or peer-synced config carrying a non-basename
	// `security flow traceoptions file` value (an absolute path or a ".."
	// escape) that an older binary accepted must still boot — NewTraceWriter
	// independently refuses the unsafe path at runtime, so a leniently-loaded
	// value just disables tracing instead of writing outside /var/log (#1960
	// fail-closed-on-load class). Like the port/tls-profile gates the filename
	// is an AST value SchemaValidate treats as opaque, so the check does NOT
	// live there. Same doctrine as lenientLogStreamPort.
	lenientFlowTraceFile bool

	// lenientFlowTraceFilter (#3422) downgrades the flow-trace flag /
	// packet-filter-prefix gate (validateFlowTraceFlagsAndFiltersAST) from a
	// hard compile error to a cfg.Warnings entry. Set ONLY on the tolerant
	// load / peer-sync paths: a persisted or peer-synced config carrying an
	// unparseable `packet-filter <n> source-prefix` value or an unimplemented
	// `flag` token (values an older binary accepted) must still boot — the
	// runtime fixes in NewTraceWriter keep an invalid filter match-none and
	// drop an unknown flag so the defaults still apply, so a leniently-loaded
	// value is fail-safe rather than the pre-#3422 fail-open (trace
	// everything) / fail-silent (trace nothing). Like the file gate the flag
	// and prefix values are AST leaves SchemaValidate treats as opaque, so the
	// check does NOT live there. Same doctrine as lenientFlowTraceFile.
	lenientFlowTraceFilter bool

	// lenientFlowTraceSizeFiles (#3424) downgrades the flow-trace size/files
	// range gate (validateFlowTraceSizeFilesAST) from a hard compile error to a
	// cfg.Warnings entry. Set ONLY on the tolerant load / peer-sync paths: a
	// persisted or peer-synced config carrying an out-of-range
	// `security flow traceoptions file <name> size <s> files <n>` (e.g. the
	// `size 1 files 1000000000` that an older binary accepted and that turned
	// each rotation into a ~1e9-iteration rename storm under the writer mutex)
	// must still boot — NewTraceWriter clamps an out-of-range value to the same
	// FlowTraceMin/Max bounds at runtime, so a leniently-loaded value is
	// fail-safe rather than a per-event CPU storm. Like the file/filter gates
	// the size/files values are AST leaves SchemaValidate treats as opaque, so
	// the check does NOT live there. Same doctrine as lenientFlowTraceFilter.
	lenientFlowTraceSizeFiles bool

	// lenientLogEventModeFormat (#3349) downgrades the event-mode log-format
	// compatibility gate (validateLogEventModeFormatStrict) from a hard
	// compile error to a cfg.Warnings entry. Set ONLY on the tolerant load /
	// peer-sync paths: a persisted or peer-synced config carrying
	// `mode event; format structured|sd-syslog` (which an older binary
	// accepted and the event writer silently renders as standard text) must
	// still boot, not blackout the upgraded node (#1960 fail-closed-on-load
	// class). The runtime already falls back, so a leniently-loaded value is
	// inert. Same doctrine as lenientLogProfileStreamRef.
	lenientLogEventModeFormat bool

	// lenientNATPoolAlarmThreshold (#2079) downgrades the
	// security-nat-source pool-utilization-alarm threshold gate
	// (validatePoolUtilizationAlarm) from a hard compile error to a
	// cfg.Warnings entry. Set ONLY on the tolerant load / peer-sync paths
	// (CompileConfigLenient / CompileConfigForNodeLenient): the thresholds
	// had NO validation before #2079, so an operator could (and would) have
	// committed a bare `pool-utilization-alarm;` (raise=0/clear=0) or an
	// inverted/equal pair, persisted to active.json. After upgrade that
	// config must still LOAD (warn) instead of failing the daemon closed on
	// restart (fail-closed-on-compile-failure, #1960); the operator's next
	// strict commit rejects it loudly. The runtime monitor treats raise<=0 as
	// "feature disabled", so a leniently-loaded bad config is inert, not
	// always-firing. Same doctrine as lenientTCPMSSRange.
	lenientNATPoolAlarmThreshold bool

	// lenientPolicyMatchAddress (#2008) downgrades the policy match-
	// address validator (validatePolicyMatchAddressesStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a policy source-address /
	// destination-address token that is neither a known address-book
	// name, the `any` keyword, nor a parseable CIDR / IP — a typo would
	// otherwise reach the dataplane, be silently dropped to an empty
	// set, and (under `*-address-excluded` inversion) FAIL OPEN to
	// match-all. The tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config still boots
	// (the dataplane is independently hardened to fail CLOSED on an
	// empty excluded set, so a slipped-through typo denies rather than
	// opens). Like the other lenient gates this is an AST/typed-config
	// compile decision and deliberately does NOT live in SchemaValidate
	// (which only warns on the tolerant paths since #1319 PR 2).
	lenientPolicyMatchAddress bool
	// lenientEventAttributesMatch downgrades an uncompilable
	// event-options attributes-match regex from a hard error to a warning
	// on the tolerant load path. A config persisted under pre-#2008 xpf
	// (literal-equality matcher, any string accepted) may hold a pattern
	// that is not valid RE2; a node upgrading to the regex matcher must
	// still boot through that already-committed config rather than fail to
	// load. Commit stays strict (see the validator call site).
	lenientEventAttributesMatch bool
	// suppressClusterNTPAdvisory (#8357) suppresses the commit-time advisory
	// that a chassis cluster carries no `system ntp server`.
	//
	// Unlike its neighbours this does NOT downgrade a hard error — the check is
	// a WARNING on every path, because an operator legitimately configures a
	// cluster before NTP is reachable and a hard reject would be worse than the
	// fault it prevents. What the flag suppresses is the advisory ITSELF on the
	// tolerant paths.
	//
	// That distinction is the point. `CompileConfigLenient` /
	// `CompileConfigForNodeLenient` back `Store.Load` (persisted-config boot)
	// and `Store.SyncApply` (HA peer sync), so without this the advisory would
	// fire on every boot and every peer sync of a config that was committed
	// long ago — which trains operators to ignore warnings, the opposite of
	// what it is for. It belongs where an operator TYPES, once, and nowhere
	// else.
	suppressClusterNTPAdvisory bool
	// suppressContestedTrunkZoneAdvisory (#7509) suppresses the commit-time
	// advisories in appendContestedTrunkZoneAdvisoryLocked and
	// appendSharedDeviceUnzonedUnitAdvisoryLocked (contested_trunk_zone_advisory_7509.go).
	// Set on the TOLERANT paths (Store.Load, Store.SyncApply) for the same reason as
	// its sibling above: the condition is a property of a config already
	// committed, so firing on every boot and peer sync trains the operator to
	// skip it. It does NOT govern the userspace RX-MTU (#9727) or
	// mgmt-zone (#10308) advisories — those read opts.tolerant (#17153).
	suppressContestedTrunkZoneAdvisory bool
	// suppressDPDThresholdIKEv2Advisory (#15025) suppresses the commit-time
	// advisory that a DPD threshold is IKEv1-only (dpd_timeout is not
	// honoured on IKEv2). Set on the TOLERANT paths (Store.Load,
	// Store.SyncApply) for the same reason as its sibling above: the
	// condition is a property of a config already committed, so firing on
	// every boot and peer sync trains the operator to skip it.
	suppressDPDThresholdIKEv2Advisory bool
	// suppressFabricStampAdvisory (#10105) suppresses the commit-time private
	// L2 advisory on tolerant load / peer-sync paths. The warning is a
	// deployment constraint, not a hard error: software cannot inspect the
	// cable plant, and repeating it on every boot would train operators to
	// ignore it. Keep this flag independent from every authentication gate —
	// callers that relax cluster-key validation must not accidentally suppress
	// the fabric trust-boundary warning.
	suppressFabricStampAdvisory bool
	// suppressSSHUnmanagedAdvisory16737 (#16737) suppresses the commit-time
	// advisory that a zone admits SSH with no `system services ssh` stanza
	// (sshd keeps serving under base-image defaults). Set on the TOLERANT
	// paths (Store.Load, Store.SyncApply) for the same reason as its
	// siblings above: the condition is a property of a config already
	// committed, so firing on every boot and peer sync trains the operator
	// to skip it.
	suppressSSHUnmanagedAdvisory16737 bool
	// lenientIPsecPolicyProposalRef (#2073, #9919 F-090) downgrades the IPsec
	// (Phase 2) reference-chain check from a hard error to a warning on the
	// tolerant load / peer-sync paths. A dangling `proposals` reference, a
	// PFS policy with no resolvable proposal, or a VPN whose `ipsec-policy`
	// names neither a policy nor a proposal has no crypto to render; commit /
	// commit-check hard-reject it so a new operator edit fails loudly, but an
	// already-persisted or peer-synced config carrying this latent
	// misconfiguration must still boot (the render belt in pkg/ipsec skips
	// the unrenderable VPN on that boot rather than fabricate a suite).
	// Same doctrine as lenientPolicyMatchAddress.
	lenientIPsecPolicyProposalRef bool

	// lenientPolicySchedulerRef downgrades the policy scheduler-name ->
	// scheduler cross-reference check (validatePolicySchedulerReferencesStrict)
	// from a hard error to a warning on the tolerant load / peer-sync paths.
	// A policy naming a scheduler that was deleted, renamed, or typo'd would
	// otherwise BRICK boot and peer-sync (#11071, #1960 class): an already-
	// persisted or synced config may carry the dangling reference and must
	// still boot. An unknown name maps to inactive
	// (policyRuleInactive: !ok => true): permits are dropped fail-closed,
	// while DENY/REJECT rules poison and refuse the userspace snapshot (#12244)
	// rather than silently never denying. Commit / commit-check stay strict.
	// Same doctrine as lenientSchedulerMapRef.
	lenientPolicySchedulerRef bool

	// lenientSchedulerMapRef downgrades the class-of-service
	// scheduler-map -> scheduler cross-reference check
	// (validateClassOfServiceSchedulerMapRefsStrict) from a hard error to
	// a warning on the tolerant load / peer-sync paths. A scheduler-map
	// entry naming an undefined scheduler was warn-only at commit before
	// this gate, so a config persisted by an older binary — or synced
	// from a peer — may carry the dangling reference; an upgrading /
	// receiving node must still boot through it (warn) rather than
	// fail-closed-on-load (#1960 class). Commit / commit-check stay strict
	// — a new operator edit that would silently strip a class's
	// scheduling guarantee and (pre-fix) hand it the MAXIMUM best-effort
	// surplus share in the dataplane is rejected. The render-path safety
	// net (the scheduler-unresolved SAFE default in
	// userspace-dp forwarding_build/cos.rs, surplus_weight pinned to 1)
	// preserves the fail-SAFE posture on that boot. Same doctrine as
	// lenientIPsecPolicyProposalRef.
	lenientSchedulerMapRef bool
	// lenientSchedulerDateRange15695 downgrades an inverted scheduler
	// start-date/stop-date range (validateSchedulerDateRangeStrict) from
	// a hard error to a warning on tolerant load / peer-sync paths. An
	// inverted range never matches any instant at runtime (fail-closed),
	// so a persisted or synced config carrying one must still boot
	// (#1960); commit / commit-check stay strict.
	lenientSchedulerDateRange15695 bool
	// lenientThreeColorBurstFloor16610 downgrades only the #16610
	// one-frame burst-floor violations returned by threeColorPolicerErrors
	// to warnings on tolerant load / peer-sync paths. A sub-frame bucket
	// persisted by an older binary (which accepted any positive burst)
	// must still boot (#1960); every structural three-color defect stays
	// strict, and commit / commit-check stay strict.
	lenientThreeColorBurstFloor16610 bool
	// lenientSingleRateBurstFloor16714 downgrades only the #16714
	// one-frame burst-floor violation in
	// validateFirewallPolicerLimitsStrict to a warning on tolerant
	// load / peer-sync paths. A sub-frame burst persisted by an older
	// binary (1500..1513, or any sub-frame value that reached the
	// compiled gate) must still boot (#1960); missing limits and
	// every other policer defect stay under their own gates, and
	// commit / commit-check stay strict.
	lenientSingleRateBurstFloor16714 bool
	// lenientSchedulerWindowPairs11358 downgrades conflicting repeated
	// start-time/stop-time boundaries (#11358) and weekday all-day, exclude,
	// and time-window meanings split across separate weekday statements
	// (#12238), and single-statement all-day/window contradictions
	// however authored (#12643), from strict compile errors to warnings
	// on tolerant load / peer-sync paths. The typed scheduler model has one window per day, so
	// silently accepting either conflict loses authored scheduling semantics.
	lenientSchedulerWindowPairs11358 bool
	// lenientDuplicateRootLogin14447 (#14447) downgrades conflicting
	// duplicate `system services ssh root-login` to warning + last-wins
	// on tolerant paths; strict rejects.
	lenientDuplicateRootLogin14447 bool

	// lenientCoSInterfaceRefs (#7337) downgrades the class-of-service
	// INTERFACE-side reference check
	// (validateClassOfServiceInterfaceRefsStrict) from a hard error to a
	// warning on the tolerant load / peer-sync paths. All seven of those
	// references — scheduler-map, output-traffic-control-profile, the three
	// classifiers and the two rewrite-rules — were warn-only at commit before
	// this gate, so a config persisted by an older binary or synced from a peer
	// may carry a dangling name; an upgrading or receiving node must still boot
	// through it (#1960 no-brick). Commit / commit-check stay strict, because a
	// new operator edit naming a scheduler-map that does not exist silently
	// degrades the interface to best-effort while the committed config still
	// says it is shaped. Distinct from lenientSchedulerMapRef, which governs the
	// scheduler-map -> scheduler link one level down.
	lenientCoSInterfaceRefs bool
	// lenientCodelTarget11825 warns and drops unparseable CoDel targets, and
	// clamps values above the safe millisecond-to-nanosecond ceiling.
	lenientCodelTarget11825 bool

	// lenientCoSSchedulerPriority (#11798/#11799) clears an unrecognized
	// scheduler priority to the empty legacy-low default on tolerant loads,
	// with a named warning. The Rust snapshot builder rejects non-empty
	// unknown values; strict commits remain hard-rejected.
	lenientCoSSchedulerPriority bool

	// lenientCoSLossPriority (#3995) downgrades the class-of-service
	// classifier / rewrite-rule loss-priority value check
	// (validateClassOfServiceLossPriorityStrict) from a hard error to a
	// warning on the tolerant load / peer-sync paths. An unrecognized
	// loss-priority (an operator typo like `medum-low`) is rejected at
	// commit / commit-check so it is LOUD rather than silently applied as
	// the default LOW / a wildcard by the dataplane, but a config
	// persisted by an older binary — or synced from a peer — must still
	// boot through it (warn) rather than fail-closed-on-load (#1960
	// class). The dataplane's parse (cos_loss_priority_index in
	// userspace-dp forwarding_build/cos.rs) maps an unrecognized value to
	// the SAFE default, preserving the fail-SAFE posture on that boot.
	// Same doctrine as lenientSchedulerMapRef.
	lenientCoSLossPriority bool
	// lenientCoSUnitClassifierConflict (#6847) downgrades the
	// dscp+inet-precedence same-unit conflict to a warning on the tolerant
	// Load / SyncApply paths, mirroring lenientCoSLossPriority. Strict on the
	// operator commit path.
	lenientCoSUnitClassifierConflict bool

	// lenientCoSForwardingClassQueue (#4594) downgrades the
	// class-of-service forwarding-class queue-range check
	// (validateClassOfServiceForwardingClassQueueStrict) from a hard
	// error to a warning on the tolerant load / peer-sync paths. An
	// out-of-range queue (queue < 0 || queue > 255) was warn-only at
	// commit before this gate (ValidateConfig only), so it COMMITTED —
	// while the userspace helper fail-closes the WHOLE CoS snapshot on
	// CosQueueIdOutOfRange (#2410) and keeps its STALE CoS forwarding
	// state, a config/dataplane divergence the operator cannot see.
	// Commit / commit-check now reject it loudly; a config persisted by
	// an older binary — or synced from a peer — must still boot through
	// it (warn) rather than fail-closed-on-load (#1960 class). Same
	// doctrine as lenientCoSLossPriority.
	lenientCoSForwardingClassQueue bool
	// lenientCoSFairnessRSSExpectation (#11796) downgrades malformed RSS
	// observability expectations from hard errors to warnings on tolerant
	// load / peer-sync paths. Strict commits still reject them; the malformed
	// row is omitted on lenient compile so it cannot brick boot or HA sync.
	lenientCoSFairnessRSSExpectation bool

	// lenientIPsecGatewayRefs (#2074) downgrades the IPsec VPN -> IKE
	// gateway cross-reference check from a hard error to a warning on the
	// tolerant load / peer-sync paths (CompileConfigLenient /
	// CompileConfigForNodeLenient). A config persisted by an older binary,
	// or synced from a peer, may carry a VPN that references an undefined
	// or addressless gateway; an upgrading / receiving node must still
	// boot through it (warn) rather than fail-closed-on-load (#1960
	// class). Commit / commit-check stay strict — a new operator edit that
	// would render `remote_addrs = <gateway-name>` (a silently-dead
	// tunnel) is rejected. Same doctrine as lenientDeviceMap /
	// lenientPolicyMatchAddress.
	lenientIPsecGatewayRefs bool
	// lenientIPsecGatewayVRF12089 downgrades an effective IPsec gateway
	// local-address sourced from a non-default routing-instance (VPN
	// local-address, gateway local-address, then external-interface-derived)
	// from a strict commit error to a warning on tolerant load / peer-sync
	// paths. strongSwan's IKE socket and the parentless xfrmi are not scoped
	// to that instance, so their outer traffic can use the wrong routing
	// table. Existing configs still boot with a warning per the #1960
	// fail-closed-on-load doctrine.
	lenientIPsecGatewayVRF12089 bool

	// lenientIKEPolicyChainRef (#2270, #10879) downgrades IKE policy
	// reference and multi-proposal connection-setting consistency checks from
	// hard errors to warnings on tolerant load / peer-sync paths. A dangling
	// chain used to allow strongSwan defaults, while mixed authentication or
	// lifetime values were silently coerced from the first proposal; the
	// renderer skips affected VPNs in either case. Commit / commit-check remain
	// strict, while an already-persisted or peer-synced config still boots per
	// the #1960 fail-closed-on-load doctrine.
	lenientIKEPolicyChainRef bool

	// lenientIPsecEndpoints (#5630) downgrades the IPsec endpoint value gate
	// (validateIPsecEndpointsStrict) from a hard compile error to a
	// cfg.Warnings entry on the tolerant load / peer-sync paths. An IKE
	// gateway `address` / `dynamic hostname` / `local-address`, or a VPN
	// `local-address`, that is printable but not a usable strongSwan endpoint
	// (neither a literal IP nor a valid dotted hostname/FQDN — e.g. a
	// malformed IP octet 10.0.0.999 or a malformed FQDN) is copied verbatim
	// into swanctl `remote_addrs` / `local_addrs`, where `swanctl --load-all`
	// rejects or mishandles it — a config that commits but never loads (a
	// silently broken tunnel). Commit / commit-check hard-reject it so a new
	// operator edit fails loudly; an already-persisted or peer-synced config
	// an older binary accepted must still BOOT (warn) per the #1960
	// fail-closed-on-load doctrine. Same doctrine as lenientIPsecGatewayRefs.
	lenientIPsecEndpoints bool

	// lenientIPsecSANameCollision (#9624) downgrades the IPsec SA-name
	// collision reject (validateIPsecSANameCollisionsStrict) from a hard error
	// to a warning on the tolerant load / peer-sync paths. Two VPNs rendering
	// the same swanctl SA name leave `swanctl --initiate --child` unable to say
	// which tunnel it brings up. Commit / commit-check hard-reject it; an
	// already-persisted or peer-synced config still boots (warn), no more
	// ambiguous than before. Same doctrine as lenientIPsecEndpoints.
	lenientIPsecSANameCollision bool
	// lenientIPsecGatewayNameCollision (#16676/#17731) downgrades the
	// gateway-name collision reject (validateIPsecGatewayNameCollisionStrict)
	// to a warning on tolerant paths. The renderer reserves gateway keys
	// before assigning inline names and adds prefixes until each distinct
	// connection has its own key, so the prefix namespace cannot drop a peer.
	lenientIPsecGatewayNameCollision bool
	// lenientIPsecGatewayLocalAddress19498 (#19498) downgrades the shared-
	// gateway effective local-address mismatch reject
	// (validateIPsecGatewayLocalAddressStrict) from a hard compile error to a
	// warning on tolerant load / peer-sync paths (#1960). Two VPNs referencing
	// one named IKE gateway share one swanctl connection and one local_addrs;
	// strict commit rejects differing effective local addresses while tolerant
	// load warns and lets the pkg/ipsec render belt skip the conflicting
	// sibling with a local-address mismatch warning.
	lenientIPsecGatewayLocalAddress19498 bool
	// lenientIPsecBindTSOverlap (#11380) downgrades the shared-bind traffic
	// selector overlap gate from a hard commit error to a warning on tolerant
	// load / peer-sync paths. Such a warning preserves boot compatibility but
	// does not make overlapping SAs safely distinguishable.
	lenientIPsecBindTSOverlap bool
	// lenientIPsecRouteTrafficSelectors (#11422) downgrades the route-vs-rendered
	// traffic-selector check from a hard commit error to a warning on tolerant
	// load / peer-sync paths. Existing configurations still boot while exposing
	// routes that XFRM selector policies will blackhole.
	lenientIPsecRouteTrafficSelectors bool

	// lenientIPsecProposalLifetime (#9008) downgrades the IKE/IPsec proposal
	// `lifetime-seconds` value gate (validateIPsecProposalLifetimesStrict)
	// from a hard compile error to a cfg.Warnings entry on the tolerant load
	// / peer-sync paths. The schema already carries ValidateIntegerMin(1) on
	// both leaves, but SchemaValidate runs only from compileTreeStrict, so a
	// negative or non-numeric lifetime was rejected at commit and accepted in
	// SILENCE by Store.Load and HA SyncApply. Commit hard-rejects (unchanged
	// — that path already did, via the schema); an already-persisted or
	// peer-synced config an older binary accepted must still BOOT, so the
	// tolerant path warns rather than gaining a new rejection. Same #1960
	// fail-closed-on-load doctrine as lenientIPsecEndpoints.
	lenientIPsecProposalLifetime bool

	// lenientIPsecDHGroup (#9919 F-161) downgrades the IKE/IPsec proposal
	// `dh-group` and policy `perfect-forward-secrecy keys` value gate
	// (validateIPsecDHGroupsStrict) from a hard compile error to a
	// cfg.Warnings entry on the tolerant load / peer-sync paths. The schema
	// already carries ValidateDHGroup on all three leaves, but SchemaValidate
	// runs only from compileTreeStrict, so an unparseable or unspellable
	// group was rejected at commit and accepted in SILENCE by Store.Load
	// and HA SyncApply (silently dropping the modp term, or rendering an
	// empty keyword charon refuses). Commit hard-rejects (unchanged — that
	// path already did, via the schema); an already-persisted or peer-synced
	// config an older binary accepted must still BOOT, so the tolerant path
	// warns rather than gaining a new rejection. Same #1960
	// fail-closed-on-load doctrine as lenientIPsecProposalLifetime.
	lenientIPsecDHGroup bool
	// lenientIKEProposalMissingDH (#14588, Y09-01) downgrades the
	// absent-IKE-dh-group gate (validateIPsecIkeDHGroupsPresentStrict)
	// from a hard compile error to a cfg.Warnings entry on the tolerant
	// load / peer-sync paths. An IKE proposal with no dh-group renders a
	// proposal with no key-exchange method, which strongSwan refuses
	// ("invalid value for: proposals, config discarded, loaded 0 of 1"),
	// so strict commit hard-rejects it; an already-persisted or
	// peer-synced config an older binary accepted must still BOOT, so
	// the tolerant path warns rather than gaining a new rejection, and
	// the renderer skips the affected VPN. Same #1960 doctrine as
	// lenientIPsecDHGroup.
	lenientIKEProposalMissingDH bool

	// lenientIPsecTrafficSelectors (#4098) downgrades the IPsec
	// `traffic-selector local-ip / remote-ip` value gate
	// (validateIPsecTrafficSelectorsStrict) from a hard compile error to a
	// cfg.Warnings entry on the tolerant load / peer-sync paths. A selector
	// value containing a control character (a newline in particular) or
	// whitespace, or one that is not a CIDR prefix / host address / IP range,
	// would otherwise inject an arbitrary `key = value` line — e.g.
	// `updown = <script>`, executed by the root charon daemon, or an
	// `esp_proposals` override — into the rendered swanctl.conf children
	// block (the swanctl-injection class already closed for the connection
	// name / IKE identity / cert / PSK, #1798/#2126). Commit / commit-check
	// stay strict so a new operator edit is rejected; an already-persisted or
	// peer-synced config carrying such a value must still BOOT (warn) per the
	// #1960 fail-closed-on-load doctrine — the render path now strips control
	// chars (sanitizeSwanctlValue in pkg/ipsec/policy.go) so the malformed
	// line stays inert. Same doctrine as lenientIKEPolicyChainRef.
	lenientIPsecTrafficSelectors bool

	// lenientReservedProposalSetNames (#5195, codex-177 A3-b2-F7) downgrades
	// the reserved-proposal-name gate (validateReservedIPsecProposalNamesAST)
	// from a hard compile error to a cfg.Warnings entry on the tolerant load /
	// peer-sync paths. An operator-authored `security {ike|ipsec} proposal`
	// whose name uses the compiler-owned `__proposal-set/` prefix would alias a
	// synthetic proposal-set member and silently overwrite it (or be overwritten
	// by it), installing a different / weaker crypto proposal than configured (a
	// silent downgrade). Commit / commit-check stay strict so a new operator edit
	// is rejected; an already-persisted or peer-synced config an older binary
	// accepted must still BOOT (warn) per the #1960 fail-closed-on-load doctrine —
	// the expand-time occupancy guard then keeps the authored proposal from being
	// clobbered. Same doctrine as lenientIPsecTrafficSelectors.
	lenientReservedProposalSetNames bool

	// lenientChassisClusterIdentities (#5694, codex-182 M15) downgrades the
	// malformed chassis-cluster identity gate
	// (validateChassisClusterIdentitiesAST) from a hard compile error to a
	// cfg.Warnings entry on the tolerant load / peer-sync paths. A
	// non-numeric or explicitly empty `redundancy-group <name>` is DROPPED by
	// compileChassis; a non-numeric or explicitly empty per-RG `node <id>` is
	// IGNORED by compileRGNodePriority instead of aliasing redundancy-group /
	// node 0. Negative redundancy-group ids remain handled by the #9723
	// tolerant drop, while negative per-RG node ids retain their prior
	// NodePriorities[-1] behavior. Strict commit / commit-check stay strict so a
	// new operator edit is rejected. An already-persisted or peer-synced config
	// an older binary accepted must still BOOT (warn) per the #1960
	// fail-closed-on-load doctrine.
	// Same doctrine as lenientReservedProposalSetNames.
	lenientChassisClusterIdentities bool

	// lenientRethRedundancyGroup (#6782) downgrades the RETH redundancy-group
	// token gate (validateRethRedundancyGroupTokensAST) from a hard compile
	// error to a cfg.Warnings entry on the tolerant load / peer-sync paths. A
	// `redundant-ether-options redundancy-group` token that is present but not a
	// usable data-plane group (0, negative, non-numeric, or above the
	// link-local octet ceiling) reads as "not RG-scoped" everywhere downstream,
	// so the reth's service address is configured as an ordinary static address
	// on BOTH nodes. Commit / commit-check stay strict so a new operator edit is
	// rejected; an already-persisted or peer-synced config an older binary
	// accepted must still BOOT (warn) per the #1960 fail-closed-on-load
	// doctrine. Unlike the sibling lenient gates the warning is NOT the whole
	// tolerant behaviour: compileInterfaces additionally SUPPRESSES that reth's
	// unit addresses, because booting into the duplicate-address condition this
	// gate exists to prevent would make the lenient path the bug.
	lenientRethRedundancyGroup bool

	// lenientChassisMonitorWeight (#6588) downgrades the redundancy-group
	// monitor weight gate (validateMonitorWeightTokensAST) from a hard compile
	// error to a cfg.Warnings entry on the tolerant load / peer-sync paths. A
	// weight that is malformed (`weight nope`) or specified twice with
	// different values compiles to the 0 default / a spelling-dependent pick,
	// so the monitored link going down deducts NO weight (or the wrong one) and
	// the redundancy group does not demote — the same silent-nothing class as
	// the packed-statement drop #6588 fixes. Commit / commit-check stay strict
	// so a new operator edit is rejected; an already-persisted or peer-synced
	// config an older binary accepted must still BOOT (warn) per the #1960
	// fail-closed-on-load doctrine — compileChassis keeps the stable
	// first-wins / 0-default coercion, now flagged. Same doctrine as
	// lenientChassisClusterIdentities.
	lenientChassisMonitorWeight bool

	// lenientChassisRGStatementArity (#6588) downgrades the redundancy-group
	// no-argument statement gate (validateRGNoArgStatementsAST) from a hard
	// compile error to a cfg.Warnings entry on the tolerant load / peer-sync
	// paths. `preempt`, `strict-vip-ownership`, and
	// `allow-degraded-routing-takeover` compile to bools and never read the
	// node, so trailing tokens or a block body — including the real Junos
	// `preempt delay <n>` that xpf does not implement — are discarded in
	// silence and the operator believes they configured something that does not
	// exist. Commit / commit-check stay strict so a new operator edit is
	// rejected; an already-persisted or peer-synced config an older binary
	// accepted must still BOOT (warn) per the #1960 fail-closed-on-load
	// doctrine — the flag itself still compiles, now with the discarded tokens
	// flagged. Same doctrine as lenientChassisMonitorWeight.
	lenientChassisRGStatementArity bool

	// lenientChassisClusterUnknown16456 (#16456) downgrades the unknown
	// `chassis cluster` / `redundancy-group` statement gate
	// (validateChassisClusterUnknownAST16456) from a hard compile error
	// to a cfg.Warnings entry on the tolerant load / peer-sync paths. A
	// misspelt `interface-monitor`, `preempt`, `ip-monitoring`,
	// `redundancy-group` or cluster-level keyword compiled to nothing
	// with byte-identical warnings, so the RG never failed over on the
	// link or target loss the operator configured. Commit / commit-check
	// stay strict so a new operator edit is rejected; an
	// already-persisted or peer-synced config an older binary accepted
	// must still BOOT (warn) per the #1960 doctrine — the dropped
	// statement stays dropped, now flagged. Same doctrine as
	// lenientChassisRGStatementArity.
	lenientChassisClusterUnknown16456 bool

	// lenientRGNodePriorityShape downgrades the RG `node` statement-shape
	// gate (validateRGNodePriorityShapeAST) from a hard compile error to a
	// cfg.Warnings entry on tolerant load / peer-sync paths. Fused, malformed,
	// and priority-less node statements are warned on boot rather than blocking
	// persisted configs (#1960); commit and commit-check remain strict.
	lenientRGNodePriorityShape bool

	// lenientLoginPackedStatements (#6662) downgrades the `system login`
	// packed-body gate (validateLoginPackedStatementsAST) from a hard compile
	// error to a cfg.Warnings entry on the tolerant load / peer-sync paths.
	// `user alice class ops;` and `class ops permissions [ view configure ];`
	// are valid Junos spellings that xpf compiles to an EMPTY object, and an
	// empty user class is exactly pkg/cli's legacy "no RBAC configured"
	// shortcut — allow every command, render secrets in cleartext — so an
	// operator's configured restriction goes missing in the PERMISSIVE
	// direction with a clean commit. Commit / commit-check stay strict so a new
	// operator edit (or a `load override` of a hand-migrated vSRX config) is
	// rejected with the rewrite spelled out; an already-persisted or
	// peer-synced config an older binary accepted must still BOOT (warn) per
	// the #1960 fail-closed-on-load doctrine — leniently loaded the stanza is
	// exactly as inert as it already was, now flagged. Same doctrine as
	// lenientChassisRGStatementArity.
	lenientLoginPackedStatements bool

	// lenientLoginClassShadowsBuiltin (#6701) downgrades the `system login
	// class <name>` built-in-shadowing gate
	// (validateLoginClassShadowsBuiltinAST) from a hard compile error to a
	// cfg.Warnings entry on the tolerant load / peer-sync paths. A custom class
	// named after a system-defined one is INERT at runtime (resolveClassPerms
	// resolves the built-in first), so a narrowed `class super-user { permissions
	// view; }` would otherwise grant full super-user while the commit advisory
	// reported the narrowing took effect. Commit / commit-check stay strict so
	// a new operator edit is rejected; an already-persisted or peer-synced
	// config an older binary accepted must still BOOT (warn) per the #1960
	// fail-closed-on-load doctrine — and since #14387 the tolerant path also
	// NEUTRALISES every user assignment to a shadowed name (rewritten to
	// "unauthorized" by neutraliseShadowedLoginAssignments14387) instead of
	// warn-and-keep, so the inert narrowing cannot hand the user the built-in's
	// permissions. Since #16074 the same neutralisation covers api-auth
	// users / named keys and the api-auth default class. Built-in-first
	// precedence itself is unchanged (inverting it
	// would let a custom class ESCALATE a built-in). Same doctrine as
	// lenientLoginPackedStatements.
	lenientLoginClassShadowsBuiltin bool

	// lenientLoginClassRegex15712 (#15712) downgrades the login-class regex
	// gate (validateLoginClassRegexes15712: POSIX-ERE validation + conflicting
	// same-leaf duplicate across #8436-merged class blocks) from a hard error
	// to warnings on tolerant load / peer-sync. An already-persisted config
	// with an invalid pattern or overwritten deny still boots (#1960); the
	// last-authored value is kept (what the overwrite already installed) and
	// enforcement fails closed on an invalid pattern at use time. Commit /
	// commit-check stay strict. Same doctrine as lenientAPIAuthDuplicateScalar.
	lenientLoginClassRegex15712 bool

	// lenientIPsecProposalProtocol (#4298, V-2) downgrades the IPsec
	// proposal `protocol ah` reject (validateIPsecProposalProtocolStrict)
	// from a hard error to a warning on the tolerant load / peer-sync paths.
	// AH is integrity-only (no encryption) and xpf has no AH render path, so
	// a `protocol ah` proposal used to render as ESP with a fabricated
	// cipher — a crypto misrepresentation. Commit / commit-check hard-reject
	// it; an already-persisted or peer-synced config carrying it must still
	// BOOT (warn), and the render-path belt (vpnUsesAHProposal ->
	// renderConfig skips the VPN) keeps the fabricated ESP tunnel out of the
	// generated swanctl.conf. Same doctrine as lenientIKEPolicyChainRef.
	lenientIPsecProposalProtocol bool
	// lenientIPsecProposalAlgorithms (#9906/#9907) downgrades the IPsec/IKE
	// proposal algorithm allowlist and the non-AEAD ESP integrity requirement
	// from a hard commit error to a warning on tolerant load / peer-sync paths.
	// The renderer independently skips affected proposals, so legacy values
	// remain boot-safe without emitting a metacharacter or bare cipher.
	lenientIPsecProposalAlgorithms bool

	// lenientIPsecManualKey (#4300, V-4) downgrades the IPsec VPN
	// manual-key SA reject (validateIPsecManualKeyStrict) from a hard error
	// to a warning on the tolerant load / peer-sync paths. xpf has no
	// manual-key path; the block was silently dropped, leaving a dead
	// tunnel. Commit / commit-check hard-reject it so a new operator edit
	// fails loudly; an already-persisted or peer-synced config still boots
	// (warn) — the manual block was already inert, so the boot is fail-safe.
	// Same doctrine as lenientIPsecGatewayRefs.
	lenientIPsecManualKey bool

	// lenientIPsecSANameDisplay (#9623) downgrades the IPsec SA name
	// display-safety reject (validateIPsecSANamesDisplaySafeStrict) from a
	// hard error to a warning on the tolerant load / peer-sync paths. Such a
	// name renders raw into swanctl but is published over HA IPsec SA sync
	// display-escaped, so failover can never re-initiate or terminate that
	// tunnel. Commit / commit-check hard-reject it; an already-persisted or
	// peer-synced config still boots (warn), with that tunnel's HA
	// re-initiation no more broken than before. Same doctrine as
	// lenientIPsecManualKey.
	lenientIPsecSANameDisplay bool

	// lenientIPsecSectionName (#9495) downgrades the IPsec VPN section-name
	// allowlist reject (validateIPsecSectionNamesStrict) to a warning on the
	// tolerant load / peer-sync paths, so a persisted or synced config still
	// boots. A name that would actually break the swanctl file is skipped at
	// render (pkg/ipsec), so the other tunnels keep loading.
	lenientIPsecSectionName bool

	// lenientIPsecPSKPresence (#14139) downgrades the missing-PSK reject
	// (validateIPsecPSKPresenceStrict) to a warning on the tolerant load /
	// peer-sync paths, so a persisted or synced config still boots. The
	// pkg/ipsec render belt skips the uncredentialed PSK connection, so no
	// auth=psk connection loads without a secret of its own.
	lenientIPsecPSKPresence bool

	// lenientIPsecResponderIdentity (#14591) downgrades the missing
	// remote-identity reject (validateIPsecResponderIdentityStrict) to a
	// warning on the tolerant load / peer-sync paths, so a persisted or
	// synced config still boots. The pkg/ipsec render belt skips the
	// unscoped responder-only PSK connection, so no such connection loads
	// without an identity its secret can be scoped to.
	lenientIPsecResponderIdentity bool

	// lenientIPsecPSKQualifier (#15027) downgrades the bad-PSK-qualifier
	// reject (validateIPsecPSKQualifierStrict) to a warning on the
	// tolerant load / peer-sync paths, so a persisted or synced config
	// still boots. The pkg/ipsec render belt skips a hex-flagged VPN
	// whose value is not valid hex, so no warned config renders hex
	// digits as an ASCII secret.
	lenientIPsecPSKQualifier bool

	// lenientIPsecPSKJunos9 (#15990) downgrades the malformed-`$9$`-PSK
	// reject (validateIPsecPSKJunos9Strict) to a warning on the tolerant
	// load / peer-sync paths, so a persisted or synced config still
	// boots. The pkg/ipsec render belt skips a VPN whose PSK does not
	// decode (including decode-to-empty), so no warned config renders
	// `secret = ""`.
	lenientIPsecPSKJunos9 bool

	// lenientIPsecCertAuth (#15752) downgrades the pubkey-without-cert /
	// unknown-identity-type reject (validateIPsecCertAuthStrict) to a
	// warning on tolerant paths; the render belt skips the cert-less
	// pubkey VPN so no credential-less pubkey connection loads.
	lenientIPsecCertAuth bool

	// lenientLogProfileStreamRef (#2008 H7) downgrades the
	// `security log profile <name> stream-name <stream>` cross-reference
	// from a hard error to a warning on the tolerant load / peer-sync
	// paths. A config persisted by an older binary (which silently dropped
	// the whole profile stanza), or synced from a peer, may carry a profile
	// naming a stream that is not configured; an upgrading / receiving node
	// must still boot through it (warn) rather than fail-closed-on-load
	// (#1960 class). Commit / commit-check stay strict — a new operator
	// edit that names a non-existent stream (a typo whose log routing would
	// silently never fire) is rejected. Same doctrine as
	// lenientIPsecPolicyProposalRef.
	lenientLogProfileStreamRef bool
	// lenientAuthTypeAbsent downgrades the #9105 "authentication-key with no
	// authentication-type" rejection to a warning on the tolerant paths
	// (Store.Load, Store.SyncApply). A config an older binary accepted must
	// still BOOT: refusing it here would turn a silent plaintext downgrade into
	// a failure to load, on the path whose whole purpose is that a persisted
	// config comes up (#1960). The render site warns in both directions.
	lenientAuthTypeAbsent bool
	// lenientISISAuthTypeRequiresKey14399 is the reverse direction of
	// lenientAuthTypeAbsent (#14399 / DR9-H3): an IS-IS
	// `authentication-type` with no `authentication-key`. Strict rejects;
	// tolerant paths warn so a persisted/peer-synced config still boots
	// (#1960), and the FRR renderer warns at both IS-IS sites.
	lenientISISAuthTypeRequiresKey14399 bool
	// lenientRIPAuthTypeWithoutKey downgrades the #14398 "RIP
	// authentication-type with no authentication-key" rejection to a
	// warning on the tolerant paths (Store.Load, Store.SyncApply), the
	// reverse direction of lenientAuthTypeAbsent (#9105). A config an
	// older binary accepted must still BOOT (#1960); the FRR renderer
	// fails closed for the keyless-auth RIP interfaces instead of
	// enrolling them unauthenticated.
	lenientRIPAuthTypeWithoutKey bool
	// lenientRIPAuthKeyLength15013 downgrades the #15013 RIP
	// `authentication-key` length rejection (>16 characters, which
	// FRR ripd refuses on every frr-reload) to a warning on the
	// tolerant paths (Store.Load, Store.SyncApply). A config an
	// older binary accepted must still BOOT (#1960); the FRR
	// renderer withholds RIP enrollment for the over-long key
	// instead of emitting a line ripd rejects forever.
	lenientRIPAuthKeyLength15013 bool
	// lenientRIPGroupExport16625 downgrades the #16625 RIP
	// per-group export conflict rejection (one interface in two
	// groups with different exports) to a warning on tolerant
	// paths. A persisted config must still BOOT (#1960); the FRR
	// renderer withholds the contested interfaces instead.
	lenientRIPGroupExport16625 bool
	// lenientISISDistanceOrdering17735 downgrades the #17735 RIP/IS-IS and
	// static/IS-IS distance-ordering refusal on tolerant loads. The FRR
	// renderer withholds the conflicting route rather than silently letting
	// zebra select a different protocol/static than Junos.
	lenientISISDistanceOrdering17735 bool
	// lenientMultiLeafSelfRepeat downgrades the #9027 ambiguity rejection to a
	// warning on the tolerant paths. A config an older binary accepted must
	// still BOOT; on that path the existing readers keep their behaviour and
	// the warning says which of the two readings the operator is getting.
	lenientMultiLeafSelfRepeat bool

	// lenientDynamicAddressFeedRef (#3300) downgrades the
	// `security dynamic-address address-name <addr> profile feed-name <feed>`
	// cross-reference (validateDynamicAddressFeedReferencesStrict) from a
	// hard error to a warning on the tolerant load / peer-sync paths. An
	// already-persisted config (older binaries never validated the feed-name
	// reference), or one synced from a peer, may carry an address-name whose
	// profile feed-name does not resolve to a declared feed; an upgrading /
	// receiving node must still boot through it (warn) rather than
	// fail-closed-on-load (#1960 / #3261 class). The runtime is already
	// fail-closed (an unknown feed resolves to an empty, match-nothing
	// address book), so a leniently-loaded typo denies nothing rather than
	// bricking. Commit / commit-check stay strict — a new operator edit that
	// names an undefined feed (whose deny policy would silently match
	// nothing) is rejected. Same doctrine as lenientLogProfileStreamRef.
	lenientDynamicAddressFeedRef bool

	// lenientDuplicateNamedBlock (#5180) downgrades the duplicate
	// hierarchical named-block gate (validateDuplicateNamedBlockAST) from a
	// hard error to a warning on the tolerant load / peer-sync paths. An
	// already-persisted config (older binaries silently reduced a repeated
	// `groups`/`interfaces`/`screen ids-option` block to last-writer-wins),
	// or one synced from a peer, may carry such a duplicate; an upgrading /
	// receiving node must still boot through it (warn — the runtime keeps the
	// historical last-writer-wins result) rather than fail-closed-on-load
	// (#1960 class). Commit / commit-check stay strict — a new operator edit
	// that authors a block twice (silently dropping the earlier one) is
	// rejected so the author is told to write it once.
	lenientDuplicateNamedBlock bool

	// lenientDuplicateNATRuleName (#5649, C181-M18) downgrades the duplicate
	// NAT rule-name gate (validateDuplicateNATRuleNamesAST) from a hard error
	// to a warning on the tolerant load / peer-sync paths. Unlike #5180 the
	// duplicate is NOT last-writer-wins: both same-named rules survive as
	// separate first-match entries sharing one config identity (the rule name —
	// the counter for ordinary rules, but NPTv6 static is counter-less). An already-persisted
	// config (or one synced from a peer) may carry such a duplicate; an
	// upgrading / receiving node must still boot through it (warn — the runtime
	// keeps the historical two-row behavior) rather than fail-closed-on-load
	// (#1960 class). Commit / commit-check stay strict — a new operator edit
	// that authors a rule twice is rejected so the author is told to write it
	// once.
	lenientDuplicateNATRuleName bool

	// lenientDuplicateNATRuleSetName (#6454, C181-M18 sibling) downgrades the
	// duplicate NAT rule-SET-name gate (validateDuplicateNATRuleSetNamesAST) from
	// a hard error to a warning on the tolerant load / peer-sync paths. Like
	// #5649 (and unlike #5180) the duplicate is NOT last-writer-wins: two
	// same-named rule-sets within one nat type (source/destination/static/nat64)
	// BOTH survive as separate first-match tables sharing one name (the from/to
	// scope binding and the CLI show key), and the named-rule-set show lookup
	// returns on the first match so the operator cannot disambiguate the two — not
	// a per-rule counter merge (NATCounterKey includes the rule name, so disjoint
	// rules get distinct counters). An
	// already-persisted config (or one synced from a peer) may carry such a
	// duplicate; an upgrading / receiving node must still boot through it (warn —
	// the runtime keeps the historical two-table behavior) rather than
	// fail-closed-on-load (#1960 class). Commit / commit-check stay strict — a new
	// operator edit that authors a rule-set twice is rejected so the author is
	// told to write it once. Same doctrine as lenientDuplicateNATRuleName.
	lenientDuplicateNATRuleSetName bool

	// lenientSourceNATDuplicateContext (#16607) downgrades the duplicate
	// source-NAT rule-set-context gate (validateSourceNATDuplicateContextAST)
	// from a hard error to a warning on the tolerant load / peer-sync paths.
	// Two differently-named source rule-sets with the same normalised
	// (from, to) context both survive and are concatenated in definition
	// order, so a later rule-set's rules — including a `source-nat off`
	// exemption — are unreachable behind an earlier catch-all. An
	// already-persisted config (or one synced from a peer) may carry such a
	// pair; an upgrading / receiving node must still boot through it (warn —
	// the runtime keeps the historical concatenated behaviour) rather than
	// fail-closed-on-load (#1960 class). Commit / commit-check stay strict.
	lenientSourceNATDuplicateContext bool

	// lenientDuplicateNamesExpanded (#6455 Finding 1) downgrades the
	// POST-expansion duplicate-name gate (validateDuplicateNamesExpandedAST)
	// from a hard error to a warning on the tolerant load / peer-sync paths.
	//
	// It is a separate flag from the three pre-expansion gates it re-runs
	// (#5180 / #5649 / #6454) even though the tolerant profile sets all four
	// together, because the two views detect on different evidence: the
	// pre-expansion gates see what the OPERATOR AUTHORED, this one sees what
	// apply-groups PRODUCED. Folding them onto one flag would mean a future
	// decision to keep authored duplicates strict while tolerating
	// group-produced ones (or the reverse) could not be expressed. Same #1960
	// doctrine as the other three: an already-persisted or peer-synced config
	// carrying a group-authored duplicate must still boot.
	lenientDuplicateNamesExpanded bool

	// lenientNATHostMask (#2173) downgrades the static-NAT / NAT64
	// host-mask gate (validateNATHostMaskStrict) from a hard compile error
	// to a cfg.Warnings entry. Set ONLY on the tolerant load / peer-sync
	// paths (CompileConfigLenient / CompileConfigForNodeLenient): #2132 made
	// the Rust dataplane tolerate the canonical host mask, PR #2167 then
	// hardened it to REJECT a non-host mask, so a config persisted/synced
	// with a non-host static-NAT match/prefix or NAT64 pool address (which
	// an older binary parsed-out silently, or a peer authored) must still
	// BOOT after upgrade (warn) instead of failing closed (#1960). Commit /
	// commit-check stay strict — a new operator edit whose rule the
	// dataplane will silently drop is rejected loudly. The dataplane drops
	// the bad entry independently, so a leniently-loaded config is already
	// inert for that rule. Same doctrine as lenientNATPoolAlarmThreshold.
	lenientNATHostMask bool

	// lenientUnsupportedInterfaceStanzas (#2008 H9/H10, #10293, #12090)
	// downgrades the interface silent-drop gate
	// (validateUnsupportedInterfaceStanzasAST: `interface [unit] mac`,
	// `family inet|inet6 policer arp`, unsupported filter lists/uRPF/policer
	// binds, and unconsumed `filter` / `simple-filter` placements) from a hard
	// error to a warning on tolerant load / peer-sync paths. These spellings
	// already parsed and silently dropped on older binaries, so an
	// already-persisted or peer-synced config must still boot through them
	// (#1960). Commit / commit-check stay strict: a new operator edit that the
	// dataplane cannot honour is rejected instead of silently ignored. Same
	// doctrine as lenientVRRPTrackDuplicates / lenientLogProfileStreamRef.
	lenientUnsupportedInterfaceStanzas bool

	// lenientForwardingFilters (#12090) downgrades the forwarding-options
	// `filter` / `simple-filter` silent-drop gate to a
	// warning on tolerant load / peer-sync paths. These spellings have no
	// compiler or dataplane consumer; old persisted configurations must still
	// boot while new strict commits reject them.
	lenientForwardingFilters bool

	// lenientQinQVLANStack (#5879, #16433) downgrades the canonical
	// per-physical-interface QinQ / stacked-VLAN honesty gate
	// (validateQinQVLANStackAST: an aggregate inner/second VLAN tag spelled
	// `inner-vlan-id` OR `vlan-tags inner`/`inner-*`, or a `vlan-tags`
	// statement that is not exactly `outer <vid>` (#16433), possibly split
	// across statements or contributed by a peer-only group) from a hard
	// error to a warning on the tolerant load
	// / peer-sync paths. The AF_XDP dataplane unwinds a single VLAN tag, so
	// an inner tag was already silently dropped on every binary up to this
	// gate; an already-persisted or peer-synced config may carry one, and an
	// upgrading / receiving node must still boot through it (warn) rather
	// than fail-closed-on-load (#1960 class). Commit / commit-check stay
	// strict — a new operator edit whose stacked-VLAN stack the dataplane
	// cannot honour is rejected loudly. Same doctrine as
	// lenientUnsupportedInterfaceStanzas (#2008 H9/H10), whose QinQ half this
	// gate subsumes.
	lenientQinQVLANStack bool

	// lenientVLANMap (#6178) downgrades the input-vlan-map / output-vlan-map
	// (per-unit VLAN rewrite) honesty gate (validateVLANMapAST) from a hard
	// error to a warning on the tolerant load / peer-sync paths. Neither
	// spelling is in the unit setSchema and neither has a compiler consumer,
	// so a configured VLAN tag push/pop/swap was already silently dropped on
	// every binary up to this gate; an already-persisted or peer-synced
	// config may carry one, and an upgrading / receiving node must still boot
	// through it (warn) rather than fail-closed-on-load (#1960 class). Commit
	// / commit-check stay strict — a new operator edit requesting a rewrite
	// the AF_XDP dataplane cannot perform is rejected loudly rather than
	// silently ignored. Same doctrine as lenientQinQVLANStack (#5879).
	lenientVLANMap bool

	// lenientVlanIDTagging (#14574) downgrades the vlan-id-without-tagging
	// gate (validateVlanIDTaggingAST) from a hard error to a warning on the
	// tolerant load / peer-sync paths. A unit `vlan-id N` with neither
	// `vlan-tagging` nor `flexible-vlan-tagging` on its parent was silently
	// accepted by every binary up to this gate, with the networkd writer
	// placing the addresses on the untagged parent while the dataplane
	// writer created the tagged sub-interface; an already-persisted or
	// peer-synced config may carry one, and an upgrading / receiving node
	// must still boot through it (warn) rather than fail-closed-on-load
	// (#1960 class). Commit / commit-check stay strict. Same doctrine as
	// lenientVLANMap (#6178).
	lenientVlanIDTagging bool

	// lenientRoutingExportRef (#2144) downgrades the routing-export
	// cross-reference gate (validateRoutingExportReferencesStrict) from a
	// hard compile error to a cfg.Warnings entry. Set ONLY on the tolerant
	// load / peer-sync paths (CompileConfigLenient /
	// CompileConfigForNodeLenient): a dynamic-protocol `export`, RIP
	// `redistribute`, BGP group/neighbor `export`, or `routing-options
	// forwarding-table export` naming an undefined policy-statement (or a
	// non-protocol typo) passed commit on every binary up to this gate, so
	// an already-persisted or peer-synced config may carry it; an upgrading
	// / receiving node must still BOOT through it (warn) rather than fail
	// closed (#1960). Commit / commit-check stay strict — a new operator
	// edit whose export FRR would reject, silently no-op, fail open
	// (route-map permit-all), or silently disable ECMP is rejected loudly.
	// The render-path fallbacks keep a leniently-loaded config behaving
	// exactly as it did before this gate. Same doctrine as
	// lenientLogProfileStreamRef.
	lenientRoutingExportRef bool
	// lenientFRRAuthValues (#2889) downgrades the FRR auth-value gate
	// (validateFRRAuthValuesStrict) from a hard compile error to a
	// cfg.Warnings entry. Set ONLY on the tolerant load / peer-sync paths.
	// A BGP neighbor TCP-MD5 password or an OSPF/RIP/IS-IS authentication
	// key containing whitespace cannot be expressed as a single FRR/vtysh
	// token (FRR's command lexer, lib/command_lex.l, tokenizes purely on
	// whitespace and has NO quoted-string and NO rest-of-line token), so it
	// would be split into multiple args at frr.conf load — truncating the
	// secret at the first space or, worse, treating trailing words as extra
	// vtysh arguments. This gate rejects such a value at commit so the
	// operator sees it, instead of a silently-broken authentication setup.
	// Commit / commit-check stay strict; an already-persisted or peer-synced
	// config carrying such a value must still BOOT (warn) per the #1960
	// fail-closed-on-load doctrine — the render path already strips control
	// chars (sanitizeFRRValue) so the malformed line stays inert/single-line.
	// Same doctrine as lenientRoutingExportRef.
	lenientFRRAuthValues bool
	// lenientOSPFMD5KeyID11794 downgrades an invalid compiled OSPF MD5 key-id
	// from a strict commit error to a warning on tolerant load / peer-sync.
	// The FRR render belt independently omits the invalid authentication lines.
	lenientOSPFMD5KeyID11794 bool
	// lenientOSPFAuthKeyPresence14397 downgrades the #14397 OSPF
	// authentication-with-no-key rejection (AuthType md5/simple with every
	// key empty) to a warning on tolerant load / peer-sync. A config an
	// older binary accepted must still BOOT (#1960); the FRR renderer
	// independently omits the keyless-auth interface rather than
	// activating it unauthenticated.
	lenientOSPFAuthKeyPresence14397 bool
	// lenientOSPFKeyLength16628 downgrades the #16628 OSPF key-length
	// rejection (MD5 key >16 bytes, simple-password >8 bytes, which FRR
	// ospfd silently truncates so every frr-reload deletes and
	// re-adds the key) to a warning on the tolerant paths
	// (Store.Load, Store.SyncApply). A config an older binary
	// accepted must still BOOT (#1960); the FRR renderer withholds
	// the over-long key fail-closed instead of rendering a line
	// ospfd truncates forever.
	lenientOSPFKeyLength16628 bool
	// lenientBGPAuthKeyLength19296 downgrades the #19296 BGP authentication-key
	// >80-byte rejection to a warning on tolerant load / peer-sync (#1960);
	// pkg/frr excludes the offending neighbor fail-closed in validNeighbors.
	lenientBGPAuthKeyLength19296 bool
	// lenientISISAuthKeyLength19296 downgrades the #19296 IS-IS
	// authentication-key >254-byte rejection to a warning on tolerant load /
	// peer-sync (#1960); pkg/frr withholds the offending stanza/interface
	// fail-closed.
	lenientISISAuthKeyLength19296 bool
	// lenientOSPFMD5DuplicateKey15935 downgrades a same-ID OSPF MD5
	// restatement with a different key to a warning on tolerant load /
	// peer-sync (#15935); the first key wins deterministically.
	lenientOSPFMD5DuplicateKey15935 bool
	// lenientISISMetric11823 downgrades an invalid compiled IS-IS interface
	// metric to a warning on tolerant load / peer-sync; the FRR renderer
	// independently omits out-of-domain values.
	lenientISISMetric11823 bool
	// lenientBGPPrefixLimit11793 downgrades malformed BGP maximum-prefix values
	// to warnings on tolerant loads. Neighbor overrides with an invalid value
	// leave the inherited group maximum intact.
	lenientBGPPrefixLimit11793 bool
	// lenientBGPSAFI11815 warns and preserves only explicitly supported
	// unicast when loading older/peer-synced configs carrying another SAFI.
	lenientBGPSAFI11815 bool
	// lenientBGPCrossFamily12185 warns and leaves explicit IPv4-unicast on
	// IPv6-addressed peers inert during tolerant load / peer-sync.
	lenientBGPCrossFamily12185 bool
	// lenientRouteFilterMatchTypes (#2525) downgrades the route-filter
	// match-type gate (validateRouteFilterMatchTypesStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit / commit-check
	// path hard-rejects an FRR-unsupported `through` match-type, a
	// malformed / inverted / out-of-range / below-base `prefix-length-range`,
	// an `upto` without a parsed length (#12067), and an unknown match-type
	// such as `orlongerr` (#12538; compact and term-line spellings used to
	// commit it). Before their gates these committed unnoticed: the renderer
	// widened `through` and bad ranges to an open-ended `le maxLen`
	// (pre-#2525) and silently skipped an unknown match-type (pre-#12538).
	// An already-persisted or peer-synced config may therefore carry one; an
	// upgrading / receiving node must still BOOT through it (warn) rather
	// than fail closed (#1960). Rendering is unchanged on the tolerant path:
	// the renderer skips a `through`, bad-range, or unknown match-type entry
	// (match-nothing, fail-closed). Same doctrine as lenientRoutingExportRef.
	lenientRouteFilterMatchTypes bool
	// lenientApplicationSpecs (#2142) downgrades the application-definition
	// port/protocol gate (validateApplicationSpecsStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a `set applications application <name>` whose
	// destination-port / source-port is malformed (non-numeric, out of
	// 1..65535, or an inverted low>high range) or whose protocol token is
	// neither a known name, a junos-* alias, nor a 0..255 number. Such a spec
	// was previously only WARNED (ValidateConfig): commit succeeded, the
	// dataplane app-id compiler skipped the unparsable port (recording the
	// AppID name first, then `continue`-ing past the bad port — a never-match
	// AppID), and a policy referencing it failed CLOSED on permit / fell
	// through OPEN on deny. The tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config carrying a bad app
	// def still BOOTS (#1960 no-brick) — the dataplane independently skips the
	// unparsable port, and the runtime #2124 capability gate
	// (expandUserspacePolicyApplications) refuses a referenced app it cannot
	// represent (the #3261 __unsupported__ sentinel; the helper refuses the
	// snapshot), so a leniently-loaded bad app is inert rather than silently
	// mis-matching. #9525: until then that held only for the drops the
	// expansion could see; config.ApplicationReferenceMatchDrops now names the
	// rest (a port on a non-port protocol, a dropped or misplaced icmp field,
	// a dangling or conflicting match leaf, a discarded direct body). An
	// unrecognized statement is refused only on the #9595 structural line (a
	// constraint-shaped value on an otherwise protocol-wide application, or a
	// set member statement naming a real application); #6524's stray beside a
	// retained constraint stays armed. #9603 also refuses a real Junos
	// application statement xpf does not implement (uuid, rpc-program-number,
	// icmp6-type, ...) whatever its shape, and keeps a misspelling beside a
	// retained constraint as the measured, documented residual.
	// Commit stays strict so the operator's next edit fails loudly. This is an
	// AST/typed-config compile decision and deliberately does NOT live in
	// SchemaValidate (applications stay opaque there). Same doctrine as
	// lenientPolicyMatchAddress / lenientNATHostMask.
	lenientApplicationSpecs bool
	// lenientApplicationNameCollisions (#3339, #12220, #14339, Codex review 080 M07/M08)
	// downgrades the application / application-set name-collision gate
	// (validateApplicationNameCollisionsAST) from a hard compile error to a
	// cfg.Warnings entry. Strict commit / commit-check hard-rejects duplicate or
	// cross-namespace authored names, authored or implicit application-sets
	// shadowing predefined applications, authored applications shadowing
	// predefined application-sets, generated per-term name collisions, and
	// generated names shadowing predefined applications/sets (#14339).
	// On the tolerant path, the existing last-write-wins maps are retained for
	// boot compatibility, but colliding references are recorded and refused
	// during userspace expansion rather than matching an arbitrary winner.
	lenientApplicationNameCollisions bool

	// lenientReservedApplicationNames (#5821, #12048) downgrades the
	// reserved-name gate (validateReservedApplicationNamesStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit / commit-check
	// path hard-rejects a user-defined `applications application <name>` or
	// `application-set <name>` named exactly `UNKNOWN`, the AppID unknown
	// sentinel (ReservedApplicationName), or exactly lowercase `any`, the
	// match-all keyword resolved before named application/application-set
	// lookup. `UNKNOWN` cannot be distinguished from unclassified sessions by
	// `show`/`clear ... application UNKNOWN`; `any` definitions are unreachable
	// because `match application any` always means match-all.
	// This is a NEW fail-closed restriction that can reject a config an older
	// binary accepted, so the tolerant load / peer-sync paths downgrade it to a
	// warning: an already-persisted or peer-synced config carrying the reserved
	// name still BOOTS (#1960 no-brick) rather than bricking a running node on
	// upgrade, while the operator's next commit fails loudly. Same doctrine as
	// lenientApplicationNameCollisions / lenientApplicationSpecs.
	lenientReservedApplicationNames bool

	// lenientFirewallFilterFamilyCollisions (#3884, fable-review-161 F-030)
	// downgrades the firewall-filter cross-family name-collision gate
	// (validateFirewallFilterFamilyCollisionsAST) from a hard compile error to a
	// cfg.Warnings entry. compileFirewall folds every DECLARED filter family
	// except inet6 (inet, any) into ONE name-keyed map (fw.FiltersInet) with an
	// unconditional `dest[name] = filter` write, so a same-name filter authored
	// under a second such family silently OVERWRITES the first — a `discard`
	// filter can be replaced by a same-name accept-all (fail-open). An UNDECLARED
	// token (a typo like `inett`, or a not-yet-modelled family) is QUARANTINED
	// out of BOTH pools (#9883): it neither folds nor collides, and this gate
	// ignores it. Downstream consumers key filters by name within the inet (V4) /
	// inet6 (V6) buckets only, with no family dimension to disambiguate, so the
	// reuse is genuinely ambiguous. The strict commit / commit-check path hard-
	// rejects it; the tolerant load / peer-sync paths downgrade to a warning so
	// an already-persisted or peer-synced config an older binary silently
	// accepted still BOOTS (#1960 no-brick), but #15997 quarantines the
	// colliding name out of BOTH pools (identical effective-form duplicates excepted)
	// instead of keeping the arbitrary last-write-wins winner — warning
	// without poisoning kept a discard-to-accept replacement enforceable.
	// Same doctrine as lenientApplicationNameCollisions.
	lenientFirewallFilterFamilyCollisions bool

	// lenientRoutingInstanceChildTokens (#9323) downgrades the
	// routing-instance child-keyword gate
	// (validateRoutingInstanceChildTokensAST) from a hard compile error to a
	// cfg.Warnings entry. `routing-instances <name>` was open-world at every
	// channel, so a `security nat nat64`, `firewall filter` or entirely bogus
	// subtree nested under an instance committed clean, rendered back in
	// `show configuration`, and compiled to NOTHING. The strict commit /
	// commit-check path hard-rejects it; the tolerant load / peer-sync paths
	// downgrade to a warning so an already-persisted or peer-synced config an
	// older binary silently accepted still BOOTS (#1960 no-brick). Same
	// doctrine as lenientFirewallFilterFamilyCollisions.
	lenientRoutingInstanceChildTokens bool

	// lenientFirewallFilterFamilyAnyMatches (#4296, fable-review-167 F-1
	// residual) downgrades the firewall-filter family-any specific-match gate
	// (validateFirewallFilterFamilyAnyMatchesAST) from a hard compile error to a
	// cfg.Warnings entry. #4287 dual-compiles a `family any` filter into BOTH the
	// inet and inet6 pools; a family-specific match under `family any` (a v4/v6
	// source/destination-address literal or a per-family icmp-type/icmp-code) is
	// then dual-compiled verbatim and can never match the other family — an
	// imperfect v6 under-block. The strict commit / commit-check path hard-rejects
	// it (pointing the operator at family inet/inet6); the tolerant load / peer-
	// sync paths downgrade to a warning so an already-persisted or peer-synced
	// config an older binary silently accepted still BOOTS (#1960 no-brick),
	// keeping the existing dual-compile behavior. Same doctrine as
	// lenientFirewallFilterFamilyCollisions.
	lenientFirewallFilterFamilyAnyMatches bool
	// lenientFilterProtocols (#2175 review) downgrades the firewall-filter
	// `from protocol <token>` gate (validateFilterProtocolsStrict) from a
	// hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a term whose protocol token is neither
	// a known protocol name, a junos-* alias, nor a 0..255 number — the same
	// acceptance set the centralized appid.ProtocolNumber SSOT admits (#2124
	// / #2175). Before this gate such a token was caught only by the
	// dataplane compiler (compileFirewallFilters → validateFilterProtocols),
	// whose error the daemon SWALLOWS (it is not in
	// requiredProtocolGateSentinels, so compileErrorMustAbortApply == false):
	// commit returned SUCCESS, the config was promoted, and the term silently
	// programmed NO protocol match (the pre-#2175 "match protocol 0"
	// surprise). The dataplane gate stays as defense-in-depth; this commit-
	// check gate makes the refusal operator-visible. The tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config carrying a bad token still BOOTS (#1960 no-brick) —
	// the dataplane independently drops the protocol constraint, so a
	// leniently-loaded bad term is inert (it matches without a protocol
	// constraint, never silently "protocol 0"). Same doctrine as
	// lenientApplicationSpecs.
	lenientFilterProtocols bool
	// lenientFilterNextHeaderExt (#14633) downgrades the inet6 next-header
	// extension-header gate (validateFilterNextHeaderExtStrict) to a warning
	// on tolerant load / peer-sync so a persisted config carrying a dead
	// extension-header term still boots (#1960); the Rust snapshot backstop
	// fails that snapshot closed instead of silently forwarding.
	lenientFilterNextHeaderExt bool
	// lenientFilterCrossField (#3723) downgrades the firewall-filter cross-field
	// satisfiability gate (validateFilterCrossFieldStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a term whose `from` block combines a port with a non-port
	// protocol (gre/esp/icmp/...), tcp-flags with a non-TCP protocol, or
	// icmp-type/icmp-code with a non-ICMP protocol (and an icmp-code with no
	// icmp-type, and since #14445 a no-protocol port/tcp-flags + icmp-type/code
	// disjoint pair) — cross-field pairs the dataplane matcher can never
	// satisfy, so a `then discard`/`reject` term silently NEVER matches and
	// the traffic is admitted by the implicit accept (fail-OPEN). The tolerant
	// load / peer-sync
	// paths downgrade to a warning so an already-persisted or peer-synced config
	// carrying such a term still BOOTS (#1960 no-brick); the Rust snapshot
	// builder's UnsatisfiableFilterCrossField backstop then rejects the whole
	// snapshot (fail closed) so the never-match term never silently forwards.
	// Same doctrine as lenientFilterProtocols; mirrors the application
	// cross-field gate (#3373/#3348, lenientApplicationSpecs).
	lenientFilterCrossField bool
	// lenientFilterActions (#2399 finding 032-16) downgrades the
	// firewall-filter `then` action gate (validateFilterActionsStrict) from a
	// hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a term whose `then` block carries a token
	// that is neither a recognized terminating action nor a recognized
	// modifier. The compiler retains that token in UnknownActions and sets the
	// typed action to `discard`, so the tolerant load / peer-sync paths warn
	// without bricking startup while the resulting term fails closed instead
	// of falling through to the implicit accept (#1960 no-brick).
	lenientFilterActions bool
	// lenientFilterMatchValues (#3205, agy-070 #07/#08) downgrades the
	// firewall-filter symbolic-match-value gate (validateFilterMatchValuesStrict)
	// from a hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a term whose icmp-type/icmp-code name or
	// named port could not be resolved to a number. Before this gate such a value
	// was silently dropped: an unresolved icmp-type matched ALL ICMP (policy
	// bypass) and an unresolved named port made a `*-port-except` term match ALL
	// ports (fail open). The tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config still BOOTS (#1960
	// no-brick); the unresolved token is kept verbatim so the dataplane fails
	// CLOSED independently. Same doctrine as lenientFilterActions.
	lenientFilterMatchValues bool
	// lenientFlexMatch (#3203, agy-070 #02/#03/#04) downgrades the
	// firewall-filter flexible-match-range gate (validateFilterFlexMatchStrict)
	// from a hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a term whose byte-offset/bit-length/
	// match-value/match-mask could not be parsed or fell outside the
	// representable range. Before this gate such a token was silently ignored,
	// leaving the field at its zero default — a malformed or >32-bit
	// match-value became 0x0 and the rule matched the WRONG pattern with a clean
	// commit. The tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config still BOOTS (#1960 no-brick).
	// Same doctrine as lenientFilterMatchValues.
	lenientFlexMatch bool
	// lenientFilterPortExcept (#3297) downgrades the firewall-filter
	// positive-vs-except port mutual-exclusion gate
	// (validateFilterPortExceptStrict) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path hard-rejects a
	// term that carries BOTH a positive port match (source-port /
	// destination-port) AND the negated *-port-except list in the SAME
	// direction — Junos treats those as mutually exclusive match families and
	// rejects the term at commit. Before this gate xpf accepted the ambiguous
	// term and the Rust matcher resolved it deterministically as positive-wins
	// (the except side silently dropped) — fail-safe at runtime but a
	// Junos-invalid config accepted with one side of the operator's intent
	// lost. The tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config still BOOTS (#1960 no-brick); the
	// dataplane's positive-wins fallback keeps that direction fail-safe. Same
	// doctrine as lenientFilterMatchValues.
	lenientFilterPortExcept bool
	// lenientFilterAddressExcept (#3359) downgrades the firewall-filter
	// positive-vs-except ADDRESS mutual-exclusion gate
	// (validateFilterAddressExceptStrict) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path hard-rejects a
	// term that mixes a positive address match (a literal source-address /
	// destination-address OR a non-except prefix-list) with an `except`
	// prefix-list in the SAME direction — Junos treats those as mutually
	// exclusive and rejects the term at commit. Before this gate xpf accepted
	// the ambiguous term and the userspace lowering FOLDED the except prefixes
	// into the positive match set (dropping the except modifier) — a silent
	// fail-OPEN for a discard/reject term (#3359). The runtime fold is now
	// positive-wins (the except side ignored, never folded in) so a
	// leniently-loaded term is fail-safe; the tolerant load / peer-sync paths
	// downgrade to a warning so an already-persisted or peer-synced config still
	// BOOTS (#1960 no-brick). Sibling of lenientFilterPortExcept (#3297).
	lenientFilterAddressExcept bool
	// lenientFilterFromMatch (#3307) downgrades the firewall-filter
	// unenforced-`from`-leaf gate (validateFilterFromMatchStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit / commit-check
	// path hard-rejects a term whose `from` block carries a match leaf the
	// dataplane does NOT enforce (ttl / source-mac-address / ip-options /
	// fragment-offset / hop-limit / ...). Before this gate such a leaf passed
	// the opt-in schema gate and was silently dropped by compileFilterFrom (no
	// default arm), so the term enforced a BROADER match than authored — an
	// accept over-permits (fail open), a discard/reject over-drops. The tolerant
	// load / peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config carrying the unsupported leaf still BOOTS (#1960
	// no-brick); the dataplane never represented the leaf, so the term keeps
	// matching without it independently. Same doctrine as lenientFilterActions.
	lenientFilterFromMatch bool
	// lenientFilterAddressLiterals (#3433) downgrades the firewall-filter
	// literal-address gate (validateFilterAddressLiteralsStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a term whose literal source/destination-address is malformed
	// (`10.0.0.0/99`) or of the wrong family for the filter (a v4 CIDR under
	// `family inet6`). Before this gate the bad literal reached the kernel lo0 nft
	// mirror verbatim and failed the atomic load (or left the mirror absent on the
	// lenient path while userspace stayed armed). The tolerant load / peer-sync
	// paths downgrade to a warning so an already-persisted or peer-synced config
	// still BOOTS (#1960 no-brick); the lowering family-filter and the userspace
	// matcher both fail closed for the bad token independently. Same doctrine as
	// lenientFilterFromMatch.
	lenientFilterAddressLiterals bool
	// lenientFilterRoutingInstanceConflict (#3308) downgrades the firewall-filter
	// routing-instance-vs-discard/reject mutual-exclusion gate
	// (validateFilterRoutingInstanceConflictStrict) from a hard compile error to
	// a cfg.Warnings entry. The strict commit / commit-check path hard-rejects a
	// term that co-locates `then routing-instance <x>` with a terminating
	// `then discard` / `then reject` — a contradiction the PBR runtime resolves
	// by ROUTING the packet anyway while logging it as denied (the audit trail
	// lies; fail-open PBR). The tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config still BOOTS (#1960
	// no-brick); the runtime routes-and-mislogs the term independently. Same
	// doctrine as lenientFilterPortExcept.
	lenientFilterRoutingInstanceConflict bool
	// lenientMemberFBFKernelBand (#11321) downgrades the commit gate for FBF
	// attached to a non-forwarding routing-instance member from a strict error
	// to an operator-visible warning on tolerant load / peer-sync. Such a
	// member is VRF-enslaved: kernel l3mdev lookup and the miss terminator run
	// before the PBR rule band, while userspace still honors the FBF override.
	lenientMemberFBFKernelBand bool
	// lenientFilterTerminalConflict (#4375, avo-review-007 H3) downgrades the
	// firewall-filter conflicting-terminal-actions gate
	// (validateFilterTerminalConflictStrict) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path hard-rejects a
	// term that specifies more than one DISTINCT terminating action
	// (accept/reject/discard — mutually exclusive in Junos). Before this gate
	// compileFilterThen wrote each keyword onto the single-valued term.Action
	// (last-write-wins), so a term with `then accept` AND `then reject` silently
	// compiled to whichever came last — an ambiguous config accepted with one
	// side of the operator's intent lost. The tolerant load / peer-sync paths
	// downgrade to a warning so an already-persisted or peer-synced config still
	// BOOTS (#1960 no-brick), and poison each conflicting term to `discard` so
	// last-write-wins cannot install an accidental allow. Sibling of
	// lenientFilterRoutingInstanceConflict (#3308).
	lenientFilterTerminalConflict bool
	// lenientPolicerThenConflict (#8445, #14443) downgrades the policer `then`
	// terminal-vs-marking gate (validateFirewallPolicerThenConflictStrict) from
	// a hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a policer whose `then` carries both
	// `discard` and a marking action, because the single-valued ThenAction
	// keeps only the last one — and with `discard` written first the policer
	// meters and drops nothing, so an authored rate limit is entirely
	// unenforced. The tolerant load / peer-sync paths warn so an
	// already-persisted or peer-synced config still BOOTS (#1960 no-brick),
	// and poison each conflicting policer to `discard`
	// (failClosedPolicerThenConflicts) so the lenient survivor is fail-closed:
	// the snapshot derives DiscardExcess=true and excess traffic is dropped,
	// not metered-and-forwarded. Same doctrine as
	// lenientFilterTerminalConflict.
	lenientPolicerThenConflict bool
	// lenientPolicerUnknownActions (#9882) downgrades the policer `then`
	// unknown-action gate (validateFirewallPolicerUnknownActionsStrict) from
	// a hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a policer whose `then` carries a token
	// that is none of the recognized actions, because the compiler silently
	// dropped the token while ThenAction kept its "discard" default — a typo
	// that over-drops with zero diagnostic. The tolerant load / peer-sync
	// paths warn so an already-persisted or peer-synced config still BOOTS
	// (#1960 no-brick); the "discard" default drives the dataplane exactly
	// as it did before the gate, so a leniently-loaded config is no worse
	// off. Same doctrine as lenientFilterActions (#2399).
	lenientPolicerUnknownActions bool
	// lenientPolicerNameCollision (#15005) downgrades the policer /
	// three-color-policer same-name collision gate
	// (validateFirewallPolicerNameCollisionStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check
	// path hard-rejects a name defined in both namespaces, because the
	// userspace filter compiler loads three-color templates first and
	// silently enforces that meter for `then policer <name>` instead of
	// the single-rate policer. The tolerant load / peer-sync paths warn
	// so an already-persisted or peer-synced config still BOOTS (#1960
	// no-brick); both definitions survive and the dataplane keeps its
	// pre-gate three-color precedence, now visible instead of silent.
	// Same doctrine as lenientPolicerThenConflict.
	lenientPolicerNameCollision bool
	// lenientPolicerMissingLimits (#15125) downgrades the single-rate
	// policer missing-limit gate (validateFirewallPolicerLimitsStrict)
	// from a hard compile error to a cfg.Warnings entry. The strict commit
	// / commit-check path hard-rejects a policer lacking either
	// bandwidth-limit or burst-size-limit, because the missing limit
	// compiles to 0 and the dataplane lowers that to a fail-closed meter
	// dropping all policed traffic. The tolerant load / peer-sync paths
	// warn so an already-persisted or peer-synced config still BOOTS
	// (#1960 no-brick); the 0-limit policer behaves exactly as before.
	// Same doctrine as lenientPolicerUnknownActions.
	lenientPolicerMissingLimits bool
	// lenientPortMirroring15256 (#15256 A85-04, #19199, #19485) downgrades the
	// port-mirroring inline shape gates (unmodelled/unknown statements, zero
	// ingress, empty/malformed ingress/output/rate leaves, conflicting output
	// interfaces, and input rate above math.MaxUint32) to cfg.Warnings entries
	// on tolerant load / peer-sync (#1960).
	lenientPortMirroring15256 bool
	// lenientFilterDSCP (#3309) downgrades the firewall-filter DSCP /
	// traffic-class range gate (validateFilterDSCPStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a `from dscp` / `from traffic-class` match token or a
	// `then dscp` / `then traffic-class` rewrite token that is neither a known
	// code-point name nor an integer 0..63. Before this gate such a token was
	// appended raw and SILENTLY DROPPED by the snapshot builder: a dropped match
	// value left the term matching ALL DSCPs (a policy widening) and a dropped
	// rewrite no-opped. The tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config still BOOTS (#1960
	// no-brick); the snapshot builder drops the bad token independently. Same
	// doctrine as lenientFilterMatchValues.
	lenientFilterDSCP bool
	// lenientNPTv6 (#2240) downgrades the NPTv6 (RFC 6296) validation gate
	// (validateNPTv6Strict) from a hard compile error to a cfg.Warnings entry.
	// The strict commit / commit-check path hard-rejects an NPTv6 static-NAT
	// rule whose `match destination-address` / `then static-nat nptv6-prefix` is
	// unparseable, not a /48 or /64, has mismatched prefix lengths, or is
	// non-IPv6. Before this gate such a rule was only WARNED by the dataplane
	// compiler (compileNPTv6 logged + `continue`d) and then DeleteStaleNPTv6
	// tore down the working translation entries of the valid subset's
	// predecessors — a fail-OPEN that silently disabled a working translation on
	// a typo. The tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config carrying a bad NPTv6 rule still
	// BOOTS (#1960 no-brick) — the Rust helper's #2240 backstop
	// (Nptv6State::try_from_snapshots) rejects the snapshot at apply, so the
	// preflight keeps the previous live state and a leniently-loaded bad config
	// is inert. Commit stays strict so the operator's next edit fails loudly.
	// Same doctrine as lenientNATHostMask.
	lenientNPTv6 bool
	// lenientVRFOverlapPBR (#7924) downgrades the NARROW cross-tenant
	// session-collision gate from a hard compile error to a cfg.Warnings entry.
	//
	// The strict commit path rejects ONLY the combination that is already
	// silently wrong: overlapping L3 across distinct routing-instances AND a PBR
	// `then routing-instance` term. That pairing is a live cross-tenant policy
	// bypass — the established-session fast path short-circuits BEFORE
	// ingress_route_table_override, so a second flow sharing a 5-tuple inherits
	// the first flow's cached egress, NAT and POLICY decision across a tenant
	// boundary.
	//
	// Plain VRF overlap with no PBR steering keeps its warning and still
	// commits; overlapping address space is the primary reason VRFs exist and a
	// broad reject would break designs that work correctly today.
	//
	// The tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config still BOOTS (#1960 no-brick) —
	// rejecting here would brick a node on a config its peer already accepted,
	// which is a worse outcome than the collision this gate exists to stop.
	// Commit stays strict so the operator's next edit fails loudly. Same
	// doctrine as lenientNPTv6.
	lenientVRFOverlapPBR bool
	// lenientNAT64Prefix (#3886) downgrades the NAT64 `prefix` /96 commit gate
	// (validateNAT64PrefixStrict) from a hard compile error to a cfg.Warnings
	// entry. The strict commit / commit-check path hard-rejects a NAT64
	// rule-set prefix that is not an IPv6 `<address>/96` (a non-/96 length, a
	// missing/garbage mask, or a non-IPv6 address). Before this gate such a
	// prefix committed green, then the Rust Nat64State::try_from_snapshots
	// /96-integrity check aborted the WHOLE forwarding rebuild without
	// publishing — freezing the dataplane at the last-good snapshot so every
	// later commit silently stopped taking effect. The tolerant load / peer-sync
	// paths downgrade to a warning so an already-persisted or peer-synced config
	// carrying a bad NAT64 prefix still BOOTS (#1960 no-brick) — the helper's own
	// try_from_snapshots backstop keeps the previous live state, so a
	// leniently-loaded bad prefix is inert. Commit stays strict so the operator's
	// next edit fails loudly. Same doctrine as lenientNPTv6.
	lenientNAT64Prefix bool
	// lenientNATPoolOverlap (#5144) downgrades the source-NAT / NAT64
	// external-tuple overlap gate (validateNATPoolExternalTupleOverlapStrict)
	// from a hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path rejects overlapping independent source-NAT / NAT64
	// allocators (differently-named pools, a source pool shared with NAT64, or
	// NAT64 rule-sets sharing addresses) and duplicate members within one pool.
	// Tolerant load / peer-sync still boots older configurations (#1960). The
	// dataplane now deduplicates overlapping members within one pool (#10700),
	// but separate allocators with overlapping addresses still install and can
	// collide, so the warning retains that caveat. Commit stays strict so the
	// operator's next edit fails loudly. Same doctrine as lenientNPTv6.
	lenientNATPoolOverlap bool
	// lenientFirewallRefs (#2217) downgrades, from a hard compile error
	// to a cfg.Warnings entry, exactly these gates (the #17153 AST
	// guard test asserts this list stays complete): the firewall-filter
	// term cross-reference gates `then policer <name>` (Finding A,
	// validateFirewallPolicerReferencesStrict) and `then routing-instance
	// <name>` FBF (Finding C, validateFirewallRoutingInstanceReferencesStrict),
	// validateFirewallPrefixListReferencesStrict,
	// validateFirewallPrefixListEntriesStrict,
	// validateFirewallFilterReferencesStrict,
	// validateFilterRoutingInstanceDirectionStrict,
	// validateFirewallUnknownChildrenStrict,
	// validateFirewallNamelessTermsAST12526 (pre-walk),
	// validateNATSourceAddressNameReferencesStrict,
	// validateStaticNATThenTargetStrict,
	// validateStaticNATInetTargetStrict,
	// validateStaticNATMatchAddressesStrict,
	// validateStaticNATSelectedMatchAddressStrict,
	// validateStaticNATSingleTargetStrict and
	// validateProxyARPAddressesStrict. Both originally-named references were
	// previously unvalidated: a dangling policer silently never rate-limited
	// (fail-open) and a dangling FBF routing-instance silently blackholed /
	// fell through to the default table. The strict commit / commit-check path
	// hard-rejects so the typo is operator-visible; the tolerant load /
	// peer-sync paths warn so an already-persisted or peer-synced config still
	// BOOTS (#1960 fail-closed-on-load class) — the dataplane behaves as it did
	// before (term unpoliced / steered to a missing table), so a leniently-
	// loaded config is no worse than before the gate. Same doctrine as
	// lenientRoutingExportRef.
	lenientFirewallRefs bool
	// lenientLo0IPv4Fragment19333 (#19333) downgrades the IPv4 lo0 input filter
	// `from is-fragment` gate (validateLo0IPv4FragmentStrict) from a hard
	// compile error to a cfg.Warnings entry. Linux IPv4 defragmentation runs
	// before NF_INET_LOCAL_IN, so the kernel lo0 input mirror (`inet xpf_lo0`,
	// pkg/nftables/netlink_lo0.go) refuses any IPv4 `is-fragment` term
	// atomically (#13955). Strict commit / commit-check hard-rejects before
	// promotion and peer-sync; tolerant load / peer-sync warns (#1960 no-brick)
	// while `applyLo0Filter` keeps its fail-closed refusal, cold-boot fence,
	// and early input barrier until repaired.
	lenientLo0IPv4Fragment19333 bool
	// lenientLo0IPv6Fragment19334 (#19334) downgrades the IPv6 lo0 input filter
	// `from is-fragment` gate (validateLo0IPv6FragmentStrict) from a hard
	// compile error to a cfg.Warnings entry. xpf's inet-table conntrack rules
	// enable nf_defrag_ipv6 at PREROUTING priority -400 before NF_INET_LOCAL_IN
	// (stripping extension header 44 from multi-fragment datagrams), and
	// presence-only `exthdr frag exists` would also violate #14631 trailing-only
	// semantics on offset-0 first/atomic fragments, so `inet xpf_lo0` refuses
	// any IPv6 `is-fragment` term atomically (#19334). Strict commit /
	// commit-check hard-rejects before promotion and peer-sync; tolerant load /
	// peer-sync warns (#1960 no-brick) while `applyLo0Filter` keeps its
	// fail-closed refusal, cold-boot fence, and early input barrier until
	// repaired.
	lenientLo0IPv6Fragment19334     bool
	lenientLo0UnsupportedMatch19989 bool
	// lenientFlowServerTemplateRef (#2461) downgrades the per-flow-server
	// NetFlow v9 / IPFIX template cross-reference gate
	// (validateFlowServerTemplateReferencesStrict) from a hard compile
	// error to a cfg.Warnings entry. A flow-server `version9 { template
	// <name> }` / `version-ipfix { template <name> }` (or the flat
	// `version9-template` / `version-ipfix-template`) reference that names
	// no defined `services flow-monitoring` template was previously
	// unvalidated: the live exporter ignored the reference and silently
	// used the first map-iteration template, so a collector received a
	// template (timeouts / export-extensions) it never requested and the
	// choice flipped nondeterministically across restarts. The strict
	// commit / commit-check path hard-rejects so the typo is operator-
	// visible; the tolerant load / peer-sync paths warn so an already-
	// persisted or peer-synced config carrying a dangling reference still
	// BOOTS (#1960 fail-closed-on-load class) — the resolver drops a group
	// whose template is undefined, so a leniently-loaded config exports
	// nothing for that collector rather than the wrong template. Same
	// doctrine as lenientLogProfileStreamRef.
	lenientFlowServerTemplateRef bool
	// lenientSamplingInstanceConflicts (#2462) downgrades the
	// multi-sampling-instance conflict gate
	// (validateSamplingInstanceConflictsStrict) from a hard compile error to
	// a cfg.Warnings entry. Two `forwarding-options sampling instance` blocks
	// that each export the SAME (export-version, address-family) pair are
	// genuinely ambiguous — there is no per-interface sampling-instance
	// selector, so a flow of that family cannot be attributed to one instance
	// — and were previously silently flattened into one global policy (one
	// map-order-dependent rate, one merged collector set; flows from instance
	// A reaching instance B's collectors). The strict commit / commit-check
	// path hard-rejects so the operator sees it; the tolerant load / peer-sync
	// paths warn so an already-persisted or peer-synced config still BOOTS
	// (#1960) — the resolver still emits both instances' independent
	// ExportConfigs, so eligible flows duplicate to both instances rather than
	// bricking the load. Same doctrine as lenientFlowServerTemplateRef.
	lenientSamplingInstanceConflicts bool
	// lenientSamplingInputRate (#5244) downgrades the sampling instance
	// input-rate lower-bound gate (validateSamplingInputRateStrict) from a
	// hard compile error to a cfg.Warnings entry. A negative
	// `forwarding-options sampling instance <name> input rate` was previously
	// stored unchecked: the flow exporter's 1-in-N gate (`SamplingRate > 1`)
	// then silently ignored the configured ratio and exported every eligible
	// flow, and the retired eBPF cast would wrap it into a huge divisor. The
	// strict commit / commit-check path hard-rejects so the typo is operator-
	// visible; the tolerant load / peer-sync paths warn so an already-persisted
	// or peer-synced config authored by a pre-guard version still BOOTS (#1960)
	// — the userspace snapshot builder clamps `rate <= 0 -> 1`, so a leniently-
	// loaded negative rate runs safely as sample-all. Same doctrine as
	// lenientSamplingInstanceConflicts.
	lenientSamplingInputRate bool
	// lenientPortMirroringIngressAlias15651 (#15651) downgrades the
	// post-section port-mirroring aliased-ingress gate
	// (validatePortMirroringIngressAliasStrict) to a cfg.Warnings entry on
	// tolerant load / peer-sync (#1960); the userspace builder's scoped
	// duplicate check still scope-drops the second claimant at runtime.
	lenientPortMirroringIngressAlias15651 bool
	// lenientPortMirroringIngressDefined19202 (#19202) downgrades the
	// post-section port-mirroring ingress-interface definedness gate
	// (validatePortMirroringIngressInterfaceDefinedStrict) to a cfg.Warnings
	// entry on tolerant load / peer-sync (#1960); an already-persisted or
	// peer-synced config still boots and the mirror builder skips the
	// unresolved input interface at runtime.
	lenientPortMirroringIngressDefined19202 bool
	// lenientPortMirroringOutputRequired19485 (#19485) downgrades the
	// post-merge port-mirroring missing-output gate
	// (validatePortMirroringOutputRequired19485) to a cfg.Warnings entry on
	// tolerant load / peer-sync (#1960); an already-persisted or peer-synced
	// config still boots while PortMirroringInstanceExcludedReason drops the
	// instance fail-closed and show surfaces annotate it.
	lenientPortMirroringOutputRequired19485 bool
	// lenientPortMirroringOutputDefined19485 (#19485) downgrades the
	// post-section port-mirroring output-interface definedness gate
	// (validatePortMirroringOutputInterfaceDefinedStrict) to a cfg.Warnings
	// entry on tolerant load / peer-sync (#1960); an already-persisted or
	// peer-synced config still boots while buildMirrorConfigSnapshots drops
	// the instance with a MirrorExclusion when the output has no ifindex.
	lenientPortMirroringOutputDefined19485 bool
	// lenientSamplingSourceAddress (#11445) downgrades invalid sampling flow
	// export source-address literals or family mismatches to warnings during
	// tolerant load / peer-sync. Strict commit rejects them because the
	// transport cannot bind a malformed or address-family-incompatible source.
	// Non-local but valid sources remain a separate advisory in ValidateConfig.
	lenientSamplingSourceAddress bool
	// lenientFamilyMembers17196 (#17196) downgrades the shared-extractor
	// unknown-family diagnostic at the three non-firewall tops
	// (interfaces unit family, forwarding-options family,
	// forwarding-options sampling instance family) from a hard compile
	// error to a cfg.Warnings entry on tolerant load / peer-sync. An
	// unknown member (empty-Keys child, undeclared token, or undeclared
	// residue on a structured member) compiles to nothing in every
	// case — the compiler installs nothing for it on either path — so a
	// leniently-loaded malformed persisted/synced config still BOOTS
	// (#1960) while strict commit rejects the typo. Same doctrine as
	// lenientSamplingInstanceConflicts.
	lenientFamilyMembers17196 bool
	// lenientSSHKnownHosts16770 (#16770) downgrades an invalid
	// ssh-known-hosts host/key (unknown type, type/key mismatch,
	// wildcard/malformed host) to a warning on tolerant load / peer-sync
	// (#1960); the daemon renderer still skips it and, when every entry
	// is invalid, removes the managed file so stale trust is revoked.
	lenientSSHKnownHosts16770 bool
	// lenientFlowExportSeconds (#6769, #19509) downgrades the flow-export
	// template `seconds` range gate (validateFlowExportSecondsStrict) from a
	// hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path rejects a `template-refresh-rate` /
	// `flow-active-timeout` / `flow-inactive-timeout` above MaxDurationSeconds
	// (int64 nanosecond wrap -> sub-second ticker flood, #6769) and rejects a
	// positive `flow-inactive-timeout` below MinFlowInactiveTimeoutSeconds (15s,
	// #19509: races the 10s/13s userspace BPF session-mirror refresh + 1s poll).
	// The tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config still BOOTS (#1960 no-brick);
	// behaviour there is safe regardless, because `flowexport.secondsToDuration`
	// and `flowexport.inactiveSecondsToDuration` fall back to the defaults for
	// out-of-range values. Same doctrine as lenientSamplingInputRate.
	lenientFlowExportSeconds bool
	// lenientApplicationSetMembers (#2217 Finding B) downgrades the
	// application-set member cross-reference gate
	// (validateApplicationSetMembersStrict) from a hard compile error to a
	// cfg.Warnings entry. An application-set member referencing neither a
	// defined application (user / junos-* predefined) nor a defined nested
	// application-set was previously unvalidated: a policy matching such a set
	// silently failed to match the intended traffic (the unresolved member
	// never matches — an effective no-op term, fail-open). The strict commit /
	// commit-check path hard-rejects; the tolerant load / peer-sync paths warn
	// so an already-persisted or peer-synced config carrying a dangling member
	// still BOOTS (#1960) — the dataplane drops the unresolved member
	// independently, so it is already inert. Same doctrine as
	// lenientApplicationSpecs.
	lenientApplicationSetMembers bool
	// lenientPolicyMatchApplications (#3144) downgrades the policy
	// match-application definedness gate
	// (validatePolicyMatchApplicationsStrict) from a hard compile error to a
	// cfg.Warnings entry. A security-policy `match application <name>` token
	// resolving to no predefined junos-* application, no user-defined
	// application, and no application-set was previously only WARNED at commit
	// — yet the userspace capability gate resolves the same name set and
	// REFUSES to arm security policies for an unknown name, silently disarming
	// the firewall's allow/deny path (a commit/apply split, fail-open). The
	// strict commit / commit-check path hard-rejects so the typo is
	// operator-visible; the tolerant load / peer-sync paths warn so an
	// already-persisted or peer-synced config that an older binary accepted
	// still BOOTS (#1960) — the dataplane independently refuses such a policy,
	// so a leniently-loaded bad config is no worse off, now flagged. Same
	// doctrine as lenientApplicationSetMembers.
	lenientPolicyMatchApplications bool
	// lenientNATMatchApplications (#3434, Codex audit 095 H07/H08) downgrades
	// the source/destination-NAT match-application definedness gate
	// (validateNATMatchApplicationsStrict) from a hard compile error to a
	// cfg.Warnings entry. A NAT `match application <name>` token resolving to
	// no predefined junos-* application, no user-defined application, and no
	// non-empty application-set was previously unvalidated — yet the DNAT
	// snapshot builder then fell through to a wildcard match-all term
	// (protocol="" + destination-port 0) and published the pool VIP for EVERY
	// flow to the destination (a fail-open wildcard translation; the NAT
	// sibling of #3144/#3146). The strict commit / commit-check path
	// hard-rejects so the typo is operator-visible; the tolerant load /
	// peer-sync paths warn so an already-persisted or peer-synced config that
	// an older binary accepted still BOOTS (#1960) — the dataplane now
	// independently fails such a rule closed (never-match term), so a
	// leniently-loaded bad config is no worse off, now flagged. Same doctrine
	// as lenientPolicyMatchApplications.
	lenientNATMatchApplications bool
	// lenientPolicyMatchAddressSetMembers (#3149, folds #3147) downgrades the
	// policy match address-set member / empty-set gate
	// (validatePolicyMatchAddressSetMembersStrict) from a hard compile error to
	// a cfg.Warnings entry. A security-policy source/destination address naming
	// a DEFINED address-book entry whose (recursive) members dangle, or that is
	// a defined-but-EMPTY address-set / prefix-less address, was previously only
	// WARNED at commit — yet the runtime address representability check
	// (nameRepresentable in pkg/dataplane/userspace/policies_representable.go)
	// returns false for the same name and the userspace snapshot poisons the
	// policy, silently disarming
	// the firewall's allow/deny path (a commit/apply split, fail-open; the
	// address-book sibling of #3144/#3146). The strict commit / commit-check
	// path hard-rejects so the gap is operator-visible; the tolerant load /
	// peer-sync paths warn so an already-persisted or peer-synced config that an
	// older binary accepted still BOOTS (#1960) — the dataplane independently
	// refuses such a policy, so a leniently-loaded bad config is no worse off,
	// now flagged. Same doctrine as lenientPolicyMatchApplications.
	lenientPolicyMatchAddressSetMembers bool
	// lenientPolicyExpandedRuleCount (#14353, extends #13921; #16560)
	// downgrades the policy expanded-rule-count gate
	// (validatePolicyExpandedRuleCountStrict — total
	// MaxTotalPolicyRuleExpansion and MaxPolicySets; no per-set cap) from a
	// hard compile error to a cfg.Warnings entry. A config whose
	// application expansion overflows the runtime policy-ID namespace or
	// the total expansion ceiling was previously rejected only at
	// dataplane apply (walkPolicyRuleSlots), after a green commit. The
	// strict commit / commit-check path hard-rejects; the tolerant load /
	// peer-sync paths warn so an already-persisted config still BOOTS
	// (#1960) — the dataplane independently fails the snapshot build and
	// retains the previous snapshot, so a leniently-loaded bad config is
	// no worse off, now flagged. Same doctrine as
	// lenientPolicyMatchApplications.
	lenientPolicyExpandedRuleCount bool

	// lenientAddressSetMembersDefined (#9490/#11822) downgrades the address-set
	// member gate (validateAddressSetMembersDefinedStrict) to a warning on the
	// tolerant load / peer-sync paths, so a persisted config an older binary
	// accepted still boots (#1960). Unknown member statements are recorded and
	// poison the set's runtime expansion; dangling references already fail
	// closed at the resolver.
	lenientAddressSetMembersDefined bool
	// lenientRibGroupRefs (#2226) downgrades the rib-group import-rib
	// cross-reference gate (validateRibGroupImportRibReferencesStrict) from a
	// hard compile error to a cfg.Warnings entry. An `import-rib` naming a rib
	// that resolves to no real routing table (a typo, a non-existent instance,
	// or unparseable garbage) was previously unvalidated: the applier mapped
	// the unresolvable name to a bare table 0, which differs from any
	// instance's (>= 100) source table, so it spuriously installed an `ip rule
	// from all lookup <sourceTable>` — a silent mis-leak of the source table
	// into the main lookup. The strict commit / commit-check path hard-rejects
	// so the typo is operator-visible; the tolerant load / peer-sync paths warn
	// so an already-persisted or peer-synced config carrying a dangling
	// import-rib still BOOTS (#1960) — the applier's resolveRibTable ok=false
	// guard skips the phantom rib and installs no rule, so a leniently-loaded
	// config is already inert. Same doctrine as lenientRoutingExportRef.
	lenientRibGroupRefs bool
	// lenientRibGroupImportPolicy (#11314) downgrades an unsupported RIB-group
	// import-policy rejection to a warning on tolerant loads. The existing
	// runtime cannot apply the policy, so the warning names the possible
	// over-broad leak while preserving the no-brick load/peer-sync contract.
	lenientRibGroupImportPolicy bool
	// lenientGlobalInterfaceRoutesRibGroup (#11311) downgrades the unsupported
	// global main-to-instance connected-route import gate to a warning on
	// tolerant loads, so a previously persisted config remains bootable.
	lenientGlobalInterfaceRoutesRibGroup bool
	// lenientInstanceRibGroupRefs keeps a dangling per-instance selector
	// bootable on tolerant loads; ValidateConfig emits the named warning in
	// the tail phase.
	lenientInstanceRibGroupRefs bool
	// lenientNextTableRefs (#5693) downgrades the next-table target
	// definedness gate (validateNextTableTargetReferencesStrict) from a hard
	// compile error to a cfg.Warnings entry. A static route whose
	// `next-table <target>` names an undefined routing-instance was previously
	// unvalidated: the applier resolved the target through a name→table-id map
	// built only from defined instances, missed, warned, and skipped the rule,
	// so the inter-VRF leak silently never happened. The strict commit /
	// commit-check path hard-rejects so the typo is operator-visible; the
	// tolerant load / peer-sync paths warn so an already-persisted or peer-
	// synced config carrying a dangling next-table still BOOTS (#1960) — the
	// applier's tableIDs !ok guard keeps it inert. Same doctrine as
	// lenientRibGroupRefs.
	lenientNextTableRefs bool
	// lenientForwardingInstanceProtocols (#9409) downgrades the
	// forwarding-instance protocols gate
	// (validateForwardingInstanceProtocolsStrict) from a hard compile error to
	// a cfg.Warnings entry. `protocols` under `instance-type forwarding` was
	// accepted on all four config channels and then rendered into the GLOBAL
	// FRR instance, because the assembler clears VRFName for a forwarding
	// instance (correct for statics, which need `table <id>`) and the protocol
	// renderer reads an empty VRFName as "the master table". The strict commit /
	// commit-check path hard-rejects so the unsupported composition is
	// operator-visible; the tolerant load / peer-sync paths warn so an
	// already-persisted or peer-synced config carrying it still BOOTS (#1960) —
	// assembleFRRConfig DROPS a forwarding instance's protocols rather than
	// merging them, so a leniently-loaded config is already inert. Same
	// doctrine as lenientNextTableRefs.
	lenientForwardingInstanceProtocols bool
	// lenientForwardingInstanceMembers (#11312) warns for legacy or peer-synced
	// forwarding members. The userspace maps leave those interfaces in the
	// default domain, matching the daemon's no-VRF binding behavior.
	lenientForwardingInstanceMembers bool

	// lenientProtocolInterfaceMembership11310 downgrades global/RI protocol
	// interface ownership mismatches to warnings during tolerant loading. The
	// strict commit and commit-check paths reject the same cross-scope refs.
	lenientProtocolInterfaceMembership11310 bool
	// lenientOSPFAreaInterface11400 downgrades interfaces assigned to multiple
	// OSPF areas to warnings on tolerant loads. The renderer retains the first
	// area's membership and drops later conflicting activations.
	lenientOSPFAreaInterface11400 bool
	// lenientDHCPRelayDHCPv6 (#9553) downgrades validateDHCPRelayDHCPv6AST from
	// a hard compile error to a cfg.Warnings entry. The implemented RFC 8415
	// subset is compiled into the typed DHCPv6 relay configuration and excluded
	// from the DHCPv4 compiler. This gate keeps incomplete or unsupported
	// DHCPv6 children operator-visible: strict commit / commit-check rejects
	// them, while tolerant load / peer-sync paths warn so a persisted or
	// peer-synced config still BOOTS (#1960). The typed compiler installs only
	// supported scalar Interface-ID values; warned modifiers and descendants
	// remain inert rather than becoming literal Option-18 bytes.
	lenientDHCPRelayDHCPv6 bool
	// lenientDHCPRelayV4Config downgrades invalid DHCPv4 server-group and
	// active-server-group references to warnings on tolerant load / peer-sync.
	lenientDHCPRelayV4Config bool
	// lenientDHCPRelayChildTokens (#9552) downgrades
	// validateDHCPRelayChildTokensAST from a hard compile error to a cfg.Warnings
	// entry on the tolerant load / peer-sync paths, so a persisted or peer-synced
	// config carrying an undeclared dhcp-relay child still BOOTS (#1960). The
	// child is inert either way: compileDHCPRelay reads only server-group and
	// group.
	lenientDHCPRelayChildTokens bool
	// lenientApplicationsLevelChildren16459 (#16459) downgrades
	// validateApplicationsLevelChildrenAST16459 from a hard compile error
	// to a cfg.Warnings entry on the tolerant load / peer-sync paths, so a
	// persisted or peer-synced config carrying an undeclared `applications`
	// child (a misspelt `application`/`application-set` keyword) still
	// BOOTS (#1960). The child is inert either way: compileApplications
	// reads only `application` and `application-set`.
	lenientApplicationsLevelChildren16459 bool
	// lenientIPMonThenChildren16712 (#16712) downgrades
	// validateIPMonThenChildrenAST16712 from a hard compile error to a
	// cfg.Warnings entry on the tolerant load / peer-sync paths, so a
	// persisted or peer-synced config carrying an undeclared
	// `services ip-monitoring policy <p> then` child (the Junos
	// `then interface <if> enable|disable` action, or a typo) still
	// BOOTS (#1960). The child is inert either way:
	// compileIPMonitoring reads only `preferred-route` under `then`.
	lenientIPMonThenChildren16712 bool
	// lenientRoutingRuleWindows (#5854) downgrades the next-table / rib-group
	// ip-rule admission-cap gate (validateRoutingRuleWindowsStrict) from a hard
	// compile error to a cfg.Warnings entry. The runtime applier caps admitted
	// rules separately from priority assignment: 100 next-table rules (including
	// ingress-interface expansion) and 1000 rib-group connected-prefix rules.
	// Over-limit routes used to be silently skipped, so a config could commit
	// while claiming routes the kernel never programs (blackhole / asymmetric
	// routing). The strict commit / commit-check path hard-rejects so the
	// over-subscription is operator-visible; tolerant load / peer-sync paths warn
	// so an already-committed or peer-synced over-limit config still BOOTS (#1960).
	// Same doctrine as lenientNextTableRefs.
	lenientRoutingRuleWindows bool
	// lenientPolicyRouteMapSeq (#5701) downgrades the route-map
	// sequence-number overflow gate (validatePolicyRouteMapSequenceBoundStrict)
	// from a hard compile error to a cfg.Warnings entry. A policy-statement
	// whose per-term Cartesian expansion exceeds the FRR route-map
	// sequence-number ceiling (1..65535, step 10) renders a `route-map` line
	// past seq 65535 that FRR rejects, poisoning the whole vtysh-batched
	// frr-reload. The strict commit / commit-check path hard-rejects so the
	// oversized policy is operator-visible; the tolerant load / peer-sync paths
	// warn so an already-persisted or peer-synced config still BOOTS (#1960) —
	// the renderer's generatePolicyOptions SKIPS an over-ceiling policy, so a
	// leniently-loaded config renders nothing for it rather than poisoning the
	// reload. Same doctrine as lenientNextTableRefs.
	lenientPolicyRouteMapSeq bool
	// lenientPolicyNextAction11780 downgrades malformed or contradictory
	// routing-policy `then next policy` actions to a warning on tolerant loads.
	lenientPolicyNextAction11780 bool
	// lenientPolicyDefaultConflict14433 downgrades the statement-level
	// conflicting-default gate (#14433) to a warning on tolerant loads;
	// the conflicting statement fails closed to reject.
	lenientPolicyDefaultConflict14433 bool
	// lenientPolicyFromUnknown11779 downgrades the routing-policy unsupported-
	// `from`-leaf gate to a warning on tolerant loads; matching fails closed by
	// changing any affected term to reject.
	lenientPolicyFromUnknown11779 bool
	// lenientRoutingPolicyProtocols16577 (#16577) downgrades the routing-
	// policy `from protocol` value-domain gate
	// (validateRoutingPolicyProtocolsStrict, #7121) to a warning on tolerant
	// loads; the offending term is poisoned to reject so the renderer omits
	// its unknown `match source-protocol` line. Junos ospf3/ospf2 are NOT
	// downgraded — they alias to ospf6/ospf in FRRRoutingProtocolKeyword and
	// strict-commit. Same #1960 doctrine as lenientPolicyFromUnknown11779.
	lenientRoutingPolicyProtocols16577 bool
	// lenientRoutingTermTerminalConflict (#14425) downgrades the routing
	// policy-statement term conflicting-terminal-action gate to a warning
	// on tolerant loads; conflicting terms fail closed to reject.
	lenientRoutingTermTerminalConflict bool
	// lenientRouteDispositionConflict (#5633) downgrades the static-route
	// disposition-conflict gate (validateStaticRouteDispositionConflictStrict)
	// from a hard compile error to a cfg.Warnings entry. Repeated same-prefix
	// static-route `set` lines merge into a single StaticRoute
	// (compileStaticRoutes) with appended next-hops and sticky terminal /
	// next-table fields. Aliases split between bare static and inet6.0 lists
	// are folded before routing gates; merged routes carrying multiple
	// dispositions and cross-list competing next-table targets are rejected
	// instead of publishing contradictory actions or duplicate leaks.
	// hard-rejects so the contradiction is operator-visible; the tolerant load /
	// peer-sync paths warn so an already-persisted or peer-synced config still
	// BOOTS (#1960) — the dataplane resolves the deterministic disposition
	// precedence (discard > next-table > next-hop). Same doctrine as
	// lenientNextTableRefs.
	lenientRouteDispositionConflict bool
	// lenientStaticNextHopFamily (#9820/#11421) downgrades the static-route
	// next-hop family gate (validateStaticNextHopFamilyStrict) from a hard
	// compile error to a cfg.Warnings entry. A gateway from the other family
	// either cannot render under FRR's route grammar or is RFC5549-valid but
	// cannot be represented by the userspace FIB. Strict commit rejects both;
	// tolerant load / peer-sync warns so the config still BOOTS (#1960), while
	// the shared exclusion omits the route from FRR/helper snapshots and its
	// reason is visible on config-backed show surfaces.
	lenientStaticNextHopFamily bool
	// lenientStaticRouteCIDRMaskSpelling (#12507) downgrades the
	// helper-refused static-route mask gate (staticRouteHelperRefusedMaskSpellings)
	// to one cfg.Warnings entry per spelling. The route is NOT excluded: a
	// published "/008" destination fails the helper snapshot closed, which is
	// fail-closed for a discard/reject route, and the snapshot refusal stamps
	// report it.
	lenientStaticRouteCIDRMaskSpelling bool
	// lenientGenerateRoutePolicy (#11456) downgrades an unsupported
	// contributing-route policy on `routing-options generate route` from a
	// strict compile error to a cfg.Warnings entry. xpf has no policy evaluator
	// or complete contributor feed; both FRR and userspace fail closed by
	// omitting policy-bearing aggregates. The tolerant load / peer-sync path
	// preserves already-persisted configuration while warning (#1960).
	lenientGenerateRoutePolicy bool
	// lenientGenerateRoutePrefix (#15658) downgrades a malformed or
	// helper-refused generate-route prefix from a strict compile error
	// to cfg.Warnings entries. The route is NOT excluded on the tolerant
	// path: a published malformed prefix fails the helper snapshot closed
	// (RouteDestinationUnparseable), fail-closed for a blackhole.
	lenientGenerateRoutePrefix bool
	// lenientStaticRoutePrefix downgrades an invalid static-route
	// destination (staticRouteInvalidPrefixes: garbage, bare IP, or
	// whitespace-padded CIDR) from a strict compile error to
	// cfg.Warnings entries. Mirrors lenientGenerateRoutePrefix
	// (#15658): the route is kept on the tolerant path so a persisted
	// malformed destination fails the helper snapshot closed.
	lenientStaticRoutePrefix bool
	// lenientDHCPStaticBindings (#2243 review) downgrades the DHCP-server
	// static (fixed/reserved) host-binding gate (validateDHCPStaticBindingsStrict)
	// from a hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a binding whose fixed-address is malformed,
	// family-mismatched, outside the enclosing pool subnet, or duplicates another
	// binding's MAC/address in the same pool. The tolerant load / peer-sync paths
	// downgrade to a warning so an already-persisted or peer-synced config
	// carrying a bad binding still BOOTS (#1960 no-brick) — without the gate the
	// whole config-load HARD-REJECTED, unlike every sibling validator. The Kea
	// renderer skips an empty/unparseable binding independently (and canonicalizes
	// the MAC), so a leniently-loaded bad binding is inert. Same doctrine as
	// lenientPolicyMatchAddress.
	lenientDHCPStaticBindings bool
	// lenientDHCPPoolSubnets (#9785) downgrades the duplicate pool-subnet gate
	// (validateDHCPPoolSubnetsUniqueStrict) to a cfg.Warnings entry on the
	// tolerant load / peer-sync paths, so a persisted config carrying two pools
	// with one subnet still boots (#1960). The Kea renderer skips the later
	// pool, so Kea still loads.
	lenientDHCPPoolSubnets bool
	// lenientDHCPPoolValues (#14601) downgrades the pool subnet /
	// address-range / router / dns-server gate
	// (validateDHCPPoolValuesStrict) to a cfg.Warnings entry on the
	// tolerant load / peer-sync paths, so a persisted config carrying a
	// Kea-refused pool value still boots (#1960). The strict commit /
	// commit-check path hard-rejects it: Kea refuses the whole rendered
	// file for one bad pool value and stops serving every pool of the
	// family.
	lenientDHCPPoolValues bool
	// lenientDHCPGroupInterfaces (#15028) downgrades the duplicate
	// resolved-interface gate (validateDHCPGroupInterfacesUniqueStrict)
	// to a cfg.Warnings entry on the tolerant load / peer-sync paths, so
	// a persisted config carrying two group interface refs that resolve
	// to one kernel device still boots (#1960). The strict commit /
	// commit-check path hard-rejects it: Kea refuses the duplicate in
	// the rendered interfaces list and stops serving every pool of the
	// family. The Kea renderer de-duplicates the list, so Kea still
	// loads on the tolerant path.
	lenientDHCPGroupInterfaces bool
	// lenientDHCPServerIfaceRef (#15206) downgrades the undeclared
	// group-interface-ref gate (validateDHCPServerInterfaceRefStrict)
	// to a cfg.Warnings entry on the tolerant load / peer-sync paths, so
	// a persisted config carrying a DHCP-server group ref that names no
	// configured interface or unit still boots (#1960). The strict
	// commit / commit-check path hard-rejects it: the ref renders into
	// Kea's interfaces-config as a device the kernel does not have, Kea
	// refuses the whole rendered file, and every pool of the family
	// stops serving.
	lenientDHCPServerIfaceRef bool
	// lenientDHCPServerRelayOverlap (#16694) downgrades the DHCP
	// server/relay same-device gate
	// (validateDHCPServerRelayOverlapStrict) to a cfg.Warnings entry on
	// the tolerant load / peer-sync paths, so a persisted config with
	// the same resolved device in both a server group and a relay group
	// still boots (#1960). The strict commit / commit-check path
	// hard-rejects it: Kea and the relay bind the same UDP port on that
	// device and whichever starts second serves nothing there.
	lenientDHCPServerRelayOverlap bool
	// lenientWireguardPeers (#1434 multi-peer) downgrades the WireGuard
	// per-peer gate (validateWireguardPeersStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check
	// path hard-rejects a WG tunnel with zero peers, a duplicate peer
	// pubkey, a malformed (non-64-hex) pubkey/PSK, or endpoint-bearing
	// peers that disagree on outer transport family (one UDP socket = one
	// outer family). The tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config still BOOTS
	// (#1960 no-brick) — the Rust hydrate path independently drops a WG
	// row with a malformed key (hydrate_wg_identity) and the engine
	// reconcile is dup-pubkey-safe, so a leniently-loaded bad config is
	// inert. Same doctrine as lenientNATHostMask.
	lenientWireguardPeers bool
	// lenientWireguardRoutingInstance (#9909) downgrades the unsupported
	// WireGuard routing-instance scope gate from a hard compile error to a
	// warning and removes the affected tunnel from the tolerant compiled
	// config. This keeps persisted / peer-synced configs bootable without
	// allowing a VRF-bound inner device to pair with a main-table outer UDP
	// socket. The strict commit / commit-check path refuses until #1434 S6
	// provides the VRF-fd binding mechanism.
	lenientWireguardRoutingInstance bool
	// lenientTunnelOuterFamily (#5162) downgrades the non-WireGuard tunnel
	// outer-family cross-field gate (validateTunnelOuterFamilyStrict) from a
	// hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a GRE/IPIP tunnel whose outer source
	// and destination are different address families (a mixed pair commits
	// clean but the dataplane silently drops every encapsulated packet). The
	// tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config still BOOTS (#1960 no-brick) —
	// the Rust populate_tunnel_endpoints independently skips a mixed-family
	// non-WG row (fail-closed with a loud eprintln), so a leniently-loaded
	// bad tunnel is inert. Same doctrine as lenientWireguardPeers.
	lenientTunnelOuterFamily bool
	// lenientGreDuplicateOuter (#10654) downgrades the duplicate-GRE-outer
	// gate (validateGreDuplicateOuterStrict) from a hard compile error to
	// a cfg.Warnings entry. Two GRE tunnels sharing an identical outer
	// (source, destination, key) triple are ambiguous at decap — the Rust
	// lookup returns the first key-matching endpoint in snapshot order, so
	// every inbound frame is attributed to whichever endpoint sorts first.
	// The strict commit / commit-check path hard-rejects the duplicate; the
	// tolerant load / peer-sync paths warn so an already-persisted or
	// peer-synced config still BOOTS (#1960 no-brick) — the Go snapshot
	// builder drops the later-sorting duplicate loudly, so the snapshot
	// carries one row per triple and the leniently-loaded tunnel is inert
	// rather than ambiguously attributed. Same doctrine as
	// lenientTunnelOuterFamily.
	lenientGreDuplicateOuter bool
	// lenientWireguardListenPortCollision (#16531) downgrades the
	// duplicate-WireGuard-listen-socket gate
	// (validateWireguardListenPortCollisionStrict) from a hard compile
	// error to a cfg.Warnings entry. Two WG endpoints whose listen
	// sockets collide (same port in one instance, or default plus any
	// VRF) cannot both bind — the second control thread fails with
	// EADDRINUSE and respawns forever — so the strict commit /
	// commit-check path hard-rejects naming both tunnels. The tolerant
	// load / peer-sync paths warn so an already-persisted config still
	// BOOTS (#1960 no-brick); the colliding tunnel stays inert at
	// runtime (its bind fails) rather than sharing a socket. Same
	// doctrine as lenientGreDuplicateOuter.
	lenientWireguardListenPortCollision bool

	// lenientIpipTunnelMode (#4785 half 1) downgrades the IPIP-unimplemented
	// gate (validateIpipTunnelUnimplementedStrict) from a hard compile error to
	// a cfg.Warnings entry. IPIP has no userspace decap stage and no egress
	// encap arm — the endpoint is never entered into gre_decap_index and the
	// egress dispatcher's TunnelKind::Unknown arm drops — so a `mode ipip`
	// tunnel is created and passes NO traffic in either direction. The strict
	// commit / commit-check path hard-rejects so an unimplemented feature fails
	// loudly instead of succeeding into a blackhole; the tolerant load /
	// peer-sync paths warn so a config an OLDER binary accepted (it was only an
	// advisory before this gate) still BOOTS (#1960) — the runtime's own
	// fail-closed arms keep the tunnel inert either way. Same doctrine as
	// lenientTunnelOuterFamily.
	//
	// #6861 F3 — "load / peer-sync" is NOT the whole set of readers, and the
	// omission is a trap for whoever tightens this next. The peer-effective
	// commit gate (ValidatePeerEffectiveStrict, compiler_peer_effective.go)
	// also compiles LENIENTLY, from a STRICT commit path, on purpose: it must
	// MODEL the standby's tolerant SyncApply ingest before applying its own
	// strict subjects to the resulting *Config. That makes this leniency
	// load-bearing in the opposite direction from how the paragraph above
	// reads. Set it false and CompileConfigForNodeLenient starts returning an
	// error for exactly the configs the peer gate exists to catch;
	// ValidatePeerEffectiveStrict's `err != nil -> return nil` arm swallows it,
	// and the gate silently stops rejecting peer-only dead tunnels. Any
	// tightening here must be reviewed against that call site, not only
	// against Store.Load and Store.SyncApply.
	lenientIpipTunnelMode bool
	// lenientPolicyZoneRefs (#2401) downgrades the security-policy
	// zone-pair reference gate (validatePolicyZoneReferencesStrict) from a
	// hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a `from-zone`/`to-zone` policy stanza
	// that names a security zone the config never defines. ValidateConfig
	// only WARNED on this, so the commit succeeded with an unenforceable
	// rule. The tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config carrying a stale zone reference
	// still BOOTS the daemon (#1960 no-brick: the management plane stays
	// alive so the operator can fix it). The dataplane is independently
	// hardened to fail CLOSED on such a snapshot: since #3402 the Rust
	// integrity preflight rejects the WHOLE snapshot
	// (SnapshotIntegrityError::UnresolvableZoneReference) rather than dropping
	// the unindexed rule and letting its zone pair fall through to the default
	// action (a silent fail-OPEN under permit-all, a blackhole under
	// deny-all). The previous good dataplane state is retained (a fresh boot
	// keeps the default-deny PolicyState), so a leniently-loaded bad config
	// cannot silently un-enforce a configured rule. Same doctrine as
	// lenientPolicyMatchAddress.
	lenientPolicyZoneRefs bool
	// lenientZoneCount (#2391, cap SUPERSEDED by #3075) downgrades the security-
	// zone count cap gate (validateZoneCountStrict) from a hard compile error to
	// a cfg.Warnings entry. After #3075 the cap is a pigeonhole belt: a config
	// cannot define more than MaxUsableZoneID (65533) distinct zones in the u16
	// stable-name-hash space. The tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config an older binary
	// accepted still BOOTS (#1960 no-brick). Same doctrine as lenientPolicyZoneRefs.
	lenientZoneCount bool
	// lenientWebManagementAuth (#4047, fable-161 F-155) downgrades the
	// web-management REST-auth gate (validateWebManagementAuthStrict) from a hard
	// compile error to a cfg.Warnings entry. The REST/config API is unauthenticated
	// unless `system services web-management api-auth` is configured; binding it to
	// a non-loopback address (`web-management http|https interface <mgmt-if>`)
	// without api-auth exposes the mutating config endpoints (set / commit /
	// rollback / system action) to the network. The strict commit / commit-check
	// path hard-rejects such a config; the tolerant load / peer-sync paths downgrade
	// to a warning so an already-persisted or peer-synced config an older binary
	// accepted still BOOTS (#1960 no-brick). The daemon's runtime bind path
	// independently clamps a non-loopback + no-auth bind back to loopback (part B,
	// daemon_run.go), so a leniently-loaded vulnerable config is not left exposed.
	// Same doctrine as lenientZoneCount.
	lenientWebManagementAuth bool
	// lenientZoneIDCollision (#3075) downgrades the stable-zone-id collision
	// gate (validateZoneIDCollisionAST) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path hard-rejects a
	// config whose two zone names fold to the same StableZoneID — the later-
	// sorting zone would otherwise be dropped by the dataplane and its
	// interfaces fall back to the wrong / unknown zone. The tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or peer-
	// synced config still BOOTS (#1960 no-brick) — the dataplane independently
	// fails closed on the unresolvable later-folding zone, so a leniently-loaded
	// colliding config is inert on that zone rather than mis-attributed. Same
	// doctrine as lenientZoneCount; mirrors the #1873 tunnel-id gate's
	// strict/lenient split.
	lenientZoneIDCollision bool
	// lenientRoutingInstanceTableIDCollision (#3855) downgrades the stable
	// routing-instance table-id collision gate
	// (validateRoutingInstanceTableIDCollisionAST) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path hard-rejects a
	// config whose two routing-instance names fold to the same kernel table (two
	// VRFs on one table = a cross-VRF route leak). The tolerant load / peer-sync
	// paths downgrade to a warning so an already-persisted or peer-synced config
	// still BOOTS (#1960 no-brick); compileRoutingInstances then QUARANTINES the
	// later-sorting instance so the two never actually share a table. Same
	// doctrine as lenientZoneIDCollision; mirrors the #3075 / #1873 id gates.
	lenientRoutingInstanceTableIDCollision bool
	// lenientReservedRoutingInstanceName (#9622) skips the reserved
	// routing-instance name gate (validateReservedRoutingInstanceNamesAST).
	// Strict commit rejects an instance named for a daemon-reserved VRF (the
	// management VRF). The tolerant load / peer-sync paths skip the gate so an
	// already-persisted config still BOOTS (#1960 no-brick), and
	// compileRoutingInstances quarantines the instance with the one warning
	// that reports it.
	lenientReservedRoutingInstanceName bool
	// lenientRoutingInstanceKernelName (#11391) skips the strict derived VRF
	// device-name gate. Tolerant load and peer-sync quarantine an invalid name
	// only for instances that would create a vrf-<name> device; forwarding
	// instances create no VRF device and remain active.
	lenientRoutingInstanceKernelName bool
	// lenientBridgeDomainKernelName (#16792) skips the strict derived bridge
	// device-name gate. Tolerant load and peer-sync quarantine an invalid name
	// in compileBridgeDomains; every bridge domain creates a br-<name> device.
	lenientBridgeDomainKernelName bool
	// lenientAddressBookNames (#3061, narrowed in #4340) downgrades the
	// address-book / zone name gate (validateAddressBookEntryNamesStrict) from a
	// hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects only an address-book entry name that begins
	// with the reserved `zone-local/` prefix (global or zone-local address /
	// address-set) or a security-zone name that contains `/` — the two invariants
	// that keep the synthetic `zone-local/<zone>/<name>` internal name
	// (resolveZoneLocalAddressBooks) collision-proof. A `/` elsewhere in an entry
	// name (net_10.0.0.0/8, the #4340 prefix-in-name convention) is accepted. The
	// tolerant load / peer-sync paths downgrade the reject to a warning so an
	// already-persisted config an older binary accepted still BOOTS (#1960
	// no-brick); the fold's no-clobber guard keeps such a config from silently
	// overwriting an operator entry. Same doctrine as lenientZoneCount.
	lenientAddressBookNames bool
	// lenientReservedZoneLocalRefs (#16554) downgrades the reserved
	// `zone-local/` reference-token gate
	// (validateReservedZoneLocalRefTokensStrict) to a warning on the tolerant
	// load / peer-sync paths. The strict commit / commit-check path rejects
	// any authored policy, global-policy, NAT, NAT64, static-NAT prefix-name,
	// or address-set-member token beginning with the reserved prefix, checked
	// on the pristine books before the zone-local fold. The tolerant path
	// keeps the config bootable (#1960) but poisons the offenders
	// (poisonReservedZoneLocalRefs16554) so a cross-zone binding never
	// enforces another zone's zone-local object. Same doctrine as
	// lenientAddressBookNames.
	lenientReservedZoneLocalRefs bool
	// lenientReservedAddressNames (#9523) downgrades the reserved address-name
	// gate (validateReservedAddressNamesStrict) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path rejects an
	// address-book address or address-set (global or zone-local) or a
	// dynamic-address address-name named after a policy match-all keyword
	// (`any`, `any4`, `any6`, `any-ipv4`, `any-ipv6`). The tolerant load /
	// peer-sync paths keep the object with a warning (#1960 no-brick); the
	// keyword still matches every address there, because every resolver asks
	// IsPolicyAddressWildcardKeyword before it looks the token up as a name.
	// Same doctrine as lenientReservedZoneNames.
	lenientReservedAddressNames bool
	// lenientHelperStateFile (#10769 d05-F6) downgrades the helper
	// state-file gate (validateHelperStateFileStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// rejects reserved reset-gate/identity aliases and control/derived-socket
	// equality. The tolerant load / peer-sync paths keep the value with a
	// warning (#1960 no-brick); the runtime reset sweeps refuse reserved
	// targets regardless. Same doctrine as lenientAddressBookNames.
	lenientHelperStateFile bool
	// lenientHelperControlSocket (#19556) downgrades the helper control-socket
	// gate (validateHelperControlSocketStrict) from a hard compile error to a
	// cfg.Warnings entry on tolerant load / peer-sync (#1960 no-brick); runtime
	// preflightHelperPaths protects the running generation regardless.
	lenientHelperControlSocket bool
	// lenientAddressBookNameCollision (#5676) downgrades the same-name
	// `address` + `address-set` collision gate
	// (validateAddressBookNameCollisionStrict) from a hard compile error to a
	// cfg.Warnings entry. An address book (global or zone-local) that defines
	// the SAME name as BOTH a plain `address` and an `address-set` was
	// previously unvalidated — the two kinds share one operator-visible
	// namespace but are stored in separate maps, so a userspace policy resolver
	// silently selected the plain address and dropped the set's other members,
	// changing which traffic a permit/deny rule covers. The strict commit /
	// commit-check path hard-rejects the ambiguity. Tolerant load / peer-sync
	// keeps the config bootable (#1960) but records colliding names so any policy
	// reference is refused with the unsupported-address sentinel and rejection
	// mirror. Same doctrine as lenientAddressBookNames.
	lenientAddressBookNameCollision bool
	// lenientAddressBookDuplicatePrefix (#14967) downgrades the duplicate-
	// prefix gate (validateAddressBookDuplicatePrefixStrict) from a hard
	// compile error to a cfg.Warnings entry. An address book entry authored
	// with two distinct prefixes was previously folded last-wins /
	// first-group-wins with no diagnostic, so a policy enforced an
	// arbitrarily chosen subset. The strict commit / commit-check path
	// hard-rejects the ambiguity. Tolerant load / peer-sync keeps the
	// config bootable (#1960) but UsableValue refuses the entry so every
	// resolver fails closed. Same doctrine as lenientAddressBookNameCollision.
	lenientAddressBookDuplicatePrefix bool
	// lenientNamedAddressBookAttach15672 (#15672) downgrades the
	// named-book attachment gate (validateNamedAddressBookAttachStrict)
	// to a warning on tolerant load / peer-sync; conflicting entries are
	// quarantined via CollidingNames so references fail closed.
	lenientNamedAddressBookAttach15672 bool
	// lenientScopedGlobalZoneLocal16596 (#16596) downgrades the scoped-global
	// zone-local address gate (validateScopedGlobalZoneLocalRefsStrict) from
	// a hard compile error to a cfg.Warnings entry. Junos requires
	// global-policy addresses to be defined in the global address book, so a
	// single-zone scoped global whose token is defined only in that zone's
	// (attached or inline) book — the #3287 extension xpf used to honour —
	// is rejected at strict commit. The tolerant load / peer-sync paths keep
	// an already-persisted config bootable (#1960 no-brick) but poison the
	// referencing policy (LenientContentDropped) so the zone-local object is
	// never enforced as the global policy's meaning. Same doctrine as
	// lenientAddressBookNameCollision.
	lenientScopedGlobalZoneLocal16596 bool
	// lenientZoneInterfaceMembership (#3072) downgrades the zone-interface
	// membership gate (validateZoneInterfaceMembershipStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit / commit-check
	// path hard-rejects a config that assigns the same interface to more than
	// one security zone. Lenient load and peer-sync paths warn so an older
	// config still BOOTS (#1960 no-brick), but the runtime omits each contested
	// logical interface key from InterfaceZoneMap. Neither zone receives an
	// owner claim for that key, preventing order-dependent policy selection.
	// Same doctrine as lenientPolicyZoneRefs.
	lenientZoneInterfaceMembership bool
	// lenientFabricZoneRoutingInstance (#11061) downgrades the strict rejection
	// of a security zone spanning multiple routing instances to an operator
	// warning on tolerant load / peer-sync. The dataplane cannot infer an RI
	// from a zone stamp, so these legacy configs fail closed for fabric ingress.
	lenientFabricZoneRoutingInstance bool
	// lenientZoneInterfaceDefined (ps-review-002 F6, #4515) downgrades the
	// zone-interface DEFINED gate (validateZoneInterfaceDefinedStrict) from a
	// hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a `security zones security-zone <z>
	// interfaces <if>` entry that names an interface which is neither configured
	// under `interfaces` nor a daemon-materialized dynamic interface (lo0 / an
	// IPsec secure-tunnel bind-interface) — Junos rejects such a zone member,
	// whereas xpf previously only warned then compiled it (the runtime brings the
	// absent interface DOWN, so it is fail-closed but silent). The tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config an older binary accepted still BOOTS (#1960 no-brick);
	// on that path behavior is unchanged (the unresolved member carries no
	// traffic), just with an operator-visible warning. The reference set is the
	// GENEROUS zoneReferenceableInterfaceBases union (lo0 + IPsec secure-tunnel
	// bases + every configured interface) so the promotion cannot false-reject a
	// legitimate dynamic-interface reference (the #4191 over-rejection class).
	// Same doctrine as lenientZoneInterfaceMembership.
	lenientZoneInterfaceDefined bool
	// lenientZoneWhiteListDefined19202 (#19202) downgrades the security-zone
	// white-list address-book definedness gate (validateZoneWhiteListDefinedStrict)
	// to a cfg.Warnings entry on tolerant load / peer-sync (#1960); an
	// already-persisted or peer-synced config still boots and white-list
	// remains accepted-only (#15670).
	lenientZoneWhiteListDefined19202 bool
	// lenientZoneInterfacesNonEmpty (#6525) downgrades the zone-interfaces
	// NON-EMPTY gate (validateZoneInterfacesNonEmptyStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a `security zones security-zone <z> interfaces` stanza that
	// carries content yet contributes ZERO members — the shape the hierarchical
	// compact-leaf spelling `interfaces ge-0/0/1.0;` used to produce, where the
	// member name sat on the stanza's own Keys tail that compileZones never
	// read. Such a zone binds no interface: the dataplane leaves the interface
	// with Zone == "" (UserspaceBoundLinuxInterfaces skips it, so it is never
	// AF_XDP-bound) and every policy naming the zone applies to nothing, while
	// the two gates above pass VACUOUSLY over the empty member set. The tolerant
	// load / peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config an older binary accepted still BOOTS (#1960 no-brick) —
	// on that path behavior is unchanged (the stanza contributed no members
	// before this gate existed and still contributes none), just with an
	// operator-visible warning. Same doctrine as lenientZoneInterfaceDefined.
	lenientZoneInterfacesNonEmpty bool

	// lenientNestedZonePair (#7523) downgrades the nested
	// `from-zone X { to-zone Y { ... } }` rejection to a warning on the
	// tolerant Load / SyncApply ingress. The shape compiled to nothing before
	// this gate existed and still compiles to nothing, so a leniently-loaded
	// config enforces exactly what it enforced before -- the #1960 no-brick
	// contract. Strict on the operator commit path, where the point is to stop
	// the operator BELIEVING the policy is in force.
	lenientNestedZonePair bool
	// lenientZoneInterfacePackedTail (#6735) downgrades the zone-interfaces
	// PACKED-TAIL gate (validateZoneInterfacePackedTailStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit / commit-check
	// path hard-rejects a `security zones security-zone <z> interfaces` stanza
	// in which `host-inbound-traffic` appears on a member's Keys with further
	// tokens AFTER it. The lexer strips brackets (#2419), so the bracket member
	// list `[ a host-inbound-traffic b ]` and the packed body
	// `a host-inbound-traffic system-services ssh` are structurally identical by
	// the time the compiler sees them, and their readings disagree about zone
	// membership: the truncator keeps only the names BEFORE the keyword, so the
	// first loses member `b` (left with Zone == "", never dataplane-bound, no
	// policy naming the zone applies to it) and the second loses the whole
	// override. The tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config an older binary accepted still
	// BOOTS (#1960 no-brick) — on that path behavior is unchanged (the trailing
	// tokens were dropped before this gate existed and still are), just with an
	// operator-visible warning naming what was lost. Same doctrine as
	// lenientZoneInterfacesNonEmpty.
	lenientZoneInterfacePackedTail bool
	// lenientHostInboundTokens (#3200/#12219) selects tolerant handling for
	// unknown tokens and retained zone-level children. For token values, the
	// strict path rejects system-services / protocols entries outside the
	// recognized SSOT (host_inbound_tokens.go), which could otherwise make the
	// nftables kernel mirror and Rust AF_XDP classifier enforce inconsistently.
	// Tolerant loads retain historical enforcement and warn about unknown
	// tokens; retained unknown children are likewise reported instead of being
	// silently discarded. The full-admit-except gate has a separate flag so
	// neither diagnostic masks the other.
	lenientHostInboundTokens bool
	// lenientHostInboundFullAdmitExcept downgrades inert known `except`
	// exclusions under `any-service` from a strict error to one warning per
	// affected host-inbound stanza. It is separate from lenientHostInboundTokens
	// so every unknown-token diagnostic can also be reported on tolerant loads.
	lenientHostInboundFullAdmitExcept bool
	// lenientHostInboundManagedMulticast downgrades enabled managed routing
	// protocols without effective per-zone host-inbound admission from a strict
	// commit error to a warning on tolerant loads / peer sync. The dataplane
	// still denies that multicast until the operator adds the matching token.
	lenientHostInboundManagedMulticast bool
	// lenientDuplicateHostLocalAddress (#3718 Option B) downgrades the
	// duplicate host-local-address gate (validateDuplicateHostLocalAddressStrict)
	// from a hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a firewall-local address (interface address
	// or VRRP VIP) that is host-inbound-reachable from more than one security
	// zone with DIFFERING host-inbound service/protocol sets — the kernel
	// host-inbound nftables chain matches destination address only (no ingress
	// predicate), so the admission verdict for such an address is decided
	// order-dependently by whichever zone sorts first, and can disagree with the
	// ingress-scoped userspace-dp path (split-brain). The tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config an older binary accepted still BOOTS (#1960 no-brick);
	// on that path the ambiguity is NOT self-healing, so the runtime reporter
	// (dataplane/userspace.AmbiguousHostInboundAddresses) and the
	// xpf_host_inbound_ambiguous_addresses metric are the operator's signal. Same
	// doctrine as lenientZoneInterfaceMembership.
	lenientDuplicateHostLocalAddress bool
	// lenientClusterAuthKey (#6611) downgrades the cluster control-channel
	// authentication gate (validateClusterAuthKeyStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a `chassis cluster` with no `authentication-key`: the
	// fabric gRPC listener (#4357), the heartbeat (#4326) and the session-sync
	// channel (#4369) all authenticate with that one PSK and all three
	// deliberately fail OPEN when it is absent, so an unkeyed cluster runs its
	// entire control channel unauthenticated. The tolerant load / peer-sync
	// paths downgrade to a warning so a cluster that was already unkeyed
	// before this gate existed still BOOTS after the upgrade (#1960 no-brick)
	// — that is the migration path. NOTE the grace is no longer uniform: #5078
	// removed dual-accept from SESSION SYNC, so a keyed node now rejects an
	// unkeyed peer's connection outright. The heartbeat and fabric gRPC
	// channels still dual-accept, so the cluster does not drop, but keying one
	// node at a time takes SESSION SYNC DOWN until both nodes are keyed and
	// both have restarted (a connection only picks the key up on a new
	// handshake). See pkg/cluster/README.md -> "Rolling it onto a live unkeyed
	// cluster", which marks the old one-node-at-a-time sequence STALE (#6881).
	// Same doctrine as lenientChassisRG.
	lenientClusterAuthKey bool
	// lenientDestNATAddresses (#2396) downgrades the destination-NAT
	// destination-address gate (validateDestinationNATAddressesStrict) from a
	// hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a DNAT rule whose `match
	// destination-address` resolves to NO parseable host IP at all — every
	// configured destination is malformed/empty. The Go snapshot builder skips
	// each unparseable destination (#2395) and the Rust DNAT table `continue`s
	// on a destination it cannot parse, so such a rule emits NO table entry and
	// silently translates NOTHING — an operator who fat-fingered the only
	// destination gets a committed-but-inert rule with no feedback (the #2396
	// (c) silent-drop). Hard-rejecting it at commit makes the mistake visible.
	// The tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config carrying a bad destination still
	// BOOTS (#1960 no-brick) — the dataplane drops the rule independently, so a
	// leniently-loaded bad config is inert. Same doctrine as
	// lenientPolicyZoneRefs / lenientNATHostMask.
	lenientDestNATAddresses bool
	// lenientNATUndefinedZone (#15001/#16008) downgrades the NAT
	// undefined-zone gate (validateNATUndefinedZoneStrict) to a warning
	// on tolerant load / peer-sync (#1960 no-brick). Strict commit
	// rejects a source-NAT from/to zone, destination-NAT from zone, or
	// static-NAT from zone naming no configured zone; tolerant loads
	// warn and record the rule-sets in
	// cfg.LenientNATUndefinedZoneRuleSets so dataplane compileNAT and
	// the userspace snapshot builders skip them instead of aborting
	// every apply or shipping a never-match row.
	lenientNATUndefinedZone  bool
	lenientNATUndefinedScope bool // #15278 tolerant downgrade
	// lenientLoginUserClassRef (#15717) downgrades the post-compile
	// login-class gate (validateLoginUserClassReferencesStrict) to a
	// warning on tolerant load / peer-sync (#1960 no-brick). Strict
	// commit rejects a `system login user <n> class <c>` whose class is
	// neither built-in nor defined in the effective (post-expansion)
	// config — e.g. defined only in an un-applied group, which the
	// permissive schema-refs union (#1319 PR 3) lets through. Tolerant
	// loads keep the user stanza and warn: the runtime already denies
	// an unknown class at every authorization check, so behaviour is
	// unchanged and the box still boots.
	lenientLoginUserClassRef bool
	// lenientNATMatchAddressLiterals (#7145) downgrades the NAT match-address
	// literal gate (validateNATMatchAddressLiteralsStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a source / destination / static NAT rule whose literal
	// `match source-address` (any kind) or `match destination-address` (source
	// kind) carries a value the dataplane cannot parse. Before #7145 those four
	// (kind x leaf) slots had NO parse gate at all, while the sibling slot in
	// the SAME rule — destination-NAT and static-NAT `match
	// destination-address` — rejected the identical value (#3228 / #3206): one
	// operator typo, opposite verdicts depending on which slot it landed in.
	// The values reach the wire verbatim and each Rust consumer drops what it
	// cannot parse while keeping the rule CONSTRAINED, so a malformed entry
	// narrows the rule and an all-malformed list makes it match NOTHING —
	// visible only as a bounded NAT parse-error counter. The tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config carrying a malformed prefix still BOOTS (#1960
	// no-brick), and the value is deliberately KEPT in the compiled config on
	// that path: dropping it Go-side would empty an all-malformed list, clear
	// the Rust `*_constrained` flag and collapse the rule to MATCH-ANY, turning
	// a fail-closed break into a fail-open one. Same doctrine as
	// lenientDestNATAddresses.
	lenientNATMatchAddressLiterals bool
	// lenientRPMSourceAddress (#2492) downgrades the RPM test
	// source-address gate (validateRPMSourceAddressStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects an RPM test whose `source-address`
	// is non-empty but unparseable, or whose source address-family does
	// not match an IP-literal target. A malformed source silently turns
	// the tcp-ping/http-get probe dialer into a wildcard/kernel-chosen
	// source bind (net.ParseIP -> nil -> TCPAddr{IP:nil}), so the probe
	// measures the DEFAULT uplink instead of the pinned source path and
	// publishes PASS/FAIL for the wrong path — and RPM feeds
	// event-options / ip-monitoring failover. The tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config carrying a bad source still BOOTS (#1960
	// no-brick); the runtime probeDialer guard returns ErrProbeSetup for
	// the same malformed source, so the leniently-loaded test HOLDS
	// state rather than actuating routes off a wildcard measurement.
	// Same doctrine as lenientDestNATAddresses / lenientNATHostMask.
	lenientRPMSourceAddress bool
	// lenientRPMLinkLocalZone (#2494) downgrades the bare-link-local RPM
	// target gate (validateRPMLinkLocalZoneStrict) from a hard compile
	// error to a cfg.Warnings entry. An IPv6 link-local target with no
	// `%zone` and no destination-interface has no egress-link scope, so
	// the kernel cannot pick the link and the probe is dead. Strict on
	// commit / commit-check (hard reject so the gap is operator-visible);
	// lenient on load / peer-sync (warn — #1960 no-brick; the runtime
	// probeICMP guard returns ErrProbeSetup for the same scopeless
	// link-local, so the leniently-loaded test HOLDS state rather than
	// actuating off a dead measurement). Same doctrine as
	// lenientRPMSourceAddress.
	lenientRPMLinkLocalZone bool
	// lenientRPMHTTPGetScheme (#2495) downgrades the http-get target
	// scheme gate (validateRPMHTTPGetSchemeStrict) from a hard compile
	// error to a cfg.Warnings entry. An http-get target that carries a
	// scheme other than http/https (ftp://, gopher://, …) makes
	// http.NewRequestWithContext error before a packet is sent, so the
	// probe never runs and publishes a permanent FAIL into event-options
	// / ip-monitoring failover. Strict on commit / commit-check (hard
	// reject so the bad scheme is operator-visible); lenient on load /
	// peer-sync (warn — #1960 no-brick; the runtime canonicalizeHTTPTarget
	// guard returns the same error for the bad scheme, so the
	// leniently-loaded test HOLDS state rather than actuating off a probe
	// that can never run). Same doctrine as lenientRPMLinkLocalZone.
	lenientRPMHTTPGetScheme bool
	// lenientRPMRoutingInstance (#2496/#16629) downgrades the RPM test
	// routing-instance cross-reference gate
	// (validateRPMRoutingInstanceStrict) from a hard compile error to a
	// cfg.Warnings entry. An RPM test whose `routing-instance` names a
	// nonexistent instance — or a forwarding instance, which has no VRF
	// device — makes the runtime bind the probe DATA socket to
	// a synthesized vrf-<name> device (SO_BINDTODEVICE) that does not exist
	// → ENODEV → the probe never sends a packet and the test HOLDS its
	// state forever (no PASS, no FAIL), starving any event-options /
	// ip-monitoring policy keyed off it of a failover signal. Strict on
	// commit / commit-check (hard reject so the typo is operator-visible);
	// lenient on load / peer-sync (warn — #1960 no-brick; the runtime bind
	// returns ENODEV for the same instance, so the leniently-
	// loaded test HOLDS state rather than actuating off a dead measurement).
	// Same doctrine as lenientRPMHTTPGetScheme.
	lenientRPMRoutingInstance bool
	// lenientRPMDestinationInterface (#19339) downgrades the RPM test
	// destination-interface cross-reference gate
	// (validateRPMDestinationInterfaceStrict) from a hard compile error to a
	// cfg.Warnings entry so an already-persisted or peer-synced config
	// referencing an undeclared interface or logical unit still BOOTS (#1960
	// no-brick); the runtime bind returns ENODEV and holds state. Same
	// doctrine as lenientRPMRoutingInstance.
	lenientRPMDestinationInterface bool
	// lenientBGPNeighborPeerAS (#2963) downgrades the BGP neighbor peer-as
	// gate (validateBGPNeighborPeerASStrict) from a hard compile error to a
	// cfg.Warnings entry. A BGP neighbor whose effective peer-as (remote-as)
	// is missing/0 (or out of [1, 4294967295]) was previously unvalidated:
	// peer-as is optional in the parser/compiler, so a neighbor authored
	// without one keeps the zero value and the FRR renderer (policy_render.go)
	// emitted `neighbor <addr> remote-as 0`. AS 0 is reserved (RFC 7607) and
	// FRR/vtysh rejects it, failing the whole frr-reload (a single vtysh -f
	// add-batch exits non-zero on any CMD_WARNING_CONFIG_FAILED) and leaving
	// dynamic routing in a broken/stale state — a commit-accepted config the
	// routing daemon cannot load. The strict commit / commit-check path
	// hard-rejects so the missing peer-as is operator-visible, naming the
	// neighbor; the tolerant load / peer-sync paths warn so an
	// already-persisted or peer-synced config carrying such a neighbor still
	// BOOTS (#1960 fail-closed-on-load class) — the render path now skips a
	// remote-as-0 neighbor (defense-in-depth), so AS 0 never reaches frr.conf
	// and a leniently-loaded bad neighbor is inert. Same doctrine as
	// lenientRoutingExportRef.
	lenientBGPNeighborPeerAS bool
	// lenientBGPAllowASIn11795 downgrades an invalid effective BGP `loops`
	// count from a strict compile error to a warning on tolerant load / sync.
	lenientBGPAllowASIn11795 bool
	// lenientBGPCrossField14585 downgrades the #14585 BGP/OSPF cross-field
	// gate (validateBGPCrossFieldStrict) from a hard compile error to a
	// cfg.Warnings entry. Combinations bgpd/ospfd refuse (per-neighbor
	// local-as equal to the router AS, route-reflector-client on an eBGP
	// peer, remove-private on an iBGP peer, dampening suppress <= reuse,
	// backbone stub/nssa) previously committed clean and then failed every
	// later frr-reload. Strict on commit / commit-check (hard reject naming
	// the field); lenient on load / peer-sync (warn — #1960; the FRR render
	// path omits each refused line so a leniently-loaded config is inert).
	lenientBGPCrossField14585 bool
	// lenientBGPRouterAS (#11313) downgrades missing process-AS validation
	// from a commit error to a warning on tolerant load / peer-sync. The FRR
	// renderer omits the entire router BGP stanza when LocalAS is zero.
	lenientBGPRouterAS bool
	// lenientBGPGroupType16567 downgrades the BGP group type vs peer-as
	// cross-check (validateBGPGroupTypeStrict) to a warning on tolerant
	// load / peer-sync (#1960); strict commit rejects a typo'd type and
	// a type contradicting the effective peer-as/local AS.
	lenientBGPGroupType16567 bool

	// lenientBGPDuplicateNeighbor (#9007) downgrades the duplicate BGP
	// neighbor gate (validateBGPDuplicateNeighborStrict) from a hard compile
	// error to a cfg.Warnings entry on the tolerant load / peer-sync paths.
	// The same neighbor address in two `protocols bgp group` blocks renders
	// once per group -- two remote-as, two timers, two divergent `password`
	// lines and two bfd peer blocks for one peer, resolved by render order
	// with no signal to the operator, whose `show` still reports both groups
	// as authored. Commit / commit-check hard-reject so a new operator edit
	// fails loudly (as it does on Junos); an already-persisted or peer-synced
	// config an older binary accepted must still BOOT, so it warns. The
	// renderer is deliberately NOT deduped: the compiler emits one neighbor
	// per AST node, so a first-wins dedup would drop the policy-bearing half
	// of a single authored neighbor. Same #1960 fail-closed-on-load doctrine
	// as lenientBGPNeighborPeerAS.
	lenientBGPDuplicateNeighbor bool
	// lenientBGPNeighborAddress (#6796) downgrades the BGP neighbor-address
	// gate (validateBGPNeighborAddressStrict) from a hard compile error to a
	// cfg.Warnings entry. The address is rendered RAW into frr.conf at 24
	// sites, and FRR's command lexer splits on whitespace with no
	// quoted-string token — so an address carrying spaces or newlines renders
	// as MULTIPLE statements and injects configuration the operator never
	// wrote. The strict commit / commit-check path hard-rejects so the bad
	// value is operator-visible, naming the neighbor and its group; the
	// tolerant load / peer-sync paths warn so an already-persisted or
	// peer-synced config carrying such a neighbor still BOOTS (#1960
	// fail-closed-on-load class) — the render path skips a neighbor whose
	// address is not a bare IP, so it never reaches frr.conf and a leniently
	// loaded bad address is inert. Same doctrine as lenientBGPNeighborPeerAS,
	// whose renderer-side exclusion set this shares.
	lenientBGPNeighborAddress bool
	// lenientRouterID (#2980) downgrades the OSPF/OSPFv3/BGP router-id gate
	// (validateRouterIDStrict) from a hard compile error to a cfg.Warnings
	// entry. router-id is parsed as a raw string with no validation, so a
	// malformed value (not a 32-bit IPv4 dotted-quad — e.g. garbage, an
	// out-of-range octet, or an IPv6 address) flowed verbatim into frr.conf.
	// FRR/vtysh requires an IPv4 router-id for ALL routing protocols
	// (including the IPv6 protocols OSPFv3 and BGP) and rejects anything else,
	// failing the whole frr-reload (a single vtysh -f add-batch exits non-zero
	// on any CMD_WARNING_CONFIG_FAILED) and leaving dynamic routing
	// broken/stale — a commit-accepted config the routing daemon cannot load.
	// The strict commit / commit-check path hard-rejects so the bad value is
	// operator-visible, naming the scope and protocol; the tolerant load /
	// peer-sync paths warn so an already-persisted or peer-synced config
	// carrying such a router-id still BOOTS (#1960 fail-closed-on-load class)
	// — the render path now skips an invalid router-id (defense-in-depth), so
	// the malformed value never reaches frr.conf and a leniently-loaded bad
	// router-id is inert. Same doctrine as lenientBGPNeighborPeerAS.
	lenientRouterID bool
	// lenientClusterIGPIdentity16810 (#16810) downgrades the cluster
	// split-brain IGP identity gate (validateClusterIGPIdentityStrict)
	// from a hard compile error to a cfg.Warnings entry. The gate
	// rejects a cluster config whose OSPF/OSPFv3 router-id or IS-IS
	// NET is shared by both nodes while IGP interfaces span RETHs of
	// more than one data RG, because in an active/active split both
	// nodes then originate LSAs under one identity. Strict commit
	// hard-rejects; tolerant load / peer-sync warn so an already-
	// persisted config still boots (#1960), with the daemon's
	// single-participant render belt keeping the duplicate inert.
	lenientClusterIGPIdentity16810 bool
	// lenientISISNETPresence16865 downgrades the #16865 missing /
	// conflicting IS-IS NET gate to a warning on tolerant paths
	// (#1960); the FRR renderer withholds a NET-less IS-IS stanza.
	lenientISISNETPresence16865 bool
	// lenientSNMPTrapGroup (#2990) downgrades the SNMP trap-group commit gate
	// (unknown trap-group child key, e.g. a `tragets` typo, and an
	// enabled-but-zero-target trap group) from a hard compile error to a
	// cfg.Warnings entry. Before #2990 the trap-group schema had children:nil
	// and the compiler silently dropped every child but `targets`, so a typo'd
	// or zero-target trap group COMMITTED CLEANLY and persists in active.json.
	// The #2990 strict gate rejects such a group at commit (operator-visible,
	// naming the offending key) — but on the tolerant load / peer-sync path it
	// MUST warn, not error, or an already-persisted bad trap group would fail
	// CompileConfigLenient and blackout the boot / alarm-loop HA sync (the
	// exact #1960 fail-closed-on-load class compileTreeLenient exists to
	// prevent). Runtime is already inert for both cases — sendLinkTraps skips a
	// zero-target group and never reads an unknown key — so a leniently-loaded
	// bad group is harmless. Same doctrine as lenientRouterID.
	lenientSNMPTrapGroup bool
	// lenientDDNSDuration (#4837) downgrades the `system services
	// dynamic-dns` `forced-refresh` / `error-backoff-max` unparseable-value
	// gate from a hard compile error to a cfg.Warnings entry. Both leaves
	// accept a Go duration string ("24h") or a bare-seconds integer
	// ("86400"); before #4837 a value that parsed as NEITHER (a typo like
	// "24hh", or a negative/garbage value) was silently discarded —
	// compileDDNSServices left the field unset (falling back to its
	// downstream default) with no commit-time signal, so the operator
	// believed their tuning applied when it silently did not. The strict
	// commit / commit-check path hard-rejects, naming the offending value;
	// the tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted config an older binary accepted still BOOTS (#1960
	// fail-closed-on-load class) — the field stays unset either way (the
	// pre-#4837 runtime behavior is unchanged on the lenient path), only the
	// warning is new. Same doctrine as lenientSNMPTrapGroup.
	lenientDDNSDuration bool
	// lenientPolicyTerminalAction (#3043) downgrades the security-policy
	// terminal-action gate (validatePolicyTerminalActionStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a policy that does not name EXACTLY one
	// terminal action: a log-only / count-only or typo'd policy compiled with
	// Action == PolicyPermit (the zero value) and silently PERMITTED all
	// matching traffic — a fail-OPEN security hole — while multiple DISTINCT
	// terminal actions resolved last-wins by parse order. The tolerant load /
	// peer-sync paths downgrade to a warning; actionless policies default to
	// DENY, and conflicting-action policies are marked LenientContentDropped so
	// the snapshot's unsupported sentinel prevents them from installing.
	// Same doctrine as lenientPolicyZoneRefs / lenientPolicyMatchAddress.
	lenientPolicyTerminalAction bool
	// lenientPolicyLogAction (#3060) downgrades the security-policy `then log`
	// gate (validatePolicyLogActionStrict) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path hard-rejects a
	// policy whose `then log` names neither session-init nor session-close: a
	// bare `then log` compiles to pol.Log = &PolicyLog{} with both flags false,
	// so the policy REPORTS logging enabled over REST/gRPC/CLI yet emits NO
	// session records — audit looks active while producing nothing (a silent
	// gap on a security appliance). Junos requires at least one of
	// session-init/session-close. The tolerant load / peer-sync paths downgrade
	// to a warning so an already-persisted or peer-synced config an older binary
	// accepted still BOOTS (#1960 no-brick); a leniently-loaded bare-log policy
	// is harmless (it logs nothing, the pre-existing behavior). Same doctrine as
	// lenientPolicyTerminalAction.
	lenientPolicyLogAction bool
	// lenientDuplicatePolicyNames (#3473) downgrades the duplicate-policy-name
	// gate (validateDuplicatePolicyNamesStrict) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path hard-rejects two
	// security policies that share a name within the same from/to-zone zone-pair
	// (or within the global rulebase), matching Junos. xpf accepted duplicates
	// silently and, because the userspace hit counter is name-keyed
	// (RuleID = "<from>-><to>/<name>"), the duplicates COALESCE onto one counter:
	// `show security policies hit-count` cannot tell them apart, deleting one
	// duplicate hands its accumulated hits to the survivor, and the Go-side
	// buildPolicyRuleCounterIndex is last-write-wins on the RuleID. The tolerant
	// load / peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config an older binary accepted still BOOTS (#1960 no-brick);
	// on that path the #8752 fold merges a repeated name into one policy, and a
	// merge that would turn a statement's deny into a permit is poisoned rather
	// than enforced (#9571). Same doctrine as lenientPolicyLogAction.
	lenientDuplicatePolicyNames bool
	// lenientStablePolicyRuleIdentity (#15004) downgrades the stable
	// policy rule identity gate (validateStablePolicyRuleIdentityStrict)
	// from a hard compile error to a cfg.Warnings entry. The strict commit /
	// commit-check path hard-rejects a security-zone name containing "->"
	// and a security-policy name containing "->" or "/", because
	// StablePolicyRuleID ("<from>-><to>/<name>") is unescaped concatenation
	// and such components alias distinct rules onto one identity the
	// userspace helper keys counters on and refuses whole snapshots over
	// (DuplicateRuleId). The tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config an older binary
	// accepted still BOOTS (#1960 no-brick); the helper still refuses that
	// snapshot closed. Same doctrine as lenientDuplicatePolicyNames.
	lenientStablePolicyRuleIdentity bool
	// lenientDuplicatePolicySchedulerName14449 downgrades the duplicate
	// `scheduler-name` gate (validateDuplicatePolicySchedulerName14449)
	// from a hard compile error to a cfg.Warnings entry. The strict
	// commit / commit-check path hard-rejects a policy carrying two
	// differing scheduler-name values: compilePolicy previously read
	// only the FIRST, so `scheduler-name wide; scheduler-name narrow;`
	// silently installed the wide 00:00-23:59 window although the last
	// value selected the narrow one — the policy enforced outside its
	// intended hours (fail-open). The tolerant load / peer-sync paths
	// downgrade to a warning so an already-persisted or peer-synced
	// config still BOOTS (#1960 no-brick); the compiled name is the
	// last-wins value, and a conflicting PERMIT policy is marked
	// LenientContentDropped so the snapshot is refused rather than
	// enforcing a potentially wider window (deny/reject keep last-wins,
	// since refusing a deny would fail open). Same doctrine as
	// lenientPolicySchedulerRef.
	lenientDuplicatePolicySchedulerName14449 bool
	// lenientScreenProfileRefs (#3066) downgrades the zone screen-profile
	// reference gate (validateScreenProfileReferencesStrict) from a hard
	// compile error to a cfg.Warnings entry. The strict commit / commit-check
	// path hard-rejects a security zone whose `screen <name>` references a
	// screen-ids-option profile the config never defines. Before this gate the
	// reference was warned only, so the commit succeeded. Since #7168 the
	// dataplane does NOT fail open for a missing profile: both None branches
	// route through missing_profile_verdict, which evaluates the zone against
	// ScreenProfile::conservative_default() — the nine threshold-free
	// malformed-packet checks, with NO flood, scan or session-limit thresholds
	// synthesised. The tolerant load / peer-sync paths downgrade to a warning
	// so an already-persisted or peer-synced config that an older binary
	// accepted still BOOTS (#1960 no-brick); on that path the zone keeps the
	// malformed-packet floor but loses every configured threshold, so the
	// strict commit gate — keeping a bad reference from ever reaching the
	// dataplane — remains the real fix, and the (threshold-loss-naming)
	// warning is the operator's signal on a leniently-loaded config. Same
	// doctrine as lenientPolicyZoneRefs.
	lenientScreenProfileRefs bool
	// lenientScreenNumeric (#3317) downgrades the screen numeric-value gate
	// (validateScreenNumericStrict) from a hard compile error to a cfg.Warnings
	// entry. The strict commit / commit-check path hard-rejects a screen
	// threshold / count leaf whose explicitly-provided value is not a positive
	// integer. Before this gate compileScreen swallowed the strconv.Atoi error
	// and fell back to a Junos default (icmp/udp flood, ip-sweep, port-scan,
	// syn-flood attack-threshold) or to zero/disabled (the other syn-flood
	// subfields, limit-session) — a typo'd threshold silently disabled or
	// weakened the protection (fail-open). The tolerant load / peer-sync paths
	// downgrade to a warning so an already-persisted or peer-synced config that
	// an older binary accepted still BOOTS (#1960 no-brick); compileScreen
	// independently applies the Junos default for a bad syn-flood subfield on
	// that path (#16006), and a bad limit-session value — which has no
	// default — marks the profile BadNumericUnresolved so the snapshot
	// builder substitutes the conservative default for referencing zones.
	// Same doctrine as lenientFilterDSCP.
	lenientScreenNumeric bool
	// lenientScreenUnknown (#3318) downgrades the unknown-screen-leaf gate
	// (validateScreenUnknownStrict) from a hard compile error to a cfg.Warnings
	// entry. The strict commit / commit-check path hard-rejects a screen leaf
	// the dataplane does NOT support. The screen schema subtrees are open and
	// compileScreen switched only on known child names with no default case, so
	// a misspelled or unsupported leaf committed cleanly and was silently
	// dropped — the operator believed a protection was enabled when it was
	// absent. compileScreen now records every unsupported leaf on
	// ScreenProfile.UnknownLeaves; this gate makes the refusal operator-visible
	// at commit. The tolerant load / peer-sync paths downgrade to a warning so
	// an already-persisted or peer-synced config still BOOTS (#1960 no-brick);
	// the dataplane never represented the leaf, so a leniently-loaded profile
	// runs without it independently. Same doctrine as lenientFilterFromMatch.
	lenientScreenUnknown bool
	// lenientScreenMissingValue (#16571) downgrades the missing-value
	// screen gate (validateScreenMissingValueStrict) to a warning on the
	// tolerant load / peer-sync paths, mirroring lenientScreenNumeric.
	// Strict commit rejects a screen numeric leaf authored without its
	// number; a persisted config an older binary accepted still boots,
	// keeping the Junos-default / disabled value compileScreen produced.
	lenientScreenMissingValue bool
	// lenientUnknownSecurityZoneChild11575 keeps unknown security-zone children
	// tolerant-loadable while compileZones records a warning. When the
	// keyword may name an enforcement control, the compiler unbinds the zone
	// so its dropped policy cannot appear healthy on the dataplane.
	lenientUnknownSecurityZoneChild11575 bool
	// lenientUnknownPoliciesChild12217 keeps unknown direct children under
	// `security policies` tolerant-loadable, while recording the dropped
	// rulebase child and refusing the incomplete userspace policy snapshot.
	lenientUnknownPoliciesChild12217 bool
	// lenientTrailingTokens (#3332) downgrades the trailing-token gate
	// (validateTrailingTokensStrict) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path hard-rejects
	// a token that rode past a leaf's value arity in a shape the generic
	// schema-walk scalar gate cannot reach — address-book `address <name>
	// <prefix>` / `... description <text>` (the `address` node is multi:true)
	// and IKE gateway compact-hierarchical `dynamic hostname <fqdn> <extra>`
	// (the tokens collapse onto the parent `dynamic` node's Keys). The
	// compiler read only the value slot and silently dropped the rest. The
	// tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config still BOOTS (#1960 no-brick);
	// the dropped token never reached the dataplane, so a leniently-loaded
	// config is no different from before the gate. Same doctrine as
	// lenientScreenUnknown.
	lenientTrailingTokens bool
	// lenientAddressUnimplementedForms (#9524) downgrades the mixed address
	// value-form gate (validateAddressUnimplementedFormsStrict) to a warning on the
	// tolerant load / peer-sync path (#1960 no-brick). There the entry still
	// resolves to no usable address, so a referencing policy fails closed.
	lenientAddressUnimplementedForms bool
	// lenientAddressBookMappedPrefixes (#10688) keeps an already-persisted
	// IPv4-mapped address-book value loadable while warning that the userspace
	// snapshot builder and helper disagree on its family. Strict commits reject
	// it before an entire policy snapshot can be refused.
	lenientAddressBookMappedPrefixes bool
	// lenientAddressBookCIDRMaskSpelling (#12047/#12178) keeps an already-
	// persisted prefix with helper-refused zero padding loadable while warning.
	// Strict commits reject it and the userspace mirror prevents publication;
	// padded forms within ipnet's family-specific digit limit remain accepted.
	lenientAddressBookCIDRMaskSpelling bool
	// lenientFlowAging (#3440 H2) downgrades the flow-aging gate
	// (validateFlowAgingStrict) from a hard compile error to a cfg.Warnings
	// entry. The strict commit / commit-check path hard-rejects an unknown
	// `security flow aging` leaf or a low-watermark >= high-watermark
	// cross-field violation. The aging subtree was an opaque untyped node, so
	// these bad shapes used to commit cleanly and be silently dropped /
	// oscillate. The tolerant load / peer-sync paths downgrade to a warning
	// so an already-persisted or peer-synced config still BOOTS (#1960
	// no-brick); watermark aging is not enforced on the userspace dataplane
	// anyway (#3440 H1), so a leniently-loaded bad value is inert. Same
	// doctrine as lenientScreenUnknown.
	lenientFlowAging bool
	// lenientStrictSynCheck16479 (#16479) downgrades the strict-syn-check
	// mutual-exclusion gate (validateStrictSynCheckStrict) to a warning on
	// the tolerant load / peer-sync path (#1960 no-brick). A leniently-loaded
	// combination keeps the dataplane's fail-closed precedence (strict wins
	// at the session-MISS gate), so it is bounded to the stricter behavior.
	lenientStrictSynCheck16479 bool
	// lenientTimeWaitStateAgeout16485 (#16485) downgrades the
	// time-wait-state session-ageout/session-timeout mutual-exclusion
	// gate (validateTimeWaitStateAgeoutStrict) to a warning on the
	// tolerant load / peer-sync path (#1960 no-brick). A leniently-loaded
	// combination keeps the dataplane's ageout-wins precedence, which
	// RenderFlowTimeouts now reports.
	lenientTimeWaitStateAgeout16485 bool
	// lenientChassisRG (#4434) downgrades the chassis-cluster heartbeat
	// wire-width gate (validateChassisClusterStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a redundancy-group cardinality or id that exceeds the
	// single-byte heartbeat count / GroupID fields (256 RGs advertise as a
	// count of 0 and desync the wire; an id > 255 truncates and collides).
	// The tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config still BOOTS (#1960 no-brick);
	// the heartbeat marshaler independently caps the group section to the
	// wire limit (pkg/cluster/heartbeat.go maxHeartbeatGroups), so a
	// leniently-loaded over-size config is bounded on the wire, not a panic.
	// Same doctrine as lenientFlowAging.
	lenientChassisRG bool
	// lenientVRRPGroupID (#4573) downgrades the VRRP VRID wire-width gate
	// (validateVRRPGroupIDStrict) from a hard compile error to a cfg.Warnings
	// entry. The strict commit / commit-check path hard-rejects a
	// `vrrp-group <id>` outside the RFC 5798 VRID range 1..255 (the id is
	// truncated onto a single wire byte, so 256 wraps to the reserved VRID 0
	// and the VIP never masters, 257 aliases VRID 1 onto another group). The
	// `vrrp-group <id>` instance slot has no schema value validator (documented
	// deferral, schema_interfaces.go), so an out-of-range numeric id used to
	// commit cleanly and produce a live wrong-VRID instance. The tolerant load
	// / peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config an older binary accepted still BOOTS (#1960 no-brick);
	// the pkg/vrrp instance-creation range check independently refuses to
	// advertise an out-of-range VRID, so a leniently-loaded bad id is bounded,
	// not a wrong-VRID advert. Same doctrine as lenientChassisRG.
	lenientVRRPGroupID bool
	// lenientVRRPGroupPriority (#5184) downgrades the VRRP priority
	// wire-width gate (validateVRRPGroupPriorityStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a `vrrp-group <id> priority <n>` outside the RFC 5798
	// range 1..255 (the priority is truncated onto a single wire byte in
	// sendAdvert, so 256 wraps to the reserved priority 0 — the group
	// advertises resignation and never masters the VIP — and 300 aliases to
	// 44). The structured spellings are gated at the schema layer
	// (ValidateInteger(1,255)), but the PACKED hierarchical one-liner
	// `vrrp-group 1 priority 256;` packs the priority onto the instance
	// node's Keys, which the schema walker consumes as an unvalidated
	// identity token (walkInstanceChildren), so an out-of-range packed
	// priority used to commit cleanly and produce a resigning instance. The
	// tolerant load / peer-sync paths downgrade to a warning so an already-
	// persisted or peer-synced config an older binary accepted still BOOTS
	// (#1960 no-brick). Same doctrine as lenientVRRPGroupID.
	lenientVRRPGroupPriority bool
	// lenientVRRPGroupTimers (#8483) downgrades the VRRP timer gate
	// (validateVRRPGroupTimersStrict) from a hard compile error to a
	// cfg.Warnings entry. Same bypass as lenientVRRPGroupPriority, one leaf
	// over: the PACKED hierarchical one-liner `vrrp-group 1 virtual-address
	// 10.0.1.100/24 advertise-interval 256;` packs the timer onto the
	// instance node's Keys, which walkInstanceChildren consumes as an
	// unvalidated identity token, so a value the schema leaf's
	// ValidateInteger would refuse commits cleanly. advertise-interval then
	// reaches a 12-bit centisecond wire field and aliases silently. The
	// tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config an older binary accepted still
	// BOOTS (#1960 no-brick).
	lenientVRRPGroupTimers bool
	// lenientRethVRRPGroupID (#4826) downgrades the reth-derived VRRP VRID
	// wire-width gate (validateRethVRRPGroupIDStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a `redundant-ether-options redundancy-group <id>` whose
	// id would push the reth-derived VRRP GroupID (100+id) past the RFC 5798
	// VRID range 1..255 — the chassis redundancy-group id gate
	// (validateChassisClusterStrict) alone permits id up to 255, which is
	// the heartbeat wire bound, not the VRRP one, so an id in 156..255 used
	// to commit cleanly and then silently lose VRRP for that redundancy
	// group. The tolerant load / peer-sync paths downgrade to a warning so
	// an already-persisted or peer-synced config still BOOTS (#1960
	// no-brick); the pkg/vrrp/manager.go runtime range check independently
	// refuses to advertise the out-of-range VRID, so a leniently-loaded bad
	// id is bounded, not a wrong-VRID advert. Same doctrine as
	// lenientVRRPGroupID.
	lenientRethVRRPGroupID bool
	// lenientIfNameCollision (#5832) downgrades the interface-name canonical
	// collision / IFNAMSIZ gate (validateInterfaceNameCollisionStrict) from a
	// hard compile error to a cfg.Warnings entry. LinuxIfName only replaces '/'
	// with '-', so two distinct authored names (ge-0/0/0 and ge-0-0-0)
	// canonicalize to the same Linux device / ifindex; the Rust
	// forwarding-state builder overwrites the earlier row and the
	// lexicographically later name silently wins, hijacking that device's
	// security-zone / routing identity. The strict commit / commit-check path
	// hard-rejects so the collision is operator-visible; the tolerant load /
	// peer-sync paths warn (naming the winner) so an already-persisted or
	// peer-synced config that predates this gate still BOOTS (#1960 no-brick).
	// Same doctrine as lenientRethVRRPGroupID.
	lenientIfNameCollision bool
	// lenientRethMember (#6722) downgrades the redundant-ethernet membership
	// coherence gate (validateRethMemberStrict) from a hard compile error to a
	// cfg.Warnings entry. A reth member is an L2 port whose L3 identity — units,
	// addresses, tunnel, zone — lives on the reth; the egress-zone answer
	// (stampEgressZones, pkg/dataplane/userspace/interfaces.go) treats a reth and
	// its member as ONE device on exactly that basis. A member that names itself,
	// names an unconfigured parent, carries its own logical units, or carries its
	// own tunnel breaks the premise, and the last two fail OPEN (an
	// independently addressed member unit, or an independently routed tunnel
	// endpoint, silently inherits the reth's zone). The strict commit /
	// commit-check path hard-rejects so the incoherence is operator-visible; the
	// tolerant load / peer-sync paths warn so an already-persisted or peer-synced
	// config that predates this gate still BOOTS (#1960 no-brick). Bounded on the
	// lenient path by the SAME rule the gate states: a member that is not a bare
	// port is not a member, so the shared device has two independent claimants
	// and its ifindex identifies no zone (fail-closed).
	// Same doctrine as lenientIfNameCollision.
	lenientRethMember bool

	// lenientRethRGOwnership (#6781) downgrades the RETH
	// redundancy-group ownership gate (validateRethRedundancyGroupStrict)
	// from a hard compile error to a cfg.Warnings entry. An interface
	// carrying `redundant-ether-options redundancy-group <N>` that no port
	// names as its `gigether-options redundant-parent` is not a
	// redundant-ethernet interface, and the three consumers of that stanza
	// disagreed about it: networkd generation replaced the operator's
	// address with a link-local /32, the VRRP-backed owner claimed the real
	// address as a VIP that exists only while MASTER, and the direct owner
	// (no-reth-vrrp / private-rg-election) skipped it — so in direct mode the
	// address was stripped and installed by nobody, on both nodes. The strict
	// commit / commit-check path hard-rejects so the operator error is
	// visible; the tolerant load / peer-sync paths downgrade to a warning so
	// an already-persisted or peer-synced config an older binary accepted
	// still BOOTS (#1960 fail-closed-on-load class). The runtime resolves
	// ownership through the shared structural predicate
	// (Config.RethRGOwners), so a leniently-loaded config keeps the
	// interface as a plain L3 interface with its address rather than
	// half-applying a redundancy group. Same doctrine as lenientRethMember.
	lenientRethRGOwnership bool

	// lenientRethMultiChild (#16586) downgrades the reth LAG gate
	// (validateRethMultiChildAST) from a hard compile error to a
	// cfg.Warnings entry. A reth with two or more local children per
	// node is a Junos reth LAG; xpf binds only the lexically-first
	// local child (RethToPhysical) and the extra children would come
	// up zoneless with a duplicate 169.254 link-local. The strict
	// commit / commit-check path hard-rejects so the silently-lost
	// redundancy is operator-visible; the tolerant load / peer-sync
	// paths warn so an already-persisted or peer-synced config that
	// predates this gate still BOOTS (#1960 no-brick). Same doctrine
	// as lenientRethMember.
	lenientRethMultiChild bool
	// lenientRethDHCPClient (#19358) downgrades the RETH DHCP/DHCPv6 client
	// gate (validateRethDHCPClientStrict) from a hard compile error to a
	// cfg.Warnings entry. Bondless RETHs have no kernel netdev and no HA
	// RG-mastership-gated DHCP client identity; strict commit rejects
	// dhcp/dhcpv6/dhcpv6-client on RETH units, while tolerant load / peer-sync
	// warns so persisted configs still boot (#1960 no-brick) and
	// buildDHCPClientSpecs skips RETH units defensively.
	lenientRethDHCPClient bool
	// lenientReservedZoneNames (#3055) downgrades the reserved zone-name
	// definition gate (validateReservedZoneNamesStrict) from a hard compile
	// error to a cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects a `security zones security-zone <name>` whose name is a
	// reserved sentinel ("junos-global", "any", "junos-host"). A zone named
	// "junos-global" is reclassified by the userspace dataplane
	// (userspace-dp/src/policy.rs) as a device-wide global fallback evaluated
	// for every flow, so its zone-scoped policies silently permit traffic for
	// unrelated zone pairs — a security-boundary escape. (Since #9570 the
	// snapshot builder poisons a zone-pair rule naming the sentinel, so on this
	// path such a config fails closed instead.) The tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config an older binary accepted still BOOTS (#1960 no-brick).
	// Same doctrine as lenientPolicyZoneRefs.
	lenientReservedZoneNames bool
	// #3096: lenientNATRuleSetScope (the #3079 interim NAT rule-set
	// from/to scope reject) is removed — interface/routing-instance scopes
	// are now fully captured and enforced in the dataplane match path, so
	// there is no longer an unsupported-scope reject to make lenient.
	// lenientBackupRouterDst (#2911) downgrades the backup-router
	// destination/next-hop family-mismatch gate (validateBackupRouterDst)
	// from a hard compile error to a cfg.Warnings entry. An empty destination
	// defaults to the next-hop family (#2907); an explicit mismatch cannot be
	// installed into management table 999. Strict commit / commit-check
	// hard-rejects with both addresses and families; tolerant load / peer-sync
	// warns and keeps the daemon bootable, while the netlink reconciler omits
	// the invalid backup route until corrected (#1960).
	lenientBackupRouterDst bool
	// lenientDDNSRequireTSIG (#15992) downgrades the require-tsig gate
	// (validateDDNSRequireTSIG) from a hard compile error to a warning.
	// Tolerant load/peer-sync must still boot a require-tsig config that
	// lacks a key (no-brick); strict commit/commit-check hard-rejects.
	lenientDDNSRequireTSIG bool
	// lenientDDNSUpdateServerUserinfo (#16440) downgrades the rfc2136
	// update-server userinfo gate (validateDDNSUpdateServerUserinfo) from
	// a hard compile error to a warning. Tolerant load/peer-sync must still
	// boot a persisted userinfo config (no-brick); the runtime backend
	// constructor independently refuses it, so nothing is dialed or
	// published. Strict commit/commit-check hard-rejects.
	lenientDDNSUpdateServerUserinfo bool
	// lenientSecureTunnelBindIface (#2933) downgrades the secure-tunnel
	// bind-interface alias-collision gate (validateSecureTunnelBindInterfaceAST)
	// from a hard compile error to a cfg.Warnings entry. Two VPNs that bind two
	// DISTINCT bind-interface strings deriving the SAME XFRM if_id (e.g.
	// `bind-interface st0` and `bind-interface st0.0`, both if_id 1 via
	// XFRMIfNameAndID) committed cleanly but collide at apply time: only one
	// xfrm device can carry the if_id, so the routing manager (#2929 guard)
	// refuses to create EITHER and both tunnels go down. The strict commit /
	// commit-check path hard-rejects so the operator-error is visible (naming
	// the offending bind-interface strings, their VPNs, and the shared if_id);
	// the tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config an older binary silently accepted
	// still BOOTS (#1960 fail-closed-on-load class) — the #2929 routing guard
	// remains the runtime backstop. Same doctrine as lenientBackupRouterDst.
	lenientSecureTunnelBindIface bool
	// lenientPolicyMatchLeaves (#3113) downgrades the security-policy
	// unsupported-match-leaf gate (validatePolicyMatchLeavesStrict) from a
	// hard compile error to a cfg.Warnings entry. A security policy whose
	// `match` clause carries a leaf the compiler does not enforce — e.g.
	// `dynamic-application`, `url-category`, `source-identity` — committed
	// cleanly but had that criterion SILENTLY DROPPED: compilePolicy's
	// `match` switch handles only the supported subset (source/destination
	// address, excluded, application) and the set-schema/schema_walk ignore
	// unknown keywords. Dropping a match criterion WIDENS the policy — a
	// rule meant to match only one dynamic-application became a broad L3/L4
	// permit/deny over all applications, a fail-OPEN. The strict commit /
	// commit-check path hard-rejects so the misconfiguration is operator-
	// visible (naming the policy scope, the policy, and the unsupported
	// leaf); the tolerant load / peer-sync paths downgrade to a warning so
	// an already-persisted or peer-synced config an older binary silently
	// accepted still BOOTS (#1960 fail-closed-on-load class) — the leaf
	// stays dropped (the pre-existing behaviour), now flagged. Full
	// support for those match types is a deferred follow-up. Same doctrine
	// as lenientSecureTunnelBindIface.
	lenientPolicyMatchLeaves bool
	// lenientPolicyThenPermit (#3114) downgrades the security-policy
	// unsupported-then-permit-child gate (validatePolicyThenPermitStrict)
	// from a hard compile error to a cfg.Warnings entry. A security policy
	// whose `then permit` arm carries a child the compiler does not
	// enforce — e.g. `application-services` (UTM/IDP/AppFW/SSL-proxy),
	// `firewall-authentication`, `tunnel ipsec-vpn` — committed cleanly but
	// had that modifier SILENTLY DROPPED: compilePolicy's `then` switch
	// `permit` arm sets pol.Action = PolicyPermit and never inspects
	// t.Children, and the set-schema/schema_walk ignore unknown keywords.
	// Dropping a then-permit service chain turns a permit-only-with-
	// inspection rule into an UNCONDITIONAL permit — a fail-OPEN. The strict
	// commit / commit-check path hard-rejects so the misconfiguration is
	// operator-visible (naming the policy scope, the policy, and the
	// unsupported child); the tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config an older binary
	// silently accepted still BOOTS (#1960 fail-closed-on-load class) — the
	// child stays dropped (the pre-existing behaviour), now flagged. Full
	// service-chain support is a deferred follow-up. Same doctrine as
	// lenientPolicyMatchLeaves.
	lenientPolicyThenPermit bool
	// lenientPolicyThenReject (#3115) downgrades the security-policy
	// unsupported-then-reject-child gate (validatePolicyThenRejectStrict)
	// from a hard compile error to a cfg.Warnings entry. A security policy
	// whose `then reject` arm carries a child the compiler does not enforce
	// — a reject `profile <name>` (custom reject response) or a packet-type
	// reject like `tcp-reset` — committed cleanly but had that modifier
	// SILENTLY DROPPED: compilePolicy's `then` switch `reject` arm sets
	// pol.Action = PolicyReject and never inspects t.Children, and the
	// set-schema/schema_walk ignore unknown keywords. Unlike #3114 this is
	// not a fail-open (reject still rejects), but the configured custom
	// reject response is inert — a wire-contract / operator-observability
	// divergence the operator cannot detect at commit. The strict commit /
	// commit-check path hard-rejects so it is operator-visible (naming the
	// policy scope, the policy, and the unsupported child); the tolerant
	// load / peer-sync paths downgrade to a warning so an already-persisted
	// or peer-synced config an older binary silently accepted still BOOTS
	// (#1960 fail-closed-on-load class) — the child stays dropped (the
	// pre-existing behaviour), now flagged. Reject-profile support is a
	// deferred follow-up. Same doctrine as lenientPolicyThenPermit.
	lenientPolicyThenReject bool
	// lenientPolicyThenDeny (#3141) downgrades the security-policy
	// unsupported-then-deny-modifier gate (validatePolicyThenDenyStrict)
	// from a hard compile error to a cfg.Warnings entry. A flat-set
	// `then deny log session-init` collapses `log session-init` onto the
	// deny node (Keys=["deny","log","session-init"]) instead of nesting a
	// sibling `then log` node; compilePolicy's `then` switch `deny` arm used
	// to read only t.Name() and silently dropped the collapsed modifier, so
	// deny-with-logging committed but `pol.Log` was never set (a deny-rule
	// observability / compliance failure). #3141 WIRES the legitimate
	// log/count modifiers (applyCollapsedDenyModifiers) so deny+log works in
	// both the flat-collapsed and the separate-node forms; this gate is the
	// safety net for any REMAINING collapsed deny modifier the compiler
	// cannot enforce — the strict commit / commit-check path hard-rejects so
	// it is operator-visible, the tolerant load / peer-sync paths downgrade
	// to a warning so an already-persisted or peer-synced config an older
	// binary silently accepted still BOOTS (#1960). Same doctrine as
	// lenientPolicyThenReject.
	lenientPolicyThenDeny bool
	// lenientPolicyThenCountAlarm (#11342) downgrades an inert `then count
	// alarm` threshold subtree to a cfg.Warnings entry on tolerant ingress.
	// The compiler enables counting but does not implement alarm thresholds.
	lenientPolicyThenCountAlarm bool
	// lenientDefaultPolicyBlock11367 warns and keeps tolerant loads bootable;
	// the compiler forces the ambiguous no-match policy to deny.
	lenientDefaultPolicyBlock11367 bool
	// lenientDefaultPolicyConflict11821 warns on conflicting duplicate
	// default-policy stanzas; the post-dispatch compiler forces deny-all.
	// It also gates the #15998 every-token census (validateInvalidDefaultPolicy15998):
	// strict rejects any invalid default-policy token, tolerant warns and
	// forces deny-all, so an invalid value beside a valid one cannot leave
	// an earlier permit-all standing.
	lenientDefaultPolicyConflict11821 bool
	// lenientPolicyStatsSystemWide12825 warns on invalid or contradictory
	// policy-stats values; the post-dispatch compiler disables the knob.
	lenientPolicyStatsSystemWide12825 bool
	// lenientPolicyThenSiblings (#11013/#11023) downgrades unsupported
	// security-policy `then` siblings and unknown `then log` modes to warnings
	// on tolerant ingress. The compiler drops both forms, so compilePolicy
	// poisons the policy to prevent incomplete enforcement or audit content
	// from being published.
	lenientPolicyThenSiblings bool
	// lenientPolicyEnforcementSubtrees (#11014/#12234) downgrades directly
	// dropped term/session-options subtrees and unknown direct policy children
	// to warnings on tolerant ingress, except scalar one-edit `description`
	// typos with at most one value token and no children, plus Junos apply
	// statements. Unresolved tails on known scalar policy leaves are included
	// (#12634). compilePolicy poisons affected policies instead of publishing
	// incomplete enforcement content.
	lenientPolicyEnforcementSubtrees bool
	// lenientPolicyMissingMatch (#3044) downgrades the security-policy
	// required-match gate (validatePolicyRequiredMatchStrict) from a hard
	// compile error to a cfg.Warnings entry. A security policy whose `match`
	// clause omits one of the three Junos-mandatory dimensions —
	// source-address, destination-address, application — or that omits the
	// `match` block entirely committed cleanly but had the missing dimension
	// SILENTLY compiled as match-ANY: compilePolicy fills each slice only
	// when the leaf is present and the userspace dataplane treats an empty
	// slice as match-any. A partial policy is therefore broader than typed —
	// `match source-address corp; then permit` permits corp->any:any, and a
	// match-less policy becomes a zone-pair-wide permit/deny — a fail-OPEN
	// for permit, an over-broad block for deny. On Junos this cannot commit.
	// The strict commit / commit-check path hard-rejects so the misconfig is
	// operator-visible (naming the policy scope, the policy, and every
	// missing dimension); the tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config an older binary
	// silently accepted still BOOTS (#1960 fail-closed-on-load class) — the
	// policy keeps its match-any-for-missing compilation, now flagged. A
	// missing dimension is distinct from an explicit `any`: the operator
	// must write `any` for an intentional wildcard (Junos parity). Same
	// doctrine as lenientPolicyMatchLeaves.
	lenientPolicyMissingMatch bool
	// lenientPolicyValuelessMatch (#6526) downgrades the security-policy
	// VALUELESS-match-dimension gate — the second finding emitted by
	// validatePolicyRequiredMatchStrict — from a hard compile error to a
	// cfg.Warnings entry. A `match` dimension written with NO OPERAND
	// (`source-address;`, or a `set ... match source-address` line with the
	// value left off) satisfied the #3044 name-based required-dimension gate
	// yet compiled to the BYTE-IDENTICAL empty slice the omitted form
	// produces, which the userspace matcher reads as match-ANY: `then permit`
	// then permits every source, and a scoped-global `match from-zone` /
	// `to-zone` collapses to the all-zones wildcard. The strict commit /
	// commit-check path hard-rejects so the typo is operator-visible (naming
	// the policy scope, the policy, and every valueless dimension); the
	// tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config an older binary silently
	// accepted still BOOTS (#1960 fail-closed-on-load class) — and there the
	// policy is additionally poisoned by compilePolicy's #5575
	// LenientContentDropped flag rather than published as a widened permit —
	// but ONLY on the userspace dataplane, which is the sole plane that reads
	// that flag. The kernel host-inbound actuator (junos_host_deny.go ->
	// daemon_apply_tail.go) does NOT consult it, so a poisoned `junos-host`
	// policy still projects to nft with an empty source list read as
	// source-any: it becomes permitAll and suppresses a following deny. That
	// gap is PRE-EXISTING (the OMITTED spelling reaches it identically on
	// master) and is tracked as #6705, not introduced here. The runtime
	// consequences of the snapshot rejection itself — the transit window, HA
	// divergence, and a poisoned commit-confirmed rollback target — are
	// likewise pre-existing and tracked as #6707.
	// Kept as its own flag (not folded into lenientPolicyMissingMatch) so the
	// two findings stay independently attributable. Same doctrine as
	// lenientPolicyMissingMatch.
	lenientPolicyValuelessMatch bool
	// lenientFirewallValuelessFrom (#8480) downgrades the firewall-filter
	// valueless-`from` gate from a hard compile error to a cfg.Warnings entry.
	// Same doctrine as lenientPolicyValuelessMatch one subtree over: an
	// already-persisted or peer-synced config an older binary silently accepted
	// must still BOOT (#1960), keeping its pre-existing match-any compilation
	// with the finding flagged.
	lenientFirewallValuelessFrom bool
	// lenientFirewallFusedThen12528 (#12528) downgrades the firewall fused-tail
	// gate to one cfg.Warnings entry per offending term, so a config an older
	// binary persisted or a peer synced still BOOTS (#1960) with its historical
	// compilation -- for a fused action, still a fall-through -- flagged.
	lenientFirewallFusedThen12528 bool
	// lenientEmptySecurityIdentity (#7525) downgrades the empty-security-
	// identity gate — an empty zone name, an empty zone-pair from-zone or
	// to-zone, or an empty policy name — from a hard compile error to a
	// cfg.Warnings entry. Those commit cleanly today and then diverge: the Go
	// side STRIPS the empty string in sortDedupZones and renders an empty zone
	// set as the all-zones wildcard `any`, so the identity silently WIDENS
	// rather than failing, while the userspace preflight rejects the same
	// empty reference outright. Lenient on the load / peer-sync ingress so an
	// already-persisted config carrying one still boots (#1960), with the
	// widening flagged rather than silent.
	lenientEmptySecurityIdentity bool
	// lenientZoneStatementTail9656 (#9656) downgrades to a warning the refusal
	// of a security-zone statement with no braced body whose keys after the zone
	// name would be dropped, on the tolerant load and peer-sync paths (#1960).
	lenientZoneStatementTail9656 bool
	// lenientRAInterfacePackedHeader15257 (#15257) downgrades to a warning
	// the refusal of a braced RA `interface` header whose unbracketed tail
	// is an RA child keyword (phantom fan-out), on tolerant paths (#1960).
	lenientRAInterfacePackedHeader15257 bool
	// lenientPolicyCommunityRef (#2881) downgrades the policy community
	// cross-reference gate (validatePolicyCommunityReferencesStrict) from a
	// hard compile error to a cfg.Warnings entry. A policy term's
	// `from community <name>` (rendered `match community <name>`) and
	// `then community delete <name>` (rendered `set comm-list <name> delete`,
	// added in #2848) both reference an FRR `bgp community-list <name>` that
	// xpf renders ONLY from a defined `policy-options community <name>`. With
	// no validation, a term naming an UNDEFINED community committed cleanly and
	// broke at FRR render time: a dangling `match community <name>` is rejected
	// by frr-reload (a single vtysh -f add-batch exits non-zero on any
	// CMD_WARNING_CONFIG_FAILED, failing the WHOLE reload and leaving routing
	// stale), and a dangling `set comm-list <name> delete` is likewise
	// rejected. The strict commit / commit-check path hard-rejects so the typo
	// is operator-visible (naming the policy, term, and missing community); the
	// tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config carrying the typo still BOOTS
	// (#1960 fail-closed-on-load class). Runs on the fully-compiled *Config so
	// the community map is populated regardless of authoring order. The
	// `then community (set|add)` and bare replacement operands are separately
	// resolved once in the compiler post-pass, then checked as literals by
	// strict validation and the renderer; strict commit rejects invalid values.
	// On tolerant ingress this flag downgrades the combined reference/value
	// validator to a warning, and the renderer omits invalid set clauses.
	lenientPolicyCommunityRef bool

	// lenientSNMPv3KeyMaterial (#7530) downgrades the partial-credential
	// rejection to a warning on the tolerant Load / SyncApply ingress. An
	// already-persisted or peer-synced config carrying a protocol without its
	// key served at the lower level before this gate and still does, so
	// refusing to boot would cost availability with no gain in security --
	// while a warning gets the operator to the fix (#1960 no-brick).
	lenientSNMPv3KeyMaterial bool

	// lenientSNMPv3SecurityKeyword (#9155) downgrades the unknown-protocol-
	// keyword rejection on the tolerant ingress. A DEDICATED flag rather than a
	// reuse of the one above, although both gates guard the same property and
	// share the #1960 no-brick reasoning: sharing one switch means a future
	// change to either gate's tolerant behaviour silently changes the other's,
	// and these two fire on different evidence (a keyword in the AST vs a
	// protocol/password pair in the compiled config).
	//
	// The tolerant downgrade is SAFE here only because pkg/snmp's runtime floor
	// was fixed in the same change to key on configured intent rather than key
	// presence. Without that, warning on this path would mean a persisted
	// pre-gate config still serves an authPriv user in clear.
	lenientSNMPv3SecurityKeyword bool
	// lenientSNMPv3BarePassword (#14401) downgrades the bare-password-leaf
	// rejection on the tolerant ingress. A DEDICATED flag rather than a
	// reuse of the #9155 one above, although both gates guard the same
	// property and share the #1960 no-brick reasoning: sharing one switch
	// means a future change to either gate's tolerant behaviour silently
	// changes the other's, and these two fire on different evidence (a
	// bare password leaf vs an unknown protocol keyword in the AST).
	lenientSNMPv3BarePassword bool
	// lenientPolicyASPathRef (#7471) downgrades the dangling `from as-path`
	// rejection to a warning on the tolerant Load / SyncApply ingress, so an
	// already-persisted or peer-synced config carrying the typo still boots
	// (#1960 no-brick). Its own flag rather than sharing the community one, so
	// the two findings stay independently attributable.
	lenientPolicyASPathRef bool
	// lenientPolicyASPathRegex (#6686) downgrades the as-path regex gate
	// (validatePolicyASPathRegexStrict) from a hard compile error to a
	// cfg.Warnings entry. xpf renders one `bgp as-path access-list <name>
	// permit <regex>` line per `policy-options as-path` definition; an EMPTY
	// regex is an incomplete FRR command and a malformed one fails FRR's
	// regcomp, and either is a CMD_WARNING_CONFIG_FAILED that exits the whole
	// vtysh add-batch non-zero — failing the ENTIRE frr-reload, not just this
	// list, and leaving every dynamic routing change stale. The strict commit
	// / commit-check path hard-rejects so the operator sees it (naming the
	// as-path and the line that would be rendered); the tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config still BOOTS (#1960 fail-closed-on-load class), with
	// pkg/frr's translation belt keeping the untranslatable definition out
	// of frr.conf on that path so the reload survives. Runs on the
	// fully-compiled *Config so the as-path map is populated regardless of
	// authoring order. Same doctrine as lenientPolicyCommunityRef.
	lenientPolicyASPathRegex    bool
	lenientPolicyCommunityRegex bool // #8449: sibling of the as-path gate; see lenientPolicyASPathRegex
	// lenientBGPNeighborDescriptionPipe16776 (#16776) downgrades the
	// neighbor-description "| " rejection to a warning on tolerant
	// load / peer-sync (#1960); the render belt omits the line.
	lenientBGPNeighborDescriptionPipe16776 bool
	// lenientPolicyThenOperands downgrades the compiled #12070/#12513 operand
	// gate and the #12517 then-tail gate to warnings for tolerant loads. The
	// FRR renderer omits invalid operands; quoted-then reject parsing retains
	// Action=reject.
	lenientPolicyThenOperands bool
	// lenientPolicyNamelessTerm12521 downgrades the routing-policy nameless
	// term gate `validatePolicyNamelessTermsAST12521` to a warning on tolerant
	// load / peer-sync.
	lenientPolicyNamelessTerm12521 bool
	// lenientPolicyReservedRedistName (#5116/#12065) downgrades the reserved
	// route-map-suffix gate (validatePolicyReservedRedistNameStrict) from a
	// hard compile error to a cfg.Warnings entry. Generated source-protocol
	// redistribute maps use ReservedRedistSuffix ("-xpf-redist") in FRR's
	// global name-keyed route-map namespace; an operator policy-statement
	// ending in that suffix can collide and silently alter routing policy.
	// Strict commit / commit-check hard-rejects the name; an already-persisted
	// or peer-synced config an older binary accepted must still BOOT (warn)
	// per the #1960 fail-closed-on-load doctrine — the render path carries
	// redistProtocolMapCollision (pkg/frr) as a defense-in-depth collision
	// guard. Same doctrine as lenientRoutingExportRef.
	lenientPolicyReservedRedistName bool
	// lenientPolicyReservedChainName (#5442) downgrades the reserved
	// composed-chain route-map-suffix gate (validatePolicyReservedChainNameStrict)
	// from a hard compile error to a cfg.Warnings entry. An operator
	// policy-statement whose name ends in the reserved ReservedChainSuffix
	// ("-xpf-chain") collides in FRR's global name-keyed route-map namespace with
	// the composed BGP policy-chain route-map the renderer derives for an ordered
	// import/export chain of length >= 2 (#5277); FRR merges same-named
	// route-maps, which can silently alter the operator's BGP filtering. The
	// strict commit / commit-check path hard-rejects such a name so it is
	// operator-visible; an already-persisted or peer-synced config an older
	// binary accepted must still BOOT (warn) per the #1960 fail-closed-on-load
	// doctrine — the render path carries a defense-in-depth collision guard
	// (bgpComposedChainCollision, pkg/frr) that fails the managed-section apply
	// CLOSED on the tolerant path, so a leniently-loaded collision cannot leak.
	// Same doctrine as lenientPolicyReservedRedistName.
	lenientPolicyReservedChainName bool
	// lenientPrefixListReservedRIPGate16866 downgrades the
	// #16866 reserved RIP-gate prefix-list namespace gate
	// (validatePrefixListReservedRIPGateStrict) to a warning on
	// tolerant paths; the pkg/frr apply guard fails closed.
	lenientPrefixListReservedRIPGate16866 bool
	// lenientPolicyReservedOrName16868 downgrades the #16868 OR-namespace gate.
	lenientPolicyReservedOrName16868 bool
	// lenientFRRNameAliasCollision16867 (#16867) downgrades the
	// frrName-alias pair-collision gate to a warning on tolerant paths:
	// a config persisted by an older binary may already carry a literal
	// alias beside its source name. It must still boot (#1960); the
	// render-side frrNameAliasCollision fails the apply CLOSED.
	lenientFRRNameAliasCollision16867 bool
	// lenientVRRPVirtualAddress (#3013) downgrades the VRRP virtual-address
	// subnet-containment gate (validateVRRPVirtualAddressSubnet) from a hard
	// compile error to a cfg.Warnings entry. A VRRP virtual-address that does
	// not fall within any subnet configured on the same interface unit for the
	// matching family — e.g. `family inet address 10.0.61.1/24` with
	// `vrrp-group 1 virtual-address 10.0.99.1/24` — committed cleanly but is a
	// commit-time configuration error in Junos/vSRX. At runtime the daemon
	// installs the VIP with no connected route covering it, so return traffic
	// sourced from the VIP has no on-link subnet association — a silent
	// blackhole the operator only sees as dropped traffic. The strict commit /
	// commit-check path hard-rejects so the operator-error is visible (naming
	// the interface, unit, group, VIP, and family); the tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config an older binary accepted still BOOTS (#1960
	// fail-closed-on-load class). Same doctrine as lenientBackupRouterDst.
	lenientVRRPVirtualAddress bool

	// lenientVRRPVIPCount (#6779) downgrades the VRRP virtual-address
	// per-family cardinality gate (validateVRRPVIPCountStrict) from a hard
	// compile error to a cfg.Warnings entry. A VRRP advertisement's address
	// count is a single wire byte (RFC 5798 §5.2.4), so at most 255 addresses
	// of one family fit — 254 for IPv6, where §6.1 reserves the first slot for
	// the mandatory link-local prepend. pkg/vrrp Marshal REFUSES an
	// out-of-range count rather than truncating it (#5090), and sendAdvert
	// discards that error at slog.Debug, so an oversized set makes every advert
	// fail AFTER becomeMaster has already claimed the VIPs and published
	// MASTER: the node holds the addresses while emitting nothing, its peer
	// times out and promotes too (dual-master), or — when the peer shares the
	// same synced config — the addresses are stranded with no advertising
	// owner. The strict commit / commit-check path hard-rejects so the operator
	// error is visible; the tolerant load / peer-sync paths downgrade to a
	// warning so an already-persisted or peer-synced config an older binary
	// accepted still BOOTS (#1960 fail-closed-on-load class). The pkg/vrrp
	// runtime guards independently refuse to build the instance
	// (UpdateInstances) and refuse to claim MASTER (becomeMaster), so a
	// leniently-loaded oversized set is bounded — a WARN plus a group held out
	// of the election — not a silent non-advertising owner. Same doctrine as
	// lenientRethVRRPGroupID.
	lenientVRRPVIPCount bool

	// lenientVRRPVIPEmpty (#7577) downgrades the VRRP empty-virtual-address gate
	// (validateVRRPVIPEmptyStrict) from a hard compile error to a cfg.Warnings
	// entry. An explicit `vrrp-group` with no parseable virtual address claims
	// its group and advertises nothing: sendAdvert emits a per-family advert only
	// when that family's slice is non-empty, so Marshal is never reached and its
	// MinAdvertAddrCount floor never fires, while becomeMaster returns true
	// regardless and seats the instance in the election as a silent
	// non-advertising MASTER.
	//
	// UNLIKE the #6779 oversized case, there is NO pkg/vrrp runtime guard behind
	// this downgrade -- UpdateInstances and becomeMaster both accept a VIP-less
	// instance today. So a leniently-loaded empty group keeps exactly the current
	// behaviour rather than being held out of the election. That is intended: the
	// tolerant path must not brick a node over a group that is merely inert, and
	// an empty set claims no addresses, so unlike an oversized one it cannot
	// produce a duplicate-address collision.
	lenientVRRPVIPEmpty bool

	// lenientVRRPVIPCrossGroup (#14407) downgrades the cross-group VIP
	// overlap gate (validateVRRPVIPCrossGroupStrict) from a hard compile
	// error to a cfg.Warnings entry. Two distinct VRRP elections (distinct
	// VRIDs, explicit-vs-explicit or explicit-vs-RETH) claiming one canonical
	// VIP on the same kernel interface+family can elect different masters
	// under divergent per-node track state, so both nodes install and
	// advertise the same address (dual-master duplicate-IP). The strict
	// commit / commit-check path hard-rejects naming the VIP and both
	// groups; the tolerant load / peer-sync paths downgrade to a warning so
	// an already-persisted or peer-synced config still boots (#1960
	// no-brick). The pkg/vrrp runtime backstop in UpdateInstances refuses
	// the second claimant, so a leniently-loaded duplicate is bounded to
	// one seated election rather than two masters for one VIP.
	lenientVRRPVIPCrossGroup bool
	// lenientVRRPVIPOwner (#16764) downgrades the VIP-equals-own-unit-address
	// gate (validateVRRPVIPOwnerStrict) from a hard compile error to a
	// cfg.Warnings entry. The shape is the RFC 5798 address owner (VIP ==
	// a real unit address, priority 255), which pkg/vrrp cannot serve: the
	// advert source excludes VIPs and every VIP is deleted on BACKUP/stop,
	// so the group advertises nothing while reporting MASTER and strips
	// the unit's own address. The strict commit / commit-check path
	// hard-rejects naming the interface, unit, group and VIP; the tolerant
	// load / peer-sync paths warn so an already-persisted or peer-synced
	// config still boots (#1960 no-brick) and keeps today's behaviour
	// until corrected.
	lenientVRRPVIPOwner bool
	// lenientVRRPInstanceIdentity (#15688) downgrades the VRRP instance
	// identity gate (validateVRRPInstanceIdentityStrict) from a hard compile
	// error to a cfg.Warnings entry. A duplicate (kernelInterface, VRID,
	// family) group or an explicit group colliding with a RETH-derived
	// 100+RG VRID on the same kernel device made UpdateInstances return a
	// whole-batch error, aborting every VRRP instance on the node. The
	// strict commit / commit-check path hard-rejects; the tolerant load /
	// peer-sync paths warn so an already-persisted or peer-synced config
	// still boots (#1960 no-brick). UpdateInstances now skips only the
	// offending duplicate/overlap, so a leniently-loaded collision is
	// bounded to the colliding election rather than the whole node.
	lenientVRRPInstanceIdentity bool
	// lenientVRRPTrackRef (#15048) downgrades the track-interface
	// declared-reference gate (validateVRRPTrackInterfaceRefStrict) from a
	// hard compile error to a cfg.Warnings entry. A track-interface naming
	// no configured interface or unit resolves to no netdev, so the group
	// is held at reduced priority forever with tracking disabled. The
	// strict commit / commit-check path hard-rejects naming the ref; the
	// tolerant load / peer-sync paths warn so an already-persisted or
	// peer-synced config still boots (#1960 no-brick).
	lenientVRRPTrackRef bool

	// lenientVRRPVIPPrefix (#15050/#16558) controls the host-prefix
	// fallback for a bare VRRP virtual-address with NO same-family
	// enclosing prefix, and downgrades the remaining strict checks in
	// validateVRRPVIPPrefixStrict (no-enclosing bare VIP,
	// virtual-link-local-address, inet6-advertise-interval range) to
	// warnings. Since #16558 every path normalizes a bare VIP that HAS
	// an enclosing prefix to that prefix (the Juniper spelling commits
	// to the same VRRPGroup as the CIDR form); only the no-enclosing
	// case differs: strict rejects it by name, tolerant warns and
	// rewrites it with a /32//128 host prefix so an already-persisted
	// or peer-synced config still boots AND actuates (#1960 no-brick).
	lenientVRRPVIPPrefix bool

	// lenientDNATToScope (#3444) downgrades the destination-NAT rule-set
	// `to` scope reject (validateDNATRuleSetToScopeAST) from a hard compile
	// error to a cfg.Warnings entry. Junos destination NAT rule-sets have
	// only a `from` clause (DNAT translates the destination on inbound, so
	// there is no egress context yet); xpf's schema briefly advertised a
	// `to` scope under `security nat destination rule-set` and the compiler
	// Cartesian-expanded it onto each NATRuleSet, but the userspace snapshot
	// builder and the Rust DNAT runtime model ONLY the `from` clause — so a
	// configured `to zone|interface|routing-instance` was silently dropped
	// and the translation applied regardless of the operator's declared
	// destination context (a silent functional lie). The strict commit /
	// commit-check path hard-rejects so the operator error is visible; the
	// tolerant load / peer-sync paths downgrade to a warning so an
	// already-persisted or peer-synced config an older binary accepted still
	// BOOTS (#1960 fail-closed-on-load class) — the `to` scope is ignored
	// either way, now flagged. Same doctrine as
	// lenientUnsupportedInterfaceStanzas.
	lenientDNATToScope bool

	// lenientNATMixedScope (#4881) downgrades the NAT rule-set mixed-scope-kind
	// reject (validateNATRuleSetMixedScopeAST) from a hard compile error to a
	// cfg.Warnings entry. A single `from` / source-`to` / static-`from` NAT
	// clause that mixes scope KINDS (e.g. `from zone trust` + `from interface
	// ge-0/0/1.0`) is OR-expanded by the #3096 Cartesian product into multiple
	// typed rule-sets — matching EITHER scope, which WIDENS the NAT match beyond
	// the intended ingress/egress boundary and contradicts Junos' one-kind-per-
	// clause rule. The strict commit / commit-check path hard-rejects so the
	// operator error is visible; the tolerant load / peer-sync paths downgrade
	// to a warning so an already-persisted or peer-synced config an older binary
	// accepted still BOOTS (#1960 fail-closed-on-load class). Same doctrine as
	// lenientDNATToScope.
	lenientNATMixedScope bool

	// lenientNATEmptyScope downgrades a present NAT from/to clause with no
	// non-empty scope values to a warning. Such a clause is not an absent
	// clause: strict commit rejects it, and the compiler does not inject the
	// match-any default for it (#7525).
	lenientNATEmptyScope bool

	// lenientNATTerminalAction (#5628, codex-review-181 M16) downgrades the
	// source/destination NAT terminal-action cardinality gate
	// (validateNATTerminalActionCardinalityStrict) from a hard compile error to
	// a cfg.Warnings entry. A NAT rule whose complete `then {}` block carries
	// ZERO terminal actions (actionless — the snapshot builder installs no
	// translation and the rule does not stop evaluation, so an intended `off`
	// exemption silently disappears and the traffic falls through: translated by
	// a later broader rule if one matches, otherwise left untranslated) or TWO+
	// mutually-exclusive actions inside
	// one block (`off` + `pool`, `interface` + `pool` — before #5628 the compiler
	// picked one by packed-key / child order; it now records every field and the
	// DATAPLANE resolves the rule by a fixed precedence, so all but one authored
	// action is silently discarded) was previously accepted. The strict commit /
	// commit-check
	// path hard-rejects so the malformed rule is operator-visible; the tolerant
	// load / peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config an older binary accepted still BOOTS (#1960 fail-
	// closed-on-load class) — a leniently-loaded actionless rule is NOT inert
	// (see the ZERO-actions wording above), though HOW it fails to be inert
	// differs by kind: source NAT EMITS the rule and the Rust matcher's `else`
	// arm continues past it, destination NAT SKIPS it in the builder. Either way
	// the traffic falls through rather than being exempted. A contradictory rule
	// records EVERY authored field (the else-if→if setter change) — two of them,
	// or three for `interface` + `off` + `pool` — unifying the hierarchical path
	// with the pre-existing flat-set behavior rather than the old Go
	// single-field child-order pick. Resolution is then by a FIXED precedence,
	// which is off-precedence only when the contradiction CONTAINS `off`:
	// `interface` + `pool` carries none, and interface mode wins there while the
	// authored pool is discarded (#6820 round 3 — the earlier "off-precedence
	// governs" wording was quantified over all contradictions and is false for
	// that pair).
	// Only a malformed rule reaches this — the strict commit path rejects it.
	// Duplicate `then` CONTAINERS remain #3850 last-wins (the gate counts the
	// winning block only). Same doctrine as lenientNATMixedScope.
	lenientNATTerminalAction bool
	// lenientInterfaceUnitAliasCollisions (#5631, codex-review-181 M23)
	// downgrades the numeric interface-unit alias reject
	// (validateInterfaceUnitAliasCollisionsAST) from a hard compile error to a
	// cfg.Warnings entry. Two distinct unit spellings under one interface that
	// canonicalize to the same logical unit (e.g. `unit 00` and `unit 0`)
	// collide on `ifc.Units[unitNum]` with last-writer-wins for the unit
	// filter but append-only accumulation for the interface tunnel addresses —
	// so the winning firewall filter and the surviving tunnel addresses depend
	// on config order (a fail-open on the security filter). The strict commit /
	// commit-check path hard-rejects so the operator collapses the aliases; the
	// tolerant load / peer-sync paths downgrade to a warning so an already-
	// persisted or peer-synced config an older binary accepted still BOOTS
	// (#1960 fail-closed-on-load class). Same doctrine as
	// lenientUnsupportedInterfaceStanzas.
	lenientInterfaceUnitAliasCollisions bool

	// lenientEventWithinTrigger (#3751) downgrades the event-options
	// within/trigger numeric gate (validateEventOptionsWithinAST) from a hard
	// compile error to a cfg.Warnings entry. A non-numeric / negative / zero /
	// out-of-range `within <seconds>` or `trigger (on|until) <count>` value,
	// or a `within` clause carrying BOTH `trigger on` and `trigger until`, was
	// previously accepted: compileEventOptions dropped the strconv.Atoi error
	// and coerced the field to 0, and the engine's withinMatches then treated
	// a 0 threshold as an unconditional match — a typo silently converted a
	// threshold-gated remediation into an ALWAYS-FIRE one (fail-open). The
	// strict commit / commit-check path hard-rejects so the operator error is
	// visible (naming the policy and the exact value); the tolerant load /
	// peer-sync paths downgrade to a warning so an already-persisted or
	// peer-synced config an older binary silently accepted still BOOTS (#1960
	// fail-closed-on-load class) — on that boot the engine's withinMatches
	// fails CLOSED (does not fire) on a clause with no usable positive
	// threshold, so the mis-arrived 0 no longer over-fires. Same doctrine as
	// lenientEventAttributesMatch (its attributes-match sibling).
	lenientEventWithinTrigger bool

	// lenientEventInert14660 (#14660) downgrades the event-options
	// closed-world gate (validateEventOptionsInertAST: unknown event
	// names, non-change-configuration `then` actions, and undeclared
	// event-options / policy children) from a hard compile error to a
	// cfg.Warnings entry. The strict commit / commit-check path
	// hard-rejects so the operator learns the remediation can never
	// fire or execute; the tolerant load / peer-sync paths downgrade
	// to a warning so an already-persisted or peer-synced config an
	// older binary silently accepted still BOOTS (#1960). The inert
	// policy never fires / never executes on that boot, which is the
	// pre-existing runtime behaviour, now surfaced. Same doctrine as
	// lenientEventWithinTrigger.
	lenientEventInert14660 bool

	// lenientEventChangeConfigCommands (#19459) downgrades the event-options
	// `then change-configuration commands` payload gate
	// (ValidateEventChangeConfigCommandsStrict /
	// validateEventChangeConfigCommandsLenient: >MaxEventThenCommands commands,
	// non-set/delete verbs such as deactivate/activate, or unparseable
	// set/delete syntax) from a hard compile error to a cfg.Warnings entry.
	// Strict commit / commit-check hard-rejects payloads that
	// eventengine.classifyPlan deterministically rejects at fire time;
	// tolerant load / peer-sync warns so an already-persisted or peer-synced
	// config still BOOTS (#1960), while classifyPlan continues to reject
	// those batches fail-closed at runtime. Same doctrine as
	// lenientEventInert14660.
	lenientEventChangeConfigCommands bool

	// lenientFirewallTCPFlags (#4953) downgrades the firewall-filter
	// `from tcp-flags` enforceability reject (validateFirewallTCPFlagsStrict:
	// disjunction, negated group, unknown flag, dangling negation, or a
	// required/forbidden contradiction) from a hard compile error to a
	// cfg.Warnings entry. Before #3076 such an expression committed cleanly and
	// the constraint was silently dropped on the wire (fail-OPEN); #3076 added
	// an inline reject in compileFirewall, but the P4 section dispatch calls
	// compileFirewall with NO compileOpts, so the reject could not be
	// mode-gated — an upgraded node whose already-persisted config carried the
	// expression blacked out on load (CompileConfigLenient returned the error →
	// ActiveConfig()==nil) and a standby's SyncApply alarm-looped. Set ONLY on
	// the tolerant load / peer-sync paths so an already-accepted config still
	// BOOTS; commit / commit-check stay strict. The leniently-loaded term keeps
	// its raw TCPFlags, which the userspace snapshot builder marks
	// TCPFlagsUnparseable to fail the term CLOSED (#3367) — a fail-closed deny
	// sentinel, never a match-all widening. Same doctrine as lenientFilterDSCP.
	lenientFirewallTCPFlags bool

	// lenientCoSNumericCodePoint (#4953) downgrades the class-of-service
	// numeric DSCP/PCP code-point range reject (a `code-point`/`code-points`
	// token that is an integer outside the 6-bit DSCP domain 0..63 or the
	// 3-bit PCP domain 0..7, on either a classifier or a rewrite-rule) from a
	// hard compile error to a cfg.Warnings entry. Before #2447 such a token was
	// silently dropped at the Go layer and the dataplane masked it (dscp&0x3f /
	// pcp.min(7)) onto a DIFFERENT traffic class; #2447 made it a hard commit
	// reject, but the reject lives inside compileClassOfService (which the P4
	// dispatch calls with no compileOpts), so it could not be mode-gated — an
	// upgraded node whose already-persisted config carried the value blacked
	// out on load and a standby's SyncApply alarm-looped. Set ONLY on the
	// tolerant load / peer-sync paths so an already-accepted config still
	// BOOTS; on that boot the offending entry is dropped, exactly the pre-#2447
	// fail-safe. Commit / commit-check stay strict. Same doctrine as
	// lenientFirewallTCPFlags.
	lenientCoSNumericCodePoint bool

	// lenientNonNumericUnit (#5829) downgrades the malformed logical-unit
	// identity gate (a non-numeric / negative / overflow `interfaces <if>
	// unit <id>`) from a hard compile error to a cfg.Warnings entry with the
	// offending unit quarantined (skipped, its children NOT reattached to any
	// other unit). Strict commit / commit-check hard-reject so a unit-level
	// firewall filter cannot commit and then silently vanish (fail-open). Set
	// ONLY on the tolerant load / peer-sync paths (CompileConfigLenient /
	// CompileConfigForNodeLenient) so a config an older binary already
	// persisted — which silently dropped the bad unit — still BOOTS, now with
	// a deterministic warning instead of a silent drop. Same doctrine as
	// lenientCoSNumericCodePoint. Like the other lenient gates this is an
	// AST-level compile decision the read-only SchemaValidate walk cannot make
	// (and since #1319 PR 2 SchemaValidate violations only warn on tolerant
	// paths anyway).
	lenientNonNumericUnit bool

	// lenientInterfaceUnitRef (#5933) downgrades the cross-subsystem interface
	// `.unit`-suffix reference gate (a malformed logical unit in a
	// class-of-service / security-zone / routing-instance interface reference)
	// from a hard compile error to a cfg.Warnings entry. Strict commit /
	// commit-check hard-reject so a malformed `.unit` reference cannot commit and
	// then silently mis-bind (the CoS shaper never attaches, the zone-membership
	// key never matches, the route-leak member is dropped). Set ONLY on the
	// tolerant load / peer-sync paths so a config an older binary already
	// persisted — which silently ignored the bad reference — still BOOTS, now
	// with a deterministic warning. Same doctrine as lenientNonNumericUnit
	// (#5829); this closes the residual #5829 deferred to #5933.
	lenientInterfaceUnitRef bool

	// lenientRIMemberCollision (#9821) downgrades the routing-instance member
	// declared-name / unit-ref collision gate (a member that claims a key
	// which is BOTH a declared interface name and `base.<unit>` of another
	// declared interface's non-nil unit) from a hard compile error to a
	// cfg.Warnings entry. Strict commit / commit-check hard-reject so the two
	// objects cannot commit and then disagree about instance, bind and
	// overlap across consumers. Set ONLY on the tolerant load / peer-sync
	// paths so a config an older binary already persisted — which compiled
	// and silently conflated the two — still BOOTS, now with a deterministic
	// warning. Same doctrine as lenientInterfaceUnitRef (#5933).
	lenientRIMemberCollision bool
	// lenientRIDualClaim11060 (#11060) downgrades a cross-RI Linux-device
	// ownership conflict from a hard compile error to a tolerant-load
	// quarantine. Strict commit rejects aliases or refs resolving to the same
	// kernel device; tolerant boot removes every conflicting membership,
	// leaves the device unbound, and records alarm/metric evidence while
	// preserving unaffected units from a bare member.
	lenientRIDualClaim11060 bool
	// lenientRIMgmtMember11392 warns about management-class RI list members on
	// tolerant load/peer-sync so existing configs still boot. Strict commit
	// rejects these members because fxp*/fab*/em* are owned by vrf-mgmt.
	lenientRIMgmtMember11392 bool
	// lenientTunnelRITarget12520 (#12520, #14390) warns instead of rejecting
	// an undefined, forwarding or reserved-management explicit tunnel
	// routing-instance target on load/sync, and removes that tunnel (the
	// #9909 posture) so it installs in no routing domain. A removed GRE
	// tunnel whose outer identity another tunnel already owns in the
	// default instance gets the #10654 collision diagnostic.
	lenientTunnelRITarget12520 bool
	// lenientRoutingInstanceType9814 (#9814) downgrades the routing-instance
	// instance-type value-domain gate (validateRoutingInstanceTypeStrict9814)
	// from a hard compile error to a cfg.Warnings entry. A mistyped or
	// unimplemented type was accepted on all four config channels and then
	// silently treated as a VRF by every consumer, creating a VRF the operator
	// may have asked NOT to have. The strict commit / commit-check path
	// hard-rejects so the typo is operator-visible; the tolerant load /
	// peer-sync paths warn so an already-persisted or peer-synced config
	// carrying it still BOOTS (#1960) — the raw value stays live as a VRF, see
	// the gate's comment. Same doctrine as lenientRIMemberCollision.
	lenientRoutingInstanceType9814 bool

	// lenientInterfaceRangeBudget (#8438) downgrades the total interface-range
	// expansion budget from a hard compile error to a cfg.Warnings entry. The
	// expansion is SKIPPED either way — the harm is the replay cost itself, so a
	// tolerant path that expanded anyway would stall the peer and every boot for
	// minutes to hours. Set ONLY on the tolerant load / peer-sync paths so a
	// config an older binary already persisted still BOOTS (#1960 no-brick),
	// with its interface-range members simply not materialized.
	lenientInterfaceRangeBudget bool

	// lenientFabricMemberDefined (#8444) downgrades the chassis-cluster fabric
	// member-interface existence gate (a typo'd `interfaces fabN fabric-options
	// member-interfaces` entry for THIS node's slot) from a hard compile error to
	// a cfg.Warnings entry. Strict commit / commit-check hard-reject because the
	// typo commits clean today and leaves cc.FabricInterface empty, which silently
	// skips every fabric bring-up — the node runs with NO fabric link. Set ONLY on
	// the tolerant load / peer-sync paths so a config an older binary already
	// persisted still BOOTS (#1960 no-brick); the fabric is already down in that
	// case, so warning rather than refusing to start strictly improves it.
	lenientFabricMemberDefined bool

	// lenientBridgeDomainVlanID (#6687) downgrades the bridge-domain
	// `vlan-id-list` parse / range gate from a hard compile error to a
	// cfg.Warnings entry plus a dropped value. The strict commit /
	// commit-check path rejects a non-numeric or out-of-range (not 1-4094)
	// id in ANY slot of the list; before #6687 only slot 0 was examined, so
	// `vlan-id-list [ 10 99999 ]` committed clean and compiled as VLAN 10.
	// Widening the read without this flag would make a config that the old
	// gate ACCEPTED refuse to boot after an upgrade, which is precisely what
	// the tolerant load / peer-sync path exists to prevent (#1960). The
	// dropped value was never installed under the old compiler either, so a
	// leniently-loaded config carries exactly the VLAN set master compiled —
	// only the warning is new. This is a per-value decision inside
	// compileBridgeDomains rather than a declarative typed leaf, so the check
	// does NOT live in SchemaValidate; putting it there would also mask the
	// tail, since a strict schema gate firing first hides whether the
	// compiler's own check ever ran. Same doctrine as lenientSNMPTrapGroup.
	lenientBridgeDomainVlanID bool

	// lenientInterfaceAddressList (#9424) downgrades the bracketed
	// interface-address-list gate — a token inside `address [ ... ]` that is
	// neither a valid address for its family nor a declared `address`
	// sub-statement — from a hard compile error to a cfg.Warnings entry. Set
	// ONLY on the tolerant load / peer-sync paths so an already-persisted or
	// peer-synced config still boots (#1960 no-brick); the compiled unit
	// carries the addresses that DID parse, which is strictly more than the
	// pre-#9424 behaviour of keeping only the first. Candidate commit /
	// commit-check stay strict, because the typed-leaf gate validates only the
	// first key slot of an `address` leaf and would otherwise let the garbage
	// through unremarked — the same silence the issue is about.
	lenientInterfaceAddressList bool
	// lenientInterfaceBandwidth (#11801) warns and leaves malformed interface
	// bandwidth unset on tolerant loads so an already-persisted config still
	// boots; strict compilation rejects the value with its leaf path.
	lenientInterfaceBandwidth bool
	// lenientInterfaceDuplex (#11824) warns and clears invalid duplex values
	// on tolerant loads; strict compilation rejects them.
	lenientInterfaceDuplex bool
	// lenientInterfaceSpeed (#11797) warns and clears unsupported speed
	// tokens on tolerant loads; strict compilation rejects them.
	lenientInterfaceSpeed bool

	// lenientVlanUnitMTU (#9837) downgrades the tagged-unit-MTU gate — a
	// tagged unit whose family MTU exceeds the interface-level `mtu` — from
	// a hard compile error to a cfg.Warnings entry. Set ONLY on the tolerant
	// load / peer-sync paths so an already-persisted or peer-synced config
	// still boots (#1960 no-brick); the runtime `failed to set VLAN
	// sub-interface MTU` warning already covers the leniently-loaded case.
	// Candidate commit / commit-check stay strict, because the kernel
	// refuses the child MTU and the committed value would otherwise never
	// be realised — the same silence the issue is about.
	lenientVlanUnitMTU bool

	// lenientIPv6UnitMTU13936 downgrades the RFC 8200 minimum-MTU gate on
	// tolerant load / peer-sync paths so previously persisted state can boot.
	lenientIPv6UnitMTU13936 bool

	// lenientUserspaceRxMTU16244 (#16244) downgrades the userspace
	// single-frame MTU gate — a dataplane-bound interface whose effective
	// MTU exceeds the AF_XDP UMEM budget — from a hard compile error to a
	// cfg.Warnings entry. Set ONLY on the tolerant load / peer-sync paths
	// so an already-persisted or peer-synced jumbo config still boots
	// (#1960 no-brick); the #9727 advisory is suppressed there, so this
	// downgraded warning is that path's MTU signal. Candidate commit /
	// commit-check stay strict, because the committed MTU would otherwise
	// never be received by the userspace dataplane.
	lenientUserspaceRxMTU16244 bool

	// lenientInterfaceNumericBounds (#9899 F030/F031) downgrades the
	// interface tunnel/VLAN numeric gate — a tunnel key/TTL or vlan-id /
	// inner-vlan-id token that is non-canonical (sign/whitespace/garbage) or
	// out of range (key 0..4294967295, TTL 1..255, VLAN 0..4094) — from a
	// hard compile error to a cfg.Warnings entry plus quarantine. Set ONLY on
	// the tolerant load / peer-sync paths so an already-persisted or
	// peer-synced config still boots (#1960 no-brick). A malformed
	// interface-level tunnel quarantines the whole owning interface; a
	// malformed unit tunnel/VLAN skips only the owning unit, so valid
	// siblings still compile and no keyed->unkeyed, inherited-tunnel, or
	// tagged->untagged fallback survives. Candidate commit / commit-check
	// stay strict. Same doctrine as lenientInterfaceAddressList.
	lenientInterfaceNumericBounds bool
	// lenientBareLeafInstance9838 (#9838) downgrades the bare-leaf
	// interface / routing-instance gate (validateBareLeafInstance9838)
	// from a hard compile error to a cfg.Warnings entry on the tolerant
	// load / peer-sync paths. `interfaces { ge-0/0/0; }` and
	// `routing-instances { ri1; }` compile to no instance while their
	// empty braced spellings compile one. Commit / commit-check stay
	// strict so the silent divergence is refused; an already-persisted
	// or peer-synced config an older binary accepted must still BOOT
	// (warn) per the #1960 fail-closed-on-load doctrine — leniently
	// loaded the instance is exactly as absent as it already was, now
	// flagged. Same doctrine as lenientInterfaceAddressList.
	lenientBareLeafInstance9838 bool

	// lenientSystemHostname (#10003) downgrades the packed `system
	// host-name <value>` admission check from a strict compile error to a
	// cfg.Warnings entry on tolerant Load / SyncApply paths. The typed schema
	// walk owns the nested/block spelling; this flag covers the compact
	// spelling because compileSystem reads it directly from the system node's
	// Keys. Existing persisted or peer-synced names must still boot (#1960).
	lenientSystemHostname bool

	// lenientSystemLoginUID11826 downgrades an invalid configured login UID
	// from a strict compile error to a warning on tolerant load / peer-sync.
	// The compiler marks it invalid so daemon apply never turns it into
	// useradd's automatic-UID behavior.
	lenientSystemLoginUID11826 bool

	// lenientSystemAAA10831 preserves boot and peer-sync behavior for an
	// already-persisted unsupported AAA stanza while surfacing the local-only
	// authentication limitation as a warning. New strict compiles reject it.
	lenientSystemAAA10831 bool

	// lenientSystemTimeZone (#19483) downgrades an unresolvable configured
	// `system time-zone` (nonexistent zone, Junos `GMT±N` offset form,
	// zoneinfo directory, `Local`/`localtime`) from a strict compile error to
	// a cfg.Warnings entry on tolerant Load / SyncApply paths (#1960 no-brick),
	// naming the scheduler fail-closed impact when cfg.Schedulers is non-empty.
	lenientSystemTimeZone bool

	// nodeID (#4329, #17157) carries the runtime cluster node identity (from
	// /etc/xpf/node-id, or `-node-id` on `xpfd check-config`) into
	// compileExpanded so it can be stamped onto the compiled
	// ClusterConfig.NodeID BEFORE any NodeID-dependent derivation runs
	// (see resolveDerivedConfig). It is the ONLY node-identity channel:
	// compileTree stamps it from its own *int selector (nodeID != nil
	// IS the node-aware condition, the #16167 pointer-alone presence),
	// so no parallel boolean can disagree with the stamped value. Nil:
	// the standalone CompileConfig path leaves it nil so single-node
	// compiles are unchanged. A negative id (defensive) never stamps
	// (resolveDerivedConfig's `>= 0` guard), which also holds the full
	// rationale and remaining guards.
	nodeID *int
	// zoneQuarantineNames (#13095) carries the pre-expansion three-view
	// runtime zone-name union validateZoneIDCollisionAST computed, so
	// compileExpanded can stamp it onto cfg.ZoneQuarantineNames BEFORE the
	// zone-membership / secure-tunnel / advisory gates read the quarantine
	// set. compileTree sets it right after the collision gate; a direct
	// compileExpanded caller that leaves it nil stamps the empty set and
	// ZoneQuarantineNamesForConfig falls back to cfg's own zone keys,
	// which is the pre-#13095 behavior.
	zoneQuarantineNames []string
	// physicalInterfaces (#15037) carries the pre-expansion physical
	// interface-name set (top level + every groups block + fabric
	// members) so compileExpanded can stamp it onto cfg for the
	// interface-monitor name gate. compileTree computes it right after
	// cloneForExpansion, BEFORE ExpandGroups removes the groups stanza
	// the peer node's declarations live in; a direct compileExpanded
	// caller that leaves it nil stamps the empty set and the gate
	// treats every physical-shaped monitor name as attributable
	// (nothing declared anywhere).
	physicalInterfaces map[string]bool
	// lenientAPIAuthDuplicateScalar (#14448) downgrades the api-auth
	// duplicate class/expires gate (validateAPIAuthDuplicateScalarAST)
	// from a hard error to a warning on the tolerant load / peer-sync
	// paths. An already-persisted or peer-synced config carrying a
	// conflicting duplicate still boots (#1960); the reader keeps the
	// last value (Junos last-wins). Commit / commit-check stay strict.
	lenientAPIAuthDuplicateScalar bool
	// lenientLLDPInterfaceTokens14616 downgrades the LLDP interface
	// packed-tail token gate from a hard compile error to a warning on
	// the tolerant load / peer-sync paths (#14616). Strict commit rejects
	// an unknown trailing token on protocols lldp interface <name> ...;
	// a persisted config an older binary accepted still boots (#1960),
	// with the unknown token dropped exactly as before and a valid
	// disable still taking effect.
	lenientLLDPInterfaceTokens14616 bool
	// currentClusterPrimary16025 records whether the config that
	// was active/persisted immediately before this strict candidate
	// already signed with the same short primary the candidate carries.
	// It is supplied only by configstore's candidate-commit pipeline from
	// s.compiled (#16025 fold 2): the candidate tree alone cannot prove
	// an old key is being migrated, because a fresh candidate can author
	// the identical short-primary + staged-strong-additional shape. Nil
	// (fresh/day-0/check-config/direct CompileConfig) keeps the staged
	// exception closed. The string is the trimmed persisted primary, held
	// only for an equality/length check and never logged or rendered.
	currentClusterPrimary16025 *string
	// currentClusterAccepted16858 is the active config's exact-byte accepted
	// key set {primary, additional} for the #16858 transition interlock: a strict
	// candidate may only sign with a key the active config already accepts.
	// Its raw primary also proves the #17888 exception when retiring an
	// existing whitespace-only key. Supplied only by configstore's strict
	// candidate-commit pipeline from s.compiled. Nil (fresh/day-0/check-config/
	// direct CompileConfig and every tolerant compile) keeps both protections
	// closed. Held only for equality checks and never logged or rendered.
	currentClusterAccepted16858 *clusterAcceptedKeys16858
	// judgePlaceholders18744 turns on the #18744 placeholder gate: refuse a
	// published key that is not in currentClusterAccepted16858 (an empty set
	// when that is nil). It is set only by the strict candidate pipeline
	// through CompileConfigJudgingPlaceholders. configstore judges every
	// commit except the bootstrap import on a never-committed store, and it
	// stops judging once a committed config no longer compiles (#1960),
	// because its accepted set is then unknown. check-config, day-0, direct
	// CompileConfig and every tolerant compile leave it false.
	// lenientSecretFiles downgrades external *-file secret-file load errors
	// (missing/insecure/symlink file) to warnings on tolerant boot/peer-sync
	// compiles (#19589). Strict commits always fail closed.
	lenientSecretFiles     bool
	judgePlaceholders18744 bool
	// lenientGeoIP downgrades services geoip auto-update validation
	// (validateGeoIPStrict, #19584) from a hard compile error to a warning on
	// the tolerant load / peer-sync path.
	lenientGeoIP bool
	// lenientMPLSConfig20119 downgrades invalid MPLS label-routes, LSPs, and
	// static-route label stacks in validateMPLSConfig (#20119) to warnings
	// with per-entry quarantine on tolerant load / peer-sync paths (#1960).
	lenientMPLSConfig20119 bool
}

// strictCompileOpts returns the compileOpts for the strict commit /
// commit-check path. It is the single source of truth for strict mode,
// beside lenientCompileOpts (#17148): every production strict entry
// (CompileConfig, CompileConfigForNode, and the current-cluster-primary
// variants via currentClusterOpts) and every test helper that claims to
// measure the strict commit path MUST start from this constructor and
// then apply its per-call overrides, never from a hand-copied
// compileOpts{...} literal or the bare zero value.
//
// Strict is currently the zero value: no lenient*/sanitize* downgrade is
// enabled, so a strict compile hard-rejects every gated misconfiguration
// the tolerant path would warn on. That equality is intentional today,
// not a licence to spell strict as compileOpts{} at call sites — the
// #16296/#16849 history shows an always-on strict fold hand-edited into
// each strict literal and silently absent from every zero-value test
// compile. If a future fold needs a non-zero strict field, it lands
// HERE once (under a non-lenient* name if it is not a tolerant-only
// downgrade, per #16166) and production and strict-named tests move
// together; TestStrictCompileOptsSingleSource17148 pins that the
// production entries and strictCompileOpts stay identical, and the AST
// census in the same test rejects any new bare compileOpts{...} literal
// outside this file (the reth side compile in
// compiler_validate_strict_reth_lag.go:213 excepted, see
// sideCompileExemptions17148 there).
func strictCompileOpts() compileOpts {
	return compileOpts{}
}

// lenientCompileOpts returns a compileOpts with every tolerant-path
// severity downgrade enabled. It is the single source of truth for the
// lenient flag set that CompileConfigLenient and
// CompileConfigForNodeLenient share; both formerly inlined a byte-
// identical ~125-field composite literal (#6423 dedup). compileOpts is a
// value type, so each call returns a fresh copy with all collision
// result channels nil (no pointer-to-map fields remain, #17157) —
// equivalent to the original inline literals.
//
// The set is built with one assignment per flag, not a single composite
// literal: gofmt aligns the values of a ~300-key literal on the widest
// key, so adding one longer field name realigned every line (a
// 200-300-line diff in unrelated commits) and repeatedly left this file
// gofmt-dirty. Per-flag assignments change exactly one line per flag
// however long its name is (#17168).
func lenientCompileOpts() (o compileOpts) {
	o.tolerant = true
	o.sanitizeFreeTextControlChars = true
	o.lenientUnknownTopLevelStanza = true
	o.lenientSecretFiles = true
	o.lenientVRRPTrackDuplicates = true
	o.lenientVRRPAuthentication = true
	o.lenientVRRPGroupChildren15046 = true
	o.lenientJunos9Secret15051 = true
	o.lenientRenderUnsafeInterfaceNames = true
	o.lenientDeviceMap = true
	o.lenientPolicyMatchAddress = true
	o.lenientTCPMSSRange = true
	o.lenientLogStreamPort = true
	o.lenientLogTLSProfile = true
	o.lenientFlowTraceFile = true
	o.lenientFlowTraceFilter = true
	o.lenientFlowTraceSizeFiles = true
	o.lenientLogEventModeFormat = true
	o.lenientEventAttributesMatch = true
	o.suppressClusterNTPAdvisory = true
	o.suppressContestedTrunkZoneAdvisory = true
	o.suppressFabricStampAdvisory = true
	o.suppressDPDThresholdIKEv2Advisory = true
	o.suppressSSHUnmanagedAdvisory16737 = true
	o.lenientIPsecPolicyProposalRef = true
	o.lenientPolicySchedulerRef = true
	o.lenientSchedulerMapRef = true
	o.lenientSchedulerDateRange15695 = true
	o.lenientThreeColorBurstFloor16610 = true
	o.lenientSingleRateBurstFloor16714 = true
	o.lenientSchedulerWindowPairs11358 = true
	o.lenientDuplicateRootLogin14447 = true
	o.lenientCodelTarget11825 = true
	o.lenientCoSInterfaceRefs = true
	o.lenientCoSLossPriority = true
	o.lenientCoSSchedulerPriority = true
	o.lenientCoSUnitClassifierConflict = true
	o.lenientCoSForwardingClassQueue = true
	o.lenientCoSFairnessRSSExpectation = true
	o.lenientIPsecGatewayRefs = true
	o.lenientIPsecGatewayVRF12089 = true
	o.lenientIKEPolicyChainRef = true
	o.lenientIPsecEndpoints = true
	o.lenientIPsecSANameCollision = true
	o.lenientIPsecGatewayNameCollision = true
	o.lenientIPsecGatewayLocalAddress19498 = true
	o.lenientIPsecBindTSOverlap = true
	o.lenientIPsecRouteTrafficSelectors = true
	o.lenientIPsecProposalLifetime = true
	o.lenientIPsecDHGroup = true
	o.lenientIKEProposalMissingDH = true
	o.lenientIPsecTrafficSelectors = true
	o.lenientReservedProposalSetNames = true
	o.lenientChassisClusterIdentities = true
	o.lenientRethRedundancyGroup = true
	o.lenientChassisMonitorWeight = true
	o.lenientChassisRGStatementArity = true
	o.lenientChassisClusterUnknown16456 = true
	o.lenientRGNodePriorityShape = true
	o.lenientLoginPackedStatements = true
	o.lenientLoginClassShadowsBuiltin = true
	o.lenientLoginClassRegex15712 = true
	o.lenientIPsecProposalProtocol = true
	o.lenientIPsecProposalAlgorithms = true
	o.lenientIPsecManualKey = true
	o.lenientIPsecSANameDisplay = true
	o.lenientIPsecSectionName = true
	o.lenientIPsecPSKPresence = true
	o.lenientIPsecResponderIdentity = true
	o.lenientIPsecPSKQualifier = true
	o.lenientIPsecPSKJunos9 = true
	o.lenientIPsecCertAuth = true
	o.lenientLogProfileStreamRef = true
	o.lenientAuthTypeAbsent = true
	o.lenientISISAuthTypeRequiresKey14399 = true
	o.lenientRIPAuthTypeWithoutKey = true
	o.lenientRIPAuthKeyLength15013 = true
	o.lenientRIPGroupExport16625 = true
	o.lenientISISDistanceOrdering17735 = true
	o.lenientMultiLeafSelfRepeat = true
	o.lenientDynamicAddressFeedRef = true
	o.lenientDuplicateNamedBlock = true
	o.lenientDuplicateNATRuleName = true
	o.lenientDuplicateNATRuleSetName = true
	o.lenientSourceNATDuplicateContext = true
	o.lenientDuplicateNamesExpanded = true
	o.lenientAPIAuthDuplicateScalar = true
	o.lenientNATPoolAlarmThreshold = true
	o.lenientNATHostMask = true
	o.lenientUnsupportedInterfaceStanzas = true
	o.lenientForwardingFilters = true
	o.lenientQinQVLANStack = true
	o.lenientVLANMap = true
	o.lenientVlanIDTagging = true
	o.lenientRoutingExportRef = true
	o.lenientFRRAuthValues = true
	o.lenientOSPFMD5KeyID11794 = true
	o.lenientOSPFMD5DuplicateKey15935 = true
	o.lenientOSPFAuthKeyPresence14397 = true
	o.lenientOSPFKeyLength16628 = true
	o.lenientBGPAuthKeyLength19296 = true
	o.lenientISISAuthKeyLength19296 = true
	o.lenientISISMetric11823 = true
	o.lenientBGPPrefixLimit11793 = true
	o.lenientBGPSAFI11815 = true
	o.lenientBGPCrossFamily12185 = true
	o.lenientRouteFilterMatchTypes = true
	o.lenientApplicationSpecs = true
	o.lenientApplicationNameCollisions = true
	o.lenientReservedApplicationNames = true
	o.lenientFirewallFilterFamilyCollisions = true
	o.lenientRoutingInstanceChildTokens = true
	o.lenientFirewallFilterFamilyAnyMatches = true
	o.lenientFilterProtocols = true
	o.lenientFilterNextHeaderExt = true
	o.lenientFilterCrossField = true
	o.lenientFilterActions = true
	o.lenientFilterMatchValues = true
	o.lenientFlexMatch = true
	o.lenientFilterPortExcept = true
	o.lenientFilterAddressExcept = true
	o.lenientFilterFromMatch = true
	o.lenientFilterAddressLiterals = true
	o.lenientFilterRoutingInstanceConflict = true
	o.lenientMemberFBFKernelBand = true
	o.lenientFilterTerminalConflict = true
	o.lenientPolicerThenConflict = true
	o.lenientPolicerUnknownActions = true
	o.lenientPolicerNameCollision = true
	o.lenientPolicerMissingLimits = true
	o.lenientPortMirroring15256 = true
	o.lenientFilterDSCP = true
	o.lenientNPTv6 = true
	o.lenientVRFOverlapPBR = true
	o.lenientNAT64Prefix = true
	o.lenientNATPoolOverlap = true
	o.lenientFirewallRefs = true
	o.lenientLo0IPv4Fragment19333 = true
	o.lenientLo0IPv6Fragment19334 = true
	o.lenientLo0UnsupportedMatch19989 = true
	o.lenientFlowServerTemplateRef = true
	o.lenientSamplingInstanceConflicts = true
	o.lenientSamplingInputRate = true
	o.lenientPortMirroringIngressAlias15651 = true
	o.lenientPortMirroringIngressDefined19202 = true
	o.lenientPortMirroringOutputRequired19485 = true
	o.lenientPortMirroringOutputDefined19485 = true
	o.lenientSamplingSourceAddress = true
	o.lenientFamilyMembers17196 = true
	o.lenientSSHKnownHosts16770 = true
	o.lenientFlowExportSeconds = true
	o.lenientApplicationSetMembers = true
	o.lenientPolicyMatchApplications = true
	o.lenientNATMatchApplications = true
	o.lenientPolicyExpandedRuleCount = true
	o.lenientPolicyMatchAddressSetMembers = true
	o.lenientAddressSetMembersDefined = true
	o.lenientRibGroupRefs = true
	o.lenientRibGroupImportPolicy = true
	o.lenientGlobalInterfaceRoutesRibGroup = true
	o.lenientInstanceRibGroupRefs = true
	o.lenientNextTableRefs = true
	o.lenientForwardingInstanceProtocols = true
	o.lenientForwardingInstanceMembers = true
	o.lenientProtocolInterfaceMembership11310 = true
	o.lenientOSPFAreaInterface11400 = true
	o.lenientDHCPRelayDHCPv6 = true
	o.lenientWireguardRoutingInstance = true
	o.lenientTunnelRITarget12520 = true
	o.lenientDHCPRelayChildTokens = true
	o.lenientApplicationsLevelChildren16459 = true
	o.lenientIPMonThenChildren16712 = true
	o.lenientDHCPRelayV4Config = true
	o.lenientRoutingRuleWindows = true
	o.lenientPolicyRouteMapSeq = true
	o.lenientPolicyNextAction11780 = true
	o.lenientPolicyDefaultConflict14433 = true
	o.lenientRoutingTermTerminalConflict = true
	o.lenientPolicyFromUnknown11779 = true
	o.lenientRoutingPolicyProtocols16577 = true
	o.lenientRouteDispositionConflict = true
	o.lenientStaticNextHopFamily = true
	o.lenientStaticRouteCIDRMaskSpelling = true
	o.lenientGenerateRoutePolicy = true
	o.lenientGenerateRoutePrefix = true
	o.lenientStaticRoutePrefix = true
	o.lenientDHCPStaticBindings = true
	o.lenientDHCPPoolSubnets = true
	o.lenientDHCPPoolValues = true
	o.lenientDHCPGroupInterfaces = true
	o.lenientDHCPServerIfaceRef = true
	o.lenientDHCPServerRelayOverlap = true
	o.lenientWireguardPeers = true
	o.lenientTunnelOuterFamily = true
	o.lenientGreDuplicateOuter = true
	o.lenientWireguardListenPortCollision = true
	o.lenientIpipTunnelMode = true
	o.lenientPolicyZoneRefs = true
	o.lenientZoneCount = true
	o.lenientWebManagementAuth = true
	o.lenientZoneIDCollision = true
	o.lenientRoutingInstanceTableIDCollision = true
	o.lenientReservedRoutingInstanceName = true
	o.lenientRoutingInstanceKernelName = true
	o.lenientBridgeDomainKernelName = true
	o.lenientAddressBookNames = true
	o.lenientReservedZoneLocalRefs = true
	o.lenientReservedAddressNames = true
	o.lenientHelperStateFile = true
	o.lenientHelperControlSocket = true
	o.lenientAddressBookNameCollision = true
	o.lenientAddressBookDuplicatePrefix = true
	o.lenientNamedAddressBookAttach15672 = true
	o.lenientScopedGlobalZoneLocal16596 = true
	o.lenientRIDualClaim11060 = true
	o.lenientRIMgmtMember11392 = true
	o.lenientZoneInterfaceMembership = true
	o.lenientFabricZoneRoutingInstance = true
	o.lenientZoneInterfaceDefined = true
	o.lenientZoneWhiteListDefined19202 = true
	o.lenientZoneInterfacesNonEmpty = true
	o.lenientNestedZonePair = true
	o.lenientZoneInterfacePackedTail = true
	o.lenientHostInboundTokens = true
	o.lenientHostInboundFullAdmitExcept = true
	o.lenientHostInboundManagedMulticast = true
	o.lenientDuplicateHostLocalAddress = true
	o.lenientClusterAuthKey = true
	o.lenientDestNATAddresses = true
	o.lenientNATUndefinedZone = true
	o.lenientNATUndefinedScope = true
	o.lenientLoginUserClassRef = true
	o.lenientNATMatchAddressLiterals = true
	o.lenientRPMSourceAddress = true
	o.lenientRPMLinkLocalZone = true
	o.lenientRPMHTTPGetScheme = true
	o.lenientRPMRoutingInstance = true
	o.lenientRPMDestinationInterface = true
	o.lenientBGPNeighborPeerAS = true
	o.lenientBGPAllowASIn11795 = true
	o.lenientBGPCrossField14585 = true
	o.lenientBGPRouterAS = true
	o.lenientBGPGroupType16567 = true
	o.lenientBGPDuplicateNeighbor = true
	o.lenientBGPNeighborAddress = true
	o.lenientRouterID = true
	o.lenientClusterIGPIdentity16810 = true
	o.lenientISISNETPresence16865 = true
	o.lenientSNMPTrapGroup = true
	o.lenientBridgeDomainVlanID = true
	o.lenientDDNSDuration = true
	o.lenientPolicyTerminalAction = true
	o.lenientPolicyLogAction = true
	o.lenientDuplicatePolicyNames = true
	o.lenientStablePolicyRuleIdentity = true
	o.lenientDuplicatePolicySchedulerName14449 = true
	o.lenientScreenProfileRefs = true
	o.lenientScreenNumeric = true
	o.lenientScreenUnknown = true
	o.lenientScreenMissingValue = true
	o.lenientUnknownSecurityZoneChild11575 = true
	o.lenientUnknownPoliciesChild12217 = true
	o.lenientTrailingTokens = true
	o.lenientAddressUnimplementedForms = true
	o.lenientAddressBookMappedPrefixes = true
	o.lenientAddressBookCIDRMaskSpelling = true
	o.lenientFlowAging = true
	o.lenientStrictSynCheck16479 = true
	o.lenientTimeWaitStateAgeout16485 = true
	o.lenientChassisRG = true
	o.lenientVRRPGroupID = true
	o.lenientVRRPGroupPriority = true
	o.lenientVRRPGroupTimers = true
	o.lenientRethVRRPGroupID = true
	o.lenientIfNameCollision = true
	o.lenientRIMemberCollision = true
	o.lenientRoutingInstanceType9814 = true
	o.lenientRethMember = true
	o.lenientRethRGOwnership = true
	o.lenientRethMultiChild = true
	o.lenientRethDHCPClient = true
	o.lenientReservedZoneNames = true
	o.lenientBackupRouterDst = true
	o.lenientDDNSRequireTSIG = true
	o.lenientDDNSUpdateServerUserinfo = true
	o.lenientSecureTunnelBindIface = true
	o.lenientPolicyMatchLeaves = true
	o.lenientPolicyThenPermit = true
	o.lenientPolicyThenReject = true
	o.lenientPolicyThenDeny = true
	o.lenientPolicyThenCountAlarm = true
	o.lenientDefaultPolicyBlock11367 = true
	o.lenientDefaultPolicyConflict11821 = true
	o.lenientPolicyStatsSystemWide12825 = true
	o.lenientPolicyThenSiblings = true
	o.lenientPolicyEnforcementSubtrees = true
	o.lenientPolicyMissingMatch = true
	o.lenientPolicyValuelessMatch = true
	o.lenientFirewallValuelessFrom = true
	o.lenientFirewallFusedThen12528 = true
	o.lenientEmptySecurityIdentity = true
	o.lenientZoneStatementTail9656 = true
	o.lenientRAInterfacePackedHeader15257 = true
	o.lenientPolicyCommunityRef = true
	o.lenientSNMPv3KeyMaterial = true
	o.lenientSNMPv3SecurityKeyword = true
	o.lenientSNMPv3BarePassword = true
	o.lenientPolicyASPathRef = true
	o.lenientPolicyASPathRegex = true
	o.lenientPolicyCommunityRegex = true
	o.lenientBGPNeighborDescriptionPipe16776 = true
	o.lenientPolicyThenOperands = true
	o.lenientPolicyNamelessTerm12521 = true
	o.lenientPolicyReservedRedistName = true
	o.lenientPolicyReservedChainName = true
	o.lenientPrefixListReservedRIPGate16866 = true
	o.lenientPolicyReservedOrName16868 = true
	o.lenientFRRNameAliasCollision16867 = true
	o.lenientVRRPVirtualAddress = true
	o.lenientVRRPVIPCount = true
	o.lenientVRRPVIPEmpty = true
	o.lenientVRRPVIPCrossGroup = true
	o.lenientVRRPVIPOwner = true
	o.lenientVRRPInstanceIdentity = true
	o.lenientVRRPTrackRef = true
	o.lenientVRRPVIPPrefix = true
	o.lenientDNATToScope = true
	o.lenientNATMixedScope = true
	o.lenientNATEmptyScope = true
	o.lenientNATTerminalAction = true
	o.lenientInterfaceUnitAliasCollisions = true
	o.lenientEventWithinTrigger = true
	o.lenientEventInert14660 = true
	o.lenientEventChangeConfigCommands = true
	o.lenientFirewallTCPFlags = true
	o.lenientCoSNumericCodePoint = true
	o.lenientNonNumericUnit = true
	o.lenientInterfaceUnitRef = true
	o.lenientInterfaceRangeBudget = true
	o.lenientFabricMemberDefined = true
	o.lenientInterfaceAddressList = true
	o.lenientVlanUnitMTU = true
	o.lenientIPv6UnitMTU13936 = true
	o.lenientUserspaceRxMTU16244 = true
	o.lenientInterfaceBandwidth = true
	o.lenientInterfaceDuplex = true
	o.lenientInterfaceSpeed = true
	o.lenientInterfaceNumericBounds = true
	o.lenientBareLeafInstance9838 = true
	o.lenientLLDPInterfaceTokens14616 = true
	o.lenientSystemHostname = true
	o.lenientSystemLoginUID11826 = true
	o.lenientSystemAAA10831 = true
	o.lenientSystemTimeZone = true
	o.lenientGeoIP = true
	o.lenientMPLSConfig20119 = true
	return o
}
