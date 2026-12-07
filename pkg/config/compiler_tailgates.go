package config

import "fmt"

// deferJunosHostWarnings (#17153, #13138) is the single definition of
// whether the Junos host direct-delivery warnings are deferred to the
// final effective-ingress pass: true exactly on the tolerant path
// (opts.tolerant), where a tolerant quarantine can change the effective
// ingress the projection observes. Both call sites (runTailGates here
// and the final pass in compileExpanded) must use this helper so the
// two copies of the former four-flag OR cannot drift.
func deferJunosHostWarnings(opts compileOpts) bool { return opts.tolerant }

// runTailGates runs the P7 "tail gates" phase of config compilation — the
// contiguous trailing validation / finalization gate sequence extracted from
// compileExpanded as step 3 of the #4406 god-orchestrator decomposition
// (ps-review-011 / codex-173 #4).
//
// It runs ValidateConfig structural warnings, the #11571 strict/tolerant
// managed-multicast admission gate, then the interleaved warn/err tail gates
// (VRRP track-config advisories, NAT pool-utilization alarm, backup-router
// destination family, VRRP virtual-address subnet, screen scan/sweep +
// SYN-flood sub-threshold advisories, VRF overlap, static-NAT/NAT64 host-mask,
// NPTv6, NAT64 prefix, multi-peer WireGuard, retired userspace/DPDK-knob +
// login-class + SSH-hardening advisories), mutating the shared *Config in
// place. Each strict gate returns its first error on the strict path; each
// lenient/advisory gate appends warnings.
//
// This is the LAST phase of compileExpanded, running AFTER the P6b uniform
// fail-open gates and BEFORE the final `return cfg, nil`. The pre-existing
// tail-gate sequence and warning-append order remain unchanged; #11571 adds
// the managed-multicast migration gate immediately after ValidateConfig.
func runTailGates(cfg *Config, opts compileOpts) error {
	// #13138: defer the VRF-sensitive advisory only when a tolerant quarantine
	// can change the effective ingress that the projection observes. All other
	// ValidateConfig warnings remain in their established phase and order.
	for _, warning := range validateConfig(cfg, !deferJunosHostWarnings(opts)) {
		cfg.Warnings = append(cfg.Warnings, warning)
	}

	// #19483: configured system time-zone must resolve to a regular TZif file
	// under /usr/share/zoneinfo and load via time.LoadLocation. Strict compile
	// rejects; tolerant load / peer-sync (#1960) warns and continues, naming
	// the scheduler fail-closed impact when cfg.Schedulers is non-empty.
	if diag := systemTimeZoneDiagnostic(cfg); diag != "" {
		if !opts.lenientSystemTimeZone {
			return fmt.Errorf("%s", diag)
		}
		cfg.Warnings = append(cfg.Warnings, diag)
	}

	// #11571: managed routing protocols enabled on a zone interface must be
	// explicitly admitted by that interface's effective host-inbound protocol
	// set. Strict commits reject a mismatch; tolerant loads preserve bootability
	// while warning that the dataplane will deny the unmatched multicast.
	hiWarnings := validateHostInboundManagedRoutingMismatch(cfg)
	if !opts.lenientHostInboundManagedMulticast && len(hiWarnings) > 0 {
		return fmt.Errorf("%s", hiWarnings[0])
	}
	cfg.Warnings = append(cfg.Warnings, hiWarnings...)
	// #16018 (A7-03): VRRP bypasses the host-inbound gate via AF_PACKET —
	// WARN-only on every path (never a strict reject, since VRRP keeps
	// working; the point is to surface that the zone deny does not gate it).
	cfg.Warnings = append(cfg.Warnings, validateHostInboundVRRPBypassWarnings(cfg)...)

	// #1814 typed-config track warnings (both strict and lenient paths):
	// track-interface without any priority-cost (no effect),
	// track-priority-cost without track-interface (no effect), and
	// tracking on an address-owner group (priority 255) where the
	// runtime ignores tracking.
	cfg.Warnings = append(cfg.Warnings, vrrpTrackConfigWarnings(cfg)...)

	// #2079: NAT source pool-utilization-alarm threshold gate. Require
	// 0 < clear < raise <= 100. Strict (commit / commit-check): hard-reject a
	// bare `pool-utilization-alarm;` (raise=0/clear=0, always-firing) or an
	// inverted/equal pair. Lenient (load / peer-sync): warn + let the runtime
	// monitor treat raise<=0 as disabled, so an upgraded node loading a legacy
	// config committed before this gate existed still boots (#1960
	// fail-closed-on-compile-failure would otherwise brick it).
	napWarnings, err := validatePoolUtilizationAlarm(cfg, opts.lenientNATPoolAlarmThreshold)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, napWarnings...)

	// #2911: backup-router destination/next-hop family-mismatch gate. An empty
	// destination defaults to the next-hop family (#2907); explicit family
	// mismatches cannot be installed into management table 999.
	// Strict (commit / commit-check) hard-rejects; lenient (load / peer-sync)
	// warns so older configurations still boot and the netlink reconciler
	// omits invalid backup routes until corrected.
	brWarnings, err := validateBackupRouterDst(cfg, opts.lenientBackupRouterDst)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, brWarnings...)

	// #16558: normalize bare Junos virtual-addresses on EVERY path.
	// NOTE the phase order: runUniformGates (with the strict
	// validateVRRPVIPPrefixStrict check) runs BEFORE these tail gates,
	// so on the strict path a with-enclosing bare VIP is already
	// normalized by the pre-uniform normalization in compileExpanded
	// (see compiler.go) and this call is a no-op; on the tolerant path
	// the uniform gate only warned, and this call performs the
	// host-fallback normalization. Strict here: enclosing-only.
	cfg.Warnings = append(cfg.Warnings, normalizeBareVRRPVIPs(cfg, opts.lenientVRRPVIPPrefix)...)

	// #3013: VRRP virtual-address subnet-containment gate. A virtual-address
	// must fall within a subnet configured on the same interface unit for the
	// matching family — otherwise the installed VIP has no connected route and
	// return traffic from it blackholes. vSRX rejects this at commit; xpf did
	// not. Strict (commit / commit-check): hard-reject naming the offending
	// field. Lenient (load / peer-sync): warn so a config committed before this
	// gate existed still boots (#1960 fail-closed-on-load class).
	vaWarnings, err := validateVRRPVirtualAddressSubnet(cfg, opts.lenientVRRPVirtualAddress)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, vaWarnings...)

	// #4114: port-scan / ip-sweep detection-window advisory. The `threshold`
	// is a Junos MICROSECOND detection WINDOW (the detection count is a fixed
	// constant); a value outside the Junos [1000, 1000000] us range is
	// preserved unchanged but advised here — never rejected, so existing /
	// peer-synced configs (including pre-#4114 count-shaped values) keep
	// booting on both compile paths. This is the count->window migration net.
	cfg.Warnings = append(cfg.Warnings, validateScreenScanSweepWindows(cfg)...)

	// #3315: SYN-flood sub-threshold advisories. `timeout` parses but is not yet
	// enforced (maps to the half-open session window, a tracked follow-up) and an
	// attack/source ratio orders of magnitude wide can false-throttle legitimate
	// sources on the per-source count-min sketch. Warn (never reject) so a config
	// using these leaves commits and the operator is told what is/ isn't honoured.
	cfg.Warnings = append(cfg.Warnings, validateScreenSynFloodSubThresholds(cfg)...)

	// #2387 / #7924: warn when two DISTINCT routing-instances carry overlapping
	// L3 address space, and refuse that overlap combined with a PBR `then
	// routing-instance` term. Since #7160 the session identity separates flows
	// on member interfaces by routing domain; flows PBR steers in from
	// default-instance ingress stay domain 0 and can still share an entry, which
	// is the residual the refusal covers (validateVRFOverlap's doc, #9809). The
	// warnings are appended either way, so the lenient path keeps the advisory.
	vrfOverlapWarnings, _, err := validateVRFOverlap(cfg, opts.lenientVRFOverlapPBR)
	cfg.Warnings = append(cfg.Warnings, vrfOverlapWarnings...)
	if err != nil {
		return err
	}

	// #2173: static-NAT / NAT64 host-mask gate. #2132 made the Rust
	// dataplane tolerate the canonical /32-/128 host mask and PR #2167 then
	// hardened it to REJECT a non-host mask — so a misconfigured non-host
	// static-NAT match/prefix or NAT64 pool address is now SILENTLY DROPPED
	// at the dataplane (parsed-out, never installed) with no operator
	// feedback. Strict (commit / commit-check): hard-reject a non-host mask
	// (static NAT is strictly host-1:1, NAT64 pool entries are discrete host
	// IPs). Lenient (load / peer-sync): warn so a config committed before
	// this gate existed (or peer-synced) still boots (#1960
	// fail-closed-on-compile-failure would otherwise brick restart); the
	// dataplane drops the bad entry independently, so it is already inert.
	hostMaskWarnings, err := validateNATHostMaskStrict(cfg, opts.lenientNATHostMask)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, hostMaskWarnings...)

	// #2240: NPTv6 (RFC 6296) validation gate. The dataplane compiler
	// (compileNPTv6) historically warned + `continue`d past a malformed NPTv6
	// rule and then deleted stale entries over only the VALID subset, so a typo
	// in one rule silently tore down a previously-working translation
	// (fail-open). Strict (commit / commit-check): hard-reject a malformed NPTv6
	// rule so the operator sees the misconfiguration and the previous forwarding
	// state is preserved. Lenient (load / peer-sync): warn so a config committed
	// before this gate existed still boots; the Rust helper independently
	// rejects the snapshot and keeps the previous live state, so the bad config
	// is inert.
	nptv6Warnings, err := validateNPTv6Strict(cfg, opts.lenientNPTv6)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, nptv6Warnings...)

	// #5818: NPTv6 unsupported-scope fail-closed gate. The config model supports
	// the full static-NAT match scope (rule-set `from interface` / `from routing-
	// instance`, per-rule `match source-address`), but NPTv6 compilation carries
	// only `from zone` (buildNptv6Snapshots + Nptv6RuleSnapshot). An NPTv6 rule
	// scoped to an interface/VRF or a client source prefix was therefore installed
	// as a broader zone/global prefix rewrite — traffic that cannot match the
	// configured rule was still translated (the security-widening class #5176
	// fixed for `from zone`, for the remaining scope dimensions). Until the wire +
	// dataplane carry and evaluate those dimensions (deferred /research follow-up),
	// reject the unsupported-scope NPTv6 rule at strict commit rather than silently
	// widen it. Strict (commit / commit-check): hard-reject naming the rule-set /
	// rule + the unsupported constraint. Lenient (load / peer-sync): warn so a
	// config persisted before this gate existed still boots (#1960 no-brick);
	// NPTv6Rules marks the rule excluded and the snapshot builder emits nothing
	// rather than a widened rewrite. A
	// from-zone-only / fully-unscoped NPTv6 rule is unaffected (#5176-correct
	// path); an ordinary static-NAT rule with the same dimensions is honored, not
	// touched. Runs AFTER validateNPTv6Strict so a malformed-prefix error still
	// wins the first-error slot.
	nptv6ScopeWarnings, err := validateNPTv6ScopeStrict(cfg, opts.lenientNPTv6)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, nptv6ScopeWarnings...)

	// #6483: static-NAT single-translation-target cardinality gate. A Junos
	// static-nat rule maps to EXACTLY ONE of `prefix`/`prefix-name`/
	// `nptv6-prefix`/`inet`; authoring two or more (both a prefix and a
	// prefix-name, an inet sibling plus a prefix sibling, two prefixes, …) is
	// invalid but the compiler silently accepted it by honoring one target (by a
	// fixed priority) and dropping the rest into the shared Then field — which
	// also let a malformed `mapped-port` riding on a dropped target slip through
	// (the #6479/C179-038 residual). Runs AFTER the host-mask (#2173) and NPTv6
	// (#2240/#5818) gates so a rule that ALSO carries a malformed mapped-port or a
	// bad nptv6 prefix reports that concrete token first (the multi-target defect
	// is still caught on the next compile once the token is fixed — never masked);
	// a rule whose ONLY defect is the extra target — or one whose dropped-target
	// mapped-port those earlier gates never saw (the residual) — is caught here.
	// Strict (commit / commit-check): hard-reject so the multi-target rule is
	// operator-visible. Lenient (load / peer-sync): warn (opts.lenientFirewallRefs,
	// the same opt the sibling static-NAT target gates use) so a config persisted
	// before this gate existed still boots (#1960 no-brick); the compiler still
	// lowers the single honored target, so a leniently-loaded config is no worse
	// than before the gate.
	if err := validateStaticNATSingleTargetStrict(cfg); err != nil {
		if opts.lenientFirewallRefs {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("static NAT translation-target cardinality (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #3886: NAT64 prefix commit gate. A NAT64 rule-set `prefix` is read
	// verbatim into the wire snapshot and parsed at dataplane apply by the Rust
	// Nat64State::try_from_snapshots /96-integrity check. A non-/96 or malformed
	// prefix committed green then makes that check ABORT the entire forwarding
	// rebuild without publishing — freezing the dataplane at the last-good
	// snapshot so every later commit silently stops reaching it. Strict (commit
	// / commit-check): hard-reject anything that is not `<ipv6-address>/96`,
	// matching the Rust check exactly so there is no commit-accept ->
	// runtime-abort gap. Lenient (load / peer-sync): warn so a config committed
	// before this gate existed still boots; the Rust helper independently keeps
	// the previous live state, so the bad rule is inert.
	nat64PrefixWarnings, err := validateNAT64PrefixStrict(cfg, opts.lenientNAT64Prefix)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, nat64PrefixWarnings...)

	// #15678: NAT64 ingress-scoping gate (from zone / routing-instance /
	// match source-address[-name]). Strict rejects mixed/undefined scopes
	// and unparsable source entries; lenient warns. The dataplane fails
	// closed for every defect class, so a tolerant load never widens.
	nat64ScopeWarnings, err := validateNAT64ScopeStrict(cfg, opts.lenientNAT64Prefix)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, nat64ScopeWarnings...)

	// #5144: source-NAT / NAT64 external-tuple overlap gate — the source-NAT
	// analog of the #2241 NPTv6 overlap check above. Differently-named
	// overlapping source pools, a source pool that also backs a NAT64 rule-set,
	// two NAT64 rule-sets sharing a pool under different prefixes, and duplicate
	// members within one pool each own an INDEPENDENT PortAllocator/occupancy
	// bitmap in the Rust dataplane (source.rs keys by pool-name+addresses, nat64.rs
	// by (prefix, pool_v4)). Independent bitmaps can each mint the same translated
	// (family, address, port) external tuple, and the reverse (1:N) NAT index then
	// misdelivers the return packet. Reject the overlap at commit (material choice
	// S1 — the commit-time detection half of #5144; the deferred packet-path global
	// cross-domain allocator is NOT implemented here). Strict (commit /
	// commit-check): hard-reject naming both allocators and the overlapping members.
	// Lenient (load / peer-sync): warn so a config committed before this gate
	// existed still boots (#1960 no-brick) — unlike NPTv6/NAT64 the dataplane does
	// NOT reject the overlapping snapshot, so the latent collision persists until
	// corrected and the warning says so. Runs AFTER the NAT64 prefix gate so a
	// malformed-prefix error still wins the first-error slot.
	natOverlapWarnings, err := validateNATPoolExternalTupleOverlapStrict(cfg, opts.lenientNATPoolOverlap)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, natOverlapWarnings...)
	// #14368: static-NAT external vs referenced source/NAT64 pool gate.
	// A static external inside a pool's interval lets the unconditional
	// static publish and a pool mint emit the same external tuple. Strict
	// rejects naming both rules; lenient warns (#1960 no-brick). Runs right
	// after the #5144 gate so allocator-overlap errors keep first slot.
	staticOverlapWarnings, err := validateStaticNATPoolOverlapStrict(cfg, opts.lenientNATPoolOverlap)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, staticOverlapWarnings...)
	// #16015: NPTv6 external prefix vs referenced pool / NAT64 pool /
	// interface-egress gate. NPTv6 publishes its external prefix
	// statelessly with the port unchanged, so it owns no occupancy bit a
	// pool mint could consult; a pool/interface member inside the prefix
	// lets the allocator mint the same (address, port) NPTv6 emits for a
	// different host. Strict rejects naming both sides; lenient warns
	// (#1960 no-brick). Runs right after the #14368 gate.
	nptv6PoolWarnings, err := validateNPTv6PoolOverlapStrict(cfg, opts.lenientNATPoolOverlap)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, nptv6PoolWarnings...)

	// #1434 multi-peer WireGuard: per-tunnel commit gate. Strict (commit /
	// commit-check): hard-reject a WG tunnel with a missing/invalid
	// local identity (listen-port not in [1,65535] or a private-key that
	// is not 64 hex chars, #3863), zero peers, a duplicate or malformed
	// (non-64-hex) peer pubkey, a malformed PSK, or endpoint-bearing
	// peers that disagree on outer transport family.
	// Lenient (load / peer-sync): warn so an already-persisted or
	// peer-synced config still boots — the Rust hydrate path drops a row
	// with a malformed key independently and the engine reconcile is
	// dup-safe, so a leniently-loaded bad config is inert.
	wgPeerWarnings, err := validateWireguardPeersStrict(cfg, opts.lenientWireguardPeers)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, wgPeerWarnings...)
	// #9909: a WireGuard tunnel's inner wgN can be placed in a
	// routing-instance, but S2a's outer UDP socket still has no VRF-fd
	// binding. Strict commit refuses both tunnel-stanza scope and
	// routing-instance interface-list membership. Tolerant load warns and
	// removes the affected tunnel from the compiled config before routing
	// or userspace snapshot consumers can act on the half-scoped tunnel.
	wgRoutingInstanceWarnings, err := validateWireguardRoutingInstance9909(cfg, opts.lenientWireguardRoutingInstance)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, wgRoutingInstanceWarnings...)
	// #16531: duplicate-WireGuard-listen-socket gate. Two WG endpoints
	// on one listen-port whose sockets collide (same instance, or
	// default plus any VRF) commit clean per-tunnel, but each binds its
	// own [::]:port socket with no reuse option, so the second bind
	// fails EADDRINUSE and that tunnel never handshakes. Strict:
	// hard-reject naming both tunnels. Lenient: warn so an
	// already-committed config still boots (#1960). Runs after the
	// #9909 scope gate so an unsupported-scope error still wins the
	// first-error slot, and before the steered-port advisory so a
	// colliding pair is refused rather than merely warned about.
	wgListenPortWarnings, err := validateWireguardListenPortCollisionStrict(cfg, opts.lenientWireguardListenPortCollision)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, wgListenPortWarnings...)

	// #9587 (#1434 Increment 2, landed): the AF_XDP shim's WG-RX steering is a
	// bounded SET of at most MaxSteeredWireGuardPorts listen ports
	// (UserspaceCtrl.wg_ports, programmed from the selected set). A config
	// declaring MORE distinct listen ports stays legal and its selected
	// tunnels work exactly as authored, but the overflow tunnels' inbound
	// transport is refused (helper drops it) rather than forwarded
	// unadjudicated. Warn (never reject): this removes the silence about the
	// refused ports; it does not remove the bound.
	cfg.Warnings = append(cfg.Warnings, validateWireguardSteeredPortSet(cfg)...)

	// #11076: an unzoned listener needs a unique zone-owned tunnel source for
	// host-inbound admission. A tunnel whose source is owned by a zone can be
	// admitted on that zone's ingress even when its tunnel interface is unzoned.
	for _, iface := range cfg.WireGuardUnzonedInterfaces() {
		cfg.Warnings = append(cfg.Warnings,
			"wireguard tunnel on unzoned interface "+iface+" has no unique zone-owned source address for host-inbound admission; configure a tunnel source owned by one zone or inbound handshakes are dropped (#11076)")
	}

	// #12119: source-less and unowned/ambiguous sources are accepted for
	// compatibility, but they cannot be admitted safely until a unique local
	// source owner is configured.
	for _, iface := range cfg.WireGuardSourceLessInterfaces() {
		cfg.Warnings = append(cfg.Warnings,
			"wireguard tunnel on "+iface+" has no outer source address; scoped listener admission cannot be derived and inbound packets are dropped until tunnel source is configured (#12119)")
	}
	for _, iface := range cfg.WireGuardInvalidSourceInterfaces() {
		cfg.Warnings = append(cfg.Warnings,
			"wireguard tunnel on "+iface+" has an outer source that is malformed, unowned, or ambiguous; scoped listener admission is fail-closed until tunnel source is a unique local address (#12119)")
	}

	// #5162: non-WireGuard tunnel outer-family cross-field gate. A GRE/IPIP
	// tunnel whose OUTER source and destination are different address
	// families (v4 source + v6 destination, or the reverse) passes per-leaf
	// validation and COMMITS CLEAN, but the snapshot producer tags the
	// endpoint `inet6` when EITHER endpoint is v6, so the Rust GRE encoder
	// hits the AF_INET6 arm, finds a v4 endpoint, and returns None → every
	// encapsulated packet is silently dropped. Strict (commit /
	// commit-check): hard-reject the mixed-family pair, mirroring the
	// WireGuard endpoint-family gate above (one encap = one outer family).
	// Lenient (load / peer-sync): warn so a config committed before this
	// gate existed still boots — the Rust helper independently skips a
	// mixed-family non-WG row (forwarding_build/tunnels.rs), so the bad
	// tunnel is inert rather than a silent blackhole. Runs after the WG gate
	// so a WG-specific error still wins the first-error slot.
	tunnelFamilyWarnings, err := validateTunnelOuterFamilyStrict(cfg, opts.lenientTunnelOuterFamily)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, tunnelFamilyWarnings...)

	// #10654: duplicate-GRE-outer gate. Two GRE tunnels sharing an identical
	// outer (source, destination, key) triple pass per-tunnel validation and
	// COMMIT CLEAN, but the Rust decap lookup returns the first key-matching
	// endpoint in snapshot order — so every inbound frame of the duplicated
	// tunnel is attributed to whichever endpoint sorts first (counters, zone
	// ingress, and session ownership all silently describe the wrong tunnel).
	// Strict (commit / commit-check): hard-reject naming both tunnel refs.
	// Lenient (load / peer-sync): warn so a config committed before this
	// gate existed still boots — the snapshot builder drops the
	// later-sorting duplicate loudly, so the snapshot carries one row per
	// triple. Runs after the outer-family gate so a family error still
	// wins the first-error slot.
	greDupWarnings, err := validateGreDuplicateOuterStrict(cfg, opts.lenientGreDuplicateOuter)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, greDupWarnings...)

	// #4785 half 1: IPIP (ip-in-ip, proto-4/41) has NO userspace dataplane
	// primitive in either direction — the endpoint is never entered into
	// gre_decap_index (only TunnelKind::Gre is) and the egress encap
	// dispatcher's TunnelKind::Unknown arm fails closed — so a `mode ipip`
	// tunnel is created, comes UP, and passes no traffic at all. Until #4785
	// half 2 implements the decap stage, reject at commit / commit-check rather
	// than accept into a blackhole (this replaces the #4788 warn-only
	// advisory). Lenient on load / peer-sync (warn) so a config committed
	// before this gate still boots — #1960; the runtime keeps it inert anyway.
	// Runs after the outer-family gate so a family error still wins the
	// first-error slot.
	ipipWarnings, err := validateIpipTunnelUnimplementedStrict(cfg, opts.lenientIpipTunnelMode)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, ipipWarnings...)

	// #1892: retired DPDK-era `system dataplane` knobs (cores, memory,
	// socket-mem, rx-mode, ports) parse for stored-config compatibility
	// but configure nothing — warn so the operator knows the stanza is
	// inert instead of silently dropping it.
	cfg.Warnings = append(cfg.Warnings, userspaceRetiredKnobWarnings(cfg)...)

	// #7172 cut 6 RETIRED the #5831/#6838 admission gate that used to sit here.
	//
	// It hard-rejected a class carrying deny-commands / deny-configuration on
	// commit, and folded it to a repair floor on the tolerant load path,
	// because accepting the statement would have left the denied verbs ALLOWED
	// while the config said otherwise — a restriction that does not restrict.
	// Cuts 1-5b implement the restriction: both dispatch surfaces (pkg/cli's
	// operational and config-mode gates, and the gRPC listener) now evaluate
	// the regexes. Refusing a control we DO implement would be the opposite
	// error, so the gate goes, exactly as its own comment said it would.
	//
	// TWO THINGS DELIBERATELY SURVIVE IT, and neither is obvious from the
	// deletion:
	//
	//   - loginClassLeafRestrictive stays. It is not part of the gate; it
	//     populates DenyLeavesPresent, which is the ONLY thing distinguishing
	//     `deny-commands ""` (an empty POSIX regex — denies EVERY command) from
	//     an absent leaf (denies nothing). Deleting the table with the gate
	//     would collapse two opposite configurations into one.
	//   - the tolerant path no longer folds anything, and must not. The fold
	//     existed to resolve an UNENFORCEABLE statement in the restrictive
	//     direction; now that the statement is enforced, folding would narrow
	//     the class a second time on top of its own regexes.
	//
	// UPGRADE: a config carrying deny-commands / deny-configuration was
	// REJECTED at commit before this and commits now — and takes effect. An
	// operator carrying such a config through the rejection will find it
	// suddenly enforced. docs/system-login.md carries the note.

	// #4304 S-2: custom `system login class <name>` definitions are
	// accepted-with-advisory — recognized so a valid vSRX RBAC config commits,
	// with a per-class note on which Junos permissions map to xpf's coarse
	// model and which sub-statements are recognized-but-not-enforced.
	cfg.Warnings = append(cfg.Warnings, loginClassAdvisoryWarnings(cfg)...)

	// #4305 S-4: SSH hardening knobs are rendered into the sshd drop-in; the
	// ones sshd cannot honor (protocol-version on an SSH-2-only daemon) get an
	// advisory instead of silently doing nothing.
	cfg.Warnings = append(cfg.Warnings, sshHardeningAdvisoryWarnings(cfg)...)

	// #5300: the shared-umem Phase 0 audit artifact is audit evidence only
	// (docs/shared-umem-plan.md) — it does NOT gate runtime shared-UMEM
	// selection. The read is non-blocking (stat-first, refuses non-regular
	// files, bounded) and NON-GATING: a missing / unreadable / malformed
	// artifact on a peer or after a restart becomes a commit WARNING, never a
	// compile error, and its content never enters the typed config, so the same
	// committed tree compiles to the identical typed config on every node. It
	// runs last because it is a pure advisory read that depends on no other gate.
	cfg.Warnings = append(cfg.Warnings, sharedUMEMAuditWarnings(cfg)...)

	// #6859: `then log` no longer forwards filter hits to the syslog streams
	// (Junos routes only `then syslog` off-box). The correction is right, and it
	// silently stops a stream some deployments may have built alerting on — so
	// name the affected terms at commit, while the operator has the config in
	// front of them. Advisory only, and self-silencing on a box that installs no
	// syslog clients, where nothing was leaving in the first place.
	//
	// Runs here, after the compile, because the predicate reads the COMPILED
	// Log/Syslog bits rather than the AST: `then syslog` sets both, so an AST
	// walk would have to re-derive the pairing the compiler already did.
	cfg.Warnings = append(cfg.Warnings, filterLogSyslogRoutingWarnings(cfg)...)

	// #12520 runs after all established tail gates so their diagnostics retain
	// first-error priority, including #9909, #5162, #4785, and #10654.
	if err := runTailGatesTunnelRITarget12520(cfg, opts); err != nil {
		return err
	}

	// #14353 (#13921, #16560): policy expanded-rule-count gate — total
	// MaxTotalPolicyRuleExpansion (65536) and MaxPolicySets across all
	// non-quarantined sets (no per-set cap since #16560), mirroring
	// walkPolicyRuleSlots. Registered HERE, independently, rather than
	// chained onto validatePolicyMatchApplicationsStrict: that gate
	// returns on the first undefined application, which suppressed this
	// gate's tolerant-path warning wholesale. Strict: hard-reject so an
	// over-limit config fails commit instead of failing dataplane apply
	// after a green commit (stale snapshot retained). Lenient: warn
	// (#1960) — the dataplane walker independently rejects the snapshot
	// and retains the previous one. Runs last so established tail-gate
	// diagnostics keep first-error priority.
	if err := validatePolicyExpandedRuleCountStrict(cfg); err != nil {
		if opts.lenientPolicyExpandedRuleCount {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("policy expanded rule count (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #15712: login-class regex gate — runs LAST so established tail-gate
	// diagnostics retain first-error priority. Reads the COMPILED classes
	// (post-#8436 merge, post-group-expansion), so duplicate/invalid regexes
	// are judged on the effective values every spelling produces. Strict
	// rejects non-POSIX patterns and conflicting same-leaf duplicates;
	// lenient warns and keeps the last-authored value (#1960).
	loginRegexWarnings15712, err := validateLoginClassRegexes15712(cfg, opts.lenientLoginClassRegex15712)
	if err != nil {
		return err
	}
	cfg.Warnings = append(cfg.Warnings, loginRegexWarnings15712...)

	// #15992: require-tsig gate — runs last so established diagnostics keep
	// first-error priority. Strict rejects require-tsig + non-loopback
	// update-server + no tsig-key; lenient warns (no-brick).
	if err := validateDDNSRequireTSIG(cfg); err != nil {
		if opts.lenientDDNSRequireTSIG {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ddns require-tsig (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16440: rfc2136 update-server userinfo gate — after require-tsig so
	// established diagnostics keep priority. Strict rejects a credential
	// in a host[:port] field that can never use it; lenient warns
	// (no-brick) and the runtime constructor refuses to dial it.
	if err := validateDDNSUpdateServerUserinfo(cfg); err != nil {
		if opts.lenientDDNSUpdateServerUserinfo {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("ddns update-server userinfo (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	return nil
}
