package config

import "fmt"

// runUniformGatesRoutingRibRPM runs the routing-rib/RPM sub-run of the P6b
// uniform fail-open gate phase. The cross-gate order doctrine and pinned
// precedence exceptions are documented in the runUniformGates header.
func runUniformGatesRoutingRibRPM(tree *ConfigTree, cfg *Config, opts compileOpts) error {
	// #2226: rib-group `import-rib <rib>` cross-reference. An import-rib naming
	// a rib that resolves to no real routing table (a typo, a non-existent
	// instance, or unparseable garbage) compiled cleanly; the applier mapped
	// the unresolvable name to table 0, which differs from the (>= 100) source
	// table, and spuriously installed an `ip rule from all lookup <sourceTable>`
	// — a silent mis-leak of the source table into the main lookup. Strict on
	// commit / commit-check (hard reject so the typo is operator-visible);
	// lenient on load / peer-sync (warn — #1960; the applier's resolveRibTable
	// ok=false guard skips the phantom rib so it is already inert). Mirrors
	// validateRoutingExportReferencesStrict.
	if err := validateRibGroupImportRibReferencesStrict(cfg); err != nil {
		if opts.lenientRibGroupRefs {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("rib-group import-rib reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #11790: a per-instance interface-routes selector naming no rib-group
	// used to compile as a silent no-op. Strict commits reject the dangling
	// name; tolerant loads keep bootability and the tail ValidateConfig
	// warning names the selector.
	if err := validatePerInstanceInterfaceRoutesRibGroupStrict(cfg); err != nil &&
		!opts.lenientInstanceRibGroupRefs {
		return err
	}

	// #11314: a RIB-group import-policy cannot be evaluated by the route-leak
	// path. Strict commits reject it rather than silently leaking routes the
	// policy excludes; tolerant loads warn and preserve the pre-existing config.
	if err := validateRibGroupImportPolicyStrict(tree); err != nil {
		if opts.lenientRibGroupImportPolicy {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("rib-group import-policy (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #11311: the global selector imports main-table connected routes into
	// routing instances, but the runtime path only implements per-instance
	// imports into main. Strict commits reject this shape so FBF traffic
	// cannot silently follow an instance default route; tolerant loads keep
	// the existing config bootable and emit an explicit warning.
	if err := validateGlobalInterfaceRoutesRibGroupStrict(cfg); err != nil {
		if opts.lenientGlobalInterfaceRoutesRibGroup {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("global interface-routes rib-group (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5693: next-table target definedness gate. A static route whose
	// `next-table <target>` names an UNDEFINED routing-instance was accepted
	// at commit and then silently dropped at apply time (the applier's
	// tableIDs lookup misses, warns, and skips) — the intended inter-VRF leak
	// never happened and traffic followed the ingress table's own routes.
	// Strict on commit / commit-check (hard reject so the typo is operator-
	// visible); lenient on load / peer-sync (warn — #1960; the applier's !ok
	// guard keeps a dangling next-table inert). Mirrors
	// validateRibGroupImportRibReferencesStrict.
	if err := validateNextTableTargetReferencesStrict(cfg); err != nil {
		if opts.lenientNextTableRefs {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("next-table target reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9409: `protocols` under `instance-type forwarding`. The assembler clears
	// VRFName for a forwarding instance (correct for statics, which render into
	// `table <id>`) and the protocol renderer reads an empty VRFName as "the
	// GLOBAL instance", so an instance-scoped OSPF/OSPFv3/IS-IS/RIP was
	// activated in the global routing context and an instance-scoped BGP
	// neighbor silently JOINED THE GLOBAL AS — on a commit all four channels
	// accept with zero warnings. Strict on commit / commit-check (hard reject
	// so the unsupported composition is operator-visible); lenient on load /
	// peer-sync (warn — #1960; assembleFRRConfig drops a forwarding instance's
	// protocols rather than merging them, so a leniently-loaded config is
	// already inert). Mirrors validateNextTableTargetReferencesStrict.
	if err := validateForwardingInstanceProtocolsStrict(cfg); err != nil {
		if opts.lenientForwardingInstanceProtocols {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("forwarding-instance protocols (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// runtime applier has separate caps (100 next-table route/ingress pairs,
	// each expanded to a lookup and shadow; 1000 rib-group connected-prefix
	// rules) and skips routes beyond them. A config exceeding a cap therefore
	// used to commit green while the reconciler stopped at the limit and returned
	// success — the committed generation CLAIMED routes the kernel never
	// programs (blackhole / asymmetric routing / silent inter-VRF leak loss).
	// This was previously WARN-only (ValidateConfig). Strict on commit /
	// commit-check (hard reject so over-subscription is operator-visible before
	// truncation); lenient on load / peer-sync (warn — #1960; the applier's
	// admission caps keep excess routes inert, so already-committed or
	// peer-synced over-limit generations still boot).
	// Mirrors validateNextTableTargetReferencesStrict.
	if err := validateRoutingRuleWindowsStrict(cfg); err != nil {
		if opts.lenientRoutingRuleWindows {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing-rule admission-cap overflow (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5633/#12084: static-route conflict gate. Same-spelling route blocks use
	// Junos base merge semantics; distinct masked aliases and cross-collection
	// sources retain conflicting next-table targets and install/no-install
	// disagreement as compiler-only metadata instead of silently selecting a
	// target or withdrawing an installed route. The gate also rejects
	// contradictory dispositions such as discard plus next-hop. Strict on
	// commit / commit-check; lenient on load / peer-sync warns and keeps one
	// deterministic route so persisted configurations still boot. Mirrors
	// validateNextTableTargetReferencesStrict.
	if err := validateStaticRouteDispositionConflictStrict(cfg); err != nil {
		if opts.lenientRouteDispositionConflict {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("static route disposition conflict (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9820/#11421: static-route next-hop family gate. IPv6 destinations with
	// IPv4 gateways cannot render as FRR `ipv6 route`; IPv4 destinations with
	// IPv6 gateways are RFC5549-valid in FRR/kernel but the userspace FIB parses
	// IPv4 next-hops only, silently turning them into NoRoute. Reject both
	// directions at strict commit. The tolerant path warns (#1960), while the
	// shared exclusion omits the entire route from FRR/helper snapshots and
	// annotates config-backed show surfaces with the same reason. Mirrors
	// validateStaticRouteDispositionConflictStrict.
	if err := validateStaticNextHopFamilyStrict(cfg); err != nil {
		if opts.lenientStaticNextHopFamily {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("static route next-hop family (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #12507: static-route destination spellings whose zero-padded mask the
	// userspace helper cannot parse ("/008", "/0032"), including spellings
	// folded into a same-prefix route. Helper-supported padding ("/08",
	// "/032") was already written canonically and is not reported. Strict on
	// commit / commit-check; the tolerant path warns once per spelling and
	// keeps the route, so a published route that keeps the spelling fails the
	// helper snapshot closed instead of silently losing a discard route.
	if spellings := staticRouteHelperRefusedMaskSpellings(cfg); len(spellings) > 0 {
		if !opts.lenientStaticRouteCIDRMaskSpelling {
			return fmt.Errorf("%s", spellings[0])
		}
		for _, spelling := range spellings {
			cfg.Warnings = append(cfg.Warnings,
				"static-route CIDR mask spelling (downgraded to warning on tolerant path; "+
					"a published route that keeps it makes the userspace helper refuse the "+
					"whole snapshot): "+spelling)
		}
	}

	// Static-route destinations get the same invalid-prefix treatment
	// as generate routes below: a destination ValidateRouteDestination
	// rejects (garbage, bare IP, whitespace-padded CIDR) otherwise
	// splits FRR (omits the route) from userspace (helper refuses the
	// whole snapshot). Strict rejects the first offender; tolerant
	// warns per offender and keeps the route so the helper still fails
	// closed.
	if problems := staticRouteInvalidPrefixes(cfg); len(problems) > 0 {
		if !opts.lenientStaticRoutePrefix {
			return fmt.Errorf("%s", problems[0])
		}
		for _, problem := range problems {
			cfg.Warnings = append(cfg.Warnings,
				"static-route destination (downgraded to warning on tolerant path; "+
					"a published route that keeps it makes the userspace helper refuse the "+
					"whole snapshot): "+problem)
		}
	}

	// #15658: generate-route prefixes get the same treatment as static
	// destinations. A malformed prefix (ValidateRouteDestination, also the
	// schema keyValidator) or a helper-refused padded mask otherwise splits
	// FRR (omits the blackhole) from userspace (helper refuses the whole
	// snapshot). Strict rejects the first offender; tolerant warns per
	// offender and keeps the route so the helper still fails closed.
	if problems := generateRouteInvalidPrefixes(cfg); len(problems) > 0 {
		if !opts.lenientGenerateRoutePrefix {
			return fmt.Errorf("%s", problems[0])
		}
		for _, problem := range problems {
			cfg.Warnings = append(cfg.Warnings,
				"generate-route prefix (downgraded to warning on tolerant path; "+
					"a published route that keeps it makes the userspace helper refuse the "+
					"whole snapshot): "+problem)
		}
	}
	if spellings := generateRouteHelperRefusedMaskSpellings(cfg); len(spellings) > 0 {
		if !opts.lenientGenerateRoutePrefix {
			return fmt.Errorf("%s", spellings[0])
		}
		for _, spelling := range spellings {
			cfg.Warnings = append(cfg.Warnings,
				"generate-route CIDR mask spelling (downgraded to warning on tolerant path; "+
					"a published route that keeps it makes the userspace helper refuse the "+
					"whole snapshot): "+spelling)
		}
	}

	if err := validatePolicyNextPolicyActions11780(cfg); err != nil {
		if opts.lenientPolicyNextAction11780 {
			failClosedMalformedNextPolicyActions11780(cfg)
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing policy next-policy action (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #14433: statement-level default carrying both accept and reject.
	// Strict commits reject; tolerant loads warn and fail closed to reject.
	if err := validateRoutingStatementDefaultConflictStrict(cfg); err != nil {
		if opts.lenientPolicyDefaultConflict14433 {
			failClosedRoutingStatementDefaultConflicts14433(cfg)
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing policy-statement conflicting default actions (downgraded to warning on tolerant path; conflicting statements fail closed to reject): %v", err))
		} else {
			return err
		}
	}

	// #11779: an unsupported routing-policy `from` match was compiled away,
	// turning a constrained term into a broader match. Strict commits reject
	// it; tolerant loads warn and force the affected term to reject rather
	// than publish the widened policy.
	if err := validatePolicyFromUnknownStrict11779(cfg); err != nil {
		if opts.lenientPolicyFromUnknown11779 {
			failClosedUnknownPolicyFrom11779(cfg)
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing policy unknown from-match (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #14425: a merged routing term carrying both `then accept` and
	// `then reject` resolved last-write-wins (group action won). Strict
	// commits reject; tolerant loads warn and force reject.
	if err := validateRoutingTermTerminalConflictStrict(cfg); err != nil {
		if opts.lenientRoutingTermTerminalConflict {
			failClosedRoutingTermTerminalConflicts(cfg)
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing policy term terminal-action conflict (downgraded to warning on tolerant path; conflicting terms fail closed to reject): %v", err))
		} else {
			return err
		}
	}

	// #12517: a token past a recognized `then` action's operands, or a then-side
	// from-match word, was dropped or reinterpreted as a match by the policy
	// readers. Deliberately after #11780 and #11779 so their diagnostics win
	// on shared inputs. Strict on commit / commit-check; tolerant loads warn
	// with the #12070/#12513 operand-gate prefix and keep master's rendering.
	if err := validatePolicyThenTailsStrict12517(cfg); err != nil {
		if opts.lenientPolicyThenOperands {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("policy then operand (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5701: route-map sequence-number overflow gate. A policy-statement whose
	// per-term Cartesian expansion (families x from-prefix-list x from-community
	// x from-as-path x from-protocol), plus any #15157 tail reserve for a carved
	// BGP export, exceeds the FRR route-map sequence-number space (1..65535, step
	// 10) would render a `route-map` line past seq 65535. FRR rejects it
	// (CMD_WARNING_CONFIG_FAILED) and a single failed line makes the
	// vtysh-batched frr-reload exit non-zero, poisoning the WHOLE managed-section
	// reload. Strict on commit / commit-check (hard reject so the oversized
	// policy is operator-visible); lenient on load / peer-sync (warn — #1960; the
	// renderer's generatePolicyOptions SKIPS an over-ceiling policy so a
	// leniently-loaded config renders nothing for it rather than poisoning the
	// reload). Mirrors validateNextTableTargetReferencesStrict.
	if err := validatePolicyRouteMapSequenceBoundStrict(cfg); err != nil {
		if opts.lenientPolicyRouteMapSeq {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("route-map sequence bound (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5732: composed BGP policy-CHAIN route-map sequence bound — the chain
	// companion to the per-policy #5701 gate above. renderComposedRouteMap
	// concatenates an `export`/`import [ A B ... ]` chain (#5277) into ONE
	// route-map with a running sequence number, so members that each pass the
	// per-policy gate can still SUM past the FRR ceiling and emit a `route-map`
	// line past seq 65535 — poisoning the whole frr-reload. This gate applies
	// the shared #16869 tail reserve to carved export chains. Same strict/lenient
	// doctrine and the SAME MaxRouteMapSequences ceiling; the renderer's
	// renderComposedRouteMap independently skips an over-ceiling chain on the
	// tolerant path (shared ComposedChainSequenceCount and carve-reserve helpers).
	if err := validateBGPComposedChainSequenceBoundStrict(cfg); err != nil {
		if opts.lenientPolicyRouteMapSeq {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("composed route-map chain sequence bound (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #2492: RPM test source-address gate. A malformed `source-address`
	// (non-empty but unparseable) silently degrades the tcp-ping/http-get
	// probe dialer to a wildcard/kernel-chosen source bind, so the probe
	// measures the DEFAULT uplink instead of the pinned source path —
	// publishing PASS/FAIL for the wrong path while RPM feeds
	// event-options / ip-monitoring failover. A v6 source with a v4
	// IP-literal target (or vice-versa) is likewise unpinnable. Strict on
	// commit / commit-check (hard reject so the typo is operator-visible);
	// lenient on load / peer-sync (warn — #1960; the runtime probeDialer
	// guard returns ErrProbeSetup for the same malformed source, so the
	// leniently-loaded test HOLDS state instead of actuating routes off a
	// wildcard measurement). Hostname targets skip the family check
	// (the target family is unknown until DNS resolves). Mirrors
	// validateRibGroupImportRibReferencesStrict.
	if err := validateRPMSourceAddressStrict(cfg); err != nil {
		if opts.lenientRPMSourceAddress {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("rpm source-address (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #2493 scoped-hostname gate REMOVED in #2614: a scoped RPM test
	// (routing-instance / destination-interface / next-hop) against a
	// hostname target now resolves IN the probe's VRF/path scope — the
	// runtime resolver (rpm.resolveProbeTarget / probeDialer.Resolver)
	// binds the DNS socket to the same SO_BINDTODEVICE / SO_MARK as the
	// probe socket, so the lookup egresses the VRF and hits the VRF's DNS.
	// The combination is therefore legitimate and no longer rejected at
	// commit (see docs/multi-wan.md).

	// #2494: IPv6 link-local RPM target zone gate. A link-local target
	// (fe80::/10) needs an egress-link scope — an explicit `%zone` on the
	// literal or a destination-interface — or the kernel cannot pick the
	// link and the ICMP echo is dead. A bare link-local with neither is
	// refused so the operator sees the gap at commit instead of a silently
	// dead probe driving ip-monitoring failover. Strict on commit /
	// commit-check (hard reject); lenient on load / peer-sync (warn —
	// #1960; the runtime probeICMP guard returns ErrProbeSetup for the
	// same scopeless link-local, so the leniently-loaded test HOLDS state
	// instead of actuating off a dead measurement).
	if err := validateRPMLinkLocalZoneStrict(cfg); err != nil {
		if opts.lenientRPMLinkLocalZone {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("rpm link-local zone (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #2495: http-get target scheme gate. An http-get target that carries
	// a scheme other than http/https (ftp://, gopher://, …) makes
	// http.NewRequestWithContext error before a packet is sent, so the
	// probe never runs and publishes a permanent FAIL into event-options /
	// ip-monitoring failover. A schemeless target (bare host / IP /
	// host:port) is fine — the runtime prepends http://. Strict on commit /
	// commit-check (hard reject so the bad scheme is operator-visible);
	// lenient on load / peer-sync (warn — #1960; the runtime
	// canonicalizeHTTPTarget guard returns the same error, so the
	// leniently-loaded test HOLDS state instead of actuating off a probe
	// that can never run).
	if err := validateRPMHTTPGetSchemeStrict(cfg); err != nil {
		if opts.lenientRPMHTTPGetScheme {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("rpm http-get scheme (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #19584: services geoip auto-update semantic gate (provider, HTTP/HTTPS
	// URLs, refresh interval, SHA-256 hex digests). Strict on commit; lenient
	// load / peer-sync warns so an already-persisted config still boots.
	if err := validateGeoIPStrict(cfg); err != nil {
		if opts.lenientGeoIP {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("services geoip (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #2496/#16629: RPM test routing-instance cross-reference gate. A test
	// whose `routing-instance` names a nonexistent instance — or a
	// forwarding instance, which has no VRF device — makes the runtime
	// bind the probe DATA socket to a synthesized vrf-<name> device
	// (SO_BINDTODEVICE) that does not exist → ENODEV → the probe never runs
	// and the test HOLDS its state forever, starving any event-options /
	// ip-monitoring policy keyed off it of a failover signal. An empty
	// routing-instance is the default (master) context and is accepted,
	// as is a forwarding instance pinned by destination-interface (which
	// takes precedence over the VRF fallback). Strict on commit /
	// commit-check (hard reject so the typo is operator-visible); lenient
	// on load / peer-sync (warn — #1960; the runtime bind returns ENODEV
	// for the same instance, so the leniently-loaded test HOLDS state
	// instead of actuating off a dead measurement). Mirrors the
	// ip-monitoring preferred-route routing-instance check in
	// validateIPMonitoringStrict.
	if err := validateRPMRoutingInstanceStrict(cfg); err != nil {
		if opts.lenientRPMRoutingInstance {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("rpm routing-instance (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #19339: RPM test destination-interface cross-reference gate. A test
	// whose `destination-interface` names an undeclared interface or logical
	// unit has no backing kernel netdev for cfg.ResolveKernelIfName, so probe
	// pins fail LinkByName and SO_BINDTODEVICE fails ENODEV — holding the
	// probe forever and silently disabling WAN failover. Strict on commit /
	// commit-check (hard reject); lenient on load / peer-sync (warn — #1960;
	// the runtime bind returns ENODEV and holds state).
	if err := validateRPMDestinationInterfaceStrict(cfg); err != nil {
		if opts.lenientRPMDestinationInterface {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("rpm destination-interface (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5832: interface canonical-name collision / IFNAMSIZ gate. LinuxIfName
	// only replaces '/' with '-', so two DISTINCT authored names (ge-0/0/0 and
	// ge-0-0-0) canonicalize to the same Linux device / ifindex; each still
	// emits its own logical snapshot row (zone / routing-instance /
	// host-inbound / NAT), and the Rust forwarding-state builder keys by ifindex
	// and OVERWRITES the earlier row — the lexicographically later name silently
	// wins, hijacking that device's security-zone and routing identity. An
	// over-IFNAMSIZ canonical name is a sibling hazard (the device never gets
	// created). Strict on commit / commit-check (hard reject so the collision is
	// operator-visible before it silently reroutes traffic); lenient on load /
	// peer-sync (warn — #1960; naming the winner makes the overwrite visible so
	// a grandfathered config still boots without a silent hijack).
	if err := validateInterfaceNameCollisionStrict(cfg); err != nil {
		if opts.lenientIfNameCollision {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("interface name collision (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #6722: redundant-ethernet membership coherence. A reth member is an L2
	// port; the reth owns the units, addresses, tunnel and security zone of the
	// shared device, and `ResolveReth` collapses the reth's rows onto the
	// member's netdev on exactly that basis. A member that names itself, names an
	// unconfigured parent, carries its own logical units, or carries its own
	// tunnel breaks the premise the egress-zone answer rests on — the last two
	// fail OPEN, because an independently addressed member unit or an
	// independently routed tunnel endpoint lives on the shared ifindex while only
	// the reth's row names a zone. Strict on commit / commit-check (hard reject
	// so the incoherence is operator-visible before it mis-zones traffic);
	// lenient on load / peer-sync (warn — #1960), where the runtime states the
	// SAME rule (`egressMemberIsBarePort`, pkg/dataplane/userspace/interfaces.go)
	// and leaves the contested ifindex with no zone, i.e. fail-closed.
	if err := validateRethMemberStrict(cfg); err != nil {
		if opts.lenientRethMember {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reth member (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #6781 RETH redundancy-group ownership gate. Strict on commit /
	// commit-check: `redundant-ether-options redundancy-group <N>` on an
	// interface no port names as its redundant-parent is not a
	// redundant-ethernet interface, and the three consumers of that stanza
	// disagreed about it — networkd replaced the operator's address with a
	// link-local /32, the VRRP-backed owner claimed the real address as a VIP,
	// and the direct owner skipped it, so under no-reth-vrrp the address was
	// stripped and installed by nobody on both nodes. Lenient on load /
	// peer-sync (warn so an already-persisted or peer-synced config still
	// boots — #1960 no-brick; the runtime resolves ownership through the shared
	// structural predicate, so the interface stays a plain L3 interface).
	// Runs after validateRethMemberStrict, which has already established that
	// the redundant-parent declarations themselves are coherent. Same doctrine
	// as lenientRethMember.
	if err := validateRethRedundancyGroupStrict(cfg); err != nil {
		if opts.lenientRethRGOwnership {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reth redundancy-group (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #19358 RETH DHCP/DHCPv6 client gate. Strict on commit / commit-check:
	// xpf uses bondless RETHs (no `rethN` kernel netdev exists) and has no HA
	// RG-mastership-gated DHCP client identity, so `family inet dhcp`, `family
	// inet6 dhcpv6`, and `family inet6 dhcpv6-client` on a RETH unit committed
	// clean and spun forever on ENODEV against the nonexistent logical name.
	// Lenient on load / peer-sync (warn so persisted configs still boot —
	// #1960 no-brick; buildDHCPClientSpecs skips RETH units defensively).
	if err := validateRethDHCPClientStrict(cfg); err != nil {
		if opts.lenientRethDHCPClient {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reth DHCP client (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	return nil
}
