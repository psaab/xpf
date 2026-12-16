package config

import "fmt"

// runUniformGatesLogFeedRouting runs the log-feed routing sub-run of the P6b
// uniform fail-open gate phase. The cross-gate order doctrine and pinned
// precedence exceptions are documented in the runUniformGates header.
func runUniformGatesLogFeedRouting(tree *ConfigTree, cfg *Config, opts compileOpts) error {

	// #15051 (A20-01): decode Junos `$9$` routing authentication
	// keys BEFORE every gate and renderer below reads them, so a
	// migrated config installs the plaintext key Junos would use —
	// not the obfuscated blob. Strict refuses a malformed `$9$`;
	// lenient keeps the blob and warns (#1960).
	if w, err := decodeJunos9AtCompile(cfg, opts.lenientJunos9Secret15051); err != nil {
		return err
	} else {
		cfg.Warnings = append(cfg.Warnings, w...)
	}
	// #9105: an `authentication-key` with no `authentication-type` renders the
	// key in PLAINTEXT, and an ABSENT type is indistinguishable at the render
	// site from a CHOSEN plaintext one. Strict refuses so the operator states
	// their intent; lenient warns so an already-persisted config still boots.
	if w, err := validateAuthTypePresenceStrict(cfg, opts.lenientAuthTypeAbsent); err != nil {
		return err
	} else {
		cfg.Warnings = append(cfg.Warnings, w...)
	}
	// #14399 (DR9-H3): the reverse of #9105 — IS-IS `authentication-type`
	// with no `authentication-key` renders UNAUTHENTICATED at both the
	// area/domain and per-interface sites (both render blocks are gated on
	// the key). Strict refuses; lenient warns so a persisted config boots.
	if w, err := validateISISAuthTypeRequiresKeyStrict(cfg, opts.lenientISISAuthTypeRequiresKey14399); err != nil {
		return err
	} else {
		cfg.Warnings = append(cfg.Warnings, w...)
	}
	// #14398: the reverse direction of #9105 — a RIP `authentication-type`
	// with no `authentication-key` renders NO authentication at all (the
	// renderer block is gated on a non-empty key), silently. Strict refuses
	// so the operator supplies the key; lenient warns (#1960) and the FRR
	// renderer fails closed for those interfaces.
	if w, err := validateRIPAuthTypeRequiresKeyStrict(cfg, opts.lenientRIPAuthTypeWithoutKey); err != nil {
		return err
	} else {
		cfg.Warnings = append(cfg.Warnings, w...)
	}
	// #15013 (A12-01): a RIP `authentication-key` longer than 16
	// characters is rejected by FRR ripd on every frr-reload, so the
	// reload never converges. Strict refuses so the operator shortens
	// the key; lenient warns (#1960) and the FRR renderer withholds
	// RIP enrollment for the over-long key.
	if w, err := validateRIPAuthKeyLengthStrict(cfg, opts.lenientRIPAuthKeyLength15013); err != nil {
		return err
	} else {
		cfg.Warnings = append(cfg.Warnings, w...)
	}
	// #16625 (R3-A12-03): an interface in two RIP groups with
	// different exports cannot be rendered (one outbound filter
	// per interface). Strict refuses; lenient warns (#1960) and
	// the renderer withholds the contested interfaces.
	if w, err := validateRIPGroupExportStrict(cfg, opts.lenientRIPGroupExport16625); err != nil {
		return err
	} else {
		cfg.Warnings = append(cfg.Warnings, w...)
	}
	// #17735: FRR's fixed IS-IS distance 115 and configured RIP distance 100
	// reverse Junos IS-IS 15/18 < RIP 100. Likewise, no static distance can
	// represent Junos preferences 15..114 against fixed-distance IS-IS. Strict
	// commit refuses these combinations; tolerant loads warn and the FRR
	// renderer withholds the conflicting route.
	if w, err := validateISISDistanceOrderingStrict17735(cfg, opts.lenientISISDistanceOrdering17735); err != nil {
		return err
	} else {
		cfg.Warnings = append(cfg.Warnings, w...)
	}
	// #2008 H7 security log profile -> stream cross-reference. A
	// `security log profile <name> stream-name <stream>` that names a
	// stream which is not configured would route to nowhere — the operator
	// authored a log profile whose target silently never receives events.
	// Before H7 the whole profile stanza was dropped silently; now it is
	// compiled and the reference is checked. Strict on commit / commit-
	// check (hard reject so the typo is operator-visible); lenient on load
	// / peer-sync (warn so a config persisted by an older binary that
	// dropped the stanza, or a peer-synced config, still boots — #1960
	// fail-closed-on-load class). Runs on the fully-compiled *Config so the
	// stream map is fully populated regardless of authoring order. Mirrors
	// validateIPsecPolicyProposalReferencesStrict.
	if err := validateLogProfileStreamReferencesStrict(cfg); err != nil {
		if opts.lenientLogProfileStreamRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("security log profile stream reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #3349 follow-up, #3409 implemented: event-mode log-format compatibility.
	// The top-level `security log format` is schema-validated to a known format
	// in any mode. As of #3409 the EVENT-mode local-file writer honors the full
	// set — binary, standard/syslog text, `structured` (Junos RT_FLOW), and
	// `sd-syslog` (RFC 5424 envelope) — so nothing silently falls back, and this
	// validator accepts the entire schema enum in either mode. It is retained as
	// a cross-field gate (the per-leaf SchemaValidate walker cannot express a
	// mode-dependent rule) and default-rejects only a hypothetical future schema
	// value not yet wired into the writer fanout. Strict on commit / commit-check;
	// lenient on load / peer-sync — now inert for the four known formats.
	if err := validateLogEventModeFormatStrict(cfg); err != nil {
		if opts.lenientLogEventModeFormat {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("security log event-mode format (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #3300 residual: an endpoint-less dynamic-address feed-server (no url
	// AND no hostname) is SKIPPED by feeds.Manager.Apply (resolveBaseURL ==
	// "" registers none of its feeds), so an address-name bound to it is
	// unresolvable and fails CLOSED at runtime (#5645: omitted ->
	// __unsupported_address__ -> whole-snapshot preflight reject ->
	// previous-good/default-deny) — historically the #3300 fail-open symptom
	// at the feed-server root, now caught. Reject it so the
	// runtime-nonfunctional config fails at commit instead of silently
	// default-denying. This must run BEFORE the feed-name cross-reference gate
	// below so the declared-feed set the latter trusts is exact (no skipped
	// servers in it). Strict on commit / commit-check; lenient on load /
	// peer-sync (warn — the runtime already drops the server, so a bound
	// address-name is fail-closed rather than bricking the load — #1960 / #3261).
	if err := validateDynamicAddressFeedServerEndpointStrict(cfg); err != nil {
		if opts.lenientDynamicAddressFeedRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("dynamic-address feed-server endpoint (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #4913 dynamic-address feed-name uniqueness gate. feeds.Manager keys its
	// worker map + enforcement snapshot by the effective feed name, so two
	// feed-servers declaring the same name raced on m.feeds[name] — orphaning a
	// refresh loop (goroutine leak) and backing enforcement with a
	// nondeterministic provider. Reject the collision so the operator fixes the
	// typo. Runs AFTER the endpoint gate so the surviving servers are exactly
	// the ones Apply would register (endpoint-less servers are skipped by both).
	// Strict on commit / commit-check; lenient on load / peer-sync (warn — the
	// runtime now de-dups deterministically per #4913 rather than leaking).
	if err := validateDynamicAddressFeedNameUniquenessStrict(cfg); err != nil {
		if opts.lenientDynamicAddressFeedRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("dynamic-address feed name uniqueness (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #3300 dynamic-address feed cross-reference gate. A
	// `security dynamic-address address-name <addr> profile feed-name <feed>`
	// whose feed-name resolves to no declared feed-server feed is UNRESOLVABLE
	// at runtime and fails CLOSED (#5645: omitted -> __unsupported_address__ ->
	// whole-snapshot preflight reject -> previous-good/default-deny), with no
	// commit error — a typo is indistinguishable from a not-yet-fetched feed.
	// Strict on commit / commit-check (hard reject so the typo is
	// operator-visible); lenient on load / peer-sync (warn so an
	// already-persisted or peer-synced config still boots — #1960 / #3261; the
	// runtime stays fail-closed for the unknown feed). Runs on the
	// fully-compiled *Config so the feed-server map is populated regardless of
	// authoring order. Mirrors validateLogProfileStreamReferencesStrict.
	if err := validateDynamicAddressFeedReferencesStrict(cfg); err != nil {
		if opts.lenientDynamicAddressFeedRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("dynamic-address feed reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #2144 routing export cross-reference gate. A dynamic-protocol
	// `export` (OSPF/OSPFv3/BGP/IS-IS), a RIP `redistribute`, a BGP
	// group/neighbor `export`, or a `routing-options forwarding-table
	// export` whose token is neither a known redistribution protocol nor a
	// defined policy-statement passes commit unnoticed, then at FRR render
	// time either fails the reload, silently no-ops, fails OPEN as a
	// permit-all route-map, or silently disables ECMP. Strict on commit /
	// commit-check (hard reject so the typo is operator-visible); lenient on
	// load / peer-sync (warn so an already-persisted or peer-synced config
	// still boots — #1960 fail-closed-on-load class). Runs on the fully-
	// compiled *Config so the policy-statement map is populated regardless
	// of authoring order. Mirrors validateLogProfileStreamReferencesStrict.
	if err := validateRoutingExportReferencesStrict(cfg); err != nil {
		if opts.lenientRoutingExportRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing export reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #6659: a multi-policy `routing-options forwarding-table export` chain.
	// The leaf is declared `multi: true` and Junos accepts a chain, but the FRR
	// renderer honours exactly one policy (resolveECMP derives ecmpMaxPaths from
	// a single policy-statement). The compiler read the leaf with nodeVal, so a
	// chain silently collapsed to the single value nodeVal selected AND the
	// dropped names escaped the reference gate directly above — a dangling
	// policy in slot 2 committed clean on the very scenario that gate exists to
	// catch. The compiler now accumulates all values (so the gate above checks
	// every one) and this gate rejects the multi-valued case so the collapse is
	// loud instead of silent. Strict on commit / commit-check; lenient on load /
	// peer-sync (warn — #1960; ForwardingTableExport still carries that same
	// selected policy, so rendering on the tolerant path is exactly pre-#6659).
	// Reuses lenientRoutingExportRef like the sibling gate above.
	//
	// #6673: this wrapper must NOT name a SLOT. It used to say "only the FIRST
	// policy is honoured", which contradicts the error it wraps: the renderer
	// uses the SELECTED policy, and across two top-level `routing-options` roots
	// the last root wins, so `export p1` then `export p2` renders p2 while the
	// wrapper claimed p1. The wrapped error already quotes the policy that takes
	// effect; the wrapper defers to it. "AT MOST one", not "exactly one": the
	// selected slot can be an authored blank (`export [ "" p1 p2 ];`), and then
	// resolveECMP looks nothing up and NO policy renders.
	if err := validateForwardingTableExportSingleStrict(cfg); err != nil {
		if opts.lenientRoutingExportRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing-options forwarding-table export LIST FORM IS NOT SUPPORTED — "+
					"the ECMP render honours AT MOST ONE policy (the one the wrapped "+
					"error names — none at all when the selected value is empty) and "+
					"the rest have no "+
					"effect on load-balancing; configure one export policy. xpf models "+
					"forwarding-table export as a GLOBAL ECMP toggle derived from one "+
					"policy, not as a per-route Junos policy chain, so a chain has no "+
					"representable meaning here (#6674). Downgraded to a warning on the "+
					"tolerant load / peer-sync path so an already-persisted config still boots: %v", err))
		} else {
			return err
		}
	}

	// #2881: policy community cross-reference gate. A policy term's
	// `from community <name>` (rendered `match community <name>`) and
	// `then community delete <name>` (rendered `set comm-list <name> delete`,
	// added in #2848) both reference an FRR `bgp community-list <name>` that xpf
	// renders ONLY from a defined `policy-options community <name>`. An
	// undefined name committed unnoticed, then at FRR render time a dangling
	// `match community` / `set comm-list ... delete` is rejected by frr-reload,
	// failing the WHOLE reload (a single vtysh -f add-batch exits non-zero on
	// any CMD_WARNING_CONFIG_FAILED) and leaving dynamic routing stale. Strict
	// on commit / commit-check (hard reject naming the policy, term, and missing
	// community); lenient on load / peer-sync (warn so an already-persisted or
	// peer-synced config still boots — #1960). Runs on the fully-compiled
	// *Config so the community map is populated regardless of authoring order.
	// Mirrors validateRoutingExportReferencesStrict.
	// #7530 SNMPv3 partial-credential gate. Strict on commit / commit-check,
	// lenient on the tolerant ingress. The agent's per-user security floor is
	// derived from the KEY, so a protocol with no material behind it has no
	// floor and serves below the configured level. Enforce the configured
	// INTENT here rather than degrading at serve time.
	// #9155 Hole A: an unrecognised authentication-*/privacy-* keyword. Runs
	// BEFORE the key-material gate deliberately -- an unknown spelling leaves
	// the protocol empty, so the #7530 gate cannot fire on it and would let the
	// config through; this one names the actual mistake the operator made
	// rather than staying silent.
	if err := validateSNMPv3SecurityKeywordStrict(tree); err != nil {
		if opts.lenientSNMPv3SecurityKeyword {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("snmpv3 security keyword (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #14401: a bare authentication-password / privacy-password leaf
	// directly under a user. Runs on the AST beside the #9155 gate: the
	// compiled config cannot distinguish a bare-password user from a
	// deliberate noAuthNoPriv user. Strict rejects; lenient warns (#1960).
	if err := validateSNMPv3BarePasswordLeafStrict(tree); err != nil {
		if opts.lenientSNMPv3BarePassword {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("snmpv3 bare password leaf (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	if err := validateSNMPv3UserKeyMaterialStrict(cfg); err != nil {
		if opts.lenientSNMPv3KeyMaterial {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("snmpv3 key material (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #7471 as-path REFERENCE gate. Strict on commit / commit-check, lenient on
	// the tolerant ingress. Separate from the community gate below because the
	// CONSEQUENCE is opposite: a dangling community makes frr-reload fail
	// loudly, a dangling as-path is accepted by FRR and silently never matches.
	if err := validatePolicyASPathReferencesStrict(cfg); err != nil {
		if opts.lenientPolicyASPathRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("policy as-path reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	if err := validatePolicyCommunityReferencesStrict(cfg); err != nil {
		if opts.lenientPolicyCommunityRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("policy community reference (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #6686: as-path regex gate. `policy-options as-path <name> <regex>`
	// renders one `bgp as-path access-list <name> permit <regex>` line. An
	// EMPTY regex (reachable with no diagnostic: `set policy-options as-path
	// AP1` alone) is an incomplete FRR command, and a malformed one fails
	// FRR's regcomp — either is a CMD_WARNING_CONFIG_FAILED, and a single
	// vtysh -f add-batch exits non-zero on any of those, failing the WHOLE
	// reload and leaving dynamic routing stale. Strict on commit /
	// commit-check (hard reject naming the as-path and the line that would be
	// rendered); lenient on load / peer-sync (warn so an already-persisted or
	// peer-synced config still boots — #1960; the render path carries the
	// translation belt that keeps the untranslatable definition out of
	// frr.conf on that path). Runs on the fully-compiled *Config so the
	// as-path map is populated regardless of authoring order. Mirrors
	// validatePolicyCommunityReferencesStrict.
	if err := validatePolicyASPathRegexStrict(cfg); err != nil {
		if opts.lenientPolicyASPathRegex {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("policy as-path regex (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #8449: the community sibling of the as-path gate above. A community
	// member carrying a regex metacharacter renders into an FRR `expanded`
	// community-list and is compiled by regcomp; one that does not compile is
	// a CMD_WARNING_CONFIG_FAILED, which fails the ENTIRE frr-reload. Same
	// strict/lenient split and the same reasoning as the as-path gate — the
	// render path carries the matching ValidCommunityMember belt so a
	// leniently-loaded definition is kept out of frr.conf rather than
	// poisoning the reload.
	if err := validatePolicyCommunityRegexStrict(cfg); err != nil {
		if opts.lenientPolicyCommunityRegex {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("policy community member (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16776: neighbor description "| " gate. Strict on commit so the
	// operator rewords it; tolerant paths warn and the renderer omits
	// the description line.
	if err := validateBGPNeighborDescriptionPipeStrict16776(cfg); err != nil {
		if opts.lenientBGPNeighborDescriptionPipe16776 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("BGP neighbor description pipe (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5116/#12065: reserved route-map-suffix gate. The FRR renderer derives
	// per-source-protocol redistribute maps ending in "-xpf-redist" to keep
	// each IGP attachment's terms scoped without relying on daemon-specific
	// `match source-protocol` evaluation. An operator policy-statement ending
	// in the suffix can collide with a generated map and merge policy sequences.
	// Reserve it: strict on commit / commit-check (hard reject so the name is
	// operator-visible), lenient on load / peer-sync (warn so already-persisted
	// config still boots — #1960; redistProtocolMapCollision fails the apply
	// CLOSED if the generated name collides). Runs on fully-compiled *Config
	// so the policy-statement map is populated regardless of authoring order.
	// Mirrors validateRoutingExportReferencesStrict.
	if err := validatePolicyReservedRedistNameStrict(cfg); err != nil {
		if opts.lenientPolicyReservedRedistName {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reserved route-map suffix (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #5442: reserved composed-chain route-map-suffix gate. #5277 composes an
	// ordered BGP import/export policy chain (length >= 2) into a single FRR
	// route-map named `join(chain, "-") + "-xpf-chain"` (composedChainName,
	// pkg/frr) in FRR's GLOBAL name-keyed route-map namespace. An operator
	// policy-statement literally named `<X>-xpf-chain` collides with that
	// generated composed route-map and FRR MERGES same-named route-maps,
	// silently altering the operator's BGP filtering. Reserve the suffix: strict
	// on commit / commit-check (hard reject so the reserved name is
	// operator-visible), lenient on load / peer-sync (warn so an
	// already-persisted or peer-synced config an older binary accepted still
	// boots — #1960; the render path carries the bgpComposedChainCollision guard
	// that fails the apply CLOSED on the tolerant path). Runs on the
	// fully-compiled *Config so the policy-statement map is populated regardless
	// of authoring order. Mirrors validatePolicyReservedRedistNameStrict.
	if err := validatePolicyReservedChainNameStrict(cfg); err != nil {
		if opts.lenientPolicyReservedChainName {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reserved route-map suffix (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #16868: reserved OR-namespace gate (same strict/lenient split).
	if err := validatePolicyReservedOrNameStrict16868(cfg); err != nil {
		if opts.lenientPolicyReservedOrName16868 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reserved OR namespace (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16871: composed-chain forgery of a reserved GENERATED route-map. The
	// suffix gate above forbids NAMING a policy-statement into the reserved
	// namespace, but several legally named policies JOIN into a fixed
	// generated name: [xpf default-export] composes to the #15157
	// xpf-default-export-xpf-chain map (and [xpf emptied chain] to the #7625
	// deny), and FRR merges the composed map with the generated one. Reject
	// the join at commit; lenient-warn on load / peer-sync (#1960), where
	// pkg/frr's bgpComposedChainCollision fails the apply CLOSED.
	if err := validateBGPComposedChainReservedNameStrict(cfg); err != nil {
		if opts.lenientPolicyReservedChainName {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reserved generated route-map chain (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #20113: pairwise and cross-family collisions between generated BGP
	// composed chains and direction-aware BGP import aliases in final
	// rendered name space (e.g. [A B] vs [A-B] both deriving
	// A-B-xpf-bgp-in-xpf-chain). Strict rejects at commit/commit-check;
	// tolerant load downgrades to a warning (#1960), where pkg/frr's
	// pre-write render belts remain the fail-closed backstop.
	if err := validateBGPGeneratedChainCollisionStrict20113(cfg); err != nil {
		if opts.lenientPolicyReservedChainName {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("colliding generated BGP route-map chain (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16866 gate5 R1: reserved RIP-gate prefix-list namespace.
	// pkg/frr generates `xpf-rip-<inst>-grp-<n>[-v6]` gates into
	// FRR's flat prefix-list namespace; an operator prefix-list
	// with that prefix merges with a generated gate. Strict
	// rejects; lenient warns (#1960) and the pkg/frr apply guard
	// fails closed.
	if err := validatePrefixListReservedRIPGateStrict(cfg); err != nil {
		if opts.lenientPrefixListReservedRIPGate16866 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reserved RIP gate prefix-list namespace (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16867: frrName-alias pair-collision gate. frrName aliases unsafe
	// and overlong (>128-byte) names to a literal "-xpfesc-" alias, so
	// an operator name spelled identically to another name's alias
	// renders as the same FRR object and FRR merges the two distinct
	// policies. The leaf validator reserves the alias marker (no
	// literal alias can be authored); this pair-level backstop runs on
	// the fully-compiled *Config so authoring order cannot hide a pair.
	// Strict on commit / commit-check, lenient-warn on load / peer-sync
	// (#1960; pkg/frr frrNameAliasCollision fails the apply CLOSED).
	if err := validateFRRNameAliasCollisionStrict(cfg); err != nil {
		if opts.lenientFRRNameAliasCollision16867 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("FRR name alias collision (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16567: BGP group type internal|external cross-check. A typo'd type
	// or a type contradicting the effective peer-as/local AS previously
	// committed with only the generic advisory while FRR followed peer-as.
	// Strict on commit; lenient warns (#1960). Runs BEFORE the peer-as gate
	// so a typo'd type is named as a type error, not masked as missing
	// peer-as (internal groups have already derived PeerAS in
	// resolveDerivedConfig, so the contradiction check sees it).
	if err := validateBGPGroupTypeStrict(cfg); err != nil {
		if opts.lenientBGPGroupType16567 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("BGP group type (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #2963: BGP neighbor peer-as gate. peer-as (remote-as) is optional in
	// the parser/compiler, so a neighbor authored without one keeps a zero
	// PeerAS and the FRR renderer emitted `neighbor <addr> remote-as 0`. AS 0
	// is reserved (RFC 7607); FRR/vtysh rejects it, failing the whole
	// frr-reload and leaving dynamic routing broken — a commit-accepted config
	// the routing daemon cannot load. Strict on commit / commit-check (hard
	// reject naming the neighbor); lenient on load / peer-sync (warn so an
	// already-persisted or peer-synced config still boots — #1960; the render
	// path now skips a remote-as-0 neighbor so AS 0 never reaches frr.conf).
	// Runs on the fully-compiled *Config (group peer-as already inherited).
	// Mirrors validateRoutingExportReferencesStrict.
	if err := validateBGPNeighborPeerASStrict(cfg); err != nil {
		if opts.lenientBGPNeighborPeerAS {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("BGP neighbor peer-as (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #11795: Junos `loops` maps to FRR `allowas-in`, which accepts counts
	// 1..10. Keep direct compiler callers fail-closed too; schema validation
	// handles every authored group and neighbor statement at commit time.
	if err := validateBGPAllowASInStrict(cfg); err != nil {
		if opts.lenientBGPAllowASIn11795 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("BGP loops (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #9007 duplicate BGP neighbor across groups. One address renders once per
	// group that names it, so FRR receives two divergent definitions -- two
	// `password` lines included -- for one peer and resolves them by render
	// order, silently, while `show` reports both groups as authored. Strict on
	// commit (Junos rejects it too); warn on the tolerant path (#1960
	// fail-closed-on-load class). Fires only for DIFFERENT groups -- repeats
	// within one group are the compiler's per-AST-node artifact, not an
	// operator error.
	if err := validateBGPDuplicateNeighborStrict(cfg); err != nil {
		if opts.lenientBGPDuplicateNeighbor {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("BGP duplicate neighbor (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #14585: BGP/OSPF cross-field gate. Per-value typing (#9012) cannot see
	// relations: per-neighbor local-as equal to the router AS, route-
	// reflector-client on an eBGP peer, remove-private on an iBGP peer,
	// dampening suppress <= reuse, and a stub/nssa backbone all committed
	// clean and then failed (or silently dropped from) every later
	// frr-reload. Strict on commit / commit-check (hard reject naming the
	// field); lenient on load / peer-sync (warn — #1960; the render path
	// omits each refused line). Runs on the fully-compiled *Config so
	// group-inherited peer-as/local-as/remove-private are effective.
	if err := validateBGPCrossFieldStrict(cfg); err != nil {
		if opts.lenientBGPCrossField14585 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("BGP/OSPF cross-field (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #2980: OSPF/OSPFv3/BGP router-id gate. router-id is parsed as a raw
	// string with no validation, so a malformed value (not a 32-bit IPv4
	// dotted-quad) flowed verbatim into frr.conf. FRR/vtysh requires an IPv4
	// router-id for ALL routing protocols (including the IPv6 protocols OSPFv3
	// and BGP) and rejects anything else, failing the whole frr-reload and
	// leaving dynamic routing broken — a commit-accepted config the routing
	// daemon cannot load. Strict on commit / commit-check (hard reject naming
	// the scope and protocol); lenient on load / peer-sync (warn so an
	// already-persisted or peer-synced config still boots — #1960; the render
	// path now skips an invalid router-id so it never reaches frr.conf). Runs
	// on the fully-compiled *Config. Mirrors validateBGPNeighborPeerASStrict.
	// #6796: the BGP neighbor ADDRESS is rendered raw at every frr.conf site,
	// and FRR's lexer splits on whitespace with no quoted-string token — so an
	// address carrying spaces or newlines renders as MULTIPLE statements and
	// injects configuration the operator never wrote. Strict on commit /
	// commit-check (hard reject naming the neighbor); lenient on load /
	// peer-sync (warn so an already-persisted config still boots — #1960; the
	// renderer skips a non-IP neighbor so it never reaches frr.conf). Placed
	// beside validateBGPNeighborPeerASStrict, whose renderer exclusion set it
	// shares.
	if err := validateBGPNeighborAddressStrict(cfg); err != nil {
		if opts.lenientBGPNeighborAddress {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("bgp neighbor address (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	if err := validateRouterIDStrict(cfg); err != nil {
		if opts.lenientRouterID {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("router-id (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #16810: cluster split-brain IGP identity gate. A shared
	// OSPF/OSPFv3 router-id or IS-IS NET whose interfaces span RETHs
	// of more than one data RG makes both nodes originate LSAs under
	// one identity during an active/active split. Strict rejects;
	// tolerant warns (#1960) and the daemon render belt keeps only
	// one participant. The ${node} groups idiom is excused when both
	// per-node views carry distinct identities (the generic compile
	// only sees the node0 fallback).
	if err := validateClusterIGPIdentityStrict(cfg); err != nil {
		if opts.lenientClusterIGPIdentity16810 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("cluster IGP identity (downgraded to warning on tolerant path): %v", err))
		} else if !opts.igpIdentityExcused16810 {
			return err
		}
	}

	// #16865: IS-IS with interfaces but no NET (neither `protocols
	// isis net` nor a derivable lo0 `family iso address`) can never
	// form an adjacency. Strict rejects; tolerant warns (#1960) and
	// the renderer withholds the stanza. Runs after the cluster IGP
	// gate so a shared-NET split keeps its established diagnostic.
	if w, err := validateISISNETPresenceStrict(cfg, opts.lenientISISNETPresence16865); err != nil {
		return err
	} else {
		cfg.Warnings = append(cfg.Warnings, w...)
	}

	// #2889: FRR auth-value gate. A BGP neighbor password or an
	// OSPF/RIP/IS-IS authentication key containing whitespace cannot be
	// rendered as a single FRR/vtysh token (FRR's command lexer has no
	// quoted-string and no rest-of-line token — it splits on whitespace), so
	// it would be truncated at the first space or inject trailing words as
	// extra vtysh args at frr.conf load. Strict on commit / commit-check
	// (hard reject, naming the field, so the operator sees it); lenient on
	// load / peer-sync (warn so an already-persisted or peer-synced config
	// still boots — #1960 fail-closed-on-load class; the render path strips
	// control chars so the malformed line stays inert). Runs on the fully-
	// compiled *Config. Mirrors validateRoutingExportReferencesStrict.
	if err := validateFRRAuthValuesStrict(cfg); err != nil {
		if opts.lenientFRRAuthValues {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("FRR auth value (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #2525: route-filter match-type gate. `through` has no lossless FRR
	// prefix-list mapping (a two-prefix containment path, not a length range)
	// and `prefix-length-range` must carry a well-formed /low-/high within the
	// family / base-prefix bounds. Both committed unnoticed before this gate
	// and the FRR renderer silently degraded them to an open-ended `le maxLen`,
	// leaking / dropping the configured constraint. The gate also rejects an
	// `upto` without a parsed length (#12067) and any unknown match-type such
	// as `orlongerr` (#12538). The renderer skips an unknown entry, so it used
	// to commit and silently match nothing for its prefix; this compiled check
	// also covers term-line tails, which the schema walk never sees. Strict on
	// commit / commit-check (hard reject so the unsupported / malformed /
	// unknown match-type is operator-visible); lenient on load / peer-sync
	// (warn so an already-persisted or peer-synced config still boots — #1960;
	// rendering is unchanged). Runs on the fully-compiled *Config. Mirrors
	// validateRoutingExportReferencesStrict.
	if err := validateRouteFilterMatchTypesStrict(cfg); err != nil {
		if opts.lenientRouteFilterMatchTypes {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("route-filter match-type (downgraded to warning on tolerant path): %v", err))
			failClosedInheritedInvalidRouteFilters12687(cfg)
		} else {
			return err
		}
	}

	// #12070: check compiled values plus parser-set presence flags rather than
	// relying only on the spelling-sensitive schema walk. Compact and term-line
	// `then` operands can disappear from typed fields, while child and inline
	// parsers both retain evidence for explicit empty operands.
	// Strict on commit / commit-check; tolerant loads warn and rely on the
	// render-side omission belts so an existing config still boots.
	if err := validatePolicyThenOperandsStrict(cfg); err != nil {
		if opts.lenientPolicyThenOperands {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("policy then operand (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}

	// #12521: a one-key routing-policy `term` container has no authored name
	// unless its whole body consists of explicitly named nested terms. Strict
	// commit / commit-check rejects every nameless body. Tolerant load /
	// peer-sync warns and replaces each malformed container with a neutral term,
	// without executing a nested child from a mixed malformed container.
	if opts.lenientPolicyNamelessTerm12521 {
		errs := policyNamelessTermErrors12521(cfg)
		for _, err := range errs {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing policy nameless term (downgraded to warning on tolerant path): %v", err))
		}
		if len(errs) > 0 {
			neutralizePolicyNamelessTerms12521(cfg)
		}
		for _, warning := range policyNestedTermWarnings12521(cfg) {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing policy nested term (tolerant behavior change): %s", warning))
		}
	} else if err := validatePolicyNamelessTermsStrict12521(cfg); err != nil {
		return err
	}
	return nil
}
