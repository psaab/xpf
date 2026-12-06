package config

import (
	"errors"
	"fmt"
)

// runEarlyStrictAndFolds runs the P6a "early-strict + folds" phase of config
// compilation — the entangled block extracted from compileExpanded as step 6
// (the final step) of the #4406 god-orchestrator decomposition (ps-review-011
// / codex-173 #4).
//
// Unlike the pure-mutation P5 (resolveDerivedConfig) and the uniform fail-open
// P6b (runUniformGates), this phase INTERLEAVES validation with two mutations
// whose output is consumed non-locally in P6b. The plan (#4406) flags it RISKY,
// so its internal ORDER and the errors.Join accumulator semantics are load-
// bearing and a VERBATIM lift of the master block:
//
//  1. validateDataplaneTypeStrict — fail-fast (no lenient downgrade). #1526:
//     placed FIRST so a retired dataplane-type wins the first-error slot over
//     any unrelated structural error; the migration message is the documented
//     path. Pinned by TestDataplaneTypeDPDKRejectedAtCommitFiresFirst.
//  2. validateAddressBookEntryNamesStrict on the PRISTINE global book (#3061 /
//     #4340) — MUST run before the zone-local fold injects the `/`-bearing
//     synthetic names. Strict on commit; downgraded to a warning on the
//     tolerant lenientAddressBookNames path (#1960 no-brick).
//     2b. validateAddressBookNameCollisionStrict on the PRISTINE books (#5676) —
//     rejects a same-name `address` + `address-set` in one book (global or
//     zone-local). Same pristine-book ordering constraint as (2): runs before
//     the fold so a global vs a different-zone name are not misreported as a
//     collision. Strict on commit; downgraded on lenientAddressBookNameCollision.
//     2c. validateAddressBookMappedPrefixesStrict (#10688/#16875) — rejects
//     mapped IPv6 values that Go would file in prefixes_v4 while Rust parses
//     as v6, and IPv4-compatible values whose identity Rust drops at ingress.
//     Runs on the pristine books before the fold; tolerant load warns instead.
//  3. resolveZoneLocalAddressBooks (MUT cfg.Security) — folds zone-local books
//     into the global book under zone-qualified internal names. Output consumed
//     non-locally by the P6b policy match-address validators.
//  4. resolveStaticNATThenPrefixNames (MUT cfg.Security) — resolves
//     `then static-nat prefix-name` targets now that the global book is folded.
//     Output consumed non-locally by validateStaticNATThenTargetStrict (P6b,
//     invariant #5) — the mutation persists across the helper boundary because
//     cfg is threaded by pointer and this phase runs BEFORE runUniformGates.
//  5. The #1538 independent strict-validator accumulator: five families each
//     append to strictErrs (fully CONTAINED here — NOT threaded into P6b), then
//     errors.Join surfaces one error per family in a single `commit check`
//     response.
//
// Behavior-preserving invariants (do NOT reorder relative to master): runs
// AFTER the P5 resolveDerivedConfig derivations and BEFORE the P6b uniform
// gates, so the strict first-error slot (invariant #6) and the tolerant-path
// warning accumulation ORDER (invariant #7) are unchanged. It mutates the
// shared *Config in place (the folds + the lenient warning append) and returns
// the FIRST fail-fast error or the joined accumulator error. Covered by the
// reusable golden-output gate in compile_golden_4406_test.go.
func runEarlyStrictAndFolds(cfg *Config, opts compileOpts) error {
	// #1526 — reject retired dataplane backends at commit time.
	// Placed BEFORE the other strict validators so that an operator
	// editing a candidate that has BOTH a retired dataplane-type and
	// an unrelated structural error (CoS, policers, scheduler-map)
	// sees the migration message first. The retirement is the
	// documented migration path; the other errors only become
	// actionable after migration. This precheck stays fail-fast
	// (the no-leak contract is pinned by
	// TestDataplaneTypeDPDKRejectedAtCommitFiresFirst in
	// parser_ast_test.go).
	//
	// Store.Load and Store.SyncApply tolerate retired-backend
	// configs via rewriteRetiredDataplaneType which strips the
	// retired leaf from the AST before compile (#1373 ebpf +
	// #1525 dpdk handle both this way). See
	// pkg/configstore/dataplane_retire.go.
	if err := validateDataplaneTypeStrict(cfg); err != nil {
		return err
	}

	// #10769 d05-F6 / #19556 — reject helper state-file values aliasing
	// reserved reset-gate/identity paths or the control/derived sockets. Strict
	// on commit / commit-check; tolerant load / peer-sync keep the value with a
	// warning (#1960 no-brick) — the runtime sweep guard and
	// preflightHelperPaths refuse bad targets regardless.
	if err := validateHelperStateFileStrict(cfg); err != nil {
		if opts.lenientHelperStateFile {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("helper state-file (downgraded to warning on tolerant path; reset sweeps and runtime preflight refuse unsafe targets): %v", err))
		} else {
			return err
		}
	}

	// #19556 — reject helper control-socket values that violate
	// ValidateUnixSocketPath (including derived companion socket sun_path
	// limits and self-aliasing). Strict on commit / commit-check; tolerant load
	// / peer-sync downgrade to a warning (#1960 no-brick) while runtime
	// preflightHelperPaths protects the running generation.
	if err := validateHelperControlSocketStrict(cfg); err != nil {
		if opts.lenientHelperControlSocket {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("helper control-socket (downgraded to warning on tolerant path; runtime preflight refuses unbindable paths): %v", err))
		} else {
			return err
		}
	}

	// #3061 (narrowed in #4340) — enforce the two naming invariants that keep
	// the synthetic zone-local/<zone>/<name> internal names minted by
	// resolveZoneLocalAddressBooks collision-proof, BEFORE folding zone-local
	// books: an operator address-book entry name may not begin with the reserved
	// `zone-local/` prefix, and a security-zone name may not contain `/`. A `/`
	// elsewhere in an entry name (net_10.0.0.0/8) is permitted — the
	// prefix-in-name convention real vSRX configs use (#4340). This MUST run on
	// the pristine global book — i.e. before the fold injects the `/`-bearing
	// synthetic names — so it is placed here rather than in the post-fold
	// accumulator. Strict on commit / commit-check (hard-reject); tolerant
	// load / peer-sync downgrade to a warning (#1960 no-brick). If the fold
	// encounters an existing qualified entry, it preserves that operator
	// entry and marks the name colliding so policy references are refused
	// instead of misbound.
	if err := validateAddressBookEntryNamesStrict(cfg); err != nil {
		if opts.lenientAddressBookNames {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("address-book/zone name (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #16554 — reject any AUTHORED reference token beginning with the reserved
	// `zone-local/` prefix (policy / global-policy match addresses, NAT and
	// NAT64 address-name references, static-NAT prefix-name, address-set
	// members). MUST run here on the pristine tree before
	// resolveZoneLocalAddressBooks: after the fold a literal
	// `zone-local/trust/web` is indistinguishable from a compiler-minted key
	// and the post-fold global book contains it, so every downstream gate
	// accepted a cross-zone binding. Strict rejects; tolerant warns and
	// poisons (LenientContentDropped / LenientMatchDropped / CollidingNames)
	// so the binding never enforces another zone's object.
	if err := validateReservedZoneLocalRefTokensStrict(cfg); err != nil {
		if opts.lenientReservedZoneLocalRefs {
			poisonReservedZoneLocalRefs16554(cfg)
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reserved zone-local reference (downgraded to warning on tolerant path; the referencing policy/NAT rule is poisoned and the name is quarantined): %v", err))
		} else {
			return err
		}
	}
	// #9523 — reject an address-book address / address-set (global or
	// zone-local) or a dynamic-address address-name named after a policy
	// match-all keyword. On the pristine books, for the same reason as the gate
	// above: a zone-local object must be reported under its authored name.
	// Strict on commit / commit-check; tolerant load / peer-sync keep the object
	// with a warning (#1960 no-brick), and the keyword keeps matching every
	// address because IsPolicyAddressWildcardKeyword is asked before any name
	// lookup.
	if err := validateReservedAddressNamesStrict(cfg); err != nil {
		if opts.lenientReservedAddressNames {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("reserved address name (downgraded to warning on tolerant path; the keyword still matches every address): %v", err))
		} else {
			return err
		}
	}
	// #5676 — reject a same-name `address` + `address-set` collision within one
	// address book (global or zone-local). The two kinds share one operator-
	// visible namespace but land in separate maps, so before #12049 a plain
	// address silently shadowed a same-named address-set at userspace
	// name→prefix resolution (address-first), changing which traffic a
	// permit/deny rule covers with no diagnostic. MUST run here, on the PRISTINE
	// books BEFORE the zone-local fold mints synthetic zone-local/<zone>/<name>
	// names — so a global `address foo` and a different zone's zone-local
	// `address-set foo` (distinct namespaces post-fold) are not misreported as a
	// collision, and a real zone-local collision is named against the clean zone.
	// Strict on commit / commit-check hard-rejects; tolerant load / peer-sync
	// downgrades to a warning so the config still boots, and records the
	// colliding names so userspace refuses their policy references. Mirrors
	// validateAddressBookEntryNamesStrict.
	if err := validateAddressBookNameCollisionStrict(cfg); err != nil {
		if opts.lenientAddressBookNameCollision {
			recordAddressBookNameCollisions(cfg)
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("address-book name collision (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #15685 — reject a `security dynamic-address address-name <name>` that
	// shares its name with a static `address`/`address-set` (global, named
	// #15672 books, or zone-local). Userspace lowering checks a declared
	// binding BEFORE the
	// static book, so while the feed is unready (or the binding has no
	// profile feed-name at all) the name lowers to __unsupported_address__
	// and rejects the whole snapshot instead of enforcing the static entry;
	// once ready it enforces the union — never the single meaning either
	// stanza declares. MUST run here, on the PRISTINE books BEFORE the
	// zone-local fold, because bindings are keyed by authored name and the
	// userspace lookup unqualifies zone-local tokens back to that name.
	// It also runs before resolveNamedAddressBooks15672 so an attached
	// named-book entry is reported against its book (#16838), not only as
	// the folded zone-local entry. Strict on commit / commit-check;
	// tolerant load / peer-sync downgrades
	// to a warning (lenientDynamicAddressFeedRef, #1960 no-brick) — the
	// runtime stays fail-closed for the name while its feed is unready.
	if err := validateDynamicAddressStaticCollisionStrict(cfg); err != nil {
		if opts.lenientDynamicAddressFeedRef {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("dynamic-address/static address-book collision (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #10688/#16875 — an IPv4-mapped IPv6 address-book prefix is currently
	// folded into prefixes_v4 by Go, but parsed as IPv6 by the helper (the
	// helper rejects the policy snapshot); an IPv4-compatible prefix is IPv6
	// on both sides but its identity is dropped at ingress before any
	// NAT/policy match, so a rule resolving to it can never match. Reject
	// both before the zone-local fold so the error names the authored entry;
	// tolerant loads keep the old config and warn (the validator's own text
	// names which of the two causes fired).
	if err := validateAddressBookMappedPrefixesStrict(cfg); err != nil {
		if opts.lenientAddressBookMappedPrefixes {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("mapped/compatible address-book prefix (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #12047/#12178 — reject address-book CIDR masks with leading-zero
	// spellings the userspace helper cannot parse. Masks within ipnet's
	// family-specific digit limit remain accepted; the gate runs before the
	// zone-local fold so errors name the authored entry. Tolerant loads warn
	// and the mirror prevents publication of helper-refused values.
	if err := validateAddressBookCIDRMaskSpellingStrict(cfg); err != nil {
		if opts.lenientAddressBookCIDRMaskSpelling {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("address-book CIDR mask spelling (downgraded to warning on tolerant path; userspace publication will refuse it): %v", err))
		} else {
			return err
		}
	}
	// #14967 — reject an address-book entry authored with two distinct
	// prefixes (repeated definitions, repeated bare children, or group
	// definitions the inline definition must beat). MUST run here, on the
	// PRISTINE books BEFORE the zone-local fold, for the same reason as
	// the collision gate above. Strict on commit / commit-check;
	// tolerant load / peer-sync downgrades to a warning so the config
	// still boots, and UsableValue refuses the entry so no resolver
	// enforces an arbitrarily chosen winner.
	if err := validateAddressBookDuplicatePrefixStrict(cfg); err != nil {
		if opts.lenientAddressBookDuplicatePrefix {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("address-book duplicate prefix (downgraded to warning on tolerant path; the entry resolves to no usable address): %v", err))
		} else {
			return err
		}
	}
	// #15672: fold attached named books into their zones, then gate the
	// attachment. Runs before resolveZoneLocalAddressBooks so attached
	// entries get identical zone-local treatment; the pristine gates
	// above already validated the named books' own entries.
	resolveNamedAddressBooks15672(&cfg.Security)
	if err := validateNamedAddressBookAttachStrict(cfg); err != nil {
		if opts.lenientNamedAddressBookAttach15672 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("named address-book attachment (downgraded to warning on tolerant path): %v", err))
		} else {
			return err
		}
	}
	// #16596 — reject a single-zone scoped global policy whose address token
	// is defined only in that zone's (attached or inline) book. Junos
	// requires global-policy addresses to be defined in the global address
	// book; the former #3287 rewrite silently rebound such a token to the
	// zone-local object (and rebound it back when a second scope zone was
	// added). MUST run here, after resolveNamedAddressBooks15672 (so
	// attached books are visible as zone books) and BEFORE
	// resolveZoneLocalAddressBooks folds zone-local entries into the global
	// book under qualified keys, erasing the authored/global distinction.
	// Strict on commit / commit-check; tolerant load / peer-sync downgrades
	// to a warning and poisons the referencing policy
	// (poisonScopedGlobalZoneLocalRefs16596) so the wrong object is never
	// enforced (#1960 no-brick).
	if err := validateScopedGlobalZoneLocalRefsStrict(cfg); err != nil {
		if opts.lenientScopedGlobalZoneLocal16596 {
			poisonScopedGlobalZoneLocalRefs16596(cfg)
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("scoped global zone-local address (downgraded to warning on tolerant path; the referencing global policy is poisoned and enforces neither the zone-local object nor a global twin): %v", err))
		} else {
			return err
		}
	}
	// #3061 — fold zone-local address books into the global book under
	// zone-qualified internal names and rewrite policy match tokens. Runs after
	// the name gate (above) and before the policy match-address resolution
	// validators (validatePolicyMatchAddressesStrict /
	// validatePolicyMatchAddressSetMembersStrict), which depend on the rewritten
	// tokens and synthetic global entries.
	resolveZoneLocalAddressBooks(&cfg.Security)

	// #4290 — resolve `then static-nat prefix-name <name>` translation targets
	// into their literal prefix now that the global address book is fully
	// folded (compileNAT can run before compileAddressBook within a `security {}`
	// root, so this cannot happen inline in the then switch). An unresolvable
	// reference leaves Then=="" and is rejected below by
	// validateStaticNATThenTargetStrict (warn on the tolerant path).
	resolveStaticNATThenPrefixNames(&cfg.Security)

	// #1538 — accumulate independent strict-validator families so
	// `commit check` surfaces one error per family in a single
	// response. This saves operator round-trips on first-touch
	// upgrades from legacy candidates that carry several dormant
	// structural findings at once. Validators in this group MUST
	// remain independent: each reads its own typed sub-struct of
	// *Config and does not depend on another's success. Each
	// validator still fail-fasts INTERNALLY (one error per family
	// in a single response), which is sufficient for the upgrade
	// UX win; full intra-validator accumulation is deliberately
	// out of scope. If a future validator depends on another's
	// success it must be added as a separate post-accumulator
	// step with its own guard rather than slotted in alongside
	// the independent set.
	var strictErrs []error
	// A tolerant load must not pass a bad priority through to Rust's
	// whole-snapshot fail-closed rank parser. Clear it to the legacy-low
	// default before the shared typed CoS strict validator runs; strict commits
	// leave the token intact so validateClassOfServiceStrict rejects it.
	if opts.lenientCoSSchedulerPriority {
		cfg.Warnings = append(cfg.Warnings,
			sanitizeClassOfServiceSchedulerPriorities(cfg.ClassOfService)...)
	}
	if err := validateClassOfServiceStrict(cfg.ClassOfService); err != nil {
		strictErrs = append(strictErrs, err)
	}
	if err := validateSchedulerDateRangeStrict(cfg); err != nil {
		if opts.lenientSchedulerDateRange15695 {
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("scheduler date range (downgraded to warning on tolerant path; the inverted range never activates): %v", err))
		} else {
			strictErrs = append(strictErrs, err)
		}
	}
	if opts.lenientThreeColorBurstFloor16610 {
		for _, err := range threeColorPolicerErrors(cfg.Firewall.ThreeColorPolicers) {
			if threeColorBurstFloorError16610(err) {
				cfg.Warnings = append(cfg.Warnings,
					fmt.Sprintf("three-color-policer burst floor (downgraded to warning on tolerant path; the sub-1518-byte bucket colours every maximum-sized VLAN frame red): %v", err))
			} else {
				strictErrs = append(strictErrs, err)
			}
		}
	} else if err := validateThreeColorPolicersStrict(cfg.Firewall.ThreeColorPolicers); err != nil {
		strictErrs = append(strictErrs, err)
	}
	if err := validatePolicySchedulerReferencesStrict(cfg); err != nil {
		if opts.lenientPolicySchedulerRef {
			poisonUndefinedSchedulerDenyPolicies12244(cfg)
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("policy scheduler reference (downgraded to warning on tolerant path; undefined-scheduler deny/reject policies poison the userspace snapshot; other policies load inactive): %v", err))
		} else {
			strictErrs = append(strictErrs, err)
		}
	}
	if err := validateRPMProbePinsStrict(cfg); err != nil {
		strictErrs = append(strictErrs, err)
	}
	if err := validateIPMonitoringStrict(cfg); err != nil {
		strictErrs = append(strictErrs, err)
	}
	// #7121: a routing-policy `from protocol` token is rendered verbatim as
	// ` match source-protocol` and ONE FRR-rejected line degrades the whole
	// managed reload, so an unknown token cannot be left to the render side.
	// #16577: strict on commit / commit-check; tolerant load / peer-sync
	// downgrade to a warning and poison the offending term to reject (the
	// renderer then omits its unknown match line) so a persisted or
	// peer-synced config carrying a Junos token FRR cannot emit
	// (aggregate/local/access-internal, a typo) still boots (#1960).
	// Junos ospf3/ospf2 alias to ospf6/ospf in FRRRoutingProtocolKeyword
	// and never reach this gate.
	if err := validateRoutingPolicyProtocolsStrict(cfg); err != nil {
		if opts.lenientRoutingPolicyProtocols16577 {
			failClosedRoutingPolicyProtocols16577(cfg)
			cfg.Warnings = append(cfg.Warnings,
				fmt.Sprintf("routing policy protocol (downgraded to warning on tolerant path; the offending term is forced to reject and renders no source-protocol match): %v", err))
		} else {
			strictErrs = append(strictErrs, err)
		}
	}
	// #1830 (e): the #1733 equal-flow worker-cap validator
	// (validateEqualFlowWorkerCapStrict / MaxEqualFlowWorkers) is retired.
	// The v8 lease rotation now sizes its per-worker scratch from the true
	// worker count (heap scratch in rotate_epoch_v8.rs), so
	// equal-flow-enforcement no longer fail-opens above 32 workers and the
	// commit-time rejection has nothing left to guard.
	if err := errors.Join(strictErrs...); err != nil {
		return err
	}
	return nil
}

// poisonUndefinedSchedulerDenyPolicies12244 keeps tolerant loads available
// while preventing an unknown scheduler from disabling a DENY/REJECT rule.
// Strict compilation still rejects the reference above.
func poisonUndefinedSchedulerDenyPolicies12244(cfg *Config) {
	if cfg == nil {
		return
	}
	mark := func(pol *Policy) {
		if pol == nil || pol.SchedulerName == "" {
			return
		}
		if _, ok := cfg.Schedulers[pol.SchedulerName]; ok {
			return
		}
		if pol.Action == PolicyDeny || pol.Action == PolicyReject {
			pol.LenientContentDropped = true
		}
	}
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil {
			continue
		}
		for _, pol := range zpp.Policies {
			mark(pol)
		}
	}
	for _, pol := range cfg.Security.GlobalPolicies {
		mark(pol)
	}
}
