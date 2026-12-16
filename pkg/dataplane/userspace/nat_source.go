package userspace

import (
	"encoding/binary"
	"log/slog"
	"net"
	"sort"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// buildSourceNATSnapshots is the static-only convenience wrapper retained for
// callers that carry no dynamic-address feed overlay (tests, legacy paths). The
// production snapshot path uses buildSourceNATSnapshotsWithFeeds so feed-backed
// `match {source,destination}-address-name` references resolve their live feed
// prefixes (#3303).
func buildSourceNATSnapshots(cfg *config.Config, natCounterIDs map[string]uint32) []SourceNATRuleSnapshot {
	return buildSourceNATSnapshotsWithFeeds(cfg, natCounterIDs, nil)
}

func buildSourceNATSnapshotsWithFeeds(cfg *config.Config, natCounterIDs map[string]uint32, feedOverlay map[string][]string) []SourceNATRuleSnapshot {
	if cfg == nil || len(cfg.Security.NAT.Source) == 0 {
		return nil
	}
	// #6812: poison the pools that do not fit the #5877 aggregate cardinality
	// budget (opus-review-001 R73). A STRICT commit never reaches this builder
	// with an over-budget config (the gate hard-rejects it), so this only ever
	// fires for a TOLERATED config — lenient load / peer-sync, where the gate
	// downgrades to a warning (#1960 no-brick). Before this poison the builder
	// shipped the full pool set and the Rust apply boundary eagerly built
	// every pool's per-address occupancy bitmap (three full-range /16 pools =
	// 12,683,575,296 bitmap bits, ~1.48 GiB). The marked pools install nothing
	// (fail-closed, matching the missing/empty/invalid markers below) and the
	// Rust boundary independently re-derives admission over what survives —
	// the first-fit rule is shared (SourceNATAggregateOverBudgetPools /
	// resolve_pool_allocators), so Go and the dataplane agree on which pools
	// live. Precisely: a poisoned pool builds no PendingPoolAllocator, so the
	// set Rust considers is exactly the set Go admitted, whose total charge
	// already fits every budget — Rust therefore refuses none of it, whatever
	// order the slice arrives in and whether or not its keys are reused (the
	// argument is written out on SourceNATAggregateOverBudgetPools). Rust
	// refusing a pool of its OWN is reserved for the snapshots no Go poison is
	// coming for: a tolerated, older control plane's, or handcrafted one. The over-budget compile warning still tells the operator to shrink
	// the config; this marker makes the degraded state per-pool visible.
	overBudgetPools := config.SourceNATAggregateOverBudgetPools(cfg)
	out := make([]SourceNATRuleSnapshot, 0)
	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		for _, rule := range rs.Rules {
			if rule == nil {
				continue
			}
			// #9877: a rule whose match lost unknown leaves on the tolerant path
			// must not install as the surviving dimensions only. Skip
			// (fail-closed); the lenient compile warning names the dropped
			// leaves. Exemptions bypass (SourceNATRuleExcludedReason): skipping
			// one would translate traffic the operator exempted. Fall-through
			// note: skipping removes the rule from first-match evaluation, so a
			// LATER rule may translate traffic the broken rule would have
			// shadowed — warned at load, and still strictly safer than a silent
			// widened translation. Overlap with #9874 (parent ruling:
			// DISARM-WINS): a rule carrying BOTH markers (a typo-only match is
			// also unconstrained) is NOT skipped here — the predicate yields
			// so the arm below ships the fail-closed drop tombstone instead.
			// Unknown intent denies (drop + stop) rather than falling through.
			if reason := config.SourceNATRuleExcludedReason(rule); reason != "" {
				slog.Warn("userspace snapshot: skipping source NAT rule with dropped match leaves (fail-closed, #9877)",
					"ruleset", rs.Name, "rule", rule.Name, "reason", reason)
				continue
			}

			// #9874: the rule authored a `match` that constrains nothing. The
			// snapshot still ships it — with the LenientMatchDropped marker
			// the Rust table fails CLOSED (drop + count) — so say so loudly:
			// without the marker this rule would install as an unconstrained
			// catch-all translator.
			if rule.LenientMatchDropped {
				slog.Warn("userspace snapshot: source NAT rule authored an empty match; shipping fail-closed",
					"ruleset", rs.Name, "rule", rule.Name)
			}
			lenientMatchDropped := rule.LenientMatchDropped
			sourceAddrs := append([]string(nil), rule.Match.SourceAddressList()...)
			// #2416/#3431: resolve every source-address-name for SNAT. A
			// poisoned closure clears this side and sets the existing
			// LenientMatchDropped marker so the rule drops instead of matching a
			// surviving subset. #19445/#20133: for a translate rule
			// (!rule.Then.Off), a closure failing SOLELY because a dns-name is
			// unavailable preserves literal prefixes and surviving static set
			// members while appending the constrained match-none sentinel for
			// the unavailable name, so static traffic keeps translating and
			// pure-DNS rules stay non-wildcard without blackholing sibling rules.
			if !rule.Then.Off {
				var poisonedSourceName string
				var unavailableDNS []string
				sourceAddrs, poisonedSourceName, unavailableDNS = appendNATTranslateAddressNames20133(
					cfg, feedOverlay, sourceAddrs, rule.Match.SourceAddressNameList())
				if len(unavailableDNS) > 0 {
					slog.Warn("userspace snapshot: source NAT rule has unavailable DNS source address-name; keeping static subset and match-none sentinel (#19445/#20133)",
						"ruleset", rs.Name, "rule", rule.Name, "address_names", unavailableDNS)
				}
				if poisonedSourceName != "" {
					slog.Warn("userspace snapshot: source NAT rule has poisoned source address-name closure; shipping fail-closed",
						"ruleset", rs.Name, "rule", rule.Name, "address_name", poisonedSourceName)
					sourceAddrs = nil
					lenientMatchDropped = true
				}
			} else {
				var poisonedSourceName string
				sourceAddrs, poisonedSourceName = appendNATAddressNamesPoisoned(
					cfg, feedOverlay, sourceAddrs, rule.Match.SourceAddressNameList())
				if poisonedSourceName != "" {
					slog.Warn("userspace snapshot: source NAT rule has poisoned source address-name closure; shipping fail-closed",
						"ruleset", rs.Name, "rule", rule.Name, "address_name", poisonedSourceName)
					sourceAddrs = nil
					lenientMatchDropped = true
				}
			}
			destAddrs := append([]string(nil), rule.Match.DestinationAddressList()...)
			// #3229/#3431/#19445/#20133: mirror the source side for
			// destination-address-name resolution.
			if !rule.Then.Off {
				var poisonedDestinationName string
				var unavailableDNS []string
				destAddrs, poisonedDestinationName, unavailableDNS = appendNATTranslateAddressNames20133(
					cfg, feedOverlay, destAddrs, rule.Match.DestinationAddressNameList())
				if len(unavailableDNS) > 0 {
					slog.Warn("userspace snapshot: source NAT rule has unavailable DNS destination address-name; keeping static subset and match-none sentinel (#19445/#20133)",
						"ruleset", rs.Name, "rule", rule.Name, "address_names", unavailableDNS)
				}
				if poisonedDestinationName != "" {
					slog.Warn("userspace snapshot: source NAT rule has poisoned destination address-name closure; shipping fail-closed",
						"ruleset", rs.Name, "rule", rule.Name, "address_name", poisonedDestinationName)
					destAddrs = nil
					lenientMatchDropped = true
				}
			} else {
				var poisonedDestinationName string
				destAddrs, poisonedDestinationName = appendNATAddressNamesPoisoned(
					cfg, feedOverlay, destAddrs, rule.Match.DestinationAddressNameList())
				if poisonedDestinationName != "" {
					slog.Warn("userspace snapshot: source NAT rule has poisoned destination address-name closure; shipping fail-closed",
						"ruleset", rs.Name, "rule", rule.Name, "address_name", poisonedDestinationName)
					destAddrs = nil
					lenientMatchDropped = true
				}
			}
			// #14947: a present-but-empty (unready) dynamic feed referenced by
			// an `off` exemption poisons it — the exemption must drop rather
			// than match unconditionally while its feed has no entries. Only
			// `off` rules poison here: a translate rule scoped to an empty
			// feed already matches nothing via its fallback token, and a
			// fail-mode-drop present-empty feed is intentional match-none
			// (#12965, excluded by natAddressNameEmptyPoisons).
			if rule.Then.Off && !lenientMatchDropped {
				for _, name := range append(rule.Match.SourceAddressNameList(), rule.Match.DestinationAddressNameList()...) {
					if natAddressNameEmptyPoisons(cfg, feedOverlay, name) {
						slog.Warn("userspace snapshot: source NAT off exemption references an empty dynamic feed; shipping fail-closed (#14947)",
							"ruleset", rs.Name, "rule", rule.Name, "address_name", name)
						lenientMatchDropped = true
						break
					}
				}
			}
			var poolAddresses []string
			var portLow, portHigh uint16
			var poolNoTranslation bool
			var persistentNAT bool
			var persistentNATPermitAnyRemoteHost bool
			var persistentNATPermit string
			var persistentNATInactivityTimeout int
			var poolUnusable bool
			var poolUnusableReason string
			// #4559: deterministic CGNAT (mode 1, IPv4 subscriber) block-alloc
			// params. Zero when the pool is not deterministic OR the subscriber
			// host is IPv6 (mode 2, not yet enforced) — the dataplane then
			// round-robins and the commit-time advisory surfaces the gap.
			var detMode uint8
			var detBlockSize, detBlocksPerIP uint16
			var detHostBase, detHostCount uint32
			// #19581: CGNAT dynamic PBA, pool exclude, cross-VRF, and overloading factor.
			var poolExcludeAddresses []string
			var poolRoutingInstance string
			var portOverloadingFactor uint16
			var pbaBlockSize, pbaMaxBlocksPerHost uint16
			var pbaActiveBlockTimeoutSecs, pbaBlockHoldDownSecs uint32
			if rule.Then.PoolName != "" {
				pool, ok := cfg.Security.NAT.SourcePools[rule.Then.PoolName]
				if !ok || pool == nil {
					slog.Warn("userspace snapshot: marking source NAT rule with missing pool unusable",
						"rule", rule.Name, "pool", rule.Then.PoolName)
					poolUnusable = true
					poolUnusableReason = "missing_pool"
				} else {
					poolAddresses = config.SourceNATPoolMembers(pool)
					// #3906: `port no-translation` preserves the source port.
					// The dataplane takes the address-only path and ignores the
					// port range in this mode, so a defaulted/valid range is
					// fine even when no-translation is set.
					poolNoTranslation = pool.PortNoTranslation
					portLow, portHigh, _ = config.SourceNATPoolPortRange(pool)
					// #6812 F1: ONE predicate decides a pool is unusable from its
					// DEFINITION — empty membership, a member the Rust expander
					// cannot honor (unparseable, malformed mask, or an
					// over-capacity prefix; round 2), a `%zone` member that is not
					// dataplane-representable (#5875), or a port range the parser
					// rejected (#5457). config.SourceNATPoolUnusableReason is the
					// SSOT that the aggregate budget walk
					// (sourceNATAggregateReferencedCharges) also reads to EXCLUDE
					// such a pool from the budget, so the set this builder poisons
					// and the set the budget charges cannot drift apart. Before
					// they shared it, the 1,024 pools this loop marked unusable
					// still consumed the whole pool-count budget and the next
					// healthy pool was poisoned "aggregate_over_budget" — a pool
					// the dataplane would have installed.
					//
					// Round 2 widened the predicate rather than adding a second
					// skip beside it, because the runtime's pool grammar is
					// ALL-OR-NOTHING: `expand_pool_address` failing on ONE member
					// fails the whole pool as InvalidPool. A pool mixing a valid
					// member with a bad one was therefore marked usable here,
					// charged the budget, and installed nothing there. The
					// "invalid_pool" reason it now carries decodes to exactly the
					// SourceNatFailureReason::InvalidPool the Rust parse loop
					// reached on its own, so the dataplane disposition of such a
					// pool is unchanged — but it is now visible in this warning
					// and excluded from the budget.
					if reason := config.SourceNATPoolUnusableReason(pool); reason != "" {
						slog.Warn("userspace snapshot: marking source NAT rule with unusable pool",
							"rule", rule.Name, "pool", rule.Then.PoolName, "reason", reason,
							"port_low", pool.PortLow, "port_high", pool.PortHigh)
						poolUnusable = true
						poolUnusableReason = reason
					}
					// #6812: a pool that does not fit the #5877 aggregate
					// cardinality budget on the TOLERANT path is marked
					// unusable so the dataplane never builds its occupancy
					// bitmap. Checked AFTER the more specific per-pool
					// markers so those keep their precise reason.
					if !poolUnusable && overBudgetPools[rule.Then.PoolName] {
						slog.Warn("userspace snapshot: marking source NAT rule with over-budget aggregate pool unusable",
							"rule", rule.Name, "pool", rule.Then.PoolName)
						poolUnusable = true
						poolUnusableReason = "aggregate_over_budget"
					}
					// #14626: use the rule-effective config — a rule-level
					// `then source-nat pool P persistent-nat ...` tail layers
					// over the pool's own persistent-nat without mutating it.
					if effPNAT, ok := rule.EffectivePersistentNAT(cfg); ok && effPNAT != nil {
						persistentNAT = true
						// #2823: carry the full three-way permit enum. Default
						// an unset mode to target-host-port (the pre-#2823
						// false-flag (dst_ip, dst_port) keying) so existing
						// configs stay byte-identical. The
						// PermitAnyRemoteHost bool is kept on the wire for
						// back-compat with an older helper that predates the
						// enum (#1961 wire-skew discipline).
						permit := effPNAT.Permit
						if permit == "" {
							permit = config.PersistentNATPermitTargetHostPort
						}
						persistentNATPermit = string(permit)
						persistentNATPermitAnyRemoteHost = permit == config.PersistentNATPermitAnyRemoteHost
						persistentNATInactivityTimeout = effPNAT.InactivityTimeout
						if persistentNATInactivityTimeout <= 0 {
							persistentNATInactivityTimeout = 300
						}
					}
					// #6041: `persistent-nat` + `port no-translation` on the same
					// pool is now SUPPORTED. The userspace dataplane implements an
					// address-only persistent lease
					// (reserve_address_only_persistent, userspace-dp/src/nat/
					// allocator.rs) that pins a public pool ADDRESS across the
					// configured permit scope without consuming a translated pool
					// port. The #5819 fail-closed marker
					// ("persistent_nat_no_translation") that stood in until leases
					// existed was therefore removed — the pool stays usable and the
					// dataplane honours the persistent binding. The permit /
					// inactivity-timeout fields carried above (persistentNATPermit /
					// persistentNATInactivityTimeout) drive the lease.
					// #4559: deterministic CGNAT block-allocation params. Only
					// meaningful for a usable pool with a valid port range; a
					// zero mode leaves the dataplane on the round-robin path.
					if !poolUnusable {
						detMode, detBlockSize, detBlocksPerIP, detHostBase, detHostCount =
							deterministicSourceNATFields(pool, portLow, portHigh)
						if len(pool.ExcludeAddresses) > 0 {
							poolExcludeAddresses = append([]string(nil), pool.ExcludeAddresses...)
						}
						if pool.RoutingInstance != "" {
							poolRoutingInstance = config.NATRoutingInstanceScopeWire(cfg, pool.RoutingInstance, false)
						}
						if pool.PortOverloadingFactor > 0 && pool.PortOverloadingFactor <= 65535 {
							portOverloadingFactor = uint16(pool.PortOverloadingFactor)
						}
						if pool.BlockAllocation != nil && detMode == 0 && !poolNoTranslation {
							bs := pool.BlockAllocation.BlockSize
							if bs <= 0 {
								bs = config.DefaultPBABlockSize
							}
							if bs > 65535 {
								bs = 65535
							}
							pbaBlockSize = uint16(bs)
							mb := pool.BlockAllocation.MaximumBlocksPerHost
							if mb <= 0 {
								mb = config.DefaultPBAMaxBlocksPerHost
							}
							if mb > 65535 {
								mb = 65535
							}
							pbaMaxBlocksPerHost = uint16(mb)
							if pool.BlockAllocation.ActiveBlockTimeout > 0 {
								t := pool.BlockAllocation.ActiveBlockTimeout
								if t > config.MaxPBABlockTimeoutSeconds {
									t = config.MaxPBABlockTimeoutSeconds
								}
								pbaActiveBlockTimeoutSecs = uint32(t)
							}
							if pool.BlockAllocation.BlockHoldDown > 0 {
								h := pool.BlockAllocation.BlockHoldDown
								if h > config.MaxPBABlockTimeoutSeconds {
									h = config.MaxPBABlockTimeoutSeconds
								}
								pbaBlockHoldDownSecs = uint32(h)
							} else if !pool.BlockAllocation.BlockHoldDownExplicit {
								pbaBlockHoldDownSecs = config.DefaultPBABlockHoldDown
							}
						}
					}
				}
			}
			// #3429: carry the source-NAT L4 match constraints to the
			// dataplane. `match destination-port` becomes a set of inclusive
			// port ranges; `match application` is pre-expanded to (protocol,
			// port-range) terms (an application-set yields one term per resolved
			// member). The Rust matcher enforces these before translating AND
			// before applying a `then source-nat off` exemption, so a
			// port/app-scoped rule no longer silently widens to every port.
			matchDestPorts := sourceNATDestPortRanges(rule.Match.DestinationPortList(), rule.Match.InvalidDestinationPorts)
			matchApps := buildSourceNATAppTerms(cfg, rule.Match.ApplicationList())
			if rule.Then.Off {
				// #12631: malformed off-exemption constraints must over-exempt,
				// not narrow the exemption into a never-match sentinel.
				if len(matchDestPorts) == 1 && matchDestPorts[0] == natNeverMatchPortRange {
					matchDestPorts = nil
				}
				if natOffAppReferenceBroken(cfg, rule.Match.ApplicationList()) {
					slog.Warn("userspace snapshot: source NAT off exemption has an unresolved or broken application reference; widening that application axis to match all (#12631)",
						"ruleset", rs.Name, "rule", rule.Name, "applications", rule.Match.ApplicationList())
					// A broken reference makes the entire application union
					// an over-exemption.
					matchApps = []NatAppTermWire{{Protocol: natProtoAny}}
				} else {
					brokenTerm := false
					for _, term := range matchApps {
						brokenTerm = brokenTerm || term.Protocol == natProtoNever
						for _, r := range term.Ports {
							brokenTerm = brokenTerm || r == natNeverMatchPortRange
						}
						for _, r := range term.SrcPorts {
							brokenTerm = brokenTerm || r == natNeverMatchPortRange
						}
					}
					if brokenTerm {
						slog.Warn("userspace snapshot: source NAT off exemption has an unrepresentable application constraint; widening it (#12631)",
							"ruleset", rs.Name, "rule", rule.Name)
					}
					for i := range matchApps {
						if matchApps[i].Protocol == natProtoNever {
							matchApps[i].Protocol = natProtoAny
						}
						if len(matchApps[i].Ports) == 1 && matchApps[i].Ports[0] == natNeverMatchPortRange {
							matchApps[i].Ports = nil
						}
						if len(matchApps[i].SrcPorts) == 1 && matchApps[i].SrcPorts[0] == natNeverMatchPortRange {
							matchApps[i].SrcPorts = nil
						}
					}
				}
			}

			out = append(out, SourceNATRuleSnapshot{
				RuleSet:                          rs.Name,
				Name:                             rule.Name,
				FromZone:                         rs.FromZone,
				ToZone:                           rs.ToZone,
				FromInterface:                    cfg.CanonicalNATInterfaceScopeRef(rs.FromInterface),
				ToInterface:                      cfg.CanonicalNATInterfaceScopeRef(rs.ToInterface),
				FromRoutingInstance:              config.NATRoutingInstanceScopeWire(cfg, rs.FromRoutingInstance, rs.FromRoutingInstanceDefault),
				ToRoutingInstance:                config.NATRoutingInstanceScopeWire(cfg, rs.ToRoutingInstance, rs.ToRoutingInstanceDefault),
				SourceAddresses:                  sourceAddrs,
				DestinationAddresses:             destAddrs,
				InterfaceMode:                    rule.Then.Interface,
				Off:                              rule.Then.Off,
				PoolName:                         rule.Then.PoolName,
				PoolAddresses:                    poolAddresses,
				PortLow:                          portLow,
				PortHigh:                         portHigh,
				PoolNoTranslation:                poolNoTranslation,
				AddressPersistent:                cfg.Security.NAT.AddressPersistent,
				PersistentNAT:                    persistentNAT,
				PersistentNATPermitAnyRemoteHost: persistentNATPermitAnyRemoteHost,
				PersistentNATPermit:              persistentNATPermit,
				PersistentNATInactivityTimeout:   persistentNATInactivityTimeout,
				PoolUnusable:                     poolUnusable,
				PoolUnusableReason:               poolUnusableReason,
				MatchDestinationPorts:            matchDestPorts,
				MatchApplications:                matchApps,
				DeterministicMode:                detMode,
				DeterministicBlockSize:           detBlockSize,
				DeterministicBlocksPerIP:         detBlocksPerIP,
				DeterministicHostBase:            detHostBase,
				DeterministicHostCount:           detHostCount,
				CounterID:                        natCounterID(natCounterIDs, dataplane.NATCounterTypeSource, rs.Name, rule.Name),
				// #9874: the fail-closed poison for an empty authored match.
				LenientMatchDropped:       lenientMatchDropped,
				PoolExcludeAddresses:      poolExcludeAddresses,
				PoolRoutingInstance:       poolRoutingInstance,
				PortOverloadingFactor:     portOverloadingFactor,
				PBABlockSize:              pbaBlockSize,
				PBAMaxBlocksPerHost:       pbaMaxBlocksPerHost,
				PBAActiveBlockTimeoutSecs: pbaActiveBlockTimeoutSecs,
				PBABlockHoldDownSecs:      pbaBlockHoldDownSecs,
			})
		}
	}
	// #4161/#19254: Junos SRX source-NAT rule-set precedence is
	// MOST-SPECIFIC-SCOPE-WINS in lexicographic (to-tier, from-tier) order, not
	// config-order first-match. Among overlapping rule-sets whose scopes all
	// match a flow, destination (`to`) context dominates source (`from`)
	// context, with interface > zone > routing-instance > unscoped on each
	// axis, and only then does within-set rule order apply. The Rust matcher
	// (userspace-dp/src/nat/source/match_rules.rs
	// match_source_nat_result_for_tuple) is first-match on slice order, so we
	// make "first match" == "most-specific match" by STABLE-sorting the emitted
	// snapshot by (to-tier, from-tier) rank here. A stable sort keeps config
	// order WITHIN an equal (to, from) rank (Junos within-rule-set order plus
	// equal-specificity rule-set-definition order) and keeps each rule-set's
	// rules contiguous, so rule-sets never interleave. The rank is a pure
	// function of the six scope fields already stamped above — no new wire
	// plumbing (they were carried since #3096). This is why the Rust first-match
	// loop is deliberately left unchanged: it reads a pre-ranked Vec.
	//
	// Scope note: destination NAT and static NAT carry only a `from` context
	// and use the single-axis interface > zone > routing-instance > unscoped
	// hierarchy. Their builders stable-sort by that `from` context; the
	// dataplane matchers independently apply it so direct snapshots and older
	// helpers agree.
	sort.SliceStable(out, func(i, j int) bool {
		return sourceNATScopeTier(out[i]) < sourceNATScopeTier(out[j])
	})
	return out
}

// Single-axis source-NAT context-specificity tiers (#4161, #19254). LOWER =
// more specific = higher precedence, matching Junos rule-set selection
// (interface most specific). sourceNATScopeTier combines these into the
// lexicographic (to-tier, from-tier) composite rank via
// config.SourceNATScopeTierWire.
//
// #6812 F3: the tier definition moved to pkg/config (SourceNATScopeTier) so the
// emission order here and the aggregate budget walk's first-fit order
// (config.sourceNATAggregateReferencedCharges) read ONE definition. These
// aliases keep the local spelling for this file and its #4161 tests.
const (
	snatTierInterface       = config.SourceNATTierInterface
	snatTierZone            = config.SourceNATTierZone
	snatTierRoutingInstance = config.SourceNATTierRoutingInstance
	snatTierUnscoped        = config.SourceNATTierUnscoped
)

// sourceNATScopeTier returns the Junos SRX context-specificity precedence rank
// of a source-NAT rule-set snapshot (#4161, #19254) — lexicographic
// (to-tier, from-tier), delegating to the single canonical wire helper
// config.SourceNATScopeTierWire so builder emission order and the #6812
// aggregate budget walk cannot diverge.
func sourceNATScopeTier(s SourceNATRuleSnapshot) int {
	return config.SourceNATScopeTierWire(
		s.FromInterface, s.FromZone, s.FromRoutingInstance,
		s.ToInterface, s.ToZone, s.ToRoutingInstance,
	)
}

// natProtoAny is the source-NAT match-term protocol wildcard, mirroring the
// Rust SOURCE_NAT_PROTO_ANY (256): outside the 0-255 protocol range so it never
// aliases protocol 0 (HOPOPT). It denotes a GENUINELY unconstrained term and
// must never be used as a fallback for an unresolvable protocol (that is a
// fail-open widen — Codex finding on PR #3471; see natAppProtoNumber). An
// unconstrained `match application` (empty / "any") produces NO term at all
// rather than an any-protocol term. Since #12631 the builder DOES emit it in
// one sanctioned place: a broken `off` exemption over-exempts to this
// wildcard (bounded by the rule's other authored dimensions) instead of the
// never-match sentinel. That is the documented #12631 decision, not a
// fallback for translate rules, which keep natProtoNever. #3429.
const natProtoAny uint16 = 256

var _ = natProtoAny // wire wildcard; emitted for broken `off` exemptions (#12631)

// natProtoNever is a reserved protocol sentinel that can never equal a real
// 0-255 protocol and is not the wildcard, so a term carrying it matches no flow
// (#3429). Emitted for a `match application` that was configured but resolved to
// ZERO terms (a typo / dangling reference / empty application-set) so the rule
// fails CLOSED — it matches nothing — rather than silently widening to every
// protocol/port. The commit-time strict gate (#2187) rejects the typo so this
// is only the lenient load / peer-sync backstop.
const natProtoNever uint16 = 0xFFFF

// sourceNATDestPortRanges coalesces a configured source-NAT `match
// destination-port` list to wire ranges, failing CLOSED when the constraint was
// specified but nothing is representable (#3429, #3546). The two inputs mirror
// the parser's two signals (parseDNATPortList): `ports` is every numeric token
// (out-of-range values included, dropped by coalescePortRanges) and `invalid`
// is the raw non-numeric tokens (`http`, garbage) the parser preserved on
// NATMatch.InvalidDestinationPorts. A constraint is CONSIDERED CONFIGURED when
// either list is non-empty. An all-empty input (no constraint configured) stays
// empty — a legitimate match-any-port wildcard. A configured constraint that
// coalesces to nothing — every numeric out of 1..65535, OR an all-nonnumeric
// list whose only tokens are invalid (#3546) — returns the never-match sentinel
// so the rule matches NOTHING instead of widening to every port. A mix of one
// valid port and invalid tokens (`[ http 8080 ]`) keeps the valid port (8080),
// matching the lenient DNAT builder. The strict commit gate
// (validateNATMatchDestinationPortStrict) rejects both the out-of-range and the
// nonnumeric case at commit; this guard hardens the #1960 tolerant-load /
// peer-sync path, where the bad rule would otherwise reach the dataplane.
//
// Before #3546 this builder consulted only `ports` and ignored `invalid`, so an
// all-nonnumeric source-NAT dest-port (e.g. `http`) parsed to an EMPTY `ports`
// list, coalesced to nothing, and — with no configured-numeric to trip the
// existing fail-closed branch — returned empty = unconstrained match-any-port
// (the AGY/Codex fail-open residual split out of #3446). The DNAT builder
// already failed closed on this case via InvalidDestinationPorts.
//
// NOTE: source NAT has no `match source-port` grammar (the SNAT parser only
// reads source/destination address(-name), destination-port, and application),
// so there is no source-port coalesce path to guard symmetrically.
func sourceNATDestPortRanges(ports []int, invalid []string) []NatPortRangeWire {
	ranges := coalescePortRanges(ports)
	if (len(ports) > 0 || len(invalid) > 0) && len(ranges) == 0 {
		return []NatPortRangeWire{natNeverMatchPortRange}
	}
	return ranges
}

// natAppProtoNumber resolves an application's protocol token to its IANA number
// for the source-NAT match wire (#3429). A resolvable token — including a
// numeric "0" (HOPOPT) — maps to its IANA value via the appid SSOT
// (appid.ProtocolNumber, the same resolver the policy path uses). An EMPTY or
// unresolvable protocol returns natProtoNever (0xFFFF), a never-match sentinel:
// a Junos application ALWAYS constrains protocol, so a term whose protocol
// cannot be resolved must match NOTHING. Returning natProtoAny (256, the
// wildcard) here would widen the app-scoped rule to EVERY protocol — a fail-open
// of the same class #3429 closes (Codex finding on PR #3471). natProtoAny is
// reserved for a genuinely unconstrained term, which the app path never produces
// (the "any" / empty app name short-circuits to no terms before this is called).
func natAppProtoNumber(proto string) uint16 {
	if n, ok := appid.ProtocolNumber(proto); ok {
		return uint16(n)
	}
	return natProtoNever
}

// buildSourceNATAppTerms resolves a source-NAT `match application [ <name>... ]`
// into (protocol, destination-port, source-port, and ICMP type/code) terms for
// the dataplane match (#3429, #3491, #11064). A single user/predefined
// application yields one term; an application-set yields one term per resolved
// member; #3431 a multi-value list yields the UNION of every member's terms
// (match ANY). The empty list (or a sole "any") is unconstrained and yields no
// terms. When EVERY configured reference resolves to nothing, a single
// never-match term is emitted so the rule fails closed (see natProtoNever); an
// unresolvable member in a list that has at least one good member just
// contributes nothing (the strict commit gate rejects the typo — this is the
// lenient/peer-sync path).
func buildSourceNATAppTerms(cfg *config.Config, appNames []string) []NatAppTermWire {
	if cfg == nil {
		return nil
	}
	// Collapse a list that carries only the unconstrained "any" / empty
	// tokens to "no constraint" (nil terms). A real app alongside "any" is
	// kept verbatim — "any" then resolves to nothing per the loop below.
	configured := false
	for _, n := range appNames {
		if n != "" && n != "any" {
			configured = true
			break
		}
	}
	if !configured {
		return nil
	}
	userApps := cfg.Applications.Applications
	var terms []NatAppTermWire
	addApp := func(a *config.Application) {
		if a == nil {
			return
		}
		ports := appPortRangesFromSpec(a.DestinationPort)
		if a.DestinationPort != "" && len(ports) == 0 {
			// #3429: the application carried a destination-port spec but none of
			// it is representable (out of 1..65535) — fail CLOSED so the term
			// matches nothing rather than silently demoting to a protocol-only
			// (any-port) match. An app with NO destination-port keeps Ports empty
			// (a legitimate protocol-only match).
			ports = []NatPortRangeWire{natNeverMatchPortRange}
		}
		// #3491: the application's source-port constraint, dropped before this
		// fix. Same fail-CLOSED guard as the destination-port axis: an app that
		// configured a source-port but coalesces to nothing (all out of
		// 1..65535) gets the never-match sentinel rather than widening to any
		// source port. An app with NO source-port keeps SrcPorts empty (a
		// legitimate source-port-unconstrained match — the common case).
		srcPorts := appPortRangesFromSpec(a.SourcePort)
		if a.SourcePort != "" && len(srcPorts) == 0 {
			srcPorts = []NatPortRangeWire{natNeverMatchPortRange}
		}
		terms = append(terms, NatAppTermWire{
			Protocol: natAppProtoNumber(a.Protocol),
			Ports:    ports,
			SrcPorts: srcPorts,
			ICMPType: a.ICMPType,
			ICMPCode: a.ICMPCode,
		})
	}
	for _, appName := range appNames {
		if appName == "" || appName == "any" {
			continue
		}
		// #11587: lenient compilation may leave a syntactically usable
		// application after dropping one or more authored match constraints.
		// A protocol-only ICMP term would then match every type, so refuse the
		// whole reference with the same never-match sentinel used for an
		// unresolvable application. This also covers nested application sets.
		if drops := config.ApplicationReferenceMatchDrops(appName, &cfg.Applications); len(drops) > 0 {
			slog.Warn("userspace snapshot: source NAT application has dropped match constraints; application term disposition depends on translate/off action (#11587/#12631)",
				"application", appName, "drops", drops)
			terms = append(terms, NatAppTermWire{Protocol: natProtoNever})
			continue
		}
		if app, found := config.ResolveApplication(appName, userApps); found {
			addApp(app)
		} else if _, isSet := config.ResolveApplicationSet(appName, cfg.Applications.ApplicationSets); isSet {
			// #5629: resolve the SET through config.ResolveApplicationSet (the
			// #4102 predefined-set-aware lookup), NOT a bare
			// cfg.Applications.ApplicationSets membership test which only sees
			// USER-defined sets. A strict predefined bundle (junos-ms-rpc,
			// junos-sun-rpc, ...) referenced by a source-NAT rule otherwise
			// matched neither branch, resolved to zero terms, and failed CLOSED
			// to natProtoNever (never-match) — the rule silently never
			// translated. ExpandApplicationSet already falls back to the
			// predefined set table, so a user-defined set stays bit-identical.
			if expanded, err := config.ExpandApplicationSet(appName, &cfg.Applications); err == nil {
				for _, termName := range expanded {
					if a, ok := config.ResolveApplication(termName, userApps); ok {
						addApp(a)
					}
				}
			}
		}
	}
	if len(terms) == 0 {
		// Every configured app reference resolved to nothing -> fail closed.
		terms = []NatAppTermWire{{Protocol: natProtoNever}}
	}
	return terms
}

// natOffAppReferenceBroken detects references omitted by tolerant expansion;
// with a mixed list the valid terms remain, but an off exemption must also
// include the broken reference's over-exemption.
func natOffAppReferenceBroken(cfg *config.Config, names []string) bool {
	for _, name := range names {
		if name == "" || name == "any" {
			continue
		}
		if len(config.ApplicationReferenceMatchDrops(name, &cfg.Applications)) > 0 {
			return true
		}
		if _, ok := config.ResolveApplication(name, cfg.Applications.Applications); ok {
			continue
		}
		if _, ok := config.ResolveApplicationSet(name, cfg.Applications.ApplicationSets); !ok {
			return true
		}
		expanded, err := config.ExpandApplicationSet(name, &cfg.Applications)
		if err != nil || len(expanded) == 0 {
			return true
		}
	}
	return false
}

// deterministicSourceNATFields computes the IPv4 (mode 1) deterministic CGNAT
// block-allocation parameters for a source pool (#4559). It returns the wire
// fields the dataplane's allocate_deterministic_v4 needs:
//   - mode: 1 for an IPv4 host CIDR, 0 otherwise (round-robin fallback)
//   - blockSize: per-subscriber port block size (Junos `block-size`)
//   - blocksPerIP: (portHigh-portLow+1)/blockSize, computed against the SAME
//     defaulted port range the snapshot carries so block boundaries align with
//     the Rust allocator
//   - hostBase: subscriber-CIDR network address as a host-order uint32
//   - hostCount: subscriber count in the host CIDR (1 << (32-prefix_len))
//
// Only an IPv4 host CIDR yields mode 1 HERE. An IPv6 host (Junos mode 2 /
// NAPT64) is a v6→v4 translation the plain source-NAT path never performs, so
// this function returns mode 0 for it; mode 2 is enforced on the NAT64 forward
// path instead (buildNAT64Snapshots.deterministicNAT64V6Fields →
// nat64.rs allocate_deterministic_v6, #4559). A degenerate block-size / port
// range also returns mode 0 (the commit validator already rejects these for a
// committed config; this is defence in depth for the lenient/reload path).
func deterministicSourceNATFields(pool *config.NATPool, portLow, portHigh uint16) (mode uint8, blockSize, blocksPerIP uint16, hostBase, hostCount uint32) {
	if pool == nil || pool.Deterministic == nil {
		return 0, 0, 0, 0, 0
	}
	// #15675: `port no-translation` preserves the source port, so
	// deterministic block allocation (which rewrites the port) cannot
	// apply. Strict compile rejects the combination; this guard keeps
	// the tolerant path from emitting deterministic wire fields for it.
	if pool.PortNoTranslation {
		return 0, 0, 0, 0, 0
	}
	det := pool.Deterministic
	if det.BlockSize <= 0 || det.HostAddress == "" {
		return 0, 0, 0, 0, 0
	}
	_, hostNet, err := net.ParseCIDR(det.HostAddress)
	if err != nil {
		return 0, 0, 0, 0, 0
	}
	ones, bits := hostNet.Mask.Size()
	if bits != 32 {
		// IPv6 subscriber (mode 2, NAT64) — deferred, not yet enforced.
		return 0, 0, 0, 0, 0
	}
	base := hostNet.IP.To4()
	if base == nil {
		return 0, 0, 0, 0, 0
	}
	if portHigh < portLow {
		return 0, 0, 0, 0, 0
	}
	portRange := int(portHigh) - int(portLow) + 1
	if det.BlockSize > portRange {
		return 0, 0, 0, 0, 0
	}
	bpi := portRange / det.BlockSize
	if bpi <= 0 || bpi > 0xFFFF {
		return 0, 0, 0, 0, 0
	}
	hostBits := uint(bits - ones)
	if hostBits >= 32 {
		// A /0 subscriber range (>= 2^32 subscribers) is not a realistic CGNAT
		// deployment and the uint32 shift would overflow — fall back.
		return 0, 0, 0, 0, 0
	}
	hc := uint32(1) << hostBits
	return 1, uint16(det.BlockSize), uint16(bpi), binary.BigEndian.Uint32(base), hc
}

// sourceNATPoolPortRange moved to config.SourceNATPoolPortRange in #6812 F1 —
// the aggregate budget walk (pkg/config) has to read the SAME "is this pool's
// port range usable" verdict this builder does, or it charges budget for pools
// that install nothing. See config.SourceNATPoolUnusableReason.
