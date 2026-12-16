package userspace

import (
	"log/slog"
	"net"

	"github.com/psaab/xpf/pkg/config"
)

// nat64PortLow / nat64PortHigh are the DEFAULT NAT64 translated-port range
// (the Rust dataplane's per-prefix PortAllocator default in
// userspace-dp/src/nat64.rs NAT64_PORT_LOW / NAT64_PORT_HIGH). A source pool
// referenced by a NAT64 rule-set may narrow it with its own `port range`
// (#15283): buildNAT64Snapshots stamps that range onto the snapshot and
// deterministicNAT64V6Fields computes mode-2 block boundaries against it,
// so blocks and the allocator's port window agree. A pool with no explicit
// range falls back to this default, byte-identical to pre-#15283.
const (
	nat64PortLow  = 1024
	nat64PortHigh = 65535
)

// nat64PoolPortRange returns the translated-port range a NAT64-referenced
// source pool honours: its configured `port range` via the shared SSOT
// (config.SourceNATPoolPortRange), or the fixed NAT64 default when the pool
// carries none. An invalid configured range cannot reach here on a usable
// pool (the builder marks it unusable first); the default keeps this helper
// total on any direct call.
func nat64PoolPortRange(pool *config.NATPool) (uint16, uint16) {
	if lo, hi, ok := config.SourceNATPoolPortRange(pool); ok {
		return lo, hi
	}
	return nat64PortLow, nat64PortHigh
}

// deterministicNAT64V6Fields computes the mode-2 (IPv6-subscriber / NAPT64)
// deterministic block-allocation wire fields for a source pool referenced by a
// NAT64 rule-set (#4559). It returns ok=false (leaving the pool on the
// round-robin path + the commit-time advisory) unless the pool carries `port
// deterministic block-size <n>` with an IPv6 host CIDR of a SUPPORTED prefix
// length (/32 or /64 — the only lengths that map to a 32-bit subscriber word,
// matching the retired-eBPF nat_pool_alloc_deterministic_v6 split) and the
// block math is non-degenerate. host_count is NOT returned: the Rust side
// derives it from the parsed pool size (pool-bounded), avoiding a Go/Rust
// pool-count skew.
func deterministicNAT64V6Fields(pool *config.NATPool) (blockSize, blocksPerIP uint16, prefixLen uint8, baseStr string, ok bool) {
	if pool == nil || pool.Deterministic == nil {
		return 0, 0, 0, "", false
	}
	// #15675: no-translation + deterministic is rejected at strict
	// compile; never emit mode-2 fields for it on the tolerant path.
	if pool.PortNoTranslation {
		return 0, 0, 0, "", false
	}
	det := pool.Deterministic
	if det.BlockSize <= 0 || det.HostAddress == "" {
		return 0, 0, 0, "", false
	}
	ip, hostNet, err := net.ParseCIDR(det.HostAddress)
	if err != nil {
		return 0, 0, 0, "", false
	}
	// Must be an IPv6 host CIDR (a v4 host is mode 1, handled on the source-NAT
	// snapshot). net.ParseCIDR on an IPv4-mapped literal yields a 4-byte IP;
	// require a genuine 16-byte IPv6 address with no v4 projection.
	if ip.To4() != nil || ip.To16() == nil {
		return 0, 0, 0, "", false
	}
	ones, bits := hostNet.Mask.Size()
	if bits != 128 || (ones != 32 && ones != 64) {
		return 0, 0, 0, "", false
	}
	portLow, portHigh := nat64PoolPortRange(pool)
	portRange := int(portHigh) - int(portLow) + 1
	if det.BlockSize > portRange {
		return 0, 0, 0, "", false
	}
	bpi := portRange / det.BlockSize
	if bpi <= 0 || bpi > 0xFFFF {
		return 0, 0, 0, "", false
	}
	// Emit the canonical network base (masked), so the dataplane's word
	// extraction and reverse reconstruct against the same base the operator
	// configured.
	return uint16(det.BlockSize), uint16(bpi), uint8(ones), hostNet.IP.String(), true
}

func buildNAT64Snapshots(cfg *config.Config) []NAT64RuleSnapshot {
	return buildNAT64SnapshotsWithFeeds(cfg, nil)
}

// buildNAT64SnapshotsWithFeeds is buildNAT64Snapshots with the dynamic-address
// feed overlay threaded in (#15678), so a `match source-address-name`
// reference backed by a live feed resolves exactly as the SNAT builder does.
func buildNAT64SnapshotsWithFeeds(cfg *config.Config, feedOverlay map[string][]string) []NAT64RuleSnapshot {
	if cfg == nil || len(cfg.Security.NAT.NAT64) == 0 {
		return nil
	}
	// `security nat natv6v4 no-v6-frag-header` is a global option, but the
	// dataplane consumes NAT64 state per rule-set. Replicate the flag onto
	// every emitted rule so the IPv6->IPv4 translator can honor the explicit
	// DF-clear override. Without it, RFC 7915 5.1 selects DF from the translated
	// IPv4 total length (clear through 1260 bytes, set above).
	noV6FragHeader := cfg.Security.NAT.NATv6v4 != nil && cfg.Security.NAT.NATv6v4.NoV6FragHeader
	out := make([]NAT64RuleSnapshot, 0, len(cfg.Security.NAT.NAT64))
	for _, rs := range cfg.Security.NAT.NAT64 {
		if rs == nil || rs.Prefix == "" {
			continue
		}
		// #2214: initialize non-nil so a rule with no resolvable source pool
		// marshals `pool_addresses` as `[]`, never JSON `null`. The field has
		// no `,omitempty` (an empty pool is still a meaningful "no source-pool
		// resolved" state the dataplane must see), and the Rust `Vec<String>`
		// rejects an explicit null — which aborts the whole snapshot decode and
		// kills ALL transit (#1961 no-transit signature).
		poolAddresses := []string{}
		// #4559: mode-2 deterministic NAPT64 params, resolved from the referenced
		// source pool. Zero unless the pool has an enforced IPv6-host `port
		// deterministic` stanza (see deterministicNAT64V6Fields); the round-robin
		// path is then byte-identical to pre-#4559.
		var detBlockSize, detBlocksPerIP uint16
		var detHostPrefixLen uint8
		var detHostBaseV6 string
		// #14962: propagate the pool's definition verdict. The SNAT builder
		// has stamped PoolUnusable from config.SourceNATPoolUnusableReason
		// since #6812; this builder never consulted it, so an unusable pool
		// shipped its raw members unmarked. Rust then either skipped the
		// whole rule on an unparseable member ('rules continue) — prefix
		// traffic fell through to NoPrefixMatch and was ROUTED as ordinary
		// IPv6 — or minted from a pool already declared unusable. A rule
		// with NO source-pool configured (SourcePool=="") is the legitimate
		// empty-pool state and stays unmarked, exactly as before.
		var poolUnusable bool
		var poolUnusableReason string
		// #15283: the pool's translated-port range; 0/0 (omitted) when the
		// rule has no usable referenced pool, in which case Rust keeps its
		// fixed default and the prefix installs empty anyway.
		var portLow, portHigh uint16
		if rs.SourcePool != "" {
			pool, ok := cfg.Security.NAT.SourcePools[rs.SourcePool]
			if !ok || pool == nil {
				poolUnusable = true
				poolUnusableReason = "missing_pool"
			} else {
				poolAddresses = config.SourceNATPoolMembers(pool)
				if poolAddresses == nil {
					poolAddresses = []string{}
				}
				if reason := config.SourceNATPoolUnusableReason(pool); reason != "" {
					poolUnusable = true
					poolUnusableReason = reason
					// #19740 / #20286: preserve NAT64-specific exclude reasons
					// when exclusions caused the unusable verdict on a non-empty pool.
					if len(poolAddresses) > 0 && len(pool.ExcludeAddresses) > 0 &&
						(reason == "empty_pool" || reason == "invalid_pool") {
						if filtered, exErr := config.FilterSourceNATPoolExcludedV4Hosts(poolAddresses, pool.ExcludeAddresses); exErr != nil {
							poolAddresses = []string{}
							poolUnusableReason = "invalid_pool_exclude"
						} else if len(filtered) == 0 {
							poolAddresses = []string{}
							poolUnusableReason = "all_addresses_excluded"
						}
					}
				} else if pool.BlockAllocation != nil {
					// #19741: lenient-load defense in depth — NAT64 does not
					// enforce dynamic PBA subscriber block limits; fail closed
					// instead of silently ignoring configured block caps.
					poolAddresses = []string{}
					poolUnusable = true
					poolUnusableReason = "nat64_pba_unsupported"
				} else if pool.RoutingInstance != "" {
					// #20069: lenient-load defense in depth — NAT64 does not
					// honor source-pool routing-instance egress VRF override;
					// fail closed instead of routing via the wrong VRF.
					poolAddresses = []string{}
					poolUnusable = true
					poolUnusableReason = "nat64_routing_instance_unsupported"
				} else if pool.PortOverloadingFactor > 0 {
					// #20069: lenient-load defense in depth — NAT64 does not
					// honor source-pool port-overloading-factor; fail closed
					// instead of silently allocating without the factor.
					poolAddresses = []string{}
					poolUnusable = true
					poolUnusableReason = "nat64_port_overloading_unsupported"
				} else if len(pool.ExcludeAddresses) > 0 {
					// #19740: apply source-pool address exclusions before
					// publishing NAT64 pool members so NAT64 never mints
					// operator-excluded IPv4 hosts and fails closed if all
					// members are excluded or an exclusion spec is malformed.
					filtered, exErr := config.FilterSourceNATPoolExcludedV4Hosts(poolAddresses, pool.ExcludeAddresses)
					if exErr != nil {
						poolAddresses = []string{}
						poolUnusable = true
						poolUnusableReason = "invalid_pool_exclude"
					} else if len(filtered) == 0 {
						poolAddresses = []string{}
						poolUnusable = true
						poolUnusableReason = "all_addresses_excluded"
					} else {
						poolAddresses = filtered
						portLow, portHigh = nat64PoolPortRange(pool)
						if bs, bpi, pl, base, okDet := deterministicNAT64V6Fields(pool); okDet {
							detBlockSize, detBlocksPerIP, detHostPrefixLen, detHostBaseV6 = bs, bpi, pl, base
						}
					}
				} else {
					portLow, portHigh = nat64PoolPortRange(pool)
					if bs, bpi, pl, base, okDet := deterministicNAT64V6Fields(pool); okDet {
						detBlockSize, detBlocksPerIP, detHostPrefixLen, detHostBaseV6 = bs, bpi, pl, base
					}
				}
			}
		}
		// #15930: preserve authored source constrainedness end-to-end.
		// Junos list semantics: a v6-covering wildcard token (`any`,
		// `any6`, `any-ipv6`, or `::/0` itself) ANYWHERE in the authored
		// selector — literals or resolved names — makes the whole side
		// match-any: the union already covers every source, so the
		// wildcard wins and the side lowers to the canonical `::/0`.
		// Stripping it beside narrower entries would narrow the
		// authored scope, the exact inversion this fix removes. The
		// match-any shortcut applies only when NO name poisoned: an
		// authored-but-unusable name must stay fail-closed (never-match)
		// rather than be silently dropped beside a wildcard it was
		// unioned with — poison wins over wildcard. Poisoning includes
		// a dns-name whose resolution yielded zero answers (empty
		// UsableValues poisons the closure), so `any` beside such a
		// name stays never-match. The only empty-without-poison shape
		// is a present-empty fail-mode-drop feed, which keeps the
		// never-match sentinel via appendNATAddressNamesPoisoned.
		authoredConstrained := len(rs.SourceAddresses) > 0 || len(rs.SourceAddressNames) > 0
		wildcardAuthored := false
		sourceAddrs := make([]string, 0, len(rs.SourceAddresses))
		for _, a := range rs.SourceAddresses {
			if a == "::/0" {
				wildcardAuthored = true
				continue
			}
			if _, v6, isWildcard := config.PolicyAddressWildcardFamilies(a); isWildcard {
				if v6 {
					wildcardAuthored = true
				} else {
					// An IPv4-only wildcard can never match an IPv6
					// NAT64 source; keep it as a never-match entry rather
					// than silently widening to any IPv6 source. It does
					// not make the side match-any.
					sourceAddrs = append(sourceAddrs, a)
				}
				continue
			}
			sourceAddrs = append(sourceAddrs, a)
		}
		// #15930 (round-2 fold): a wildcard keyword in the NAME slot is
		// classified BEFORE any book lookup, exactly as the strict gate
		// exempts it (compiler_validate_strict_nat.go) and as every
		// policy resolver asks IsPolicyAddressWildcardKeyword first
		// (#9523). `source-address-name any` therefore means the same
		// wildcard ::/0, never an undefined-book sentinel; an IPv4-only
		// keyword name stays a never-match entry. A book object named
		// `any` cannot capture the keyword.
		realNames := make([]string, 0, len(rs.SourceAddressNames))
		for _, n := range rs.SourceAddressNames {
			if _, v6, isWildcard := config.PolicyAddressWildcardFamilies(n); isWildcard {
				if v6 {
					wildcardAuthored = true
				} else {
					sourceAddrs = append(sourceAddrs, n)
				}
				continue
			}
			realNames = append(realNames, n)
		}
		if resolved, poisoned, unavailableDNS := appendNATTranslateAddressNames20133(cfg, feedOverlay, sourceAddrs, realNames); poisoned != "" {
			slog.Warn("userspace snapshot: NAT64 rule-set has poisoned source address-name closure; shipping fail-closed",
				"rule-set", rs.Name, "address_name", poisoned)
			sourceAddrs = []string{natUnresolvedAddressNamePrefix + poisoned}
			wildcardAuthored = false
		} else if wildcardAuthored && len(unavailableDNS) > 0 {
			// #16873: wildcard ("any") paired with an unavailable/unresolved DNS
			// name must still fail closed to never-match rather than silently
			// widening to unconstrained ::/0 (poison wins over wildcard).
			slog.Warn("userspace snapshot: NAT64 rule-set has wildcard paired with unavailable DNS source address-name; shipping fail-closed (#16873)",
				"rule-set", rs.Name, "address_names", unavailableDNS)
			sourceAddrs = []string{natUnresolvedAddressNamePrefix + unavailableDNS[0]}
			wildcardAuthored = false
		} else {
			if len(unavailableDNS) > 0 {
				slog.Warn("userspace snapshot: NAT64 rule-set has unavailable DNS source address-name; keeping static subset and match-none sentinel (#20133)",
					"rule-set", rs.Name, "address_names", unavailableDNS)
			}
			sourceAddrs = resolved
			for _, a := range sourceAddrs {
				if a == "::/0" {
					wildcardAuthored = true
					break
				}
			}
		}
		if wildcardAuthored {
			// Explicit match-any wins over every narrower authored
			// entry. Ship the canonical `::/0` so the wire token parses
			// in every helper vintage; emitting `any` verbatim made
			// Rust keep source_constrained=true over zero parseable
			// prefixes and match NOTHING — the authored scope inverted.
			sourceAddrs = []string{"::/0"}
		}
		if authoredConstrained && len(sourceAddrs) == 0 && !wildcardAuthored {
			// Defence in depth: an authored constraint must never reach
			// the wire as an empty (unconstrained) list.
			sourceAddrs = []string{natUnresolvedAddressNamePrefix + "nat64-source"}
		}
		// #15932/#16049/#17139: one snapshot per authored rule-set carries
		// the whole zone / routing-instance unions via the single
		// config normaliser (deduped union, RI members already lowered
		// to wire space: a raw authored literal `default` or the lowered
		// ""+flag explicit master becomes the wire token; named
		// instances pass through).
		fromZones := config.NAT64EffectiveZones(rs)
		fromRIs := config.NAT64EffectiveRoutingInstances(cfg, rs)
		singularWire := config.NATRoutingInstanceScopeWire(cfg, rs.FromRoutingInstance, rs.FromRoutingInstanceDefault)
		out = append(out, NAT64RuleSnapshot{
			Name:                       rs.Name,
			PoolName:                   rs.SourcePool,
			Prefix:                     config.NormaliseNAT64PrefixForSnapshot(rs.Prefix),
			PoolAddresses:              poolAddresses,
			FromZone:                   rs.FromZone,
			FromZones:                  fromZones,
			FromRoutingInstance:        singularWire,
			FromRoutingInstances:       fromRIs,
			SourceAddresses:            sourceAddrs,
			SourceConstrained:          authoredConstrained && !wildcardAuthored,
			NoV6FragHeader:             noV6FragHeader,
			DeterministicBlockSize:     detBlockSize,
			DeterministicBlocksPerIP:   detBlocksPerIP,
			DeterministicHostPrefixLen: detHostPrefixLen,
			DeterministicHostBaseV6:    detHostBaseV6,
			PortLow:                    portLow,
			PortHigh:                   portHigh,
			PoolUnusable:               poolUnusable,
			PoolUnusableReason:         poolUnusableReason,
		})
	}
	return out
}
