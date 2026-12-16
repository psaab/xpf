package config

import (
	"math"
	"net"
)

// NAT64PrefixInstallable reports whether prefix will be installed by the
// userspace NAT64 dataplane (pkg/dataplane/userspace/nat64.go skips empty
// prefixes; userspace-dp/src/nat64/state.rs parse_nat64_rule requires an
// exact `<ipv6>/96` with a dataplane-accepted mask). Shared across pkg/config
// and pkg/nat so advisories, alarms, metrics, and forensic lookups agree on
// which NAT64 rules actually install (#19446).
func NAT64PrefixInstallable(prefix string) bool {
	_, ok := nat64PrefixOwnerKey(prefix)
	return ok
}

// DeterministicPoolRefState captures which NAT domains reference a source pool
// in a compiled configuration (#19446). Precomputed once in O(R) by
// DeterministicPoolReferences so pkg/config advisories/alarms, pkg/nat
// forensic lookups, pkg/natpoolalarm, and pkg/api metrics share one canonical
// classification without quadratic rescans.
type DeterministicPoolRefState struct {
	SNAT              bool   // referenced by an active, non-excluded source-NAT pool rule
	NAT64Any          bool   // referenced by at least one `security nat nat64` rule-set
	NAT64Installable  bool   // referenced by at least one installable `<ipv6>/96` NAT64 rule-set
	FirstNAT64RuleSet string // name of the first NAT64 rule-set referencing this pool (config order)
}

// DeterministicPoolReferences scans cfg.Security.NAT.Source and
// cfg.Security.NAT.NAT64 once and returns per-pool reference states (#19446).
//
// Source-NAT rules that install no pool translation — `then source-nat off`,
// `then source-nat interface`, `#9874` fail-closed empty matches
// (`LenientMatchDropped`), or `#9877` excluded rules
// (`SourceNATRuleExcludedReason != ""`) — are skipped so they never mark SNAT.
// Every NAT64 rule-set is scanned so an earlier malformed rule-set cannot mask
// a later installable `/96` rule-set referencing the same pool.
func DeterministicPoolReferences(cfg *Config) map[string]DeterministicPoolRefState {
	refs := make(map[string]DeterministicPoolRefState)
	if cfg == nil {
		return refs
	}
	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		for _, rule := range rs.Rules {
			if rule == nil || rule.Then.PoolName == "" {
				continue
			}
			if rule.Then.Off || rule.Then.Interface || rule.LenientMatchDropped || SourceNATRuleExcludedReason(rule) != "" {
				continue
			}
			st := refs[rule.Then.PoolName]
			st.SNAT = true
			refs[rule.Then.PoolName] = st
		}
	}
	for _, rs := range cfg.Security.NAT.NAT64 {
		if rs == nil || rs.SourcePool == "" {
			continue
		}
		st := refs[rs.SourcePool]
		if !st.NAT64Any {
			st.FirstNAT64RuleSet = rs.Name
		}
		st.NAT64Any = true
		if NAT64PrefixInstallable(rs.Prefix) {
			st.NAT64Installable = true
		}
		refs[rs.SourcePool] = st
	}
	return refs
}

// DeterministicPoolEnforcedWithRef reports whether pool's `port deterministic`
// configuration is actively enforceable by the userspace dataplane given its
// precomputed reference state ref (#4559, #15275, #15675, #19446).
//
// It mirrors the exact dataplane enforcement guards across
// pkg/dataplane/userspace (nat_source.go, nat64.go), userspace-dp
// (nat64/state.rs build_deterministic_v6), and pkg/nat (deterministic.go):
//   - pool must be usable (`SourceNATPoolUnusableReason == ""`), carry a
//     positive deterministic block-size and host CIDR, and NOT combine
//     `port no-translation` (`#15675`).
//   - port range (`SourceNATPoolPortRange`) must be valid with
//     `BlockSize <= portRange` and `1 <= blocksPerIP <= 0xFFFF`.
//   - Mode 1 (IPv4 host CIDR, `bits == 32 && ip.To4() != nil && ones > 0`):
//     disqualified whenever an installable NAT64 rule uses the pool OR the
//     pool is referenced only by NAT64 (`ref.NAT64Any && !ref.SNAT`); must
//     yield at least one deterministic IPv4 pool address.
//   - Mode 2 (genuine IPv6 host CIDR, `bits == 128 && ip.To4() == nil &&
//     (ones == 32 || ones == 64)`): requires `ref.NAT64Installable &&
//     !ref.SNAT`, all pool members must be bare//32 IPv4 hosts
//     (`NAT64PoolHostAddresses`), and `len(addrs)*blocksPerIP <= math.MaxUint32`
//     (`#9498`).
func DeterministicPoolEnforcedWithRef(pool *NATPool, ref DeterministicPoolRefState) bool {
	if pool == nil || pool.Deterministic == nil || pool.PortNoTranslation {
		return false
	}
	if SourceNATPoolUnusableReason(pool) != "" {
		return false
	}
	det := pool.Deterministic
	if det.BlockSize <= 0 || det.HostAddress == "" {
		return false
	}
	ip, hostNet, err := net.ParseCIDR(det.HostAddress)
	if err != nil {
		return false
	}
	portLow, portHigh, ok := SourceNATPoolPortRange(pool)
	if !ok {
		return false
	}
	portRange := int(portHigh) - int(portLow) + 1
	if det.BlockSize > portRange {
		return false
	}
	bpi := portRange / det.BlockSize
	if bpi <= 0 || bpi > 0xFFFF {
		return false
	}
	ones, bits := hostNet.Mask.Size()
	switch {
	case bits == 32 && ip.To4() != nil:
		if ones == 0 {
			return false
		}
		if ref.NAT64Installable || (ref.NAT64Any && !ref.SNAT) {
			return false
		}
		// #20286: subtract excluded IPv4 hosts so a dual-stack pool whose IPv4
		// members are all excluded is not reported as deterministic-enforced.
		return SourceNATPoolDeterministicV4AddressCount(pool, false) > sourceNATPoolExcludedV4Hosts(pool)
	case bits == 128 && ip.To4() == nil && (ones == 32 || ones == 64):
		if !ref.NAT64Installable || ref.SNAT {
			return false
		}
		addrs, ok := NAT64PoolHostAddresses(pool)
		if !ok || len(addrs) == 0 {
			return false
		}
		return uint64(len(addrs))*uint64(bpi) <= math.MaxUint32
	default:
		return false
	}
}

// DeterministicPoolEnforced reports whether poolName's `port deterministic`
// configuration is actively enforceable by the userspace dataplane under cfg
// (#4559, #15275, #15675, #19446). Callers iterating over many pools should
// precompute DeterministicPoolReferences(cfg) once and call
// DeterministicPoolEnforcedWithRef to stay O(P + R).
func DeterministicPoolEnforced(cfg *Config, poolName string, pool *NATPool) bool {
	if pool == nil || pool.Deterministic == nil {
		return false
	}
	refs := DeterministicPoolReferences(cfg)
	return DeterministicPoolEnforcedWithRef(pool, refs[poolName])
}
