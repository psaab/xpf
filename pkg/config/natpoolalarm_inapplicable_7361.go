package config

import (
	"fmt"
	"sort"
)

// natPoolAlarmInapplicableWarnings reports every source-NAT pool whose
// configured `pool-utilization-alarm` measures only a PARTIAL signal:
// address-only pools (#7361 as narrowed by #9896) and deterministic pools
// (#9902 F-026 as narrowed by the #9896 fold 2).
//
// DETERMINISTIC NARROWING. Deterministic arms enforce the same tracked-flow
// cap as PAT pools, so the TRACKED-FLOW leg fires for this class on a helper
// reporting max_tracked_flows (nothing at all on an older helper). What stays
// true: the ports leg is excluded — aggregate utilization cannot predict
// per-block exhaustion — so a subscriber hitting its own block budget is
// silent to this alarm, and per-block fullness is watched only by the
// exhaustion-event half of the monitor.
//
// THE DEFECT. `used_ports` is a popcount over the allocator's occupancy
// bitmaps. `reserve_address_only` never touches occupancy — it records
// ownership in `live.address_only_owners`. So for a `port no-translation` pool
// the PORTS leg of the utilization percentage is permanently 0.
//
// #9896 NARROWING. Address-only tokens LIVE in `live_by_flow` and admission
// refuses at the same tracked-flow cap as port-bearing pools, so the
// TRACKED-FLOW leg fires for this class on a helper reporting
// max_tracked_flows (nothing at all on an older helper). What stays true:
// the ports leg is dead, and an address-only pool ALSO exhausts on
// reverse-identity collision, which no utilization percentage expresses —
// so the alarm is a partial early warning here, not the full signal
// port-bearing pools get.
//
// WHY AN ADVISORY AND NOT A REDEFINED DENOMINATOR. #7361 proposes capacity =
// AddressCount, used = distinct addresses currently allocated. That models an
// exhaustion mode this pool class does not have: addresses are handed out
// round-robin and freely REUSED across flows with different destination tuples,
// so an address-only pool exhausts on reverse-identity collision, not on running
// out of addresses. A one-address pool would report 100% utilization after its
// first flow and stay there while serving thousands more — an alarm that fires
// on the first packet and never clears. That is worse than the current silence,
// because it trains operators to ignore the alarm that DOES work on
// port-bearing pools.
//
// If a genuine early warning is wanted for the COLLISION mode, the signal is
// the denial rate (the AllocatorExhausted / collision path), not a utilization
// ratio. That is a different mechanism with its own threshold semantics and
// deserves its own specification.
//
// WARN, NEVER REJECT. The combination is not invalid — `port no-translation`
// and a global `pool-utilization-alarm` are each legitimate, and the alarm
// applies correctly to every OTHER pool. Rejecting would refuse a config that
// works, for a diagnostic (#4316 accept-with-advisory, and the tolerant
// load/peer-sync path must keep booting per #1960).
func natPoolAlarmInapplicableWarnings(cfg *Config) []string {
	if cfg == nil || cfg.Security.NAT.PoolUtilizationAlarm == nil {
		return nil
	}
	if cfg.Security.NAT.PoolUtilizationAlarm.RaiseThreshold <= 0 {
		return nil // no threshold configured — nothing claims to fire
	}
	// Only a pool a rule actually REFERENCES is monitored, sharing the
	// monitor's own eligibility walk (source-NAT rules AND NAT64 rule-sets,
	// #19465). Warning about an unreferenced pool would report an alarm that
	// was never going to be evaluated for a different reason, which is a less
	// useful sentence.
	referenced := NATPoolAlarmReferencedPools(cfg)
	detRefs := DeterministicPoolReferences(cfg)
	var out []string
	for _, name := range sortedReferencedPoolRefs(referenced) {
		ref := referenced[name]
		p, ok := cfg.Security.NAT.SourcePools[name]
		if !ok || p == nil {
			continue
		}
		// #9902 F-026 / #19446: emit the deterministic advisory ONLY when the
		// pool's deterministic configuration is actually enforced by the
		// userspace dataplane (DeterministicPoolEnforcedWithRef). An
		// unenforceable deterministic pool — such as an IPv4-host deterministic
		// pool referenced only by NAT64 (round-robin PAT) or a leniently-loaded
		// `port no-translation` + `port deterministic` pool (address-only per
		// #15675) — must not contradict the #4559 advisory by claiming per-block
		// deterministic enforcement.
		if DeterministicPoolEnforcedWithRef(p, detRefs[name]) {
			out = append(out, fmt.Sprintf(
				"security nat source pool %q is deterministic (per-subscriber "+
					"blocks), so the configured `pool-utilization-alarm "+
					"raise-threshold %d` evaluates only the tracked-flow leg "+
					"for it — nothing at all on a helper predating the flow-cap "+
					"counters: aggregate port utilization cannot predict per-block "+
					"exhaustion, and a subscriber hitting its own block budget "+
					"is silent to this alarm. The alarm still applies fully to "+
					"port-bearing PAT pools",
				name, cfg.Security.NAT.PoolUtilizationAlarm.RaiseThreshold))
			continue
		}
		// #19465: NAT64 has no address-only (`port no-translation`) dataplane
		// mode — `NAT64RuleSnapshot` carries no `pool_no_translation` wire
		// field and `nat64_effective_port_range` expands 0/0 to full PAT
		// 1024..=65535, allocating real ports and incrementing `used_ports`.
		// Emit the address-only advisory ONLY when a `security nat source`
		// rule references the pool (`ref.SNAT`).
		if !p.PortNoTranslation || !ref.SNAT {
			continue
		}
		out = append(out, fmt.Sprintf(
			"security nat source pool %q has `port no-translation`, so the configured "+
				"`pool-utilization-alarm raise-threshold %d` evaluates only the "+
				"tracked-flow leg for it — nothing at all on a helper predating the "+
				"flow-cap counters: the pool allocates no ports, so port utilization "+
				"is permanently 0%%, and reverse-identity collision — the other way "+
				"this pool class exhausts — has no utilization percentage. The alarm "+
				"still applies fully to port-bearing pools",
			name, cfg.Security.NAT.PoolUtilizationAlarm.RaiseThreshold))
	}
	return out
}

// NATPoolAlarmPoolRef records which NAT domains reference a source pool
// (#19465). Distinguishing SNAT vs NAT64 references keeps `PortNoTranslation`
// accurate: SNAT runs address-only mode when `PortNoTranslation` is set, while
// NAT64 always allocates translated ports in its per-prefix `PortAllocator`.
type NATPoolAlarmPoolRef struct {
	SNAT  bool
	NAT64 bool
}

// NATPoolAlarmReferencedPools returns every source-NAT pool name referenced by
// a configured `security nat source` rule or `security nat nat64` rule-set,
// tagged with the referencing NAT domains.
//
// Single-sourced (#19465): both `Monitor.evaluate` (`pkg/natpoolalarm`, for
// the utilization and exhaustion legs) and `natPoolAlarmInapplicableWarnings`
// above share this walk so runtime evaluation and commit-time advisories
// cannot drift apart. Every valid NAT64 source pool is NAT64-only (#5144
// forbids sharing an external IPv4 pool between `security nat source` and
// `security nat nat64`), so omitting `cfg.Security.NAT.NAT64` previously left
// every NAT64 pool blind to both the monitor and the commit-time advisory.
func NATPoolAlarmReferencedPools(cfg *Config) map[string]NATPoolAlarmPoolRef {
	referenced := map[string]NATPoolAlarmPoolRef{}
	if cfg == nil {
		return referenced
	}
	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		for _, rule := range rs.Rules {
			if rule == nil || rule.Then.PoolName == "" {
				continue
			}
			ref := referenced[rule.Then.PoolName]
			ref.SNAT = true
			referenced[rule.Then.PoolName] = ref
		}
	}
	for _, rs := range cfg.Security.NAT.NAT64 {
		if rs == nil || rs.SourcePool == "" {
			continue
		}
		ref := referenced[rs.SourcePool]
		ref.NAT64 = true
		referenced[rs.SourcePool] = ref
	}
	return referenced
}

// sortedReferencedPoolRefs returns m's keys in sorted order, so the advisory is
// deterministic across runs — map iteration is randomized, and a warning list
// that reorders makes a golden or a diff useless.
func sortedReferencedPoolRefs(m map[string]NATPoolAlarmPoolRef) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
