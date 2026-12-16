package dataplane

import (
	"fmt"

	"github.com/cilium/ebpf"
)

type filterConfigNotApplicableErr struct{}

func (filterConfigNotApplicableErr) Error() string {
	return "filter_configs map not applicable on userspace runtime"
}

// FilterConfigNotApplicable allows operator packages outside the legacy
// pkg/dataplane import allowlist (#1451) to recognize this sentinel via
// errors.As without adding a new pkg/dataplane import (#20134).
func (filterConfigNotApplicableErr) FilterConfigNotApplicable() bool { return true }

// ErrFilterConfigNotApplicable is returned by ReadFilterConfig when the loaded
// userspace shim runtime deliberately omits the retired legacy `filter_configs`
// eBPF map because per-term filter hit counts are served authoritatively by
// userspace-dp (#20134, mirroring ErrInterfaceCountersNotApplicable #19503).
var ErrFilterConfigNotApplicable error = filterConfigNotApplicableErr{}

// Firewall-filter map accessors.
// Same-package split of maps.go (#1686): interface->filter binding, filter
// configs/rules, policers, and the filter hit counters. ReadFilterCounters and
// ClearFilterCounters live together here (a map's read+clear stay in one file,
// #1686 rule).

// SetIfaceFilter assigns a filter ID to an interface + family combination.
func (m *Manager) SetIfaceFilter(key IfaceFilterKey, filterID uint32) error {
	zm, present, st := m.lookupMapLocked("iface_filter_map")
	if st == registryFresh {
		return fmt.Errorf("%w: iface_filter_map", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("iface_filter_map not found")
	}
	return zm.Update(key, filterID, ebpf.UpdateAny)
}

// ClearIfaceFilterMap removes all entries from the iface_filter_map.
func (m *Manager) ClearIfaceFilterMap() error {
	zm, present, st := m.lookupMapLocked("iface_filter_map")
	if st == registryFresh {
		return fmt.Errorf("%w: iface_filter_map", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("iface_filter_map not found")
	}
	var key IfaceFilterKey
	var val []byte
	iter := zm.Iterate()
	var keys []IfaceFilterKey
	for iter.Next(&key, &val) {
		keys = append(keys, key)
	}
	for _, k := range keys {
		zm.Delete(k)
	}
	return nil
}

// SetFilterConfig writes a filter config entry.
func (m *Manager) SetFilterConfig(filterID uint32, cfg FilterConfig) error {
	zm, present, st := m.lookupMapLocked("filter_configs")
	if st == registryFresh {
		return fmt.Errorf("%w: filter_configs", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("filter_configs not found")
	}
	return zm.Update(filterID, cfg, ebpf.UpdateAny)
}

// ReadFilterConfig reads a filter config entry.
func (m *Manager) ReadFilterConfig(filterID uint32) (FilterConfig, error) {
	zm, present, st := m.lookupMapLocked("filter_configs")
	if st == registryFresh {
		return FilterConfig{}, fmt.Errorf("%w: filter_configs", ErrDataplaneNotArmed)
	}
	if !present {
		if m.UsingUserspaceXDPShimEntryProgram() {
			return FilterConfig{}, fmt.Errorf("%w: filter_configs", ErrFilterConfigNotApplicable)
		}
		return FilterConfig{}, fmt.Errorf("filter_configs not found")
	}
	var cfg FilterConfig
	if err := zm.Lookup(filterID, &cfg); err != nil {
		return FilterConfig{}, err
	}
	return cfg, nil
}

// SetFilterRule writes a filter rule entry.
func (m *Manager) SetFilterRule(index uint32, rule FilterRule) error {
	zm, present, st := m.lookupMapLocked("filter_rules")
	if st == registryFresh {
		return fmt.Errorf("%w: filter_rules", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("filter_rules not found")
	}
	return zm.Update(index, rule, ebpf.UpdateAny)
}

// SetPolicerConfig writes a policer configuration entry.
func (m *Manager) SetPolicerConfig(id uint32, cfg PolicerConfig) error {
	zm, present, st := m.lookupMapLocked("policer_configs")
	if st == registryFresh {
		return fmt.Errorf("%w: policer_configs", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("policer_configs map not found")
	}
	return zm.Update(id, cfg, ebpf.UpdateAny)
}

// ClearPolicerConfigs zeroes all policer_configs entries.
func (m *Manager) ClearPolicerConfigs() error {
	zm, present, st := m.lookupMapLocked("policer_configs")
	if st == registryFresh {
		return fmt.Errorf("%w: policer_configs", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("policer_configs map not found")
	}
	// #6959: PROPAGATE. MaxPolicers is policer_configs' max_entries.
	return clearArrayEntriesIn(zm, "policer_configs", MaxPolicers, PolicerConfig{})
}

// ClearFilterConfigs clears all filter config and rule entries.
func (m *Manager) ClearFilterConfigs() error {
	zm, present, st := m.lookupMapLocked("filter_configs")
	if st == registryFresh {
		return fmt.Errorf("%w: filter_configs", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("filter_configs not found")
	}
	// #6959: PROPAGATE. MaxFilterConfigs is filter_configs' max_entries.
	var empty FilterConfig
	return clearArrayEntriesIn(zm, "filter_configs", MaxFilterConfigs, empty)
}

// ReadFilterCounters reads the per-CPU firewall filter counter values and sums them.
func (m *Manager) ReadFilterCounters(ruleIdx uint32) (CounterValue, error) {
	zm, present, st := m.lookupMapLocked("filter_counters")
	if st == registryFresh {
		return CounterValue{}, fmt.Errorf("%w: filter_counters", ErrDataplaneNotArmed)
	}
	if !present {
		return CounterValue{}, fmt.Errorf("filter_counters map not found")
	}
	var perCPU []CounterValue
	if err := zm.Lookup(ruleIdx, &perCPU); err != nil {
		return CounterValue{}, err
	}
	var total CounterValue
	for _, v := range perCPU {
		total.Packets += v.Packets
		total.Bytes += v.Bytes
	}
	return total, nil
}

// ClearFilterCounters zeroes all filter counter entries.
func (m *Manager) ClearFilterCounters() error {
	zm, present, st := m.lookupMapLocked("filter_counters")
	if st == registryFresh {
		return fmt.Errorf("%w: filter_counters", ErrDataplaneNotArmed)
	}
	if !present {
		return fmt.Errorf("filter_counters map not found")
	}
	return clearFilterCountersIn(zm)
}

// clearFilterCountersRaw is the UNGATED ClearAllCounters composition leg
// (#2114 A3 nested-call rule — see clearInterfaceCountersRaw).
func (m *Manager) clearFilterCountersRaw() error {
	zm, present, _ := m.lookupMapLocked("filter_counters")
	if !present {
		return fmt.Errorf("filter_counters map not found")
	}
	return clearFilterCountersIn(zm)
}

// clearFilterCountersIn zeroes every filter_counters slot.
//
// #2114 (Codex PR #6743 r4-F2): the Update error is PROPAGATED, for the
// same reason as clearPolicyCountersIn — a discarded error made
// `clear firewall counters` unconditionally report success. The bound is
// exact: MaxFilterRules (pkg/dataplane/types.go) == MAX_FILTER_RULES ==
// 512 (bpf/headers/xpf_common.h:710), which is filter_counters'
// max_entries (bpf/headers/xpf_maps.h), so no index below can be out of
// range on an armed map.
//
// RESIDUAL — error propagation does NOT close the detached-backend false
// success (Codex PR #6743 r5/r6-F5). Teardown() does not close the map
// FDs: loader.go's teardown closes only the link handles and Cleanup
// merely unpins, so a RETAINED, torn-down Manager still holds a live
// FD-backed map object. cilium's Map.Update through that FD SUCCEEDS, and
// a successful write is indistinguishable from a correct one at this
// layer — so a `clear` issued against a disowned generation still reports
// success while the live generation keeps its counters. Detecting it
// needs a generation tag or lease on the handle itself, which is #6741's
// scope, NOT this wrapper's; do not read the paragraph above as closing
// that case.
func clearFilterCountersIn(zm counterMapUpdater) error {
	numCPUs := ebpf.MustPossibleCPU()
	zero := make([]CounterValue, numCPUs)
	for i := uint32(0); i < MaxFilterRules; i++ {
		if err := zm.Update(i, zero, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("clear filter_counters %d: %w", i, err)
		}
	}
	return nil
}
