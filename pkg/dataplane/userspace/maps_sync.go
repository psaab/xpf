package userspace

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/config"
	xpfnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/vishvananda/netlink"
)

type userspaceCtrlValue struct {
	Enabled         uint32
	MetadataVersion uint32
	Workers         uint32
	QueueCount      uint32
	Flags           uint32
	// WgPortCount + WgPorts (#9587) occupy the former WgListenPort scalar
	// slot plus 16 bytes: the ABI the Rust shim's UserspaceCtrl exposes as
	// wg_port_count (count of valid entries below; 0 = no WG tunnel, the
	// shim's WG_RX gate stays off) and wg_ports (the steered set in
	// ascending order, zero-filled past count). Field order mirrors the
	// repr(C) layout exactly (count@20, ports@24..40, config_generation@40,
	// total 56); TestUserspaceCtrlLayoutMatchesShim9587 pins it.
	WgPortCount uint32
	WgPorts     [config.MaxSteeredWireGuardPorts]uint16
	// #18603: dormant/zeroed ABI slots (offsets 40..52). Generation stamping
	// moved to the helper-owned `userspace_ctrl_gen` map; keep these fields
	// so `userspaceCtrlValue` stays 56 bytes for hitless N-1 <-> N upgrades.
	// Go leaves them zeroed and never writes `userspace_ctrl_gen`.
	ConfigGeneration   uint64
	FIBGeneration      uint32
	HeartbeatTimeoutMS uint32
}

const userspaceMetadataVersion = 4

// userspaceHeartbeatTimeoutMS matches USERSPACE_DEFAULT_HEARTBEAT_TIMEOUT_MS
// in userspace-xdp/src/lib.rs, the timeout the shim enforces for stale workers.
const userspaceHeartbeatTimeoutMS = 5_000
const userspaceCtrlFlagCPUMap = 1
const userspaceCtrlFlagTrace = 2
const userspaceCtrlFlagNativeGRE = 4
const userspaceCtrlFlagStrict = 8

// userspaceCtrlFlagWgRx (#1432 S2a, #9587) is set iff the steered WireGuard
// port set is non-empty. The shim gates its per-packet WG steering branch
// on this single bit so non-WG traffic never even loads the ports array.
const userspaceCtrlFlagWgRx = 16

// userspaceCtrlFlagNoIPv6RejectZeroHopLimit (#16841) is set iff
// `system internet-options no-ipv6-reject-zero-hop-limit` is configured.
// When clear (the Junos default) the shim drops hop-limit-0 IPv6 to a
// firewall-local destination instead of passing it to the kernel.
const userspaceCtrlFlagNoIPv6RejectZeroHopLimit = 32

// userspaceCtrlFlagNoPassToKernel is set iff the snapshot is multi-zone or
// uses routing domains (so userspace-dp never publishes PASS_TO_KERNEL session
// map entries) AND userspace_local_bloom has been populated. Mirrors
// USERSPACE_CTRL_FLAG_NO_PASS_TO_KERNEL in userspace-xdp/src/lib.rs.
const userspaceCtrlFlagNoPassToKernel = 64
const bindingQueuesPerIface = 16 // must match BINDING_QUEUES_PER_IFACE in BPF

const userspaceBindingReady = 1

// deadWorkerIDSet builds the set of worker IDs whose worker_loop has
// panicked, from the helper's per-worker runtime status. On panic the
// supervisor (coordinator/supervisor.rs) sets runtime_atomics.dead which
// surfaces as WorkerRuntimeStatus.Dead (#925). Dead is set-only until
// daemon restart, so it never spuriously fires for a live worker.
func deadWorkerIDSet(runtime []WorkerRuntimeStatus) map[uint32]bool {
	if len(runtime) == 0 {
		return nil
	}
	var dead map[uint32]bool
	for _, w := range runtime {
		if w.Dead {
			if dead == nil {
				dead = make(map[uint32]bool, len(runtime))
			}
			dead[w.WorkerID] = true
		}
	}
	return dead
}

// bindingForwardingLive reports whether a binding is safe to mark READY
// (userspaceBindingReady) in the XDP userspace_bindings array.
//
// #1666: the gate keeps the historical (Registered && Armed)
// admission AND adds the helper-derived binding.Ready — which is
// (registered && bound && xsk_registered && heartbeat_fresh), computed in
// userspace-dp coordinator/refresh_bindings.rs — ANDed with the binding's
// worker not being Dead.
//
// Registered && Armed must stay in the predicate: the Rust Ready
// derivation does NOT include Armed (armed = armed_req && registered is a
// separate control-plane flag), so a Ready-but-disarmed binding must not
// forward. The Ready + !Dead legs are what newly withhold/clear READY for
// a worker that crashed or never finished XSK registration (the
// crash-blind blackhole).
//
// All of Ready's sub-conditions are flipped true by worker bringup alone
// (socket create -> set_bound, XSKMAP register -> set_xsk_registered,
// per-poll-tick heartbeat), independent of inbound traffic, so this gate
// cannot deadlock a legitimately-live binding (see
// docs/pr/1666-ready-gate/plan.md §4).
func bindingForwardingLive(b BindingStatus, deadWorkers map[uint32]bool) bool {
	return b.Registered && b.Armed && b.Ready && !deadWorkers[b.WorkerID]
}

// allBindingsForwardingReady mirrors the row gate used by status apply. At
// least one addressable binding must be bound, armed, helper-ready, and backed
// by a live worker; ctrl=1 alone may only be running the XSK probe.
func allBindingsForwardingReady(bindings []BindingStatus, deadWorkers map[uint32]bool) bool {
	found := false
	for _, binding := range bindings {
		if binding.Ifindex <= 0 {
			continue
		}
		found = true
		if !binding.Bound || !bindingForwardingLive(binding, deadWorkers) {
			return false
		}
	}
	return found
}

type userspaceBindingKey struct {
	Ifindex uint32
	QueueID uint32
}

type userspaceBindingValue struct {
	Slot  uint32
	Flags uint32
}

type userspaceLocalV6Key struct {
	Domain uint32
	Addr   [16]byte
}

type userspaceLocalV4Key struct {
	Domain uint32
	Addr   uint32
}

type userspaceShimLocalV6Key struct {
	Domain uint32
	Addr   [16]byte
}

type userspaceLocalAddressEntry struct {
	v4     bool
	domain uint32
	v4Key  uint32
	v6Key  userspaceLocalV6Key
}

// userspaceIngressDomainKey mirrors UserspaceIngressDomainKey in
// userspace-xdp/src/lib.rs (#14842): the shim resolves the routing domain
// per (ingress ifindex, wire VLAN ID) so VLAN units sharing one parent
// ifindex resolve to their own instance.
type userspaceIngressDomainKey struct {
	Ifindex  uint32
	VLANID   uint16
	Reserved uint16
}

// userspaceIngressDomainUntaggedVLANID is the untagged-arrival sentinel:
// 0xffff can never be a wire VID.
const userspaceIngressDomainUntaggedVLANID = uint16(0xffff)

// userspaceIngressDomainFailClosed is stored for a (ifindex, VID) claimed
// by two routing domains: the shim reads it exactly as it reads an absent
// row (u32::MAX matches no domain-scoped local/NAT entry).
const userspaceIngressDomainFailClosed = uint32(0xffff_ffff)

// userspaceIngressDomainMapCapacity mirrors the shim map's max_entries.
const userspaceIngressDomainMapCapacity = 8192

// buildUserspaceIngressDomainEntries derives the desired
// userspace_ingress_domains_vlan rows from the snapshot (#14842).
//
// Every ingress-adjudicated ifindex gets an untagged (0xffff) row from
// the rows sharing that exact ifindex, so non-VLAN interfaces keep their
// current resolution and an untagged frame on a tagged parent keeps
// failing closed (domain u32::MAX) unless an untagged owner exists. Each
// VLAN unit additionally nominates (parent ifindex, VID) with its own
// RoutingDomain; a native-VLAN unit owns the parent's untagged arrivals,
// mirroring buildUserspaceTaggedOnlyIngressIfindexes. Fabric parents are
// another XDP bind target without necessarily having an interface row:
// their untagged domain comes from the unique domain of the fab* overlay
// row, whose address is the local destination on that path. If that row
// does not identify a unique domain, leave the parent unmapped (fail closed).
// A key claimed by two different domains is poisoned to the fail-closed
// sentinel rather than letting map iteration order pick a winner. Disabled
// rows own nothing. Keys beyond the shim capacity are NOT trimmed — the sync
// refuses the oversized set before writing (checkIngressDomainCapacity).
func buildUserspaceIngressDomainEntries(snapshot *ConfigSnapshot) map[userspaceIngressDomainKey]uint32 {
	entries := make(map[userspaceIngressDomainKey]uint32)
	if snapshot == nil {
		return entries
	}
	put := func(key userspaceIngressDomainKey, domain uint32) {
		if prior, exists := entries[key]; exists && prior != domain {
			entries[key] = userspaceIngressDomainFailClosed
			return
		}
		entries[key] = domain
	}
	ingress := make(map[uint32]struct{})
	for _, ifindex := range buildUserspaceIngressIfindexes(snapshot) {
		ingress[ifindex] = struct{}{}
	}
	nativeVLANSelection := buildUserspaceNativeVLANOwnership(snapshot)
	nativeVLANByParent := nativeVLANSelection.vlanByParent
	ambiguousNativeParents := nativeVLANSelection.ambiguousParents
	nativeVLANWithoutUnit := nativeVLANSelection.unownedParents
	fabParents := fabricParentIfindexes(snapshot)
	for _, iface := range snapshot.Interfaces {
		if iface.Ifindex <= 0 || iface.AdminDisabled {
			continue
		}
		if _, managed := ingress[uint32(iface.Ifindex)]; !managed {
			continue
		}
		if iface.ParentIfindex == 0 && iface.NativeVLANID > 0 {
			continue
		}
		if isUnclaimedFabricParentRow(iface, fabParents) {
			continue
		}
		if iface.LAGParent != "" && !iface.IsUnit {
			// #20932: physical ae* LAG members derive their ingress routing
			// domain(s) from parent ae* rows in propagateAEMemberIngressDomains20932.
			continue
		}
		put(userspaceIngressDomainKey{Ifindex: uint32(iface.Ifindex), VLANID: userspaceIngressDomainUntaggedVLANID}, iface.RoutingDomain)
	}
	for _, iface := range snapshot.Interfaces {
		if iface.ParentIfindex <= 0 || iface.VLANID <= 0 || iface.VLANID > 4094 || iface.AdminDisabled {
			continue
		}
		parent := uint32(iface.ParentIfindex)
		if _, managed := ingress[parent]; !managed {
			continue
		}
		put(userspaceIngressDomainKey{Ifindex: parent, VLANID: uint16(iface.VLANID)}, iface.RoutingDomain)
		if nativeVLANByParent[iface.ParentIfindex] == iface.VLANID {
			if _, ambiguous := ambiguousNativeParents[iface.ParentIfindex]; !ambiguous {
				put(userspaceIngressDomainKey{Ifindex: parent, VLANID: userspaceIngressDomainUntaggedVLANID}, iface.RoutingDomain)
			}
		}
	}
	for _, fab := range snapshot.Fabrics {
		if fab.ParentIfindex <= 0 || fab.OverlayIfindex <= 0 {
			continue
		}
		parent := uint32(fab.ParentIfindex)
		if _, managed := ingress[parent]; !managed {
			continue
		}
		if domain, ok := localAddressRoutingDomain(snapshot, fab.OverlayIfindex); ok {
			put(userspaceIngressDomainKey{Ifindex: parent, VLANID: userspaceIngressDomainUntaggedVLANID}, domain)
		}
	}
	propagateAEMemberIngressDomains20932(snapshot, ingress, nativeVLANByParent, ambiguousNativeParents, put)
	// #18322: priority-tagged VID 0 stays a distinct wire key in the shim,
	// but a tagged-only parent has no VID-0 unit from which to publish it.
	// Alias that key to the parent domain used for untagged ingress so the
	// shim's tagged-only local-destination guard can recognize its owner.
	// A parent with unresolved native-VLAN ownership remains tagged-only but
	// has no VID-0 owner: the same zoned, enabled, unambiguous unit selection
	// used below must succeed before its native VLAN can own VID 0.
	for ifindex := range buildUserspaceTaggedOnlyIngressIfindexes(snapshot) {
		if _, unresolvedNativeOwner := nativeVLANWithoutUnit[int(ifindex)]; unresolvedNativeOwner {
			continue
		}
		untaggedKey := userspaceIngressDomainKey{Ifindex: ifindex, VLANID: userspaceIngressDomainUntaggedVLANID}
		if domain, ok := entries[untaggedKey]; ok {
			put(userspaceIngressDomainKey{Ifindex: ifindex, VLANID: 0}, domain)
		}
	}
	return entries
}

func checkIngressDomainCapacity(desired int) error {
	if desired > userspaceIngressDomainMapCapacity {
		return fmt.Errorf("%d ingress (ifindex, VLAN) domain entries exceed the %s map capacity of %d (#14842); the classifier maps and userspace_ctrl are left on the previous plan",
			desired, mapNameUserspaceIngressDomains, userspaceIngressDomainMapCapacity)
	}
	return nil
}

// syncIngressDomainMapLocked reconciles the domain map to the desired set
// by iterating the live map (the WG-zone-map pattern), so rows left by a
// previous daemon in the pinned map are reaped even though no in-process
// inventory names them (#14842).
//
// #16689: stale rows are deleted BEFORE any new row is written
// (reconcileAddressMapKeys, the #13724 prune-first pattern), so peak
// occupancy is max(len(current), len(desired)) rather than
// len(current union desired). Writing first let an accepted re-plan whose
// union exceeded the 8192-entry pinned hash hit E2BIG on a new-key
// insert: the same-plan caller then failed closed (ctrl Enabled=0,
// transit dropped until the status tick re-synced the old plan) and
// the bootstrap caller returned before the helper ever started, so a
// pinned over-union plan wedged the box at the next restart.
func (m *Manager) syncIngressDomainMapLocked(domainMap *ebpf.Map, desired map[userspaceIngressDomainKey]uint32) error {
	current := make(map[userspaceIngressDomainKey]uint32)
	var key userspaceIngressDomainKey
	var value uint32
	iter := domainMap.Iterate()
	for iter.Next(&key, &value) {
		current[key] = value
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterate userspace_ingress_domains_vlan: %w", err)
	}
	same := len(current) == len(desired)
	if same {
		for k, v := range current {
			if got, ok := desired[k]; !ok || got != v {
				same = false
				break
			}
		}
	}
	if same {
		return nil
	}
	desiredSet := make(map[userspaceIngressDomainKey]struct{}, len(desired))
	for k := range desired {
		desiredSet[k] = struct{}{}
	}
	var stale []userspaceIngressDomainKey
	for k := range current {
		if _, keep := desired[k]; !keep {
			stale = append(stale, k)
		}
	}
	return reconcileAddressMapKeys(stale, desiredSet,
		func(k userspaceIngressDomainKey) error {
			if err := domainMap.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("delete stale userspace_ingress_domains_vlan ifindex=%d vlan=%d: %w", k.Ifindex, k.VLANID, err)
			}
			return nil
		},
		func(k userspaceIngressDomainKey) error {
			if err := domainMap.Update(k, desired[k], ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update userspace_ingress_domains_vlan ifindex=%d vlan=%d: %w", k.Ifindex, k.VLANID, err)
			}
			return nil
		})
}

func localAddressRoutingDomain(snapshot *ConfigSnapshot, ifindex int) (uint32, bool) {
	if snapshot == nil || ifindex <= 0 {
		return 0, false
	}
	fabParents := fabricParentIfindexes(snapshot)
	found := false
	var domain uint32
	for _, iface := range snapshot.Interfaces {
		if iface.Ifindex != ifindex || isUnclaimedFabricParentRow(iface, fabParents) {
			continue
		}
		rowDomain, ok := localAddressShimDomain(iface)
		if !ok {
			continue
		}
		if found && domain != rowDomain {
			return 0, false
		}
		domain = rowDomain
		found = true
	}
	return domain, found
}

func (m *Manager) programBootstrapMapsLocked(snapshot *ConfigSnapshot, cfg config.UserspaceConfig) error {
	if m.programBootstrapMapsHook != nil {
		return m.programBootstrapMapsHook(snapshot, cfg)
	}
	ctrlMap := m.bpfShim.Map(mapNameUserspaceCtrl)
	if ctrlMap == nil {
		return errors.New("userspace_ctrl map not loaded")
	}
	bindingsMap := m.bpfShim.Map(mapNameUserspaceBindings)
	if bindingsMap == nil {
		return errors.New("userspace_bindings map not loaded")
	}
	heartbeatMap := m.bpfShim.Map(mapNameUserspaceHeartbeat)
	if heartbeatMap == nil {
		return errors.New("userspace_heartbeat map not loaded")
	}

	// Populate userspace_cpumap so the XDP shim can use cpumap redirect
	// for IP packets that must reach the kernel on zero-copy AF_XDP paths.
	cpumapReady := m.setupUserspaceCPUMapLocked()

	zero := uint32(0)
	var ctrlFlags uint32
	if cpumapReady {
		ctrlFlags |= userspaceCtrlFlagCPUMap
	}
	if snapshotHasNativeGRE(snapshot) {
		ctrlFlags |= userspaceCtrlFlagNativeGRE
	}
	if snapshot != nil && snapshot.NoIPv6RejectZeroHopLimit {
		ctrlFlags |= userspaceCtrlFlagNoIPv6RejectZeroHopLimit
	}
	wgPortCount, wgPorts := encodeSteeredPortSet(snapshotWgListenPorts(snapshot))
	if wgPortCount != 0 {
		ctrlFlags |= userspaceCtrlFlagWgRx
	}
	if m.xdpTraceEnabledLocked() {
		ctrlFlags |= userspaceCtrlFlagTrace
	}
	// Clamp the worker count before it feeds the ctrl fields and the
	// heartbeat zero-init loop below (#4572). deriveUserspaceConfig
	// already coerces workers<=0 -> 1 (capabilities.go), so the negative
	// case is defended one layer up; this restores the line-154/179
	// consistency with the QueueCount clamp on the next line and keeps the
	// low bound local to the map programmer. The genuinely dangerous input
	// is a large POSITIVE workers: the schema leaf is min-only
	// (ValidateIntegerMin(1)) and deriveUserspaceConfig does not cap the
	// upper side, so e.g. `workers 999999999` reaches the loop below and
	// uint32(999999999)*32 wraps to ~1.9B iterations that hang the apply
	// for hours — bounded by effectiveWorkers' map-capacity clamp.
	//
	// #5718 fold F3: ONE derivation feeds every representation of this
	// quantity. cfg.Workers used to be consumed TWICE under different rules —
	// `maxInt(cfg.Workers, 1)` cast to uint32 for ctrl.Workers/ctrl.QueueCount,
	// and the RAW cfg.Workers passed to the heartbeat zero-init bound below —
	// so the two
	// descriptions of "how many workers this dataplane has" could drift, and
	// after the A6-b01-C1 narrowing fix they demonstrably DID: `workers
	// 4294967296` clamps to the full heartbeat map for the zero-init loop
	// while `uint32(maxInt(...))` narrows to 0 for the ctrl fields, telling the
	// shim there are ZERO workers and ZERO queues. planUserspaceWorkers returns
	// both numbers from a single clamp, so no call site can pair a clamped
	// count with a raw one. cfg.Workers is read exactly once, here — a property
	// worker_count_single_source_5718_test.go asserts on this function's AST.
	plan := planUserspaceWorkers(cfg.Workers, heartbeatMap.MaxEntries())
	ctrl := userspaceCtrlValue{
		Enabled:            0,
		MetadataVersion:    userspaceMetadataVersion,
		Workers:            plan.Workers,
		QueueCount:         plan.Workers,
		Flags:              ctrlFlags,
		WgPortCount:        wgPortCount,
		WgPorts:            wgPorts,
		ConfigGeneration:   0,
		FIBGeneration:      0,
		HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
	}
	if err := ctrlMap.Update(zero, ctrl, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update userspace_ctrl: %w", err)
	}
	m.markCtrlDisabledLocked()

	// Bindings map is now an Array — zero previously-set indices.
	m.clearAllBindingRowsLocked()
	// Heartbeat map is now an Array — zero used slots instead of deleting.
	// Slots with value 0 appear as stale (bpf_ktime_get_ns() >> 0) so the
	// XDP shim correctly refuses to redirect until userspace begins updating.
	{
		var zeroHB uint64
		// The bound is the Array's OWN capacity (#6702 blocker 2), not a
		// worker-derived prefix: heartbeat slots are indexed by BINDING slot,
		// and the binding count is not a function of cfg.Workers, so a
		// worker-derived prefix left the tail slots holding the previous
		// load's timestamps — which read as FRESH and mask a helper that has
		// stopped. It still comes from the SAME plan the ctrl fields above
		// were built from (#5718 fold F3), so there is one derivation and no
		// second description to diverge from; and because it no longer reads
		// cfg.Workers, neither a negative nor an absurd value can make this
		// loop wrap uint32 or index past the map (#4572).
		//
		// #5718 fold r3: read plan.HeartbeatSlots INLINE in the loop condition
		// rather than through a local. An intermediate `slots := ...` leaves a
		// decoy an AST guard can be satisfied by while the loop counts against
		// something else entirely — `slot < plan.Workers` zeroes one entry per
		// WORKER instead of per SLOT: 1 of 32 at the default worker count
		// (capabilities.go seeds Workers: 1), and 6 of 192 on the six-worker
		// loss cluster. Every un-zeroed slot keeps whatever stale value it
		// held. The bound the loop actually uses is the only thing worth
		// pinning, so it is the only thing written.
		//
		// #6959: the Update error is PROPAGATED, matching the
		// userspace_ctrl write above which already aborts bring-up on the
		// same class of failure. A DISCARDED rejection here leaves the
		// slot holding the previous load's timestamp, which reads as
		// FRESH and lets the shim redirect to a worker that is not there
		// — the exact hazard the #6702 bound fix above closed. The bound
		// is the Array's own MaxEntries(), so no in-range write turns
		// into a spurious bring-up failure.
		for slot := uint32(0); slot < plan.HeartbeatSlots; slot++ {
			if err := heartbeatMap.Update(slot, zeroHB, ebpf.UpdateAny); err != nil {
				return fmt.Errorf("zero userspace heartbeat slot %d: %w", slot, err)
			}
		}
	}
	return m.syncUserspaceClassifierMapsLocked(snapshot)
}

// setupUserspaceCPUMapLocked populates the userspace_cpumap BPF map with one
// entry per online CPU. This enables the XDP shim to use cpumap redirect
// instead of relying on driver-specific XDP_PASS recycling behavior for IP
// packets delivered to the kernel from zero-copy AF_XDP paths.
func (m *Manager) setupUserspaceCPUMapLocked() bool {
	cpuMap := m.bpfShim.Map(mapNameUserspaceCPUMap)
	if cpuMap == nil {
		slog.Warn("userspace_cpumap not found, zero-copy cpumap redirect disabled")
		return false
	}

	numCPUs := runtime.NumCPU()
	if numCPUs > 256 {
		numCPUs = 256
	}

	// cpumap value: struct { __u32 qsize; int bpf_prog_fd; }
	// With prog_fd=0, no cpumap program is attached — packets go to kernel.
	// TODO: attach xdp_cpumap_prog for eBPF embedded ICMP NAT reversal.
	for cpu := 0; cpu < numCPUs; cpu++ {
		val := make([]byte, 8)
		binary.NativeEndian.PutUint32(val[0:4], 2048) // qsize
		binary.NativeEndian.PutUint32(val[4:8], 0)    // no attached program
		if err := cpuMap.Update(uint32(cpu), val, ebpf.UpdateAny); err != nil {
			slog.Warn("userspace_cpumap update failed", "cpu", cpu, "err", err)
			return false
		}
	}

	slog.Info("userspace cpumap enabled for zero-copy AF_XDP", "cpus", numCPUs)
	return true
}

func (m *Manager) failClosedUserspaceCtrlLocked(ctrlMap ctrlMapUpdater, ctrl userspaceCtrlValue, cause error) error {
	m.setCtrlFailedClosedLocked(true)
	if ctrl.Enabled != 1 {
		return cause
	}
	disabled := ctrl
	disabled.Enabled = 0
	zero := uint32(0)
	if err := ctrlMap.Update(zero, disabled, ebpf.UpdateAny); err != nil {
		return errors.Join(cause, fmt.Errorf("fail closed userspace_ctrl after publication error: %w", err))
	}
	if m.ctrlWasEnabled {
		m.ctrlDisabledAt = m.bpfKtimeNs()
	}
	m.ctrlWasEnabled = false
	return cause
}

func (m *Manager) syncUserspaceClassifierMapsLocked(snapshot *ConfigSnapshot) error {
	// #7468 test seam, mirroring clearHelperHAStateHook. Unprivileged classifier
	// map syncs no-op (m.bpfShim.Map returns nil), so "the maps were rolled back
	// to the retained snapshot" and "the rollback was never attempted" are
	// indistinguishable without it — and telling those apart is the whole
	// property. Production leaves it nil.
	if m.syncClassifierMapsHook != nil {
		return m.syncClassifierMapsHook(snapshot)
	}
	// #9646: preflight the local-address set against the shim maps' capacity
	// BEFORE any classifier map is written, so a refusal leaves every map on
	// the plan the helper is enforcing. See local_address_capacity_9646.go.
	excludedV4, excludedV6 := buildNATTranslatedLocalAddressExclusions(snapshot)
	desiredV4, desiredV6, enumComplete := m.buildDesiredLocalAddressSetsWithExclusions(snapshot, excludedV4, excludedV6)
	if err := checkLocalAddressCapacity(len(desiredV4), len(desiredV6)); err != nil {
		return err
	}
	natV4, natV6, rstV4, rstV6 := buildDesiredInterfaceNATAddressSetsWithExclusions(snapshot, excludedV4, excludedV6)
	if err := checkInterfaceNATAddressCapacity(len(natV4), len(natV6)); err != nil {
		return err
	}
	proxyV6 := buildDesiredProxyNDPAddressSets(snapshot, m.rgPrimaryProvider)
	if err := checkProxyNDPAddressCapacity(len(proxyV6)); err != nil {
		return err
	}
	if err := checkIngressDomainCapacity(len(buildUserspaceIngressDomainEntries(snapshot))); err != nil {
		return err
	}
	desiredHostScreen := buildUserspaceHostScreenEntries(snapshot)
	if err := checkHostScreenCapacity(len(desiredHostScreen)); err != nil {
		return err
	}
	if err := m.syncIngressIfaceMapLocked(snapshot); err != nil {
		return err
	}
	if err := m.syncLocalAddressMapsWithSetsLocked(desiredV4, desiredV6, enumComplete); err != nil {
		return err
	}
	if err := m.syncUserspaceWGZoneMapsLocked(snapshot); err != nil {
		return err
	}
	if err := m.syncUserspaceLandScreenLocked(snapshot); err != nil {
		return err
	}
	if err := m.syncUserspaceHostScreenWithEntriesLocked(desiredHostScreen); err != nil {
		return err
	}
	if err := m.syncInterfaceNATAddressMapsWithSetsLocked(natV4, natV6, rstV4, rstV6); err != nil {
		return err
	}
	return m.syncProxyNDPAddressMapsWithSetsLocked(proxyV6)
}

type userspaceCtrlLookupHook func(ctrlMapUpdater, uint32, *userspaceCtrlValue) error

func (m *Manager) lookupUserspaceCtrlForFailClosed(ctrlMap ctrlMapUpdater, key uint32, ctrl *userspaceCtrlValue) error {
	if m.lookupUserspaceCtrlForFailClosedHook != nil {
		return m.lookupUserspaceCtrlForFailClosedHook(ctrlMap, key, ctrl)
	}
	return ctrlMap.Lookup(key, ctrl)
}

func (m *Manager) syncUserspaceClassifierMapsFailClosedLocked(snapshot *ConfigSnapshot) error {
	if err := m.syncUserspaceClassifierMapsLocked(snapshot); err != nil {
		if isLocalAddressCapacityError(err) || strings.Contains(err.Error(), "ingress (ifindex, VLAN) domain entries exceed") || isHostScreenCapacityError(err) {
			slog.Error("userspace: classifier maps not refreshed; a classifier set exceeds its shim map capacity",
				"err", err, "issue", "#14842")
			return err
		}
		return m.failClosedUserspaceCtrlMapLocked(snapshot, err)
	}
	return nil
}

// failClosedCtrlMap resolves the userspace_ctrl handle the fail-closed path
// writes through, preferring the test seam (#9337).
//
// It is the same map-free seam #5486 established for the disable path and #6994
// for applyHelperStatusLocked, added for the same measured reason: without it
// the ONLY way to observe "a rejected publish drove ctrl to 0" is a real BPF
// map, so every guard on this — the security property #4959 exists for — sits
// above the CAP_BPF boundary and does not execute where the suite normally
// runs. Unprivileged, m.bpfShim.Map returns nil and the whole function returns
// cause unchanged, which makes "failed closed" and "never tried" identical.
// Production leaves the hook nil.
func (m *Manager) failClosedCtrlMap() ctrlMapUpdater {
	if m.failClosedCtrlMapHook != nil {
		return m.failClosedCtrlMapHook
	}
	if shimMap := m.bpfShim.Map(mapNameUserspaceCtrl); shimMap != nil {
		return shimMap
	}
	return nil
}

// failClosedUserspaceCtrlMapLocked drives the userspace_ctrl shim to the
// fail-closed state (Enabled=0) so the XDP shim stops redirecting transit to
// XSK and only passes proven local/control traffic to the kernel. It is the
// shared fail-closed action for any error that leaves the ingress/local/
// interface-NAT classifier BPF maps mutated to a plan the running Rust snapshot
// has NOT accepted: a classifier-map write failure
// (syncUserspaceClassifierMapsFailClosedLocked) OR a rejected apply_snapshot
// after an in-place same-plan refresh (#4959). cause is returned, wrapped with
// any secondary lookup/update error. When the ctrl row is unreadable the blind
// path reconstructs a disabled row from the snapshot; a genuinely-absent row
// (fresh boot, never enabled) is already fail-closed and returns cause
// unchanged.
func (m *Manager) failClosedUserspaceCtrlMapLocked(snapshot *ConfigSnapshot, cause error) error {
	ctrlMap := m.failClosedCtrlMap()
	if ctrlMap == nil {
		return cause
	}
	var ctrl userspaceCtrlValue
	zero := uint32(0)
	if lookupErr := m.lookupUserspaceCtrlForFailClosed(ctrlMap, zero, &ctrl); lookupErr != nil {
		if errors.Is(lookupErr, ebpf.ErrKeyNotExist) {
			return cause
		}
		return m.blindFailClosedUserspaceCtrlLocked(ctrlMap, snapshot, cause, lookupErr)
	}
	return m.failClosedUserspaceCtrlLocked(ctrlMap, ctrl, cause)
}

func (m *Manager) blindFailClosedUserspaceCtrlLocked(
	ctrlMap ctrlMapUpdater,
	snapshot *ConfigSnapshot,
	cause error,
	lookupErr error,
) error {
	m.setCtrlFailedClosedLocked(true)
	disabled := userspaceCtrlValue{
		Enabled:            0,
		MetadataVersion:    userspaceMetadataVersion,
		Workers:            1,
		QueueCount:         1,
		HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
	}
	if snapshot != nil {
		workers := maxInt(snapshot.Userspace.Workers, 1)
		disabled.Workers = uint32(workers)
		disabled.QueueCount = uint32(workers)
		disabled.WgPortCount, disabled.WgPorts = encodeSteeredPortSet(snapshotWgListenPorts(snapshot))
		if disabled.WgPortCount != 0 {
			disabled.Flags |= userspaceCtrlFlagWgRx
		}
		if snapshotHasNativeGRE(snapshot) {
			disabled.Flags |= userspaceCtrlFlagNativeGRE
		}
		if snapshot.NoIPv6RejectZeroHopLimit {
			disabled.Flags |= userspaceCtrlFlagNoIPv6RejectZeroHopLimit
		}
	}
	if m.configuredMode == ModeUserspaceStrict {
		disabled.Flags |= userspaceCtrlFlagStrict
	}
	if cpuMap := m.bpfShim.Map(mapNameUserspaceCPUMap); cpuMap != nil {
		disabled.Flags |= userspaceCtrlFlagCPUMap
	}
	if m.xdpTraceEnabledLocked() {
		disabled.Flags |= userspaceCtrlFlagTrace
	}

	zero := uint32(0)
	if err := ctrlMap.Update(zero, disabled, ebpf.UpdateAny); err != nil {
		return errors.Join(
			cause,
			fmt.Errorf("lookup userspace_ctrl for classifier-map fail-closed: %w", lookupErr),
			fmt.Errorf("blind fail closed userspace_ctrl after lookup failure: %w", err),
		)
	}
	if m.ctrlWasEnabled {
		m.ctrlDisabledAt = m.bpfKtimeNs()
	}
	m.ctrlWasEnabled = false
	return errors.Join(
		cause,
		fmt.Errorf("lookup userspace_ctrl for classifier-map fail-closed: %w", lookupErr),
	)
}

// ctrlMustStayDisabledLocked reports whether the ctrl gate must be held at 0
// even though the helper reports Enabled. It is the exact condition that used to
// be inline in applyHelperStatusLocked's ctrl branch; the reasoning for each
// disjunct lives at that branch.
//
// #6871 (round 9, F4): extracted so the clause is REACHABLE without privileges.
// applyHelperStatusLocked opens by resolving userspace_ctrl and userspace_bindings
// off the shim and returns "userspace_ctrl map not loaded" when either is absent,
// so every unprivileged test stops at line one and the clause behind it is bound
// by nothing CI runs — deleting `|| m.linkCycleInFlight()` left BOTH
// pkg/dataplane/userspace and pkg/daemon fully green. The three cells that do
// cover it need real BPF maps and SKIP unprivileged, and Go reports a parent as
// PASS when every subtest skipped.
//
// SCOPE OF THE REMEDY, stated rather than implied. This binds the PREDICATE, not
// the call site: a change that stopped calling it, or inlined a different
// condition, would not be caught here. The full remedy is to route
// applyHelperStatusLocked's map handles through an interface the way
// ctrlMapForDisableLocked does (process_linkcycle.go), and that is a wide change
// — the two handles are threaded through failClosedUserspaceCtrlLocked,
// clearStaleBindingRowsLocked and ~15 other call sites inside a 481-line function
// on the fail-closed path — so it is deliberately NOT bundled into this round.
// What this buys is the difference between "unbound" and "bound one level in".
func (m *Manager) ctrlMustStayDisabledLocked(statusEnabled bool) bool {
	// #10034: a snapshot retry may have settled while its clustered HA
	// inventory replay is still outstanding. Keep ctrl fail-closed until the
	// acknowledged update_ha_state clears that obligation.
	return statusEnabled && (m.rgTransitionInFlight.Load() || m.linkCycleInFlight() ||
		m.snapshotRetryDebtLocked() || m.pendingHAStateReplay)
}

// snapshotRetryDebtLocked reports whether an unknown-outcome full-snapshot
// publish is still unpublished (#9642). The conjunction is the whole point:
// direct-producer failures (overlay/scheduler/worker-arm transport errors leave
// generations equal) keep today's behavior and retries exactly, while an
// adopted attempt is always strictly unpublished (§5.1 re-stamp) so the wrapper
// path is fully covered. Nil-guarded: no tick may dereference nil here.
func (m *Manager) snapshotRetryDebtLocked() bool {
	return m.applySnapshotOutcomeUnknown && m.lastSnapshot != nil &&
		m.publishedSnapshot < m.lastSnapshot.Generation
}

// retryDebtWarnInterval (#9642) bounds the repeat Warn while retry debt
// persists: the transition Warns once, then at most once a minute. A const,
// not a var — the cadence is operator-visible contract, not test tuning; the
// predicate below takes now so cells bind the boundary without touching time.
const retryDebtWarnInterval = time.Minute

// retryDebtWarnDueLocked reports whether an indebted-sync failure should Warn
// (transition or rate-limited repeat) rather than Debug. Pure predicate on
// manager state plus now, so the boundary is unit-testable. Caller holds m.mu.
func (m *Manager) retryDebtWarnDueLocked(now time.Time) bool {
	return m.snapshotRetryDebtLocked() && now.Sub(m.lastRetryDebtWarn) >= retryDebtWarnInterval
}

// helperStatusMapsLocked resolves the two shim maps applyHelperStatusLocked
// operates on, through a map-free seam (#6994).
//
// WHY THIS EXISTS. applyHelperStatusLocked used to open by calling
// m.bpfShim.Map twice and returning "userspace_ctrl map not loaded" when either
// was absent. On an unprivileged machine — which is every machine CI runs on —
// the shim holds no maps, so EVERY test stopped on line one and the entire body
// behind it was bound by nothing. Measured on the pre-#6994 head: deleting
// `m.resolveCtrlEnableLocked(status, &ctrl)` outright left both
// pkg/dataplane/userspace and pkg/daemon fully green, which is the ctrl gate —
// #6871's link-cycle clause included — not being reached by any test at all.
//
// #6871 round 9 extracted ctrlMustStayDisabledLocked so the PREDICATE could be
// tabled unprivileged, and that binding is real: dropping
// `|| m.linkCycleInFlight()` from it reds
// TestCtrlMustStayDisabledDuringLinkCycle_6871. What it could not bind is
// production still CONSULTING it. That is this seam's job, and the reason a
// predicate table is not a substitute for it.
//
// Nil handling matches ctrlMapForDisableLocked: a missing map returns an
// untyped nil, never a non-nil interface wrapping a nil *ebpf.Map, so the
// callers' `== nil` checks behave as they did when the values were pointers.
func (m *Manager) helperStatusMapsLocked() (ctrlMapUpdater, ctrlMapUpdater) {
	var ctrlMap, bindingsMap ctrlMapUpdater
	if m.helperStatusCtrlMapHook != nil {
		ctrlMap = m.helperStatusCtrlMapHook
	} else if cm := m.bpfShim.Map(mapNameUserspaceCtrl); cm != nil {
		ctrlMap = cm
	}
	if m.helperStatusBindingsMapHook != nil {
		bindingsMap = m.helperStatusBindingsMapHook
	} else if bm := m.bpfShim.Map(mapNameUserspaceBindings); bm != nil {
		bindingsMap = bm
	}
	return ctrlMap, bindingsMap
}

// applyHelperStatusLocked reconciles one helper status report into the shim's
// userspace_ctrl and userspace_bindings maps and the manager's derived state.
// It runs under m.mu on the ~1/s status-poll path (and on the UpdateRGActive
// path), so it must not block or allocate beyond what the steps below already
// do. #6429 split the per-domain steps into helper_status_apply.go; the order
// of the steps, and what each early return skips, is unchanged.
func (m *Manager) applyHelperStatusLocked(status *ProcessStatus) error {
	return m.applyHelperStatusAtLocked(status, m.nowTime())
}

func (m *Manager) applyHelperStatusAtLocked(status *ProcessStatus, observedAt time.Time) error {
	// #19470: record raw wire CoS sojourn window peaks without mutating status
	// before fallible BPF or ctrl map updates can return early; status keeps
	// its raw peaks into recordHelperStatusLocked where observe writes back
	// the held rolling peak once (idempotent on the same observedAt/raw input).
	m.cosSojournWindow.observeOnly(observedAt, status)
	ctrlMap, bindingsMap := m.helperStatusMapsLocked()
	if ctrlMap == nil {
		return errors.New("userspace_ctrl map not loaded")
	}
	if bindingsMap == nil {
		return errors.New("userspace_bindings map not loaded")
	}

	var newBindingIndices []uint32
	newBindingIndexSet := make(map[uint32]struct{})

	ctrlFlags, wgPortCount, wgPorts := m.helperCtrlFlagsLocked()

	zero := uint32(0)
	ctrl := userspaceCtrlValue{
		Enabled:            0,
		MetadataVersion:    userspaceMetadataVersion,
		Workers:            uint32(maxInt(status.Workers, 1)),
		QueueCount:         uint32(queueCountFromBindings(status.Bindings)),
		Flags:              ctrlFlags,
		WgPortCount:        wgPortCount,
		WgPorts:            wgPorts,
		HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
	}
	m.resolveCtrlEnableLocked(status, &ctrl)

	// Only flush stale BPF sessions on the very first ctrl enable after daemon
	// startup; flushStaleBPFStateOnCtrlEnableLocked documents why that gate
	// matters and closes it by setting m.initialCtrlCleanupDone.
	if ctrl.Enabled == 1 && !m.ctrlWasEnabled && !m.initialCtrlCleanupDone {
		m.flushStaleBPFStateOnCtrlEnableLocked()
	}

	m.applyRuntimeModeLocked(&ctrl)

	if ctrl.Enabled == 0 {
		if err := ctrlMap.Update(zero, ctrl, ebpf.UpdateAny); err != nil {
			m.setCtrlFailedClosedLocked(true)
			return fmt.Errorf("disable userspace_ctrl from helper status: %w", err)
		}
		if m.ctrlWasEnabled {
			m.ctrlDisabledAt = m.bpfKtimeNs()
		}
		m.ctrlWasEnabled = false
	}

	deadWorkers := deadWorkerIDSet(status.WorkerRuntime)
	newBindingIndices, err := m.applyPrimaryBindingRowsLocked(
		status, ctrlMap, bindingsMap, ctrl, deadWorkers, newBindingIndices, newBindingIndexSet)
	if err != nil {
		m.lastBindingIndices = mergeBindingIndices(m.lastBindingIndices, newBindingIndices)
		return err
	}
	newBindingIndices, err = m.applyAliasBindingRowsLocked(
		status, ctrlMap, bindingsMap, ctrl, deadWorkers, newBindingIndices, newBindingIndexSet)
	if err != nil {
		m.lastBindingIndices = mergeBindingIndices(m.lastBindingIndices, newBindingIndices)
		return err
	}
	m.lastBindingIndices = m.clearStaleBindingRowsLocked(bindingsMap, newBindingIndices, newBindingIndexSet)
	// #6994: one call through the shared classifier-sync helper instead of the
	// three inline calls this used to make. Behaviour-identical — that helper
	// runs the SAME three syncs in the SAME order and returns the first error,
	// and all three inline arms wrapped that error in the identical
	// failClosedUserspaceCtrlLocked — while bringing this path under the #7468
	// syncClassifierMapsHook seam. Without it the ingress-iface sync errors
	// "userspace_ingress_ifaces map not loaded" on any unprivileged machine and
	// applyHelperStatusLocked fail-closes before ever writing the ctrl gate, so
	// the map-free seam above would still leave the ctrl branch untestable.
	// #9642: while retry debt is outstanding the maps are already at the
	// attempted plan and the helper may be enforcing it — do not re-sync them
	// to anything until the debt republishes. Ctrl is already 0 (fail-closed
	// at record time, held by the latch above), so interim classifier staleness
	// is unobservable.
	if !m.snapshotRetryDebtLocked() {
		if err := m.syncUserspaceClassifierMapsLocked(m.lastSnapshot); err != nil {
			if !isLocalAddressCapacityError(err) {
				return m.failClosedUserspaceCtrlLocked(ctrlMap, ctrl, err)
			}
			// #9646: this poll re-syncs the snapshot the helper already enforces
			// every tick, so a host whose address count grows past the shim map
			// capacity (VRRP VIPs, secondary addresses) would otherwise drop all
			// transit on the next tick. The preflight wrote nothing: keep the maps
			// and ctrl, and alarm once per transition rather than once a second.
			m.noteLocalAddressCapacityLocked(err)
		} else {
			m.noteLocalAddressCapacityLocked(nil)
		}
	}
	// Sync userspace-forwarded packet counters into BPF counter maps so
	// that ReadGlobalCounter/ReadZoneCounters/etc. return complete values
	// even for packets that bypassed the BPF pipeline (#332).
	m.syncBPFCountersLocked(status)

	// Re-evaluate NO_PASS_TO_KERNEL after syncUserspaceClassifierMapsLocked so
	// the very first ctrl.Enabled=1 publish activates the fast-transit bypass
	// immediately once userspace_local_bloom has been populated.
	if m.localBloomSynced && snapshotNoPassToKernel(m.lastSnapshot) {
		ctrl.Flags |= userspaceCtrlFlagNoPassToKernel
	} else {
		ctrl.Flags &^= userspaceCtrlFlagNoPassToKernel
	}

	if ctrl.Enabled == 1 {
		if err := ctrlMap.Update(zero, ctrl, ebpf.UpdateAny); err != nil {
			return m.failClosedUserspaceCtrlLocked(ctrlMap, ctrl, fmt.Errorf("enable userspace_ctrl from helper status: %w", err))
		}
		m.ctrlWasEnabled = true
		if status.ForwardingArmed {
			m.noteHelperForwardingReady(m.procGen, time.Now(), status, deadWorkers)
		}
	}

	// Clear the mutex-guarded flag before recording the clean replacement
	// status, then release the lock-free atomic overlay only AFTER
	// recordHelperStatusLocked publishes the new helperStatusView so concurrent
	// Status()/CachedStatus() readers never observe a stale pre-failure view
	// without the fail-closed overlay (#19350).
	m.ctrlFailedClosed = false
	m.recordHelperStatusLocked(status, observedAt)
	m.ctrlFailedClosedAtomic.Store(false)
	return nil
}

// clearStaleBindingRowsLocked zeroes userspace_bindings rows that were live on
// the previous status pass (recorded in m.lastBindingIndices) but are absent
// from the current pass (newBindingIndexSet). It returns the retry inventory
// to store back into m.lastBindingIndices.
//
// A row whose zeroing Update FAILS is RETAINED in the returned inventory so a
// later status pass re-attempts the clear (#5697, codex-review-182 M20). The
// clear loop only rescans indices recorded in m.lastBindingIndices, so if a
// failed clear dropped the row from the inventory it would never be
// rediscovered — the stale row would persist in the BPF map indefinitely and
// the XDP shim would keep steering transit to a slot no longer backed by a
// live worker. A successful clear removes the row from the inventory (it is
// not in newBindingIndexSet, so it is not carried forward).
func (m *Manager) clearStaleBindingRowsLocked(bindingsMap ctrlMapUpdater, newBindingIndices []uint32, newBindingIndexSet map[uint32]struct{}) []uint32 {
	var zeroBinding userspaceBindingValue
	for _, idx := range m.lastBindingIndices {
		if _, keep := newBindingIndexSet[idx]; keep {
			continue
		}
		if err := bindingsMap.Update(idx, zeroBinding, ebpf.UpdateAny); err != nil {
			slog.Warn("userspace: failed to clear stale binding entry; retaining in retry inventory",
				"idx", idx, "err", err)
			if _, seen := newBindingIndexSet[idx]; !seen {
				newBindingIndexSet[idx] = struct{}{}
				newBindingIndices = append(newBindingIndices, idx)
			}
			continue
		}
	}
	return newBindingIndices
}

// mergeBindingIndices preserves the previous retry inventory and records rows
// written before an apply error. A failed status pass cannot safely clear old
// rows, while successful partial writes must remain addressable for teardown.
func mergeBindingIndices(previous, current []uint32) []uint32 {
	seen := make(map[uint32]struct{}, len(previous)+len(current))
	merged := make([]uint32, 0, len(previous)+len(current))
	for _, idx := range previous {
		if _, ok := seen[idx]; ok {
			continue
		}
		seen[idx] = struct{}{}
		merged = append(merged, idx)
	}
	for _, idx := range current {
		if _, ok := seen[idx]; ok {
			continue
		}
		seen[idx] = struct{}{}
		merged = append(merged, idx)
	}
	return merged
}

// clearAllBindingRowsLocked zeroes every userspace_bindings row recorded in
// m.lastBindingIndices and forgets the inventory. It is the fail-closed
// teardown primitive (#5486): when ctrl-disable cannot be verified before
// worker/UMEM teardown, this leaves the XDP shim with no READY slot to
// redirect to, so no packet can reach a soon-dead XSK fd. It mirrors the
// bootstrap zero-all used by the initial map program. Best-effort: a per-row
// Update failure on the teardown path is not fatal (the helper is stopping),
// but the inventory is always niled so a fresh apply re-establishes rows.
func (m *Manager) clearAllBindingRowsLocked() {
	bindingsMap := m.bpfShim.Map(mapNameUserspaceBindings)
	if bindingsMap == nil {
		m.lastBindingIndices = nil
		return
	}
	var zeroBinding userspaceBindingValue
	for _, idx := range m.lastBindingIndices {
		_ = bindingsMap.Update(idx, zeroBinding, ebpf.UpdateAny)
	}
	m.lastBindingIndices = nil
}
func appendBindingIndex(indices []uint32, idx uint32) []uint32 {
	for _, existing := range indices {
		if existing == idx {
			return indices
		}
	}
	return append(indices, idx)
}

// userspaceCounterSnapshot holds cumulative counter totals from the helper,
// used to compute deltas between status polls.

// degradedPathReasonNames maps BPF array index to a human-readable name.
// Must stay in sync with USERSPACE_FALLBACK_REASON_* in userspace-xdp/src/lib.rs.
var degradedPathReasonNames = [23]string{
	0: "ctrl_disabled",
	1: "parse_fail",
	2: "binding_missing",
	3: "binding_not_ready",
	4: "heartbeat_missing",
	5: "heartbeat_stale",
	// #17248: reserved ABI slot; the shim no longer emits this reason.
	6:  "icmp",
	7:  "early_filter",
	8:  "adjust_meta",
	9:  "meta_bounds",
	10: "redirect_err",
	11: "interface_nat_no_session",
	// #17248: reserved ABI slot; the shim no longer emits this reason.
	12: "no_session",
	13: "strict_drop",
	14: "pass_to_kernel",
	15: "transit_drop",
	16: "qinq_drop",
	17: "stag_drop",
	18: "tagged_only_local_drop",
	19: "land_drop",
	20: "land_alarm",
	21: "host_screen_drop",
	22: "host_screen_alarm",
}

// readDegradedPathStatsLocked reads retained-shim degraded-path counters and
// returns a map of reason name -> cumulative count. Entries with zero count are
// omitted.
//
// The pinned BPF map name remains userspace_fallback_stats as an internal
// mixed-version compatibility exception. Operator-facing Go status, JSON, and
// docs must use degraded-path terminology instead.
func (m *Manager) readDegradedPathStatsLocked() map[string]uint64 {
	statsMap := m.perCPUStatsMapLocked(mapNameUserspaceShimDegradedStats)
	if statsMap == nil {
		return nil
	}
	result := make(map[string]uint64)
	for i := uint32(0); i < uint32(len(degradedPathReasonNames)); i++ {
		// #4113 (F13): userspace_fallback_stats is a PER-CPU array. A per-CPU
		// map lookup returns one value per possible CPU, which we sum to get
		// the cumulative count for this reason. Reading into a single uint64
		// would fail (per-CPU maps require a slice destination).
		var perCPU []uint64
		if err := statsMap.Lookup(i, &perCPU); err != nil {
			continue
		}
		var val uint64
		for _, v := range perCPU {
			val += v
		}
		if val == 0 {
			continue
		}
		name := degradedPathReasonNames[i]
		if name == "" {
			name = fmt.Sprintf("reason_%d", i)
		}
		result[name] = val
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

// xdpBranchArmNames maps the #16241 per-arm hit-counter array index to a
// human-readable arm name. Must stay in sync with USERSPACE_BRANCH_ARM_*
// in userspace-xdp/src/lib.rs (index order is dispatch order there); the
// agreement test in xdp_branch_stats_16241_test.go reads the shim
// constants and requires this table to match index-for-index, so adding
// an arm in Rust enrols it here automatically.
var xdpBranchArmNames = [28]string{
	0:  "l2_parse_fail",
	1:  "non_ip_pass",
	2:  "qinq_drop",
	3:  "stag_drop",
	4:  "non_adjudicated_pass",
	5:  "l3_parse_fail",
	6:  "tagged_only_local_drop",
	7:  "land_drop",
	8:  "binding_not_ready",
	9:  "wg_steer",
	10: "early_filter",
	11: "session_hit_redirect",
	12: "session_hit_pass_kernel",
	13: "session_miss_nat_ndp",
	14: "session_miss_icmp_nat_local",
	15: "session_miss_local",
	16: "session_miss_ifnat_kernel_tunnel",
	17: "session_miss_ifnat_redirect",
	18: "session_miss_redirect",
	19: "gre_inner_pass_kernel",
	20: "fragment_redirect",
	21: "redirect",
	22: "redirect_err",
	23: "adjust_meta_fail",
	24: "meta_bounds_fail",
	25: "ctrl_disabled_drop",
	26: "ctrl_disabled_local",
	27: "session_miss_proxy_ndp",
}

// readXDPBranchStatsLocked reads the #16241 per-arm hit counters and
// returns arm name -> cumulative count (summed across CPUs, zero arms
// omitted). Counting in the shim is gated on the TRACE ctrl flag, so when
// tracing is disabled (#20887) we short-circuit before touching the BPF map
// and return nil — zero per-CPU lookups and no stale trace counters.
func (m *Manager) readXDPBranchStatsLocked() map[string]uint64 {
	if !m.xdpTraceEnabledLocked() {
		return nil
	}
	statsMap := m.perCPUStatsMapLocked(mapNameUserspaceShimBranchStats)
	if statsMap == nil {
		return nil
	}
	result := make(map[string]uint64)
	for i := uint32(0); i < uint32(len(xdpBranchArmNames)); i++ {
		// Per-CPU array (#4113 shape): sum across CPUs.
		var perCPU []uint64
		if err := statsMap.Lookup(i, &perCPU); err != nil {
			continue
		}
		var val uint64
		for _, v := range perCPU {
			val += v
		}
		if val == 0 {
			continue
		}
		name := xdpBranchArmNames[i]
		if name == "" {
			name = fmt.Sprintf("arm_%d", i)
		}
		result[name] = val
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

// entryProgramsLocked returns a map of ifindex -> attached XDP program name
// by inspecting the bpfShim dataplane manager's link state.
// Note: VLAN sub-interfaces are skipped during userspace-shim swaps and may
// retain the parent's program; they are excluded from this map.
func (m *Manager) entryProgramsLocked() map[int]string {
	// #6740: ONE guarded accessor rather than three unsynchronised reads.
	//
	// This ran at 1 Hz and used to range the shim's LIVE xdpLinks map, index
	// its exported VlanSubInterfaces map and read the entry-program name
	// separately — while CompileUserspaceShim / AttachXDP / DetachXDP mutated
	// those maps underneath. A concurrent Go map read+write is a fatal
	// runtime.throw, so the status poll could kill the daemon outright.
	//
	// XDPEntryPrograms takes the shim's m.mu once and applies the VLAN skip
	// against the same instant it read the link set, so this path no longer
	// touches the manager's maps at all.
	return m.bpfShim.XDPEntryPrograms()
}

// syncIngressIfaceMapLocked reconciles userspace_ingress_ifaces to the ingress
// set the snapshot adjudicates, and maintains m.lastIngressIfaces — the delete
// inventory the reap loop below rescans.
//
// #6537: the inventory is recorded on EVERY exit, not only the all-succeeded
// one. Within a process it is the record of which rows exist in the BPF map,
// and the reap loop only ever revisits ifindexes named in it, so a row that is
// installed but never recorded is permanently unreachable: when its interface
// later drops out of the config nothing deletes it, and the XDP shim keeps
// redirecting that interface's traffic to userspace. Recording it only when no
// retry is needed wrote the debt down exactly when there was none — the same
// shape #5697 fixed for the stale userspace_bindings clears
// (clearStaleBindingRowsLocked).
//
// #6784: "within a process" is the load-bearing qualifier, and before #6784 it
// was missing — the comment claimed the inventory was the SOLE record of the
// map's rows. It is not: userspace_ingress_ifaces is PinByName-pinned at
// /sys/fs/bpf/xpf, so its rows outlive xpfd while the inventory is an ordinary
// Manager field that starts nil. A daemon restart therefore reaped nothing on
// its first pass — the loop below scanned an empty `prior` — and any ifindex
// that dropped out of the config while xpfd was down (or whose interface was
// deleted and its ifindex reused) stayed in the map with the shim still
// treating it as an ingress interface. adoptIngressInventoryLocked closes that
// by enumerating the pinned map ONCE per Manager before the inventory is read,
// so the reap has a truthful starting set. The sibling classifier maps already
// worked this way — syncLocalAddressMapsLocked and
// syncInterfaceNATAddressMapsLocked prune by iterating the MAP rather than an
// in-process list — so this makes ingress consistent with them rather than
// inventing a mechanism.
//
// On an early return the inventory becomes prior ∪ installed: the prior entries
// are kept because a failed (or not-yet-attempted) delete still has to be
// retried, and the entries installed on this pass are added because they are
// now live rows. On a clean pass it is exactly newIngress — every prior entry
// not in the new set was successfully deleted, so carrying it would make the
// reap loop rescan keys that are already gone.
func (m *Manager) syncIngressIfaceMapLocked(snapshot *ConfigSnapshot) error {
	ifaceMap := m.bpfShim.Map(mapNameUserspaceIngressIfaces)
	if ifaceMap == nil {
		return errors.New("userspace_ingress_ifaces map not loaded")
	}
	domainMap := m.bpfShim.Map(mapNameUserspaceIngressDomains)
	if domainMap == nil {
		return errors.New("userspace_ingress_domains_vlan map not loaded")
	}
	if err := m.adoptIngressInventoryLocked(ifaceMap); err != nil {
		return fmt.Errorf("adopt userspace_ingress_ifaces inventory: %w", err)
	}
	newIngress := buildUserspaceIngressIfindexes(snapshot)
	taggedOnly := buildUserspaceTaggedOnlyIngressIfindexes(snapshot)
	bridgePorts := buildUserspaceBridgeDomainIngressIfindexes(snapshot)
	qinqEnabled := buildUserspaceQinQIngressIfindexes(snapshot)
	prior := m.lastIngressIfaces
	// installed starts as a copy of the new plan: the prune-first
	// order (#16689) deletes stale rows before any install, so a
	// prune failure returns before the install loop runs, and
	// retainDebt must still record the rows this pass intended to
	// write or a later reap cannot reach a row a subsequent partial
	// pass installs (#6537). The install loop below only writes; it
	// does not append again.
	installed := make([]uint32, len(newIngress))
	copy(installed, newIngress)
	retainDebt := func() {
		m.lastIngressIfaces = mergeIngressInventory(prior, installed)
	}
	newIngressSet := make(map[uint32]struct{}, len(newIngress))
	for _, ifindex := range newIngress {
		newIngressSet[ifindex] = struct{}{}
	}
	// #16689: prune stale ingress-iface rows before installing new
	// ones, so the bounded ingress-ifaces hash also never needs
	// len(current union desired) rows during a re-plan. Stale domain
	// rows are pruned first inside syncIngressDomainMapLocked
	// itself, before that sync writes any new domain row, so peak
	// domain occupancy is likewise bounded by the larger plan.
	for _, k := range prior {
		if _, keep := newIngressSet[k]; keep {
			continue
		}
		if err := ifaceMap.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			retainDebt()
			return fmt.Errorf("delete userspace_ingress_ifaces %d: %w", k, err)
		}
	}
	for _, ifindex := range newIngress {
		flags := userspaceIngressIfaceFlagAdjudicated
		if _, ok := taggedOnly[ifindex]; ok {
			flags |= userspaceIngressIfaceFlagTaggedOnly
		}
		if _, ok := bridgePorts[ifindex]; ok {
			flags |= userspaceIngressIfaceFlagBridgeDomain
		}
		if _, ok := qinqEnabled[ifindex]; ok {
			flags |= userspaceIngressIfaceFlagQinQEnabled
		}
		if err := ifaceMap.Update(ifindex, flags, ebpf.UpdateAny); err != nil {
			retainDebt()
			return fmt.Errorf("update userspace_ingress_ifaces %d: %w", ifindex, err)
		}
	}
	if err := m.syncIngressIfaceFastMapLocked(prior, newIngress, newIngressSet, taggedOnly, bridgePorts, qinqEnabled); err != nil {
		retainDebt()
		return err
	}
	if err := m.syncIngressDomainMapLocked(domainMap, buildUserspaceIngressDomainEntries(snapshot)); err != nil {
		retainDebt()
		return err
	}
	m.lastIngressIfaces = newIngress
	return nil
}

// syncIngressIfaceFastMapLocked mirrors low-ifindex rows into the L1-hot
// userspace_ingress_ifaces_fast Array map (bit 7 = populated valid bit).
// When the map is absent (e.g. minimal unit-test fixtures), it no-ops cleanly
// and the shim falls back to the sparse userspace_ingress_ifaces HashMap.
func (m *Manager) syncIngressIfaceFastMapLocked(
	prior []uint32,
	newIngress []uint32,
	newIngressSet map[uint32]struct{},
	taggedOnly map[uint32]struct{},
	bridgePorts map[uint32]struct{},
	qinqEnabled map[uint32]struct{},
) error {
	fastMap := m.bpfShim.Map(mapNameUserspaceIngressIfacesFast)
	if fastMap == nil {
		return nil
	}
	maxEntries := fastMap.MaxEntries()
	if maxEntries > userspaceIngressIfaceFastMaxEntries {
		maxEntries = userspaceIngressIfaceFastMaxEntries
	}
	if !m.ingressFastInitialized {
		for idx := uint32(0); idx < maxEntries; idx++ {
			val := userspaceIngressIfaceFastValid
			if _, ok := newIngressSet[idx]; ok {
				val |= userspaceIngressIfaceFlagAdjudicated
				if _, tagged := taggedOnly[idx]; tagged {
					val |= userspaceIngressIfaceFlagTaggedOnly
				}
				if _, bridged := bridgePorts[idx]; bridged {
					val |= userspaceIngressIfaceFlagBridgeDomain
				}
				if _, qinq := qinqEnabled[idx]; qinq {
					val |= userspaceIngressIfaceFlagQinQEnabled
				}
			}
			if err := fastMap.Update(idx, val, ebpf.UpdateAny); err != nil {
				return fmt.Errorf("init userspace_ingress_ifaces_fast %d: %w", idx, err)
			}
		}
		m.ingressFastInitialized = true
		return nil
	}
	for _, k := range prior {
		if k >= maxEntries {
			continue
		}
		if _, keep := newIngressSet[k]; keep {
			continue
		}
		if err := fastMap.Update(k, userspaceIngressIfaceFastValid, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("clear userspace_ingress_ifaces_fast %d: %w", k, err)
		}
	}
	for _, ifindex := range newIngress {
		if ifindex >= maxEntries {
			continue
		}
		val := userspaceIngressIfaceFastValid | userspaceIngressIfaceFlagAdjudicated
		if _, tagged := taggedOnly[ifindex]; tagged {
			val |= userspaceIngressIfaceFlagTaggedOnly
		}
		if _, bridged := bridgePorts[ifindex]; bridged {
			val |= userspaceIngressIfaceFlagBridgeDomain
		}
		if _, qinq := qinqEnabled[ifindex]; qinq {
			val |= userspaceIngressIfaceFlagQinQEnabled
		}
		if err := fastMap.Update(ifindex, val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update userspace_ingress_ifaces_fast %d: %w", ifindex, err)
		}
	}
	return nil
}

// adoptIngressInventoryLocked folds the rows actually present in the pinned
// userspace_ingress_ifaces map into m.lastIngressIfaces, ONCE per Manager
// (#6784).
//
// WHY THIS IS NEEDED AT ALL. Session state is retained across a helper/daemon
// restart deliberately — that is how HA continuity survives one. The classifier
// maps are retained by the same PinByName mechanism, but NOT for the same
// reason: nothing about a classifier row is worth preserving across a config
// reload, and unlike sessions there is no code that rebuilds an inventory for
// them. So a fresh Manager inherits rows it never wrote and cannot name, and
// the reap loop — which only ever revisits ifindexes the inventory names —
// silently reaps nothing on its first pass.
//
// That matters because the row is not inert. The XDP shim reads this map on
// EVERY packet (userspace-xdp/src/lib.rs: `USERSPACE_INGRESS_IFACES.get(
// &ingress_ifindex)`) and a present row with the adjudicated bit set is what
// diverts the packet away from `cpumap_or_pass` into the AF_XDP redirect path.
// A stale row for an interface that dropped out of the config therefore does
// not merely leak — it keeps steering that interface's traffic, and this map
// is the gate every later binding/XSK stage sits behind.
//
// UNION, not replace. The adopted set is merged with whatever the inventory
// already holds rather than overwriting it, so adoption can never DROP a #6537
// retry debt recorded before the first sync completed. Adoption is recorded
// only after a successful enumeration, so a failed scan retries on the next
// pass instead of latching a partial view.
//
// Only rows the SHIM ACTS ON are adopted — those with the adjudicated bit set.
// An absent row or a value without that bit takes cpumap_or_pass, exactly as
// before #12055. The Go sync writes bit 1 for ordinary ingress and bits 1|2
// when VID 0 has no configured VLAN identity; bit 2 carries tagged-only scope
// to the shim without changing the map's one-byte ABI. The Rust helper never
// touches this map; the shim only reads it.
//
// The filter also makes adoption correct independent of the map's DENSITY
// rather than by assuming a HashMap. Enumerating a dense map — an Array, where
// every index is present — would otherwise adopt every slot as a live row and
// send the reap loop into Delete calls that an Array rejects with EINVAL.
// Keying on the value the shim reads is the property that actually matters, and
// it holds for either shape.
//
// An enumeration failure is returned to the caller and is FATAL, matching the
// established treatment of a classifier-map iteration failure in
// syncLocalAddressMapsLocked / syncInterfaceNATAddressMapsLocked: if the map's
// contents cannot be established, the reap cannot be trusted, and the caller
// (syncUserspaceClassifierMapsFailClosedLocked) drives ctrl to Enabled=0 so the
// shim stops redirecting transit rather than running against a classifier no
// one can account for.
func (m *Manager) adoptIngressInventoryLocked(ifaceMap *ebpf.Map) error {
	if m.ingressInventoryAdopted {
		return nil
	}
	var (
		key uint32
		val uint8
	)
	present := make([]uint32, 0, len(m.lastIngressIfaces))
	iter := ifaceMap.Iterate()
	for iter.Next(&key, &val) {
		if val&userspaceIngressIfaceFlagAdjudicated == 0 {
			// Inert: the shim reads this exactly as it reads an absent row.
			continue
		}
		present = append(present, key)
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterate userspace_ingress_ifaces: %w", err)
	}
	m.lastIngressIfaces = mergeIngressInventory(m.lastIngressIfaces, present)
	m.ingressInventoryAdopted = true
	return nil
}

// mergeIngressInventory returns the union of the prior userspace_ingress_ifaces
// delete inventory and the rows installed on an interrupted pass, preserving
// prior order and de-duplicating (#6537).
//
// It is only reached on an error path, so it allocates a fresh slice rather
// than appending into prior: prior may alias the caller's newIngress from an
// earlier successful sync, and growing it in place would mutate an inventory
// another reader still holds.
func mergeIngressInventory(prior, installed []uint32) []uint32 {
	merged := make([]uint32, 0, len(prior)+len(installed))
	seen := make(map[uint32]struct{}, len(prior)+len(installed))
	for _, src := range [][]uint32{prior, installed} {
		for _, k := range src {
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			merged = append(merged, k)
		}
	}
	return merged
}

func (m *Manager) syncLocalAddressMapsLocked(snapshot *ConfigSnapshot) error {
	desiredV4, desiredV6, enumComplete := m.buildDesiredLocalAddressSets(snapshot)
	if err := checkLocalAddressCapacity(len(desiredV4), len(desiredV6)); err != nil {
		return err
	}
	return m.syncLocalAddressMapsWithSetsLocked(desiredV4, desiredV6, enumComplete)
}

// syncLocalAddressMapsWithSetsLocked writes an already-built (and, #9646,
// capacity-checked) local-address set into userspace_local_v4/v6.
func (m *Manager) syncLocalAddressMapsWithSetsLocked(
	desiredV4 map[userspaceLocalV4Key]struct{},
	desiredV6 map[userspaceShimLocalV6Key]struct{},
	enumComplete bool,
) error {
	localV4Map := m.bpfShim.Map(mapNameUserspaceLocalV4)
	if localV4Map == nil {
		return errors.New("userspace_local_v4 map not loaded")
	}
	localV6Map := m.bpfShim.Map(mapNameUserspaceLocalV6)
	if localV6Map == nil {
		return errors.New("userspace_local_v6 map not loaded")
	}

	// A transient netlink AddrList failure (or interrupted dump) makes the
	// desired set non-authoritative: retain existing keys and only add.
	bloomMap := m.bpfShim.Map(mapNameUserspaceLocalBloom)
	desiredBloom := buildUserspaceLocalBloom(desiredV4, desiredV6)
	var oldBloom userspaceLocalBloomValue
	if bloomMap != nil {
		if err := bloomMap.Lookup(uint32(0), &oldBloom); err != nil {
			return fmt.Errorf("lookup userspace_local_bloom: %w", err)
		}
		// Publish the union of old and new bloom bits BEFORE mutating
		// userspace_local_v4/v6 on BOTH incomplete-enum and complete-enum
		// paths so newly added local IPs are already covered while existing
		// rows are retained or pruned. If the bloom has never been populated
		// from a complete enumeration (Populated == 0), keep it unpopulated
		// until a complete enumeration finishes below.
		if oldBloom.Populated != 0 {
			unionBloom := desiredBloom
			for i := range unionBloom.Words {
				unionBloom.Words[i] |= oldBloom.Words[i]
			}
			if err := bloomMap.Update(uint32(0), unionBloom, ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update userspace_local_bloom (union): %w", err)
			}
		}
	}
	if !enumComplete {
		for key := range desiredV4 {
			if err := localV4Map.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update userspace_local_v4 %08x: %w", key, err)
			}
		}
		for key := range desiredV6 {
			if err := localV6Map.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update userspace_local_v6 %+v: %w", key, err)
			}
		}
		m.mapsSyncTelemetry.localAddrPruneSkipped.Add(1)
		slog.Warn("userspace local-address sync: netlink AddrList enumeration incomplete; " +
			"skipping stale-key prune to avoid removing VRRP VIP/local keys from " +
			"userspace_local_v4/v6 (will reconcile on the next complete enumeration)")
		return nil
	}
	// On a complete enumeration the desired set is authoritative. Prune stale
	// keys before adding replacements so map occupancy never exceeds max_entries.
	if err := pruneLocalAddressKeys(localV4Map, localV6Map, desiredV4, desiredV6); err != nil {
		return err
	}
	if bloomMap != nil {
		if err := bloomMap.Update(uint32(0), desiredBloom, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update userspace_local_bloom: %w", err)
		}
		m.localBloomSynced = true
	}
	return nil
}

func pruneLocalAddressKeys(
	localV4Map, localV6Map *ebpf.Map,
	desiredV4 map[userspaceLocalV4Key]struct{},
	desiredV6 map[userspaceShimLocalV6Key]struct{},
) error {
	var (
		localV4Key userspaceLocalV4Key
		localV4Val uint8
	)
	localV4Iter := localV4Map.Iterate()
	var staleLocalV4Keys []userspaceLocalV4Key
	for localV4Iter.Next(&localV4Key, &localV4Val) {
		if _, keep := desiredV4[localV4Key]; !keep {
			staleLocalV4Keys = append(staleLocalV4Keys, localV4Key)
		}
	}
	if err := localV4Iter.Err(); err != nil {
		return fmt.Errorf("iterate userspace_local_v4: %w", err)
	}
	if err := reconcileAddressMapKeys(staleLocalV4Keys, desiredV4,
		func(key userspaceLocalV4Key) error {
			if err := localV4Map.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("delete userspace_local_v4 %+v: %w", key, err)
			}
			return nil
		},
		func(key userspaceLocalV4Key) error {
			if err := localV4Map.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update userspace_local_v4 %+v: %w", key, err)
			}
			return nil
		}); err != nil {
		return err
	}

	var (
		localV6Key userspaceShimLocalV6Key
		localV6Val uint8
	)
	localV6Iter := localV6Map.Iterate()
	var staleLocalV6Keys []userspaceShimLocalV6Key
	for localV6Iter.Next(&localV6Key, &localV6Val) {
		if _, keep := desiredV6[localV6Key]; !keep {
			staleLocalV6Keys = append(staleLocalV6Keys, localV6Key)
		}
	}
	if err := localV6Iter.Err(); err != nil {
		return fmt.Errorf("iterate userspace_local_v6: %w", err)
	}
	if err := reconcileAddressMapKeys(staleLocalV6Keys, desiredV6,
		func(key userspaceShimLocalV6Key) error {
			if err := localV6Map.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("delete userspace_local_v6 %+v: %w", key, err)
			}
			return nil
		},
		func(key userspaceShimLocalV6Key) error {
			if err := localV6Map.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update userspace_local_v6 %+v: %w", key, err)
			}
			return nil
		}); err != nil {
		return err
	}
	return nil
}

// reconcileAddressMapKeys removes stale keys before adding desired keys. The
// ordering keeps replacement occupancy within fixed-capacity hash maps.
func reconcileAddressMapKeys[K comparable](
	stale []K,
	desired map[K]struct{},
	deleteKey func(K) error,
	updateKey func(K) error,
) error {
	for _, key := range stale {
		if err := deleteKey(key); err != nil {
			return err
		}
	}
	for key := range desired {
		if err := updateKey(key); err != nil {
			return err
		}
	}
	return nil
}

// addrListHook mirrors netlink.AddrList so tests can inject a transient
// enumeration failure through the Manager (#3924).
type addrListHook func(link netlink.Link, family int) ([]netlink.Addr, error)

// addrListForLocalSync enumerates addresses for the local-address map
// reconcile, dispatching to the test hook when one is installed and to
// netlink.AddrList otherwise.
func (m *Manager) addrListForLocalSync(link netlink.Link, family int) ([]netlink.Addr, error) {
	if m.addrListForLocalSyncHook != nil {
		return m.addrListForLocalSyncHook(link, family)
	}
	return netlink.AddrList(link, family)
}

// buildDesiredLocalAddressSets returns the desired userspace_local_v4/v6
// key sets and reports whether the kernel-address enumeration was
// COMPLETE. enumComplete is false when any netlink AddrList family dump
// failed — in that case the returned sets are non-authoritative (they may
// be missing kernel-owned VIP addresses), so the caller MUST NOT prune
// existing map keys against them (#3924). Config-derived entries are
// always present regardless of enumeration outcome.
func (m *Manager) buildDesiredLocalAddressSets(snapshot *ConfigSnapshot) (desiredV4 map[userspaceLocalV4Key]struct{}, desiredV6 map[userspaceShimLocalV6Key]struct{}, enumComplete bool) {
	excludedV4, excludedV6 := buildNATTranslatedLocalAddressExclusions(snapshot)
	return m.buildDesiredLocalAddressSetsWithExclusions(snapshot, excludedV4, excludedV6)
}

func (m *Manager) buildDesiredLocalAddressSetsWithExclusions(snapshot *ConfigSnapshot, excludedV4 map[userspaceLocalV4Key]bool, excludedV6 map[userspaceShimLocalV6Key]bool) (desiredV4 map[userspaceLocalV4Key]struct{}, desiredV6 map[userspaceShimLocalV6Key]struct{}, enumComplete bool) {
	desiredV4 = make(map[userspaceLocalV4Key]struct{})
	desiredV6 = make(map[userspaceShimLocalV6Key]struct{})
	for _, entry := range buildLocalAddressEntriesWithExclusions(snapshot, excludedV4, excludedV6) {
		if entry.v4 {
			desiredV4[userspaceLocalV4Key{Domain: entry.domain, Addr: entry.v4Key}] = struct{}{}
			continue
		}
		desiredV6[userspaceShimLocalV6Key{Domain: entry.domain, Addr: entry.v6Key.Addr}] = struct{}{}
	}
	// Also add kernel addresses (VIPs added by VRRP) that aren't in the
	// config snapshot. Without this, the XDP shim doesn't recognize VIP
	// destinations as local and redirects them to XSK instead of the kernel.
	// Use AddrList(nil, ...) to enumerate ALL addresses on the system.
	//
	// A failed family dump means the enumeration is INCOMPLETE: record it
	// via enumComplete so the caller skips the destructive prune. We still
	// accumulate whatever the surviving family dump returned (adding is
	// safe — only pruning against a partial set is dangerous).
	enumComplete = true
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		addrs, err := m.addrListForLocalSync(nil, family)
		if err != nil {
			enumComplete = false
			continue
		}
		for _, addr := range addrs {
			ip := addr.IP
			if ip == nil {
				continue
			}
			domain, known := localAddressRoutingDomain(snapshot, addr.LinkIndex)
			if !known {
				continue
			}
			if v4 := ip.To4(); v4 != nil && family == netlink.FAMILY_V4 {
				key := binary.BigEndian.Uint32(v4)
				if !excludedV4[userspaceLocalV4Key{Domain: domain, Addr: key}] {
					desiredV4[userspaceLocalV4Key{Domain: domain, Addr: key}] = struct{}{}
				}
			} else if v6 := ip.To16(); v6 != nil && family == netlink.FAMILY_V6 {
				var key [16]byte
				copy(key[:], v6)
				if !excludedV6[userspaceShimLocalV6Key{Domain: domain, Addr: key}] {
					desiredV6[userspaceShimLocalV6Key{Domain: domain, Addr: key}] = struct{}{}
				}
			}
		}
	}
	return desiredV4, desiredV6, enumComplete
}

func (m *Manager) syncInterfaceNATAddressMapsLocked(snapshot *ConfigSnapshot) error {
	excludedV4, excludedV6 := buildNATTranslatedLocalAddressExclusions(snapshot)
	desiredV4, desiredV6, rstV4, rstV6 := buildDesiredInterfaceNATAddressSetsWithExclusions(snapshot, excludedV4, excludedV6)
	return m.syncInterfaceNATAddressMapsWithSetsLocked(desiredV4, desiredV6, rstV4, rstV6)
}

func (m *Manager) syncInterfaceNATAddressMapsWithSetsLocked(
	desiredV4 map[userspaceLocalV4Key]struct{},
	desiredV6 map[userspaceLocalV6Key]struct{},
	rstV4, rstV6 []netip.Addr,
) error {
	natV4Map := m.bpfShim.Map(mapNameUserspaceInterfaceNATv4)
	if natV4Map == nil {
		return errors.New("userspace_interface_nat_v4_domain map not loaded")
	}
	natV6Map := m.bpfShim.Map(mapNameUserspaceInterfaceNATv6)
	if natV6Map == nil {
		return errors.New("userspace_interface_nat_v6_domain map not loaded")
	}
	if err := checkInterfaceNATAddressCapacity(len(desiredV4), len(desiredV6)); err != nil {
		return err
	}
	if err := pruneNATAddressKeys(natV4Map, natV6Map, desiredV4, desiredV6); err != nil {
		return err
	}

	slices.SortFunc(rstV4, netip.Addr.Compare)
	slices.SortFunc(rstV6, netip.Addr.Compare)
	// Install RST suppression rules. Retry immediately on address changes,
	// and periodically retry unchanged failed installs so a transient
	// startup failure does not leave the node permanently unprotected.
	now := time.Now()
	if shouldAttemptRSTSuppression(
		now,
		rstV4,
		rstV6,
		m.lastRSTv4,
		m.lastRSTv6,
		m.lastRSTAttempt,
		m.lastRSTInstallOK,
	) {
		if err := xpfnft.InstallRSTSuppression(rstV4, rstV6); err != nil {
			slog.Warn("userspace: RST suppression unavailable (nftables error, non-fatal)", "err", err)
			m.lastRSTInstallOK = false
			m.mapsSyncTelemetry.rstSuppressionFailures.Add(1)
		} else {
			m.lastRSTInstallOK = true
		}
		m.lastRSTAttempt = now
		m.lastRSTv4 = slices.Clone(rstV4)
		m.lastRSTv6 = slices.Clone(rstV6)
	}
	return nil
}

func pruneNATAddressKeys(
	natV4Map, natV6Map *ebpf.Map,
	desiredV4 map[userspaceLocalV4Key]struct{},
	desiredV6 map[userspaceLocalV6Key]struct{},
) error {
	var v4Key userspaceLocalV4Key
	var v4Val uint8
	v4Iter := natV4Map.Iterate()
	var staleV4 []userspaceLocalV4Key
	for v4Iter.Next(&v4Key, &v4Val) {
		if _, keep := desiredV4[v4Key]; !keep {
			staleV4 = append(staleV4, v4Key)
		}
	}
	if err := v4Iter.Err(); err != nil {
		return fmt.Errorf("iterate userspace_interface_nat_v4_domain: %w", err)
	}
	if err := reconcileAddressMapKeys(staleV4, desiredV4,
		func(key userspaceLocalV4Key) error {
			if err := natV4Map.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("delete userspace_interface_nat_v4_domain %+v: %w", key, err)
			}
			return nil
		},
		func(key userspaceLocalV4Key) error {
			if err := natV4Map.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update userspace_interface_nat_v4_domain %+v: %w", key, err)
			}
			return nil
		}); err != nil {
		return err
	}

	var v6Key userspaceLocalV6Key
	var v6Val uint8
	v6Iter := natV6Map.Iterate()
	var staleV6 []userspaceLocalV6Key
	for v6Iter.Next(&v6Key, &v6Val) {
		if _, keep := desiredV6[v6Key]; !keep {
			staleV6 = append(staleV6, v6Key)
		}
	}
	if err := v6Iter.Err(); err != nil {
		return fmt.Errorf("iterate userspace_interface_nat_v6_domain: %w", err)
	}
	if err := reconcileAddressMapKeys(staleV6, desiredV6,
		func(key userspaceLocalV6Key) error {
			if err := natV6Map.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("delete userspace_interface_nat_v6_domain %+v: %w", key, err)
			}
			return nil
		},
		func(key userspaceLocalV6Key) error {
			if err := natV6Map.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update userspace_interface_nat_v6_domain %+v: %w", key, err)
			}
			return nil
		}); err != nil {
		return err
	}
	return nil
}

// #16660: the v6 proxy-NDP target set for the shim, keyed by the routing
// domain of the interface each proxy entry is configured on. The source
// of truth is the same `security nat proxy-arp`/`proxy-ndp` set that
// ReconcileProxyARP installs as kernel pneigh entries: an address the
// kernel answers for on that interface's netdev must also be recognised
// by the shim on ingress in that netdev's domain, or the NS never
// reaches the kernel there. IPv6 only — IPv4 proxy-ARP is answered by
// the userspace responder (#8621), not the kernel. Entries whose
// interface has no snapshot row (or is admin-disabled) contribute
// nothing: there is no domain to key them under, and guessing domain 0
// would pass NDP in a foreign domain. Parse failures are skipped
// exactly as the installer skips them.
// #17742: clustered proxy entries are filtered by the manager's live
// local-primary provider using one Config.RefRGIndexFor index, the
// precomputed form of the config ownership resolver used by the installer.
// This avoids publishing shim targets for an RG the local node does not own;
// unknown ownership keeps the installer's existing fail-open behavior.
//
// #17743: proxy entries and snapshot rows can spell one kernel interface
// differently. Resolve both through the same config resolver as the kernel
// installer; resolve snapshot names once because each call builds tunnel data.
func buildDesiredProxyNDPAddressSets(snapshot *ConfigSnapshot, primary RGPrimaryProvider) map[userspaceLocalV6Key]struct{} {
	desired := make(map[userspaceLocalV6Key]struct{})
	if snapshot == nil || snapshot.Config == nil {
		return desired
	}
	cfg := snapshot.Config
	var refRG *config.RefRGIndex
	if cfg.Chassis.Cluster != nil && primary != nil && len(cfg.Security.NAT.ProxyARP) > 0 {
		refRG = cfg.RefRGIndexFor()
	}
	interfaceKernelNames := make([]string, len(snapshot.Interfaces))
	for i, iface := range snapshot.Interfaces {
		interfaceKernelNames[i] = snapshot.Config.ResolveKernelIfName(iface.Name)
	}
	for _, entry := range cfg.Security.NAT.ProxyARP {
		if entry == nil {
			continue
		}
		if refRG != nil {
			if rgID, owned := refRG.Lookup(entry.Interface); owned && rgID > 0 {
				localPrimary, known := primary(rgID)
				if known && !localPrimary {
					continue
				}
			}
		}
		entryKernel := snapshot.Config.ResolveKernelIfName(entry.Interface)
		if entryKernel == "" {
			continue
		}
		for i, iface := range snapshot.Interfaces {
			if iface.AdminDisabled || isManagementVRFInterface(iface) || interfaceKernelNames[i] != entryKernel {
				continue
			}
			for _, cidr := range entry.Addresses {
				prefix, err := netip.ParsePrefix(cidr)
				if err != nil {
					continue
				}
				addr := prefix.Addr().Unmap()
				if !addr.Is6() || addr.Is4In6() {
					continue
				}
				desired[userspaceLocalV6Key{Domain: iface.RoutingDomain, Addr: addr.As16()}] = struct{}{}
			}
		}
	}
	return desired
}

func (m *Manager) syncProxyNDPAddressMapsWithSetsLocked(desiredV6 map[userspaceLocalV6Key]struct{}) error {
	proxyMap := m.bpfShim.Map(mapNameUserspaceProxyNDPv6)
	if proxyMap == nil {
		return errors.New("userspace_proxy_ndp_v6_domain map not loaded")
	}
	if err := checkProxyNDPAddressCapacity(len(desiredV6)); err != nil {
		return err
	}
	var key userspaceLocalV6Key
	var val uint8
	iter := proxyMap.Iterate()
	var stale []userspaceLocalV6Key
	for iter.Next(&key, &val) {
		if _, keep := desiredV6[key]; !keep {
			stale = append(stale, key)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterate userspace_proxy_ndp_v6_domain: %w", err)
	}
	return reconcileAddressMapKeys(stale, desiredV6,
		func(key userspaceLocalV6Key) error {
			if err := proxyMap.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("delete userspace_proxy_ndp_v6_domain %+v: %w", key, err)
			}
			return nil
		},
		func(key userspaceLocalV6Key) error {
			if err := proxyMap.Update(key, uint8(1), ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update userspace_proxy_ndp_v6_domain %+v: %w", key, err)
			}
			return nil
		})
}

func buildDesiredInterfaceNATAddressSets(snapshot *ConfigSnapshot) (map[userspaceLocalV4Key]struct{}, map[userspaceLocalV6Key]struct{}, []netip.Addr, []netip.Addr) {
	excludedV4, excludedV6 := buildNATTranslatedLocalAddressExclusions(snapshot)
	return buildDesiredInterfaceNATAddressSetsWithExclusions(snapshot, excludedV4, excludedV6)
}

func buildDesiredInterfaceNATAddressSetsWithExclusions(snapshot *ConfigSnapshot, excludedV4 map[userspaceLocalV4Key]bool, excludedV6 map[userspaceShimLocalV6Key]bool) (map[userspaceLocalV4Key]struct{}, map[userspaceLocalV6Key]struct{}, []netip.Addr, []netip.Addr) {
	entries := buildInterfaceNATAddressEntriesWithExclusions(snapshot, excludedV4, excludedV6)
	v4Count := 0
	for _, entry := range entries {
		if entry.v4 {
			v4Count++
		}
	}
	v6Count := len(entries) - v4Count
	desiredV4 := make(map[userspaceLocalV4Key]struct{})
	desiredV6 := make(map[userspaceLocalV6Key]struct{})
	rstV4 := make([]netip.Addr, 0, v4Count)
	rstV6 := make([]netip.Addr, 0, v6Count)
	for _, entry := range entries {
		if entry.v4 {
			desiredV4[userspaceLocalV4Key{Domain: entry.domain, Addr: entry.v4Key}] = struct{}{}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], entry.v4Key)
			rstV4 = append(rstV4, netip.AddrFrom4(b))
			continue
		}
		desiredV6[userspaceLocalV6Key{Domain: entry.domain, Addr: entry.v6Key.Addr}] = struct{}{}
		rstV6 = append(rstV6, netip.AddrFrom16(entry.v6Key.Addr))
	}
	return desiredV4, desiredV6, rstV4, rstV6
}

// verifyBindingsMapLocked reads the BPF userspace_bindings map and compares
// each entry against the helper's last reported binding status. If the helper
// reports a binding as Registered+Armed (meaning the XSK socket exists and the
// queue is armed for redirect) but the BPF map entry is all zeros (no slot,
// no flags), the BPF map is stale — the XDP shim has nothing to redirect to
// and all transit traffic silently drops.
//
// This can happen after a peer crash+reconnect when Compile() calls
// programBootstrapMapsLocked() which zeros the bindings map, and then either:
//   - applyHelperStatusLocked didn't run (error path)
//   - another Compile() ran concurrently and re-zeroed the map
//   - the bpfShim eBPF compile recreated the map from a fresh pin
//
// When a mismatch is detected, this method rewrites the BPF map entries from
// the helper's reported state — the same logic as applyHelperStatusLocked but
// targeted to only the stale entries. This is cheaper than a full rebind.
//
// Returns true if any stale entries were repaired.
func (m *Manager) verifyBindingsMapLocked() bool {
	if m.proc == nil || m.proc.Process == nil {
		return false
	}
	// Only check when ctrl is enabled and bindings should be active.
	// During startup (ctrl=0), the map is expected to be empty.
	if !m.ctrlWasEnabled {
		return false
	}
	bindings := m.lastStatus.Bindings
	if len(bindings) == 0 {
		return false
	}
	bindingsMap := m.helperStatusBindingsMapHook
	if bindingsMap == nil {
		if m.bpfShim != nil {
			bindingsMap = m.bpfShim.Map(mapNameUserspaceBindings)
		}
	}
	if bindingsMap == nil {
		return false
	}

	deadWorkers := deadWorkerIDSet(m.lastStatus.WorkerRuntime)
	repaired := 0
	for _, binding := range bindings {
		idx, ok := watchdogBindingIndex(binding, deadWorkers)
		if !ok {
			continue
		}
		var val userspaceBindingValue
		if err := bindingsMap.Lookup(idx, &val); err != nil {
			m.mapsSyncTelemetry.bindingsWatchdogErrors.Add(1)
			slog.Debug("userspace: bindings watchdog lookup failed",
				"ifindex", binding.Ifindex, "queue", binding.QueueID, "err", err)
			continue
		}
		if val.Flags != 0 || val.Slot != 0 {
			// BPF map entry is populated — no mismatch.
			continue
		}
		// BPF map entry is all zeros but the helper says the queue is
		// forwarding-live (Registered && Armed && Ready && !Dead, gated
		// above). Rewrite the entry.
		flags := uint32(userspaceBindingReady)
		newVal := userspaceBindingValue{
			Slot:  binding.Slot,
			Flags: flags,
		}
		if err := bindingsMap.Update(idx, newVal, ebpf.UpdateAny); err != nil {
			m.mapsSyncTelemetry.bindingsWatchdogErrors.Add(1)
			slog.Warn("userspace: bindings watchdog failed to repair entry",
				"ifindex", binding.Ifindex, "queue", binding.QueueID,
				"slot", binding.Slot, "err", err)
			continue
		}
		m.lastBindingIndices = appendBindingIndex(m.lastBindingIndices, idx)
		repaired++
		m.mapsSyncTelemetry.bindingsWatchdogRepairs.Add(1)
	}

	// Also repair aliased bindings (VLAN children inheriting parent's XSK).
	if m.lastSnapshot != nil {
		for childIfindex, parentIfindex := range buildUserspaceIngressBindingAliases(m.lastSnapshot) {
			for _, binding := range bindings {
				if binding.Ifindex != int(parentIfindex) {
					continue
				}
				idx, ok := watchdogAliasBindingIndex(childIfindex, parentIfindex, binding, deadWorkers)
				if !ok {
					continue
				}
				var val userspaceBindingValue
				if err := bindingsMap.Lookup(idx, &val); err != nil {
					m.mapsSyncTelemetry.bindingsWatchdogErrors.Add(1)
					slog.Debug("userspace: bindings watchdog alias lookup failed",
						"child", childIfindex, "parent", parentIfindex, "queue", binding.QueueID, "err", err)
					continue
				}
				if val.Flags != 0 || val.Slot != 0 {
					continue
				}
				newVal := userspaceBindingValue{
					Slot:  binding.Slot,
					Flags: userspaceBindingReady,
				}
				if err := bindingsMap.Update(idx, newVal, ebpf.UpdateAny); err != nil {
					m.mapsSyncTelemetry.bindingsWatchdogErrors.Add(1)
					slog.Warn("userspace: bindings watchdog failed to repair alias entry",
						"child", childIfindex, "parent", parentIfindex,
						"queue", binding.QueueID, "slot", binding.Slot, "err", err)
					continue
				}
				m.lastBindingIndices = appendBindingIndex(m.lastBindingIndices, idx)
				repaired++
				m.mapsSyncTelemetry.bindingsWatchdogRepairs.Add(1)
			}
		}
	}

	if repaired > 0 {
		slog.Warn("userspace: bindings watchdog repaired stale BPF map entries",
			"repaired", repaired, "total_bindings", len(bindings))
	}
	return repaired > 0
}

// unresolvedLo0LocalAddressOwner mirrors the helper's interface-index gate for
// Junos lo0 rows. Linux does not materialize ordinary lo0 config as a `lo0`
// netdev, so an ifindex-0 lo0 address cannot be LocalDelivery and must not be
// marked local by the shim. A real lo0/tunnel device keeps its addresses.
func unresolvedLo0LocalAddressOwner(iface InterfaceSnapshot) bool {
	return iface.Ifindex <= 0 &&
		(iface.Name == "lo0" || strings.HasPrefix(iface.Name, "lo0.") || iface.LinuxName == "lo0")
}

func buildLocalAddressEntries(snapshot *ConfigSnapshot) []userspaceLocalAddressEntry {
	if snapshot == nil {
		return nil
	}
	excludedV4, excludedV6 := buildNATTranslatedLocalAddressExclusions(snapshot)
	return buildLocalAddressEntriesWithExclusions(snapshot, excludedV4, excludedV6)
}

func buildLocalAddressEntriesWithExclusions(snapshot *ConfigSnapshot, excludedV4 map[userspaceLocalV4Key]bool, excludedV6 map[userspaceShimLocalV6Key]bool) []userspaceLocalAddressEntry {
	if snapshot == nil {
		return nil
	}
	seenV4 := make(map[userspaceLocalV4Key]bool)
	seenV6 := make(map[userspaceShimLocalV6Key]bool)
	out := make([]userspaceLocalAddressEntry, 0)
	fabParents := fabricParentIfindexes(snapshot)
	for _, iface := range snapshot.Interfaces {
		if isUnclaimedFabricParentRow(iface, fabParents) {
			continue
		}
		domain, ok := localAddressShimDomain(iface)
		if !ok {
			continue
		}
		for _, addr := range iface.Addresses {
			ip, _, err := net.ParseCIDR(addr.Address)
			if err != nil || ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				key := binary.BigEndian.Uint32(v4)
				entryKey := userspaceLocalV4Key{Domain: domain, Addr: key}
				if excludedV4[entryKey] || seenV4[entryKey] {
					continue
				}
				seenV4[entryKey] = true
				out = append(out, userspaceLocalAddressEntry{v4: true, domain: domain, v4Key: key})
				continue
			}
			v6 := ip.To16()
			if v6 == nil {
				continue
			}
			var key [16]byte
			copy(key[:], v6)
			entryKey := userspaceShimLocalV6Key{Domain: domain, Addr: key}
			if excludedV6[entryKey] || seenV6[entryKey] {
				continue
			}
			seenV6[entryKey] = true
			out = append(out, userspaceLocalAddressEntry{domain: domain, v6Key: userspaceLocalV6Key{Addr: key}})
		}
	}
	return out
}

func buildInterfaceNATAddressEntries(snapshot *ConfigSnapshot) []userspaceLocalAddressEntry {
	if snapshot == nil {
		return nil
	}
	excludedV4, excludedV6 := buildNATTranslatedLocalAddressExclusions(snapshot)
	return buildInterfaceNATAddressEntriesWithExclusions(snapshot, excludedV4, excludedV6)
}

func buildInterfaceNATAddressEntriesWithExclusions(snapshot *ConfigSnapshot, excludedV4 map[userspaceLocalV4Key]bool, excludedV6 map[userspaceShimLocalV6Key]bool) []userspaceLocalAddressEntry {
	if snapshot == nil {
		return nil
	}
	seenV4 := make(map[userspaceLocalV4Key]bool)
	seenV6 := make(map[userspaceShimLocalV6Key]bool)
	out := make([]userspaceLocalAddressEntry, 0)
	for key := range excludedV4 {
		if seenV4[key] {
			continue
		}
		seenV4[key] = true
		out = append(out, userspaceLocalAddressEntry{v4: true, domain: key.Domain, v4Key: key.Addr})
	}
	for key := range excludedV6 {
		if seenV6[key] {
			continue
		}
		seenV6[key] = true
		out = append(out, userspaceLocalAddressEntry{domain: key.Domain, v6Key: userspaceLocalV6Key{Domain: key.Domain, Addr: key.Addr}})
	}
	return out
}

func buildUserspaceIngressIfindexes(snapshot *ConfigSnapshot) []uint32 {
	if snapshot == nil {
		return nil
	}
	seen := make(map[uint32]bool)
	out := make([]uint32, 0)
	refused := buildUserspaceRefusedNetdevs(snapshot)
	for _, iface := range snapshot.Interfaces {
		if iface.Zone == "" || userspaceSkipsIngressInterface(iface) {
			continue
		}
		if iface.ParentIfindex > 0 {
			// #6691 round 8: the parent netdev is one a DIFFERENT row has
			// already been refused a binding for on device grounds — an xfrmi
			// under `bind-interface st10` with a zoned sibling unit is the
			// reachable case. Appending its ifindex here re-admits exactly the
			// netdev the predicate just excluded, and measured at head it did:
			// the set came back [10 11] with 11 the live xfrmi.
			//
			// WHICH ROWS THE REFUSED PARENT ACTUALLY DISQUALIFIES (#6691 round
			// 9). Round 8 dropped the WHOLE ROW here and justified it with "for
			// a VLAN child the parent IS the bind target". True — but this
			// branch is entered on `ParentIfindex > 0`, which is every UNIT
			// row, not every VLAN row. A plain unit (`st10 unit 5` with no
			// vlan-id) merely CARRIES a parent ifindex; its bind target is its
			// OWN netdev, so a refused parent says nothing about it.
			//
			// Measured before this round with secure `st10` at ifindex 11 and an
			// ordinary live `st10.5` at 12: Go ingress came back [10] — 12
			// missing — while the RSS allowlist named `st10.5` and the Rust
			// planner made it a candidate. That is the ingress/plan split in
			// the OTHER direction from the one round 8 fixed: a netdev with a
			// binding but no ingress entry takes cpumap_or_pass and leaves the
			// adjudicated path.
			//
			// So the parent key is always suppressed, and the row survives iff
			// it binds its own netdev. For a VLAN child (bind target == the
			// parent) the whole row still goes, which is what keeps an ifindex
			// out of the ingress map with no READY binding —
			// drop_degraded_transit (BINDING_MISSING) — the invariant round 8
			// was holding up and this preserves.
			// BOTH KEYS (#6691 round 16, refusesNetdev): the parent's refusal
			// can hold on the NAME alone — the parent's own base row is a
			// separate buildLinkSnapshot from this unit row's parent lookup, so
			// a base row that missed names the netdev without contributing an
			// ifindex bucket. Rust's binding_target_is_refused asks by name and
			// drops the child outright, so an ifindex-only reader here left
			// both the child and the parent key adjudicated with no binding.
			if refused.refusesNetdev(iface.ParentLinuxName, iface.ParentIfindex) {
				if !userspaceOwnsItsNetdev(iface) {
					continue
				}
				if iface.Ifindex > 0 && !iface.LogicalOnly {
					key := uint32(iface.Ifindex)
					if !seen[key] {
						seen[key] = true
						out = append(out, key)
					}
				}
				continue
			}
			if iface.Ifindex > 0 && !iface.LogicalOnly {
				key := uint32(iface.Ifindex)
				if !seen[key] {
					seen[key] = true
					out = append(out, key)
				}
			}
			key := uint32(iface.ParentIfindex)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, key)
			continue
		}
		if iface.Ifindex <= 0 {
			continue
		}
		key := uint32(iface.Ifindex)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	for _, fab := range snapshot.Fabrics {
		if fab.ParentIfindex <= 0 {
			continue
		}
		// #6691 round 9: the sibling of the allowlist's fabric guard, and the
		// same reachability — round 8's kernel-kind evidence refuses an xfrm
		// device by DEVICE KIND, so a slot-shaped `ge-0/0/0` created out of band
		// is both refused and a legal `fabric-options member-interfaces` value.
		// Measured: ingress came back [20 21] with 20 the refused member. See
		// UserspaceBoundLinuxInterfaces for why this is transparent to an
		// ordinary fabric.
		// BOTH KEYS (#6691 round 16, refusesNetdev): the fabric row and the
		// interface rows are separate netlink samples — SyncFabricState
		// refreshes the fabric rows alone — so an owning, unbindable row that
		// missed names this netdev while the fabric row carries its live
		// ifindex. The RSS allowlist's own fabric guard already asked by name.
		if refused.refusesNetdev(fab.ParentLinuxName, fab.ParentIfindex) {
			continue
		}
		key := uint32(fab.ParentIfindex)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	out = appendBridgeDomainIngressIfindexes19575(snapshot, refused, seen, out)
	out = appendAEMemberIngressIfindexes20932(snapshot, refused, seen, out)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

type userspaceNativeVLANOwnership struct {
	vlanByParent     map[int]int
	ambiguousParents map[int]struct{}
	ambiguousUnits   map[int]struct{}
	unitByParent     map[int]int
	unownedParents   map[int]struct{}
}

// buildUserspaceNativeVLANOwnership is the shared owner predicate for native
// VLAN selection. Only one enabled, zoned unit matching the parent's
// configured native VLAN can own VID 0; ambiguous or unowned native
// selections remain tagged-only and must not publish a VID-0 domain alias.
func buildUserspaceNativeVLANOwnership(snapshot *ConfigSnapshot) userspaceNativeVLANOwnership {
	selection := userspaceNativeVLANOwnership{
		vlanByParent:     make(map[int]int),
		ambiguousParents: make(map[int]struct{}),
		ambiguousUnits:   make(map[int]struct{}),
		unitByParent:     make(map[int]int),
		unownedParents:   make(map[int]struct{}),
	}
	if snapshot == nil {
		return selection
	}
	for _, iface := range snapshot.Interfaces {
		if iface.Ifindex <= 0 || iface.IsUnit || iface.NativeVLANID <= 0 || iface.NativeVLANID > 4094 {
			continue
		}
		if previous, exists := selection.vlanByParent[iface.Ifindex]; exists && previous != iface.NativeVLANID {
			selection.ambiguousParents[iface.Ifindex] = struct{}{}
		}
		selection.vlanByParent[iface.Ifindex] = iface.NativeVLANID
	}
	for _, iface := range snapshot.Interfaces {
		if iface.Ifindex <= 0 || iface.ParentIfindex <= 0 || !iface.IsUnit || iface.AdminDisabled || iface.Zone == "" {
			continue
		}
		nativeVLANID := selection.vlanByParent[iface.ParentIfindex]
		if nativeVLANID <= 0 || iface.VLANID != nativeVLANID {
			continue
		}
		if previous, exists := selection.unitByParent[iface.ParentIfindex]; exists && previous != iface.Ifindex {
			selection.ambiguousUnits[iface.ParentIfindex] = struct{}{}
		}
		selection.unitByParent[iface.ParentIfindex] = iface.Ifindex
	}
	for parentIfindex := range selection.vlanByParent {
		if _, ambiguous := selection.ambiguousParents[parentIfindex]; ambiguous {
			selection.unownedParents[parentIfindex] = struct{}{}
			continue
		}
		if _, ambiguous := selection.ambiguousUnits[parentIfindex]; ambiguous {
			selection.unownedParents[parentIfindex] = struct{}{}
			continue
		}
		if _, exists := selection.unitByParent[parentIfindex]; !exists {
			selection.unownedParents[parentIfindex] = struct{}{}
		}
	}
	return selection
}

// buildUserspaceTaggedOnlyIngressIfindexes mirrors
// forwarding_build::interfaces::populate_egress's VID-0 ownership decision
// (#11297/#11434) for the XDP shim. Each set member is an ifindex whose VID-0
// ingress has no configured VLAN identity. Tagged VLAN units nominate their
// AF_XDP bind parent, but not their VLAN child: Linux strips the VLAN header
// before generic XDP runs on that child, so the child's VID-0 packet may be a
// tagged host-bound packet delivered by the parent. Explicit unit 0 removes
// its bind target only when zoned and not admin-disabled (#14334);
// configured native VLAN selection removes the parent only when one
// unambiguous zoned, enabled unit carries that VID. A disabled or unzoned
// unit owns no VID-0 identity, so it must not clear TAGGED_ONLY.

func buildUserspaceTaggedOnlyIngressIfindexes(snapshot *ConfigSnapshot) map[uint32]struct{} {
	if snapshot == nil {
		return nil
	}
	taggedOnly := make(map[uint32]struct{})
	untaggedUnitIfindexes := make(map[uint32]struct{})
	nativeVLANSelection := buildUserspaceNativeVLANOwnership(snapshot)
	for _, iface := range snapshot.Interfaces {
		if iface.Ifindex <= 0 {
			continue
		}
		bindIfindex := iface.Ifindex
		if iface.ParentIfindex > 0 {
			bindIfindex = iface.ParentIfindex
		}
		if iface.ParentIfindex > 0 && iface.VLANID > 0 && iface.VLANID <= 4094 {
			// Only packets seen on the bind parent retain their wire VLAN
			// identity. The child generic-XDP hook sees kernel-untagged frames
			// after VLAN demultiplexing, so marking it TAGGED_ONLY would drop
			// legitimate local traffic for this VLAN unit.
			taggedOnly[uint32(bindIfindex)] = struct{}{}
		}
		if iface.IsUnit && strings.HasSuffix(iface.Name, ".0") && iface.VLANID == 0 && !iface.AdminDisabled && iface.Zone != "" {
			untaggedUnitIfindexes[uint32(bindIfindex)] = struct{}{}
		}
	}
	for parentIfindex := range nativeVLANSelection.vlanByParent {
		if _, unresolved := nativeVLANSelection.unownedParents[parentIfindex]; !unresolved {
			delete(taggedOnly, uint32(parentIfindex))
		}
	}
	for ifindex := range untaggedUnitIfindexes {
		delete(taggedOnly, ifindex)
	}
	for parentIfindex := range nativeVLANSelection.unownedParents {
		taggedOnly[uint32(parentIfindex)] = struct{}{}
	}
	if len(taggedOnly) == 0 {
		return nil
	}
	return taggedOnly
}
func snapshotBindingPlanKey(snapshot *ConfigSnapshot) string {
	if snapshot == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "workers=%d;ring=%d;", snapshot.Userspace.Workers, snapshot.Userspace.RingEntries)
	// #8901: `shared_umem` is hashed by the Rust plan hash
	// (`update_snapshot_binding_plan_key`, planning.rs) and was omitted here.
	//
	// This key gates the SAME-PLAN REFRESH EXCEPTION -- the rule that lets a
	// FIB-only update publish during the pending-XSK-startup window, because
	// blocking it deadlocks (XSK liveness needs RX traffic, transit traffic
	// needs FIB data). A config changing only SharedUMEM therefore left this
	// key unchanged, was classified as a same-plan refresh, and published
	// straight through -- while the helper, whose hash DOES include it,
	// rebuilt its AF_XDP bindings. Back-to-back reconciles in the window whose
	// entire purpose is to prevent them.
	//
	// NOT the #8899 question. That one is process identity (argv, binary,
	// sockets) and correctly EXCLUDES SharedUMEM, because a SharedUMEM change
	// reaches the helper inside the snapshot rather than on the command line,
	// so it needs no process restart. This is whether the two PLAN hashes
	// agree about what constitutes a plan change.
	if su := snapshot.Userspace.SharedUMEM; su != nil {
		// #9009 D4: SORTED. Rust hashes shared_umem through
		// `update_canonical_json_hash`, which sorts array items, while this side
		// joined `su.Interfaces` in AUTHORED order — and compileSharedUMEMConfig
		// appends in authored order with no sort, so REORDERING A BRACKETED LIST
		// is a supported operator edit that moved only this key.
		//
		// Over-detection is not wasted CPU: `!samePlan` reaches
		// stopForNewGenerationLocked -> stopLocked + ensureProcessLocked, a full
		// AF_XDP teardown and rebind, and inside the XSK-startup window the
		// snapshot is not published at all. A forwarding interruption.
		//
		// Sorting a COPY — the snapshot is shared and the authored order is
		// meaningful to everything downstream of this hash.
		ifaces := append([]string(nil), su.Interfaces...)
		sort.Strings(ifaces)
		// #17134 fold F1: Rust canonicalizes a missing/empty/null mode to
		// `cross-nic` in `deserialize_shared_umem_mode` BEFORE hashing
		// (`update_snapshot_binding_plan_key` reads the typed
		// `shared_umem.mode`, which can never be empty), while Go emits
		// `""` when no `mode` leaf is authored (Mode is
		// `json:"mode,omitempty"`, set only from a leaf). Hashing the raw
		// authored Mode here made adding an explicit `mode cross-nic`
		// leaf move ONLY this key: the operator edit Rust treats as a
		// no-op was classified !samePlan and forced a full helper
		// restart / AF_XDP teardown instead of a same-plan refresh.
		// Mirror the deserializer: empty normalizes to `cross-nic`.
		// Only empty is normalized — every non-empty spelling (off,
		// auto, unknown) is hashed verbatim, exactly as Rust hashes the
		// deserialized string before `parse_shared_umem_mode` maps it.
		mode := su.Mode
		if mode == "" {
			mode = "cross-nic"
		}
		fmt.Fprintf(&b, "shared_umem=%s/%s/%s;", mode, strings.Join(ifaces, ","), su.Phase0ArtifactFile)
	}
	// #9009 D3: the refusal tally, built ONCE and used by both loops. Rust
	// filters rows whose BIND TARGET the snapshot refuses — `replan_queues`
	// produces no candidate for them — while this side had the predicate
	// (buildUserspaceRefusedNetdevs, already used by the alias builder below)
	// and never applied it here. Rust's row set was a strict subset, so its key
	// moved where this one did not.
	refused := buildUserspaceRefusedNetdevs(snapshot)
	for _, iface := range snapshot.Interfaces {
		if !planKeyIncludesInterface(iface) {
			continue
		}
		resolvedLinux := planKeyResolvedLinuxName(iface)
		if planKeyBindingTargetRefused(refused, iface, resolvedLinux) {
			continue
		}
		// #8901: `vlan_id` and `parent_linux_name` were hashed by Rust and not
		// here. #3091 records why Rust hashes them: `replan_queues` dedups a
		// VLAN-child netdev onto its physical parent using exactly these two
		// fields, so a re-parent or a VLAN-tag change moves the layout. Both
		// are ordinary config edits, which makes this reachable by a far more
		// routine change than the SharedUMEM case above.
		fmt.Fprintf(
			&b,
			"iface=%s/%s/%d/%d/%d/%t/%t/%d/%s;",
			iface.Name,
			iface.LinuxName,
			iface.Ifindex,
			iface.ParentIfindex,
			// #9009 D1/D6: the EFFECTIVE count the planner will use, including
			// the orphan-VLAN-child re-key onto the PARENT's hardware queues.
			// The raw field is, for that shape, a different number tracking a
			// different device — so the two sides were not sampling one value
			// twice, they were following two values.
			planKeyRXQueues(snapshot, iface, resolvedLinux),
			// #9009 D5: Rust has no `logical_only` field at all, and the #8901
			// adjudication justified keeping it here as "Rust excludes the row
			// upstream via include_userspace_binding_interface". THAT IS FALSE:
			// that function tests zone-empty, local_fabric_member and
			// userspace_unbindable_netdev; `logical_only` appears nowhere in
			// userspace-dp, and the wire value is silently discarded by a serde
			// struct that has no such field.
			// The CONCLUSION survives, which is why the field stays: a
			// LogicalOnly flip also swaps the row between a real and a synthetic
			// ifindex (shouldUseLogicalOnlyParentBoundRethVLAN), and BOTH sides
			// hash the ifindex — so it cannot move this key alone. The reason on
			// record is now the true one. A false rationale that licenses a real
			// difference is worse than none: the next reader inherits it as
			// established fact and reasons from it.
			iface.LogicalOnly,
			iface.Tunnel,
			iface.VLANID,
			iface.ParentLinuxName,
		)
	}
	for _, fab := range snapshot.Fabrics {
		// #9009 D2 — the cleanest under-detect, and the loop that had NO filter
		// at all. Rust drops a fabric whose parent netdev the snapshot refuses
		// (`snapshot_refuses_parent_netdev`), so its key moves; this loop
		// carried none of the signals, so this key did not.
		//
		// The isolating case needs nothing exotic: give fab0 a member whose
		// netdev is in NO security zone — so its row is absent from the
		// interface loop above — then add a tunnel stanza to that member. On the
		// Rust side the owner row flips userspace_unbindable_netdev, the refusal
		// is unanimous and the key moves. Here ParentLinuxName comes from
		// config.LinuxIfName rather than snapshotLinuxName, so the tunnel stanza
		// does not rename it; ifindex and RXQueues are unchanged; and the member
		// row is unzoned so it is not in the loop above either. Nothing moved.
		// The same flip is reachable with NO config change at all, through
		// snapshotSecureTunnel's liveXfrmNetdevs oracle.
		if refused.refusesNetdev(fab.ParentLinuxName, fab.ParentIfindex) {
			continue
		}
		// #9009 D6: the same resolution Rust's fabric candidate loop uses —
		// effective count, then at least 1 because a fabric needs a TX queue.
		fabRX := planKeyEffectiveRXQueues(fab.RXQueues, fab.ParentLinuxName)
		if fabRX < 1 {
			fabRX = 1
		}
		fmt.Fprintf(
			&b,
			"fabric=%s/%s/%d/%d;",
			fab.Name,
			fab.ParentLinuxName,
			fab.ParentIfindex,
			fabRX,
		)
	}
	writeBridgeDomainPlanKey19575(&b, snapshot, refused)
	writeAEMemberPlanKey20932(&b, snapshot, refused)
	return b.String()
}

func buildUserspaceIngressBindingAliases(snapshot *ConfigSnapshot) map[uint32]uint32 {
	if snapshot == nil {
		return nil
	}
	out := make(map[uint32]uint32)
	refused := buildUserspaceRefusedNetdevs(snapshot)
	for _, iface := range snapshot.Interfaces {
		if iface.Zone == "" || userspaceSkipsIngressInterface(iface) {
			continue
		}
		if iface.Ifindex <= 0 || iface.ParentIfindex <= 0 || iface.Ifindex == iface.ParentIfindex || iface.LogicalOnly {
			continue
		}
		// #6691 round 8: same redirect, same refusal. An alias here would tell
		// the shim to treat frames on the child as arriving on a netdev the
		// dataplane refused to bind. This site is inert on every config
		// reachable today and is guarded anyway — the reachability analysis,
		// per exclusion class, is in userspaceRefusedNetdevs
		// (ingress_exclusions.go), which owns the contract.
		// BOTH KEYS (#6691 round 16, refusesNetdev) — same sampling skew as the
		// ingress loop above. An alias installed for a name-refused parent tells
		// the shim to treat the child's frames as arriving on a netdev nothing
		// ever binds.
		if refused.refusesNetdev(iface.ParentLinuxName, iface.ParentIfindex) {
			continue
		}
		out[uint32(iface.Ifindex)] = uint32(iface.ParentIfindex)
	}
	return out
}

func snapshotHasNativeGRE(snapshot *ConfigSnapshot) bool {
	if snapshot == nil {
		return false
	}
	for _, endpoint := range snapshot.TunnelEndpoints {
		if endpoint.ID == 0 {
			continue
		}
		switch endpoint.Mode {
		case "", "gre", "ip6gre":
			return true
		}
	}
	return false
}

// snapshotWgListenPorts returns the steered WireGuard listen-port SET for the
// shim ctrl block (#9587): the SELECTED set stamped on the snapshot by the
// builder, in ascending order. Empty means no WireGuard tunnel (the shim's
// WG_RX gate stays off).
//
// #9521: it reads ConfigSnapshot.WgSteeredListenPorts and nothing else. It
// used to return the first WireGuard row of snapshot.TunnelEndpoints, and
// those rows are the configured endpoints INTERSECTED with the live
// interface rows — so a missing netdev for the warned tunnel promoted the
// next tunnel's port, the one the commit warning had just called unsteered.
// The set is derived once, from the configuration
// (config.SteeredWireGuardListenPorts + SplitSteeredPorts), and the helper
// decides from the SAME field which control threads may deliver kernel-path
// transport plaintext; the shim, the helper and the warning therefore cannot
// name different ports. Do not re-derive it here from the endpoint rows.
func snapshotWgListenPorts(snapshot *ConfigSnapshot) []uint16 {
	if snapshot == nil {
		return nil
	}
	return snapshot.WgSteeredListenPorts
}

// encodeSteeredPortSet encodes the selected set into the ctrl block's
// count+array. It asserts the programmer contract (len <=
// config.MaxSteeredWireGuardPorts) by clamping defensively: the only
// producer is SplitSteeredPorts, so a longer input is a programming bug,
// and the shim clamps once more on its side. The tail stays zero-filled and
// zero never matches (the shim's explicit port != 0).
func encodeSteeredPortSet(selected []uint16) (uint32, [config.MaxSteeredWireGuardPorts]uint16) {
	var ports [config.MaxSteeredWireGuardPorts]uint16
	n := len(selected)
	if n > config.MaxSteeredWireGuardPorts {
		n = config.MaxSteeredWireGuardPorts
	}
	copy(ports[:], selected[:n])
	return uint32(n), ports
}

// buildNATTranslatedLocalAddressExclusions collects addresses of eligible
// egress interfaces selected by live interface-mode source-NAT rules. The
// interface-NAT map takes precedence in is_local_destination; kernel addresses
// may still appear in userspace_local_v4/v6 after netlink enumeration.
//
// Primary addresses are picked once per interface. Each interface is indexed
// under its eight exact/wildcard to-scope tuples; each distinct rule scope then
// resolves directly to its candidates, avoiding per-rule interface copies and
// repeated address parsing.
func buildNATTranslatedLocalAddressExclusions(snapshot *ConfigSnapshot) (map[userspaceLocalV4Key]bool, map[userspaceShimLocalV6Key]bool) {
	excludedV4 := make(map[userspaceLocalV4Key]bool)
	excludedV6 := make(map[userspaceShimLocalV6Key]bool)
	if snapshot == nil || len(snapshot.SourceNAT) == 0 || len(snapshot.Interfaces) == 0 {
		return excludedV4, excludedV6
	}

	type registrationScope struct {
		toInterface       string
		toRoutingInstance string
		toZone            string
	}
	type candidate struct {
		domain uint32
		v4     uint32
		hasV4  bool
		v6     [16]byte
		hasV6  bool
	}

	candidates := make([]candidate, 0, len(snapshot.Interfaces))
	byScope := make(map[registrationScope][]int, len(snapshot.Interfaces))
	for i := range snapshot.Interfaces {
		iface := &snapshot.Interfaces[i]
		if !interfaceSnapshotCanBeSNATEgress(iface) {
			continue
		}
		var item candidate
		item.domain = iface.RoutingDomain
		if ip := pickInterfaceSnapshotV4(*iface); ip != nil {
			item.v4 = binary.BigEndian.Uint32(ip.To4())
			item.hasV4 = true
		}
		if ip := pickInterfaceSnapshotV6(*iface); ip != nil {
			copy(item.v6[:], ip.To16())
			item.hasV6 = true
		}
		if !item.hasV4 && !item.hasV6 {
			continue
		}

		index := len(candidates)
		candidates = append(candidates, item)
		for mask := range 8 {
			scope := registrationScope{
				toInterface:       iface.Name,
				toRoutingInstance: iface.RoutingInstance,
				toZone:            iface.EgressZone,
			}
			if mask&1 == 0 {
				scope.toInterface = ""
			} else if scope.toInterface == "" {
				continue
			}
			if mask&2 == 0 {
				scope.toRoutingInstance = ""
			} else if scope.toRoutingInstance == "" {
				// #16604: a main-instance interface also registers
				// under the explicit-master token key.
				scope.toRoutingInstance = config.NATDefaultRoutingInstanceWire
			}
			if mask&4 == 0 {
				scope.toZone = ""
			} else if scope.toZone == "" {
				continue
			}
			byScope[scope] = append(byScope[scope], index)
		}
	}

	seenScopes := make(map[registrationScope]struct{}, len(snapshot.SourceNAT))
	for i := range snapshot.SourceNAT {
		nat := &snapshot.SourceNAT[i]
		if !nat.InterfaceMode || nat.Off {
			continue
		}
		// #17677: Snapshot builders lower the undeclared alias to the
		// explicit-master token, so literal `default` stays named here.
		scope := registrationScope{
			toInterface:       nat.ToInterface,
			toRoutingInstance: nat.ToRoutingInstance,
			toZone:            nat.ToZone,
		}
		if _, seen := seenScopes[scope]; seen {
			continue
		}
		seenScopes[scope] = struct{}{}
		for _, index := range byScope[scope] {
			item := candidates[index]
			if item.hasV4 {
				excludedV4[userspaceLocalV4Key{Domain: item.domain, Addr: item.v4}] = true
			}
			if item.hasV6 {
				excludedV6[userspaceShimLocalV6Key{Domain: item.domain, Addr: item.v6}] = true
			}
		}
	}
	return excludedV4, excludedV6
}

// pickInterfaceSnapshotV4 returns the interface's primary IPv4: the
// address the operator designated `primary` when one is marked
// (#15155), else the first non-link-local address in snapshot order,
// else the first address of the family. An unmarked snapshot (old
// builder, hand-built fixture) behaves exactly as before the marker.
func pickInterfaceSnapshotV4(iface InterfaceSnapshot) net.IP {
	if iface.AdminDisabled {
		return nil
	}
	var fallback, firstNonLinkLocal net.IP
	for _, addr := range iface.Addresses {
		if addr.Family != "inet" {
			continue
		}
		ip, _, err := net.ParseCIDR(addr.Address)
		if err != nil || ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		if addr.Primary {
			return append(net.IP(nil), v4...)
		}
		if fallback == nil {
			fallback = append(net.IP(nil), v4...)
		}
		if firstNonLinkLocal == nil && !v4.IsLinkLocalUnicast() {
			firstNonLinkLocal = append(net.IP(nil), v4...)
		}
	}
	if firstNonLinkLocal != nil {
		return firstNonLinkLocal
	}
	return fallback
}

func pickInterfaceSnapshotV6(iface InterfaceSnapshot) net.IP {
	if iface.AdminDisabled {
		return nil
	}
	var fallback, firstNonLinkLocal net.IP
	for _, addr := range iface.Addresses {
		if addr.Family != "inet6" {
			continue
		}
		ip, _, err := net.ParseCIDR(addr.Address)
		if err != nil || ip == nil {
			continue
		}
		v6 := ip.To16()
		if v6 == nil || ip.To4() != nil {
			continue
		}
		if addr.Primary {
			return append(net.IP(nil), v6...)
		}
		if fallback == nil {
			fallback = append(net.IP(nil), v6...)
		}
		if firstNonLinkLocal == nil && !v6.IsLinkLocalUnicast() {
			firstNonLinkLocal = append(net.IP(nil), v6...)
		}
	}
	if firstNonLinkLocal != nil {
		return firstNonLinkLocal
	}
	return fallback
}

// heartbeatSlotsPerWorker is the number of userspace_heartbeat Array
// slots reserved per dataplane worker (2 directions x up to 16 queues).
//
// It is NOT the zero-init loop's bound any more (#6702 blocker 2 — see
// heartbeatZeroSlotBound); it survives as the divisor `effectiveWorkers` uses
// to cap the worker count REPORTED to the shim at what the Array can carry
// slots for.
const heartbeatSlotsPerWorker = 2 * 16

// heartbeatZeroSlotBound returns how many userspace_heartbeat Array slots
// programBootstrapMapsLocked must zero-init: ALL of them.
//
// #6702 blocker 2 — WHY THIS IS NOT DERIVED FROM THE WORKER COUNT ANY MORE.
// It used to return `effectiveWorkers(workers) * heartbeatSlotsPerWorker`, and
// that bound was measuring the wrong quantity. A heartbeat slot is indexed by
// the BINDING SLOT — the XDP shim reads `USERSPACE_HEARTBEAT.get(binding.slot)`
// (userspace-xdp/src/lib.rs) and the helper writes `update_heartbeat_slot(fd,
// slot, ..)` (userspace-dp/src/afxdp/bpf_map/ha.rs) — and the binding count is
// `Σ min(rx_queues, 16)` over the binding candidates since #7497 (it was
// `min(rx_queues) * interfaces` before), which has never been a function of
// `cfg.Workers` under either rule. With the default `Workers: 1` (capabilities.go) the loop
// zeroed 32 slots, so ANY box whose binding count exceeds that — six dataplane
// interfaces at 6 queues, or three at 16 — left its tail slots holding the
// PREVIOUS load's timestamps.
//
// That fails in the direction the heartbeat exists to prevent. A zeroed slot
// reads as stale (`bpf_ktime_get_ns() >> 0`) and the shim correctly refuses to
// redirect until userspace starts updating it; a slot still holding a
// timestamp from inside the heartbeat timeout reads as FRESH, which masks a
// helper that has STOPPED for up to one timeout — on precisely the slots
// nobody zeroed.
//
// The sibling map settles what the right bound is. `userspace_xsk_map` is the
// other 4096-entry map indexed by the SAME binding slot, and it is already
// cleared over its FULL range on helper start ("Old entries point to dead
// socket fds", process.go). Two maps with one index and two different clearing
// domains: the XSK one was right.
//
// Zeroing the whole Array is safe on the path that reaches it even though that
// path is NOT bootstrap-only: programBootstrapMapsLocked runs on every
// non-same-plan apply, but it calls clearAllBindingRowsLocked() ~25 lines
// earlier — zeroing every binding row the manager wrote — and the shim gates on
// the binding row BEFORE reading the heartbeat. So a packet a zeroed heartbeat
// could blackhole is already blackholed by the zeroed binding row in the same
// function; this widens no window that call does not already open. (The binding
// half of that hazard is separately acknowledged and repaired by
// verifyBindingsMapLocked.)
//
// #6784 CORRECTION to the paragraph above: "zeroing every binding row the
// manager wrote" is true only of rows THIS Manager wrote.
// clearAllBindingRowsLocked iterates m.lastBindingIndices, which is nil on a
// freshly constructed Manager, so on the first apply after a daemon restart it
// zeroes NOTHING while userspace_bindings — PinByName-pinned like every other
// shim map — still holds the previous process's rows. The conclusion survives,
// but not for the stated reason: zeroing a heartbeat slot can only move a
// packet ONTO the stale-heartbeat branch, which is fail-closed
// (drop_degraded_transit for transit, pass_local_control for local), so the
// widening is in the safe direction regardless of what the binding rows hold.
//
// The stale binding rows themselves are left alone deliberately, and the reason
// is the gate order in the shim: userspace_ingress_ifaces is consulted BEFORE
// the binding array, so a binding row is only ever reached for an ifindex the
// ingress map still admits. Repairing the ingress map (adoptIngressInventoryLocked)
// therefore makes a stale binding row for a de-configured interface
// unreachable, and for an interface still in the config
// applyHelperStatusLocked rewrites its rows from live helper status every poll.
// A blanket zero of this Array is NOT the answer here the way it was for the
// heartbeat: BindingArrayMaxEntries is MaxInterfaces*BindingQueuesPerIface =
// 1,048,576 rows (versus the heartbeat Array's 4096), so sweeping it would put
// a million map syscalls on every non-same-plan apply.
//
// Taking the Array's own capacity also closes #4572 and #5718-A6-b01-C1 BY
// CONSTRUCTION rather than by a clamp — the bound no longer reads `workers` at
// all, so no value of it (negative, zero, 1<<32, max int) can wrap the loop
// counter or push it past the Array. `effectiveWorkers` still clamps the count
// REPORTED to the shim, which is a different question and keeps its own guard.
func heartbeatZeroSlotBound(heartbeatMapCap uint32) uint32 {
	return heartbeatMapCap
}

// userspaceWorkerPlan carries every representation of the bootstrap's worker
// count, produced by one derivation (#5718 fold F3). Returning them together
// is the contract: a caller cannot pair a clamped count with a raw one,
// because there is only one clamp and both fields come out of it.
type userspaceWorkerPlan struct {
	// Workers is the count reported to the shim in userspaceCtrlValue's
	// Workers AND QueueCount fields.
	Workers uint32
	// HeartbeatSlots is how many userspace_heartbeat Array slots the zero-init
	// loop must write: the Array's whole capacity (#6702 blocker 2). It is
	// deliberately NOT derived from Workers — a heartbeat slot is indexed by
	// BINDING slot, and the binding count is not a function of the worker
	// count. See heartbeatZeroSlotBound.
	HeartbeatSlots uint32
}

// planUserspaceWorkers clamps the configured worker count ONCE and derives
// every representation of it from that single value. See userspaceWorkerPlan.
func planUserspaceWorkers(workers int, heartbeatMapCap uint32) userspaceWorkerPlan {
	w := effectiveWorkers(workers, heartbeatMapCap)
	return userspaceWorkerPlan{
		Workers:        uint32(w),
		HeartbeatSlots: heartbeatZeroSlotBound(heartbeatMapCap),
	}
}

// effectiveWorkers is the single source of truth for "how many workers this
// dataplane has" (#5718 fold F3). Every representation of that quantity —
// userspaceCtrlValue.Workers, userspaceCtrlValue.QueueCount, and the heartbeat
// zero-init loop bound — derives from this one value, so they cannot describe
// the same number differently.
//
// The clamp runs entirely in INT space, before any uint32 cast, for the
// A6-b01-C1 reason: cfg.Workers is an int from a min-only schema leaf
// (ValidateIntegerMin(1)) with no upper bound in deriveUserspaceConfig, so a
// cast-first implementation lets a worker count above the uint32 range narrow
// into the clamp's blind spot — `1<<32` becomes 0 and `1<<32+5` becomes 5,
// both of which look like legal counts and sail through every bound. That is
// how the two representations diverged after A6-b01-C1: the zero-init loop got
// the clamped value while ctrl.Workers/ctrl.QueueCount got the narrowed one.
//
// maxW is how many workers the fixed-size userspace_heartbeat Array can carry
// slots for (4096 / 32 = 128 today), which is also the honest ceiling for the
// ctrl fields: a worker with no zero-initialised heartbeat slot has none to
// keep fresh, and the shim refuses to redirect on a stale slot.
//
// #6930: THE INT-SPACE CLAIM ABOVE IS CONDITIONAL, AND THE CONDITION IS THE
// DEGENERATE CASE. `maxW` is 0 whenever the Array holds fewer than
// heartbeatSlotsPerWorker entries, and the clamp is then SKIPPED entirely — so
// `w` leaves this function unbounded and `planUserspaceWorkers`' `uint32(w)`
// narrows it. Measured before fixing, with heartbeatMapCap = 31:
//
//	workers 1<<32    -> effectiveWorkers 4294967296 -> plan.Workers 0
//	workers 1<<32+5  -> effectiveWorkers 4294967301 -> plan.Workers 5
//
// Those are the exact two values the paragraph above names as the A6-b01-C1
// defect — reporting ZERO workers and ZERO queues to the shim, or a
// plausible-looking 5 — reproduced at the CAST rather than at the multiply that
// #6702 removed. Running the clamp in int space does not help when there is no
// clamp.
//
// The floor stays 1 even when the Array cannot hold a single worker's slots.
// The CEILING is now unconditional: clamping to MaxUint32 makes the cast in
// planUserspaceWorkers faithful for every input without changing any reachable
// answer (with maxW >= 1 the maxW clamp binds first and is far smaller), so
// this fixes the narrowing without altering the degenerate case's documented
// intent of reporting a worker count rather than zero.
//
// Bounding the OPERAND rather than checking the product is deliberate: a
// post-hoc check on a value that has already narrowed cannot tell 0-because-
// overflow from 0-because-zero, which is what made the original silent.
func effectiveWorkers(workers int, heartbeatMapCap uint32) int {
	w := maxInt(workers, 1)
	if maxW := int(heartbeatMapCap / heartbeatSlotsPerWorker); maxW >= 1 && w > maxW {
		w = maxW
	}
	// #6930: unconditional, so it also binds when the maxW clamp above was
	// skipped. int is 64-bit on every platform this builds for, so this cannot
	// itself wrap.
	if w > math.MaxUint32 {
		w = math.MaxUint32
	}
	return w
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func queueCountFromBindings(bindings []BindingStatus) int {
	maxQueueID := -1
	for _, binding := range bindings {
		if !binding.Registered || binding.Ifindex <= 0 {
			continue
		}
		if int(binding.QueueID) > maxQueueID {
			maxQueueID = int(binding.QueueID)
		}
	}
	if maxQueueID < 0 {
		return 1
	}
	return maxQueueID + 1
}
