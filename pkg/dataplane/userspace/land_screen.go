package userspace

import (
	"errors"
	"fmt"
	"sort"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/config"
)

// #15789/#20319: per-ingress-zone LAND screen disposition for the XDP shim.
//
// The shim's kernel-pass arms are terminal — the worker's profile-gated
// check_land never sees those packets — so the LAND verdict for them
// must be decided at the shim. #13953 decided it unconditionally (drop),
// which bypassed ScreenProfile.land and alarm-without-drop. The Go
// control plane now publishes the resolved disposition per zone into
// userspace_land_screen and the shim honours it for resolved zones
// (non-zero StableZoneID in userspace_wg_ingress_zones):
//   - landScreenPass (0) or absent row: the resolved zone has the LAND check
//     disabled (or no screen configured) — PASS; screened zones with LAND
//     disabled still publish an explicit 0 row for observability;
//   - landScreenDrop (1): LAND enabled, drop-enforcing;
//   - landScreenAlarm (2): LAND enabled under alarm-without-drop — the
//     shim counts land_alarm and passes the packet to the kernel.
//
// An unresolved ingress zone (no WG ingress-zone row, or zone 0 — including
// unzoned, collision-quarantined, and dropped-enforcement-child interfaces)
// fails closed to DROP at the shim regardless of userspace_land_screen.
// (A resolved zone with no userspace_land_screen row defaults to PASS, not
// DROP; fail-closed isolation for quarantined zones comes from unzoning
// their interfaces to zone 0, plus explicit DROP rows below for
// non-colliding DroppedEnforcementChild zones as defense in depth.)
//
// The zone key is the StableZoneID (config.StableZoneID) — the same
// namespace buildZoneSnapshots stamps and the WG ingress-zone map uses.
const (
	landScreenPass  uint8 = 0
	landScreenDrop  uint8 = 1
	landScreenAlarm uint8 = 2
)

// userspaceLandScreenMapCapacity mirrors the shim map's max_entries.
const userspaceLandScreenMapCapacity = 65536

// buildUserspaceLandScreenEntries derives the desired
// userspace_land_screen rows from the snapshot's resolved screen state.
//
// The resolution mirrors the worker's ScreenState exactly:
//
//   - a zone whose screen snapshot was published (a defined profile
//     enforcing at least one check): DROP when the snapshot's Land is
//     set (ALARM when AlarmWithoutDrop is also set), explicit PASS (0)
//     when Land is clear — the row's presence marks the zone resolved;
//   - a zone referencing an UNDEFINED profile: the worker substitutes
//     ScreenProfile::conservative_default(), which enables LAND, so
//     DROP (no audit flag exists to read — the missing ref carries
//     none);
//   - a zone whose defined profile enforces nothing (inert): the same
//     substituted default applies, with the profile's AlarmWithoutDrop
//     carried on the inert ref — ALARM when set, DROP otherwise;
//   - a zone with no screen configured: no row — a resolved zone with an
//     absent row reads LAND_SCREEN_PASS (0) at the shim, matching the worker
//     where an unscreened zone does not run check_land;
//   - a collision-quarantined zone: stripped from snapshot.Zones and unzoned
//     on its interfaces (zone_id == 0 in userspace_wg_ingress_zones -> shim
//     fail-closed DROP), with no row emitted here so the colliding survivor's
//     StableZoneID is never overwritten;
//   - a non-colliding DroppedEnforcementChild zone: unzoned (zone_id == 0 ->
//     shim fail-closed DROP) AND published as an explicit landScreenDrop row
//     when its StableZoneID is not owned by a surviving zone in snapshot.Zones
//     (#20319 defense in depth).
//
// Rows are keyed by StableZoneID. A zone id claimed by two zone names
// with different dispositions is poisoned to DROP (fail-closed) rather
// than letting map iteration order pick a winner; the StableZoneID
// quarantine normally prevents collisions from reaching the published
// set at all.
func buildUserspaceLandScreenEntries(snapshot *ConfigSnapshot) map[uint32]uint8 {
	entries := make(map[uint32]uint8)
	if snapshot == nil {
		return entries
	}
	put := func(zone string, disposition uint8) {
		id := config.StableZoneID(zone)
		if prior, exists := entries[id]; exists && prior != disposition {
			entries[id] = landScreenDrop
			return
		}
		entries[id] = disposition
	}
	// Copy before sorting: the snapshot's Screens slice is shared with
	// other readers and must not be reordered in place. Deterministic
	// order so a poisoned collision resolves identically on every build.
	screens := append([]ScreenProfileSnapshot(nil), snapshot.Screens...)
	sort.Slice(screens, func(i, j int) bool { return screens[i].Zone < screens[j].Zone })
	for _, snap := range screens {
		// Every screened zone publishes an explicit row: PASS (0) when LAND is
		// disabled (matching resolved-absent at the shim), DROP (1) when
		// enforcing, or ALARM (2) under alarm-without-drop.
		disposition := landScreenPass
		if snap.Land {
			if snap.AlarmWithoutDrop {
				disposition = landScreenAlarm
			} else {
				disposition = landScreenDrop
			}
		}
		put(snap.Zone, disposition)
	}
	for _, ref := range snapshot.ScreenMissingProfiles {
		put(ref.Zone, landScreenDrop)
	}
	for _, ref := range snapshot.ScreenInertProfiles {
		if ref.AlarmWithoutDrop {
			put(ref.Zone, landScreenAlarm)
		} else {
			put(ref.Zone, landScreenDrop)
		}
	}
	// #20319 defense in depth: publish an explicit DROP row for any
	// DroppedEnforcementChild zone whose StableZoneID is not owned by a
	// surviving zone in snapshot.Zones (never poisoning a colliding survivor).
	if snapshot.Config != nil && len(snapshot.Config.Security.Zones) > 0 {
		survivorIDs := make(map[uint32]struct{}, len(snapshot.Zones))
		for _, z := range snapshot.Zones {
			if z.ID != 0 {
				survivorIDs[z.ID] = struct{}{}
			}
		}
		droppedNames := make([]string, 0)
		for name, z := range snapshot.Config.Security.Zones {
			if z == nil || !z.DroppedEnforcementChild {
				continue
			}
			droppedNames = append(droppedNames, name)
		}
		sort.Strings(droppedNames)
		for _, name := range droppedNames {
			id := config.StableZoneID(name)
			if id == 0 {
				continue
			}
			if _, ownedBySurvivor := survivorIDs[id]; ownedBySurvivor {
				continue
			}
			entries[id] = landScreenDrop
		}
	}
	return entries
}

func checkLandScreenCapacity(desired int) error {
	if desired > userspaceLandScreenMapCapacity {
		return fmt.Errorf("%d land screen entries exceed the %s map capacity of %d (#15789); the classifier maps and userspace_ctrl are left on the previous plan",
			desired, mapNameUserspaceLandScreen, userspaceLandScreenMapCapacity)
	}
	return nil
}

// syncUserspaceLandScreenMapLocked reconciles userspace_land_screen to
// the desired set by iterating the live map (the WG-zone-map pattern),
// so rows left by a previous daemon in the pinned map are reaped even
// though no in-process inventory names them.
func (m *Manager) syncUserspaceLandScreenMapLocked(landMap *ebpf.Map, desired map[uint32]uint8) error {
	current := make(map[uint32]uint8)
	var key uint32
	var value uint8
	iter := landMap.Iterate()
	for iter.Next(&key, &value) {
		current[key] = value
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterate userspace_land_screen: %w", err)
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
	for k, v := range desired {
		if err := landMap.Update(k, v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update userspace_land_screen zone=%d: %w", k, err)
		}
	}
	for k := range current {
		if _, keep := desired[k]; keep {
			continue
		}
		if err := landMap.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete stale userspace_land_screen zone=%d: %w", k, err)
		}
	}
	return nil
}

func (m *Manager) syncUserspaceLandScreenLocked(snapshot *ConfigSnapshot) error {
	desired := buildUserspaceLandScreenEntries(snapshot)
	if err := checkLandScreenCapacity(len(desired)); err != nil {
		return err
	}
	landMap := m.bpfShim.Map(mapNameUserspaceLandScreen)
	if landMap == nil {
		return errors.New("userspace_land_screen map not loaded")
	}
	return m.syncUserspaceLandScreenMapLocked(landMap, desired)
}
