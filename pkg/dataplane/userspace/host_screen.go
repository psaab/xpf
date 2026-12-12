package userspace

import (
	"errors"
	"fmt"
	"sort"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/config"
)

// #16009: per-ingress-zone host malformed-packet screen bitmask for the XDP shim.
//
// The shim's 11 terminal kernel-PASS arms deliver packets directly to the host
// kernel stack, bypassing worker screen stage 10. Go publishes the resolved
// stateless malformed-packet screen mask per StableZoneID into
// userspace_host_screen (HashMap<u32, u16>), mirroring the bit layout in
// userspace-xdp/src/host_screen.rs:
//   - bit 0: ping-of-death
//   - bit 1: teardrop (stateless geometry)
//   - bit 2: icmp-fragment
//   - bit 3: syn-frag
//   - bit 4: source-route (IPv4 LSRR/SSRR, IPv6 RH0/RH1)
//   - bit 5: tcp syn-fin
//   - bit 6: tcp no-flag (RFC 9293 0x3F mask)
//   - bit 7: tcp fin-no-ack
//   - bit 8: winnuke (TCP URG to dst port 139)
//   - bit 9: alarm-without-drop (profile-wide audit mode)
//
// Row presence is load-bearing: a resolved zone with worker screen state
// (including flood-only zones with all 9 malformed checks disabled) receives an
// explicit row (possibly 0) so the shim can drop fail-closed extractor errors
// (malformed IPv4 options, duplicate IPv6 non-atomic fragments, IPv4 tiny TCP
// first fragments with unknown flags) with 1-for-1 worker parity. Unscreened,
// quarantined, and dropped-enforcement-child zones get no row.
const (
	hostScreenPingDeath   uint16 = 1 << 0
	hostScreenTeardrop    uint16 = 1 << 1
	hostScreenICMPFrag    uint16 = 1 << 2
	hostScreenSynFrag     uint16 = 1 << 3
	hostScreenSourceRoute uint16 = 1 << 4
	hostScreenSynFin      uint16 = 1 << 5
	hostScreenNoFlag      uint16 = 1 << 6
	hostScreenFinNoAck    uint16 = 1 << 7
	hostScreenWinNuke     uint16 = 1 << 8
	hostScreenAlarmOnly   uint16 = 1 << 9

	hostScreenAllChecks           uint16 = 0x01FF
	hostScreenConservativeDefault uint16 = hostScreenAllChecks &^ hostScreenICMPFrag
)

// userspaceHostScreenMapCapacity mirrors the shim map's max_entries.
const userspaceHostScreenMapCapacity = 65536

func hostScreenMaskFor(snap ScreenProfileSnapshot) uint16 {
	var mask uint16
	if snap.PingDeath {
		mask |= hostScreenPingDeath
	}
	if snap.Teardrop {
		mask |= hostScreenTeardrop
	}
	if snap.ICMPFragment {
		mask |= hostScreenICMPFrag
	}
	if snap.SynFrag {
		mask |= hostScreenSynFrag
	}
	if snap.SourceRoute {
		mask |= hostScreenSourceRoute
	}
	if snap.SynFin {
		mask |= hostScreenSynFin
	}
	if snap.NoFlag {
		mask |= hostScreenNoFlag
	}
	if snap.FinNoAck {
		mask |= hostScreenFinNoAck
	}
	if snap.WinNuke {
		mask |= hostScreenWinNuke
	}
	if snap.AlarmWithoutDrop {
		mask |= hostScreenAlarmOnly
	}
	return mask
}

// buildUserspaceHostScreenEntries derives the desired userspace_host_screen
// rows from the snapshot's resolved screen state.
//
// The resolution mirrors the worker's ScreenState exactly:
//   - a zone in snapshot.Screens gets its independent 9-bit check mask plus
//     hostScreenAlarmOnly when AlarmWithoutDrop is set; a flood-only zone gets
//     an explicit 0 (or alarm-only) row marking worker screen state present;
//   - a zone in snapshot.ScreenMissingProfiles (undefined or BadNumericUnresolved)
//     gets hostScreenConservativeDefault (all checks except icmp-fragment),
//     preserving ref.AlarmWithoutDrop for defined BadNumericUnresolved refs;
//   - a zone in snapshot.ScreenInertProfiles gets hostScreenConservativeDefault
//     plus hostScreenAlarmOnly when ref.AlarmWithoutDrop is set;
//   - unscreened, quarantined, and dropped-enforcement-child zones get no row;
//   - a StableZoneID collision between zones with differing masks is poisoned
//     fail-closed to hostScreenAllChecks (drop, no alarm).
func buildUserspaceHostScreenEntries(snapshot *ConfigSnapshot) map[uint32]uint16 {
	entries := make(map[uint32]uint16)
	if snapshot == nil {
		return entries
	}
	put := func(zone string, mask uint16) {
		id := config.StableZoneID(zone)
		if prior, exists := entries[id]; exists && prior != mask {
			entries[id] = hostScreenAllChecks
			return
		}
		entries[id] = mask
	}
	screens := append([]ScreenProfileSnapshot(nil), snapshot.Screens...)
	sort.Slice(screens, func(i, j int) bool { return screens[i].Zone < screens[j].Zone })
	for _, snap := range screens {
		put(snap.Zone, hostScreenMaskFor(snap))
	}
	missing := append([]ScreenMissingProfileRef(nil), snapshot.ScreenMissingProfiles...)
	sort.Slice(missing, func(i, j int) bool { return missing[i].Zone < missing[j].Zone })
	for _, ref := range missing {
		mask := hostScreenConservativeDefault
		if ref.AlarmWithoutDrop {
			mask |= hostScreenAlarmOnly
		}
		put(ref.Zone, mask)
	}
	inert := append([]ScreenMissingProfileRef(nil), snapshot.ScreenInertProfiles...)
	sort.Slice(inert, func(i, j int) bool { return inert[i].Zone < inert[j].Zone })
	for _, ref := range inert {
		mask := hostScreenConservativeDefault
		if ref.AlarmWithoutDrop {
			mask |= hostScreenAlarmOnly
		}
		put(ref.Zone, mask)
	}
	return entries
}

func checkHostScreenCapacity(desired int) error {
	if desired > userspaceHostScreenMapCapacity {
		return fmt.Errorf("%d host screen entries exceed the %s map capacity of %d (#16009); the classifier maps and userspace_ctrl are left on the previous plan",
			desired, mapNameUserspaceHostScreen, userspaceHostScreenMapCapacity)
	}
	return nil
}

// syncUserspaceHostScreenMapLocked reconciles userspace_host_screen to the
// desired set by iterating the live map (mirroring syncUserspaceLandScreenMapLocked),
// reaping any stale rows left by a previous apply or daemon.
func (m *Manager) syncUserspaceHostScreenMapLocked(hostMap *ebpf.Map, desired map[uint32]uint16) error {
	current := make(map[uint32]uint16)
	var key uint32
	var value uint16
	iter := hostMap.Iterate()
	for iter.Next(&key, &value) {
		current[key] = value
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterate userspace_host_screen: %w", err)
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
		if err := hostMap.Update(k, v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update userspace_host_screen zone=%d: %w", k, err)
		}
	}
	for k := range current {
		if _, keep := desired[k]; keep {
			continue
		}
		if err := hostMap.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete stale userspace_host_screen zone=%d: %w", k, err)
		}
	}
	return nil
}

func (m *Manager) syncUserspaceHostScreenLocked(snapshot *ConfigSnapshot) error {
	desired := buildUserspaceHostScreenEntries(snapshot)
	if err := checkHostScreenCapacity(len(desired)); err != nil {
		return err
	}
	hostMap := m.bpfShim.Map(mapNameUserspaceHostScreen)
	if hostMap == nil {
		return errors.New("userspace_host_screen map not loaded")
	}
	return m.syncUserspaceHostScreenMapLocked(hostMap, desired)
}
