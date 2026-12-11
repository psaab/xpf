package userspace

import (
	"encoding/binary"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

const (
	localBloomAFInet  uint8 = 2
	localBloomAFInet6 uint8 = 10
)

// userspaceLocalBloomValue mirrors `UserspaceLocalBloom` in
// `userspace-xdp/src/lib.rs` (40 bytes: 4 x u64 bloom words + u64 populated).
// `Populated == 0` disables the XDP fast-transit bypass fail-safely until Go
// completes a full local-address enumeration and populates the filter.
type userspaceLocalBloomValue struct {
	Words     [4]uint64
	Populated uint64
}

// localBloomBits mirrors `userspace-xdp/src/local_bloom.rs::local_bloom_bits`
// bit-for-bit.
//
// For IPv4 (`addrFamily == 2`), `addr[0:4]` holds the 4 wire octets and
// `addr[4:16]` is zero. For IPv6 (`addrFamily == 10`), `addr[0:16]` holds all
// 16 wire octets.
func localBloomBits(addrFamily uint8, addr [16]byte) (uint32, uint32) {
	lo := binary.LittleEndian.Uint64(addr[0:8])
	hi := binary.LittleEndian.Uint64(addr[8:16])
	h := lo ^ (hi * 0x9e3779b97f4a7c15) ^ (uint64(addrFamily) * 0xbf58476d1ce4e5b9)
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	b1 := uint32(h) & 0xff
	b2 := uint32(h>>8) & 0xff
	return b1, b2
}

func localBloomSet(words *[4]uint64, addrFamily uint8, addr [16]byte) {
	b1, b2 := localBloomBits(addrFamily, addr)
	words[(b1>>6)&3] |= uint64(1) << (b1 & 63)
	words[(b2>>6)&3] |= uint64(1) << (b2 & 63)
}

func localBloomMayContain(words [4]uint64, addrFamily uint8, addr [16]byte) bool {
	b1, b2 := localBloomBits(addrFamily, addr)
	w1 := words[(b1>>6)&3]
	w2 := words[(b2>>6)&3]
	return (((w1 >> (b1 & 63)) & (w2 >> (b2 & 63))) & 1) != 0
}

// buildUserspaceLocalBloom constructs the populated 256-bit bloom filter from
// the authoritative local-address key sets written into
// `userspace_local_v4_domain` and `userspace_local_v6_domain`.
func buildUserspaceLocalBloom(
	desiredV4 map[userspaceLocalV4Key]struct{},
	desiredV6 map[userspaceShimLocalV6Key]struct{},
) userspaceLocalBloomValue {
	val := userspaceLocalBloomValue{Populated: 1}
	for key := range desiredV4 {
		var addr [16]byte
		binary.BigEndian.PutUint32(addr[:4], key.Addr)
		localBloomSet(&val.Words, localBloomAFInet, addr)
	}
	for key := range desiredV6 {
		localBloomSet(&val.Words, localBloomAFInet6, key.Addr)
	}
	return val
}

func isManagementVRFInterfaceName(name string) bool {
	if idx := strings.IndexByte(name, '.'); idx >= 0 {
		name = name[:idx]
	}
	return strings.HasPrefix(name, "fxp") ||
		strings.HasPrefix(name, "fab") ||
		strings.HasPrefix(name, "em")
}

func isManagementVRFInterfaceSnapshot(iface InterfaceSnapshot) bool {
	return isManagementVRFInterfaceName(iface.Name) ||
		(iface.LinuxName != "" && isManagementVRFInterfaceName(iface.LinuxName)) ||
		iface.RoutingInstance == "mgmt" ||
		iface.RoutingInstance == "mgmt_junos"
}

// snapshotNoPassToKernel reports whether `userspace-dp` is guaranteed never to
// publish `USERSPACE_SESSION_ACTION_PASS_TO_KERNEL` entries into
// `userspace_sessions` for this snapshot. Mirrors
// `uses_kernel_local_session_map_entry` in
// `userspace-dp/src/afxdp/bpf_map/mod.rs` (`has_multiple_zones ||
// has_routing_domains`).
func snapshotNoPassToKernel(snapshot *ConfigSnapshot) bool {
	if snapshot == nil {
		return false
	}
	zoneIDs := make(map[uint32]struct{}, len(snapshot.Zones))
	for _, z := range snapshot.Zones {
		if z.ID == 0 || z.Name == "" || z.ID >= config.ZoneIDReservedMin {
			continue
		}
		zoneIDs[z.ID] = struct{}{}
		if len(zoneIDs) > 1 {
			return true
		}
	}
	for _, iface := range snapshot.Interfaces {
		if iface.RoutingDomain == 0 || iface.AdminDisabled || iface.Ifindex <= 0 {
			continue
		}
		if isManagementVRFInterfaceSnapshot(iface) {
			continue
		}
		return true
	}
	return false
}
