package cluster

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
)

// BulkStart sender ownership claim tail (#19346).
//
// Legacy BulkStart payloads carry an 8-byte epoch (v1) or 8-byte epoch +
// 16-byte boot incarnation (v2, #5084). Neither identifies which redundancy
// groups the sender actually owned when it framed the snapshot, so a bulk
// framed during a hand-off gap (when neither node is primary for RG X) made the
// receiver treat RG X as peer-owned against an empty export, wipe its entire
// synced copy of RG X, and ACK the bulk as an authoritative prime.
//
// Wire layout appended after byte 24 (epoch[0:8] || bootIncarnation[8:24]):
//
//	[24:28]  magic   = "RGOW"
//	[28]     version = 1
//	[29]     flags   = 0
//	[30:32]  count   (uint16 LE, 0..maxBulkStartClaimRGs)
//	[32:...] rgIDs   (count * uint32 LE, sorted ascending, deduplicated)
//
// Rolling-upgrade compatibility:
//   - New sender -> old receiver: old receivers read payload[:8] and
//     payload[8:24] and ignore trailing bytes. For <= 62 RGs (covering
//     config.MaxRedundancyGroups = 16 with wide margin), total length is
//     <= 280 bytes, staying within a pre-#19346 receiver's 256-byte #17093
//     extension reserve.
//   - Old sender -> new receiver: payloads of length <= 24 decode with
//     hasClaim=false and preserve legacy reconciliation behavior.
//   - Empty claim (count == 0) is emitted explicitly whenever the sender has
//     RG ownership context and currently owns 0 RGs (e.g. standby cold-priming
//     primary, #6031), so hasClaim=true with claimed=[] is distinct from a
//     legacy 24-byte BulkStart.
var bulkStartOwnerClaimMagic = [4]byte{'R', 'G', 'O', 'W'}

const (
	bulkStartOwnerClaimVersion   uint8 = 1
	bulkStartOwnerClaimHeaderLen       = 8 // 4B magic + 1B version + 1B flags + 2B count
	maxBulkStartClaimRGs               = 256
	bulkStartOwnerClaimMaxLen          = bulkStartOwnerClaimHeaderLen + maxBulkStartClaimRGs*4
)

// appendBulkStartOwnerClaim appends the boot incarnation and, when hasClaim is
// true, the sender's authoritative RG ownership claim tail to an 8-byte
// BulkStart epoch payload.
//
// When hasClaim is false, this is byte-identical to appendBootIncarnation so
// callers without RG ownership context keep the historical 8/24-byte framing.
func appendBulkStartOwnerClaim(payload []byte, local bootIncarnation, claimedRGs []int, hasClaim bool) ([]byte, error) {
	if !hasClaim {
		return appendBootIncarnation(payload, local), nil
	}
	if len(payload) != 8 {
		return nil, fmt.Errorf("bulk start base payload length = %d, want 8", len(payload))
	}
	// Deduplicate and sort claimed RG IDs while validating bounds.
	var dedup []uint32
	if len(claimedRGs) > 0 {
		sorted := append([]int(nil), claimedRGs...)
		slices.Sort(sorted)
		dedup = make([]uint32, 0, len(sorted))
		for _, rg := range sorted {
			if rg < 0 || rg > math.MaxInt32 {
				return nil, fmt.Errorf("invalid bulk start claimed RG ID %d", rg)
			}
			u := uint32(rg)
			if len(dedup) > 0 && dedup[len(dedup)-1] == u {
				continue
			}
			dedup = append(dedup, u)
		}
	}
	if len(dedup) > maxBulkStartClaimRGs {
		return nil, fmt.Errorf("bulk start claimed RG count %d exceeds cap %d", len(dedup), maxBulkStartClaimRGs)
	}

	out := make([]byte, 0, 8+bootIncarnationLen+bulkStartOwnerClaimHeaderLen+len(dedup)*4)
	out = append(out, payload...)
	// Always place the 16-byte boot incarnation slot before the claim tail so
	// the tail starts at fixed offset 24. When local is unknown (all-zero),
	// parseBootIncarnation still reads it back as unknown (fail-open).
	out = append(out, local[:]...)
	out = append(out, bulkStartOwnerClaimMagic[:]...)
	out = append(out, bulkStartOwnerClaimVersion, 0)
	var countBuf [2]byte
	binary.LittleEndian.PutUint16(countBuf[:], uint16(len(dedup)))
	out = append(out, countBuf[:]...)
	var rgBuf [4]byte
	for _, rg := range dedup {
		binary.LittleEndian.PutUint32(rgBuf[:], rg)
		out = append(out, rgBuf[:]...)
	}
	return out, nil
}

// parseBulkStartOwnerClaim parses the optional sender ownership claim tail from
// a BulkStart payload. A legacy payload (len <= 24) returns (nil, false, nil).
// Any malformed or truncated tail returns a non-nil error so handleBulkStart
// fails closed. Trailing bytes past the parsed claim block are ignored per the
// #2170/#17093 growable-extension contract.
func parseBulkStartOwnerClaim(payload []byte) (map[int]struct{}, bool, error) {
	const baseLen = 8 + bootIncarnationLen
	if len(payload) <= baseLen {
		return nil, false, nil
	}
	tail := payload[baseLen:]
	if len(tail) < bulkStartOwnerClaimHeaderLen {
		return nil, false, fmt.Errorf("truncated bulk start owner claim tail (%d bytes)", len(tail))
	}
	if !bytes.Equal(tail[:4], bulkStartOwnerClaimMagic[:]) {
		return nil, false, fmt.Errorf("invalid bulk start owner claim magic %x", tail[:4])
	}
	if version := tail[4]; version != bulkStartOwnerClaimVersion {
		return nil, false, fmt.Errorf("unsupported bulk start owner claim version %d", version)
	}
	if flags := tail[5]; flags != 0 {
		return nil, false, fmt.Errorf("unsupported bulk start owner claim flags %#x", flags)
	}
	count := int(binary.LittleEndian.Uint16(tail[6:8]))
	if count > maxBulkStartClaimRGs {
		return nil, false, fmt.Errorf("bulk start owner claim RG count %d exceeds cap %d", count, maxBulkStartClaimRGs)
	}
	need := bulkStartOwnerClaimHeaderLen + count*4
	if len(tail) < need {
		return nil, false, fmt.Errorf("truncated bulk start owner claim entries: got %d bytes, need %d for %d RGs", len(tail), need, count)
	}
	claimed := make(map[int]struct{}, count)
	off := bulkStartOwnerClaimHeaderLen
	var prev uint32
	for i := 0; i < count; i++ {
		raw := binary.LittleEndian.Uint32(tail[off : off+4])
		if raw > math.MaxInt32 {
			return nil, false, fmt.Errorf("bulk start owner claim RG ID %d exceeds max int32", raw)
		}
		if i > 0 && raw <= prev {
			return nil, false, fmt.Errorf("bulk start owner claim RG IDs not strictly increasing (%d after %d)", raw, prev)
		}
		prev = raw
		claimed[int(raw)] = struct{}{}
		off += 4
	}
	return claimed, true, nil
}

// senderOwnerRGClaim snapshots the sender's currently primary redundancy groups
// from its wired zone/fold ownership map and RG mastership callbacks (#19346).
// Returns hasClaim=false only when the SessionSync has no RG ownership wiring,
// preserving the legacy 8/24-byte BulkStart payload for unwired callers.
// rg0FromFallback reports whether RG 0 was admitted via IsPrimaryFn (when
// RGMastershipSnapshotFn is nil and RG 0 is not in zoneRGMap/foldRGMap) so
// verifySenderClaimedRGsStillOwned checks the identical predicate.
func (s *SessionSync) senderOwnerRGClaim() (claimed []int, gens map[int]uint64, rg0FromFallback bool, hasClaim bool) {
	s.zoneRGMu.RLock()
	zoneRG := s.zoneRGMap
	foldRG := s.foldRGMap
	isPrimaryForRG := s.IsPrimaryForRGFn
	mastershipSnapshotFn := s.RGMastershipSnapshotFn
	isPrimaryFn := s.IsPrimaryFn
	s.zoneRGMu.RUnlock()

	if isPrimaryForRG == nil && mastershipSnapshotFn == nil {
		return nil, nil, false, false
	}
	if zoneRG == nil && foldRG == nil && mastershipSnapshotFn == nil {
		return nil, nil, false, false
	}
	seen := make(map[int]struct{}, len(zoneRG)+len(foldRG)+1)
	for _, rgs := range zoneRG {
		for _, rg := range rgs {
			seen[rg] = struct{}{}
		}
	}
	for _, rg := range foldRG {
		seen[rg] = struct{}{}
	}
	if mastershipSnapshotFn != nil {
		seen[0] = struct{}{}
		gens = make(map[int]uint64, len(seen))
	}
	for rg := range seen {
		if mastershipSnapshotFn != nil {
			primary, gen := mastershipSnapshotFn(rg)
			if primary {
				claimed = append(claimed, rg)
				gens[rg] = gen
			}
		} else if isPrimaryForRG(rg) {
			claimed = append(claimed, rg)
		}
	}
	// Mirror snapshotZoneOwnership: when mastershipSnapshotFn is nil and RG 0
	// is not in zoneRG/foldRG, consult IsPrimaryFn for the RG 0 fallback.
	if mastershipSnapshotFn == nil {
		if _, ok := seen[0]; !ok && isPrimaryFn != nil && isPrimaryFn() {
			claimed = append(claimed, 0)
			rg0FromFallback = true
		}
	}
	slices.Sort(claimed)
	return claimed, gens, rg0FromFallback, true
}

// verifySenderClaimedRGsStillOwned checks after a store-mirror bulk walk
// (readsDuringWindow) that the sender did not lose ownership (or flip away and
// back) of any RG it claimed in BulkStart (#19346).
func (s *SessionSync) verifySenderClaimedRGsStillOwned(claimed []int, preGens map[int]uint64, rg0FromFallback bool) error {
	if len(claimed) == 0 {
		return nil
	}
	s.zoneRGMu.RLock()
	isPrimaryForRG := s.IsPrimaryForRGFn
	mastershipSnapshotFn := s.RGMastershipSnapshotFn
	isPrimaryFn := s.IsPrimaryFn
	s.zoneRGMu.RUnlock()

	for _, rg := range claimed {
		if mastershipSnapshotFn != nil {
			primaryNow, genNow := mastershipSnapshotFn(rg)
			if preGen, ok := preGens[rg]; ok {
				if !primaryNow || genNow != preGen {
					return fmt.Errorf("sender RG %d mastership changed during bulk walk (primary=%v gen %d->%d)",
						rg, primaryNow, preGen, genNow)
				}
			} else if !primaryNow {
				return fmt.Errorf("sender lost primaryship for RG %d during bulk walk", rg)
			}
			continue
		}
		if rg == 0 && rg0FromFallback {
			if isPrimaryFn == nil || !isPrimaryFn() {
				return fmt.Errorf("sender lost primaryship for RG 0 during bulk walk")
			}
			continue
		}
		if isPrimaryForRG != nil && !isPrimaryForRG(rg) {
			return fmt.Errorf("sender lost primaryship for RG %d during bulk walk", rg)
		}
	}
	return nil
}
