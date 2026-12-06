package logging

// ZoneName resolves a zone id to its configured name (or the numeric
// spelling when unmapped) for show/syslog consumers. Exported for
// cross-package regression tests of the zone-name map writers (#15269).
func (er *EventReader) ZoneName(id uint32) string { return er.resolveZoneName32(id) }

// buildZoneNameMaps snapshots names into a full u32 lookup map and a
// deterministic low-16 projection for frozen u16 RT_FLOW wire zone IDs
// (#16557, #19248):
//   - Two distinct entries sharing the same low 16 bits are ambiguous on
//     the u16 wire and omitted from the low-16 map so resolveZoneName
//     fails closed to the numeric ID regardless of map iteration order.
//   - A >0xffff ID whose low 16 bits are 0 is omitted (and blocks 0)
//     because 0 on the wire means unassigned / no zone (#18515) and must
//     never be hijacked by a truncated zone ID.
func buildZoneNameMaps(names map[uint32]string) (map[uint32]string, map[uint16]string) {
	if len(names) == 0 {
		return nil, nil
	}
	full := make(map[uint32]string, len(names))
	low16 := make(map[uint16]string, len(names))
	var ambiguous map[uint16]struct{}
	for id, name := range names {
		full[id] = name
		if name == "" {
			continue
		}
		low := uint16(id)
		if low == 0 && id != 0 {
			if ambiguous == nil {
				ambiguous = make(map[uint16]struct{})
			}
			ambiguous[0] = struct{}{}
			delete(low16, 0)
			continue
		}
		if _, dup := ambiguous[low]; dup {
			continue
		}
		if prev, exists := low16[low]; exists {
			if prev != name {
				if ambiguous == nil {
					ambiguous = make(map[uint16]struct{})
				}
				ambiguous[low] = struct{}{}
				delete(low16, low)
			}
			continue
		}
		low16[low] = name
	}
	return full, low16
}
