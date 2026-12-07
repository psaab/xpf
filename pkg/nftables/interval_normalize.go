package nftables

import (
	"bytes"
	"fmt"
	"net/netip"
	"sort"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
)

// closedInterval is an inclusive [start, end] range over fixed-width
// big-endian unsigned keys (2 bytes for uint16 ports, 4 bytes for IPv4,
// 16 bytes for IPv6).
type closedInterval struct {
	start []byte
	end   []byte
}

// normalizePrefixIntervalElements converts a non-empty slice of masked
// prefixes of family f into canonical half-open nftables anonymous interval
// set elements: sorted ascending, with overlapping and immediately adjacent
// intervals merged, and with no IntervalEnd element when the final merged
// interval reaches the top of the key space (#8597, #19362).
func normalizePrefixIntervalElements(pfxs []netip.Prefix, f nlFamily) []nftables.SetElement {
	if len(pfxs) == 0 {
		return nil
	}
	intervals := make([]closedInterval, len(pfxs))
	for i, pfx := range pfxs {
		masked := pfx.Masked()
		intervals[i] = closedInterval{
			start: addrBytes(masked.Addr(), f),
			end:   addrBytes(lastAddr(masked), f),
		}
	}
	return normalizeClosedIntervals(intervals)
}

// normalizePortIntervalElements converts a non-empty slice of port ranges
// (lo <= hi) into canonical half-open nftables anonymous interval set
// elements: sorted ascending, with overlapping and immediately adjacent
// ranges merged, and with no IntervalEnd element when the final merged
// range reaches port 65535 (#9005, #19362).
func normalizePortIntervalElements(ports []nlPort) []nftables.SetElement {
	if len(ports) == 0 {
		return nil
	}
	intervals := make([]closedInterval, len(ports))
	for i, pt := range ports {
		intervals[i] = closedInterval{
			start: binaryutil.BigEndian.PutUint16(pt.lo),
			end:   binaryutil.BigEndian.PutUint16(pt.hi),
		}
	}
	return normalizeClosedIntervals(intervals)
}

// normalizeClosedIntervals sorts inclusive big-endian intervals, merges
// overlapping and immediately adjacent ranges (next.start <= cur.end + 1
// without overflowing all-ones keys), and encodes each resulting disjoint
// interval as a START key followed by an exclusive END key (end + 1 with
// IntervalEnd: true) unless end is the top of the key space.
//
// Linux kernel nft_set_rbtree does NOT sort or merge anonymous interval set
// elements on load (google/nftables Set.AutoMerge only writes opaque
// NFTA_SET_USERDATA that the kernel ignores). Sending unsorted, nested, or
// adjacent unmerged elements either fails the whole table install with
// -EEXIST/-ENOTEMPTY or silently misses boundary/tail keys (#19362).
func normalizeClosedIntervals(intervals []closedInterval) []nftables.SetElement {
	if len(intervals) == 0 {
		return nil
	}
	sorted := make([]closedInterval, len(intervals))
	copy(sorted, intervals)
	sort.Slice(sorted, func(i, j int) bool {
		if c := bytes.Compare(sorted[i].start, sorted[j].start); c != 0 {
			return c < 0
		}
		return bytes.Compare(sorted[i].end, sorted[j].end) < 0
	})

	merged := make([]closedInterval, 0, len(sorted))
	cur := sorted[0]
	for _, next := range sorted[1:] {
		nextAfterCur, ok := incBigEndian(cur.end)
		if !ok {
			// cur already reaches the top of the key space; because sorted is
			// ordered by start, every remaining interval is contained in cur.
			break
		}
		if bytes.Compare(next.start, nextAfterCur) <= 0 {
			if bytes.Compare(next.end, cur.end) > 0 {
				cur.end = next.end
			}
			continue
		}
		merged = append(merged, cur)
		cur = next
	}
	merged = append(merged, cur)

	els := make([]nftables.SetElement, 0, len(merged)*2)
	for _, iv := range merged {
		els = append(els, nftables.SetElement{Key: cloneKeyBytes(iv.start)})
		if end, ok := incBigEndian(iv.end); ok {
			els = append(els, nftables.SetElement{Key: end, IntervalEnd: true})
		}
	}
	return els
}

// incBigEndian returns b+1 as a newly allocated big-endian unsigned integer
// of the same byte width, or (nil, false) when b is all-ones (top of key
// space) so no successor exists without wrap-around.
func incBigEndian(b []byte) ([]byte, bool) {
	if len(b) == 0 {
		return nil, false
	}
	out := make([]byte, len(b))
	copy(out, b)
	for i := len(out) - 1; i >= 0; i-- {
		if out[i] < 0xff {
			out[i]++
			return out, true
		}
		out[i] = 0
	}
	return nil, false
}

// cloneKeyBytes returns a freshly allocated copy of a set element key slice.
func cloneKeyBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// dedupExactSetElements removes duplicate exact-match anonymous set elements
// while preserving first-seen order so callers with duplicate host IPs or
// scalar ports cannot trigger kernel -EEXIST on exact hash sets.
func dedupExactSetElements(els []nftables.SetElement) []nftables.SetElement {
	if len(els) <= 1 {
		return els
	}
	seen := make(map[string]struct{}, len(els))
	out := make([]nftables.SetElement, 0, len(els))
	for _, el := range els {
		if el.IntervalEnd || len(el.KeyEnd) != 0 || len(el.Val) != 0 {
			out = append(out, el)
			continue
		}
		k := string(el.Key)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, el)
	}
	return out
}

// validateNormalizedIntervalElements enforces the canonical half-open interval
// set invariant at addAnonSet so no caller can ship unsorted, overlapping,
// adjacent, or wrong-width interval elements to the kernel (#19362).
func validateNormalizedIntervalElements(els []nftables.SetElement, keyBytes int) error {
	for i, el := range els {
		if keyBytes > 0 && len(el.Key) != keyBytes {
			return fmt.Errorf("interval element %d key length %d, want %d", i, len(el.Key), keyBytes)
		}
		wantEnd := i%2 == 1
		if el.IntervalEnd != wantEnd {
			return fmt.Errorf("interval element %d IntervalEnd=%t, want %t (unnormalized interval sequence)", i, el.IntervalEnd, wantEnd)
		}
		if i > 0 && bytes.Compare(els[i-1].Key, el.Key) >= 0 {
			return fmt.Errorf("interval elements %d and %d are not strictly ascending (unsorted, overlapping, or adjacent)", i-1, i)
		}
	}
	return nil
}
