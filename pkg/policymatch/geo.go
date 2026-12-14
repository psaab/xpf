package policymatch

import (
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/geoip"
)

// GeoIPSnapshot is an immutable, generation-identified GeoIP view used by the
// policy simulator (#19639 / PM02). A nil GeoIPSnapshot means no GeoIP database
// snapshot is available to the simulator, causing any L3/L4-matching policy
// with country or ASN constraints to return GeoIPUnresolved instead of a
// definite match or miss.
type GeoIPSnapshot struct {
	Generation uint64
	HasCountry bool
	HasASN     bool
	Lookup     func(ip net.IP) (country string, hasCountry bool, asn uint32, hasASN bool)
}

type geoCountryEntry struct {
	prefix  netip.Prefix
	country string
	origIdx int
}

type geoASNEntry struct {
	prefix  netip.Prefix
	asn     uint32
	origIdx int
}

type cachedGeoLookup struct {
	done       bool
	country    string
	hasCountry bool
	asn        uint32
	hasASN     bool
}

// NewGeoIPSnapshotFromTable compiles an immutable GeoIPSnapshot from a
// geoip.TableSnapshot (the exact prefix table pushed to userspace-dp), using
// longest-prefix match per IP family with deterministic last-wins tie-breaking
// and IPv6 transition-range fallback mirroring userspace-dp/src/geoip/mod.rs.
func NewGeoIPSnapshotFromTable(snap *geoip.TableSnapshot) *GeoIPSnapshot {
	if snap == nil {
		return nil
	}
	c4 := buildCountryEntries(snap.CountryV4)
	c6 := buildCountryEntries(snap.CountryV6)
	a4 := buildASNEntries(snap.ASNV4)
	a6 := buildASNEntries(snap.ASNV6)
	return &GeoIPSnapshot{
		Generation: snap.Generation,
		HasCountry: len(c4) > 0 || len(c6) > 0,
		HasASN:     len(a4) > 0 || len(a6) > 0,
		Lookup: func(ip net.IP) (string, bool, uint32, bool) {
			addr, isV4, ok := netIPToGeoAddr(ip)
			if !ok {
				return "", false, 0, false
			}
			if isV4 {
				cc, foundCC := lookupCountryLPM(c4, addr)
				asn, foundASN := lookupASNLPM(a4, addr)
				return cc, foundCC, asn, foundASN
			}
			// Mirror userspace-dp/src/geoip/mod.rs:584-633: consult explicit
			// IPv6 prefixes first; fall back to IPv4 table on v6 miss only for
			// transition ranges (6to4, Teredo, v4-mapped, non-zero v4-compat).
			cc, foundCC := lookupCountryLPM(c6, addr)
			asn, foundASN := lookupASNLPM(a6, addr)
			if !foundCC || !foundASN {
				if v4, hasV4 := transitionV4Addr(addr); hasV4 {
					if !foundCC {
						cc, foundCC = lookupCountryLPM(c4, v4)
					}
					if !foundASN {
						asn, foundASN = lookupASNLPM(a4, v4)
					}
				}
			}
			return cc, foundCC, asn, foundASN
		},
	}
}

// NewGeoIPSnapshotFromView builds an atomic, lock-free GeoIPSnapshot from one
// captured geoip.LookupView (#19639), preventing TOCTOU tearing across
// concurrent GeoIP database reloads or clears.
func NewGeoIPSnapshotFromView(viewFn func() geoip.LookupView) *GeoIPSnapshot {
	if viewFn == nil {
		return nil
	}
	v := viewFn()
	return &GeoIPSnapshot{
		Generation: v.Generation,
		HasCountry: v.HasCountry,
		HasASN:     v.HasASN,
		Lookup: func(ip net.IP) (string, bool, uint32, bool) {
			addr, ok := netIPToNetipAddr(ip)
			if !ok {
				return "", false, 0, false
			}
			res := v.Lookup(addr)
			var cc string
			foundCC := res.FoundCountry && res.Country != geoip.CountryUnknown
			if foundCC {
				cc = res.Country.String()
			}
			foundASN := res.FoundASN && res.ASN != 0
			return cc, foundCC, res.ASN, foundASN
		},
	}
}

// NewGeoIPSnapshotFromLive builds a GeoIPSnapshot from separate status and
// lookup callbacks (compatibility fallback when LookupView is not wired;
// prefer NewGeoIPSnapshotFromView on live daemon surfaces to avoid reload
// tearing).
func NewGeoIPSnapshotFromLive(statusFn func() geoip.Status, lookupFn func(netip.Addr) geoip.LookupResult) *GeoIPSnapshot {
	if statusFn == nil || lookupFn == nil {
		return nil
	}
	st := statusFn()
	hasCountry := st.CountryDB != nil || st.NetsCountryV4 > 0 || st.NetsCountryV6 > 0
	hasASN := st.ASNDB != nil || st.NetsASNV4 > 0 || st.NetsASNV6 > 0
	return &GeoIPSnapshot{
		Generation: st.Generation,
		HasCountry: hasCountry,
		HasASN:     hasASN,
		Lookup: func(ip net.IP) (string, bool, uint32, bool) {
			addr, ok := netIPToNetipAddr(ip)
			if !ok {
				return "", false, 0, false
			}
			res := lookupFn(addr)
			var cc string
			foundCC := res.FoundCountry && res.Country != geoip.CountryUnknown
			if foundCC {
				cc = res.Country.String()
			}
			foundASN := res.FoundASN && res.ASN != 0
			return cc, foundCC, res.ASN, foundASN
		},
	}
}

func buildCountryEntries(in []geoip.CountryPrefixEntry) []geoCountryEntry {
	if len(in) == 0 {
		return nil
	}
	out := make([]geoCountryEntry, 0, len(in))
	for idx, e := range in {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(e.Prefix))
		if err != nil {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(e.Country))
		if len(cc) != 2 {
			continue
		}
		out = append(out, geoCountryEntry{prefix: pfx.Masked(), country: cc, origIdx: idx})
	}
	// Longest-prefix first; equal-length ties break by origIdx desc (last-wins,
	// matching Rust trie insertion order).
	sort.Slice(out, func(i, j int) bool {
		if out[i].prefix.Bits() != out[j].prefix.Bits() {
			return out[i].prefix.Bits() > out[j].prefix.Bits()
		}
		return out[i].origIdx > out[j].origIdx
	})
	return out
}

func buildASNEntries(in []geoip.ASNPrefixEntry) []geoASNEntry {
	if len(in) == 0 {
		return nil
	}
	out := make([]geoASNEntry, 0, len(in))
	for idx, e := range in {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(e.Prefix))
		if err != nil || e.ASN == 0 {
			continue
		}
		out = append(out, geoASNEntry{prefix: pfx.Masked(), asn: e.ASN, origIdx: idx})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].prefix.Bits() != out[j].prefix.Bits() {
			return out[i].prefix.Bits() > out[j].prefix.Bits()
		}
		return out[i].origIdx > out[j].origIdx
	})
	return out
}

func lookupCountryLPM(entries []geoCountryEntry, addr netip.Addr) (string, bool) {
	for _, e := range entries {
		if e.prefix.Contains(addr) {
			return e.country, true
		}
	}
	return "", false
}

func lookupASNLPM(entries []geoASNEntry, addr netip.Addr) (uint32, bool) {
	for _, e := range entries {
		if e.prefix.Contains(addr) {
			return e.asn, true
		}
	}
	return 0, false
}

// transitionV4Addr extracts an embedded IPv4 address from IPv6 transition
// ranges mirrored from userspace-dp/src/geoip/mod.rs:426-442:
//   - 2002::/16 (6to4): bytes 2..6
//   - 2001::/32 (Teredo): bytes 4..8
//   - ::ffff:0:0/96 (IPv4-mapped): bytes 12..16
//   - ::/96 (IPv4-compatible, non-zero): bytes 12..16
func transitionV4Addr(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	a := addr.As16()
	if a[0] == 0x20 && a[1] == 0x02 {
		return netip.AddrFrom4([4]byte{a[2], a[3], a[4], a[5]}), true
	}
	if a[0] == 0x20 && a[1] == 0x01 && a[2] == 0 && a[3] == 0 {
		return netip.AddrFrom4([4]byte{a[4], a[5], a[6], a[7]}), true
	}
	if a[0]|a[1]|a[2]|a[3]|a[4]|a[5]|a[6]|a[7]|a[8]|a[9] == 0 {
		if a[10] == 0xff && a[11] == 0xff {
			return netip.AddrFrom4([4]byte{a[12], a[13], a[14], a[15]}), true
		}
		if a[10] == 0 && a[11] == 0 && (a[12]|a[13]|a[14]|a[15]) != 0 {
			return netip.AddrFrom4([4]byte{a[12], a[13], a[14], a[15]}), true
		}
	}
	return netip.Addr{}, false
}

// netIPToGeoAddr converts ip into a netip.Addr and reports whether it should
// be looked up in the IPv4 table directly. 4-byte slices and standard Go
// net.ParseIP IPv4 16-byte slices use IPv4; IPv6 addresses keep full 16-byte
// representation so explicit v6 prefixes precede transition-range fallbacks.
func netIPToGeoAddr(ip net.IP) (netip.Addr, bool, bool) {
	if len(ip) == 0 {
		return netip.Addr{}, false, false
	}
	if v4 := ip.To4(); v4 != nil {
		return netip.AddrFrom4([4]byte{v4[0], v4[1], v4[2], v4[3]}), true, true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false, false
	}
	return addr, addr.Is4(), true
}

func netIPToNetipAddr(ip net.IP) (netip.Addr, bool) {
	if len(ip) == 0 {
		return netip.Addr{}, false
	}
	if v4 := ip.To4(); v4 != nil {
		return netip.AddrFrom4([4]byte{v4[0], v4[1], v4[2], v4[3]}), true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// policyHasGeoMatch reports whether pol carries any GeoIP country or ASN
// constraint (including orphan exclusion flags).
func policyHasGeoMatch(pol *config.Policy) bool {
	if pol == nil {
		return false
	}
	m := pol.Match
	return len(m.SourceCountries) > 0 || m.SourceCountryExcluded ||
		len(m.DestinationCountries) > 0 || m.DestinationCountryExcluded ||
		len(m.SourceASNs) > 0 || m.SourceASNExcluded ||
		len(m.DestinationASNs) > 0 || m.DestinationASNExcluded
}

// lookupGeoCached evaluates q.GeoIP.Lookup at most once per side (src/dst) for
// an entire Match() query, avoiding O(R * P) repeated scans across rules.
func lookupGeoCached(q Query, memo *addressExpansionMemo, isSrc bool, ip net.IP) (string, bool, uint32, bool) {
	if memo != nil {
		root := memo
		for root.parent != nil {
			root = root.parent
		}
		slot := &root.dstGeo
		if isSrc {
			slot = &root.srcGeo
		}
		if slot.done {
			return slot.country, slot.hasCountry, slot.asn, slot.hasASN
		}
		cc, hasCC, asn, hasASN := q.GeoIP.Lookup(ip)
		*slot = cachedGeoLookup{
			done:       true,
			country:    cc,
			hasCountry: hasCC,
			asn:        asn,
			hasASN:     hasASN,
		}
		return cc, hasCC, asn, hasASN
	}
	return q.GeoIP.Lookup(ip)
}

// evalGeoMatchWithMemo evaluates all four GeoIP country/ASN dimensions of pol
// against q.GeoIP (#19639 / PM02), mirroring userspace-dp/src/policy_geo.rs
// and userspace-dp/src/geoip/mod.rs:
//   - Orphan exclusion with an empty set fails closed (ruleMatchNo).
//   - Evaluates all four dimensions so a definite mismatch (ruleMatchNo) on
//     any dimension overrides an unresolved outcome on another dimension within
//     the same rule.
//   - Missing GeoIP snapshot, unavailable country/ASN DB family, or omitted
//     query IP returns ruleMatchGeoUnresolved when no other dimension
//     eliminated the rule.
//   - Against a loaded DB snapshot, a lookup miss (COUNTRY_UNKNOWN /
//     ASN_UNKNOWN) fails closed in BOTH positive and excluded modes.
func evalGeoMatchWithMemo(pol *config.Policy, q Query, memo *addressExpansionMemo) (ruleMatchOutcome, bool, string) {
	if !policyHasGeoMatch(pol) {
		return ruleMatchYes, false, ""
	}
	m := pol.Match
	consulted := false

	// Orphan exclusion flags unconditionally fail closed even without a DB.
	if (m.SourceCountryExcluded && len(m.SourceCountries) == 0) ||
		(m.DestinationCountryExcluded && len(m.DestinationCountries) == 0) ||
		(m.SourceASNExcluded && len(m.SourceASNs) == 0) ||
		(m.DestinationASNExcluded && len(m.DestinationASNs) == 0) {
		return ruleMatchNo, false, ""
	}

	evalCountrySide := func(isSrc bool, side string, ip net.IP, set []string, excluded bool) (ruleMatchOutcome, string) {
		if len(set) == 0 {
			return ruleMatchYes, ""
		}
		if q.GeoIP == nil || q.GeoIP.Lookup == nil {
			return ruleMatchGeoUnresolved, "GeoIP database snapshot unavailable"
		}
		if !q.GeoIP.HasCountry {
			consulted = true
			return ruleMatchGeoUnresolved, "GeoIP country database unavailable"
		}
		if ip == nil {
			return ruleMatchGeoUnresolved, side + "-ip required to evaluate GeoIP country policy"
		}
		consulted = true
		cc, found, _, _ := lookupGeoCached(q, memo, isSrc, ip)
		if !found || cc == "" {
			return ruleMatchNo, ""
		}
		if geoCountryInSet(cc, set) == excluded {
			return ruleMatchNo, ""
		}
		return ruleMatchYes, ""
	}

	evalASNSide := func(isSrc bool, side string, ip net.IP, set []uint32, excluded bool) (ruleMatchOutcome, string) {
		if len(set) == 0 {
			return ruleMatchYes, ""
		}
		if q.GeoIP == nil || q.GeoIP.Lookup == nil {
			return ruleMatchGeoUnresolved, "GeoIP database snapshot unavailable"
		}
		if !q.GeoIP.HasASN {
			consulted = true
			return ruleMatchGeoUnresolved, "GeoIP ASN database unavailable"
		}
		if ip == nil {
			return ruleMatchGeoUnresolved, side + "-ip required to evaluate GeoIP ASN policy"
		}
		consulted = true
		_, _, asn, found := lookupGeoCached(q, memo, isSrc, ip)
		if !found || asn == 0 {
			return ruleMatchNo, ""
		}
		if geoASNInSet(asn, set) == excluded {
			return ruleMatchNo, ""
		}
		return ruleMatchYes, ""
	}

	var firstUnresolved string
	check := func(out ruleMatchOutcome, reason string) bool {
		if out == ruleMatchNo {
			return false
		}
		if out == ruleMatchGeoUnresolved && firstUnresolved == "" {
			firstUnresolved = reason
		}
		return true
	}

	if !check(evalCountrySide(true, "source", q.SrcIP, m.SourceCountries, m.SourceCountryExcluded)) {
		return ruleMatchNo, consulted, ""
	}
	if !check(evalCountrySide(false, "destination", q.DstIP, m.DestinationCountries, m.DestinationCountryExcluded)) {
		return ruleMatchNo, consulted, ""
	}
	if !check(evalASNSide(true, "source", q.SrcIP, m.SourceASNs, m.SourceASNExcluded)) {
		return ruleMatchNo, consulted, ""
	}
	if !check(evalASNSide(false, "destination", q.DstIP, m.DestinationASNs, m.DestinationASNExcluded)) {
		return ruleMatchNo, consulted, ""
	}
	if firstUnresolved != "" {
		return ruleMatchGeoUnresolved, consulted, firstUnresolved
	}
	return ruleMatchYes, consulted, ""
}

func geoCountryInSet(cc string, set []string) bool {
	for _, s := range set {
		if strings.EqualFold(strings.TrimSpace(s), cc) {
			return true
		}
	}
	return false
}

func geoASNInSet(asn uint32, set []uint32) bool {
	for _, v := range set {
		if v == asn {
			return true
		}
	}
	return false
}
