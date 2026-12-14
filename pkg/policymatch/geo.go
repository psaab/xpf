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
}

type geoASNEntry struct {
	prefix netip.Prefix
	asn    uint32
}

// NewGeoIPSnapshotFromTable compiles an immutable GeoIPSnapshot from a
// geoip.TableSnapshot (the exact prefix table pushed to userspace-dp), using
// longest-prefix match per IP family so simulation matches the Rust multibit
// trie semantics and records snap.Generation.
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
			addr, ok := netIPToNetipAddr(ip)
			if !ok {
				return "", false, 0, false
			}
			var cc string
			var foundCC bool
			var asn uint32
			var foundASN bool
			if addr.Is4() {
				cc, foundCC = lookupCountryLPM(c4, addr)
				asn, foundASN = lookupASNLPM(a4, addr)
			} else {
				cc, foundCC = lookupCountryLPM(c6, addr)
				asn, foundASN = lookupASNLPM(a6, addr)
			}
			return cc, foundCC, asn, foundASN
		},
	}
}

// NewGeoIPSnapshotFromLive builds a generation-identified GeoIPSnapshot from
// the daemon's live status and lookup callbacks (used by gRPC and local CLI).
// Returns nil when either callback is nil.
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
	for _, e := range in {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(e.Prefix))
		if err != nil {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(e.Country))
		if len(cc) != 2 {
			continue
		}
		out = append(out, geoCountryEntry{prefix: pfx.Masked(), country: cc})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].prefix.Bits() > out[j].prefix.Bits()
	})
	return out
}

func buildASNEntries(in []geoip.ASNPrefixEntry) []geoASNEntry {
	if len(in) == 0 {
		return nil
	}
	out := make([]geoASNEntry, 0, len(in))
	for _, e := range in {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(e.Prefix))
		if err != nil || e.ASN == 0 {
			continue
		}
		out = append(out, geoASNEntry{prefix: pfx.Masked(), asn: e.ASN})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].prefix.Bits() > out[j].prefix.Bits()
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

// evalGeoMatch evaluates a policy's GeoIP country and ASN constraints against
// q.GeoIP (#19639 / PM02), mirroring userspace-dp/src/policy_geo.rs and
// userspace-dp/src/geoip/mod.rs:
//   - Orphan exclusion with an empty set fails closed (ruleMatchNo).
//   - Missing GeoIP snapshot, unavailable country/ASN DB family, or omitted
//     query IP returns ruleMatchGeoUnresolved so the simulator never fabricates
//     a definite match or fall-through.
//   - Against a loaded DB snapshot, a lookup miss (COUNTRY_UNKNOWN /
//     ASN_UNKNOWN) fails closed in BOTH positive and excluded modes.
//   - A lookup hit checks set membership XOR excluded.
func evalGeoMatch(pol *config.Policy, q Query) (ruleMatchOutcome, bool, string) {
	if !policyHasGeoMatch(pol) {
		return ruleMatchYes, false, ""
	}
	m := pol.Match
	consulted := false

	// Check orphan exclusion flags first (unconditionally fail-closed even without DB).
	if (m.SourceCountryExcluded && len(m.SourceCountries) == 0) ||
		(m.DestinationCountryExcluded && len(m.DestinationCountries) == 0) ||
		(m.SourceASNExcluded && len(m.SourceASNs) == 0) ||
		(m.DestinationASNExcluded && len(m.DestinationASNs) == 0) {
		return ruleMatchNo, false, ""
	}

	evalCountrySide := func(side string, ip net.IP, set []string, excluded bool) (ruleMatchOutcome, string) {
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
		cc, found, _, _ := q.GeoIP.Lookup(ip)
		if !found || cc == "" {
			// Mirror geoip/mod.rs: unknown country fails closed in both modes.
			return ruleMatchNo, ""
		}
		inSet := geoCountryInSet(cc, set)
		if inSet == excluded {
			return ruleMatchNo, ""
		}
		return ruleMatchYes, ""
	}

	evalASNSide := func(side string, ip net.IP, set []uint32, excluded bool) (ruleMatchOutcome, string) {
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
		_, _, asn, found := q.GeoIP.Lookup(ip)
		if !found || asn == 0 {
			// Mirror geoip/mod.rs: unknown ASN fails closed in both modes.
			return ruleMatchNo, ""
		}
		inSet := geoASNInSet(asn, set)
		if inSet == excluded {
			return ruleMatchNo, ""
		}
		return ruleMatchYes, ""
	}

	if out, reason := evalCountrySide("source", q.SrcIP, m.SourceCountries, m.SourceCountryExcluded); out != ruleMatchYes {
		return out, consulted, reason
	}
	if out, reason := evalCountrySide("destination", q.DstIP, m.DestinationCountries, m.DestinationCountryExcluded); out != ruleMatchYes {
		return out, consulted, reason
	}
	if out, reason := evalASNSide("source", q.SrcIP, m.SourceASNs, m.SourceASNExcluded); out != ruleMatchYes {
		return out, consulted, reason
	}
	if out, reason := evalASNSide("destination", q.DstIP, m.DestinationASNs, m.DestinationASNExcluded); out != ruleMatchYes {
		return out, consulted, reason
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
