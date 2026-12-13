package geoip

import (
	"fmt"
	"strconv"
	"strings"
)

// CountryCode is an ISO 3166-1 alpha-2 country code packed into two ASCII
// uppercase bytes: uint16(hi)<<8 | uint16(lo) (e.g., "US" -> 'U'<<8|'S').
type CountryCode uint16

// CountryUnknown is the zero sentinel indicating no country is known for an IP.
const CountryUnknown CountryCode = 0

// ParseCountry converts a two-letter ASCII country code to its packed form
// case-insensitively (e.g. "us" or "US"). It validates syntax only; use
// ValidCountryCode to verify against the ISO 3166-1 alpha-2 table.
func ParseCountry(s string) (CountryCode, bool) {
	if len(s) != 2 {
		return CountryUnknown, false
	}
	hi, lo := upperASCII(s[0]), upperASCII(s[1])
	if hi < 'A' || hi > 'Z' || lo < 'A' || lo > 'Z' {
		return CountryUnknown, false
	}
	return CountryCode(uint16(hi)<<8 | uint16(lo)), true
}

func upperASCII(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - 32
	}
	return b
}

// String renders the country code back to two uppercase ASCII letters, or "--"
// for CountryUnknown.
func (c CountryCode) String() string {
	if c == CountryUnknown {
		return "--"
	}
	return string([]byte{byte(c >> 8), byte(c)})
}

// NormalizeCountry validates s against ISO 3166-1 alpha-2 and returns its
// canonical uppercase two-letter string.
func NormalizeCountry(s string) (string, error) {
	cc, ok := ParseCountry(s)
	if !ok {
		return "", fmt.Errorf("invalid country code %q: expected ISO 3166-1 alpha-2 code", s)
	}
	canon := cc.String()
	if !iso3166[canon] {
		return "", fmt.Errorf("unknown ISO 3166-1 alpha-2 country code %q", s)
	}
	return canon, nil
}

// ParseASN parses a 32-bit Autonomous System Number in range 1..4294967295.
// Accepts plain decimal ("13335") or "AS"/"as" prefixed ("AS13335").
func ParseASN(s string) (uint32, error) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) > 2 && (trimmed[0] == 'A' || trimmed[0] == 'a') && (trimmed[1] == 'S' || trimmed[1] == 's') {
		trimmed = trimmed[2:]
	}
	if trimmed == "" {
		return 0, fmt.Errorf("invalid ASN %q: empty", s)
	}
	n, err := strconv.ParseUint(trimmed, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid ASN %q: expected 32-bit integer in range 1..4294967295", s)
	}
	return uint32(n), nil
}

// iso3166 is the fixed set of ISO 3166-1 alpha-2 country codes used to validate
// `source-country` / `destination-country` config terms at commit time before
// any GeoIP database has been loaded.
//
// Includes reserved/exceptionally used codes (EU, UK, XK) that MaxMind, DB-IP,
// and IPinfo emit in real production databases.
var iso3166 = map[string]bool{
	"AD": true, "AE": true, "AF": true, "AG": true, "AI": true, "AL": true,
	"AM": true, "AO": true, "AQ": true, "AR": true, "AS": true, "AT": true,
	"AU": true, "AW": true, "AX": true, "AZ": true, "BA": true, "BB": true,
	"BD": true, "BE": true, "BF": true, "BG": true, "BH": true, "BI": true,
	"BJ": true, "BL": true, "BM": true, "BN": true, "BO": true, "BQ": true,
	"BR": true, "BS": true, "BT": true, "BV": true, "BW": true, "BY": true,
	"BZ": true, "CA": true, "CC": true, "CD": true, "CF": true, "CG": true,
	"CH": true, "CI": true, "CK": true, "CL": true, "CM": true, "CN": true,
	"CO": true, "CR": true, "CU": true, "CV": true, "CW": true, "CX": true,
	"CY": true, "CZ": true, "DE": true, "DJ": true, "DK": true, "DM": true,
	"DO": true, "DZ": true, "EC": true, "EE": true, "EG": true, "EH": true,
	"ER": true, "ES": true, "ET": true, "EU": true, "FI": true, "FJ": true,
	"FK": true, "FM": true, "FO": true, "FR": true, "GA": true, "GB": true,
	"GD": true, "GE": true, "GF": true, "GG": true, "GH": true, "GI": true,
	"GL": true, "GM": true, "GN": true, "GP": true, "GQ": true, "GR": true,
	"GS": true, "GT": true, "GU": true, "GW": true, "GY": true, "HK": true,
	"HM": true, "HN": true, "HR": true, "HT": true, "HU": true, "ID": true,
	"IE": true, "IL": true, "IM": true, "IN": true, "IO": true, "IQ": true,
	"IR": true, "IS": true, "IT": true, "JE": true, "JM": true, "JO": true,
	"JP": true, "KE": true, "KG": true, "KH": true, "KI": true, "KM": true,
	"KN": true, "KP": true, "KR": true, "KW": true, "KY": true, "KZ": true,
	"LA": true, "LB": true, "LC": true, "LI": true, "LK": true, "LR": true,
	"LS": true, "LT": true, "LU": true, "LV": true, "LY": true, "MA": true,
	"MC": true, "MD": true, "ME": true, "MF": true, "MG": true, "MH": true,
	"MK": true, "ML": true, "MM": true, "MN": true, "MO": true, "MP": true,
	"MQ": true, "MR": true, "MS": true, "MT": true, "MU": true, "MV": true,
	"MW": true, "MX": true, "MY": true, "MZ": true, "NA": true, "NC": true,
	"NE": true, "NF": true, "NG": true, "NI": true, "NL": true, "NO": true,
	"NP": true, "NR": true, "NU": true, "NZ": true, "OM": true, "PA": true,
	"PE": true, "PF": true, "PG": true, "PH": true, "PK": true, "PL": true,
	"PM": true, "PN": true, "PR": true, "PS": true, "PT": true, "PW": true,
	"PY": true, "QA": true, "RE": true, "RO": true, "RS": true, "RU": true,
	"RW": true, "SA": true, "SB": true, "SC": true, "SD": true, "SE": true,
	"SG": true, "SH": true, "SI": true, "SJ": true, "SK": true, "SL": true,
	"SM": true, "SN": true, "SO": true, "SR": true, "SS": true, "ST": true,
	"SV": true, "SX": true, "SY": true, "SZ": true, "TC": true, "TD": true,
	"TF": true, "TG": true, "TH": true, "TJ": true, "TK": true, "TL": true,
	"TM": true, "TN": true, "TO": true, "TR": true, "TT": true, "TV": true,
	"TW": true, "TZ": true, "UA": true, "UG": true, "UK": true, "UM": true,
	"US": true, "UY": true, "UZ": true, "VA": true, "VC": true, "VE": true,
	"VG": true, "VI": true, "VN": true, "VU": true, "WF": true, "WS": true,
	"XK": true, "YE": true, "YT": true, "ZA": true, "ZM": true, "ZW": true,
}

// ValidCountryCode reports whether s is a recognised ISO 3166-1 alpha-2 code
// (case-insensitive).
func ValidCountryCode(s string) bool {
	if len(s) != 2 {
		return false
	}
	return iso3166[string([]byte{upperASCII(s[0]), upperASCII(s[1])})]
}
