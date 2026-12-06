package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// #19496: FRR's /usr/lib/frr/frr-reload.py passes every configuration line
// containing ":" (excluding only lines starting with "evpn mh es" or
// containing "ipv6 add" — neither of which can match a single-token routing
// authentication directive) through get_normalized_ipv6_line(). That function
// splits the line on spaces and rewrites EVERY ":"-bearing word that parses
// via Python's ipaddress.ip_network(word, strict=False) (when "/" is present)
// or ipaddress.IPv6Address(word) — lowercasing hex, zero-compressing hextets,
// stripping leading zeros from prefix lengths, and zero-masking host bits —
// before feeding the diff to vtysh.
//
// An authentication secret that parses as an IPv6 literal or IPv6 CIDR (e.g.
// uppercase/uncompressed hex or a prefix with host bits set) is silently
// mutated on reload while /etc/frr/frr.conf retains the verbatim key (loaded
// on daemon restart), causing auth mismatches and breaking working sessions on
// subsequent unrelated reloads. Even "canonical" IPv6 forms are rejected here
// because Python's canonical formatting is version-dependent (e.g. Python 3.11
// vs 3.12+ disagree on ::ffff:192.0.2.1 vs ::ffff:c000:201).
//
// Non-IPv6 passwords that happen to contain colons (such as "my:secret:key" or
// "10:20:30") are unaffected by frr-reload.py and remain accepted.

// FRRReloadParsesAsIPv6 reports whether s is parsed as an IPv6 address or
// IPv6 network by FRR's frr-reload.py get_normalized_ipv6_line().
//
// This predicate is the single source of truth shared by the schema leaf
// validators, validateFRRAuthValuesStrict (pkg/config), and the fail-closed
// render belt authTokenOrOmit (pkg/frr).
func FRRReloadParsesAsIPv6(s string) bool {
	if !strings.ContainsRune(s, ':') {
		return false
	}
	if addrPart, maskPart, hasSlash := strings.Cut(s, "/"); hasSlash {
		if strings.ContainsRune(maskPart, '/') {
			return false
		}
		return isPythonIPv6Address19496(addrPart) && isPythonIPv6PrefixLen19496(maskPart)
	}
	return isPythonIPv6Address19496(s)
}

// isPythonIPv6Address19496 matches Python 3's ipaddress.IPv6Address(s) string
// parser: optional RFC 4007 %scope_id (non-empty, containing no second '%'),
// no '/', at most 45 characters in the address portion, and a valid IPv6
// literal (standard hextets, at most one '::', optional strict IPv4 suffix).
func isPythonIPv6Address19496(s string) bool {
	if !strings.ContainsRune(s, ':') || strings.ContainsRune(s, '/') {
		return false
	}
	addrPart := s
	if before, scope, hasScope := strings.Cut(s, "%"); hasScope {
		if scope == "" || strings.ContainsRune(scope, '%') {
			return false
		}
		addrPart = before
	}
	if len(addrPart) > 45 || !strings.ContainsRune(addrPart, ':') {
		return false
	}
	addr, err := netip.ParseAddr(addrPart)
	return err == nil && addr.Is6()
}

// isPythonIPv6PrefixLen19496 matches Python 3's
// ipaddress._IPAddressBase._prefix_from_prefix_string for IPv6Network:
// non-empty ASCII digits only ('0'..'9', allowing arbitrary leading zeros),
// representing an integer in [0, 128].
func isPythonIPv6PrefixLen19496(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	trimmed := strings.TrimLeft(s, "0")
	if trimmed == "" {
		return true
	}
	if len(trimmed) > 3 {
		return false
	}
	n, err := strconv.Atoi(trimmed)
	return err == nil && n >= 0 && n <= 128
}

// validateFRRAuthKeyNotIPv619496 rejects a routing authentication key whose
// effective plaintext (post-`$9$`-decode when valid) parses as an IPv6 address
// or prefix under FRR's frr-reload.py. The returned error never discloses the
// secret value and embeds no literal IPv6 example that could collide with
// secret-redaction prefixes.
func validateFRRAuthKeyNotIPv619496(label, raw string) error {
	val := raw
	if decoded, err := DecodeJunos9Secret(raw); err == nil {
		val = decoded
	}
	if FRRReloadParsesAsIPv6(val) {
		return fmt.Errorf("%s parses as an IPv6 address or prefix, which FRR's "+
			"frr-reload.py rewrites (lowercasing, zero-compressing, or masking host bits) "+
			"before sending to vtysh — choose a key that does not parse as an IPv6 literal (#19496)",
			label)
	}
	return nil
}
