package config

// compactNormalizeInScopeTwoLevel holds two-level brace-elision pair
// admissions split out of compact_normalize_scope.go so the primary scope
// table stays below the 2000-LOC refactoraudit ceiling. Every pair here obeys
// the same measurement, #8690/#8852/#8880/#8763/#8921, and AST-audit rules
// (compact_normalize_scope_8690_test.go and
// compact_normalize_scope_reachability_16150_test.go parse both files).
func compactNormalizeInScopeTwoLevel(containerKeyword, head string) bool {
	switch containerKeyword + " " + head {
	// #18771 Slice B (per-pair rationale and #8690/#8880/#8763 measurements in docs/log/18771.md).
	case
		"dhcp-local-server dynamic-dns",
		"dhcp-local-server expired-leases-processing",
		"dhcpv6-local-server dynamic-dns",
		"dhcpv6-local-server expired-leases-processing",
		"dynamic-dns provider":
		return true
	// #18771 Slice C (per-pair rationale and #8690/#8880/#8768 measurements in docs/log/18771.md).
	case
		"address preferred",
		"address primary",
		"aggregated-ether-options lacp",
		"ca-profile ca-identity",
		"inet mtu",
		"inet targeted-broadcast",
		"inet unnumbered-address",
		"inet6 dad-disable",
		"inet6 dhcpv6",
		"iso address",
		"lacp active",
		"lacp passive",
		"management description",
		"pki auto-re-enrollment",
		"pki ca-profile",
		"security pki",
		"services tailscale",
		"template ipv4-template",
		"template ipv6-template",
		"template template-refresh-rate",
		"tunnel wireguard",
		"web-management https":
		return true
	// #19577 MPLS compact-block brace-elision pairs.
	case
		"mpls interface",
		"mpls label-route",
		"mpls label-switched-path",
		"protocols mpls":
		return true
	}
	return false
}
