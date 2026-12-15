package cliterm

import "strings"

// SessionNATFlag returns the single-character brief NAT indicator for a
// session row: "B" for simultaneous SNAT+DNAT, "S" for SNAT only, "D" for DNAT
// only, and "-" for no NAT. Typed NAT address fields are checked alongside
// legacy text markers ("SNAT", "DNAT", or leading "dst") so older peers that
// omit typed NAT fields still classify accurately (#19951).
func SessionNATFlag(natSrcAddr, natDstAddr, legacyNat string) string {
	hasSNAT := natSrcAddr != "" || strings.Contains(legacyNat, "SNAT")
	hasDNAT := natDstAddr != "" || strings.Contains(legacyNat, "DNAT") || strings.HasPrefix(legacyNat, "dst")
	switch {
	case hasSNAT && hasDNAT:
		return "B"
	case hasSNAT:
		return "S"
	case hasDNAT:
		return "D"
	default:
		return "-"
	}
}

// SessionOriginLabel formats a session row's serving-node provenance
// ("local" or "cluster-synced"), mapping an empty origin from an older peer
// to "unknown" rather than guessing from HA ownership (#16110, #19952).
func SessionOriginLabel(origin string) string {
	if origin == "" {
		return "unknown"
	}
	return origin
}
