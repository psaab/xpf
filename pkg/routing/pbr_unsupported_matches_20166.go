package routing

import "github.com/psaab/xpf/pkg/config"

// pbrHandledMatchDimensions lists the FirewallFilterTerm match dimensions that
// BuildPBRRules either encodes faithfully into a kernel `ip rule` selector or
// classifies explicitly in pbrTermL4 above. Every other match dimension on
// FirewallFilterTerm — including packet-length, GeoIP country/ASN (positive
// and except), dynamic-application, application-category, L2 fields, and any
// future match field — is classified as unrepresentable so the term fails
// closed (no widened kernel `ip rule` is emitted) (#20166, #20416).
var pbrHandledMatchDimensions = map[string]bool{
	"source-address":               true,
	"destination-address":          true,
	"source-prefix-list":           true,
	"destination-prefix-list":      true,
	"dscp":                         true,
	"protocol":                     true,
	"source-port":                  true,
	"destination-port":             true,
	"source-port-except":           true,
	"destination-port-except":      true,
	"tcp-flags":                    true,
	"is-fragment":                  true,
	"icmp-type":                    true,
	"icmp-code":                    true,
	"unknown-icmp-type":            true,
	"unknown-icmp-code":            true,
	"flexible-match-range":         true,
	"unknown-flexible-match-range": true,
	"unknown-from":                 true,
	"valueless-from":               true,
}

func pbrExtraUnrepresentableMatches(term *config.FirewallFilterTerm) []string {
	return config.FirewallTermUnsupportedMatches(term, pbrHandledMatchDimensions)
}
