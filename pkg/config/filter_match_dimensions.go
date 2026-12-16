package config

import (
	"fmt"
	"strings"
)

// FirewallTermMatchDimensions returns the canonical, deterministically ordered
// list of match dimension names active on term (#19989, #20166, #20416).
//
// This is the single source of truth enumerating every `from` match field on
// FirewallFilterTerm. Kernel lowerers (lo0 nftables in pkg/daemon and FBF/PBR
// ip rules in pkg/routing) query FirewallTermUnsupportedMatches against their
// explicitly supported dimension set so any unsupported or newly added match
// field fails closed rather than silently widening the kernel rule.
func FirewallTermMatchDimensions(term *FirewallFilterTerm) []string {
	if term == nil {
		return nil
	}
	var dims []string
	if len(term.SourceAddresses) > 0 {
		dims = append(dims, "source-address")
	}
	if len(term.DestAddresses) > 0 {
		dims = append(dims, "destination-address")
	}
	if len(term.SourcePrefixLists) > 0 {
		dims = append(dims, "source-prefix-list")
	}
	if len(term.DestPrefixLists) > 0 {
		dims = append(dims, "destination-prefix-list")
	}
	if len(term.DSCPs) > 0 {
		dims = append(dims, "dscp")
	}
	if len(term.Protocols) > 0 {
		dims = append(dims, "protocol")
	}
	if len(term.SourcePorts) > 0 {
		dims = append(dims, "source-port")
	}
	if len(term.DestinationPorts) > 0 {
		dims = append(dims, "destination-port")
	}
	if len(term.SourcePortsExcept) > 0 {
		dims = append(dims, "source-port-except")
	}
	if len(term.DestPortsExcept) > 0 {
		dims = append(dims, "destination-port-except")
	}
	if len(term.ICMPTypes) > 0 {
		dims = append(dims, "icmp-type")
	}
	if len(term.ICMPCodes) > 0 {
		dims = append(dims, "icmp-code")
	}
	if len(term.UnknownICMPTypes) > 0 {
		dims = append(dims, "unknown-icmp-type")
	}
	if len(term.UnknownICMPCodes) > 0 {
		dims = append(dims, "unknown-icmp-code")
	}
	if len(term.UnknownPorts) > 0 {
		dims = append(dims, "unknown-port")
	}
	if len(term.UnknownAddresses) > 0 {
		dims = append(dims, "unknown-address")
	}
	if len(term.TCPFlags) > 0 {
		dims = append(dims, "tcp-flags")
	}
	if term.IsFragment {
		dims = append(dims, "is-fragment")
	}
	if term.FlexMatch != nil {
		dims = append(dims, "flexible-match-range")
	}
	if len(term.UnknownFlexMatch) > 0 {
		dims = append(dims, "unknown-flexible-match-range")
	}
	if len(term.FlexMatchRangeNames) > 1 {
		dims = append(dims, "multi-flexible-match-range")
	}
	if len(term.UnknownFrom) > 0 {
		dims = append(dims, "unknown-from")
	}
	if len(term.ValuelessFrom) > 0 {
		dims = append(dims, "valueless-from")
	}
	if len(term.PacketLengths) > 0 {
		dims = append(dims, "packet-length")
	}
	if len(term.UnknownPacketLengths) > 0 {
		dims = append(dims, "unknown-packet-length")
	}
	if len(term.SourceCountries) > 0 {
		dims = append(dims, "source-country")
	}
	if len(term.DestCountries) > 0 {
		dims = append(dims, "destination-country")
	}
	if len(term.SourceCountriesExcept) > 0 {
		dims = append(dims, "source-country-except")
	}
	if len(term.DestCountriesExcept) > 0 {
		dims = append(dims, "destination-country-except")
	}
	if len(term.SourceASNs) > 0 {
		dims = append(dims, "source-asn")
	}
	if len(term.DestASNs) > 0 {
		dims = append(dims, "destination-asn")
	}
	if len(term.SourceASNsExcept) > 0 {
		dims = append(dims, "source-asn-except")
	}
	if len(term.DestASNsExcept) > 0 {
		dims = append(dims, "destination-asn-except")
	}
	if len(term.UnknownCountries) > 0 {
		dims = append(dims, "unknown-country")
	}
	if len(term.UnknownASNs) > 0 {
		dims = append(dims, "unknown-asn")
	}
	if len(term.DynamicApplications) > 0 {
		dims = append(dims, "dynamic-application")
	}
	if len(term.ApplicationCategories) > 0 {
		dims = append(dims, "application-category")
	}
	if len(term.SourceMACs) > 0 {
		dims = append(dims, "source-mac-address")
	}
	if len(term.DestMACs) > 0 {
		dims = append(dims, "destination-mac-address")
	}
	if len(term.EtherTypes) > 0 {
		dims = append(dims, "ether-type")
	}
	if len(term.VlanIDs) > 0 {
		dims = append(dims, "vlan-id")
	}
	if len(term.InnerVlanIDs) > 0 {
		dims = append(dims, "inner-vlan-id")
	}
	if len(term.VlanPCPs) > 0 {
		dims = append(dims, "vlan-pcp")
	}
	return dims
}

// FirewallTermUnsupportedMatches returns every active match dimension on term
// that is not present in supported, preserving FirewallTermMatchDimensions
// order (#20416).
func FirewallTermUnsupportedMatches(term *FirewallFilterTerm, supported map[string]bool) []string {
	dims := FirewallTermMatchDimensions(term)
	if len(dims) == 0 {
		return nil
	}
	var out []string
	for _, d := range dims {
		if !supported[d] {
			out = append(out, d)
		}
	}
	return out
}

// lo0KernelHandledMatchDimensions lists the match dimensions that the kernel
// lo0 nftables mirror (toNftLo0Term / nftRulesFromTerm / pkg/nftables) either
// renders faithfully or refuses through a dedicated refusal channel (is-fragment,
// unknown-icmp-type/code, flex-match markers, unknown-from/valueless-from).
// Every other match dimension on FirewallFilterTerm — including packet-length,
// GeoIP country/ASN (positive and except), dynamic-application,
// application-category, and L2 fields — is NOT representable on xpf_lo0 and
// must fail closed via FromUnrepresentable (#19989, #20416).
var lo0KernelHandledMatchDimensions = map[string]bool{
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
	"icmp-type":                    true,
	"icmp-code":                    true,
	"unknown-icmp-type":            true,
	"unknown-icmp-code":            true,
	"tcp-flags":                    true,
	"is-fragment":                  true,
	"flexible-match-range":         true,
	"unknown-flexible-match-range": true,
	"multi-flexible-match-range":   true,
	"unknown-from":                 true,
	"valueless-from":               true,
}

// Lo0KernelUnsupportedMatchDimensions returns every active match dimension on
// term that the kernel lo0 nftables mirror cannot represent (#19989).
func Lo0KernelUnsupportedMatchDimensions(term *FirewallFilterTerm) []string {
	return FirewallTermUnsupportedMatches(term, lo0KernelHandledMatchDimensions)
}

// validateLo0UnsupportedMatchStrict rejects strict commits that attach a
// firewall filter containing kernel-unrepresentable match criteria (such as
// packet-length, GeoIP country/ASN, dynamic-application, or
// application-category) to `lo0 unit 0 family inet|inet6 filter input` (#19989).
//
// Because the kernel lo0 input mirror (`inet xpf_lo0`) is the primary
// enforcement chain for host-bound traffic and refuses any term with
// unrepresentable match dimensions atomically to prevent rule widening or
// family-wide lockout, rejecting these combinations pre-promotion prevents
// committing an uninstallable lo0 filter. On the tolerant load / peer-sync path
// (`opts.lenientLo0UnsupportedMatch19989`), this downgrades to a warning while
// `applyLo0Filter` fails closed and retains prior-good state.
func validateLo0UnsupportedMatchStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	type lo0Binding struct {
		family  string
		name    string
		filters map[string]*FirewallFilter
	}
	v4Name := cfg.System.Lo0FilterInputV4
	v6Name := cfg.System.Lo0FilterInputV6
	if lo0 := cfg.Interfaces.Interfaces["lo0"]; lo0 != nil {
		if u0 := lo0.Units[0]; u0 != nil {
			if v4Name == "" {
				v4Name = u0.FilterInputV4
			}
			if v6Name == "" {
				v6Name = u0.FilterInputV6
			}
		}
	}
	bindings := []lo0Binding{
		{family: "inet", name: v4Name, filters: cfg.Firewall.FiltersInet},
		{family: "inet6", name: v6Name, filters: cfg.Firewall.FiltersInet6},
	}
	for _, b := range bindings {
		if b.name == "" {
			continue
		}
		f := b.filters[b.name]
		if f == nil {
			continue
		}
		for _, term := range f.Terms {
			if term == nil {
				continue
			}
			if unsup := Lo0KernelUnsupportedMatchDimensions(term); len(unsup) > 0 {
				return fmt.Errorf(
					"interfaces lo0 unit 0 family %s filter input %q term %q: "+
						"`from` match criterion(s) [%s] are not supported on a lo0 input filter — "+
						"the kernel lo0 input mirror (nftables xpf_lo0) cannot represent them and "+
						"refuses the ruleset atomically rather than widening the term (#19989); "+
						"remove unsupported match criteria from this lo0 input filter (they remain "+
						"supported on transit interface filters)",
					b.family, b.name, term.Name, strings.Join(unsup, ", "))
			}
		}
	}
	return nil
}

// Lo0UnsupportedMatchRefusal reports whether cfg binds an IPv4 or IPv6 lo0
// input filter carrying any kernel-unrepresentable match dimension (#19989),
// which the kernel lo0 mirror refuses to install atomically. Exported for
// daemon commit-confirmed rollback-target preflights (#6707/#9615) so they
// share the strict-gate SSOT.
func Lo0UnsupportedMatchRefusal(cfg *Config) error {
	return validateLo0UnsupportedMatchStrict(cfg)
}
