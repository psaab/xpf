package policymatch

import (
	"net"

	"github.com/psaab/xpf/pkg/config"
)

// matchPolicyAddrSideWithMemo matches one policy address side while preserving
// parity with pkg/dataplane/userspace/policies_lower.go (#19252): a DENY/REJECT
// rule whose excluded side contains ONLY successful family-empty dns-name
// entries (zero concrete prefixes in both families, no unavailable DNS
// siblings, no feed bindings) lowers to non-excluded match-any so it enforces
// `addr ∉ ∅` fail-closed rather than tripping the empty-excluded non-match
// guard. A PERMIT rule on the same shape stays match-none (fail-closed).
func matchPolicyAddrSideWithMemo(
	cfg *config.Config,
	overlay map[string][]string,
	action config.PolicyAction,
	addrs []string,
	excluded bool,
	ip net.IP,
	family string,
	memo *addressExpansionMemo,
) bool {
	if matchAddrWithMemo(cfg, overlay, addrs, excluded, ip, family, memo) {
		return true
	}
	if !excluded || (action != config.PolicyDeny && action != config.PolicyReject) {
		return false
	}
	if cfg == nil || cfg.Security.AddressBook == nil {
		return false
	}
	return cfg.Security.AddressBook.SideIsPureSuccessfulFamilyEmptyDNS(
		addrs, overlay, cfg.Security.DynamicAddress.AddressBindings,
	)
}
