package cmdtree

import (
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// InterfaceSummaryFilterMatches reports whether an operator-supplied
// `show interfaces <filter>` selector matches an authored zone-member
// interface name (for example "reth0.50", "ge-0/0/1.0", or "ge-0/0/1")
// (#20555).
//
// Matching is strictly anchored on a dot boundary and normalizes Junos slash
// vs Linux dash spellings via config.LinuxIfName:
//   - An empty filter matches every member.
//   - A dotted filter (e.g. "reth0.5", "ge-0-0-1.0") matches only that exact
//     logical unit (never "reth0.50").
//   - A bare physical filter (e.g. "ge-0/0/1" or "ge-0-0-1") matches that
//     exact name or its ".<unit>" descendants (never "ge-0/0/10.0").
func InterfaceSummaryFilterMatches(filter, member string) bool {
	if filter == "" {
		return true
	}
	if matchAnchoredIfaceFilter(filter, member) {
		return true
	}
	return matchAnchoredIfaceFilter(config.LinuxIfName(filter), config.LinuxIfName(member))
}

func matchAnchoredIfaceFilter(filter, candidate string) bool {
	if candidate == filter {
		return true
	}
	if strings.Contains(filter, ".") {
		return false
	}
	return strings.HasPrefix(candidate, filter+".")
}
