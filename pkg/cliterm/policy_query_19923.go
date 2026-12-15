package cliterm

import (
	"fmt"
	"strings"
)

// PolicyShowQuery is the parsed tail of a `show security policies` command:
// the from-zone/to-zone selector pair, the display keyword that selects the
// view ("" = the standard view), whether `global` scopes the output to
// global policies, and the canonical selector tail forwarded to daemon text
// topics (#12902, #19923).
type PolicyShowQuery struct {
	FromZone, ToZone string
	View             string // "", "brief", "detail", "hit-count"
	GlobalOnly       bool
	FilterText       string
}

// consumePolicyZoneSelector validates and consumes one `from-zone <name>` or
// `to-zone <name>` pair at args[i]. It rejects missing values AND an adjacent
// selector keyword (`from-zone to-zone`), while unconditionally accepting any
// other token (such as a zone literally named "detail" or "global") as the
// selector value (#12902, #19923).
func consumePolicyZoneSelector(args []string, i int) (key, val string, next int, err error) {
	key = args[i]
	if i+1 >= len(args) || args[i+1] == "from-zone" || args[i+1] == "to-zone" {
		return "", "", i, fmt.Errorf("missing zone name after %q", key)
	}
	return key, args[i+1], i + 1, nil
}

// ParsePolicyShowQuery parses the full `show security policies` argument tail
// in one linear, position-independent pass. Shared by both the local CLI
// (pkg/cli) and remote CLI (cmd/cli) (#19923).
func ParsePolicyShowQuery(args []string) (q PolicyShowQuery, err error) {
	var filterParts []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "from-zone", "to-zone":
			key, val, next, err := consumePolicyZoneSelector(args, i)
			if err != nil {
				return q, err
			}
			filterParts = append(filterParts, key, val)
			if key == "from-zone" {
				q.FromZone = val
			} else {
				q.ToZone = val
			}
			i = next
		case "brief", "detail", "hit-count":
			if q.View != "" && q.View != args[i] {
				return q, fmt.Errorf("conflicting display keywords %q and %q (choose one of brief, detail, hit-count)",
					q.View, args[i])
			}
			q.View = args[i]
		case "global":
			q.GlobalOnly = true
		default:
			return q, fmt.Errorf("unrecognized filter token %q (expected from-zone/to-zone)", args[i])
		}
	}
	if q.View != "" && q.GlobalOnly {
		return q, fmt.Errorf("keyword %q cannot be combined with %q", q.View, "global")
	}
	q.FilterText = strings.Join(filterParts, " ")
	return q, nil
}

// ParsePolicyZoneFilter parses the selectors-only `from-zone X to-zone Y`
// filter string carried on ShowText RPCs (`policies-detail`,
// `policies-hit-count`). It shares selector validation with
// ParsePolicyShowQuery so direct ShowText callers cannot slip `from-zone
// to-zone` past missing-value validation (#19923).
func ParsePolicyZoneFilter(filter string) (from, to string, err error) {
	parts := strings.Fields(filter)
	for i := 0; i < len(parts); i++ {
		switch parts[i] {
		case "from-zone", "to-zone":
			key, val, next, err := consumePolicyZoneSelector(parts, i)
			if err != nil {
				return "", "", err
			}
			if key == "from-zone" {
				from = val
			} else {
				to = val
			}
			i = next
		default:
			return "", "", fmt.Errorf("unrecognized filter token %q (expected from-zone/to-zone)", parts[i])
		}
	}
	return from, to, nil
}
