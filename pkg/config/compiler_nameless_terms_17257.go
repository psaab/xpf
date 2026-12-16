package config

import (
	"fmt"
	"sort"
	"strings"
)

const namelessFirewallSyntheticPrefix17257 = "nameless-term-17257-"

// neutralizePackedNamelessTerms17257 restores terms lost by section lowering
// at their AST-authored ordinals. Packed sites are absent from the section
// compiler's output, so restoration inserts them without consuming a later
// typed-visible nameless marker. Firewall placeholders discard without match
// constraints, making tolerant recovery fail-closed rather than accidental
// accept or a precedence inversion.
func neutralizePackedNamelessTerms17257(cfg *Config, firewallSites []firewallNamelessSite17257, policySites []policyNamelessSite17257) {
	if cfg == nil {
		return
	}
	// Sites arrive in (family, filter) order, not authored order; process
	// per filter in authored (ordinal) order with a running slot offset so
	// multiple placeholders keep authored order and names (Sol MINOR).
	type fwKey struct{ family, filter string }
	fwOrder := make([]fwKey, 0, len(firewallSites))
	fwByKey := make(map[fwKey][]firewallNamelessSite17257)
	for _, site := range firewallSites {
		k := fwKey{site.family, site.filter}
		if _, seen := fwByKey[k]; !seen {
			fwOrder = append(fwOrder, k)
		}
		fwByKey[k] = append(fwByKey[k], site)
	}
	firewallSites = firewallSites[:0]
	for _, k := range fwOrder {
		sites := fwByKey[k]
		sort.SliceStable(sites, func(i, j int) bool { return sites[i].ordinal < sites[j].ordinal })
		firewallSites = append(firewallSites, sites...)
	}
	insertedFW := make(map[fwKey]int)
	for _, site := range firewallSites {
		if _, colliding := cfg.Firewall.CollidingNames[site.filter]; colliding {
			continue
		}
		var pools []struct {
			family  string
			filters map[string]*FirewallFilter
		}
		switch site.family {
		case "", "inet":
			pools = append(pools, struct {
				family  string
				filters map[string]*FirewallFilter
			}{"inet", cfg.Firewall.FiltersInet})
		case "inet6":
			pools = append(pools, struct {
				family  string
				filters map[string]*FirewallFilter
			}{"inet6", cfg.Firewall.FiltersInet6})
		case "any":
			pools = append(pools,
				struct {
					family  string
					filters map[string]*FirewallFilter
				}{"inet", cfg.Firewall.FiltersInet},
				struct {
					family  string
					filters map[string]*FirewallFilter
				}{"inet6", cfg.Firewall.FiltersInet6},
			)
		case "bridge", "ethernet-switching":
			// #19575 / #20454: bridge and ethernet-switching filters compile
			// into FiltersBridge; retain the unconstrained discard placeholder
			// at its authored ordinal so later accept terms cannot bypass it.
			pools = append(pools, struct {
				family  string
				filters map[string]*FirewallFilter
			}{"bridge", cfg.Firewall.FiltersBridge})
		default:
			// Undeclared family tokens are quarantined by compileFirewall.
			continue
		}
		for _, pool := range pools {
			filter := pool.filters[site.filter]
			if filter == nil {
				continue
			}
			// Per-POOL offset: a family-any site inserts into both pools;
			// the inet insertion must not shift the inet6 slot (Kimi MAJOR).
			index := site.expanded + insertedFW[fwKey{pool.family, site.filter}]
			placeholder := &FirewallFilterTerm{
				Name:     firewallNamelessPlaceholderName17257(site.first, site.ordinal, filter.Terms),
				Action:   FilterActionDiscard,
				nameless: true,
			}
			if index > len(filter.Terms) {
				index = len(filter.Terms)
			}
			filter.Terms = append(filter.Terms, nil)
			copy(filter.Terms[index+1:], filter.Terms[index:])
			filter.Terms[index] = placeholder
			insertedFW[fwKey{pool.family, site.filter}]++
		}
	}

	for _, site := range policySites {
		statement := cfg.PolicyOptions.PolicyStatements[site.policy]
		if statement == nil {
			continue
		}
		index := site.expanded
		placeholder := &PolicyTerm{Name: site.first, nameless: true}
		if index > len(statement.Terms) {
			index = len(statement.Terms)
		}
		statement.Terms = append(statement.Terms, nil)
		copy(statement.Terms[index+1:], statement.Terms[index:])
		statement.Terms[index] = placeholder
	}
}

func firewallNamelessPlaceholderName17257(first string, ordinal int, terms []*FirewallFilterTerm) string {
	if first != "" {
		return first
	}
	base := fmt.Sprintf("%s%d", namelessFirewallSyntheticPrefix17257, ordinal)
	candidate := base
	for suffix := 1; ; suffix++ {
		used := false
		for _, term := range terms {
			if term != nil && term.Name == candidate {
				used = true
				break
			}
		}
		if !used {
			return candidate
		}
		candidate = fmt.Sprintf("%s-%d", base, suffix)
	}
}

// NamelessTermAlarmWarnings17257 re-derives the nameless-term alarm from
// retained term markers. The active config, not its transient cfg.Warnings,
// is authoritative so the alarm survives show-command recomputation and
// remains present for as long as tolerant compilation retains the marker.
func NamelessTermAlarmWarnings17257(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	var warnings []string
	for _, family := range []struct {
		name    string
		filters map[string]*FirewallFilter
	}{
		{name: "inet", filters: cfg.Firewall.FiltersInet},
		{name: "inet6", filters: cfg.Firewall.FiltersInet6},
		{name: "bridge", filters: cfg.Firewall.FiltersBridge},
	} {
		names := make([]string, 0, len(family.filters))
		for name := range family.filters {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			filter := family.filters[name]
			if filter == nil {
				continue
			}
			for _, term := range filter.Terms {
				if term == nil || !term.nameless {
					continue
				}
				first := term.Name
				if strings.HasPrefix(first, namelessFirewallSyntheticPrefix17257) {
					first = ""
				}
				warnings = append(warnings, firewallNamelessError12526(firewallNamelessSite17257{
					family: family.name, filter: name, first: first,
				}).Error())
			}
		}
	}
	for _, err := range policyNamelessTermErrors12521(cfg) {
		warnings = append(warnings, err.Error())
	}
	for i, warning := range warnings {
		warnings[i] = warning + " (nameless term retained from tolerant compilation)"
	}
	return warnings
}
