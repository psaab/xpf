package config

import (
	"fmt"
	"strconv"
)

const (
	// MinStaticNextHopWeight is the minimum configurable static WCMP next-hop weight.
	MinStaticNextHopWeight = 1
	// MaxStaticNextHopWeight is the maximum configurable static WCMP next-hop weight.
	MaxStaticNextHopWeight = 255
)

// parseStaticNextHopWeight parses a static WCMP weight token in [1..255].
// Returns (weight, true) when valid; (0, false) otherwise so lenient loads
// fall back to default weight 1 without panicking.
func parseStaticNextHopWeight(raw string) (int, bool) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < MinStaticNextHopWeight || n > MaxStaticNextHopWeight {
		return 0, false
	}
	return n, true
}

// validateStaticNextHopWeightsAST rejects out-of-range static WCMP next-hop
// weights (<1 or >255, or non-numeric) in both inline/packed and hierarchical
// static route AST shapes (#19587).
func validateStaticNextHopWeightsAST(tree *ConfigTree) error {
	if tree == nil {
		return nil
	}
	var walk func(n *Node, inStatic bool) error
	walk = func(n *Node, inStatic bool) error {
		if n == nil {
			return nil
		}
		nowStatic := inStatic || n.Name() == "static"
		if nowStatic && (n.Name() == "route" || n.Name() == "next-hop" || n.Name() == "qualified-next-hop") {
			for i := 0; i < len(n.Keys); i++ {
				if n.Keys[i] == "weight" {
					if i+1 >= len(n.Keys) {
						return fmt.Errorf("static route next-hop weight requires a value in %d..%d", MinStaticNextHopWeight, MaxStaticNextHopWeight)
					}
					if _, ok := parseStaticNextHopWeight(n.Keys[i+1]); !ok {
						return fmt.Errorf("static route next-hop weight %q out of range (%d..%d)", n.Keys[i+1], MinStaticNextHopWeight, MaxStaticNextHopWeight)
					}
					i++
				}
			}
			for _, c := range n.Children {
				if c == nil {
					continue
				}
				if c.Name() == "weight" {
					v := nodeVal(c)
					if _, ok := parseStaticNextHopWeight(v); !ok {
						return fmt.Errorf("static route next-hop weight %q out of range (%d..%d)", v, MinStaticNextHopWeight, MaxStaticNextHopWeight)
					}
					continue
				}
				// Packed one-line child runs inside braces, e.g.
				// `next-hop 10.0.1.2 { interface ge-0/0/0.0 weight 256; }`.
				for i := 1; i < len(c.Keys); i++ {
					if c.Keys[i] == "weight" {
						if i+1 >= len(c.Keys) {
							return fmt.Errorf("static route next-hop weight requires a value in %d..%d", MinStaticNextHopWeight, MaxStaticNextHopWeight)
						}
						if _, ok := parseStaticNextHopWeight(c.Keys[i+1]); !ok {
							return fmt.Errorf("static route next-hop weight %q out of range (%d..%d)", c.Keys[i+1], MinStaticNextHopWeight, MaxStaticNextHopWeight)
						}
						i++
					}
				}
			}
		}
		for _, c := range n.Children {
			if err := walk(c, nowStatic); err != nil {
				return err
			}
		}
		return nil
	}
	for _, c := range tree.Children {
		if err := walk(c, false); err != nil {
			return err
		}
	}
	return nil
}

// applyStaticNextHopWeight attaches weight (when > 0) to a NextHopEntry.
func applyStaticNextHopWeight(entry NextHopEntry, weight int) NextHopEntry {
	if weight > 0 {
		entry.Weight = weight
	}
	return entry
}

// staticNextHopSchema19587 resolves the schema node for `static route <*> next-hop`
// so braced one-line leaf runs (`next-hop <ip> { interface <if> weight <w>; }`)
// expand identically to separate lines (#9156, #19587).
func staticNextHopSchema19587() *schemaNode {
	rs := staticRouteSchema9792()
	if rs == nil || rs.children == nil {
		return nil
	}
	return rs.children["next-hop"]
}

// mergeStaticNextHopEntry merges a new plain next-hop entry into an existing
// slice, conserving interface and weight modifiers across split `set` or
// repeated hierarchical `next-hop <target> { ... }` blocks (#8436, #12308, #19587).
// Never absorbs qualified-next-hop entries (`qualified == true`) and never
// collapses distinct non-empty egress interfaces (e.g. IPv6 link-local gateways
// over two interfaces).
func mergeStaticNextHopEntry(hops []NextHopEntry, entry NextHopEntry) []NextHopEntry {
	if !entry.qualified && !entry.HasPreference && !entry.HasMetric {
		for i := range hops {
			if hops[i].qualified || hops[i].HasPreference || hops[i].HasMetric {
				continue
			}
			sameAddr := entry.Address != "" &&
				hops[i].Address == entry.Address &&
				(hops[i].Interface == "" || entry.Interface == "" || hops[i].Interface == entry.Interface)
			sameIfOnly := entry.Address == "" && entry.Interface != "" &&
				((hops[i].Address == "" && hops[i].Interface == entry.Interface) ||
					hops[i].Address == entry.Interface)
			promoteIfOnly := hops[i].Address == "" && hops[i].Interface != "" &&
				entry.Address == hops[i].Interface
			if sameAddr {
				if entry.Interface != "" {
					hops[i].Interface = entry.Interface
				}
				if entry.Weight > 0 {
					hops[i].Weight = entry.Weight
				}
				return hops
			}
			if sameIfOnly {
				if entry.Weight > 0 {
					hops[i].Weight = entry.Weight
				}
				return hops
			}
			if promoteIfOnly {
				hops[i].Address = entry.Address
				if entry.Interface != "" {
					hops[i].Interface = entry.Interface
				}
				if entry.Weight > 0 {
					hops[i].Weight = entry.Weight
				}
				return hops
			}
		}
	}
	return append(hops, entry)
}
