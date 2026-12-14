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

func validateStaticWeightValue(raw string) error {
	if raw == "" {
		return fmt.Errorf("static route next-hop weight requires a value in %d..%d", MinStaticNextHopWeight, MaxStaticNextHopWeight)
	}
	if _, ok := parseStaticNextHopWeight(raw); !ok {
		return fmt.Errorf("static route next-hop weight %q out of range (%d..%d)", raw, MinStaticNextHopWeight, MaxStaticNextHopWeight)
	}
	return nil
}

// validateStaticNextHopModifierKeys validates `weight <1..255>` modifiers in a
// next-hop / qualified-next-hop modifier run while skipping operands of sibling
// modifiers (`interface`, `preference`, `metric`) so a value literally named
// `weight` is never mistaken for the weight keyword (#19731).
func validateStaticNextHopModifierKeys(keys []string, start int, allowPrefMetric bool) error {
	for i := start; i < len(keys); {
		switch keys[i] {
		case "weight":
			if i+1 >= len(keys) {
				return fmt.Errorf("static route next-hop weight requires a value in %d..%d", MinStaticNextHopWeight, MaxStaticNextHopWeight)
			}
			if err := validateStaticWeightValue(keys[i+1]); err != nil {
				return err
			}
			i += 2
		case "interface":
			i += 2
		case "preference", "metric":
			if allowPrefMetric {
				i += 2
			} else {
				i++
			}
		case "next-table":
			// Fused route-level `next-table <target>` tail after next-hop:
			// stop scanning next-hop modifiers so a target named `weight` is
			// never mistaken for a WCMP modifier (#19731).
			return nil
		case "discard", "reject", "label":
			return nil
		default:
			i++
		}
	}
	return nil
}

// validateStaticRouteInlineKeys walks an inline `route <dst> ...` key slice
// consuming keyword operands so `next-table weight` (where `weight` is the
// routing-instance operand, not a WCMP modifier) is never flagged (#19731).
func validateStaticRouteInlineKeys(keys []string) error {
	for i := 2; i < len(keys); {
		switch keys[i] {
		case "next-table", "preference", "metric", "tag":
			i += 2
		case "label":
			i++
			for i < len(keys) && !isRouteInlineKeyword(keys[i]) {
				i++
			}
		case "next-hop":
			i++
			for i < len(keys) && !isRouteInlineKeyword(keys[i]) {
				i++
			}
			for i < len(keys) {
				if keys[i] == "interface" {
					i += 2
				} else if keys[i] == "weight" {
					if i+1 >= len(keys) {
						return fmt.Errorf("static route next-hop weight requires a value in %d..%d", MinStaticNextHopWeight, MaxStaticNextHopWeight)
					}
					if err := validateStaticWeightValue(keys[i+1]); err != nil {
						return err
					}
					i += 2
				} else {
					break
				}
			}
		case "qualified-next-hop":
			i++
			if i < len(keys) {
				i++ // skip gateway operand
			}
		qnhLoop:
			for i < len(keys) {
				switch keys[i] {
				case "interface", "preference", "metric":
					i += 2
				case "weight":
					if i+1 >= len(keys) {
						return fmt.Errorf("static route next-hop weight requires a value in %d..%d", MinStaticNextHopWeight, MaxStaticNextHopWeight)
					}
					if err := validateStaticWeightValue(keys[i+1]); err != nil {
						return err
					}
					i += 2
				default:
					break qnhLoop
				}
			}
		default:
			i++
		}
	}
	return nil
}

// validateStaticNextHopWeightsAST rejects out-of-range static WCMP next-hop
// weights (<1 or >255, or non-numeric) in actual next-hop and
// qualified-next-hop modifier positions (inline, hierarchical, nested flat-set,
// and packed braced child runs) without misclassifying operands such as
// `next-table weight` (#19587, #19731).
func validateStaticNextHopWeightsAST(tree *ConfigTree) error {
	if tree == nil {
		return nil
	}
	var walk func(n *Node, inStatic, inNextHop, inQNH bool) error
	walk = func(n *Node, inStatic, inNextHop, inQNH bool) error {
		if n == nil {
			return nil
		}
		nowStatic := inStatic || n.Name() == "static"
		nowNextHop := inNextHop
		nowQNH := inQNH
		if nowStatic {
			switch n.Name() {
			case "route":
				if err := validateStaticRouteInlineKeys(n.Keys); err != nil {
					return err
				}
			case "next-hop", "qualified-next-hop":
				nowNextHop = true
				nowQNH = n.Name() == "qualified-next-hop"
				start := 1
				if nowQNH {
					if start < len(n.Keys) {
						start++ // skip gateway operand
					}
				} else {
					for start < len(n.Keys) && !isRouteInlineKeyword(n.Keys[start]) {
						start++
					}
				}
				if err := validateStaticNextHopModifierKeys(n.Keys, start, nowQNH); err != nil {
					return err
				}
			default:
				if inNextHop {
					if n.Name() == "weight" {
						if err := validateStaticWeightValue(nodeVal(n)); err != nil {
							return err
						}
					} else if len(n.Keys) >= 2 {
						if err := validateStaticNextHopModifierKeys(n.Keys, 0, inQNH); err != nil {
							return err
						}
					}
				}
			}
		}
		for _, c := range n.Children {
			if err := walk(c, nowStatic, nowNextHop, nowQNH); err != nil {
				return err
			}
		}
		return nil
	}
	for _, c := range tree.Children {
		if err := walk(c, false, false, false); err != nil {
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
