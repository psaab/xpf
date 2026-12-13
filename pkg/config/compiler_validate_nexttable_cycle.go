package config

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// isDefaultNextTableTarget reports whether a raw or stripped next-table token
// names the default routing table (`inet.0` for IPv4 or `inet6.0` for IPv6).
func isDefaultNextTableTarget(raw, stripped, family string) bool {
	if raw == "" {
		raw = stripped
	}
	if family == "v6" {
		return raw == "inet6.0" || stripped == "inet6.0"
	}
	return raw == "inet.0" || stripped == "inet.0"
}

// canonicalNextTableNode normalizes a next-table target into a graph node key:
// "" for the default routing table (inet.0 / inet6.0), or the bare routing
// instance name for a VRF table.
func canonicalNextTableNode(raw, stripped, family string) string {
	if isDefaultNextTableTarget(raw, stripped, family) {
		return ""
	}
	return stripped
}

type nextTableEdge struct {
	from   string
	to     string
	prefix netip.Prefix
	rawDst string
	rawTbl string
}

func formatNextTableNode(node, family string) string {
	if node == "" {
		if family == "v6" {
			return "inet6.0"
		}
		return "inet.0"
	}
	if family == "v6" {
		return node + ".inet6.0"
	}
	return node + ".inet.0"
}

// MaxNextTableHops matches userspace-dp's `MAX_NEXT_TABLE_DEPTH = 4` recursion
// bound (#19587) so chains exceeding 4 hand-offs are rejected at commit time
// instead of silently failing closed in the dataplane.
const MaxNextTableHops = 4

type nextTableMemoKey struct {
	node   string
	prefix netip.Prefix
	depth  int
}

// validateNextTableCyclesStrict rejects any cyclic next-table route-leaking
// chain (or chain exceeding MaxNextTableHops = 4) whose prefixes have a
// non-empty intersection across global and per-instance static routes (#19587).
// Disjoint bidirectional leaks have an empty prefix intersection and are permitted.
func validateNextTableCyclesStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	edgesByFamily := map[string]map[string][]nextTableEdge{
		"v4": {},
		"v6": {},
	}
	addRoute := func(fromNode string, sr *StaticRoute) {
		if sr == nil || sr.NoInstall || sr.NextTable == "" {
			return
		}
		fam := FRRAddrFamily(sr.Destination)
		if fam != "v4" && fam != "v6" {
			return
		}
		pfx, err := netip.ParsePrefix(sr.Destination)
		if err != nil {
			return
		}
		pfx = pfx.Masked()
		raw := sr.NextTableRaw
		if raw == "" {
			raw = sr.NextTable
		}
		toNode := canonicalNextTableNode(raw, sr.NextTable, fam)
		edgesByFamily[fam][fromNode] = append(edgesByFamily[fam][fromNode], nextTableEdge{
			from:   fromNode,
			to:     toNode,
			prefix: pfx,
			rawDst: sr.Destination,
			rawTbl: raw,
		})
	}

	for _, sr := range cfg.RoutingOptions.StaticRoutes {
		addRoute("", sr)
	}
	for _, sr := range cfg.RoutingOptions.Inet6StaticRoutes {
		addRoute("", sr)
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" {
			continue
		}
		for _, sr := range ri.StaticRoutes {
			addRoute(ri.Name, sr)
		}
		for _, sr := range ri.Inet6StaticRoutes {
			addRoute(ri.Name, sr)
		}
	}

	for _, fam := range []string{"v4", "v6"} {
		adj := edgesByFamily[fam]
		if len(adj) == 0 {
			continue
		}
		nodes := make([]string, 0, len(adj))
		for n := range adj {
			nodes = append(nodes, n)
		}
		sort.Strings(nodes)
		cleared := make(map[nextTableMemoKey]struct{})
		for _, start := range nodes {
			for _, firstEdge := range adj[start] {
				if firstEdge.to == start {
					return fmt.Errorf(
						"next-table cycle detected: %s route %q next-table %q loops back to itself",
						formatNextTableNode(start, fam), firstEdge.rawDst, firstEdge.rawTbl,
					)
				}
				pathNodes := []string{start, firstEdge.to}
				if err := dfsNextTableCycle(fam, adj, firstEdge.to, firstEdge.prefix, pathNodes, cleared); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func dfsNextTableCycle(
	fam string,
	adj map[string][]nextTableEdge,
	cur string,
	running netip.Prefix,
	path []string,
	cleared map[nextTableMemoKey]struct{},
) error {
	// path holds [start, hop1, ..., cur], so hops traversed so far = len(path)-1.
	hops := len(path) - 1
	memo := nextTableMemoKey{node: cur, prefix: running, depth: hops}
	if _, ok := cleared[memo]; ok {
		return nil
	}
	for _, edge := range adj[cur] {
		inter, ok := intersectPrefixes(running, edge.prefix)
		if !ok {
			continue
		}
		// Check if edge.to closes a cycle with any node currently on the path.
		for idx, n := range path {
			if n == edge.to {
				cycle := make([]string, 0, len(path)-idx+1)
				for _, cn := range path[idx:] {
					cycle = append(cycle, formatNextTableNode(cn, fam))
				}
				cycle = append(cycle, formatNextTableNode(edge.to, fam))
				return fmt.Errorf(
					"next-table cycle detected for overlapping prefix %s: %s",
					inter.String(), strings.Join(cycle, " -> "),
				)
			}
		}
		if hops+1 > MaxNextTableHops {
			chain := make([]string, 0, len(path)+1)
			for _, cn := range path {
				chain = append(chain, formatNextTableNode(cn, fam))
			}
			chain = append(chain, formatNextTableNode(edge.to, fam))
			return fmt.Errorf(
				"next-table recursion depth exceeds maximum of %d hops for overlapping prefix %s: %s",
				MaxNextTableHops, inter.String(), strings.Join(chain, " -> "),
			)
		}
		if err := dfsNextTableCycle(fam, adj, edge.to, inter, append(path, edge.to), cleared); err != nil {
			return err
		}
	}
	cleared[memo] = struct{}{}
	return nil
}

// intersectPrefixes returns the non-empty intersection of two masked IP
// prefixes of the same family (the more-specific prefix when they overlap).
func intersectPrefixes(a, b netip.Prefix) (netip.Prefix, bool) {
	if !a.Overlaps(b) {
		return netip.Prefix{}, false
	}
	if a.Bits() >= b.Bits() {
		return a, true
	}
	return b, true
}
