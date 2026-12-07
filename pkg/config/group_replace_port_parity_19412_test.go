package config

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// #19412: #18325 accidentally dropped `groupReplace: true` from
// `firewall family inet6 filter term from source-port-except` when adding
// `refuseNonLeafBlockChildren: true`. Without `groupReplace: true`,
// `isLeafListSchema` returned true and routed hyphen ranges (`1024-65535`)
// through `leafListUnionEligible` -> `leafListCarriesRange`, which checked
// only `"to"` and silently merged the group range into the inline list.
// On a `discard`/`reject` term this failed OPEN vs the identical `family inet`
// term.
//
// In addition, `security nat source pool <p> port range` was a `multi: true`
// leaf without `groupReplace: true`, so non-`to` shapes (`low <lo> high <hi>`
// or single `<port>`) token-unioned under `apply-groups` instead of letting
// inline override group.

func sortedStrings19412(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func assertPortsExact19412(t *testing.T, what string, got, want []string) {
	t.Helper()
	g := sortedStrings19412(got)
	w := sortedStrings19412(want)
	if len(g) != len(w) {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
	for i := range w {
		if g[i] != w[i] {
			t.Fatalf("%s: got %v, want %v", what, got, want)
		}
	}
}

func expandAndCompileFilterTerm19412(t *testing.T, family, groupStmt, inlineStmt, action string) *FirewallFilterTerm {
	t.Helper()
	famOpen, famClose := "", ""
	if family != "implicit" {
		famOpen = "family " + family + " {"
		famClose = "}"
	}
	text := fmt.Sprintf(`
groups {
    G {
        firewall {
            %s
                filter F {
                    term T1 {
                        from {
                            %s
                        }
                        then %s;
                    }
                }
            %s
        }
    }
}
firewall {
    %s
        filter F {
            term T1 {
                apply-groups G;
                from {
                    %s
                }
                then %s;
            }
        }
    %s
}
`, famOpen, groupStmt, action, famClose, famOpen, inlineStmt, action, famClose)

	tree := parseHierText(t, text)
	if err := tree.ExpandGroups(); err != nil {
		t.Fatalf("ExpandGroups(%s): %v", family, err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig(%s): %v", family, err)
	}
	var f *FirewallFilter
	switch family {
	case "inet6":
		f = cfg.Firewall.FiltersInet6["F"]
	case "inet", "implicit":
		f = cfg.Firewall.FiltersInet["F"]
	case "any":
		f4 := cfg.Firewall.FiltersInet["F"]
		f6 := cfg.Firewall.FiltersInet6["F"]
		if f4 == nil || f6 == nil || len(f4.Terms) != 1 || len(f6.Terms) != 1 {
			t.Fatalf("family any filter F missing compiled term: inet=%v inet6=%v", f4, f6)
		}
		assertPortsExact19412(t, "family any inet vs inet6 SourcePortsExcept parity",
			f6.Terms[0].SourcePortsExcept, f4.Terms[0].SourcePortsExcept)
		return f6.Terms[0]
	default:
		t.Fatalf("unexpected family %q", family)
	}
	if f == nil || len(f.Terms) != 1 {
		t.Fatalf("filter F term T1 missing for family %s: %#v", family, f)
	}
	return f.Terms[0]
}

// TestFirewallInet6SourcePortExceptHyphenRangeParity19412 verifies full
// family inet6 vs family inet (plus family any and implicit filter) parity
// for `source-port-except` apply-groups merges with hyphen ranges across all
// four AST shapes (leaf/leaf, leaf/block, block/leaf, block/block) and both
// directions (group range vs inline scalar, group scalar vs inline range).
func TestFirewallInet6SourcePortExceptHyphenRangeParity19412(t *testing.T) {
	type shape struct {
		name      string
		groupVal  func(v string) string
		inlineVal func(v string) string
	}
	leaf := func(v string) string { return "source-port-except " + v + ";" }
	block := func(v string) string { return "source-port-except { " + v + "; }" }
	shapes := []shape{
		{"leaf/leaf", leaf, leaf},
		{"leaf/block", leaf, block},
		{"block/leaf", block, leaf},
		{"block/block", block, block},
	}

	cases := []struct {
		name      string
		groupPort string
		inlinePt  string
		want      []string
	}{
		// Group carries hyphen range, inline carries single port -> inline wins.
		// On a discard term, merging 1024-65535 into inline 53 fails OPEN.
		{"group-range-vs-inline-scalar", "1024-65535", "53", []string{"53"}},
		// Inline carries hyphen range, group carries single port -> inline wins.
		{"inline-range-vs-group-scalar", "53", "1024-65535", []string{"1024-65535"}},
		// Named-port hyphen range (`http-https` -> `80-443`) overrides cleanly.
		{"group-named-range-vs-inline-scalar", "http-https", "53", []string{"53"}},
		{"inline-named-range-vs-group-scalar", "53", "http-https", []string{"80-443"}},
		// Range-free control: discrete ports still union cleanly.
		{"range-free-discrete-union", "443", "53", []string{"443", "53"}},
		// Hyphenated single service name (`ftp-data` -> 20) is NOT a range:
		// it must still union with inline `ssh` (-> 22).
		{"hyphenated-service-name-unions", "ftp-data", "ssh", []string{"20", "22"}},
	}

	for _, tc := range cases {
		for _, sh := range shapes {
			t.Run(tc.name+"/"+sh.name, func(t *testing.T) {
				inetTerm := expandAndCompileFilterTerm19412(t, "inet",
					sh.groupVal(tc.groupPort), sh.inlineVal(tc.inlinePt), "discard")
				inet6Term := expandAndCompileFilterTerm19412(t, "inet6",
					sh.groupVal(tc.groupPort), sh.inlineVal(tc.inlinePt), "discard")
				anyTerm := expandAndCompileFilterTerm19412(t, "any",
					sh.groupVal(tc.groupPort), sh.inlineVal(tc.inlinePt), "discard")
				implicitTerm := expandAndCompileFilterTerm19412(t, "implicit",
					sh.groupVal(tc.groupPort), sh.inlineVal(tc.inlinePt), "discard")

				for fam, term := range map[string]*FirewallFilterTerm{
					"inet":     inetTerm,
					"inet6":    inet6Term,
					"any":      anyTerm,
					"implicit": implicitTerm,
				} {
					if len(term.UnknownPorts) != 0 {
						t.Fatalf("%s unexpected UnknownPorts: %v", fam, term.UnknownPorts)
					}
					assertPortsExact19412(t, fam+" SourcePortsExcept", term.SourcePortsExcept, tc.want)
				}
				assertPortsExact19412(t, "inet6 vs inet parity", inet6Term.SourcePortsExcept, inetTerm.SourcePortsExcept)
			})
		}
	}
}

// TestFirewallAndNATPortLeavesGroupReplaceCensus19412 pins the schema-table
// invariant across every firewall family (`inet`, `inet6`, `any`, implicit
// `filter`) and NAT table (`source`, `destination`, pool `port range`):
// every multi-value firewall/NAT port leaf must set `groupReplace: true`,
// match `isGroupReplacePortSchema` / `groupReplacePortLeavesSet14444` where
// it is a match-list port leaf, and stay symmetric across all firewall
// families.
func TestFirewallAndNATPortLeavesGroupReplaceCensus19412(t *testing.T) {
	portLeaves := []string{
		"destination-port",
		"source-port",
		"destination-port-except",
		"source-port-except",
	}

	// 1. Explicit firewall family census (inet, inet6, any, implicit filter).
	type fwSpelling struct {
		name         string
		ancestorPath [][]string
		fromNode     *schemaNode
	}
	famNode := schemaFirewall.children["family"]
	if famNode == nil {
		t.Fatal("schemaFirewall missing family child")
	}
	spellings := []fwSpelling{
		{
			name:         "firewall family inet",
			ancestorPath: [][]string{{"firewall"}, {"family", "inet"}, {"filter", "F"}, {"term", "T"}, {"from"}},
			fromNode:     famNode.children["inet"].children["filter"].children["term"].children["from"],
		},
		{
			name:         "firewall family inet6",
			ancestorPath: [][]string{{"firewall"}, {"family", "inet6"}, {"filter", "F"}, {"term", "T"}, {"from"}},
			fromNode:     famNode.children["inet6"].children["filter"].children["term"].children["from"],
		},
		{
			name:         "firewall family any",
			ancestorPath: [][]string{{"firewall"}, {"family", "any"}, {"filter", "F"}, {"term", "T"}, {"from"}},
			fromNode:     famNode.children["any"].children["filter"].children["term"].children["from"],
		},
		{
			name:         "firewall filter (implicit inet)",
			ancestorPath: [][]string{{"firewall"}, {"filter", "F"}, {"term", "T"}, {"from"}},
			fromNode:     schemaFirewall.children["filter"].children["term"].children["from"],
		},
	}

	portSet := groupReplacePortLeavesSet14444()
	inetFrom := spellings[0].fromNode
	for _, sp := range spellings {
		for _, leafName := range portLeaves {
			leaf := sp.fromNode.children[leafName]
			if leaf == nil {
				t.Fatalf("%s: missing port leaf %q", sp.name, leafName)
			}
			if !leaf.multi || leaf.children != nil || leaf.args > 1 {
				t.Errorf("%s %q: unexpected leaf shape multi=%v children=%v args=%d",
					sp.name, leafName, leaf.multi, leaf.children != nil, leaf.args)
			}
			if !leaf.groupReplace {
				t.Errorf("%s %q: missing groupReplace: true (#19412 regression)", sp.name, leafName)
			}
			if !portSet[leaf] {
				t.Errorf("%s %q: schema pointer missing from groupReplacePortLeavesSet14444", sp.name, leafName)
			}
			if !isGroupReplacePortSchema(sp.ancestorPath, leafName) {
				t.Errorf("%s %q: isGroupReplacePortSchema returned false", sp.name, leafName)
			}
			if isLeafListSchema(sp.ancestorPath, leafName) {
				t.Errorf("%s %q: isLeafListSchema returned true (must be opted out via groupReplace)", sp.name, leafName)
			}
			if !groupReplaceLeafAt14444(sp.ancestorPath, leafName) {
				t.Errorf("%s %q: groupReplaceLeafAt14444 returned false", sp.name, leafName)
			}
			// Parity with family inet on every merge/refusal flag.
			ref := inetFrom.children[leafName]
			if leaf.groupReplace != ref.groupReplace ||
				leaf.refuseNonLeafBlockChildren != ref.refuseNonLeafBlockChildren {
				t.Errorf("%s %q drifted from inet: groupReplace=%v/%v refuseNonLeafBlockChildren=%v/%v",
					sp.name, leafName, leaf.groupReplace, ref.groupReplace,
					leaf.refuseNonLeafBlockChildren, ref.refuseNonLeafBlockChildren)
			}
		}
	}

	// 2. NAT match destination-port (source + destination) and source pool port range.
	natNode := schemaSecurity.children["nat"]
	if natNode == nil {
		t.Fatal("schemaSecurity missing nat child")
	}
	for _, dir := range []string{"source", "destination"} {
		leaf := natNode.children[dir].children["rule-set"].children["rule"].children["match"].children["destination-port"]
		anc := [][]string{{"security"}, {"nat"}, {dir}, {"rule-set", "RS"}, {"rule", "R"}, {"match"}}
		if leaf == nil {
			t.Fatalf("security nat %s rule-set rule match missing destination-port", dir)
		}
		if !leaf.groupReplace {
			t.Errorf("security nat %s rule match destination-port: missing groupReplace: true", dir)
		}
		if !portSet[leaf] {
			t.Errorf("security nat %s rule match destination-port: missing from groupReplacePortLeavesSet14444", dir)
		}
		if !isGroupReplacePortSchema(anc, "destination-port") {
			t.Errorf("security nat %s rule match destination-port: isGroupReplacePortSchema returned false", dir)
		}
	}

	poolPortRange := natNode.children["source"].children["pool"].children["port"].children["range"]
	poolPortAnc := [][]string{{"security"}, {"nat"}, {"source"}, {"pool", "P"}, {"port"}}
	if poolPortRange == nil {
		t.Fatal("security nat source pool port missing range leaf")
	}
	if !poolPortRange.groupReplace {
		t.Errorf("security nat source pool port range: missing groupReplace: true")
	}
	if isLeafListSchema(poolPortAnc, "range") {
		t.Errorf("security nat source pool port range: isLeafListSchema must be false")
	}
	if portSet[poolPortRange] || isGroupReplacePortSchema(poolPortAnc, "range") {
		t.Errorf("security nat source pool port range must override unconditionally, not enter port-list union")
	}

	// 3. Exhaustive recursive walk of schemaFirewall and schemaSecurity.nat:
	// no multi-value leaf with a port keyword (or under `port`) may omit groupReplace.
	seen := map[*schemaNode]bool{}
	var walk func(prefix string, n *schemaNode)
	walk = func(prefix string, n *schemaNode) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		for k, c := range n.children {
			path := prefix + " " + k
			if c != nil && c.multi && c.children == nil && c.args <= 1 {
				if strings.Contains(k, "port") || (strings.HasSuffix(prefix, " port") && k == "range") {
					if !c.groupReplace {
						t.Errorf("multi-value port/range leaf %q omits groupReplace: true", path)
					}
				}
			}
			walk(path, c)
		}
		if n.wildcard != nil {
			walk(prefix+" <*>", n.wildcard)
		}
	}
	walk("firewall", schemaFirewall)
	walk("security nat", natNode)
}

// TestSourceNATPoolPortRangeGroupOverride19412 proves that `security nat
// source pool <p> port range` overrides cleanly under apply-groups for every
// syntax (`low <lo> high <hi>`, single `<port>`, and `<lo> to <hi>`), never
// token-unioning two pool port ranges into an invalid multi-token spec.
func TestSourceNATPoolPortRangeGroupOverride19412(t *testing.T) {
	cases := []struct {
		name        string
		groupRange  string
		inlineRange string
		wantLow     int
		wantHigh    int
	}{
		{"legacy-low-high", "low 1024 high 2047", "low 3000 high 4000", 3000, 4000},
		{"single-port", "1024", "2048", 2048, 2048},
		{"junos-to-range", "1024 to 2047", "3000 to 4000", 3000, 4000},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := setTreeFromCommands(t, []string{
				"set groups g security nat source pool p1 address 203.0.113.1/32",
				"set groups g security nat source pool p1 port range " + tc.groupRange,
				"set security nat source pool p1 address 203.0.113.1/32",
				"set security nat source pool p1 port range " + tc.inlineRange,
				"set apply-groups g",
			})
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig(%s): %v", tc.name, err)
			}
			pool := cfg.Security.NAT.SourcePools["p1"]
			if pool == nil {
				t.Fatalf("pool p1 not compiled")
			}
			if pool.PortLow != tc.wantLow || pool.PortHigh != tc.wantHigh {
				t.Fatalf("pool p1 port range = [%d,%d], want [%d,%d]",
					pool.PortLow, pool.PortHigh, tc.wantLow, tc.wantHigh)
			}
		})
	}
}

// TestLeafListCarriesRangeDefenseInDepth19412 pins both range predicates:
//   - port-scoped `isNumericHyphenRange` and `groupReplaceBlockCarriesRange14444`
//     detect numeric hyphen ranges (`1024-65535`), named-port hyphen ranges
//     (`http-https`, `80-https`, `http-443`), and `"to"` ranges across both
//     leaf and block shapes, while keeping single hyphenated services
//     (`ftp-data`, `kerberos-sec`) and malformed/non-range tokens false;
//   - generic `leafListCarriesRange` detects `"to"` ranges and guards nil/empty
//     nodes, but MUST NOT match numeric-hyphen tokens (`10-20`, `8000-8080`)
//     schema-blindly: non-port leaf-lists (security policy `source-address` /
//     `application`, firewall `source-prefix-list`, interfaces, ICMP types)
//     carrying user-defined numeric-hyphen or hyphenated names must continue to
//     UNION under apply-groups so group-inherited deny/discard rules are never
//     silently dropped.
func TestLeafListCarriesRangeDefenseInDepth19412(t *testing.T) {
	leafNode := func(key string, vals ...string) *Node {
		return &Node{
			Keys:   append([]string{key}, vals...),
			IsLeaf: true,
		}
	}
	blockNode := func(key string, lines ...[]string) *Node {
		kids := make([]*Node, 0, len(lines))
		for _, ln := range lines {
			kids = append(kids, &Node{Keys: ln, IsLeaf: true})
		}
		return &Node{
			Keys:     []string{key},
			Children: kids,
		}
	}

	// 1. Direct unit checks on isNumericHyphenRange.
	for _, tok := range []string{"1024-65535", "0-65535", "80-443", "10-20"} {
		if !isNumericHyphenRange(tok) {
			t.Errorf("isNumericHyphenRange(%q) = false, want true", tok)
		}
	}
	for _, tok := range []string{
		"", "-", "-80", "80-", "10-20-30", "+80-90", "53",
		"junos-http", "ge-0/0/0", "tcp-syn", "ftp-data", "kerberos-sec",
		"echo-request", "10-20.example.com", "http-https", "80-https",
	} {
		if isNumericHyphenRange(tok) {
			t.Errorf("isNumericHyphenRange(%q) = true, want false", tok)
		}
	}

	// 2. "to" ranges are recognized by BOTH leafListCarriesRange and
	// groupReplaceBlockCarriesRange14444 across leaf and block shapes.
	toCases := []struct {
		name string
		node *Node
	}{
		{"leaf/to-range", leafNode("destination-port", "1000", "to", "2000")},
		{"block/to-range", blockNode("destination-port", []string{"1000", "to", "2000"})},
	}
	for _, tc := range toCases {
		if !leafListCarriesRange(tc.node) {
			t.Errorf("leafListCarriesRange(%s) = false, want true", tc.name)
		}
		if !groupReplaceBlockCarriesRange14444(tc.node) {
			t.Errorf("groupReplaceBlockCarriesRange14444(%s) = false, want true", tc.name)
		}
	}

	// 3. Port-scoped hyphen ranges (numeric and named-port) are recognized by
	// groupReplaceBlockCarriesRange14444, while generic leafListCarriesRange
	// MUST return false so non-port leaf-lists with numeric-hyphen object names
	// (e.g. `10-20`, `8000-8080`) still union under apply-groups.
	portOnlyRanges := []struct {
		name string
		node *Node
	}{
		{"leaf/numeric-hyphen", leafNode("source-port-except", "1024-65535")},
		{"leaf/numeric-hyphen-mixed", leafNode("source-port-except", "53", "1024-65535")},
		{"block/numeric-hyphen", blockNode("source-port-except", []string{"1024-65535"})},
		{"block/numeric-hyphen-mixed", blockNode("source-port-except", []string{"53"}, []string{"80-443"})},
		{"leaf/named-http-https", leafNode("source-port-except", "http-https")},
		{"leaf/named-80-https", leafNode("source-port-except", "80-https")},
		{"leaf/named-http-443", leafNode("source-port-except", "http-443")},
		{"block/named-http-https", blockNode("source-port-except", []string{"http-https"})},
		{"leaf/non-port-10-20", leafNode("source-address", "10-20")},
		{"leaf/non-port-8000-8080", leafNode("application", "8000-8080")},
	}
	for _, tc := range portOnlyRanges {
		if leafListCarriesRange(tc.node) {
			t.Errorf("generic leafListCarriesRange(%s) = true, want false (must not match hyphen tokens schema-blindly)", tc.name)
		}
		if !groupReplaceBlockCarriesRange14444(tc.node) {
			t.Errorf("groupReplaceBlockCarriesRange14444(%s) = false, want true", tc.name)
		}
	}

	// 4. Negative controls: nil, empty, single hyphenated services, malformed
	// tokens, and non-range identifiers return false in BOTH predicates.
	negative := []struct {
		name string
		node *Node
	}{
		{"nil", nil},
		{"empty-keys", &Node{IsLeaf: true}},
		{"leaf/junos-http", leafNode("application", "junos-http")},
		{"block/junos-http", blockNode("application", []string{"junos-http"}, []string{"junos-dns-udp"})},
		{"leaf/ge-0/0/0", leafNode("interface", "ge-0/0/0")},
		{"leaf/ge-0/0/0.0", leafNode("interface", "ge-0/0/0.0")},
		{"leaf/tcp-syn", leafNode("tcp-flags", "tcp-syn")},
		{"leaf/ftp-data", leafNode("destination-port", "ftp-data")},
		{"leaf/kerberos-sec", leafNode("destination-port", "kerberos-sec")},
		{"leaf/echo-request", leafNode("icmp-type", "echo-request")},
		{"leaf/hostname-digits-hyphen", leafNode("domain-search", "10-20.example.com")},
		{"leaf/leading-dash", leafNode("source-port", "-80")},
		{"leaf/trailing-dash", leafNode("source-port", "80-")},
		{"leaf/double-dash", leafNode("source-port", "10-20-30")},
		{"leaf/signed-range", leafNode("source-port", "+80-90")},
		{"leaf/plain-port", leafNode("source-port-except", "53")},
	}
	for _, tc := range negative {
		if leafListCarriesRange(tc.node) {
			t.Errorf("leafListCarriesRange(%s) = true, want false", tc.name)
		}
		if groupReplaceBlockCarriesRange14444(tc.node) {
			t.Errorf("groupReplaceBlockCarriesRange14444(%s) = true, want false", tc.name)
		}
	}

	// 5. End-to-end negative controls: non-port leaf-lists carrying BOTH
	// hyphenated names (`junos-http`, `ge-0/0/0.0`, `echo-request`) AND
	// user-defined numeric-hyphen object names (`source-address 10-20`,
	// `application 8000-8080`, `source-prefix-list 10-20`) MUST continue to
	// UNION under apply-groups so group-inherited deny/discard rules are never
	// silently dropped (fail-open regression guard).
	t.Run("e2e-non-port-hyphen-and-numeric-hyphen-unions", func(t *testing.T) {
		tree := setTreeFromCommands(t, []string{
			// Security policy deny rule: numeric-hyphen address & application names.
			"set groups g security policies from-zone trust to-zone untrust policy p-deny match source-address deny-group-net",
			"set groups g security policies from-zone trust to-zone untrust policy p-deny match application junos-http",
			"set security policies from-zone trust to-zone untrust policy p-deny match source-address 10-20",
			"set security policies from-zone trust to-zone untrust policy p-deny match destination-address any",
			"set security policies from-zone trust to-zone untrust policy p-deny match application 8000-8080",
			"set security policies from-zone trust to-zone untrust policy p-deny then deny",
			// Firewall discard term: numeric-hyphen source-prefix-list + hyphenated icmp-type.
			"set groups g firewall family inet6 filter F term T from source-prefix-list pl-group",
			"set groups g firewall family inet6 filter F term T from icmp-type echo-request",
			"set firewall family inet6 filter F term T from source-prefix-list 10-20",
			"set firewall family inet6 filter F term T from icmp-type echo-reply",
			"set firewall family inet6 filter F term T then discard",
			// Routing-instance hyphenated interface names.
			"set groups g routing-instances vr1 interface ge-0/0/0.0",
			"set routing-instances vr1 interface ge-0/0/1.0",
			"set apply-groups g",
		})

		srcAddrs := findNodesByKey(tree.Children, "source-address")
		if len(srcAddrs) != 1 {
			t.Fatalf("expected 1 merged policy source-address node, got %d", len(srcAddrs))
		}
		assertPortsExact19412(t, "policy source-address union with numeric-hyphen object name 10-20",
			firewallMatchValues(srcAddrs[0]), []string{"10-20", "deny-group-net"})

		apps := findNodesByKey(tree.Children, "application")
		if len(apps) != 1 {
			t.Fatalf("expected 1 merged policy application node, got %d", len(apps))
		}
		assertPortsExact19412(t, "policy application union with numeric-hyphen object name 8000-8080",
			firewallMatchValues(apps[0]), []string{"8000-8080", "junos-http"})

		plists := findNodesByKey(tree.Children, "source-prefix-list")
		if len(plists) != 1 {
			t.Fatalf("expected 1 merged firewall source-prefix-list node, got %d", len(plists))
		}
		assertPortsExact19412(t, "firewall source-prefix-list union with numeric-hyphen name 10-20",
			firewallMatchValues(plists[0]), []string{"10-20", "pl-group"})

		icmps := findNodesByKey(tree.Children, "icmp-type")
		if len(icmps) != 1 {
			t.Fatalf("expected 1 merged icmp-type node, got %d", len(icmps))
		}
		assertPortsExact19412(t, "icmp-type union with hyphenated names",
			firewallMatchValues(icmps[0]), []string{"echo-reply", "echo-request"})

		ifaces := findNodesByKey(tree.Children, "interface")
		if len(ifaces) != 1 {
			t.Fatalf("expected 1 merged interface node, got %d", len(ifaces))
		}
		assertPortsExact19412(t, "routing-instance interface union with hyphenated names",
			firewallMatchValues(ifaces[0]), []string{"ge-0/0/0.0", "ge-0/0/1.0"})
	})
}
