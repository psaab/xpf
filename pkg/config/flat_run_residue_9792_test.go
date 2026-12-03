package config

import (
	"strings"
	"testing"
)

// TestFlatRunResidueSchemasResolve9792 pins every #9792 resolver non-nil and
// carrying the leaves its register row names. A resolver that returned nil
// would make expandRun9235 a no-op and silently turn the fix off at that site.
func TestFlatRunResidueSchemasResolve9792(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  *schemaNode
		want []string
	}{
		{"screen tcp syn-flood", synFloodSchema9792(), []string{"alarm-threshold", "attack-threshold"}},
		{"screen limit-session", limitSessionSchema9792(), []string{"destination-ip-based", "source-ip-based"}},
		{"security-zone", securityZoneSchema9792(), []string{"description", "screen"}},
		{"global policy", policySchema9792(true), []string{"description", "scheduler-name"}},
		{"from-zone policy", policySchema9792(false), []string{"description", "scheduler-name"}},
		{"nat64 rule-set", nat64RuleSetSchema9792(), []string{"prefix", "source-pool"}},
		{"dynamic-address feed-server", feedServerSchema9792(), []string{"hostname", "hold-interval"}},
		{"flow traceoptions packet-filter", packetFilterSchema9792(), []string{"destination-prefix", "protocol"}},
		{"bridge-domain", bridgeDomainSchema9792(), []string{"domain-type", "routing-interface"}},
		{"class-of-service interface", cosInterfaceSchema9792(), []string{"output-traffic-control-profile", "priority-low-min-share"}},
		{"sampling inet flow-server", samplingFlowServerSchema9792(), []string{"port", "source-address"}},
		{"sampling inet6 flow-server", resolveSchemaPath9235("forwarding-options", "sampling", "instance", "family", "inet6", "output", "flow-server"), []string{"port", "source-address"}},
		{"interface", interfaceSchema9792(), []string{"bandwidth", "description"}},
		{"gigether-options", gigetherOptionsSchema9792(), []string{"802.3ad", "redundant-parent"}},
		{"aggregated-ether-options", aggregatedEtherOptionsSchema9792(), []string{"link-speed", "minimum-links"}},
		{"redundant-ether-options", redundantEtherOptionsSchema9792(), []string{"redundancy-group"}},
		{"tunnel wireguard", tunnelWireguardSchema9792(), []string{"listen-port", "private-key"}},
		{"tunnel wireguard peer", tunnelWireguardPeerSchema9792(), []string{"endpoint", "persistent-keepalive"}},
		{"bgp neighbor", bgpNeighborSchema9792(), []string{"authentication-key", "description"}},
		{"routing-instances bgp neighbor", resolveSchemaPath9235("routing-instances", "xpfname", "protocols", "bgp", "group", "neighbor"), []string{"authentication-key", "description"}},
		{"routing-instance", routingInstanceSchema9792(), []string{"description", "instance-type"}},
		{"preferred-route route", preferredRouteSchema9792(false), []string{"next-hop", "preferred-metric"}},
		{"preferred-route routing-instance route", preferredRouteSchema9792(true), []string{"next-hop", "preferred-metric"}},
		{"system", systemSchema9792(), []string{"dataplane-type", "domain-name"}},
		{"ntp server", ntpServerSchema9792(), []string{"key", "routing-instance"}},
		{"static route", staticRouteSchema9792(), []string{"next-table", "preference"}},
		{"routing-instances static route", resolveSchemaPath9235("routing-instances", "xpfname", "routing-options", "static", "route"), []string{"next-table", "preference"}},
		{"pki ca-profile enrollment", pkiCAProfileEnrollmentSchema9792(), []string{"retry", "retry-interval", "url"}},
		{"pki ca-profile revocation-check crl", pkiCAProfileRevocationCRLSchema9792(), []string{"refresh-interval", "url"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got == nil {
				t.Fatalf("#9792: the resolver returned nil, which makes expandRun9235 a no-op and turns the %s fix off silently", tc.name)
			}
			// A DECLARED child, not resolveSchemaChild: a wildcard container
			// answers every keyword with its instance body, so the lookup would
			// pass for a resolver that stopped one level too high.
			for _, w := range tc.want {
				if tc.got.children[w] == nil {
					t.Errorf("#9792: %s schema does not declare %q", tc.name, w)
				}
			}
		})
	}
}

// TestDynamicAddressFeedServerPackedFlatRunStrict10337 pins the compiler-read
// shape that #10337 exposed under the #10078 security closed-world arm.
// SetPath nests a same-line `feed-name` beneath the preceding `url` leaf;
// feed-server opts into the measured flat-run expansion so strict validation
// sees the two declared siblings the compiler reads. The negative control
// keeps the arm's true reject: a misspelled child remains a strict error.
func TestDynamicAddressFeedServerPackedFlatRunStrict10337(t *testing.T) {
	for _, tc := range []struct {
		name   string
		line   string
		wantOK bool
	}{
		{
			name:   "declared feed-name after url",
			line:   "set security dynamic-address feed-server office url https://example.com/feed feed-name blocklist",
			wantOK: true,
		},
		{
			name:   "unknown feed child remains rejected",
			line:   "set security dynamic-address feed-server office url https://example.com/feed feed-nam blocklist",
			wantOK: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, err := ParseSetCommand(tc.line)
			if err != nil {
				t.Fatalf("ParseSetCommand(%q): %v", tc.line, err)
			}
			tree := &ConfigTree{}
			if err := tree.SetPath(path); err != nil {
				t.Fatalf("SetPath(%q): %v", tc.line, err)
			}
			err = SchemaValidate(tree)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("declared feed-server flat run was rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("unknown feed-server child committed clean; the closed-world " +
					"arm must still reject the typo")
			}
			if !strings.Contains(err.Error(), "feed-nam") {
				t.Fatalf("rejection did not name the unknown child: %v", err)
			}
		})
	}
}

// TestPackedOrNestedLeafRunGuard9792 drives the guard every #9792 site expands
// through. Each row is a shape that must stay exactly as authored. Each was a
// measured regression of an unguarded expansion, or is its counterpart that
// must still expand.
func TestPackedOrNestedLeafRunGuard9792(t *testing.T) {
	leaf := func(keys ...string) *Node { return &Node{Keys: keys} }
	with := func(n *Node, kids ...*Node) *Node { n.Children = kids; return n }
	for _, tc := range []struct {
		name      string
		node      *Node
		container *schemaNode
		want      bool
	}{
		{"opaque block with no value (system processes { utmd disable; })",
			with(leaf("processes"), leaf("utmd", "disable")), systemSchema9792(), false},
		{"value-bearing leaf with a declared nested tail",
			with(leaf("source-ip-based", "100"), leaf("destination-ip-based", "200")), limitSessionSchema9792(), true},
		{"value-bearing leaf with an UNKNOWN nested tail (#3332 / #8321 diagnostics)",
			with(leaf("source-ip-based", "100"), leaf("extra")), limitSessionSchema9792(), false},
		{"packed statements on one node's Keys",
			leaf("source-ip-based", "100", "destination-ip-based", "200"), limitSessionSchema9792(), true},
		{"packed tail that is not a declared leaf (values, not statements)",
			leaf("source-ip-based", "100", "extra"), limitSessionSchema9792(), false},
		{"a container head (routing-instance protocols subtree)",
			with(leaf("protocols"), with(leaf("bgp"), leaf("description", "d"))), routingInstanceSchema9792(), false},
		{"a declared tail whose own descendant is undeclared",
			with(leaf("description", "d"), with(leaf("instance-type", "virtual-router"), leaf("bogus", "x"))), routingInstanceSchema9792(), false},
		{"a declared tail chain two statements deep",
			with(leaf("description", "d"), with(leaf("instance-type", "virtual-router"), leaf("route-distinguisher", "65000:1"))), routingInstanceSchema9792(), true},
		// Each real-schema row above that rejects a head shape is ALSO rejected by
		// a later check (a valueless real head is a container too; a real
		// container head has an undeclared tail), so deleting either shape arm
		// changed no verdict and both mutations survived. guardSchema9792 gives
		// each shape a DECLARED tail, so only the shape arm can reject it.
		{"a valueless FLAG head with a declared nested tail (#14442: SetPath nests a flag-first run)",
			with(leaf("flag"), leaf("leaf", "v")), guardSchema9792(), true},
		{"a valueless FLAG head with an UNDECLARED nested tail",
			with(leaf("flag"), leaf("extra")), guardSchema9792(), false},
		{"a valueless FLAG head packed with a declared leaf token (#14442)",
			leaf("flag", "leaf", "v"), guardSchema9792(), true},
		{"a value-bearing CONTAINER head with a declared nested tail",
			with(leaf("box", "name"), leaf("leaf", "v")), guardSchema9792(), false},
		{"a value-bearing WILDCARD head with a declared nested tail",
			with(leaf("named", "n1"), leaf("leaf", "v")), guardSchema9792(), false},
		{"a MULTI head packed with a declared leaf token",
			leaf("list", "a", "leaf", "v"), guardSchema9792(), false},
		// #14681: the nested tail itself is a declared CONTAINER of the
		// container (policy `then`/`match` shape). Only the descendant
		// container/wildcard arm can reject it — the head and the tail
		// head are both declared scalar leaves.
		{"a nested tail that is a declared CONTAINER child (#14681)",
			with(leaf("leaf", "v"), leaf("box", "name")), guardSchema9792(), false},
		{"a nested tail that is a declared WILDCARD child (#14681)",
			with(leaf("leaf", "v"), leaf("named", "n1")), guardSchema9792(), false},
		{"a nested MULTI tail stays admissible (its children are values, #2419)",
			with(leaf("leaf", "v"), leaf("list", "a")), guardSchema9792(), true},
		{"POSITIVE CONTROL: a plain value leaf head with the same declared tail",
			with(leaf("leaf", "v"), leaf("flag")), guardSchema9792(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.container == nil {
				t.Fatal("PREMISE: the container resolved to nil")
			}
			if got := packedOrNestedLeafRun9792(tc.node, tc.container); got != tc.want {
				t.Errorf("packedOrNestedLeafRun9792 = %v, want %v", got, tc.want)
			}
		})
	}
}

// guardSchema9792 is a synthetic container with one head of each shape
// packedOrNestedLeafRun9792 distinguishes, plus a value leaf and a flag that
// any tail can name as a declared statement.
func guardSchema9792() *schemaNode {
	return &schemaNode{children: map[string]*schemaNode{
		"leaf":  {args: 1},
		"flag":  {},
		"box":   {args: 1, children: map[string]*schemaNode{"x": {}}},
		"named": {wildcard: &schemaNode{}},
		"list":  {multi: true},
	}}
}

// TestWireguardContainerTailRunGuard19193 pins the #19193 WireGuard-scoped
// predicate and expansion: declared peer tails under scalar leaves expand
// (including multi-peer and post-peer runs), while valueless scalar heads
// (`listen-port { 51820; }`, `listen-port { peer keyB; }`), container heads
// (`peer` carrying `listen-port`), and unknown tails stay untouched. The
// shared #14681 guard (packedOrNestedLeafRun9792) remains strict for all other
// containers.
func TestWireguardContainerTailRunGuard19193(t *testing.T) {
	leaf := func(keys ...string) *Node { return &Node{Keys: keys} }
	with := func(n *Node, kids ...*Node) *Node { n.Children = kids; return n }
	wg := tunnelWireguardSchema9792()
	if wg == nil {
		t.Fatal("PREMISE: tunnelWireguardSchema9792 returned nil")
	}
	for _, tc := range []struct {
		name string
		node *Node
		want bool
	}{
		{"flat-set listen-port with nested peer tail",
			with(leaf("listen-port", "51820"), leaf("peer", "keyB", "allowed-ips", "10.0.0.0/24")), true},
		{"flat-set private-key with nested peer tail",
			with(leaf("private-key", "keyA"), leaf("peer", "keyB", "allowed-ips", "10.0.0.0/24")), true},
		{"braced nested peer block under listen-port",
			with(leaf("listen-port", "51820"), with(leaf("peer", "keyB"), leaf("allowed-ips", "10.0.0.0/24"))), true},
		{"braced packed listen-port with peer tail",
			leaf("listen-port", "51820", "peer", "keyB", "allowed-ips", "10.0.0.0/24"), true},
		{"braced scalar value listen-port { 51820; } stays untouched",
			with(leaf("listen-port"), leaf("51820")), false},
		// Mutant killer for `head.args > 0 && len(c.Keys) < 2`: the child is
		// declared so only the missing-value check on the head can reject it.
		{"valueless listen-port head with declared peer child stays untouched",
			with(leaf("listen-port"), leaf("peer", "keyB")), false},
		{"unknown nested tail under listen-port stays untouched",
			with(leaf("listen-port", "51820"), leaf("bogus", "x")), false},
		{"unknown packed tail under listen-port stays untouched",
			leaf("listen-port", "51820", "bogus", "x"), false},
		{"peer container head stays untouched",
			with(leaf("peer", "keyB"), leaf("allowed-ips", "10.0.0.0/24")), false},
		// Mutant killer for `len(head.children) > 0 || head.wildcard != nil`:
		// the child is declared in wireguard so only the container-head arm
		// can reject it.
		{"peer container head with declared listen-port child stays untouched",
			with(leaf("peer", "keyB"), leaf("listen-port", "51820")), false},
		{"mixed declared peer + unknown sibling stays untouched",
			with(leaf("listen-port", "51820"), leaf("peer", "keyB"), leaf("bogus", "x")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := wireguardContainerTailRun19193(tc.node, wg); got != tc.want {
				t.Errorf("wireguardContainerTailRun19193 = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("expandWireguardRuns19193 output shapes", func(t *testing.T) {
		// Multi-peer flat-set run splits into listen-port + two peer siblings.
		multiPeer := expandWireguardRuns19193([]*Node{
			with(leaf("listen-port", "51820"),
				leaf("peer", "keyB", "allowed-ips", "10.0.0.0/24", "peer", "keyC", "allowed-ips", "10.0.1.0/24")),
		}, wg)
		if len(multiPeer) != 3 ||
			strings.Join(multiPeer[0].Keys, " ") != "listen-port 51820" ||
			strings.Join(multiPeer[1].Keys, " ") != "peer keyB allowed-ips 10.0.0.0/24" ||
			strings.Join(multiPeer[2].Keys, " ") != "peer keyC allowed-ips 10.0.1.0/24" {
			t.Fatalf("multi-peer expansion got %d nodes: %+v", len(multiPeer), multiPeer)
		}

		// Post-peer scalar (`listen-port -> peer -> private-key`) splits cleanly.
		postPeer := expandWireguardRuns19193([]*Node{
			with(leaf("listen-port", "51820"),
				leaf("peer", "keyB", "allowed-ips", "10.0.0.0/24", "private-key", "keyA")),
		}, wg)
		if len(postPeer) != 3 ||
			strings.Join(postPeer[0].Keys, " ") != "listen-port 51820" ||
			strings.Join(postPeer[1].Keys, " ") != "peer keyB allowed-ips 10.0.0.0/24" ||
			strings.Join(postPeer[2].Keys, " ") != "private-key keyA" {
			t.Fatalf("post-peer expansion got %d nodes: %+v", len(postPeer), postPeer)
		}

		// Unknown tail stays completely unexpanded (single node with child).
		orig := with(leaf("listen-port", "51820"), leaf("bogus", "x"))
		untouched := expandWireguardRuns19193([]*Node{orig}, wg)
		if len(untouched) != 1 || untouched[0] != orig || len(untouched[0].Children) != 1 {
			t.Fatalf("unknown tail must stay untouched, got %+v", untouched)
		}
	})
}
