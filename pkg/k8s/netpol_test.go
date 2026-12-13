package k8s

import (
	"net/netip"
	"strings"
	"testing"
)

func TestSubtractCIDRsExactV4AndV6AndInvalidBase(t *testing.T) {
	if got := SubtractCIDRs(netip.Prefix{}, nil); got != nil {
		t.Fatalf("invalid base must return nil, got %v", got)
	}
	base := netip.MustParsePrefix("10.0.0.0/24")
	got := SubtractCIDRs(base, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/25")})
	if len(got) != 1 || got[0] != netip.MustParsePrefix("10.0.0.128/25") {
		t.Fatalf("unexpected v4 subtraction: %v", got)
	}
	gotV6 := SubtractCIDRs(
		netip.MustParsePrefix("2001:db8::/32"),
		[]netip.Prefix{netip.MustParsePrefix("2001:db8::/33")},
	)
	if len(gotV6) != 1 || gotV6[0] != netip.MustParsePrefix("2001:db8:8000::/33") {
		t.Fatalf("unexpected v6 subtraction: %v", gotV6)
	}
}

func TestCompileNetworkPoliciesSemanticsAndSecurityGuards(t *testing.T) {
	nss := []Namespace{
		{Name: "prod", Labels: map[string]string{"env": "prod"}},
		{Name: "monitoring", Labels: map[string]string{"role": "obs"}},
	}
	pods := []Pod{
		{
			Namespace: "prod", Name: "web-1", NodeName: "node-a", Phase: "Running",
			Labels: map[string]string{"app": "web"},
			PodIPs: []string{"10.42.0.10"},
			Ports: []ContainerPort{
				{Name: "https", ContainerPort: 8443, Protocol: "TCP"},
				{Name: "https", ContainerPort: 9443, Protocol: "TCP"}, // multi-container same named port
			},
		},
		// Two backend pods exposing DIFFERENT port numbers for the same named port "api"!
		{
			Namespace: "prod", Name: "svc-a", NodeName: "node-b", Phase: "Running",
			Labels: map[string]string{"tier": "api"},
			PodIPs: []string{"10.42.1.20"},
			Ports:  []ContainerPort{{Name: "api", ContainerPort: 8080, Protocol: "TCP"}},
		},
		{
			Namespace: "prod", Name: "svc-b", NodeName: "node-b", Phase: "Running",
			Labels: map[string]string{"tier": "api"},
			PodIPs: []string{"10.42.1.21"},
			Ports:  []ContainerPort{{Name: "api", ContainerPort: 9090, Protocol: "TCP"}},
		},
		// HostNetwork pod must be excluded.
		{
			Namespace: "prod", Name: "host-net-pod", NodeName: "node-b", Phase: "Running",
			HostNetwork: true,
			Labels:      map[string]string{"tier": "api"},
			PodIPs:      []string{"192.168.1.50"},
			Ports:       []ContainerPort{{Name: "api", ContainerPort: 7070, Protocol: "TCP"}},
		},
		{
			Namespace: "monitoring", Name: "prom-1", NodeName: "node-b", Phase: "Running",
			Labels: map[string]string{"app": "prom"},
			PodIPs: []string{"10.42.2.30"},
		},
		{
			Namespace: "monitoring", Name: "prom-done", NodeName: "node-b", Phase: "Succeeded",
			Labels: map[string]string{"app": "prom"},
			PodIPs: []string{"10.42.2.99"},
		},
	}

	pols := []NetworkPolicy{
		{
			Namespace:   "prod",
			Name:        "web-policy",
			PodSelector: LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []string{"Ingress", "Egress"},
			Ingress: []NetworkPolicyIngressRule{
				{
					From: []NetworkPolicyPeer{
						{
							NamespaceSelector: &LabelSelector{
								MatchExpressions: []LabelSelectorRequirement{
									{Key: "role", Operator: "In", Values: []string{"obs"}},
								},
							},
							PodSelector: &LabelSelector{MatchLabels: map[string]string{"app": "prom"}},
						},
					},
					Ports: []NetworkPolicyPort{
						{Port: "https", Protocol: "TCP"},
						{Port: "80", Protocol: "BOGUS"}, // invalid protocol must be ignored
					},
				},
			},
			Egress: []NetworkPolicyEgressRule{
				{
					// Both selector peer AND ipBlock peer with named port "api":
					// named port MUST resolve per-pod (svc-a->8080 ONLY, svc-b->9090 ONLY),
					// NEVER cross-pollute 8080 onto svc-b or apply to ipBlock!
					To: []NetworkPolicyPeer{
						{PodSelector: &LabelSelector{MatchLabels: map[string]string{"tier": "api"}}},
						{IPBlock: &IPBlock{CIDR: "198.51.100.0/24"}},
					},
					Ports: []NetworkPolicyPort{{Port: "api", Protocol: "TCP"}},
				},
				{
					// Unparseable `except` MUST fail closed (empty allow set)!
					To: []NetworkPolicyPeer{
						{IPBlock: &IPBlock{CIDR: "203.0.113.0/24", Except: []string{"not-a-cidr"}}},
					},
					Ports: []NetworkPolicyPort{{Port: "443", Protocol: "TCP"}},
				},
			},
		},
	}

	state := CompileNetworkPolicies(pols, pods, nss, "node-a")
	webIP := netip.MustParseAddr("10.42.0.10")
	pp := state.PodPolicies[webIP]
	if pp == nil {
		t.Fatalf("expected compiled policy for local pod %s", webIP)
	}
	// Multi-container ingress named port resolves BOTH 8443 and 9443 (and ignores BOGUS proto).
	if len(pp.Ingress.Rules) != 2 || pp.Ingress.Rules[0].PortLo != 8443 || pp.Ingress.Rules[1].PortLo != 9443 {
		t.Fatalf("expected both ingress named ports 8443 & 9443, got %+v", pp.Ingress.Rules)
	}

	// Verify per-pod egress named-port isolation (NO Cartesian product, NO hostNetwork, NO ipBlock).
	sawA8080, sawB9090 := false, false
	for _, r := range pp.Egress.Rules {
		if r.InlinePrefix == netip.MustParsePrefix("10.42.1.20/32") {
			if r.PortLo != 8080 {
				t.Fatalf("privilege escalation: svc-a received wrong port %d", r.PortLo)
			}
			sawA8080 = true
		}
		if r.InlinePrefix == netip.MustParsePrefix("10.42.1.21/32") {
			if r.PortLo != 9090 {
				t.Fatalf("privilege escalation: svc-b received wrong port %d", r.PortLo)
			}
			sawB9090 = true
		}
		if r.InlinePrefix == netip.MustParsePrefix("192.168.1.50/32") {
			t.Fatalf("HostNetwork pod must be excluded")
		}
		if r.PeerSet != "" && strings.Contains(r.PeerSet, "198.51.100.0/24") {
			t.Fatalf("named port must never match ipBlock peer")
		}
	}
	if !sawA8080 || !sawB9090 {
		t.Fatalf("expected exact per-pod named-port rules, got %+v", pp.Egress.Rules)
	}

	// Verify malformed except failed closed (0 prefixes in set).
	badKey := ipBlockKey(&IPBlock{CIDR: "203.0.113.0/24", Except: []string{"not-a-cidr"}})
	if len(state.PrefixSets[badKey]) != 0 {
		t.Fatalf("malformed except must fail closed with empty set, got %v", state.PrefixSets[badKey])
	}

	// Verify rendered Junos address-set identifiers contain no illegal `|` or `{` chars.
	rendered := state.RenderXPFPolicyStanzas()
	if strings.Contains(rendered, "address-set sel|") || !strings.Contains(rendered, "address-set k8s-set-") {
		t.Fatalf("address-set names must be sanitized Junos identifiers:\n%s", rendered)
	}

	// Egress named port with empty `to: []` must still resolve across all cluster pods.
	openNamed := []NetworkPolicy{{
		Namespace:   "prod",
		Name:        "open-named",
		PodSelector: LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		PolicyTypes: []string{"Egress"},
		Egress: []NetworkPolicyEgressRule{{
			Ports: []NetworkPolicyPort{{Port: "api", Protocol: "TCP"}},
		}},
	}}
	st2 := CompileNetworkPolicies(openNamed, pods, nss, "node-a")
	if len(st2.PodPolicies[webIP].Egress.Rules) != 2 {
		t.Fatalf("empty to: with named port must resolve per-pod across cluster, got %+v", st2.PodPolicies[webIP].Egress.Rules)
	}
}
