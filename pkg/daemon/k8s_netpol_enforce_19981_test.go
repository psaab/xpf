package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/k8s"
)

type captureK8sApplyDP19981 struct {
	runtimeOnlyApplyTestDP
	mu      sync.Mutex
	configs []*config.Config
	failErr error
}

func (c *captureK8sApplyDP19981) ApplyConfig(ctx context.Context, cfg *config.Config) (*dataplane.ApplyResult, error) {
	c.mu.Lock()
	err := c.failErr
	if err == nil && cfg != nil {
		c.configs = append(c.configs, cfg.CloneForDNSRefresh())
	}
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return c.runtimeOnlyApplyTestDP.ApplyConfig(ctx, cfg)
}

func (c *captureK8sApplyDP19981) snapshotConfigs() []*config.Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*config.Config, len(c.configs))
	copy(out, c.configs)
	return out
}

func TestK8sPolicyOverlayDualStackAndApplications19981(t *testing.T) {
	st := k8s.CompileNetworkPolicies(
		[]k8s.NetworkPolicy{
			{
				Namespace:   "prod",
				Name:        "allow-web-8080",
				PodSelector: k8s.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
				PolicyTypes: []string{"Ingress"},
				Ingress: []k8s.NetworkPolicyIngressRule{
					{
						From: []k8s.NetworkPolicyPeer{
							{PodSelector: &k8s.LabelSelector{MatchLabels: map[string]string{"app": "web"}}},
						},
						Ports: []k8s.NetworkPolicyPort{
							{Protocol: "TCP", Port: "8080"},
						},
					},
				},
			},
		},
		[]k8s.Pod{
			{
				Namespace: "prod",
				Name:      "api-0",
				NodeName:  "n1",
				Phase:     "Running",
				Labels:    map[string]string{"app": "api"},
				PodIPs:    []string{"10.244.0.5", "fd00::5"},
			},
			{
				Namespace: "prod",
				Name:      "web-0",
				NodeName:  "n1",
				Phase:     "Running",
				Labels:    map[string]string{"app": "web"},
				PodIPs:    []string{"10.244.0.6", "fd00::6"},
			},
		},
		[]k8s.Namespace{{Name: "prod"}},
		"n1",
	)

	overlay := CompileK8sPolicyOverlay(st)
	if overlay == nil {
		t.Fatal("CompileK8sPolicyOverlay returned nil")
	}

	v4AddrName := "k8s-pod-prod-api-0-" + k8sSanitizeIP(netip.MustParseAddr("10.244.0.5"))
	v6AddrName := "k8s-pod-prod-api-0-" + k8sSanitizeIP(netip.MustParseAddr("fd00::5"))
	if v4AddrName == v6AddrName {
		t.Fatalf("dual-stack pod address names must not collide: %q", v4AddrName)
	}
	v4Addr := overlay.AddressBook.Addresses[v4AddrName]
	v6Addr := overlay.AddressBook.Addresses[v6AddrName]
	if v4Addr == nil || v4Addr.Value != "10.244.0.5/32" {
		t.Fatalf("missing/wrong IPv4 pod address entry %q: %+v", v4AddrName, v4Addr)
	}
	if v6Addr == nil || v6Addr.Value != "fd00::5/128" {
		t.Fatalf("missing/wrong IPv6 pod address entry %q: %+v", v6AddrName, v6Addr)
	}

	app := overlay.Applications["k8s-app-tcp-8080"]
	if app == nil || app.Protocol != "tcp" || app.DestinationPort != "8080" {
		t.Fatalf("expected valid custom application k8s-app-tcp-8080 (tcp/8080), got %+v", app)
	}

	seenNames := make(map[string]bool)
	denyCount := 0
	allowCount := 0
	for _, p := range overlay.Policies {
		if seenNames[p.Name] {
			t.Fatalf("duplicate compiled policy name %q", p.Name)
		}
		seenNames[p.Name] = true
		if p.Action == config.PolicyDeny {
			denyCount++
		} else if p.Action == config.PolicyPermit {
			allowCount++
			if len(p.Match.Applications) != 1 || p.Match.Applications[0] != "k8s-app-tcp-8080" {
				t.Fatalf("unexpected allow policy application %v", p.Match.Applications)
			}
		}
	}
	if denyCount != 2 || allowCount != 2 {
		t.Fatalf("expected 2 allow + 2 deny policies for dual-stack pod, got allow=%d deny=%d", allowCount, denyCount)
	}
}

func TestK8sPolicyProductionApplierEnforcesDefaultDeny19981(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"default"}}]}`)
	})
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"isolated-0","namespace":"default","labels":{"app":"isolated"}},"spec":{"nodeName":"n1"},"status":{"phase":"Running","podIP":"10.244.1.9"}}]}`)
	})
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[]}`)
	})
	mux.HandleFunc("/apis/discovery.k8s.io/v1/endpointslices", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[]}`)
	})
	mux.HandleFunc("/apis/networking.k8s.io/v1/networkpolicies", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("watch") == "true" {
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"default-deny","namespace":"default"},"spec":{"podSelector":{"matchLabels":{"app":"isolated"}},"policyTypes":["Ingress"]}}]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dp := &captureK8sApplyDP19981{}
	d := &Daemon{}
	d.setDataplane(dp)
	// Do NOT call SetK8sPolicyApplier: exercise the production default applier.

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.StartK8sReconciler(ctx, k8s.ReconcilerConfig{
		APIServer:      srv.URL,
		NodeName:       "n1",
		HTTPClient:     srv.Client(),
		InitialBackoff: 10 * time.Millisecond,
		MaxBackoff:     50 * time.Millisecond,
	}); err != nil {
		t.Fatalf("StartK8sReconciler: %v", err)
	}
	defer func() {
		d.cancelK8sReconcilerNonBlocking()
		d.stopK8sReconciler()
	}()

	deadline := time.After(5 * time.Second)
	var applied *config.Config
	for {
		cfgs := dp.snapshotConfigs()
		if len(cfgs) > 0 {
			applied = cfgs[len(cfgs)-1]
			break
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("timed out waiting for production K8s policy applier to call dataplane ApplyConfig")
		}
	}

	if len(applied.Security.GlobalPolicies) == 0 {
		t.Fatalf("expected dataplane GlobalPolicies to contain K8s default-deny rule, got empty")
	}
	first := applied.Security.GlobalPolicies[0]
	if first.Action != config.PolicyDeny || !strings.HasPrefix(first.Name, "k8s-in-deny-default-isolated-0-") {
		t.Fatalf("expected prepended K8s default-deny policy, got %+v", first)
	}
	podAddrKey := first.Match.DestinationAddresses[0]
	if applied.Security.AddressBook == nil || applied.Security.AddressBook.Addresses[podAddrKey] == nil ||
		applied.Security.AddressBook.Addresses[podAddrKey].Value != "10.244.1.9/32" {
		t.Fatalf("expected K8s pod address %q = 10.244.1.9/32 in merged address book, got %+v", podAddrKey, applied.Security.AddressBook)
	}

	// Verify mergeK8sPolicyOverlay prepends K8s deny BEFORE operator catch-all permit
	// without mutating the operator base config.
	baseCfg := &config.Config{
		Security: config.SecurityConfig{
			GlobalPolicies: []*config.Policy{
				{
					Name:   "operator-allow-all",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
					},
				},
			},
		},
	}
	merged := d.mergeK8sPolicyOverlay(baseCfg)
	if len(baseCfg.Security.GlobalPolicies) != 1 {
		t.Fatalf("mergeK8sPolicyOverlay mutated base config GlobalPolicies: %d", len(baseCfg.Security.GlobalPolicies))
	}
	if len(merged.Security.GlobalPolicies) != 2 || merged.Security.GlobalPolicies[0].Action != config.PolicyDeny || merged.Security.GlobalPolicies[1].Name != "operator-allow-all" {
		t.Fatalf("expected K8s default-deny prepended ahead of operator policy, got %+v", merged.Security.GlobalPolicies)
	}
}

func TestK8sPolicyUpdateRollsBackOnApplyFailure19981(t *testing.T) {
	st := k8s.CompileNetworkPolicies(
		[]k8s.NetworkPolicy{{
			Namespace:   "default",
			Name:        "deny-a",
			PodSelector: k8s.LabelSelector{MatchLabels: map[string]string{"app": "a"}},
			PolicyTypes: []string{"Ingress"},
		}},
		[]k8s.Pod{{
			Namespace: "default",
			Name:      "pod-a",
			NodeName:  "n1",
			Phase:     "Running",
			Labels:    map[string]string{"app": "a"},
			PodIPs:    []string{"10.244.2.10"},
		}},
		[]k8s.Namespace{{Name: "default"}},
		"n1",
	)

	// 1. Pre-dataplane boot window: retain pending overlay for initial apply
	//    without claiming enforced stanzas yet (#19981).
	dPending := &Daemon{}
	dPending.onK8sPolicyUpdate(st)
	if dPending.K8sPolicyOverlay() == nil {
		t.Fatalf("boot-window daemon must retain pending overlay for initial apply")
	}
	if _, stanzas := dPending.K8sCompiledPolicies(); stanzas != "" {
		t.Fatalf("boot-window daemon must not record enforced stanzas before dataplane ready, got %q", stanzas)
	}
	// Once dataplane is attached, a subsequent config apply merges the pending
	// overlay — including ahead of zone-pair permit rules — and a deferred-MAC
	// re-apply also preserves it (#19981).
	baseWithZonePair := &config.Config{
		Security: config.SecurityConfig{
			Policies: []*config.ZonePairPolicies{
				{
					FromZone: "k8s-pods",
					ToZone:   "k8s-pods",
					Policies: []*config.Policy{
						{
							Name:   "allow-k8s-intra-zone",
							Action: config.PolicyPermit,
							Match: config.PolicyMatch{
								SourceAddresses:      []string{"any"},
								DestinationAddresses: []string{"any"},
								Applications:         []string{"any"},
							},
						},
					},
				},
			},
			GlobalPolicies: []*config.Policy{
				{
					Name:   "allow-global",
					Action: config.PolicyPermit,
				},
			},
		},
	}
	mergedZP := dPending.mergeK8sPolicyOverlay(baseWithZonePair)
	if len(baseWithZonePair.Security.Policies[0].Policies) != 1 {
		t.Fatalf("mergeK8sPolicyOverlay mutated base zone-pair policies")
	}
	zpRules := mergedZP.Security.Policies[0].Policies
	if len(zpRules) < 2 || zpRules[0].Action != config.PolicyDeny || zpRules[len(zpRules)-1].Name != "allow-k8s-intra-zone" {
		t.Fatalf("expected K8s default-deny prepended ahead of zone-pair permit, got %+v", zpRules)
	}

	dpReplay := &captureK8sApplyDP19981{}
	dPending.setDataplane(dpReplay)
	if rearmBlocked := dPending.reapplyAfterDeferredMAC(baseWithZonePair); rearmBlocked {
		t.Fatalf("unexpected rearmBlocked on clean deferred-MAC replay")
	}
	replayed := dpReplay.snapshotConfigs()
	if len(replayed) != 1 || len(replayed[0].Security.Policies) != 1 || len(replayed[0].Security.Policies[0].Policies) < 2 || replayed[0].Security.Policies[0].Policies[0].Action != config.PolicyDeny {
		t.Fatalf("deferred-MAC replay must preserve K8s NetworkPolicy overlay ahead of zone-pair permits, got %+v", replayed)
	}

	// 2. Dataplane ApplyConfig returns an error -> rolls back overlay transactionally.
	dp := &captureK8sApplyDP19981{failErr: errors.New("injected dataplane compile error")}
	dFail := &Daemon{}
	dFail.setDataplane(dp)
	dFail.onK8sPolicyUpdate(st)
	if dFail.K8sPolicyOverlay() != nil {
		t.Fatalf("failed dataplane apply must roll back overlay, got %+v", dFail.K8sPolicyOverlay())
	}
	if _, stanzas := dFail.K8sCompiledPolicies(); stanzas != "" {
		t.Fatalf("failed dataplane apply must not commit stanzas, got %q", stanzas)
	}
}
