package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/k8s"
	"github.com/psaab/xpf/pkg/lb"
)

func TestK8sVIPRejectsBareNameDashAmbiguityExternalIPAndConflictTakeover19982(t *testing.T) {
	// 1. CompileServiceBackends must exclude user-controlled spec.externalIPs from ClusterIPs.
	compiled := k8s.CompileServiceBackends(
		[]k8s.Service{
			{
				Namespace:   "attacker",
				Name:        "evil",
				Type:        "ClusterIP",
				ClusterIP:   "10.96.99.99",
				ExternalIPs: []string{"10.96.1.10"},
				Ports:       []k8s.ServicePort{{Name: "http", Protocol: "TCP", Port: 80}},
			},
		},
		[]k8s.EndpointSlice{
			{
				Namespace:   "attacker",
				Name:        "evil-1",
				ServiceName: "evil",
				AddressType: "IPv4",
				Endpoints:   []k8s.EndpointEntry{{Addresses: []string{"10.244.9.9"}, Ready: true}},
				Ports:       []k8s.EndpointPort{{Name: "http", Protocol: "TCP", Port: 8080}},
			},
		},
	)
	if len(compiled) != 1 {
		t.Fatalf("expected 1 compiled group, got %d", len(compiled))
	}
	for _, ip := range compiled[0].ClusterIPs {
		if ip == "10.96.1.10" {
			t.Fatalf("CompileServiceBackends leaked spec.externalIPs into ClusterIPs: %v", compiled[0].ClusterIPs)
		}
	}

	// 2. Unqualified bare VIP "web" and ambiguous dash-joined "prod-us-web" must
	// NOT match; unambiguous slash-qualified "prod-us/web" matches only prod-us/web;
	// ClusterIP-matched VIP "shared-vip" rejects conflicting takeover.
	lbMgr := lb.New(nil, nil)
	if err := lbMgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "10.96.1.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.244.0.1", Weight: 100, HasWeight: true}},
			},
			"prod-us-web": {
				Name:     "prod-us-web",
				Address:  "10.96.2.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.244.0.2", Weight: 100, HasWeight: true}},
			},
			"prod-us/web": {
				Name:     "prod-us/web",
				Address:  "10.96.3.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.244.0.3", Weight: 100, HasWeight: true}},
			},
			"shared-vip": {
				Name:     "shared-vip",
				Address:  "10.96.50.3",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.244.0.4", Weight: 100, HasWeight: true}},
			},
		},
	}); err != nil {
		t.Fatalf("lb.SetConfig: %v", err)
	}
	d := &Daemon{lb: lbMgr}

	svcs := []k8s.Service{
		{
			Namespace: "prod-us",
			Name:      "web",
			ClusterIP: "10.96.50.1",
			Ports:     []k8s.ServicePort{{Name: "http", Protocol: "TCP", Port: 80}},
		},
		{
			Namespace:   "prod",
			Name:        "us-web",
			ClusterIP:   "10.96.50.2",
			ExternalIPs: []string{"10.96.1.10", "10.96.2.10", "10.96.3.10"},
			Ports:       []k8s.ServicePort{{Name: "http", Protocol: "TCP", Port: 80}},
		},
		{
			Namespace: "tenant-a",
			Name:      "api",
			ClusterIP: "10.96.50.3",
			Ports:     []k8s.ServicePort{{Name: "http", Protocol: "TCP", Port: 80}},
		},
	}
	slices := []k8s.EndpointSlice{
		{
			Namespace: "prod-us", Name: "web-1", ServiceName: "web", AddressType: "IPv4",
			Endpoints: []k8s.EndpointEntry{{Addresses: []string{"10.244.1.10"}, Ready: true}},
			Ports:     []k8s.EndpointPort{{Name: "http", Protocol: "TCP", Port: 8080}},
		},
		{
			Namespace: "prod", Name: "us-web-1", ServiceName: "us-web", AddressType: "IPv4",
			Endpoints: []k8s.EndpointEntry{{Addresses: []string{"10.244.9.99"}, Ready: true}},
			Ports:     []k8s.EndpointPort{{Name: "http", Protocol: "TCP", Port: 8080}},
		},
		{
			Namespace: "tenant-a", Name: "api-1", ServiceName: "api", AddressType: "IPv4",
			Endpoints: []k8s.EndpointEntry{{Addresses: []string{"10.244.3.10"}, Ready: true}},
			Ports:     []k8s.EndpointPort{{Name: "http", Protocol: "TCP", Port: 8080}},
		},
	}
	d.onK8sServiceUpdate(k8s.CompileServiceBackends(svcs, slices))

	byName := func() map[string]lb.VIPState {
		m := make(map[string]lb.VIPState)
		for _, v := range lbMgr.State().VIPs {
			m[v.Name] = v
		}
		return m
	}

	st := byName()
	if len(st["web"].Backends) != 1 || st["web"].Backends[0].Address != "10.244.0.1" {
		t.Fatalf("bare VIP 'web' was hijacked: %+v", st["web"].Backends)
	}
	if len(st["prod-us-web"].Backends) != 1 || st["prod-us-web"].Backends[0].Address != "10.244.0.2" {
		t.Fatalf("ambiguous dash-qualified VIP 'prod-us-web' must not match implicitly: %+v", st["prod-us-web"].Backends)
	}
	if len(st["prod-us/web"].Backends) != 1 || st["prod-us/web"].Backends[0].Address != "10.244.1.10" {
		t.Fatalf("slash-qualified VIP 'prod-us/web' unexpected backends: %+v", st["prod-us/web"].Backends)
	}
	if len(st["shared-vip"].Backends) != 1 || st["shared-vip"].Backends[0].Address != "10.244.3.10" {
		t.Fatalf("VIP 'shared-vip' unexpected backends: %+v", st["shared-vip"].Backends)
	}

	// 3. Conflicting Service claiming the same VIP must not take over from established owner tenant-a/api.
	conflictGroups := append(
		k8s.CompileServiceBackends(svcs, slices),
		k8s.ServiceBackendGroup{
			Namespace:     "tenant-b",
			ServiceName:   "evil",
			Protocol:      "TCP",
			ServicePort:   80,
			AddressFamily: "IPv4",
			ClusterIPs:    []string{"10.96.50.3"},
			Backends:      []k8s.ServiceBackend{{Address: "10.244.9.88", Port: 8080, Weight: 100}},
		},
	)
	d.onK8sServiceUpdate(conflictGroups)

	st = byName()
	if len(st["shared-vip"].Backends) != 1 || st["shared-vip"].Backends[0].Address != "10.244.3.10" {
		t.Fatalf("conflicting tenant hijacked established owner of 'shared-vip': %+v", st["shared-vip"].Backends)
	}

	// 4. Fresh daemon with simultaneous conflict (no prior owner): rejects both,
	// preserving static seed backend 10.244.0.4.
	lbMgr2 := lb.New(nil, nil)
	if err := lbMgr2.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"shared-vip": {
				Name:     "shared-vip",
				Address:  "10.96.50.3",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.244.0.4", Weight: 100, HasWeight: true}},
			},
		},
	}); err != nil {
		t.Fatalf("lb2.SetConfig: %v", err)
	}
	d2 := &Daemon{lb: lbMgr2}
	d2.onK8sServiceUpdate(conflictGroups)
	st2 := lbMgr2.State().VIPs[0]
	if len(st2.Backends) != 1 || st2.Backends[0].Address != "10.244.0.4" {
		t.Fatalf("unowned ambiguous conflict must keep static seed 10.244.0.4, got %+v", st2.Backends)
	}
}
