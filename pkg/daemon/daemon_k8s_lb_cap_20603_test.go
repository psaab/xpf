package daemon

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/k8s"
	"github.com/psaab/xpf/pkg/lb"
)

func makeK8sBackends20603(count int) []k8s.ServiceBackend {
	out := make([]k8s.ServiceBackend, count)
	for i := 0; i < count; i++ {
		out[i] = k8s.ServiceBackend{
			Address: fmt.Sprintf("10.244.%d.%d", (i/250)+1, (i%250)+1),
			Port:    8080,
			Weight:  100,
		}
	}
	return out
}

func TestK8sOversizedServiceWithdrawsObsoleteBackends20603(t *testing.T) {
	mgr := lb.New(nil, nil)
	if err := mgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"default/web": {
				Name:     "default/web",
				Address:  "198.51.100.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
			},
		},
	}); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}

	d := &Daemon{lb: mgr}
	defer d.setK8sDegradedLBVIPs(nil)

	// 1. Accept one-backend VIP.
	d.onK8sServiceUpdate([]k8s.ServiceBackendGroup{
		{
			Namespace:     "default",
			ServiceName:   "web",
			ClusterIPs:    []string{"198.51.100.10"},
			AddressFamily: "IPv4",
			Protocol:      "tcp",
			ServicePort:   80,
			Backends: []k8s.ServiceBackend{
				{Address: "10.244.0.1", Port: 8080, Weight: 100},
			},
		},
	})
	prog := mgr.EffectiveProgram()
	if len(prog.VIPs) != 1 || len(prog.VIPs[0].Backends) != 1 || prog.VIPs[0].Backends[0].Address != "10.244.0.1" {
		t.Fatalf("initial effective program = %+v, want single backend 10.244.0.1", prog)
	}
	if deg := d.K8sDegradedLBVIPs(); len(deg) != 0 {
		t.Fatalf("unexpected initial degraded VIPs: %+v", deg)
	}

	// 2. Replace with 1025 distinct ready endpoints (> MaxBackendsPerVIP=1024).
	d.onK8sServiceUpdate([]k8s.ServiceBackendGroup{
		{
			Namespace:     "default",
			ServiceName:   "web",
			ClusterIPs:    []string{"198.51.100.10"},
			AddressFamily: "IPv4",
			Protocol:      "tcp",
			ServicePort:   80,
			Backends:      makeK8sBackends20603(lb.MaxBackendsPerVIP + 1),
		},
	})

	// Advance through several heartbeat cycles and lease-expiry sweeps: the
	// obsolete 10.244.0.1 backend must remain absent and capacity error surfaced.
	fakeNow := time.Now()
	for tick := 0; tick < 5; tick++ {
		d.k8sLBHeartbeatTick()
		fakeNow = fakeNow.Add(40 * time.Second)
		mgr.ExpireAt(fakeNow)
		prog = mgr.EffectiveProgram()
		if len(prog.VIPs) != 1 || len(prog.VIPs[0].Backends) != 0 {
			t.Fatalf("tick %d: obsolete backend survived oversized replacement: %+v", tick, prog.VIPs[0].Backends)
		}
	}
	deg := d.K8sDegradedLBVIPs()
	if reason, ok := deg["default/web"]; !ok || !strings.Contains(reason, "too many backends") {
		t.Fatalf("K8sDegradedLBVIPs() = %+v, want capacity error for default/web", deg)
	}

	// 3. Control: replacing with exactly MaxBackendsPerVIP (1024) unique endpoints
	// succeeds, installs all 1024 backends, and clears degraded state.
	d.onK8sServiceUpdate([]k8s.ServiceBackendGroup{
		{
			Namespace:     "default",
			ServiceName:   "web",
			ClusterIPs:    []string{"198.51.100.10"},
			AddressFamily: "IPv4",
			Protocol:      "tcp",
			ServicePort:   80,
			Backends:      makeK8sBackends20603(lb.MaxBackendsPerVIP),
		},
	})
	prog = mgr.EffectiveProgram()
	if len(prog.VIPs) != 1 || len(prog.VIPs[0].Backends) != lb.MaxBackendsPerVIP {
		t.Fatalf("1024-backend replacement count = %d, want %d", len(prog.VIPs[0].Backends), lb.MaxBackendsPerVIP)
	}
	if deg := d.K8sDegradedLBVIPs(); len(deg) != 0 {
		t.Fatalf("K8sDegradedLBVIPs() after valid 1024 sync = %+v, want empty", deg)
	}
}
