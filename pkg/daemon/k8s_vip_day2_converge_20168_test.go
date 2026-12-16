package daemon

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/k8s"
	"github.com/psaab/xpf/pkg/lb"
)

func TestK8sServiceGroupsConvergeOnDay2VIPCommitAndReAdd20168(t *testing.T) {
	groups := k8s.CompileServiceBackends(
		[]k8s.Service{
			{
				Namespace: "prod",
				Name:      "web",
				ClusterIP: "10.96.10.20",
				Ports:     []k8s.ServicePort{{Name: "http", Protocol: "TCP", Port: 80}},
			},
		},
		[]k8s.EndpointSlice{
			{
				Namespace:   "prod",
				Name:        "web-1",
				ServiceName: "web",
				AddressType: "IPv4",
				Endpoints: []k8s.EndpointEntry{
					{Addresses: []string{"10.244.1.10", "10.244.1.11"}, Ready: true},
				},
				Ports: []k8s.EndpointPort{{Name: "http", Protocol: "TCP", Port: 8080}},
			},
		},
	)

	vipCfg := &config.Config{
		Services: config.ServicesConfig{
			LoadBalancer: &config.LoadBalancerConfig{
				VIPs: map[string]*config.LoadBalancerVIP{
					"prod-web": {
						Name:     "prod-web",
						Address:  "10.96.10.20",
						Protocol: "tcp",
						Port:     80,
						Mode:     "dnat",
						Backends: []*config.LoadBalancerBackend{
							{Address: "10.244.0.1", Weight: 100, HasWeight: true},
						},
					},
				},
			},
		},
	}

	// Order 1 (service-first): K8s reconcile arrives BEFORE VIP is committed.
	// Also assert K8s Service sync never invokes lb_stats RPC and still runs
	// when SetConfig's initial dataplane push fails transiently (#20168).
	var statsCalls atomic.Int32
	var pushAttempts atomic.Int32
	lbSvcFirst := lb.New(
		func(_ lb.Program) error {
			if pushAttempts.Add(1) == 1 {
				return errors.New("transient dataplane push error")
			}
			return nil
		},
		func() (*lb.DataplaneStats, error) {
			statsCalls.Add(1)
			return &lb.DataplaneStats{}, nil
		},
	)
	dSvcFirst := &Daemon{lb: lbSvcFirst}
	dSvcFirst.onK8sServiceUpdate(groups)
	if len(lbSvcFirst.EffectiveProgram().VIPs) != 0 {
		t.Fatalf("expected 0 VIPs before commit, got %+v", lbSvcFirst.EffectiveProgram().VIPs)
	}

	// Day-2 VIP commit WITHOUT any new K8s watch event must immediately apply K8s backends,
	// even though SetConfig's first push returned a transient error.
	dSvcFirst.reconcileLB(vipCfg)
	if got := statsCalls.Load(); got != 0 {
		t.Fatalf("K8s Service sync must not call lb_stats RPC, got %d calls", got)
	}
	st := lbSvcFirst.EffectiveProgram()
	if len(st.VIPs) != 1 || len(st.VIPs[0].Backends) != 2 ||
		st.VIPs[0].Backends[0].Address != "10.244.1.10" || st.VIPs[0].Backends[1].Address != "10.244.1.11" ||
		st.VIPs[0].Backends[0].TargetPort != 8080 {
		t.Fatalf("day-2 VIP commit did not converge to cached K8s backends: %+v", st.VIPs)
	}

	// VIP deletion followed by VIP re-addition WITHOUT any new K8s watch event must re-converge.
	dSvcFirst.reconcileLB(&config.Config{})
	if len(lbSvcFirst.EffectiveProgram().VIPs) != 0 {
		t.Fatalf("expected 0 VIPs after deletion, got %+v", lbSvcFirst.EffectiveProgram().VIPs)
	}
	dSvcFirst.reconcileLB(vipCfg)
	stReAdd := lbSvcFirst.State()
	if len(stReAdd.VIPs) != 1 || stReAdd.VIPs[0].Source != "health-agent" || len(stReAdd.VIPs[0].Backends) != 2 ||
		stReAdd.VIPs[0].Backends[0].Address != "10.244.1.10" || stReAdd.VIPs[0].Backends[1].Address != "10.244.1.11" {
		t.Fatalf("VIP delete+re-add did not re-converge to cached K8s backends: %+v", stReAdd.VIPs)
	}

	// Order 2 (config-first): must converge to identical backend state.
	lbCfgFirst := lb.New(nil, nil)
	dCfgFirst := &Daemon{lb: lbCfgFirst}
	dCfgFirst.reconcileLB(vipCfg)
	dCfgFirst.onK8sServiceUpdate(groups)
	stCfgFirst := lbCfgFirst.State()
	if len(stCfgFirst.VIPs) != 1 || len(stCfgFirst.VIPs[0].Backends) != len(stReAdd.VIPs[0].Backends) ||
		stCfgFirst.VIPs[0].Backends[0].Address != stReAdd.VIPs[0].Backends[0].Address ||
		stCfgFirst.VIPs[0].Backends[1].Address != stReAdd.VIPs[0].Backends[1].Address {
		t.Fatalf("service-first and config-first diverged: svcFirst=%+v cfgFirst=%+v", stReAdd.VIPs, stCfgFirst.VIPs)
	}
}
