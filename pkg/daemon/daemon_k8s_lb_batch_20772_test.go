package daemon

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/k8s"
	"github.com/psaab/xpf/pkg/lb"
)

func makeTenK8sServicesAndVIPs20772() (*config.LoadBalancerConfig, []k8s.Service, []k8s.EndpointSlice) {
	vips := make(map[string]*config.LoadBalancerVIP, 10)
	svcs := make([]k8s.Service, 0, 10)
	slices := make([]k8s.EndpointSlice, 0, 10)
	for i := 0; i < 10; i++ {
		svcName := fmt.Sprintf("svc-%02d", i)
		cip := fmt.Sprintf("10.96.20.%d", i+1)
		vips["default/"+svcName] = &config.LoadBalancerVIP{
			Name:     "default/" + svcName,
			Address:  cip,
			Protocol: "tcp",
			Port:     80,
			Mode:     "dnat",
			Backends: []*config.LoadBalancerBackend{
				{Address: fmt.Sprintf("10.244.0.%d", i+1), Weight: 100, HasWeight: true},
			},
		}
		svcs = append(svcs, k8s.Service{
			Namespace: "default",
			Name:      svcName,
			ClusterIP: cip,
			Ports:     []k8s.ServicePort{{Name: "http", Protocol: "TCP", Port: 80}},
		})
		slices = append(slices, k8s.EndpointSlice{
			Namespace:   "default",
			Name:        svcName + "-1",
			ServiceName: svcName,
			AddressType: "IPv4",
			Endpoints:   []k8s.EndpointEntry{{Addresses: []string{fmt.Sprintf("10.244.1.%d", i+1)}, Ready: true}},
			Ports:       []k8s.EndpointPort{{Name: "http", Protocol: "TCP", Port: 8080}},
		})
	}
	return &config.LoadBalancerConfig{VIPs: vips}, svcs, slices
}

func TestDaemonK8sMultiVIPBatchSingleProgramBuild20772(t *testing.T) {
	vipCfg, svcs, slices := makeTenK8sServicesAndVIPs20772()

	var pushCount atomic.Int32
	var lastPushed lb.Program
	lbMgr := lb.New(func(p lb.Program) error {
		pushCount.Add(1)
		lastPushed = p
		return nil
	}, nil)
	if err := lbMgr.SetConfig(vipCfg); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	d := &Daemon{lb: lbMgr}

	// 1. Initial service update across 10 matched VIPs must build and push ONCE (not 10x).
	initialGroups := k8s.CompileServiceBackends(svcs, slices)
	buildsBefore := lbMgr.ProgramBuildCount()
	pushesBefore := pushCount.Load()
	d.onK8sServiceUpdate(initialGroups)

	if got := lbMgr.ProgramBuildCount() - buildsBefore; got != 1 {
		t.Fatalf("10-VIP initial onK8sServiceUpdate built LB program %d times, want 1", got)
	}
	if got := pushCount.Load() - pushesBefore; got != 1 {
		t.Fatalf("10-VIP initial onK8sServiceUpdate pushed dataplane %d times, want 1", got)
	}

	// 2. Unchanged replay across 10 matched VIPs must trigger ZERO LB program builds.
	buildsBefore = lbMgr.ProgramBuildCount()
	pushesBefore = pushCount.Load()
	d.onK8sServiceUpdate(initialGroups)
	if got := lbMgr.ProgramBuildCount() - buildsBefore; got != 0 {
		t.Fatalf("unchanged 10-VIP onK8sServiceUpdate built LB program %d times, want 0", got)
	}
	if got := pushCount.Load() - pushesBefore; got != 0 {
		t.Fatalf("unchanged 10-VIP onK8sServiceUpdate pushed dataplane %d times, want 0", got)
	}

	// 3. Two EndpointSlice changes across the 10-VIP set must rebuild and push
	// ONCE with BOTH changed VIPs visible in the single pushed program.
	slices[2].Endpoints = []k8s.EndpointEntry{{Addresses: []string{"10.244.9.2"}, Ready: true}}
	slices[7].Endpoints = []k8s.EndpointEntry{{Addresses: []string{"10.244.9.7"}, Ready: true}}
	updatedGroups := k8s.CompileServiceBackends(svcs, slices)

	buildsBefore = lbMgr.ProgramBuildCount()
	pushesBefore = pushCount.Load()
	d.onK8sServiceUpdate(updatedGroups)
	if got := lbMgr.ProgramBuildCount() - buildsBefore; got != 1 {
		t.Fatalf("two-EndpointSlice update built LB program %d times, want 1", got)
	}
	if got := pushCount.Load() - pushesBefore; got != 1 {
		t.Fatalf("two-EndpointSlice update pushed dataplane %d times, want 1", got)
	}

	byVIP := make(map[string]lb.ProgramVIP, len(lastPushed.VIPs))
	for _, v := range lastPushed.VIPs {
		byVIP[v.Name] = v
	}
	if got := byVIP["default/svc-02"].Backends; len(got) != 1 || got[0].Address != "10.244.9.2" {
		t.Fatalf("default/svc-02 backends = %+v, want [10.244.9.2]", got)
	}
	if got := byVIP["default/svc-07"].Backends; len(got) != 1 || got[0].Address != "10.244.9.7" {
		t.Fatalf("default/svc-07 backends = %+v, want [10.244.9.7]", got)
	}
}

func TestDaemonK8sMixedBatchOversizedAndValidSibling20772(t *testing.T) {
	vipCfg, svcs, slices := makeTenK8sServicesAndVIPs20772()
	lbMgr := lb.New(nil, nil)
	if err := lbMgr.SetConfig(vipCfg); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	d := &Daemon{lb: lbMgr}
	defer d.setK8sDegradedLBVIPs(nil)

	// Establish initial valid state across all 10 VIPs.
	d.onK8sServiceUpdate(k8s.CompileServiceBackends(svcs, slices))

	// In one batch: svc-00 becomes oversized (> MaxBackendsPerVIP) while svc-01
	// updates to a new valid endpoint. svc-01 must commit and svc-00 must withdraw
	// its obsolete K8s overlay (falling back to static seed) and record degraded.
	oversizedAddrs := make([]string, lb.MaxBackendsPerVIP+1)
	for i := range oversizedAddrs {
		oversizedAddrs[i] = fmt.Sprintf("10.244.%d.%d", (i/250)+20, (i%250)+1)
	}
	slices[0].Endpoints = []k8s.EndpointEntry{{Addresses: oversizedAddrs, Ready: true}}
	slices[1].Endpoints = []k8s.EndpointEntry{{Addresses: []string{"10.244.99.1"}, Ready: true}}
	d.onK8sServiceUpdate(k8s.CompileServiceBackends(svcs, slices))

	byVIP := make(map[string]lb.ProgramVIP)
	for _, v := range lbMgr.EffectiveProgram().VIPs {
		byVIP[v.Name] = v
	}
	if got := byVIP["default/svc-01"].Backends; len(got) != 1 || got[0].Address != "10.244.99.1" {
		t.Fatalf("valid sibling default/svc-01 failed to update in mixed batch: %+v", got)
	}
	// Oversized svc-00 must have withdrawn obsolete 10.244.1.1 and fallen back to static seed 10.244.0.1.
	if got := byVIP["default/svc-00"].Backends; len(got) != 1 || got[0].Address != "10.244.0.1" {
		t.Fatalf("oversized default/svc-00 did not withdraw obsolete backend to static seed: %+v", got)
	}
	deg := d.K8sDegradedLBVIPs()
	if reason, ok := deg["default/svc-00"]; !ok || !strings.Contains(reason, "too many backends") {
		t.Fatalf("K8sDegradedLBVIPs() = %+v, want too-many-backends reason for default/svc-00", deg)
	}
	if _, ok := deg["default/svc-01"]; ok {
		t.Fatalf("valid sibling default/svc-01 erroneously marked degraded: %+v", deg)
	}
}
