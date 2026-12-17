package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

func make16VIPConfig20747() *config.LoadBalancerConfig {
	vips := make(map[string]*config.LoadBalancerVIP, 16)
	for v := 0; v < 16; v++ {
		name := fmt.Sprintf("vip-%02d", v)
		vips[name] = &config.LoadBalancerVIP{
			Name:     name,
			Address:  fmt.Sprintf("198.51.100.%d", v+1),
			Protocol: "tcp",
			Port:     80,
			Mode:     "dnat",
			Backends: []*config.LoadBalancerBackend{
				{Address: fmt.Sprintf("10.250.%d.1", v), Weight: 50, HasWeight: true},
			},
		}
	}
	return &config.LoadBalancerConfig{VIPs: vips}
}

func make1024Backends20747(vipIdx int, weight uint16) []lb.BackendInput {
	out := make([]lb.BackendInput, lb.MaxBackendsPerVIP)
	for i := 0; i < lb.MaxBackendsPerVIP; i++ {
		out[i] = lb.BackendInput{
			Address: fmt.Sprintf("10.%d.%d.%d", vipIdx, i/250, (i%250)+1),
			Weight:  weight,
		}
	}
	return out
}

func TestDaemonLBAgentMultipartSync16VIPsLifecycleAndMissingPart20747(t *testing.T) {
	vipCfg := make16VIPConfig20747()
	lbPrimary := lb.New(nil, nil)
	lbStandby := lb.New(nil, nil)
	if err := lbPrimary.SetConfig(vipCfg); err != nil {
		t.Fatalf("lbPrimary.SetConfig: %v", err)
	}
	if err := lbStandby.SetConfig(vipCfg); err != nil {
		t.Fatalf("lbStandby.SetConfig: %v", err)
	}

	primary := &Daemon{lb: lbPrimary}
	standby := &Daemon{lb: lbStandby}
	defer primary.stopLBAgentPeerSync()
	defer standby.stopLBAgentPeerSync()

	addr0 := freeTCPAddr18648(t)
	addr1 := freeTCPAddr18648(t)
	if netip.MustParseAddrPort(addr1).Port() > netip.MustParseAddrPort(addr0).Port() {
		addr0, addr1 = addr1, addr0
	}
	ssPrimary := cluster.NewSessionSync(addr0, addr1, nil)
	ssStandby := cluster.NewSessionSync(addr1, addr0, nil)
	primary.wireLBAgentPeerSyncCallbacks(ssPrimary)
	standby.wireLBAgentPeerSyncCallbacks(ssStandby)
	primary.sessionSync = ssPrimary
	standby.sessionSync = ssStandby

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		ssStandby.Stop()
		ssPrimary.Stop()
	})
	if err := ssPrimary.Start(ctx); err != nil {
		t.Fatalf("start primary SessionSync: %v", err)
	}
	if err := ssStandby.Start(ctx); err != nil {
		t.Fatalf("start standby SessionSync: %v", err)
	}
	waitCond20010(t, 5*time.Second, "LB SessionSync TCP connection", func() bool {
		return ssPrimary.IsConnected() && ssStandby.IsConnected()
	})

	// 1. Register agent and populate 16 VIPs x 1024 IPv4 backends (> 512 KiB JSON).
	if err := lbPrimary.RegisterAgent("hc-big", 120); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	updates := make(map[string][]lb.BackendInput, 16)
	for v := 0; v < 16; v++ {
		updates[fmt.Sprintf("vip-%02d", v)] = make1024Backends20747(v, 100)
	}
	for vipName, bes := range updates {
		if err := lbPrimary.SyncBackends("hc-big", vipName, bes); err != nil {
			t.Fatalf("SyncBackends(%s): %v", vipName, err)
		}
	}
	fullRaw, err := json.Marshal(lbPrimary.ExportLocalAgentState())
	if err != nil {
		t.Fatalf("marshal full primary snapshot: %v", err)
	}
	if len(fullRaw) <= cluster.MaxLBAgentSyncFramePayload {
		t.Fatalf("expected full 16x1024 snapshot > %d bytes, got %d", cluster.MaxLBAgentSyncFramePayload, len(fullRaw))
	}

	waitCond20010(t, 10*time.Second, "standby convergence to 16 VIPs x 1024 backends", func() bool {
		prog := lbStandby.EffectiveProgram()
		if len(prog.VIPs) != 16 {
			return false
		}
		for _, v := range prog.VIPs {
			if len(v.Backends) != lb.MaxBackendsPerVIP {
				return false
			}
		}
		return true
	})

	// 2. Missing part: deliver ONLY part 0 of a new multipart snapshot with
	// weight=0 drains; standby MUST NOT apply partial state and must retain
	// all 16 VIPs at weight=100.
	snapNow := lbPrimary.ExportLocalAgentState()
	snapNow.Seq += 100
	for vipName, bes := range snapNow.Agents[0].Backends {
		for i := range bes {
			bes[i].Weight = 0
		}
		snapNow.Agents[0].Backends[vipName] = bes
	}
	drainedFrames, err := lb.MarshalAgentSyncFrames(snapNow, cluster.MaxLBAgentSyncFramePayload)
	if err != nil || len(drainedFrames) < 2 {
		t.Fatalf("MarshalAgentSyncFrames(drained): len=%d err=%v", len(drainedFrames), err)
	}
	if err := ssStandby.OnLBAgentStateReceived(drainedFrames[0]); err != nil {
		t.Fatalf("OnLBAgentStateReceived(part 0): %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	for _, v := range lbStandby.EffectiveProgram().VIPs {
		if len(v.Backends) != lb.MaxBackendsPerVIP || v.Backends[0].Weight != 100 {
			t.Fatalf("missing part mutated VIP %s prematurely: len=%d w0=%d", v.Name, len(v.Backends), v.Backends[0].Weight)
		}
	}

	// 3. Renewal: update weight on vip-00 to 77 and verify full multipart renewal replicates.
	if err := lbPrimary.SyncBackends("hc-big", "vip-00", make1024Backends20747(0, 77)); err != nil {
		t.Fatalf("renew vip-00: %v", err)
	}
	waitCond20010(t, 10*time.Second, "standby multipart renewal weight=77 on vip-00", func() bool {
		for _, v := range lbStandby.EffectiveProgram().VIPs {
			if v.Name == "vip-00" {
				return len(v.Backends) == lb.MaxBackendsPerVIP && v.Backends[0].Weight == 77
			}
		}
		return false
	})

	// 4. Withdrawal of one VIP: vip-15 falls back to static seed (1 backend, weight 50),
	// while vip-00..vip-14 stay at 1024 replicated backends.
	if err := lbPrimary.SyncBackends("hc-big", "vip-15", nil); err != nil {
		t.Fatalf("withdraw vip-15: %v", err)
	}
	waitCond20010(t, 10*time.Second, "standby vip-15 fallback to static seed", func() bool {
		for _, v := range lbStandby.EffectiveProgram().VIPs {
			if v.Name == "vip-15" {
				return len(v.Backends) == 1 && v.Backends[0].Weight == 50
			}
		}
		return false
	})

	// 5. Expiry / unregistration clears replicated agent via single-frame empty snapshot.
	if err := lbPrimary.UnregisterAgent("hc-big"); err != nil {
		t.Fatalf("UnregisterAgent: %v", err)
	}
	waitCond20010(t, 5*time.Second, "standby empty snapshot clear after unregister", func() bool {
		if len(lbStandby.Agents()) != 0 {
			return false
		}
		for _, v := range lbStandby.EffectiveProgram().VIPs {
			if len(v.Backends) != 1 || v.Backends[0].Weight != 50 {
				return false
			}
		}
		return true
	})

	// 6. stopLBAgentPeerSync resets buffered partial assembly so a late part 1 is rejected.
	if err := ssStandby.OnLBAgentStateReceived(drainedFrames[0]); err != nil {
		t.Fatalf("seed part 0 before stop: %v", err)
	}
	standby.stopLBAgentPeerSync()
	if err := ssStandby.OnLBAgentStateReceived(drainedFrames[1]); err == nil {
		t.Fatal("expected part 1 after stopLBAgentPeerSync reset to be rejected as orphaned")
	}
}
