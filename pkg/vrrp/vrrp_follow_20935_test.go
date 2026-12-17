package vrrp

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

type stubConnectedRouteHandler20935 struct {
	mu          sync.Mutex
	active      map[string][]string
	activations int
	deactivates int
	failNext    error
}

func (s *stubConnectedRouteHandler20935) Activate(key, iface string, vips []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failNext != nil {
		err := s.failNext
		s.failNext = nil
		return err
	}
	if s.active == nil {
		s.active = make(map[string][]string)
	}
	s.active[key] = append([]string(nil), vips...)
	s.activations++
	return nil
}

func (s *stubConnectedRouteHandler20935) Deactivate(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, key)
	s.deactivates++
	return nil
}

func TestVRRPFollowSilentLifecycleAndActiveGatedRoutes20935(t *testing.T) {
	m := NewManager()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer m.Stop()

	routes := &stubConnectedRouteHandler20935{}
	m.SetConnectedRouteHandler(routes)

	var (
		mu          sync.Mutex
		addedVIPs   = map[string][]string{}
		removedVIPs = map[string][]string{}
		garpCh      = make(chan Instance, 4)
		socketsOpen = 0
	)
	m.configureFollowerSeamsForTesting(
		func(iface string, vips []string) error {
			mu.Lock()
			addedVIPs[iface] = append([]string(nil), vips...)
			mu.Unlock()
			return nil
		},
		func(iface string, vips []string) error {
			mu.Lock()
			removedVIPs[iface] = append([]string(nil), vips...)
			mu.Unlock()
			return nil
		},
		func(inst Instance) error {
			garpCh <- inst
			return nil
		},
	)

	leader := Instance{
		Interface:        "ge-0-0-0",
		Family:           "inet",
		GroupID:          10,
		Priority:         200,
		Preempt:          true,
		VirtualAddresses: []string{"10.0.0.1/24"},
	}
	// Seed leader in BACKUP; follower MUST open zero sockets and stay BACKUP.
	m.SeedInstanceForTesting(leader, StateBackup)
	m.openInstanceSocket = func(*vrrpInstance) error {
		socketsOpen++
		return nil
	}

	follower := &Instance{
		Interface:        "ge-0-0-1",
		Family:           "inet",
		GroupID:          20,
		UseVirtualMAC:    true,
		VirtualAddresses: []string{"192.0.2.1/24"},
		Follow: &FollowTarget{
			Interface: "ge-0-0-0",
			Family:    "inet",
			GroupID:   10,
		},
	}

	if err := m.UpdateInstances([]*Instance{&leader, follower}); err != nil {
		t.Fatalf("UpdateInstances failed: %v", err)
	}
	if socketsOpen != 0 {
		t.Fatalf("silent follower must not open any VRRP socket, opened %d", socketsOpen)
	}
	fKey := StateKey("ge-0-0-1", 20, "inet")
	if got := m.States()[fKey]; got != "BACKUP" {
		t.Fatalf("follower state while leader BACKUP = %q, want BACKUP", got)
	}
	if len(routes.active) != 0 {
		t.Fatalf("expected 0 active connected routes while BACKUP, got %v", routes.active)
	}

	// Promote leader -> follower MUST become MASTER, actuate VIPs, install connected routes, emit GARP.
	m.SyncFollowersForLeader("ge-0-0-0", 10, "inet", StateMaster)
	if got := m.States()[fKey]; got != "MASTER" {
		t.Fatalf("follower state after leader MASTER = %q, want MASTER", got)
	}
	routes.mu.Lock()
	gotRouteVIPs := append([]string(nil), routes.active[fKey]...)
	routes.mu.Unlock()
	if len(gotRouteVIPs) != 1 || gotRouteVIPs[0] != "192.0.2.1/24" {
		t.Fatalf("expected active connected route VIPs [192.0.2.1/24], got %v", gotRouteVIPs)
	}
	select {
	case inst := <-garpCh:
		if inst.Interface != "ge-0-0-1" || !inst.UseVirtualMAC {
			t.Fatalf("unexpected GARP instance: %+v", inst)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for follower GARP trigger on MASTER transition")
	}

	// Demote leader -> follower MUST become BACKUP, withdraw connected routes and VIPs.
	m.SyncFollowersForLeader("ge-0-0-0", 10, "inet", StateBackup)
	if got := m.States()[fKey]; got != "BACKUP" {
		t.Fatalf("follower state after leader BACKUP = %q, want BACKUP", got)
	}
	routes.mu.Lock()
	activeCount := len(routes.active)
	routes.mu.Unlock()
	if activeCount != 0 {
		t.Fatalf("expected connected routes withdrawn on leader BACKUP, got %d remaining", activeCount)
	}
	mu.Lock()
	rem := append([]string(nil), removedVIPs["ge-0-0-1"]...)
	mu.Unlock()
	if len(rem) != 1 || rem[0] != "192.0.2.1/24" {
		t.Fatalf("expected follower VIP removal [192.0.2.1/24], got %v", rem)
	}

	// Fail-closed: if connected route activation fails, follower MUST roll back VIPs and stay BACKUP.
	routes.mu.Lock()
	routes.failNext = errors.New("netlink route inject error")
	routes.mu.Unlock()
	m.SyncFollowersForLeader("ge-0-0-0", 10, "inet", StateMaster)
	if got := m.States()[fKey]; got != "BACKUP" {
		t.Fatalf("expected follower to stay BACKUP on route activation error, got %q", got)
	}
}

func TestCollectInstancesPopulatesFollowTarget20935(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number: 0,
							VRRPGroups: map[string]*config.VRRPGroup{
								"10.0.0.2/24_grp10": {
									ID:               10,
									Priority:         200,
									Preempt:          true,
									VirtualAddresses: []string{"10.0.0.1"},
								},
							},
						},
					},
				},
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number: 0,
							VRRPGroups: map[string]*config.VRRPGroup{
								"192.0.2.2/24_grp20": {
									ID:               20,
									VirtualAddresses: []string{"192.0.2.1/24"},
									Follow: &config.VRRPFollowConfig{
										Interface: "ge-0/0/0.0",
										GroupID:   10,
									},
								},
							},
						},
					},
				},
			},
		},
	}

	insts := CollectInstances(cfg)
	if len(insts) != 2 {
		t.Fatalf("expected 2 instances, got %d", len(insts))
	}
	var foundFollower *Instance
	for _, inst := range insts {
		if inst.Follow != nil {
			foundFollower = inst
		}
	}
	if foundFollower == nil {
		t.Fatal("expected collected follower instance")
	}
	if foundFollower.Follow.Interface != "ge-0-0-0" || foundFollower.Follow.GroupID != 10 || foundFollower.Follow.Family != "inet" {
		t.Fatalf("unexpected resolved FollowTarget: %+v", foundFollower.Follow)
	}
}

func TestVRRPFollowConcurrentUpdateAndLeaderTransitionsRaceFree20935(t *testing.T) {
	m := NewManager()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer m.Stop()

	routes := &stubConnectedRouteHandler20935{}
	m.SetConnectedRouteHandler(routes)
	m.configureFollowerSeamsForTesting(
		func(string, []string) error { return nil },
		func(string, []string) error { return nil },
		func(Instance) error { return nil },
	)

	leader := Instance{
		Interface:        "ge-0-0-0",
		Family:           "inet",
		GroupID:          10,
		Priority:         200,
		Preempt:          true,
		VirtualAddresses: []string{"10.0.0.1/24"},
	}
	m.SeedInstanceForTesting(leader, StateBackup)
	m.mu.RLock()
	leaderVI := m.instances[instanceKey{iface: "ge-0-0-0", groupID: 10, family: "inet"}]
	m.mu.RUnlock()

	follower := &Instance{
		Interface:        "ge-0-0-1",
		Family:           "inet",
		GroupID:          20,
		UseVirtualMAC:    true,
		VirtualAddresses: []string{"192.0.2.1/24"},
		Follow: &FollowTarget{
			Interface: "ge-0-0-0",
			Family:    "inet",
			GroupID:   10,
		},
	}

	var wg sync.WaitGroup
	// Goroutine 1: rapidly flip leader state + emitEvent concurrently with UpdateInstances.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			if i%2 == 0 {
				leaderVI.setState(StateMaster)
			} else {
				leaderVI.setState(StateBackup)
			}
			leaderVI.emitEvent()
		}
		// Final deterministic state: MASTER.
		leaderVI.setState(StateMaster)
		leaderVI.emitEvent()
	}()

	// Goroutine 2: concurrently run UpdateInstances & States/InstanceStates reads.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			if err := m.UpdateInstances([]*Instance{&leader, follower}); err != nil {
				t.Errorf("UpdateInstances iteration %d: %v", i, err)
				return
			}
			_ = m.States()
			_ = m.InstanceStates()
		}
	}()

	wg.Wait()

	// Final state MUST converge to MASTER with zero lost edges!
	fKey := StateKey("ge-0-0-1", 20, "inet")
	if got := m.States()[fKey]; got != "MASTER" {
		t.Fatalf("final follower state = %q, want MASTER (lost edge detected)", got)
	}
}
