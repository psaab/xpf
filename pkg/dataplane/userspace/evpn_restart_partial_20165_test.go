package userspace

import (
	"os"
	"os/exec"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// TestEVPNStateSurvivesHelperRestartAndPartialPublish20165 pins #20165:
//   - On a freshly restarted helper (publishedSnapshot == 0), cached EVPN
//     state is NOT replayed before apply_snapshot installs bridge domains, so
//     evpnSyncPending stays armed until after apply_snapshot succeeds.
//   - After the recovery snapshot lands, both m.lastSnapshot and every
//     subsequent partial publish (cloneRetainedSnapshotLocked and link-refresh
//     bridge-domain rebuild) retain cached EVPN remote MACs and learned VTEPs.
func TestEVPNStateSurvivesHelperRestartAndPartialPublish20165(t *testing.T) {
	cfg := &config.Config{
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name:       "bd-evpn",
				DomainType: "bridge",
				VXLAN: &config.BridgeVXLANConfig{
					VNI:  5000,
					EVPN: true,
				},
			},
		},
	}

	var calls []string
	var lastAppliedSnap *ConfigSnapshot

	m := New()
	m.setModeLocked(ModeUserspaceCompat)
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.lastStatus.ConfigSnapshotProtocolVersion = ProtocolVersion
	m.generation = 1
	m.publishedSnapshot = 0 // Freshly restarted helper: no snapshot published yet.
	m.lastSnapshot = &ConfigSnapshot{
		Version:    ProtocolVersion,
		Generation: 1,
		Config:     cfg,
		BridgeDomains: []BridgeDomainSnapshot{
			{
				Name: "bd-evpn",
				VXLAN: &BridgeVXLANSnapshot{
					VNI:         5000,
					EVPNEnabled: true,
				},
			},
		},
		Capabilities: UserspaceCapabilities{ForwardingSupported: true},
	}
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		calls = append(calls, req.Type)
		if req.Type == "apply_snapshot" && req.Snapshot != nil {
			cp := *req.Snapshot
			lastAppliedSnap = &cp
			return ControlResponse{
				OK: true,
				Status: &ProcessStatus{
					ConfigSnapshotProtocolVersion: ProtocolVersion,
					LastSnapshotGeneration:        req.Snapshot.Generation,
					Capabilities:                  UserspaceCapabilities{ForwardingSupported: true},
				},
			}, nil
		}
		return ControlResponse{OK: true}, nil
	}

	// 1. Dynamic EVPN sync arrives before recovery apply_snapshot.
	domains := []routing.EVPNDomainState{
		{
			BridgeDomain:       "bd-evpn",
			VNI:                5000,
			LearnedRemoteVTEPs: []string{"192.0.2.10"},
			RemoteMACs: []routing.EVPNRemoteMAC{
				{MAC: "02:aa:bb:cc:dd:ee", RemoteVTEP: "192.0.2.10", VNI: 5000},
			},
		},
	}
	if err := m.SyncEVPNFDB(domains); err != nil {
		t.Fatalf("SyncEVPNFDB pre-snapshot failed: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("pre-snapshot SyncEVPNFDB issued RPCs %v, want deferred until apply_snapshot", calls)
	}
	m.mu.Lock()
	if !m.evpnSyncPending {
		m.mu.Unlock()
		t.Fatal("evpnSyncPending must stay true before recovery apply_snapshot")
	}
	// A pre-snapshot replay attempt must also remain deferred.
	m.replayCachedEVPNLocked()
	if !m.evpnSyncPending || len(calls) != 0 {
		m.mu.Unlock()
		t.Fatalf("pre-snapshot replayCachedEVPNLocked should defer: pending=%v calls=%v", m.evpnSyncPending, calls)
	}

	// 2. Recovery syncSnapshotLocked publishes apply_snapshot, then replays EVPN.
	if err := m.syncSnapshotLocked(); err != nil {
		m.mu.Unlock()
		t.Fatalf("recovery syncSnapshotLocked failed: %v", err)
	}
	if m.evpnSyncPending {
		m.mu.Unlock()
		t.Fatal("evpnSyncPending should be cleared after post-snapshot replay")
	}
	if len(calls) < 2 || calls[0] != "apply_snapshot" || calls[1] != "sync_evpn_fdb" {
		m.mu.Unlock()
		t.Fatalf("recovery RPC order = %v, want [apply_snapshot sync_evpn_fdb ...]", calls)
	}
	if lastAppliedSnap == nil || len(lastAppliedSnap.BridgeDomains) != 1 || lastAppliedSnap.BridgeDomains[0].VXLAN == nil {
		m.mu.Unlock()
		t.Fatalf("recovery snapshot missing VXLAN BD: %+v", lastAppliedSnap)
	}
	vx := lastAppliedSnap.BridgeDomains[0].VXLAN
	if len(vx.EVPNRemoteVteps) != 1 || vx.EVPNRemoteVteps[0] != "192.0.2.10" ||
		len(vx.EVPNRemoteMACs) != 1 || vx.EVPNRemoteMACs[0].MAC != "02:aa:bb:cc:dd:ee" {
		m.mu.Unlock()
		t.Fatalf("recovery snapshot EVPN seeds lost: vteps=%v macs=%+v", vx.EVPNRemoteVteps, vx.EVPNRemoteMACs)
	}

	// 3. Subsequent partial clone MUST preserve cached EVPN MACs and VTEPs,
	// even if m.lastSnapshot.BridgeDomains was rebuilt without them.
	m.lastSnapshot.BridgeDomains = []BridgeDomainSnapshot{
		{
			Name: "bd-evpn",
			VXLAN: &BridgeVXLANSnapshot{
				VNI:         5000,
				EVPNEnabled: true,
			},
		},
	}
	cloned, ok := m.cloneRetainedSnapshotLocked()
	m.mu.Unlock()
	if !ok {
		t.Fatal("cloneRetainedSnapshotLocked returned false")
	}
	if len(cloned.BridgeDomains) != 1 || cloned.BridgeDomains[0].VXLAN == nil {
		t.Fatalf("cloned snapshot missing VXLAN BD: %+v", cloned.BridgeDomains)
	}
	cvx := cloned.BridgeDomains[0].VXLAN
	if len(cvx.EVPNRemoteVteps) != 1 || cvx.EVPNRemoteVteps[0] != "192.0.2.10" ||
		len(cvx.EVPNRemoteMACs) != 1 || cvx.EVPNRemoteMACs[0].MAC != "02:aa:bb:cc:dd:ee" {
		t.Fatalf("partial clone dropped EVPN seeds: vteps=%v macs=%+v", cvx.EVPNRemoteVteps, cvx.EVPNRemoteMACs)
	}
}
