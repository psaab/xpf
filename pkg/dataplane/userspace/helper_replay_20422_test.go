package userspace

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

// TestHelperReplayRegistryOrderingAndTailscaleRetry20422 pins #20422:
//   - A single declarative registry (helperReplayRegistry20422) owns bring-up,
//     post-snapshot, and steady-state replay across every feature.
//   - Post-snapshot items (pba, evpn, mpls, forwarding_groups, geoip) NEVER
//     issue live RPCs during bring-up before apply_snapshot lands.
//   - A failed first-attempt Tailscale claim replay retains pending debt and
//     converges on a later steady-state tick with claim-before-peer ordering;
//     release clears pending claim/peer debt.
func TestHelperReplayRegistryOrderingAndTailscaleRetry20422(t *testing.T) {
	// 1. Registry completeness & phase invariants.
	wantPhases := map[string]helperReplayPhase{
		"lb":                helperReplayPhasePreSnapshot,
		"tailscale":         helperReplayPhasePreSnapshot,
		"pba":               helperReplayPhasePostSnapshot,
		"evpn":              helperReplayPhasePostSnapshot,
		"mpls":              helperReplayPhasePostSnapshot,
		"pktio":             helperReplayPhasePreSnapshot,
		"forwarding_groups": helperReplayPhasePostSnapshot,
		"geoip":             helperReplayPhasePostSnapshot,
	}
	if len(helperReplayRegistry20422) != len(wantPhases) {
		t.Fatalf("registry len = %d, want %d", len(helperReplayRegistry20422), len(wantPhases))
	}
	seen := make(map[string]bool, len(wantPhases))
	for _, item := range helperReplayRegistry20422 {
		if seen[item.name] {
			t.Fatalf("duplicate registry item %q", item.name)
		}
		seen[item.name] = true
		want, ok := wantPhases[item.name]
		if !ok {
			t.Fatalf("unexpected registry item %q", item.name)
		}
		if item.phase != want {
			t.Fatalf("item %q phase = %d, want %d", item.name, item.phase, want)
		}
		if item.onBringUpLocked == nil || item.replayLocked == nil {
			t.Fatalf("item %q has nil handler", item.name)
		}
	}

	// 2. First-attempt Tailscale claim failure stays pending and retries on
	// steady-state tick in claim-before-peer order.
	var verbs []string
	failFirstClaim := true
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.lastSnapshot = &ConfigSnapshot{Generation: 1}
	m.publishedSnapshot = 0 // pre-snapshot during bring-up
	m.lastEvpnDomains = []EvpnDomainSyncSnapshot{{BridgeDomain: "bd1", VNI: 100}}
	m.mplsDynamicSynced = true
	m.pbaSyncHasSnapshot = true
	m.lastGeoIP = &GeoIPTableSnapshot{Generation: 1}
	m.tailscaleReplay = &tailscaleReplayCache{
		claim: &TailscaleClaimRequest{Interface: "ts0", ListenPort: 41641},
		peers: &TailscalePeerSyncRequest{Interface: "ts0", Peers: []TailscalePeerWire{{PublicKeyHex: "aa"}}},
	}
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		verbs = append(verbs, req.Type)
		if req.Type == "tailscale_claim" && failFirstClaim {
			failFirstClaim = false
			return ControlResponse{}, errors.New("transient claim RPC error")
		}
		return ControlResponse{OK: true}, nil
	}

	m.mu.Lock()
	m.runBringUpReplaysLocked()
	// Post-snapshot items must NOT have issued RPCs before apply_snapshot.
	for _, v := range verbs {
		if v == "pba_sync_import" || v == "sync_evpn_fdb" || v == "sync_mpls_routes" || v == "update_geoip" {
			m.mu.Unlock()
			t.Fatalf("post-snapshot verb %q fired during bring-up: %v", v, verbs)
		}
	}
	if !m.hasPendingTailscaleReplayLocked() {
		m.mu.Unlock()
		t.Fatal("failed first Tailscale claim must keep Tailscale replay pending")
	}
	if !m.evpnSyncPending || !m.mplsSyncPending || !m.pbaSyncPending || !m.geoIPSyncPending {
		m.mu.Unlock()
		t.Fatalf("bring-up must arm post-snapshot items: evpn=%v mpls=%v pba=%v geoip=%v",
			m.evpnSyncPending, m.mplsSyncPending, m.pbaSyncPending, m.geoIPSyncPending)
	}

	// Steady-state tick retries Tailscale claim BEFORE peer sync and clears pending.
	verbs = nil
	m.publishedSnapshot = 1
	m.runSteadyStateReplaysLocked()
	pendingAfter := m.hasPendingTailscaleReplayLocked()
	m.mu.Unlock()

	if pendingAfter {
		t.Fatal("Tailscale replay should have converged on steady-state tick")
	}
	claimIdx, peerIdx := -1, -1
	for i, v := range verbs {
		if v == "tailscale_claim" && claimIdx < 0 {
			claimIdx = i
		}
		if v == "tailscale_sync_peers" && peerIdx < 0 {
			peerIdx = i
		}
	}
	if claimIdx < 0 || peerIdx < 0 || claimIdx >= peerIdx {
		t.Fatalf("expected tailscale_claim before tailscale_sync_peers on retry, got verbs=%v", verbs)
	}
}
