package userspace

import (
	"errors"
	"sync/atomic"
	"testing"
)

func TestManagerTailscaleClaimReplayRetryAfterFailure20181(t *testing.T) {
	m := &Manager{}
	var claimCalls atomic.Int32
	var syncCalls atomic.Int32
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		switch req.Type {
		case "tailscale_claim":
			if claimCalls.Add(1) == 1 {
				return ControlResponse{}, errors.New("helper still starting")
			}
			return ControlResponse{OK: true, Tailscale: &TailscaleControlResponse{Status: &TailscaleStatusWire{Claimed: true}}}, nil
		case "tailscale_sync_peers":
			syncCalls.Add(1)
			return ControlResponse{OK: true, Tailscale: &TailscaleControlResponse{Status: &TailscaleStatusWire{Claimed: true}}}, nil
		case "tailscale_status":
			return ControlResponse{OK: true, Tailscale: &TailscaleControlResponse{Status: &TailscaleStatusWire{Claimed: true}}}, nil
		default:
			return ControlResponse{OK: true}, nil
		}
	}

	m.mu.Lock()
	m.tailscaleReplay = &tailscaleReplayCache{
		claim: &TailscaleClaimRequest{Interface: "ts0", ListenPort: 41641, HAActive: true},
		peers: &TailscalePeerSyncRequest{
			Interface: "ts0",
			Peers:     []TailscalePeerWire{{PublicKeyHex: "aa"}},
		},
		claimPending: true,
		peersPending: true,
	}
	// First replay attempt fails claim -> MUST retain claimPending=true!
	m.flushPendingTailscaleReplayLocked(false)
	if !m.tailscaleReplay.claimPending {
		m.mu.Unlock()
		t.Fatal("claimPending must remain true after failed claim replay")
	}
	m.mu.Unlock()

	if claimCalls.Load() != 1 || syncCalls.Load() != 0 {
		t.Fatalf("after failed first replay: claim=%d sync=%d, want 1/0", claimCalls.Load(), syncCalls.Load())
	}

	// Next steady-state TailscaleSyncPeers (or TailscaleStatus) flushes the owed claim automatically!
	_, err := m.TailscaleSyncPeers(TailscalePeerSyncRequest{
		Interface: "ts0",
		Peers:     []TailscalePeerWire{{PublicKeyHex: "bb"}},
	})
	if err != nil {
		t.Fatalf("TailscaleSyncPeers after recovery: %v", err)
	}
	if claimCalls.Load() != 2 {
		t.Fatalf("expected second claim retry on steady-state call, got %d", claimCalls.Load())
	}
	m.mu.Lock()
	stillPending := m.tailscaleReplay.claimPending
	m.mu.Unlock()
	if stillPending {
		t.Fatal("claimPending should be cleared after successful retry")
	}
}

func TestManagerTailscaleSyncPeersRejectedDoesNotOverwriteReplayCache20163(t *testing.T) {
	m := &Manager{}
	var rejectNext atomic.Bool
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.Type == "tailscale_sync_peers" && rejectNext.Load() {
			return ControlResponse{}, errors.New("rejected malformed snapshot")
		}
		return ControlResponse{OK: true, Tailscale: &TailscaleControlResponse{Status: &TailscaleStatusWire{Claimed: true}}}, nil
	}

	if _, err := m.TailscaleSyncPeers(TailscalePeerSyncRequest{
		Interface: "ts0",
		Peers:     []TailscalePeerWire{{PublicKeyHex: "11"}},
	}); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	rejectNext.Store(true)
	if _, err := m.TailscaleSyncPeers(TailscalePeerSyncRequest{
		Interface: "ts0",
		Peers:     []TailscalePeerWire{{PublicKeyHex: "bad"}},
	}); err == nil {
		t.Fatal("expected rejected sync error")
	}

	m.mu.Lock()
	cached := m.tailscaleReplay.peers
	m.mu.Unlock()
	if cached == nil || len(cached.Peers) != 1 || cached.Peers[0].PublicKeyHex != "11" {
		t.Fatalf("rejected peer sync overwrote replay cache: %+v", cached)
	}
}

func TestManagerTailscaleFailedReleaseRetainsPendingDebt20184(t *testing.T) {
	m := &Manager{}
	var releaseCalls atomic.Int32
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.Type == "tailscale_claim" && req.Tailscale != nil && req.Tailscale.Claim != nil && req.Tailscale.Claim.Release {
			if releaseCalls.Add(1) == 1 {
				return ControlResponse{}, errors.New("release rpc failed")
			}
			return ControlResponse{OK: true, Tailscale: &TailscaleControlResponse{Status: &TailscaleStatusWire{Claimed: false}}}, nil
		}
		return ControlResponse{OK: true, Tailscale: &TailscaleControlResponse{Status: &TailscaleStatusWire{}}}, nil
	}

	if _, err := m.TailscaleClaim(TailscaleClaimRequest{Interface: "ts0", Release: true}); err == nil {
		t.Fatal("expected first Release to return error")
	}
	m.mu.Lock()
	hasPending := m.tailscaleReplay != nil && m.tailscaleReplay.releasePending != nil
	m.mu.Unlock()
	if !hasPending {
		t.Fatal("failed Release must retain releasePending debt")
	}

	// Flushing on next status call delivers the pending release and clears debt.
	m.mu.Lock()
	m.flushPendingTailscaleReplayLocked(false)
	stillPending := m.tailscaleReplay.releasePending != nil
	m.mu.Unlock()
	if releaseCalls.Load() != 2 || stillPending {
		t.Fatalf("releaseCalls=%d stillPending=%v, want 2/false", releaseCalls.Load(), stillPending)
	}
}
