package userspace

import (
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTailscaleFilterRuleWireJSONMarshalsIPProtoAsNumberArray19966(t *testing.T) {
	req := TailscalePeerSyncRequest{
		Interface:            "ts0",
		PacketFilterEnforced: true,
		PacketFilter: []TailscaleFilterRuleWire{{
			SrcIPs: []string{"100.64.0.2/32"},
			DstPorts: []TailscaleNetPortRangeWire{{
				IP:        "10.0.0.0/8",
				PortFirst: 443,
				PortLast:  443,
			}},
			IPProto: []uint16{6, 17},
		}},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	s := string(raw)
	if !strings.Contains(s, `"ip_proto":[6,17]`) {
		t.Fatalf("TailscaleFilterRuleWire.IPProto must marshal as JSON number array (not base64), got %s", s)
	}
	var roundtrip TailscalePeerSyncRequest
	if err := json.Unmarshal(raw, &roundtrip); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if len(roundtrip.PacketFilter) != 1 || len(roundtrip.PacketFilter[0].IPProto) != 2 ||
		roundtrip.PacketFilter[0].IPProto[0] != 6 || roundtrip.PacketFilter[0].IPProto[1] != 17 {
		t.Fatalf("roundtrip mismatch: %+v", roundtrip.PacketFilter)
	}
}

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

	// Next steady-state TailscaleSyncPeers flushes the owed claim (WITHOUT redundant stale-peer replay).
	_, err := m.TailscaleSyncPeers(TailscalePeerSyncRequest{
		Interface: "ts0",
		Peers:     []TailscalePeerWire{{PublicKeyHex: "bb"}},
	})
	if err != nil {
		t.Fatalf("TailscaleSyncPeers after recovery: %v", err)
	}
	if claimCalls.Load() != 2 || syncCalls.Load() != 1 {
		t.Fatalf("expected claim=2 and single fresh sync=1 (no stale-peer replay), got claim=%d sync=%d",
			claimCalls.Load(), syncCalls.Load())
	}
	m.mu.Lock()
	stillPending := m.tailscaleReplay.claimPending
	m.mu.Unlock()
	if stillPending {
		t.Fatal("claimPending should be cleared after successful retry")
	}

	// Verify TailscaleStatus flushes pending replay OFF m.mu (#19620 lock invariant).
	m.mu.Lock()
	m.tailscaleReplay.claimPending = true
	m.tailscaleReplay.nextRetryAt = time.Time{}
	m.mu.Unlock()
	var heldLockDuringHook atomic.Bool
	prevHook := m.controlLockedTransportHook
	m.controlLockedTransportHook = func(req ControlRequest) (ControlResponse, error) {
		if req.Type == "tailscale_claim" {
			if !m.mu.TryLock() {
				heldLockDuringHook.Store(true)
			} else {
				m.mu.Unlock()
			}
		}
		return prevHook(req)
	}
	if _, err := m.TailscaleStatus(); err != nil {
		t.Fatalf("TailscaleStatus off-lock flush: %v", err)
	}
	if heldLockDuringHook.Load() {
		t.Fatal("TailscaleStatus held m.mu across tailscale_claim IPC (#19620 violation)")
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
