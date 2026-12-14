package userspace

import (
	"fmt"
	"testing"
	"time"
)

func TestTailscaleReplayCacheStripsRawSymmetricKeys(t *testing.T) {
	req := TailscalePeerSyncRequest{
		Interface: "ts0",
		Peers: []TailscalePeerWire{
			{
				PublicKeyHex:        "1111111111111111111111111111111111111111111111111111111111111111",
				Endpoint:            "198.51.100.2:41641",
				AllowedIPs:          []string{"100.64.0.2/32", "10.99.0.0/24"},
				DERPRegion:          1,
				LocalIndex:          1001,
				PeerIndex:           2002,
				TailscaleSendKeyHex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				TailscaleRecvKeyHex: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				Initiator:           true,
			},
		},
	}

	cp := cloneTailscalePeerSyncForReplay(req)
	if cp == nil || len(cp.Peers) != 1 {
		t.Fatalf("expected 1 cloned peer, got %+v", cp)
	}
	p := cp.Peers[0]
	if p.PublicKeyHex != req.Peers[0].PublicKeyHex || p.Endpoint != req.Peers[0].Endpoint || len(p.AllowedIPs) != 2 || p.DERPRegion != 1 {
		t.Fatalf("peer metadata not preserved: %+v", p)
	}
	if p.TailscaleSendKeyHex != "" || p.TailscaleRecvKeyHex != "" || p.LocalIndex != 0 || p.PeerIndex != 0 || p.Initiator {
		t.Fatalf("SECURITY BUG: replay cache retained raw symmetric session keys (nonce-0 reuse risk): %+v", p)
	}
	// Mutating original AllowedIPs must not mutate cached copy.
	req.Peers[0].AllowedIPs[0] = "0.0.0.0/0"
	if cp.Peers[0].AllowedIPs[0] != "100.64.0.2/32" {
		t.Fatalf("replay cache aliased AllowedIPs slice")
	}
}

func TestTailscaleReplayHookPreservedAcrossClaimRelease(t *testing.T) {
	m := &Manager{}
	called := false
	m.SetTailscaleReplayHook(func() { called = true })
	_, _ = m.TailscaleClaim(TailscaleClaimRequest{Interface: "ts0", Release: true})
	if m.tailscaleReplay == nil || m.tailscaleReplay.replayHook == nil {
		t.Fatal("release must not clear registered replayHook")
	}
	m.tailscaleReplay.replayHook()
	if !called {
		t.Fatal("replayHook did not fire")
	}
}

func TestTailscaleDrainPuntReleasesManagerLockDuringIPC19620(t *testing.T) {
	inFlight := make(chan struct{})
	release := make(chan struct{})
	m := &Manager{
		controlLockedTransportHook: func(req ControlRequest) (ControlResponse, error) {
			if req.Type == "tailscale_drain_punt" {
				close(inFlight)
				<-release
				return ControlResponse{
					OK: true,
					Tailscale: &TailscaleControlResponse{
						Status: &TailscaleStatusWire{
							Claimed:   true,
							PeerCount: 100,
						},
					},
				}, nil
			}
			return ControlResponse{OK: true}, nil
		},
	}

	errCh := make(chan error, 1)
	go func() {
		_, st, err := m.TailscaleDrainPunt(128)
		if err == nil && (st == nil || st.PeerCount != 100 || len(st.Peers) != 0) {
			errCh <- fmt.Errorf("unexpected drain summary status: %+v", st)
			return
		}
		errCh <- err
	}()

	<-inFlight
	// While TailscaleDrainPunt is blocked in IPC, acquiring m.mu MUST succeed immediately!
	lockDone := make(chan struct{})
	go func() {
		m.mu.Lock()
		m.mu.Unlock()
		close(lockDone)
	}()
	select {
	case <-lockDone:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("TailscaleDrainPunt held Manager.mu across control-socket IPC")
	}
	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("TailscaleDrainPunt: %v", err)
	}
}
