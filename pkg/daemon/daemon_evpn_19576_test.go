package daemon

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

type fakeEVPNProvider19576 struct {
	mu      sync.Mutex
	entries []routing.EVPNFDBEntry
	calls   int
}

func (f *fakeEVPNProvider19576) ListEVPNFDB(ctx context.Context, vnis []uint32) ([]routing.EVPNFDBEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return append([]routing.EVPNFDBEntry(nil), f.entries...), nil
}

func TestDaemonEVPNMirrorIdleWhenUnconfigured19576(t *testing.T) {
	prov := &fakeEVPNProvider19576{}
	var mu sync.Mutex
	var lastStates []routing.EVPNDomainState
	d := &Daemon{
		daemonCtx: context.Background(),
	}
	d.evpnMirror = routing.NewEVPNFDBMirror(prov, 20*time.Millisecond, func(states []routing.EVPNDomainState) error {
		mu.Lock()
		lastStates = append([]routing.EVPNDomainState(nil), states...)
		mu.Unlock()
		return d.pushEVPNFDBToDataplane(states)
	})
	defer d.evpnMirror.Stop()

	// Empty config: must NOT start any background polling.
	d.reconcileEVPNMirror(&config.Config{})
	if d.evpnMirror.Running() {
		t.Fatalf("evpnMirror should remain idle when no EVPN bridge domain is configured")
	}
	time.Sleep(50 * time.Millisecond)
	prov.mu.Lock()
	calls := prov.calls
	prov.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expected 0 provider calls when unconfigured, got %d", calls)
	}

	// Enable EVPN on a VXLAN bridge domain: starts non-blocking mirror and pushes state.
	cfg := &config.Config{
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name: "bd100",
				VXLAN: &config.BridgeVXLANConfig{
					VNI:           10010,
					SourceAddress: "10.255.0.1",
				},
			},
		},
		Protocols: config.ProtocolsConfig{
			EVPN: &config.EVPNConfig{
				Encapsulation:   "vxlan",
				ExtendedVNIList: []uint32{10010},
			},
		},
	}
	prov.mu.Lock()
	prov.entries = []routing.EVPNFDBEntry{
		{
			VNI:        10010,
			RemoteVTEP: netip.MustParseAddr("10.255.0.2"),
			IsIMET:     true,
		},
	}
	prov.mu.Unlock()

	d.reconcileEVPNMirror(cfg)
	if !d.evpnMirror.Running() {
		t.Fatalf("evpnMirror should be running after EVPN bridge domain commit")
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(lastStates)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	gotStates := len(lastStates)
	mu.Unlock()
	if gotStates == 0 {
		t.Fatalf("expected EVPN mirror callback to deliver merged state")
	}

	// Remove EVPN config: stops cleanly and never blocks.
	d.reconcileEVPNMirror(&config.Config{})
	if d.evpnMirror.Running() {
		t.Fatalf("evpnMirror should stop cleanly after EVPN config removal")
	}
}
