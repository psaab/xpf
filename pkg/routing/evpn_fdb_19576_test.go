package routing

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

type fakeEVPNProvider19576 struct {
	mu      sync.Mutex
	entries []EVPNFDBEntry
	calls   atomic.Int64
}

func (f *fakeEVPNProvider19576) set(entries []EVPNFDBEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = append([]EVPNFDBEntry(nil), entries...)
}

func (f *fakeEVPNProvider19576) ListEVPNFDB(ctx context.Context, _ []uint32) ([]EVPNFDBEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]EVPNFDBEntry(nil), f.entries...), nil
}

func testEVPNConfig19576(evpn bool) *config.Config {
	return &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"lo0": {
					Name: "lo0",
					Units: map[int]*config.InterfaceUnit{
						0: {Addresses: []string{"10.255.0.1/32"}},
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name: "bd100",
				VXLAN: &config.BridgeVXLANConfig{
					VNI:                    10100,
					SourceAddress:          "10.255.0.1",
					StaticRemoteVTEPs:      []string{"10.255.0.2"},
					IngressNodeReplication: evpn,
					EVPN:                   evpn,
				},
			},
		},
	}
}

func TestEVPNFDBMirrorZeroPollingWhenUnconfigured19576(t *testing.T) {
	prov := &fakeEVPNProvider19576{}
	m := NewEVPNFDBMirror(prov, 10*time.Millisecond, nil)
	defer m.Stop()

	// Empty config: no goroutine started, zero provider calls.
	m.Apply(context.Background(), &config.Config{})
	if m.Running() {
		t.Fatalf("expected mirror not running when unconfigured")
	}
	// Static-only VXLAN (EVPN=false): still zero background polling.
	m.Apply(context.Background(), testEVPNConfig19576(false))
	if m.Running() {
		t.Fatalf("expected mirror not running for static-only VXLAN without EVPN")
	}
	time.Sleep(30 * time.Millisecond)
	if prov.calls.Load() != 0 {
		t.Fatalf("expected 0 provider polls when EVPN unconfigured, got %d", prov.calls.Load())
	}
}

func TestEVPNFDBMirrorUnionAndWithdrawal19576(t *testing.T) {
	prov := &fakeEVPNProvider19576{}
	var mu sync.Mutex
	var updates [][]EVPNDomainState
	m := NewEVPNFDBMirror(prov, time.Hour, func(st []EVPNDomainState) error {
		mu.Lock()
		updates = append(updates, st)
		mu.Unlock()
		return nil
	})
	defer m.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Seed Type-3 IMET (10.255.0.3), Type-2 MAC behind 10.255.0.4, and self-IP (must be ignored).
	prov.set([]EVPNFDBEntry{
		{VNI: 10100, MAC: "00:00:00:00:00:00", RemoteVTEP: netip.MustParseAddr("10.255.0.3"), IsIMET: true},
		{VNI: 10100, MAC: "02:aa:bb:cc:dd:01", RemoteVTEP: netip.MustParseAddr("10.255.0.4"), IsIMET: false},
		{VNI: 10100, MAC: "00:00:00:00:00:00", RemoteVTEP: netip.MustParseAddr("10.255.0.1"), IsIMET: true},
	})

	m.Apply(ctx, testEVPNConfig19576(true))
	if !m.Running() {
		t.Fatalf("expected mirror running when EVPN enabled")
	}
	if err := m.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}

	snap := m.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected 1 domain, got %d", len(snap))
	}
	d := snap[0]
	// Merged VTEPs = static (10.255.0.2) U learned (10.255.0.3, 10.255.0.4); self (10.255.0.1) excluded.
	wantMerged := []string{"10.255.0.2", "10.255.0.3", "10.255.0.4"}
	if len(d.MergedRemoteVTEPs) != len(wantMerged) {
		t.Fatalf("MergedRemoteVTEPs = %v, want %v", d.MergedRemoteVTEPs, wantMerged)
	}
	for i := range wantMerged {
		if d.MergedRemoteVTEPs[i] != wantMerged[i] {
			t.Fatalf("MergedRemoteVTEPs[%d] = %q, want %q", i, d.MergedRemoteVTEPs[i], wantMerged[i])
		}
	}
	if len(d.RemoteMACs) != 1 || d.RemoteMACs[0].MAC != "02:aa:bb:cc:dd:01" || d.RemoteMACs[0].RemoteVTEP != "10.255.0.4" {
		t.Fatalf("unexpected RemoteMACs: %+v", d.RemoteMACs)
	}

	// Withdraw peer routes: dynamic VTEPs + MACs vanish cleanly, static VTEP survives!
	prov.set(nil)
	if err := m.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce withdrawal: %v", err)
	}
	snap = m.Snapshot()
	if len(snap[0].MergedRemoteVTEPs) != 1 || snap[0].MergedRemoteVTEPs[0] != "10.255.0.2" {
		t.Fatalf("after withdrawal MergedRemoteVTEPs = %v, want [10.255.0.2]", snap[0].MergedRemoteVTEPs)
	}
	if len(snap[0].RemoteMACs) != 0 {
		t.Fatalf("after withdrawal expected 0 RemoteMACs, got %+v", snap[0].RemoteMACs)
	}

	// Disable EVPN: background poller stops cleanly and non-blockingly.
	m.Apply(ctx, &config.Config{})
	if m.Running() {
		t.Fatalf("expected mirror stopped after disabling EVPN")
	}
}

func TestEVPNFDBMirrorRemoteVTEPCap19576(t *testing.T) {
	prov := &fakeEVPNProvider19576{}
	entries := make([]EVPNFDBEntry, 0, EVPNMaxRemoteVTEPs+5)
	for i := 0; i < EVPNMaxRemoteVTEPs+5; i++ {
		addr := netip.MustParseAddr(fmt.Sprintf("10.10.%d.%d", (i/250)+1, (i%250)+1))
		entries = append(entries, EVPNFDBEntry{
			VNI:        10100,
			MAC:        "00:00:00:00:00:00",
			RemoteVTEP: addr,
			IsIMET:     true,
		})
	}
	prov.set(entries)
	m := NewEVPNFDBMirror(prov, time.Hour, nil)
	defer m.Stop()

	ctx := context.Background()
	m.Apply(ctx, testEVPNConfig19576(true))
	if err := m.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	snap := m.Snapshot()
	if len(snap[0].LearnedRemoteVTEPs) != EVPNMaxRemoteVTEPs {
		t.Fatalf("LearnedRemoteVTEPs = %d, want cap %d", len(snap[0].LearnedRemoteVTEPs), EVPNMaxRemoteVTEPs)
	}
	if snap[0].RefusedVTEPs != 5 {
		t.Fatalf("RefusedVTEPs = %d, want 5", snap[0].RefusedVTEPs)
	}
}

func TestEVPNFDBMirrorRetriesFailedOnUpdateAndFRRProvider19576(t *testing.T) {
	prov := &fakeEVPNProvider19576{}
	prov.set([]EVPNFDBEntry{
		{VNI: 10100, MAC: "02:aa:bb:cc:dd:99", RemoteVTEP: netip.MustParseAddr("10.255.0.5"), IsIMET: false},
	})
	var attempts atomic.Int32
	m := NewEVPNFDBMirror(prov, time.Hour, func(st []EVPNDomainState) error {
		if attempts.Add(1) == 1 {
			return fmt.Errorf("helper not ready")
		}
		return nil
	})
	defer m.Stop()

	ctx := context.Background()
	m.Apply(ctx, testEVPNConfig19576(true))
	// Wait briefly for initial runLoop SyncOnce (which fails on attempt 1) to finish.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && attempts.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	// Because attempt 1 failed, state must NOT have been committed; the next SyncOnce MUST retry!
	if err := m.SyncOnce(ctx); err != nil {
		t.Fatalf("second SyncOnce retry failed: %v", err)
	}
	if attempts.Load() < 2 {
		t.Fatalf("expected onUpdate retry after initial failure, attempts=%d", attempts.Load())
	}
	snap := m.Snapshot()
	if len(snap) != 1 || len(snap[0].RemoteMACs) != 1 || snap[0].RemoteMACs[0].MAC != "02:aa:bb:cc:dd:99" {
		t.Fatalf("expected committed EVPN MAC after retry, got %+v", snap)
	}

	// Verify FRREVPNFDBProvider parses FRR `show bgp l2vpn evpn route json` Type-2 and Type-3 entries.
	frrJSON := `{
		"10.255.0.2:2": {
			"[2]:[0]:[48]:[02:11:22:33:44:55]": [
				[{"valid": true, "bestpath": true, "vni": 10100, "nexthops": [{"ip": "10.255.0.2"}]}]
			],
			"[3]:[0]:[32]:[10.255.0.3]": [
				[{"valid": true, "bestpath": true, "vnis": [10100], "nexthops": [{"ip": "10.255.0.3"}]}]
			],
			"[2]:[0]:[48]:[02:99:99:99:99:99]": [
				[{"valid": true, "local": true, "vni": 10100, "nexthops": [{"ip": "10.255.0.1"}]}]
			]
		}
	}`
	frrProv := FRREVPNFDBProvider{
		RunVtysh: func(ctx context.Context, args ...string) ([]byte, error) {
			return []byte(frrJSON), nil
		},
	}
	got, err := frrProv.ListEVPNFDB(ctx, []uint32{10100})
	if err != nil {
		t.Fatalf("FRREVPNFDBProvider: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 non-local EVPN entries (1 Type-2 + 1 Type-3), got %+v", got)
	}
	var sawType2, sawType3 bool
	for _, e := range got {
		if !e.IsIMET && e.MAC == "02:11:22:33:44:55" && e.RemoteVTEP == netip.MustParseAddr("10.255.0.2") {
			sawType2 = true
		}
		if e.IsIMET && e.RemoteVTEP == netip.MustParseAddr("10.255.0.3") {
			sawType3 = true
		}
	}
	if !sawType2 || !sawType3 {
		t.Fatalf("missing expected FRR Type-2/Type-3 entries: %+v", got)
	}

	// Verify EVPNMaxRemoteMACs cap and distinct RefusedVTEPs counting.
	dupRefused := make([]EVPNFDBEntry, 0, EVPNMaxRemoteVTEPs+4)
	for i := 0; i < EVPNMaxRemoteVTEPs; i++ {
		dupRefused = append(dupRefused, EVPNFDBEntry{
			VNI:        10100,
			RemoteVTEP: netip.MustParseAddr(fmt.Sprintf("10.20.%d.%d", (i/250)+1, (i%250)+1)),
			IsIMET:     true,
		})
	}
	// Two entries for the SAME overflow VTEP 10.99.0.1 -> RefusedVTEPs must count 1 distinct VTEP!
	dupRefused = append(dupRefused,
		EVPNFDBEntry{VNI: 10100, RemoteVTEP: netip.MustParseAddr("10.99.0.1"), IsIMET: true},
		EVPNFDBEntry{VNI: 10100, MAC: "02:aa:00:00:00:01", RemoteVTEP: netip.MustParseAddr("10.99.0.1"), IsIMET: false},
	)
	m.mu.RLock()
	merged := m.mergeLocked(dupRefused)
	m.mu.RUnlock()
	if merged[0].RefusedVTEPs != 1 {
		t.Fatalf("RefusedVTEPs = %d, want 1 distinct refused VTEP", merged[0].RefusedVTEPs)
	}
}
