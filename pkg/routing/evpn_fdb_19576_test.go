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
	err     error
	calls   atomic.Int64
}

func (f *fakeEVPNProvider19576) set(entries []EVPNFDBEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = append([]EVPNFDBEntry(nil), entries...)
}

func (f *fakeEVPNProvider19576) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeEVPNProvider19576) ListEVPNFDB(ctx context.Context, _ []uint32) ([]EVPNFDBEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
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

func TestEVPNType2BestpathWinsOverValidBackup19660(t *testing.T) {
	cases := []struct {
		name      string
		firstIP   string
		firstBest bool
		secondIP  string
		secBest   bool
		wantVTEP  string
	}{
		{
			name:      "bestpath lower IP listed first",
			firstIP:   "10.255.0.2",
			firstBest: true,
			secondIP:  "10.255.0.9",
			secBest:   false,
			wantVTEP:  "10.255.0.2",
		},
		{
			name:      "bestpath lower IP listed second",
			firstIP:   "10.255.0.9",
			firstBest: false,
			secondIP:  "10.255.0.2",
			secBest:   true,
			wantVTEP:  "10.255.0.2",
		},
		{
			name:      "bestpath higher IP listed first",
			firstIP:   "10.255.0.9",
			firstBest: true,
			secondIP:  "10.255.0.2",
			secBest:   false,
			wantVTEP:  "10.255.0.9",
		},
		{
			name:      "bestpath higher IP listed second",
			firstIP:   "10.255.0.2",
			firstBest: false,
			secondIP:  "10.255.0.9",
			secBest:   true,
			wantVTEP:  "10.255.0.9",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frrJSON := fmt.Sprintf(`{
				"10.255.0.2:2": {
					"[2]:[0]:[48]:[02:11:22:33:44:55]": [
						[
							{"valid": true, "bestpath": %t, "vni": 10100, "nexthops": [{"ip": %q}]},
							{"valid": true, "bestpath": %t, "vni": 10100, "nexthops": [{"ip": %q}]}
						]
					]
				}
			}`, tc.firstBest, tc.firstIP, tc.secBest, tc.secondIP)

			frrProv := FRREVPNFDBProvider{
				RunVtysh: func(ctx context.Context, args ...string) ([]byte, error) {
					return []byte(frrJSON), nil
				},
			}
			m := NewEVPNFDBMirror(frrProv, time.Hour, nil)
			m.mu.Lock()
			m.desired, m.localAddrs, _ = extractDesiredEVPNDomains19576(testEVPNConfig19576(true))
			m.mu.Unlock()

			if err := m.SyncOnce(context.Background()); err != nil {
				t.Fatalf("SyncOnce: %v", err)
			}
			snap := m.Snapshot()
			if len(snap) != 1 || len(snap[0].RemoteMACs) != 1 {
				t.Fatalf("expected 1 remote MAC, got %+v", snap)
			}
			if snap[0].RemoteMACs[0].RemoteVTEP != tc.wantVTEP {
				t.Fatalf("selected RemoteVTEP = %q, want bestpath %q", snap[0].RemoteMACs[0].RemoteVTEP, tc.wantVTEP)
			}
		})
	}

	// Also verify mergeLocked directly preserves Bestpath=true over a higher-IP non-best entry
	// (e.g. FRR bestpath vs netlink/non-best duplicate).
	m := NewEVPNFDBMirror(&fakeEVPNProvider19576{}, time.Hour, nil)
	m.mu.Lock()
	m.desired, m.localAddrs, _ = extractDesiredEVPNDomains19576(testEVPNConfig19576(true))
	merged := m.mergeLocked([]EVPNFDBEntry{
		{VNI: 10100, MAC: "02:aa:bb:cc:dd:01", RemoteVTEP: netip.MustParseAddr("10.255.0.2"), Bestpath: true},
		{VNI: 10100, MAC: "02:aa:bb:cc:dd:01", RemoteVTEP: netip.MustParseAddr("10.255.0.9"), Bestpath: false},
	})
	m.mu.Unlock()
	if len(merged) != 1 || len(merged[0].RemoteMACs) != 1 || merged[0].RemoteMACs[0].RemoteVTEP != "10.255.0.2" {
		t.Fatalf("mergeLocked must retain Bestpath=true VTEP 10.255.0.2, got %+v", merged)
	}

	// #19660: (a) local bestpath suppresses stale valid non-best remote backup during MAC mobility;
	// (b) mismatched-family IPv6 bestpath does not discard a valid IPv4 path for an IPv4 underlay;
	// (c) FRR structured `{"overall": true}` bestpath JSON object is decoded identically to bool.
	frrEdgeJSON := `{
		"10.255.0.2:2": {
			"[2]:[0]:[48]:[02:11:11:11:11:11]": [
				[
					{"valid": true, "bestpath": true, "local": true, "vni": 10100, "nexthops": [{"ip": "10.255.0.1"}]},
					{"valid": true, "bestpath": false, "vni": 10100, "nexthops": [{"ip": "10.255.0.9"}]}
				]
			],
			"[2]:[0]:[48]:[02:22:22:22:22:22]": [
				[
					{"valid": true, "bestpath": true, "vni": 10100, "nexthops": [{"ip": "2001:db8::9"}]},
					{"valid": true, "bestpath": false, "vni": 10100, "nexthops": [{"ip": "10.255.0.4"}]}
				]
			],
			"[2]:[0]:[48]:[02:33:33:33:33:33]": [
				[
					{"valid": true, "bestpath": {"overall": true}, "vni": 10100, "nexthops": [{"ip": "10.255.0.2"}]},
					{"valid": true, "bestpath": {"overall": false}, "vni": 10100, "nexthops": [{"ip": "10.255.0.9"}]}
				]
			]
		}
	}`
	edgeProv := FRREVPNFDBProvider{
		RunVtysh: func(ctx context.Context, args ...string) ([]byte, error) {
			return []byte(frrEdgeJSON), nil
		},
	}
	mEdge := NewEVPNFDBMirror(edgeProv, time.Hour, nil)
	mEdge.mu.Lock()
	mEdge.desired, mEdge.localAddrs, _ = extractDesiredEVPNDomains19576(testEVPNConfig19576(true))
	mEdge.mu.Unlock()
	if err := mEdge.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce edge cases: %v", err)
	}
	edgeSnap := mEdge.Snapshot()
	if len(edgeSnap) != 1 {
		t.Fatalf("expected 1 domain, got %+v", edgeSnap)
	}
	macToVTEP := make(map[string]string, len(edgeSnap[0].RemoteMACs))
	for _, rm := range edgeSnap[0].RemoteMACs {
		macToVTEP[rm.MAC] = rm.RemoteVTEP
	}
	if v, exists := macToVTEP["02:11:11:11:11:11"]; exists {
		t.Fatalf("local-bestpath MAC must not be hijacked by non-best remote backup %q", v)
	}
	if macToVTEP["02:22:22:22:22:22"] != "10.255.0.4" {
		t.Fatalf("IPv4 valid path must survive mismatched-family IPv6 bestpath, got %q", macToVTEP["02:22:22:22:22:22"])
	}
	if macToVTEP["02:33:33:33:33:33"] != "10.255.0.2" {
		t.Fatalf("object bestpath {overall:true} must win over {overall:false}, got %q", macToVTEP["02:33:33:33:33:33"])
	}
}

func TestEVPNTransientFRRFailureRetainsStateUntilAuthoritativeEmpty19661(t *testing.T) {
	frrProv := &fakeEVPNProvider19576{}
	emptyNetlink := &fakeEVPNProvider19576{} // simulates pure userspace with no kernel VXLAN netdevs

	frrProv.set([]EVPNFDBEntry{
		{VNI: 10100, RemoteVTEP: netip.MustParseAddr("10.255.0.2"), IsIMET: true, Bestpath: true},
		{VNI: 10100, MAC: "02:aa:bb:cc:dd:01", RemoteVTEP: netip.MustParseAddr("10.255.0.2"), IsIMET: false, Bestpath: true},
	})

	comp := &CompositeEVPNFDBProvider{
		Providers: []EVPNFDBProvider{frrProv, emptyNetlink},
	}
	var pushCount atomic.Int32
	m := NewEVPNFDBMirror(comp, time.Hour, func(st []EVPNDomainState) error {
		pushCount.Add(1)
		return nil
	})
	m.mu.Lock()
	m.desired, m.localAddrs, _ = extractDesiredEVPNDomains19576(testEVPNConfig19576(true))
	m.mu.Unlock()

	ctx := context.Background()
	// 1. Initial healthy sync populates FRR-originated VTEP + Type-2 MAC.
	if err := m.SyncOnce(ctx); err != nil {
		t.Fatalf("initial SyncOnce: %v", err)
	}
	if m.Stale() {
		t.Fatal("mirror must not be stale after all providers succeed")
	}
	snap := m.Snapshot()
	if len(snap) != 1 || len(snap[0].RemoteMACs) != 1 || len(snap[0].LearnedRemoteVTEPs) != 1 {
		t.Fatalf("expected 1 learned VTEP and 1 remote MAC, got %+v", snap)
	}
	if pushCount.Load() != 1 {
		t.Fatalf("pushCount = %d, want 1", pushCount.Load())
	}

	// 2. Transient FRR read failure + empty netlink must retain FRR-originated rows and report Stale().
	frrProv.setErr(fmt.Errorf("vtysh timeout"))
	if err := m.SyncOnce(ctx); err != nil {
		t.Fatalf("partial-failure SyncOnce should succeed with retained state: %v", err)
	}
	if !m.Stale() || len(m.StaleErrors()) != 1 {
		t.Fatalf("expected Stale()=true with 1 error, got stale=%v errs=%v", m.Stale(), m.StaleErrors())
	}
	snap = m.Snapshot()
	if len(snap) != 1 || len(snap[0].RemoteMACs) != 1 || snap[0].RemoteMACs[0].MAC != "02:aa:bb:cc:dd:01" || len(snap[0].LearnedRemoteVTEPs) != 1 {
		t.Fatalf("transient FRR failure must retain healthy EVPN-only routes, got %+v", snap)
	}
	if pushCount.Load() != 1 {
		t.Fatalf("retained state must not trigger spurious withdrawal push, pushCount=%d", pushCount.Load())
	}

	// 3. Authoritative empty FRR response clears staleness and withdraws FRR-originated rows.
	frrProv.setErr(nil)
	frrProv.set(nil)
	if err := m.SyncOnce(ctx); err != nil {
		t.Fatalf("recovery empty SyncOnce: %v", err)
	}
	if m.Stale() || len(m.StaleErrors()) != 0 {
		t.Fatalf("expected Stale()=false after authoritative empty FRR response, got stale=%v errs=%v", m.Stale(), m.StaleErrors())
	}
	snap = m.Snapshot()
	if len(snap) != 1 || len(snap[0].RemoteMACs) != 0 || len(snap[0].LearnedRemoteVTEPs) != 0 {
		t.Fatalf("authoritative empty FRR response must withdraw FRR-originated rows, got %+v", snap)
	}
	if pushCount.Load() != 2 {
		t.Fatalf("authoritative withdrawal must trigger push, pushCount=%d", pushCount.Load())
	}

	// 4. VNI change in Apply prunes old VNI from CompositeEVPNFDBProvider.lastGood so
	//    a subsequent FRR failure on the new VNI cannot resurrect old VNI rows even if
	//    the BD switches back to the old VNI.
	frrProv.set([]EVPNFDBEntry{
		{VNI: 10100, RemoteVTEP: netip.MustParseAddr("10.255.0.2"), IsIMET: true, Bestpath: true},
		{VNI: 10100, MAC: "02:aa:bb:cc:dd:01", RemoteVTEP: netip.MustParseAddr("10.255.0.2"), IsIMET: false, Bestpath: true},
	})
	if err := m.SyncOnce(ctx); err != nil {
		t.Fatalf("repopulate VNI 10100: %v", err)
	}
	cfgVNI2 := testEVPNConfig19576(true)
	cfgVNI2.BridgeDomains[0].VXLAN.VNI = 10200
	comp.PruneVNIs(map[uint32]bool{10200: true})
	frrProv.setErr(fmt.Errorf("frr unavailable"))
	gotAfterPrune, err := comp.ListEVPNFDB(ctx, []uint32{10100})
	if err != nil {
		t.Fatalf("ListEVPNFDB after prune: %v", err)
	}
	if len(gotAfterPrune) != 0 {
		t.Fatalf("PruneVNIs must purge old VNI 10100 rows from lastGood, got %+v", gotAfterPrune)
	}

	// 5. Cancelled context must not mutate lastGood or staleErrs.
	frrProv.setErr(nil)
	frrProv.set([]EVPNFDBEntry{
		{VNI: 10100, RemoteVTEP: netip.MustParseAddr("10.255.0.2"), IsIMET: true, Bestpath: true},
	})
	if _, err := comp.ListEVPNFDB(ctx, []uint32{10100}); err != nil {
		t.Fatalf("seed healthy before cancel: %v", err)
	}
	if comp.Stale() {
		t.Fatal("expected clean non-stale composite before cancel")
	}
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	if _, err := comp.ListEVPNFDB(cctx, []uint32{10100}); err == nil {
		t.Fatal("expected canceled context error from ListEVPNFDB")
	}
	if comp.Stale() {
		t.Fatal("canceled context must not mark composite provider stale")
	}

	// 6. onUpdate callback failure sets Stale() == true on mirror until a later push succeeds.
	var failUpdate atomic.Bool
	failUpdate.Store(true)
	mCB := NewEVPNFDBMirror(frrProv, time.Hour, func(st []EVPNDomainState) error {
		if failUpdate.Load() {
			return fmt.Errorf("dataplane ipc busy")
		}
		return nil
	})
	mCB.mu.Lock()
	mCB.desired, mCB.localAddrs, _ = extractDesiredEVPNDomains19576(testEVPNConfig19576(true))
	mCB.mu.Unlock()
	if err := mCB.SyncOnce(ctx); err == nil {
		t.Fatal("expected onUpdate error from SyncOnce")
	}
	if !mCB.Stale() || len(mCB.StaleErrors()) != 1 {
		t.Fatalf("onUpdate failure must report Stale()=true, got stale=%v errs=%v", mCB.Stale(), mCB.StaleErrors())
	}
	failUpdate.Store(false)
	if err := mCB.SyncOnce(ctx); err != nil {
		t.Fatalf("recovery SyncOnce: %v", err)
	}
	if mCB.Stale() {
		t.Fatal("mirror must clear Stale() after successful push")
	}

	// 7. Stop() clears provider cache and Apply(!hasEVPN) cleanly stops background loop before teardown.
	comp2 := &CompositeEVPNFDBProvider{Providers: []EVPNFDBProvider{frrProv, emptyNetlink}}
	mLife := NewEVPNFDBMirror(comp2, 5*time.Millisecond, func(st []EVPNDomainState) error { return nil })
	mLife.Apply(ctx, testEVPNConfig19576(true))
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && len(mLife.Snapshot()) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	mLife.Apply(ctx, testEVPNConfig19576(false))
	if mLife.Running() {
		t.Fatal("Apply(!hasEVPN) must stop background loop")
	}
	snapTear := mLife.Snapshot()
	if len(snapTear) != 1 || len(snapTear[0].LearnedRemoteVTEPs) != 0 || len(snapTear[0].RemoteMACs) != 0 {
		t.Fatalf("Apply(!hasEVPN) teardown must clear dynamic EVPN state, got %+v", snapTear)
	}
	mLife.Apply(ctx, testEVPNConfig19576(true))
	mLife.Stop()
	frrProv.setErr(fmt.Errorf("frr down after stop"))
	afterStop, err := comp2.ListEVPNFDB(ctx, []uint32{10100})
	if err != nil {
		t.Fatalf("ListEVPNFDB after Stop: %v", err)
	}
	if len(afterStop) != 0 {
		t.Fatalf("Stop() must reset composite provider cache, got %+v", afterStop)
	}
}
