package daemon

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ipsec"
)

func multiAddrGenerations19886(t *testing.T) (*configstore.Store, string, string) {
	t.Helper()
	base := []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster node 0",
		"set chassis cluster authentication-key test-cluster-psk-19886",
		"set chassis cluster ipsec-session-synchronization",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster redundancy-group 0 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 2 node 0 priority 100",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 unit 0 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/0 gigether-options redundant-parent reth1",
		"set interfaces reth2 redundant-ether-options redundancy-group 2",
		"set interfaces reth2 unit 0 family inet address 10.0.2.1/24",
		"set interfaces ge-0/0/1 gigether-options redundant-parent reth2",
		"set security ike gateway gw-rg1 address 198.51.100.1",
		"set security ike gateway gw-rg1 address 198.51.100.2",
		"set security ike gateway gw-rg1 external-interface reth1.0",
		"set security ipsec vpn blue ike gateway gw-rg1",
		"set security ipsec vpn blue pre-shared-key secret-blue-19886",
		"set security ipsec vpn blue bind-interface st0",
		"set security ipsec vpn blue establish-tunnels immediately",
		"set security ipsec vpn blue traffic-selector red local-ip 10.0.1.0/24",
		"set security ipsec vpn blue traffic-selector red remote-ip 10.9.1.0/24",
	}
	store := storeWith9511(t, base...)
	d0 := store.ActiveDigest()

	// Generation B adds a second VPN on RG2 with colliding child name blue-red
	// so attribution to A vs B changes ownsIPsecConn for an RG1-only owner.
	// Uses SyncApply (tolerant peer-sync path, matching syncApplyC1Plus9641).
	linesB := append(append([]string{}, base...),
		"set security ike gateway gw-rg2 address 198.51.100.20",
		"set security ike gateway gw-rg2 external-interface reth2.0",
		"set security ipsec vpn blue-red ike gateway gw-rg2",
		"set security ipsec vpn blue-red pre-shared-key secret-bluered-19886",
		"set security ipsec vpn blue-red bind-interface st1",
	)
	tr := &config.ConfigTree{}
	for _, cmd := range linesB {
		p, err := config.ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tr.SetPath(p); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	if _, err := store.SyncApply(tr.Format(), nil); err != nil {
		t.Fatalf("SyncApply B: %v", err)
	}
	d1 := store.ActiveDigest()
	return store, d0, d1
}

const listBlueMulti19886 = "list-conn event {gw-rg1 {local_addrs=[10.0.1.1] remote_addrs=[198.51.100.1 198.51.100.2] " +
	"version=IKEv1/2 local-1 {class=pre-shared key groups=[] certs=[]} " +
	"remote-1 {class=pre-shared key groups=[] certs=[]} " +
	"children {blue-red {mode=TUNNEL local-ts=[10.0.1.0/24] remote-ts=[10.9.1.0/24]}}}}\n"

const establishedSA19886 = "gw-rg1: #1, ESTABLISHED, IKEv2, 11111111_i 22222222_r*\n" +
	"  local  '10.0.1.1' @ 10.0.1.1[500]\n" +
	"  remote '198.51.100.1' @ 198.51.100.1[500]\n" +
	"  blue-red: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128\n"

// TestHealthyPeerFailoverTickPreservesApplySeqAndAttribution19886 pins #19886:
// a healthy no-decision peer-failover tick leaves ipsecApplySeq/ipsecApplyActive
// untouched so an overlapping ipsecAttributionConfig() pass still resolves
// validated generation A (and RG1 ownership) instead of falling back to promoted B.
func TestHealthyPeerFailoverTickPreservesApplySeqAndAttribution19886(t *testing.T) {
	store, d0, _ := multiAddrGenerations19886(t)
	cfgA, ok := store.RetainedGeneration(d0)
	if !ok || cfgA == nil {
		t.Fatalf("RetainedGeneration(d0) missing")
	}

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfgA.Chassis.Cluster)
	cm.SetGroupStateForTesting(0, cluster.StateSecondary)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	cm.SetGroupStateForTesting(2, cluster.StateSecondary)

	dir := t.TempDir()
	mgr := ipsec.NewWithConfigDir(dir)

	// Barrier synchronizes: attribution starts (--list-pools), healthy tick runs
	// (--list-sas) to completion while attribution is mid-flight, then attribution
	// completes (--list-conns).
	poolsDone := make(chan struct{})
	tickDone := make(chan struct{})
	var listPoolsOnce sync.Once

	mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
		if len(args) == 0 {
			return nil, nil
		}
		switch args[0] {
		case "--list-pools":
			listPoolsOnce.Do(func() { close(poolsDone) })
			<-tickDone
			return []byte("get-pools reply {xpf-gen-" + d0 + " {base=192.0.2.1 size=1 online=0 offline=0}}\n"), nil
		case "--list-conns":
			return []byte(listBlueMulti19886 + "list-conns reply {}\n"), nil
		case "--list-sas":
			return []byte(establishedSA19886), nil
		}
		return nil, nil
	})

	d := &Daemon{
		cluster:             cm,
		store:               store, // ActiveConfig is B; charon runs validated A
		ipsec:               mgr,
		ipsecLastAppliedCfg: cfgA,
	}
	// Loaded record is absent (simulating failed-reload window / post-restart).
	d.ipsecLoadedCfg.Store(nil)

	seqBefore := d.ipsecApplySeq.Load()
	gotCfgCh := make(chan *config.Config, 1)
	go func() {
		gotCfgCh <- d.ipsecAttributionConfig()
	}()

	<-poolsDone
	d.tryIPsecPeerFailoverTick(context.Background())
	close(tickDone)

	got := <-gotCfgCh
	if got == nil || got == store.ActiveConfig() || got.Security.IPsec.VPNs["blue-red"] != nil {
		t.Fatalf("overlapping healthy tick invalidated attribution: got=%p (promoted B=%p, has blue-red=%v), want validated A",
			got, store.ActiveConfig(), got != nil && got.Security.IPsec.VPNs["blue-red"] != nil)
	}
	if seqAfter := d.ipsecApplySeq.Load(); seqAfter != seqBefore {
		t.Fatalf("healthy no-decision tick bumped ipsecApplySeq: %d -> %d", seqBefore, seqAfter)
	}
	if active := d.ipsecApplyActive.Load(); active != 0 {
		t.Fatalf("ipsecApplyActive = %d after healthy tick, want 0", active)
	}

	// Confirm RG attribution still uses validated A (RG1-only owner owns
	// blue-red under A, whereas under B it collides with RG2 and returns false).
	idx := d.cachedIPsecSANameIndex(got)
	if !d.ownsIPsecConn(got, idx, "blue-red") {
		t.Fatal("RG1-only owner must own blue-red under validated generation A")
	}
}

// TestRotatingPeerFailoverTickAdvancesApplySeqAndInvalidatesOverlap19886 is the
// positive control for #19886: when a peer-failover tick DOES rotate peers,
// it advances ipsecApplySeq and invalidates an overlapping marker read.
func TestRotatingPeerFailoverTickAdvancesApplySeqAndInvalidatesOverlap19886(t *testing.T) {
	store, d0, _ := multiAddrGenerations19886(t)
	cfgA, ok := store.RetainedGeneration(d0)
	if !ok || cfgA == nil {
		t.Fatalf("RetainedGeneration(d0) missing")
	}

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfgA.Chassis.Cluster)
	cm.SetGroupStateForTesting(0, cluster.StateSecondary)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	cm.SetGroupStateForTesting(2, cluster.StateSecondary)

	dir := t.TempDir()
	mgr := ipsec.NewWithConfigDir(dir)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	mgr.ConfigurePeerFailover(ipsec.PeerFailoverConfig{
		Timeout:    10 * time.Second,
		MaxBackoff: 60 * time.Second,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})

	poolsDone := make(chan struct{})
	tickDone := make(chan struct{})
	var listPoolsOnce sync.Once

	mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
		if len(args) == 0 {
			return nil, nil
		}
		switch args[0] {
		case "--list-pools":
			listPoolsOnce.Do(func() { close(poolsDone) })
			<-tickDone
			return []byte("get-pools reply {xpf-gen-" + d0 + " {base=192.0.2.1 size=1 online=0 offline=0}}\n"), nil
		case "--list-conns":
			return []byte(listBlueMulti19886 + "list-conns reply {}\n"), nil
		case "--list-sas":
			// No SA at all for establish-tunnels immediately -> unhealthy.
			return []byte(""), nil
		case "--load-all":
			return nil, nil
		}
		return nil, nil
	})

	d := &Daemon{
		cluster:             cm,
		store:               store,
		ipsec:               mgr,
		ipsecLastAppliedCfg: cfgA,
	}
	d.ipsecLoadedCfg.Store(nil)

	// First tick starts the unhealthy dwell timer (no rotation yet -> seq unchanged).
	seq0 := d.ipsecApplySeq.Load()
	d.tryIPsecPeerFailoverTick(context.Background())
	if d.ipsecApplySeq.Load() != seq0 {
		t.Fatalf("dwell-start tick without rotation must not bump ipsecApplySeq: %d -> %d", seq0, d.ipsecApplySeq.Load())
	}

	// Advance clock past dwell timeout so the next tick rotates to 198.51.100.2.
	clockMu.Lock()
	now = now.Add(15 * time.Second)
	clockMu.Unlock()

	stableCh := make(chan *config.Config, 1)
	go func() {
		stableCh <- d.ipsecStableMarkedGeneration()
	}()

	<-poolsDone
	d.tryIPsecPeerFailoverTick(context.Background())
	close(tickDone)

	if got := <-stableCh; got != nil {
		t.Fatalf("overlapping rotating peer-failover tick must invalidate ipsecStableMarkedGeneration, got %v", got)
	}
	if d.ipsecApplySeq.Load() <= seq0 {
		t.Fatalf("rotating peer-failover tick must advance ipsecApplySeq: before=%d after=%d", seq0, d.ipsecApplySeq.Load())
	}
	if _, err := os.Stat(filepath.Join(dir, ipsec.BPFRXConfFile)); err != nil {
		t.Fatalf("expected rotated xpf.conf on disk: %v", err)
	}
}
