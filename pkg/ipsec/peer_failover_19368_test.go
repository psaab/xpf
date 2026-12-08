package ipsec

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func multiAddrTestConfig(addrs string, establish string) *config.IPsecConfig {
	return &config.IPsecConfig{
		IKEProposals: map[string]*config.IKEProposal{
			"p1": {
				Name:          "p1",
				AuthMethod:    "pre-shared-keys",
				EncryptionAlg: "aes-256-cbc",
				AuthAlg:       "sha-256",
				DHGroup:       14,
			},
		},
		IKEPolicies: map[string]*config.IKEPolicy{
			"pol1": {
				Name:      "pol1",
				Proposals: []string{"p1"},
				PSK:       config.NewSecret("shared-secret-19368"),
			},
		},
		Proposals: map[string]*config.IPsecProposal{
			"esp1": {
				Name:          "esp1",
				Protocol:      "esp",
				EncryptionAlg: "aes-256-cbc",
				AuthAlg:       "hmac-sha-256-128",
			},
		},
		Policies: map[string]*config.IPsecPolicyDef{
			"epol1": {
				Name:      "epol1",
				Proposals: []string{"esp1"},
			},
		},
		Gateways: map[string]*config.IPsecGateway{
			"gw1": {
				Name:         "gw1",
				Address:      addrs,
				Addresses:    config.SplitIPsecEndpointList(addrs),
				LocalAddress: "198.51.100.10",
				IKEPolicy:    "pol1",
				DPDEnable:    true,
				DPDInterval:  10,
				DPDThreshold: 3,
			},
		},
		VPNs: map[string]*config.IPsecVPN{
			"vpn1": {
				Name:             "vpn1",
				Gateway:          "gw1",
				GatewayRef:       "gw1",
				BindInterface:    "st0.0",
				IPsecPolicy:      "epol1",
				EstablishTunnels: establish,
			},
		},
	}
}

func sampleConnectingSA(conn, remote string) string {
	return conn + `: #1, CONNECTING, IKEv2, 8f7c1234567890ab_i* 0000000000000000_r
  local  '198.51.100.10' @ 198.51.100.10[500]
  remote '%any' @ ` + remote + `[500]
`
}

func sampleEstablishedSA(conn, child, remote string) string {
	return conn + `: #2, ESTABLISHED, IKEv2, 8f7c1234567890ab_i* 4d3c1234567890cd_r
  local  '198.51.100.10' @ 198.51.100.10[500]
  remote '` + remote + `' @ ` + remote + `[500]
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048
  established 5s ago, rekeying in 28000s
  ` + child + `: #2, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
    installed 5s ago, rekeying in 3300s, expires in 3600s
    in  c1234567,  0 bytes, 0 packets
    out c7654321,  0 bytes, 0 packets
    local  0.0.0.0/0
    remote 0.0.0.0/0
`
}

func TestMultiAddrPeerFailoverImmediately19368(t *testing.T) {
	dir := t.TempDir()
	m := NewWithConfigDir(dir)

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout:    15 * time.Second,
		MaxBackoff: 120 * time.Second,
		Now:        func() time.Time { return now },
	})

	var mu sync.Mutex
	var calls [][]string
	saOut := sampleConnectingSA("gw1", "198.51.100.1")
	m.swanctl = func(args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, slices.Clone(args))
		if len(args) > 0 && args[0] == "--list-sas" {
			return []byte(saOut), nil
		}
		if len(args) > 0 && args[0] == "--load-all" {
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	}

	cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "immediately")
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}

	readConf := func() string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, BPFRXConfFile))
		if err != nil {
			t.Fatalf("read xpf.conf: %v", err)
		}
		return string(b)
	}

	// Initial render keeps authored order A,B.
	initial := parseSwanctlDoc(t, readConf())
	initial.at(t, "connections", "gw1").requireSetting(t, "remote_addrs", "198.51.100.1,198.51.100.2")
	initial.at(t, "connections", "gw1", "remote").hasNoSetting(t, "id")

	// Tick 1 at t0: starts dwell timer, does not rotate yet.
	decisions, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	if len(decisions) != 0 {
		t.Fatalf("tick 1 rotated early: %+v", decisions)
	}

	// Tick 2 at t0+14s: still inside dwell window.
	now = now.Add(14 * time.Second)
	decisions, err = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	if len(decisions) != 0 {
		t.Fatalf("tick 2 rotated before timeout: %+v", decisions)
	}

	// Tick 3 at t0+15s: primary .1 still CONNECTING -> fail over to .2.
	mu.Lock()
	calls = nil
	mu.Unlock()
	now = now.Add(1 * time.Second)
	decisions, err = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("tick 3 failover: %v", err)
	}
	if len(decisions) != 1 || decisions[0].ConnName != "gw1" ||
		decisions[0].FromPeer != "198.51.100.1" || decisions[0].ToPeer != "198.51.100.2" {
		t.Fatalf("tick 3 decisions = %+v, want gw1 .1 -> .2", decisions)
	}

	rotatedConf := readConf()
	doc := parseSwanctlDoc(t, rotatedConf)
	doc.at(t, "connections", "gw1").requireSetting(t, "remote_addrs", "198.51.100.2,198.51.100.1")
	doc.at(t, "connections", "gw1", "remote").hasNoSetting(t, "id")
	blk := parseSecretBlocks(t, rotatedConf)["ike-gw1"]
	for _, want := range []string{"198.51.100.1", "198.51.100.2"} {
		if !containsStr(blk.ids, want) {
			t.Errorf("rotated secret ike-gw1 ids %v missing %q", blk.ids, want)
		}
	}

	// ExpectedLoadedConns multiset equality still holds for rotated remote_addrs.
	expected, err := expectedLoadedConns(cfg, nil)
	if err != nil {
		t.Fatalf("expectedLoadedConns: %v", err)
	}
	loaded, ok := loadedConnsFromConfigText17882(rotatedConf)
	if !ok {
		t.Fatalf("loadedConnsFromConfigText17882 failed on rotated config")
	}
	if !loaded.Equal(expected) {
		t.Fatalf("ExpectedLoadedConns mismatch after rotation: loaded=%+v expected=%+v", loaded["gw1"], expected["gw1"])
	}

	// Verify load-all, force-terminate of old CONNECTING SA, and initiate of vpn1.
	mu.Lock()
	gotCalls := append([][]string(nil), calls...)
	mu.Unlock()
	var sawLoad, sawTerminate, sawInitiate bool
	for _, c := range gotCalls {
		joined := strings.Join(c, " ")
		if joined == "--load-all" {
			sawLoad = true
		}
		if joined == "--terminate --ike gw1 --force" {
			sawTerminate = true
		}
		if joined == "--initiate --child vpn1 --timeout 5" {
			sawInitiate = true
		}
	}
	if !sawLoad || !sawTerminate || !sawInitiate {
		t.Fatalf("expected load+terminate+initiate on failover, got calls=%v", gotCalls)
	}

	// Peer .2 establishes: subsequent ticks MUST NOT rotate or disrupt healthy SA.
	mu.Lock()
	saOut = sampleEstablishedSA("gw1", "vpn1", "198.51.100.2")
	calls = nil
	mu.Unlock()
	for range 5 {
		now = now.Add(30 * time.Second)
		decisions, err = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
		if err != nil {
			t.Fatalf("healthy tick: %v", err)
		}
		if len(decisions) != 0 {
			t.Fatalf("healthy backup SA must not rotate: %+v", decisions)
		}
	}

	// Unrelated config apply (adding a sibling single-address VPN) must preserve
	// the failed-over order B,A so gw1's fingerprint stays identical and does NOT flap.
	cfg.Gateways["gw2"] = &config.IPsecGateway{
		Name:         "gw2",
		Address:      "203.0.113.50",
		Addresses:    []string{"203.0.113.50"},
		LocalAddress: "198.51.100.10",
		IKEPolicy:    "pol1",
	}
	cfg.VPNs["vpn2"] = &config.IPsecVPN{
		Name:             "vpn2",
		Gateway:          "gw2",
		GatewayRef:       "gw2",
		BindInterface:    "st0.1",
		IPsecPolicy:      "epol1",
		EstablishTunnels: "immediately",
	}
	mu.Lock()
	calls = nil
	mu.Unlock()
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("unrelated Apply: %v", err)
	}
	parseSwanctlDoc(t, readConf()).at(t, "connections", "gw1").requireSetting(t, "remote_addrs", "198.51.100.2,198.51.100.1")
	mu.Lock()
	gotCalls = append([][]string(nil), calls...)
	mu.Unlock()
	for _, c := range gotCalls {
		if strings.HasPrefix(strings.Join(c, " "), "--terminate --ike gw1") {
			t.Fatalf("unrelated commit must not terminate healthy failed-over gw1: calls=%v", gotCalls)
		}
	}

	// Backup .2 later dies (DPD restarts CONNECTING to .2): after dwell, fail back to .1
	// without terminating sibling gw2.
	mu.Lock()
	saOut = sampleConnectingSA("gw1", "198.51.100.2") + sampleEstablishedSA("gw2", "vpn2", "203.0.113.50")
	calls = nil
	mu.Unlock()
	now = now.Add(5 * time.Second)
	if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
		t.Fatalf("first dead-backup tick: decisions=%+v err=%v", d, err)
	}
	now = now.Add(15 * time.Second)
	decisions, err = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("failback tick: %v", err)
	}
	if len(decisions) != 1 || decisions[0].FromPeer != "198.51.100.2" || decisions[0].ToPeer != "198.51.100.1" {
		t.Fatalf("failback decisions = %+v, want .2 -> .1", decisions)
	}
	parseSwanctlDoc(t, readConf()).at(t, "connections", "gw1").requireSetting(t, "remote_addrs", "198.51.100.1,198.51.100.2")
	mu.Lock()
	gotCalls = append([][]string(nil), calls...)
	mu.Unlock()
	for _, c := range gotCalls {
		if strings.Contains(strings.Join(c, " "), "gw2") {
			t.Fatalf("gw1 failover must not disturb sibling gw2: calls=%v", gotCalls)
		}
	}
}

func TestMultiAddrPeerFailoverOnTrafficIdleVsFailed19368(t *testing.T) {
	dir := t.TempDir()
	m := NewWithConfigDir(dir)

	now := time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout:    15 * time.Second,
		MaxBackoff: 120 * time.Second,
		Now:        func() time.Time { return now },
	})

	var mu sync.Mutex
	var calls [][]string
	saOut := ""
	m.swanctl = func(args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, slices.Clone(args))
		if len(args) > 0 && args[0] == "--list-sas" {
			return []byte(saOut), nil
		}
		if len(args) > 0 && args[0] == "--load-all" {
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	}

	cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "on-traffic")
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Idle on-traffic tunnel (no SA) must NEVER rotate across 10 minutes.
	mu.Lock()
	calls = nil
	mu.Unlock()
	for range 20 {
		now = now.Add(30 * time.Second)
		decisions, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
		if err != nil {
			t.Fatalf("idle tick: %v", err)
		}
		if len(decisions) != 0 {
			t.Fatalf("idle on-traffic gateway must not rotate: %+v", decisions)
		}
	}
	mu.Lock()
	for _, c := range calls {
		if len(c) > 0 && c[0] == "--load-all" {
			t.Fatalf("idle on-traffic gateway triggered reload: %v", calls)
		}
	}
	mu.Unlock()

	// Traffic triggers trap -> CONNECTING to .1, then fast failure (SA disappears
	// before establishing, e.g. keyingtries=1 exhausted or peer rejected).
	mu.Lock()
	saOut = sampleConnectingSA("gw1", "198.51.100.1")
	calls = nil
	mu.Unlock()
	now = now.Add(5 * time.Second)
	if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
		t.Fatalf("connecting observation tick: decisions=%+v err=%v", d, err)
	}

	// SA disappears without establishing -> immediate failover to .2 + initiate child.
	mu.Lock()
	saOut = ""
	calls = nil
	mu.Unlock()
	now = now.Add(5 * time.Second)
	decisions, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("fast-failure failover tick: %v", err)
	}
	if len(decisions) != 1 || decisions[0].ToPeer != "198.51.100.2" {
		t.Fatalf("fast-failure decisions = %+v, want rotate to .2", decisions)
	}
	b, err := os.ReadFile(filepath.Join(dir, BPFRXConfFile))
	if err != nil {
		t.Fatalf("read xpf.conf: %v", err)
	}
	parseSwanctlDoc(t, string(b)).at(t, "connections", "gw1").requireSetting(t, "remote_addrs", "198.51.100.2,198.51.100.1")
	mu.Lock()
	gotCalls := append([][]string(nil), calls...)
	mu.Unlock()
	sawInit := false
	for _, c := range gotCalls {
		if strings.Join(c, " ") == "--initiate --child vpn1 --timeout 5" {
			sawInit = true
		}
	}
	if !sawInit {
		t.Fatalf("on-traffic failover after live dial failure must initiate child vpn1, got calls=%v", gotCalls)
	}
}

func TestMultiAddrPeerFailoverBackoffAndClockStep19368(t *testing.T) {
	dir := t.TempDir()
	m := NewWithConfigDir(dir)

	now := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout:    10 * time.Second,
		MaxBackoff: 40 * time.Second,
		Now:        func() time.Time { return now },
	})

	saOut := sampleConnectingSA("gw1", "198.51.100.1")
	m.swanctl = func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--list-sas" {
			return []byte(saOut), nil
		}
		if len(args) > 0 && args[0] == "--load-all" {
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	}

	cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2,198.51.100.3", "immediately")
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// First sweep across 3 unreachable peers uses base timeout (10s each).
	if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
		t.Fatalf("seed tick: d=%+v err=%v", d, err)
	}
	wantPeers := []string{"198.51.100.2", "198.51.100.3", "198.51.100.1"}
	for i, want := range wantPeers {
		now = now.Add(10 * time.Second)
		d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
		if err != nil {
			t.Fatalf("sweep step %d: %v", i, err)
		}
		if len(d) != 1 || d[0].ToPeer != want {
			t.Fatalf("sweep step %d: got %+v, want ToPeer=%s", i, d, want)
		}
		saOut = sampleConnectingSA("gw1", want)
	}

	// After 3 consecutive failures (full round), dwell doubles to 20s.
	now = now.Add(15 * time.Second)
	if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
		t.Fatalf("expected 20s backoff dwell, got d=%+v err=%v", d, err)
	}

	// Backward clock jump re-anchors cleanly without firing early (#19401).
	now = now.Add(-30 * time.Second)
	if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
		t.Fatalf("backward clock step must not fire early: d=%+v err=%v", d, err)
	}
	now = now.Add(20 * time.Second)
	d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil || len(d) != 1 || d[0].ToPeer != "198.51.100.2" {
		t.Fatalf("expected rotation after 20s post-step dwell, got d=%+v err=%v", d, err)
	}

	// Once peer establishes, consecutiveFails resets so next failure uses base 10s dwell.
	saOut = sampleEstablishedSA("gw1", "vpn1", "198.51.100.2")
	now = now.Add(5 * time.Second)
	if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
		t.Fatalf("establish tick: d=%+v err=%v", d, err)
	}
	saOut = sampleConnectingSA("gw1", "198.51.100.2")
	now = now.Add(5 * time.Second)
	_, _ = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	now = now.Add(10 * time.Second)
	d, err = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil || len(d) != 1 || d[0].ToPeer != "198.51.100.3" {
		t.Fatalf("post-recovery failover must use reset 10s dwell, got d=%+v err=%v", d, err)
	}
}

func TestMultiAddrPeerFailoverPersistenceAcrossRestart19368(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	now := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	saOut := sampleConnectingSA("gw1", "198.51.100.1")
	var terms []string
	fakeSC := func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--list-sas" {
			return []byte(saOut), nil
		}
		if len(args) > 0 && args[0] == "--terminate" {
			terms = append(terms, strings.Join(args, " "))
		}
		if len(args) > 0 && args[0] == "--load-all" {
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	}

	cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "immediately")

	m1 := NewWithConfigDir(dir)
	m1.statePath = statePath
	m1.swanctl = fakeSC
	m1.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout: 10 * time.Second,
		Now:     func() time.Time { return now },
	})
	if err := m1.Apply(cfg); err != nil {
		t.Fatalf("m1 Apply: %v", err)
	}
	_, _ = m1.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	now = now.Add(10 * time.Second)
	d, err := m1.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil || len(d) != 1 || d[0].ToPeer != "198.51.100.2" {
		t.Fatalf("m1 failover: d=%+v err=%v", d, err)
	}

	// Simulate xpfd restart while backup SA on .2 is healthy.
	saOut = sampleEstablishedSA("gw1", "vpn1", "198.51.100.2")
	terms = nil
	m2 := NewWithConfigDir(dir)
	m2.statePath = statePath
	m2.swanctl = fakeSC
	if err := m2.Apply(cfg); err != nil {
		t.Fatalf("m2 boot Apply: %v", err)
	}
	if got := m2.ActiveRemotePeer("gw1"); got != "198.51.100.2" {
		t.Fatalf("m2 ActiveRemotePeer(gw1) = %q, want 198.51.100.2", got)
	}
	if len(terms) != 0 {
		t.Fatalf("xpfd restart must not tear down healthy failed-over backup SA, got terminates=%v", terms)
	}
	b, err := os.ReadFile(filepath.Join(dir, BPFRXConfFile))
	if err != nil {
		t.Fatalf("read xpf.conf: %v", err)
	}
	parseSwanctlDoc(t, string(b)).at(t, "connections", "gw1").requireSetting(t, "remote_addrs", "198.51.100.2,198.51.100.1")

	// Clear must prune ActiveRemotePeers so factory-reset CheckConnStateEmpty passes.
	if err := m2.Clear(); err != nil {
		t.Fatalf("m2 Clear: %v", err)
	}
	if err := CheckConnStateEmpty(statePath); err != nil {
		t.Fatalf("CheckConnStateEmpty after Clear: %v", err)
	}
}

func TestMultiAddrPeerFailoverRollbackRestoresActivePeer19368(t *testing.T) {
	dir := t.TempDir()
	m := NewWithConfigDir(dir)

	now := time.Date(2026, 12, 7, 16, 0, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout: 10 * time.Second,
		Now:     func() time.Time { return now },
	})

	failReload := false
	m.swanctl = func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--list-sas" {
			return []byte(sampleConnectingSA("gw1", "198.51.100.1")), nil
		}
		if len(args) > 0 && args[0] == "--load-all" {
			if failReload {
				// Whole-file parse failure triggers immediate rollback without promotion.
				return []byte("syntax error in config file\n"), errors.New("exit status 1")
			}
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	}

	cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "immediately")
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	_, _ = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})

	failReload = true
	now = now.Add(10 * time.Second)
	d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err == nil {
		t.Fatal("expected reload error on parse failure")
	}
	if len(d) != 0 {
		t.Fatalf("rolled-back failover must return no applied decisions, got %+v", d)
	}
	if got := m.ActiveRemotePeer("gw1"); got != "" {
		t.Fatalf("rolled-back failover must restore prior active peer, got %q", got)
	}
}

func TestMultiAddrPeerFailoverExclusionsAndAbsentImmediate19368(t *testing.T) {
	m := NewWithConfigDir(t.TempDir())
	listCalled := 0
	m.swanctl = func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--list-sas" {
			listCalled++
			return []byte(""), nil
		}
		if len(args) > 0 && args[0] == "--load-all" {
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	}

	// Single-address gateway: excluded, never even queries --list-sas.
	single := multiAddrTestConfig("198.51.100.1", "immediately")
	if targets := m.MultiAddrTargets(single, nil); len(targets) != 0 {
		t.Fatalf("single-address gateway yielded targets: %+v", targets)
	}
	if d, err := m.EvaluatePeerFailover(single, nil); err != nil || len(d) != 0 || listCalled != 0 {
		t.Fatalf("single-address eval: d=%+v err=%v listCalled=%d", d, err, listCalled)
	}

	// HA passive VPN: excluded.
	multi := multiAddrTestConfig("198.51.100.1,198.51.100.2", "immediately")
	if targets := m.MultiAddrTargets(multi, map[string]bool{"vpn1": true}); len(targets) != 0 {
		t.Fatalf("HA passive multi-address gateway yielded targets: %+v", targets)
	}

	// establish-tunnels responder-only: excluded.
	respMode := multiAddrTestConfig("198.51.100.1,198.51.100.2", "responder-only")
	if targets := m.MultiAddrTargets(respMode, nil); len(targets) != 0 {
		t.Fatalf("responder-only mode yielded targets: %+v", targets)
	}

	// Shared #15024 gateway group with mixed immediately + on-traffic siblings:
	// ImmediateChildren carries ONLY the immediately child.
	mixed := multiAddrTestConfig("198.51.100.1,198.51.100.2", "immediately")
	mixed.VPNs["vpn2"] = &config.IPsecVPN{
		Name:             "vpn2",
		Gateway:          "gw1",
		GatewayRef:       "gw1",
		BindInterface:    "st0.1",
		IPsecPolicy:      "epol1",
		EstablishTunnels: "on-traffic",
	}
	targets := m.MultiAddrTargets(mixed, nil)
	if len(targets) != 1 {
		t.Fatalf("mixed gateway targets = %+v, want 1", targets)
	}
	if !targets[0].HasImmediate || !slices.Equal(targets[0].ImmediateChildren, []string{"vpn1"}) ||
		!slices.Equal(targets[0].ChildNames, []string{"vpn1", "vpn2"}) {
		t.Fatalf("mixed gateway target mismatch: %+v", targets[0])
	}

	// Absent SA on establish-tunnels immediately (e.g. charon tore down failed
	// CONNECTING SA): failover still triggers after dwell and explicitly
	// initiates ONLY ImmediateChildren (vpn1, not on-traffic sibling vpn2).
	now := time.Date(2026, 12, 7, 17, 0, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout: 10 * time.Second,
		Now:     func() time.Time { return now },
	})
	var inits []string
	m.swanctl = func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--list-sas" {
			return []byte(""), nil
		}
		if len(args) > 0 && args[0] == "--initiate" {
			inits = append(inits, strings.Join(args, " "))
		}
		if len(args) > 0 && args[0] == "--load-all" {
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		}
		return []byte("ok\n"), nil
	}
	if err := m.Apply(mixed); err != nil {
		t.Fatalf("Apply mixed: %v", err)
	}
	_, _ = m.ReconcilePeerFailover(mixed, UnknownGeneration, ApplyHooks{})
	now = now.Add(10 * time.Second)
	d, err := m.ReconcilePeerFailover(mixed, UnknownGeneration, ApplyHooks{})
	if err != nil || len(d) != 1 || d[0].ToPeer != "198.51.100.2" {
		t.Fatalf("absent-immediate failover: d=%+v err=%v", d, err)
	}
	if !slices.Equal(inits, []string{"--initiate --child vpn1 --timeout 5"}) {
		t.Fatalf("absent-immediate must initiate only vpn1, got %v", inits)
	}

	// Inline multi-address endpoint is also supported.
	inline := &config.IPsecConfig{
		VPNs: map[string]*config.IPsecVPN{
			"tun": {
				Name:             "tun",
				Gateway:          "203.0.113.1,203.0.113.2",
				InlineEndpoints:  []string{"203.0.113.1", "203.0.113.2"},
				PSK:              config.NewSecret("inline-key"),
				EstablishTunnels: "immediately",
			},
		},
	}
	inlineTargets := m.MultiAddrTargets(inline, nil)
	if len(inlineTargets) != 1 || inlineTargets[0].ConnName != "tun" ||
		!slices.Equal(inlineTargets[0].Addrs, []string{"203.0.113.1", "203.0.113.2"}) {
		t.Fatalf("inline multi-address targets = %+v", inlineTargets)
	}
}

func TestMultiAddrPeerFailoverPartialAndIndeterminateRollback19368(t *testing.T) {
	t.Run("partial reload rollback leaves activeRemotePeers and disk state untouched", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		m := NewWithConfigDir(dir)
		m.statePath = statePath

		now := time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return now },
		})

		mode := "ok"
		var initiates []string
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(sampleConnectingSA("gw1", "198.51.100.1")), nil
			}
			if len(args) > 0 && args[0] == "--initiate" {
				initiates = append(initiates, strings.Join(args, " "))
			}
			if len(args) > 0 && args[0] == "--list-conns" {
				// Return an error so recoverPartialLoad14589 performs a true rollback.
				return nil, errors.New("vici unavailable")
			}
			if len(args) > 0 && args[0] == "--load-all" {
				if mode == "partial" {
					mode = "ok" // rollback reload succeeds
					return []byte("loaded 0 of 1 connections, 1 failed to load\n"), nil
				}
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}

		cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "on-traffic")
		if err := m.Apply(cfg); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		_, _ = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})

		mode = "partial"
		now = now.Add(10 * time.Second)
		d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
		if err == nil {
			t.Fatal("expected partial reload error")
		}
		if len(d) != 0 {
			t.Fatalf("partial rollback must report 0 applied decisions, got %+v", d)
		}
		if got := m.ActiveRemotePeer("gw1"); got != "" {
			t.Fatalf("partial rollback must not mutate ActiveRemotePeer, got %q", got)
		}
		if len(initiates) != 0 {
			t.Fatalf("partial rollback must not initiate, got %v", initiates)
		}
		st, err := loadConnState(statePath)
		if err != nil {
			t.Fatalf("loadConnState: %v", err)
		}
		if len(st.ActiveRemotePeers) != 0 {
			t.Fatalf("partial rollback must not persist active_remote_peers, got %+v", st.ActiveRemotePeers)
		}
	})

	t.Run("indeterminate reload keeps persisted active_remote_peers at prior", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		m := NewWithConfigDir(dir)
		m.statePath = statePath

		now := time.Date(2026, 12, 7, 19, 10, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return now },
		})

		failLoad := false
		var initiates []string
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(sampleConnectingSA("gw1", "198.51.100.1")), nil
			}
			if len(args) > 0 && args[0] == "--initiate" {
				initiates = append(initiates, strings.Join(args, " "))
			}
			if len(args) > 0 && args[0] == "--list-pools" {
				return []byte("get-pools reply {}\n"), nil
			}
			if len(args) > 0 && args[0] == "--list-conns" {
				// Return an unrelated loaded set so probeReload17882 returns indeterminate.
				return []byte("list-conn event {other {local_addrs=[198.51.100.10] remote_addrs=[203.0.113.99] children {other {}}}} list-conns reply {}\n"), nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				if failLoad {
					return []byte("vici timeout"), errors.New("exit status 1")
				}
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}

		cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "on-traffic")
		if err := m.Apply(cfg); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		_, _ = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})

		failLoad = true
		now = now.Add(10 * time.Second)
		d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
		if err == nil {
			t.Fatal("expected indeterminate reload error")
		}
		if len(d) != 0 {
			t.Fatalf("indeterminate reload must report 0 applied decisions, got %+v", d)
		}
		if got := m.ActiveRemotePeer("gw1"); got != "" {
			t.Fatalf("indeterminate reload must not mutate ActiveRemotePeer, got %q", got)
		}
		if len(initiates) != 0 {
			t.Fatalf("indeterminate reload must not initiate, got %v", initiates)
		}
		st, err := loadConnState(statePath)
		if err != nil {
			t.Fatalf("loadConnState: %v", err)
		}
		if len(st.ActiveRemotePeers) != 0 {
			t.Fatalf("indeterminate reload must not persist candidate active_remote_peers, got %+v", st.ActiveRemotePeers)
		}
	})

	t.Run("unreachable charon committedCandidate and teardown debt skip post-apply initiate", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			failLoad     bool
			failTerm     bool
			wantPromoted string
		}{
			{name: "unreachable charon committedCandidate", failLoad: true, wantPromoted: "198.51.100.2"},
			{name: "teardown failure debt", failTerm: true, wantPromoted: "198.51.100.2"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				m := NewWithConfigDir(dir)
				now := time.Date(2026, 12, 7, 19, 20, 0, 0, time.UTC)
				m.ConfigurePeerFailover(PeerFailoverConfig{
					Timeout: 10 * time.Second,
					Now:     func() time.Time { return now },
				})

				armed := false
				var initiates []string
				m.swanctl = func(args ...string) ([]byte, error) {
					if len(args) > 0 && args[0] == "--list-sas" {
						return []byte(sampleConnectingSA("gw1", "198.51.100.1")), nil
					}
					if len(args) > 0 && args[0] == "--initiate" {
						initiates = append(initiates, strings.Join(args, " "))
					}
					if armed && tc.failLoad && len(args) > 0 && (args[0] == "--load-all" || args[0] == "--list-pools" || args[0] == "--list-conns") {
						return []byte("connecting failed"), errors.New("exit status 1")
					}
					if armed && tc.failTerm && len(args) > 0 && args[0] == "--terminate" {
						return []byte("terminate failed"), errors.New("exit status 1")
					}
					if len(args) > 0 && args[0] == "--load-all" {
						return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
					}
					return []byte("ok\n"), nil
				}

				cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "on-traffic")
				if err := m.Apply(cfg); err != nil {
					t.Fatalf("initial Apply: %v", err)
				}
				_, _ = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})

				armed = true
				now = now.Add(10 * time.Second)
				_, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
				if err == nil {
					t.Fatalf("%s: expected error", tc.name)
				}
				if got := m.ActiveRemotePeer("gw1"); got != tc.wantPromoted {
					t.Fatalf("%s: ActiveRemotePeer(gw1) = %q, want %q", tc.name, got, tc.wantPromoted)
				}
				if len(initiates) != 0 {
					t.Fatalf("%s: must not call InitiateConnection, got %v", tc.name, initiates)
				}
			})
		}
	})
}

func TestProbeReload17882DisambiguatesRotatedRemoteAddrs19368(t *testing.T) {
	const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "immediately")

	m := NewWithConfigDir(t.TempDir())
	priorBody, _, _, _, _, _, err := m.renderConfigDetailed(cfg, true, nil, nil, nil)
	if err != nil {
		t.Fatalf("render prior: %v", err)
	}
	prior := []byte(priorBody + "\n" + renderGenerationMarker(digest))

	candBody, _, _, _, _, _, err := m.renderConfigDetailed(cfg, true, nil, nil, map[string]string{"gw1": "198.51.100.2"})
	if err != nil {
		t.Fatalf("render candidate: %v", err)
	}
	candidate := []byte(candBody + "\n" + renderGenerationMarker(digest))

	for _, tc := range []struct {
		name        string
		remoteAddrs string
		want        probeOutcome17882
	}{
		{
			name:        "loaded rotated candidate order proves candidate",
			remoteAddrs: "198.51.100.2 198.51.100.1",
			want:        probeCandidateProven17882,
		},
		{
			name:        "loaded prior order proves prior",
			remoteAddrs: "198.51.100.1 198.51.100.2",
			want:        probePriorProven17882,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pm := NewWithConfigDir(t.TempDir())
			pm.swanctl = func(args ...string) ([]byte, error) {
				if len(args) > 0 && args[0] == "--list-pools" {
					return []byte("get-pools reply {xpf-gen-" + digest + " {base=192.0.2.1 size=1 online=0 offline=0}}\n"), nil
				}
				if len(args) > 0 && args[0] == "--list-conns" {
					return []byte("list-conn event {gw1 {local_addrs=[198.51.100.10] remote_addrs=[" + tc.remoteAddrs + "] children {vpn1 {}}}} list-conns reply {}\n"), nil
				}
				return nil, errors.New("unexpected")
			}
			got := pm.probeReload17882(prior, true, candidate, digest)
			if got != tc.want {
				t.Fatalf("probeReload17882 = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMultiAddrPeerFailoverFamilyFilterPruningAndSAStates19368(t *testing.T) {
	t.Run("mixed v4/v6 peers filtered against concrete local_addrs", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		// Concrete IPv4 local address + one IPv4 and one IPv6 peer -> only 1 compatible peer -> excluded.
		cfgOneV4 := multiAddrTestConfig("198.51.100.1,2001:db8::2", "immediately")
		if targets := m.MultiAddrTargets(cfgOneV4, nil); len(targets) != 0 {
			t.Fatalf("mixed v4+v6 with IPv4 local must exclude incompatible v6 peer, got %+v", targets)
		}
		// Two IPv4 peers + one IPv6 peer + one hostname -> IPv6 filtered out, IPv4s + hostname kept.
		cfgTwoV4 := multiAddrTestConfig("198.51.100.1,2001:db8::2,198.51.100.2,backup.example.com", "immediately")
		cfgTwoV4.Gateways["gw1"].RemoteIDType = "hostname"
		cfgTwoV4.Gateways["gw1"].RemoteIDValue = "peer.example.com"
		targets := m.MultiAddrTargets(cfgTwoV4, nil)
		if len(targets) != 1 || !slices.Equal(targets[0].Addrs, []string{"198.51.100.1", "198.51.100.2", "backup.example.com"}) {
			t.Fatalf("filtered targets = %+v", targets)
		}
	})

	t.Run("whitespace preferred peer matches in orderRemoteAddrs", func(t *testing.T) {
		got := orderRemoteAddrs([]string{" 198.51.100.1 ", " 198.51.100.2 "}, " 198.51.100.2 ")
		if len(got) != 2 || strings.TrimSpace(got[0]) != "198.51.100.2" {
			t.Fatalf("orderRemoteAddrs whitespace = %v", got)
		}
	})

	t.Run("editing multi-address to single or removing preferred peer prunes active_remote_peers", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		m := NewWithConfigDir(dir)
		m.statePath = statePath
		now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return now },
		})
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(sampleConnectingSA("gw1", "198.51.100.1")), nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}

		cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "immediately")
		if err := m.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		_, _ = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
		now = now.Add(10 * time.Second)
		if _, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil {
			t.Fatalf("failover: %v", err)
		}
		if got := m.ActiveRemotePeer("gw1"); got != "198.51.100.2" {
			t.Fatalf("expected active peer .2, got %q", got)
		}

		// Edit gateway peer list removing .2 -> stale preference pruned.
		edited := multiAddrTestConfig("198.51.100.1,198.51.100.3", "immediately")
		if err := m.Apply(edited); err != nil {
			t.Fatalf("Apply edited: %v", err)
		}
		if got := m.ActiveRemotePeer("gw1"); got != "" {
			t.Fatalf("removed peer .2 must be pruned from activeRemotePeers, got %q", got)
		}

		// Fail over to .3, then shrink to single-address -> pruned too.
		_, _ = m.ReconcilePeerFailover(edited, UnknownGeneration, ApplyHooks{})
		now = now.Add(10 * time.Second)
		if _, err := m.ReconcilePeerFailover(edited, UnknownGeneration, ApplyHooks{}); err != nil {
			t.Fatalf("failover to .3: %v", err)
		}
		single := multiAddrTestConfig("198.51.100.1", "immediately")
		if err := m.Apply(single); err != nil {
			t.Fatalf("Apply single: %v", err)
		}
		if got := m.ActiveRemotePeer("gw1"); got != "" {
			t.Fatalf("single-address edit must prune activeRemotePeers, got %q", got)
		}
		st, err := loadConnState(statePath)
		if err != nil {
			t.Fatalf("loadConnState: %v", err)
		}
		if len(st.ActiveRemotePeers) != 0 {
			t.Fatalf("state.json must prune active_remote_peers on single-address edit, got %+v", st.ActiveRemotePeers)
		}
	})

	t.Run("CREATED counts as connecting and REKEYING counts as established", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		now := time.Date(2026, 12, 7, 20, 30, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return now },
		})
		saOut := `gw1: #1, CREATED, IKEv2, 8f7c1234567890ab_i* 0000000000000000_r
  local  '198.51.100.10' @ 198.51.100.10[500]
  remote '%any' @ 198.51.100.1[500]
`
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(saOut), nil
			}
			return []byte("ok\n"), nil
		}
		cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "on-traffic")
		if d, err := m.EvaluatePeerFailover(cfg, nil); err != nil || len(d) != 0 {
			t.Fatalf("CREATED seed tick: d=%+v err=%v", d, err)
		}
		now = now.Add(10 * time.Second)
		d, err := m.EvaluatePeerFailover(cfg, nil)
		if err != nil || len(d) != 1 || d[0].ToPeer != "198.51.100.2" {
			t.Fatalf("CREATED state after dwell must rotate to .2, got d=%+v err=%v", d, err)
		}

		// REKEYING SA must be treated as healthy/established (zero rotation).
		saOut = `gw1: #2, REKEYING, IKEv2, 8f7c1234567890ab_i* 4d3c1234567890cd_r
  local  '198.51.100.10' @ 198.51.100.10[500]
  remote '198.51.100.2' @ 198.51.100.2[500]
`
		now = now.Add(60 * time.Second)
		d, err = m.EvaluatePeerFailover(cfg, nil)
		if err != nil || len(d) != 0 {
			t.Fatalf("REKEYING state must never rotate, got d=%+v err=%v", d, err)
		}
	})
}
