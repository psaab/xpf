// #19272 HA cluster tests: RG-ownership-aware passive rendering, demotion and
// promotion swanctl reconciliation, active/active RG split, RG0 unanchored
// isolation, CONNECTING SA filtering, and #15194 gateway-named CONNECTING
// duplicate-SA cleanup on takeover.

package daemon

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ipsec"
)

// haImmediateStore19272 builds a cluster store with RG0, RG1, and RG2 where
// each RG owns an `establish-tunnels immediately` VPN with DPD enabled:
//   - vpn-rg1 -> gw-rg1 (external-interface reth1.0, RG1)
//   - vpn-rg2 -> gw-rg2 (external-interface reth2.0, RG2)
//   - vpn-plain -> gw-plain (external-interface ge-0/0/3.0, RG0)
func haImmediateStore19272(t *testing.T, psk string) *configstore.Store {
	t.Helper()
	lines := []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster node 0",
		"set chassis cluster authentication-key test-cluster-psk-19272",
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
		"set interfaces ge-0/0/3 unit 0 family inet address 10.0.3.1/24",
		"set security ike gateway gw-rg1 address 198.51.100.1",
		"set security ike gateway gw-rg1 external-interface reth1.0",
		"set security ike gateway gw-rg1 dead-peer-detection optimized",
		"set security ike gateway gw-rg2 address 198.51.100.2",
		"set security ike gateway gw-rg2 external-interface reth2.0",
		"set security ike gateway gw-rg2 dead-peer-detection optimized",
		"set security ike gateway gw-plain address 198.51.100.3",
		"set security ike gateway gw-plain external-interface ge-0/0/3.0",
		"set security ike gateway gw-plain dead-peer-detection always-send",
		"set security ipsec vpn vpn-rg1 ike gateway gw-rg1",
		"set security ipsec vpn vpn-rg1 pre-shared-key " + psk,
		"set security ipsec vpn vpn-rg1 bind-interface st0",
		"set security ipsec vpn vpn-rg1 establish-tunnels immediately",
		"set security ipsec vpn vpn-rg2 ike gateway gw-rg2",
		"set security ipsec vpn vpn-rg2 pre-shared-key " + psk,
		"set security ipsec vpn vpn-rg2 bind-interface st1",
		"set security ipsec vpn vpn-rg2 establish-tunnels immediately",
		"set security ipsec vpn vpn-plain ike gateway gw-plain",
		"set security ipsec vpn vpn-plain pre-shared-key " + psk,
		"set security ipsec vpn vpn-plain bind-interface st2",
		"set security ipsec vpn vpn-plain establish-tunnels immediately",
	}
	return testStoreWithSetConfig(t, lines)
}

// swanctlSectionSettings19272 parses a rendered xpf.conf into a map of
// dot-separated section path -> key -> value (e.g. "connections.gw-rg1" ->
// {"keyingtries": "0"}, "connections.gw-rg1.children.vpn-rg1" -> {"start_action": "trap|start"}).
func swanctlSectionSettings19272(t *testing.T, confPath string) map[string]map[string]string {
	t.Helper()
	raw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read %s: %v", confPath, err)
	}
	out := make(map[string]map[string]string)
	var stack []string
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if trim == "}" {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if strings.HasSuffix(trim, "{") {
			name := strings.TrimSpace(strings.TrimSuffix(trim, "{"))
			stack = append(stack, name)
			path := strings.Join(stack, ".")
			if out[path] == nil {
				out[path] = make(map[string]string)
			}
			continue
		}
		if k, v, ok := strings.Cut(trim, "="); ok {
			path := strings.Join(stack, ".")
			if out[path] == nil {
				out[path] = make(map[string]string)
			}
			out[path][strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func assertConnActive19272(t *testing.T, sections map[string]map[string]string, conn, child string) {
	t.Helper()
	cSec := sections["connections."+conn]
	if cSec == nil {
		t.Fatalf("missing connection %q in rendered swanctl.conf", conn)
	}
	if got := cSec["keyingtries"]; got != "0" {
		t.Errorf("active %s.keyingtries = %q, want 0", conn, got)
	}
	chSec := sections["connections."+conn+".children."+child]
	if chSec == nil {
		t.Fatalf("missing child %s.%s in rendered swanctl.conf", conn, child)
	}
	if got := chSec["start_action"]; got != "trap|start" {
		t.Errorf("active %s.%s.start_action = %q, want trap|start", conn, child, got)
	}
	if got := chSec["close_action"]; got != "start" {
		t.Errorf("active %s.%s.close_action = %q, want start", conn, child, got)
	}
	if got := chSec["dpd_action"]; got != "restart" {
		t.Errorf("active %s.%s.dpd_action = %q, want restart", conn, child, got)
	}
}

func assertConnPassive19272(t *testing.T, sections map[string]map[string]string, conn, child string) {
	t.Helper()
	cSec := sections["connections."+conn]
	if cSec == nil {
		t.Fatalf("missing passive connection %q in rendered swanctl.conf (must stay loaded for ExpectedLoadedConns)", conn)
	}
	if got, ok := cSec["keyingtries"]; ok {
		t.Errorf("passive %s unexpectedly sets keyingtries = %q", conn, got)
	}
	chSec := sections["connections."+conn+".children."+child]
	if chSec == nil {
		t.Fatalf("missing passive child %s.%s in rendered swanctl.conf", conn, child)
	}
	if got, ok := chSec["start_action"]; ok {
		t.Errorf("passive %s.%s unexpectedly sets start_action = %q", conn, child, got)
	}
	if got, ok := chSec["close_action"]; ok {
		t.Errorf("passive %s.%s unexpectedly sets close_action = %q", conn, child, got)
	}
	if got := chSec["dpd_action"]; got != "clear" {
		t.Errorf("passive %s.%s.dpd_action = %q, want clear", conn, child, got)
	}
}

type swanctlCalls19272 struct {
	mu      sync.Mutex
	calls   [][]string
	listSAs string
}

func (r *swanctlCalls19272) run(args ...string) ([]byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string(nil), args...))
	sas := r.listSAs
	r.mu.Unlock()
	if len(args) > 0 && args[0] == "--list-sas" {
		return []byte(sas), nil
	}
	return nil, nil
}

func (r *swanctlCalls19272) count(cmd string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.calls {
		if len(c) > 0 && c[0] == cmd {
			n++
		}
	}
	return n
}

func (r *swanctlCalls19272) terminated() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.calls {
		if len(c) >= 3 && c[0] == "--terminate" && c[1] == "--ike" {
			out = append(out, c[2])
		}
	}
	return out
}

func (r *swanctlCalls19272) initiated() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.calls {
		if len(c) >= 3 && c[0] == "--initiate" && c[1] == "--child" {
			out = append(out, c[2])
		}
	}
	return out
}

func TestHAPassiveStandbyAndActiveActiveSplit19272(t *testing.T) {
	store1 := haImmediateStore19272(t, "secret-v1")
	cfg1 := store1.ActiveConfig()
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg1.Chassis.Cluster)

	// Active/Active: Node 0 owns RG1 ONLY; RG0 and RG2 are secondary.
	cm.SetGroupStateForTesting(0, cluster.StateSecondary)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	cm.SetGroupStateForTesting(2, cluster.StateSecondary)

	dir := t.TempDir()
	rec := &swanctlCalls19272{}
	mgr := ipsec.NewWithConfigDir(dir)
	mgr.SetSwanctlForTesting(rec.run)

	d := &Daemon{
		cluster: cm,
		store:   store1,
		ipsec:   mgr,
	}

	if err := d.applyIPsecTracked(cfg1); err != nil {
		t.Fatalf("applyIPsecTracked(cfg1): %v", err)
	}
	confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
	sections := swanctlSectionSettings19272(t, confPath)

	// Active/Active split: RG1 is active, RG2 and RG0 (unanchored) are passive.
	assertConnActive19272(t, sections, "gw-rg1", "vpn-rg1")
	assertConnPassive19272(t, sections, "gw-rg2", "vpn-rg2")
	assertConnPassive19272(t, sections, "gw-plain", "vpn-plain")

	// Config change while RG2 & RG0 are standby: even if charon reports live
	// SAs, standby VPNs MUST NOT be initiated (only owned RG1 reinitiates).
	rec.mu.Lock()
	rec.calls = nil
	rec.listSAs = `gw-rg1: #1, ESTABLISHED, IKEv2, 1111_i* 2222_r
  vpn-rg1: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
gw-rg2: #2, CONNECTING, IKEv2, 3333_i* 0000_r
gw-plain: #3, CONNECTING, IKEv2, 4444_i* 0000_r
`
	rec.mu.Unlock()

	store2 := haImmediateStore19272(t, "secret-v2")
	cfg2 := store2.ActiveConfig()
	d.store = store2
	if err := d.applyIPsecTracked(cfg2); err != nil {
		t.Fatalf("applyIPsecTracked(cfg2): %v", err)
	}
	if got := rec.initiated(); !reflect.DeepEqual(got, []string{"vpn-rg1"}) {
		t.Fatalf("config change must only reinitiate owned RG1 VPN, never standby RG2/RG0; got initiate=%v", got)
	}
}

func TestHARGPromotionAndDemotionReconcileSwanctl19272(t *testing.T) {
	store := haImmediateStore19272(t, "secret-v1")
	cfg := store.ActiveConfig()
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)

	// Start with all RGs primary.
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	cm.SetGroupStateForTesting(2, cluster.StatePrimary)

	dir := t.TempDir()
	rec := &swanctlCalls19272{}
	mgr := ipsec.NewWithConfigDir(dir)
	mgr.SetSwanctlForTesting(rec.run)

	d := &Daemon{
		cluster: cm,
		store:   store,
		ipsec:   mgr,
	}
	d.rg0WasPrimary.Store(true)

	if err := d.applyIPsecTracked(cfg); err != nil {
		t.Fatalf("initial applyIPsecTracked: %v", err)
	}
	confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
	sections := swanctlSectionSettings19272(t, confPath)
	assertConnActive19272(t, sections, "gw-rg1", "vpn-rg1")
	assertConnActive19272(t, sections, "gw-rg2", "vpn-rg2")
	assertConnActive19272(t, sections, "gw-plain", "vpn-plain")

	// 1. Demote RG1: clearRethServicesForRG must re-render gw-rg1 passive
	// (unloading trap|start, close_action, keyingtries) and terminate its SA,
	// while RG2 and RG0 stay active.
	rec.mu.Lock()
	rec.calls = nil
	rec.listSAs = `gw-rg1: #1, ESTABLISHED, IKEv2, 1111_i* 2222_r
  vpn-rg1: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
`
	rec.mu.Unlock()
	cm.SetGroupStateForTesting(1, cluster.StateSecondary)
	d.clearRethServicesForRG(1)

	waitFor15194(t, "RG1 demotion swanctl passive reconcile", func() bool {
		return rec.count("--load-all") >= 1 && len(rec.terminated()) >= 1
	})
	sections = swanctlSectionSettings19272(t, confPath)
	assertConnPassive19272(t, sections, "gw-rg1", "vpn-rg1")
	assertConnActive19272(t, sections, "gw-rg2", "vpn-rg2")
	assertConnActive19272(t, sections, "gw-plain", "vpn-plain")
	if got := rec.initiated(); len(got) != 0 {
		t.Fatalf("RG1 demotion must not initiate anything, got %v", got)
	}

	// 2. Demote RG0: applyRG0OwnershipTransition(StateSecondary, true) must
	// re-render unanchored gw-plain passive and terminate its SA while RG2
	// stays active.
	rec.mu.Lock()
	rec.calls = nil
	rec.listSAs = `gw-plain: #2, ESTABLISHED, IKEv2, 3333_i* 4444_r
  vpn-plain: #2, reqid 2, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
`
	rec.mu.Unlock()
	cm.SetGroupStateForTesting(0, cluster.StateSecondary)
	d.applyRG0OwnershipTransition(cluster.StateSecondary, true)

	waitFor15194(t, "RG0 demotion swanctl passive reconcile", func() bool {
		return rec.count("--load-all") >= 1 && len(rec.terminated()) >= 1
	})
	sections = swanctlSectionSettings19272(t, confPath)
	assertConnPassive19272(t, sections, "gw-rg1", "vpn-rg1")
	assertConnActive19272(t, sections, "gw-rg2", "vpn-rg2")
	assertConnPassive19272(t, sections, "gw-plain", "vpn-plain")

	// 3. Promote RG1 back to primary: applyRethServicesForRG must re-render
	// gw-rg1 active (keyingtries=0, trap|start, close_action=start) without
	// killing charon's freshly-loaded SA or blocking on --initiate (no SA sync
	// session needed).
	rec.mu.Lock()
	rec.calls = nil
	rec.listSAs = `gw-rg1: #3, CONNECTING, IKEv2, 5555_i* 0000_r
`
	rec.mu.Unlock()
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	d.applyRethServicesForRG(1)

	waitFor15194(t, "RG1 promotion swanctl active reconcile", func() bool {
		return rec.count("--load-all") >= 1
	})
	// Give async goroutine a brief moment to settle so any unexpected terminate
	// or initiate would be recorded.
	time.Sleep(50 * time.Millisecond)
	sections = swanctlSectionSettings19272(t, confPath)
	assertConnActive19272(t, sections, "gw-rg1", "vpn-rg1")
	assertConnActive19272(t, sections, "gw-rg2", "vpn-rg2")
	assertConnPassive19272(t, sections, "gw-plain", "vpn-plain")
	if got := rec.terminated(); len(got) != 0 {
		t.Fatalf("same-gen RG1 promotion must not terminate newly loaded SA, got %v", got)
	}
	if got := rec.initiated(); len(got) != 0 {
		t.Fatalf("same-gen RG1 promotion without SA sync must let --load-all start immediately without --initiate, got %v", got)
	}

	// 4. Promote RG0 back to primary: unanchored gw-plain flips back to active.
	rec.mu.Lock()
	rec.calls = nil
	rec.listSAs = ""
	rec.mu.Unlock()
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	d.applyRG0OwnershipTransition(cluster.StatePrimary, false)

	waitFor15194(t, "RG0 promotion swanctl active reconcile", func() bool {
		return rec.count("--load-all") >= 1
	})
	sections = swanctlSectionSettings19272(t, confPath)
	assertConnActive19272(t, sections, "gw-plain", "vpn-plain")
}

func TestTakeoverBeltTerminatesGatewayNamedConnectingIKESA19272(t *testing.T) {
	// Seat 2 Major #4: when charon holds a childless CONNECTING IKE SA under
	// its #15024 gateway name ("gw-rg1") rather than child name ("vpn-rg1"),
	// the #15194 takeover belt MUST resolve the gateway connection name and
	// terminate it once before initiating the child(ren).
	store := haImmediateStore19272(t, "secret-v1")
	cfg := store.ActiveConfig()
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	cm.SetGroupStateForTesting(2, cluster.StateSecondary)

	ss := cluster.NewSessionSync(":0", "", nil)
	ss.SetPeerIPsecSAsForTesting([]string{"vpn-rg1"})

	var mu sync.Mutex
	var events []string
	d := &Daemon{
		cluster:     cm,
		store:       store,
		sessionSync: ss,
		ipsecActiveNamesFn: func() ([]string, error) {
			// Local charon holds childless CONNECTING IKE SA under gateway name
			// gw-rg1 (plus unrelated RG2 SA gw-rg2 which must NOT be touched).
			return []string{"gw-rg1", "gw-rg2"}, nil
		},
		ipsecTerminateFn: func(name string) error {
			mu.Lock()
			events = append(events, "terminate:"+name)
			mu.Unlock()
			return nil
		},
		ipsecInitiateFn: func(name string) error {
			mu.Lock()
			events = append(events, "initiate:"+name)
			mu.Unlock()
			return nil
		},
	}

	d.reinitiateIPsecSAsForRG(1)

	mu.Lock()
	want := []string{"terminate:gw-rg1", "initiate:vpn-rg1"}
	got := append([]string(nil), events...)
	mu.Unlock()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("#19272/#15194: takeover belt must terminate gateway-named CONNECTING IKE SA before initiating; got %v, want %v", got, want)
	}

	// Real *ipsec.Manager end-to-end: charon reports childless CONNECTING
	// gw-rg1 via --list-sas; ActiveConnectionNames() excludes it while
	// reinitiateIPsecSAsForRG(1) discovers it via LiveConnectionNames(),
	// force-terminates gw-rg1 ONCE across multiple children, and initiates both.
	t.Run("real manager live CONNECTING gateway SA terminated once across multi-selector children", func(t *testing.T) {
		lines := []string{
			"set chassis cluster cluster-id 1",
			"set chassis cluster node 0",
			"set chassis cluster authentication-key test-cluster-psk-19272",
			"set chassis cluster ipsec-session-synchronization",
			"set chassis cluster no-private-rg-election",
			"set chassis cluster redundancy-group 0 node 0 priority 200",
			"set chassis cluster redundancy-group 1 node 0 priority 200",
			"set interfaces reth1 redundant-ether-options redundancy-group 1",
			"set interfaces reth1 unit 0 family inet address 10.0.1.1/24",
			"set interfaces ge-0/0/0 gigether-options redundant-parent reth1",
			"set security ike gateway gw-rg1 address 198.51.100.1",
			"set security ike gateway gw-rg1 external-interface reth1.0",
			"set security ipsec vpn vpn-rg1 ike gateway gw-rg1",
			"set security ipsec vpn vpn-rg1 pre-shared-key secret-v1",
			"set security ipsec vpn vpn-rg1 bind-interface st0",
			"set security ipsec vpn vpn-rg1 establish-tunnels immediately",
			"set security ipsec vpn vpn-rg1 traffic-selector ts1 local-ip 10.10.1.0/24",
			"set security ipsec vpn vpn-rg1 traffic-selector ts1 remote-ip 10.20.1.0/24",
			"set security ipsec vpn vpn-rg1 traffic-selector ts2 local-ip 10.10.2.0/24",
			"set security ipsec vpn vpn-rg1 traffic-selector ts2 remote-ip 10.20.2.0/24",
		}
		msStore := testStoreWithSetConfig(t, lines)
		msCfg := msStore.ActiveConfig()
		msCM := cluster.NewManager(0, 1)
		msCM.UpdateConfig(msCfg.Chassis.Cluster)
		msCM.SetGroupStateForTesting(0, cluster.StatePrimary)
		msCM.SetGroupStateForTesting(1, cluster.StatePrimary)

		rec := &swanctlCalls19272{
			listSAs: "gw-rg1: #1, CONNECTING, IKEv2, 1111_i* 0000_r\n  local  '10.0.1.1' @ 10.0.1.1[500]\n  remote '198.51.100.1' @ 198.51.100.1[500]\n",
		}
		mgr := ipsec.NewWithConfigDir(t.TempDir())
		mgr.SetSwanctlForTesting(rec.run)

		msSS := cluster.NewSessionSync(":0", "", nil)
		msSS.SetPeerIPsecSAsForTesting([]string{"vpn-rg1-ts1", "vpn-rg1-ts2"})

		msD := &Daemon{
			cluster:     msCM,
			store:       msStore,
			sessionSync: msSS,
			ipsec:       mgr,
		}
		msD.reinitiateIPsecSAsForRG(1)

		if gotTerm := rec.terminated(); !reflect.DeepEqual(gotTerm, []string{"gw-rg1"}) {
			t.Fatalf("gateway-named CONNECTING SA must be terminated exactly once, got %v", gotTerm)
		}
		if gotInit := rec.initiated(); !reflect.DeepEqual(gotInit, []string{"vpn-rg1-ts1", "vpn-rg1-ts2"}) {
			t.Fatalf("both children must be initiated after single gateway terminate, got %v", gotInit)
		}
	})
}

func TestClearIPsecForResetSerializesWithReconcile19272(t *testing.T) {
	oldStatePath := resetIPsecStatePath
	resetIPsecStatePath = filepath.Join(t.TempDir(), "ipsec-conn-state.json")
	t.Cleanup(func() { resetIPsecStatePath = oldStatePath })

	store := haImmediateStore19272(t, "secret-v1")
	cfg := store.ActiveConfig()
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	cm.SetGroupStateForTesting(1, cluster.StateSecondary)
	cm.SetGroupStateForTesting(2, cluster.StateSecondary)

	dir := t.TempDir()
	inFlight := make(chan struct{})
	release := make(chan struct{})
	var blockOnce sync.Once
	var blockLoad sync.Mutex
	shouldBlock := false

	mgr := ipsec.NewWithConfigDir(dir)
	mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--load-all" {
			blockLoad.Lock()
			blk := shouldBlock
			blockLoad.Unlock()
			if blk {
				blockOnce.Do(func() { close(inFlight) })
				<-release
			}
		}
		return nil, nil
	})

	d := &Daemon{
		cluster: cm,
		store:   store,
		ipsec:   mgr,
	}
	if err := d.applyIPsecTracked(cfg); err != nil {
		t.Fatalf("initial applyIPsecTracked: %v", err)
	}
	confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
	if _, err := os.Stat(confPath); err != nil {
		t.Fatalf("expected xpf.conf after initial apply: %v", err)
	}

	// Start an RG1 promotion reconcile that blocks mid-reload under ipsecApplyMu.
	blockLoad.Lock()
	shouldBlock = true
	blockLoad.Unlock()
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	reconcileDone := make(chan struct{})
	go func() {
		defer close(reconcileDone)
		d.reconcileClusterIPsecNow()
	}()

	select {
	case <-inFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("reconcileClusterIPsecNow did not enter --load-all")
	}

	// Enter factory reset and launch clearIPsecForReset: it must block behind
	// ipsecApplyMu until the in-flight reconcile drains, never racing Clear().
	d.enterResetGeneration()
	clearDone := make(chan error, 1)
	go func() {
		clearDone <- d.clearIPsecForReset()
	}()

	select {
	case err := <-clearDone:
		t.Fatalf("clearIPsecForReset finished while reconcile still held ipsecApplyMu (err=%v)", err)
	case <-time.After(80 * time.Millisecond):
	}

	// Release the in-flight reconcile: clearIPsecForReset runs next and removes
	// xpf.conf cleanly.
	blockLoad.Lock()
	shouldBlock = false
	blockLoad.Unlock()
	close(release)

	<-reconcileDone
	if err := <-clearDone; err != nil {
		t.Fatalf("clearIPsecForReset: %v", err)
	}
	if _, err := os.Stat(confPath); !os.IsNotExist(err) {
		t.Fatalf("xpf.conf must be removed after clearIPsecForReset, stat err=%v", err)
	}
	d.ipsecApplyMu.Lock()
	if d.ipsecLastAppliedCfg != nil || d.ipsecLastAppliedPassive != nil || d.ipsecLastAppliedValid {
		d.ipsecApplyMu.Unlock()
		t.Fatalf("clearIPsecForReset must clear applied cache, got cfg=%v passive=%v valid=%v",
			d.ipsecLastAppliedCfg, d.ipsecLastAppliedPassive, d.ipsecLastAppliedValid)
	}
	d.ipsecApplyMu.Unlock()

	// Any subsequent reconcile after reset must exit immediately and never
	// recreate xpf.conf (#5281/#10769).
	d.reconcileClusterIPsecNow()
	if _, err := os.Stat(confPath); !os.IsNotExist(err) {
		t.Fatalf("post-reset reconcileClusterIPsecNow must not recreate xpf.conf, stat err=%v", err)
	}
}

func TestReconcileClusterIPsecDoesNotPrematurelyLoadUnappliedCommit19272(t *testing.T) {
	store1 := haImmediateStore19272(t, "secret-v1")
	cfg1 := store1.ActiveConfig()
	store2 := haImmediateStore19272(t, "secret-v2")
	cfg2 := store2.ActiveConfig()

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg1.Chassis.Cluster)
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	cm.SetGroupStateForTesting(1, cluster.StateSecondary)
	cm.SetGroupStateForTesting(2, cluster.StateSecondary)

	dir := t.TempDir()
	rec := &swanctlCalls19272{}
	mgr := ipsec.NewWithConfigDir(dir)
	mgr.SetSwanctlForTesting(rec.run)

	d := &Daemon{
		cluster: cm,
		store:   store1,
		ipsec:   mgr,
	}
	if err := d.applyIPsecTracked(cfg1); err != nil {
		t.Fatalf("initial applyIPsecTracked(cfg1): %v", err)
	}

	// Simulate applyConfigLocked Steps 1-5: store already exposes cfg2
	// ("secret-v2"), before Step 6 reaches applyIPsecTracked(cfg2).
	d.store = store2

	// RG1 promotes before Step 6 runs: reconcileClusterIPsecNow MUST reconcile
	// only the already-applied cfg1 ("secret-v1"), never prematurely loading cfg2.
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	d.reconcileClusterIPsecNow()

	confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
	sections := swanctlSectionSettings19272(t, confPath)
	assertConnActive19272(t, sections, "gw-rg1", "vpn-rg1")
	if got := sections["secrets.ike-gw-rg1"]["secret"]; got != `"secret-v1"` {
		t.Fatalf("reconcileClusterIPsecNow prematurely loaded unapplied commit: secret=%s, want \"secret-v1\"", got)
	}
	d.ipsecApplyMu.Lock()
	lastCfg := d.ipsecLastAppliedCfg
	d.ipsecApplyMu.Unlock()
	if lastCfg != cfg1 {
		t.Fatalf("ipsecLastAppliedCfg drifted to unapplied commit")
	}

	// Now Step 6 applies cfg2 while gw-rg1 has a live SA: prevConnHashes was NOT
	// prematurely advanced, so Step 6 still detects the secret rotation,
	// terminates gw-rg1, writes secret-v2, and re-initiates vpn-rg1.
	rec.mu.Lock()
	rec.calls = nil
	rec.listSAs = "gw-rg1: #1, ESTABLISHED, IKEv2, 1111_i* 2222_r\n  vpn-rg1: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128\n"
	rec.mu.Unlock()

	if err := d.applyIPsecTracked(cfg2); err != nil {
		t.Fatalf("Step 6 applyIPsecTracked(cfg2): %v", err)
	}
	sections = swanctlSectionSettings19272(t, confPath)
	if got := sections["secrets.ike-gw-rg1"]["secret"]; got != `"secret-v2"` {
		t.Fatalf("Step 6 applyIPsecTracked(cfg2) secret=%s, want \"secret-v2\"", got)
	}
	if got := rec.terminated(); !reflect.DeepEqual(got, []string{"gw-rg1"}) {
		t.Fatalf("Step 6 apply must detect cfg2 change and terminate gw-rg1, got %v", got)
	}
	if got := rec.initiated(); !reflect.DeepEqual(got, []string{"vpn-rg1"}) {
		t.Fatalf("Step 6 apply must reinitiate vpn-rg1, got %v", got)
	}
}

func TestPromotionWithSASyncSkipsDoubleInitiateForFreshlyActivatedImmediate19272(t *testing.T) {
	lines := []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster node 0",
		"set chassis cluster authentication-key test-cluster-psk-19272",
		"set chassis cluster ipsec-session-synchronization",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster redundancy-group 0 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 unit 0 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/0 gigether-options redundant-parent reth1",
		"set security ike gateway gw-imm address 198.51.100.1",
		"set security ike gateway gw-imm external-interface reth1.0",
		"set security ike gateway gw-traffic address 198.51.100.2",
		"set security ike gateway gw-traffic external-interface reth1.0",
		"set security ipsec vpn vpn-imm ike gateway gw-imm",
		"set security ipsec vpn vpn-imm pre-shared-key secret-imm",
		"set security ipsec vpn vpn-imm bind-interface st0",
		"set security ipsec vpn vpn-imm establish-tunnels immediately",
		"set security ipsec vpn vpn-traffic ike gateway gw-traffic",
		"set security ipsec vpn vpn-traffic pre-shared-key secret-traffic",
		"set security ipsec vpn vpn-traffic bind-interface st1",
		"set security ipsec vpn vpn-traffic establish-tunnels on-traffic",
	}
	store := testStoreWithSetConfig(t, lines)
	cfg := store.ActiveConfig()
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	cm.SetGroupStateForTesting(1, cluster.StateSecondary)

	dir := t.TempDir()
	rec := &swanctlCalls19272{}
	mgr := ipsec.NewWithConfigDir(dir)
	mgr.SetSwanctlForTesting(rec.run)

	ss := cluster.NewSessionSync(":0", "", nil)
	// Peer advertises both the immediately VPN and the on-traffic VPN on RG1.
	ss.SetPeerIPsecSAsForTesting([]string{"vpn-imm", "vpn-traffic"})

	d := &Daemon{
		cluster:     cm,
		store:       store,
		sessionSync: ss,
		ipsec:       mgr,
	}
	if err := d.applyIPsecTracked(cfg); err != nil {
		t.Fatalf("initial standby applyIPsecTracked: %v", err)
	}

	// Promote RG1: simulate charon already holding a brand-new CONNECTING SA
	// for gw-imm started by `swanctl --load-all`. The immediately-following
	// SA-sync pass must NOT force-terminate gw-imm or double-initiate vpn-imm,
	// while still initiating vpn-traffic (on-traffic).
	rec.mu.Lock()
	rec.calls = nil
	rec.listSAs = "gw-imm: #1, CONNECTING, IKEv2, 1111_i* 0000_r\n  local  '10.0.1.1' @ 10.0.1.1[500]\n  remote '198.51.100.1' @ 198.51.100.1[500]\n"
	rec.mu.Unlock()

	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	d.applyRethServicesForRG(1)

	waitFor15194(t, "vpn-traffic initiated on RG1 promotion", func() bool {
		return len(rec.initiated()) >= 1
	})
	time.Sleep(50 * time.Millisecond)

	confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
	sections := swanctlSectionSettings19272(t, confPath)
	if got := sections["connections.gw-imm"]["keyingtries"]; got != "0" {
		t.Errorf("gw-imm.keyingtries = %q, want 0", got)
	}
	if got := sections["connections.gw-imm.children.vpn-imm"]["start_action"]; got != "trap|start" {
		t.Errorf("vpn-imm.start_action = %q, want trap|start", got)
	}
	if got := sections["connections.gw-traffic.children.vpn-traffic"]["start_action"]; got != "trap" {
		t.Errorf("vpn-traffic.start_action = %q, want trap", got)
	}
	if got := rec.terminated(); len(got) != 0 {
		t.Fatalf("promotion must not force-terminate freshly activated gw-imm SA, got terminate=%v", got)
	}
	if got := rec.initiated(); !reflect.DeepEqual(got, []string{"vpn-traffic"}) {
		t.Fatalf("promotion SA-sync must initiate only vpn-traffic (skipping freshly activated vpn-imm), got initiate=%v", got)
	}
}
