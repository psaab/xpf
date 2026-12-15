package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/ipsec"
)

const listConnsHA19883 = "" +
	"list-conn event {gw-rg1 {local_addrs=[10.0.1.1] remote_addrs=[198.51.100.1] " +
	"version=IKEv1/2 local-1 {class=pre-shared key groups=[] certs=[]} " +
	"remote-1 {class=pre-shared key groups=[] certs=[]} " +
	"children {vpn-rg1 {mode=TUNNEL local-ts=[0.0.0.0/0,::/0] remote-ts=[0.0.0.0/0,::/0]}}}}\n" +
	"list-conn event {gw-rg2 {local_addrs=[10.0.2.1] remote_addrs=[198.51.100.2] " +
	"version=IKEv1/2 local-1 {class=pre-shared key groups=[] certs=[]} " +
	"remote-1 {class=pre-shared key groups=[] certs=[]} " +
	"children {vpn-rg2 {mode=TUNNEL local-ts=[0.0.0.0/0,::/0] remote-ts=[0.0.0.0/0,::/0]}}}}\n" +
	"list-conn event {gw-plain {local_addrs=[10.0.3.1] remote_addrs=[198.51.100.3] " +
	"version=IKEv1/2 local-1 {class=pre-shared key groups=[] certs=[]} " +
	"remote-1 {class=pre-shared key groups=[] certs=[]} " +
	"children {vpn-plain {mode=TUNNEL local-ts=[0.0.0.0/0,::/0] remote-ts=[0.0.0.0/0,::/0]}}}}\n"

// TestReconcileClusterIPsecRetainsProvenCandidate19883 pins #19883:
// when applyIPsecTracked(B) receives a --load-all error after charon provably
// loaded candidate B (marker + connection listing match B), Loaded stays
// unfired and the error still propagates, yet HA reconciliation updates its
// last-applied pointer to B so a subsequent RG transition reconciles B instead
// of reverting xpf.conf back to prior generation A.
func TestReconcileClusterIPsecRetainsProvenCandidate19883(t *testing.T) {
	storeA := haImmediateStore19272(t, "secret-A-19883")
	cfgA := storeA.ActiveConfig()
	storeB := haImmediateStore19272(t, "secret-B-19883")
	cfgB := storeB.ActiveConfig()

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfgA.Chassis.Cluster)
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	cm.SetGroupStateForTesting(1, cluster.StateSecondary)
	cm.SetGroupStateForTesting(2, cluster.StateSecondary)

	dir := t.TempDir()
	confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
	ch := &charon9641{dir: dir, conns: listConnsHA19883}
	mgr := ipsec.NewWithConfigDir(dir)
	mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "--load-all" {
			ch.loadFile(t)
			if ch.loadErr != nil {
				return []byte("spurious exit status 1 after load"), ch.loadErr
			}
			return nil, nil
		}
		return ch.swanctl(args...)
	})

	d := &Daemon{
		cluster: cm,
		store:   storeA,
		ipsec:   mgr,
	}
	if err := d.applyIPsecTracked(cfgA); err != nil {
		t.Fatalf("initial applyIPsecTracked(A): %v", err)
	}

	// Switch store to B and inject a --load-all error where charon STILL loaded
	// B (marker + listed conns prove B).
	d.store = storeB
	loadErr := errors.New("swanctl --load-all returned error after loading B")
	ch.loadErr = loadErr
	err := d.applyIPsecTracked(cfgB)
	if !errors.Is(err, loadErr) {
		t.Fatalf("applyIPsecTracked(B) err = %v, want %v", err, loadErr)
	}
	if got := d.ipsecLoadedCfg.Load(); got != nil {
		t.Fatalf("ipsecLoadedCfg must remain nil when Loaded hook stays unfired on error, got %p", got)
	}
	d.ipsecApplyMu.Lock()
	lastCfg := d.ipsecLastAppliedCfg
	d.ipsecApplyMu.Unlock()
	if lastCfg != cfgB {
		t.Fatalf("ipsecLastAppliedCfg = %p, want proven candidate B (%p)", lastCfg, cfgB)
	}

	// Clear the injected load error and promote RG1: reconcileClusterIPsecNow
	// MUST reconcile B ("secret-B-19883") and activate gw-rg1, NEVER reverting
	// to A ("secret-A-19883").
	ch.loadErr = nil
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	d.reconcileClusterIPsecNow()

	sections := swanctlSectionSettings19272(t, confPath)
	assertConnActive19272(t, sections, "gw-rg1", "vpn-rg1")
	if got := sections["secrets.ike-gw-rg1"]["secret"]; got != `"secret-B-19883"` {
		t.Fatalf("RG reconcile overwrote proven B with stale A: secret=%s, want \"secret-B-19883\"", got)
	}
}

// TestReconcileClusterIPsecPreservesPriorWhenCandidateUnproven19883 verifies
// that prior-proven rollback, unreachable charon (unproven candidate), and RG
// events before IPsec apply step all conservatively retain A.
func TestReconcileClusterIPsecPreservesPriorWhenCandidateUnproven19883(t *testing.T) {
	t.Run("prior-proven failure retains A", func(t *testing.T) {
		storeA := haImmediateStore19272(t, "secret-A-prior")
		cfgA := storeA.ActiveConfig()
		storeB := haImmediateStore19272(t, "secret-B-rejected")
		cfgB := storeB.ActiveConfig()

		cm := cluster.NewManager(0, 1)
		cm.UpdateConfig(cfgA.Chassis.Cluster)
		cm.SetGroupStateForTesting(0, cluster.StatePrimary)
		cm.SetGroupStateForTesting(1, cluster.StateSecondary)
		cm.SetGroupStateForTesting(2, cluster.StateSecondary)

		dir := t.TempDir()
		confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
		ch := &charon9641{dir: dir, conns: listConnsHA19883}
		mgr := ipsec.NewWithConfigDir(dir)
		mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--load-all" {
				if ch.loadErr != nil {
					// Charon kept A's marker and connections (did NOT load B).
					return []byte("reload failed"), ch.loadErr
				}
				ch.loadFile(t)
				return nil, nil
			}
			return ch.swanctl(args...)
		})

		d := &Daemon{cluster: cm, store: storeA, ipsec: mgr}
		if err := d.applyIPsecTracked(cfgA); err != nil {
			t.Fatalf("apply A: %v", err)
		}

		d.store = storeB
		ch.loadErr = errors.New("charon rejected B")
		if err := d.applyIPsecTracked(cfgB); err == nil {
			t.Fatal("apply B should fail")
		}

		d.ipsecApplyMu.Lock()
		lastCfg := d.ipsecLastAppliedCfg
		d.ipsecApplyMu.Unlock()
		if lastCfg != cfgA {
			t.Fatalf("prior-proven failure must retain A (%p), got %p", cfgA, lastCfg)
		}

		ch.loadErr = nil
		cm.SetGroupStateForTesting(1, cluster.StatePrimary)
		d.reconcileClusterIPsecNow()

		sections := swanctlSectionSettings19272(t, confPath)
		if got := sections["secrets.ike-gw-rg1"]["secret"]; got != `"secret-A-prior"` {
			t.Fatalf("prior-proven RG reconcile secret=%s, want \"secret-A-prior\"", got)
		}
	})

	t.Run("unreachable charon (unproven candidate) retains A", func(t *testing.T) {
		storeA := haImmediateStore19272(t, "secret-A-unreach")
		cfgA := storeA.ActiveConfig()
		storeB := haImmediateStore19272(t, "secret-B-unreach")
		cfgB := storeB.ActiveConfig()

		cm := cluster.NewManager(0, 1)
		cm.UpdateConfig(cfgA.Chassis.Cluster)
		cm.SetGroupStateForTesting(0, cluster.StatePrimary)
		cm.SetGroupStateForTesting(1, cluster.StateSecondary)
		cm.SetGroupStateForTesting(2, cluster.StateSecondary)

		dir := t.TempDir()
		confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
		ch := &charon9641{dir: dir, conns: listConnsHA19883}
		mgr := ipsec.NewWithConfigDir(dir)
		mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--load-all" {
				if ch.loadErr != nil {
					return []byte("vici socket down"), ch.loadErr
				}
				ch.loadFile(t)
				return nil, nil
			}
			return ch.swanctl(args...)
		})

		d := &Daemon{cluster: cm, store: storeA, ipsec: mgr}
		if err := d.applyIPsecTracked(cfgA); err != nil {
			t.Fatalf("apply A: %v", err)
		}

		d.store = storeB
		ch.loadErr = errors.New("connecting to vici failed")
		ch.listErr = errors.New("connecting to vici failed")
		if err := d.applyIPsecTracked(cfgB); err == nil {
			t.Fatal("apply B with unreachable charon should fail")
		}

		d.ipsecApplyMu.Lock()
		lastCfg := d.ipsecLastAppliedCfg
		d.ipsecApplyMu.Unlock()
		if lastCfg != cfgA {
			t.Fatalf("unreachable charon must not treat unproven B as proven; got %p want A (%p)", lastCfg, cfgA)
		}
		// Ensure B bytes were written before recovery check, then clear errors and reconcile.
		if _, err := os.Stat(confPath); err != nil {
			t.Fatalf("stat confPath: %v", err)
		}
		ch.loadErr = nil
		ch.listErr = nil
		cm.SetGroupStateForTesting(1, cluster.StatePrimary)
		d.reconcileClusterIPsecNow()

		sections := swanctlSectionSettings19272(t, confPath)
		if got := sections["secrets.ike-gw-rg1"]["secret"]; got != `"secret-A-unreach"` {
			t.Fatalf("unproven-candidate RG reconcile secret=%s, want \"secret-A-unreach\"", got)
		}
	})

	t.Run("RG event before IPsec apply step retains A", func(t *testing.T) {
		storeA := haImmediateStore19272(t, "secret-A-preapply")
		cfgA := storeA.ActiveConfig()
		storeB := haImmediateStore19272(t, "secret-B-preapply")

		cm := cluster.NewManager(0, 1)
		cm.UpdateConfig(cfgA.Chassis.Cluster)
		cm.SetGroupStateForTesting(0, cluster.StatePrimary)
		cm.SetGroupStateForTesting(1, cluster.StateSecondary)
		cm.SetGroupStateForTesting(2, cluster.StateSecondary)

		dir := t.TempDir()
		confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
		ch := &charon9641{dir: dir, conns: listConnsHA19883}
		mgr := ipsec.NewWithConfigDir(dir)
		mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--load-all" {
				ch.loadFile(t)
				return nil, nil
			}
			return ch.swanctl(args...)
		})

		d := &Daemon{cluster: cm, store: storeA, ipsec: mgr}
		if err := d.applyIPsecTracked(cfgA); err != nil {
			t.Fatalf("apply A: %v", err)
		}

		// Store promotes B before applyConfigLocked reaches the IPsec apply step;
		// an overlapping RG event must still reconcile A, never unproven B.
		d.store = storeB
		cm.SetGroupStateForTesting(1, cluster.StatePrimary)
		d.reconcileClusterIPsecNow()

		d.ipsecApplyMu.Lock()
		lastCfg := d.ipsecLastAppliedCfg
		d.ipsecApplyMu.Unlock()
		if lastCfg != cfgA {
			t.Fatalf("RG event before IPsec apply step must retain A (%p), got %p", cfgA, lastCfg)
		}
		sections := swanctlSectionSettings19272(t, confPath)
		assertConnActive19272(t, sections, "gw-rg1", "vpn-rg1")
		if got := sections["secrets.ike-gw-rg1"]["secret"]; got != `"secret-A-preapply"` {
			t.Fatalf("pre-apply RG reconcile secret=%s, want \"secret-A-preapply\"", got)
		}
	})
}
