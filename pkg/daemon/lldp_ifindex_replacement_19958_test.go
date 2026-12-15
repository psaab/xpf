package daemon

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lldp"
)

// #19958: Replacing an already-resolved interface under the same name with a
// new numeric ifindex (e.g. recreated VLAN/veth, 7 -> 9) without an observed
// absence interval must trigger a single rebind on unchanged reconciliation in
// both named and wildcard modes, while an inconclusive lookup error must not
// cause churn.
func TestReconcileLLDPReplacementIfIndexNamedMode19958(t *testing.T) {
	var mu sync.Mutex
	ifIdx := 7
	lookupErr := error(nil)

	lldp.SetInterfaceByNameForTesting(func(name string) (*net.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		if lookupErr != nil {
			return nil, lookupErr
		}
		if name == "ge-0-0-0" {
			return &net.Interface{Index: ifIdx, Name: name}, nil
		}
		return nil, errors.New("no such interface: " + name)
	})
	lldp.StubIfSessionForTesting(true, nil)
	t.Cleanup(func() {
		lldp.SetInterfaceByNameForTesting(nil)
		lldp.StubIfSessionForTesting(false, nil)
	})

	mgr := lldp.New()
	t.Cleanup(mgr.Stop)
	d := &Daemon{lldpMgr: mgr, daemonCtx: context.Background()}

	cfg := lldpCfg(false, "ge-0/0/0")
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 1 {
		t.Fatalf("initial ApplyCount=%d want 1", got)
	}
	bindings := mgr.SessionBindings()
	if len(bindings) != 1 || bindings[0].KernelName != "ge-0-0-0" || bindings[0].IfIndex != 7 {
		t.Fatalf("initial bindings=%+v, want [{ge-0-0-0 7}]", bindings)
	}

	// Stable index: no churn.
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 1 {
		t.Fatalf("stable reconcile churned: ApplyCount=%d want 1", got)
	}

	// Transient inconclusive lookup failure: must not bounce the live session.
	mu.Lock()
	lookupErr = errors.New("transient lookup failure")
	mu.Unlock()
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 1 {
		t.Fatalf("inconclusive lookup caused churn: ApplyCount=%d want 1", got)
	}

	// Confirmed replacement under the same name with new ifindex 9: must
	// rebind exactly once.
	mu.Lock()
	lookupErr = nil
	ifIdx = 9
	mu.Unlock()
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 2 {
		t.Fatalf("replacement ifindex 7->9 did not rebind: ApplyCount=%d want 2", got)
	}
	bindings = mgr.SessionBindings()
	if len(bindings) != 1 || bindings[0].KernelName != "ge-0-0-0" || bindings[0].IfIndex != 9 {
		t.Fatalf("rebound bindings=%+v, want [{ge-0-0-0 9}]", bindings)
	}

	// Steady state at index 9: no repeated churn.
	for range 3 {
		d.reconcileLLDP(cfg)
	}
	if got := mgr.ApplyCount(); got != 2 {
		t.Fatalf("post-rebind steady state churned: ApplyCount=%d want 2", got)
	}
}

func TestReconcileLLDPReplacementIfIndexWildcardMode19958(t *testing.T) {
	var mu sync.Mutex
	ifIdx := 7
	lookupErr := error(nil)

	lldp.SetInterfacesForTesting(func() ([]net.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		return []net.Interface{{Index: ifIdx, Name: "ge-0-0-0"}}, nil
	})
	lldp.SetInterfaceByNameForTesting(func(name string) (*net.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		if lookupErr != nil {
			return nil, lookupErr
		}
		if name == "ge-0-0-0" {
			return &net.Interface{Index: ifIdx, Name: name}, nil
		}
		return nil, errors.New("no such interface: " + name)
	})
	lldp.StubIfSessionForTesting(true, nil)
	t.Cleanup(func() {
		lldp.SetInterfacesForTesting(nil)
		lldp.SetInterfaceByNameForTesting(nil)
		lldp.StubIfSessionForTesting(false, nil)
	})

	mgr := lldp.New()
	t.Cleanup(mgr.Stop)
	d := &Daemon{lldpMgr: mgr, daemonCtx: context.Background()}

	cfg := lldpCfgIfaces14617(config.LLDPInterface{Name: "all"})
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 1 {
		t.Fatalf("initial wildcard ApplyCount=%d want 1", got)
	}

	// Inconclusive lookup error: no churn even though wildcard mode is active.
	mu.Lock()
	lookupErr = errors.New("inconclusive")
	mu.Unlock()
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 1 {
		t.Fatalf("inconclusive lookup under wildcard churned: ApplyCount=%d want 1", got)
	}

	// Same name list ("ge-0-0-0"), new index 9 -> must rebind once.
	mu.Lock()
	lookupErr = nil
	ifIdx = 9
	mu.Unlock()
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 2 {
		t.Fatalf("wildcard replacement 7->9 did not rebind: ApplyCount=%d want 2", got)
	}
	bindings := mgr.SessionBindings()
	if len(bindings) != 1 || bindings[0].IfIndex != 9 {
		t.Fatalf("wildcard rebound bindings=%+v, want ifindex 9", bindings)
	}

	// Stable at index 9: no churn.
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 2 {
		t.Fatalf("wildcard steady state churned: ApplyCount=%d want 2", got)
	}
}
