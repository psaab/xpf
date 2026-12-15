package daemon

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lldp"
)

// #19957: Under `interface all`, Apply enumerates host interfaces at T1 and
// starts sessions from that set. Previously reconcileLLDP resampled
// ManagedInterfaceNames() at T2 after Apply returned, so an interface B that
// appeared in (T1, T2) landed in d.lldpManagedNames without ever starting a
// session, causing later unchanged reconciles to skip rebuilding forever.
func TestReconcileLLDPWildcardMidApplyAppearance19957(t *testing.T) {
	var mu sync.Mutex
	enumCalls := 0
	enumErr := error(nil)
	// Call 1 (during Apply expansion) sees only ge-0-0-0 and disabled fxp0.
	// Call 2+ (after expansion) sees ge-0-0-1 as well.
	inventoryAfterFirst := []string{"ge-0-0-0", "ge-0-0-1", "fxp0"}
	present := map[string]int{
		"ge-0-0-0": 10,
		"ge-0-0-1": 11,
		"fxp0":     12,
	}

	lldp.SetInterfacesForTesting(func() ([]net.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		enumCalls++
		if enumErr != nil {
			return nil, enumErr
		}
		names := inventoryAfterFirst
		if enumCalls == 1 {
			names = []string{"ge-0-0-0", "fxp0"}
		}
		out := make([]net.Interface, 0, len(names))
		for _, n := range names {
			out = append(out, net.Interface{Index: present[n], Name: n})
		}
		return out, nil
	})
	lldp.SetInterfaceByNameForTesting(func(name string) (*net.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		if idx, ok := present[name]; ok {
			return &net.Interface{Index: idx, Name: name}, nil
		}
		return nil, errors.New("no such interface: " + name)
	})
	var opened []string
	lldp.StubIfSessionForTesting(true, func(iface *net.Interface) {
		mu.Lock()
		opened = append(opened, iface.Name)
		mu.Unlock()
	})
	t.Cleanup(func() {
		lldp.SetInterfacesForTesting(nil)
		lldp.SetInterfaceByNameForTesting(nil)
		lldp.StubIfSessionForTesting(false, nil)
	})

	mgr := lldp.New()
	t.Cleanup(mgr.Stop)
	d := &Daemon{lldpMgr: mgr, daemonCtx: context.Background()}

	cfg := lldpCfgIfaces14617(
		config.LLDPInterface{Name: "all"},
		config.LLDPInterface{Name: "fxp0", Disable: true},
	)

	// Reconcile 1: Apply enumerates once (ge-0-0-0 + disabled fxp0) and must
	// NOT resample post-Apply.
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 1 {
		t.Fatalf("ApplyCount=%d want 1", got)
	}
	mu.Lock()
	callsAfterFirst := enumCalls
	mu.Unlock()
	if callsAfterFirst != 1 {
		t.Fatalf("first reconcile enumerated host interfaces %d times, want 1 (must not resample post-Apply)", callsAfterFirst)
	}
	if !slices.Equal(d.lldpManagedNames, []string{"ge-0-0-0"}) {
		t.Fatalf("baseline d.lldpManagedNames=%v, want [ge-0-0-0] (disabled fxp0 excluded, late ge-0-0-1 absent)", d.lldpManagedNames)
	}
	bindings := mgr.SessionBindings()
	if len(bindings) != 1 || bindings[0].KernelName != "ge-0-0-0" {
		t.Fatalf("active sessions after reconcile 1 = %+v, want only ge-0-0-0", bindings)
	}

	// Reconcile 2 (unchanged config): live inventory now includes ge-0-0-1, so
	// recovery must fire once and start ge-0-0-1 while still excluding fxp0.
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 2 {
		t.Fatalf("unchanged reconcile after mid-Apply appearance: ApplyCount=%d, want 2", got)
	}
	if !slices.Equal(d.lldpManagedNames, []string{"ge-0-0-0", "ge-0-0-1"}) {
		t.Fatalf("baseline after recovery = %v, want [ge-0-0-0 ge-0-0-1]", d.lldpManagedNames)
	}
	bindings = mgr.SessionBindings()
	var activeNames []string
	for _, b := range bindings {
		activeNames = append(activeNames, b.KernelName)
	}
	slices.Sort(activeNames)
	if !slices.Equal(activeNames, []string{"ge-0-0-0", "ge-0-0-1"}) {
		t.Fatalf("active sessions after recovery = %v, want [ge-0-0-0 ge-0-0-1]", activeNames)
	}

	// Reconcile 3 (unchanged config, stable inventory): must not churn.
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 2 {
		t.Fatalf("stable wildcard generation churned: ApplyCount=%d, want 2", got)
	}

	// Disabled interface disappearing/reappearing must not churn either.
	mu.Lock()
	inventoryAfterFirst = []string{"ge-0-0-0", "ge-0-0-1"}
	mu.Unlock()
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 2 {
		t.Fatalf("disabled-interface removal caused wildcard churn: ApplyCount=%d, want 2", got)
	}

	// Transient enumeration error must not churn a converged generation.
	mu.Lock()
	enumErr = errors.New("transient netlink dump error")
	mu.Unlock()
	d.reconcileLLDP(cfg)
	if got := mgr.ApplyCount(); got != 2 {
		t.Fatalf("inconclusive enumeration error caused churn: ApplyCount=%d, want 2", got)
	}
}
