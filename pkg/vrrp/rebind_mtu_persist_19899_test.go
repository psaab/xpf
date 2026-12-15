package vrrp

import (
	"errors"
	"net"
	"testing"
)

// #19899: after ifindex drift is observed, an MTU capacity rejection during
// replacement construction must NOT lose rebind state when a subsequent probe
// fails transiently. Typed pending-rebind state must keep readiness false until
// either the original binding is re-verified or replacement completes.

func TestIfindexDriftMTUFailurePersistsAcrossProbeError_19899(t *testing.T) {
	m, rec := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	const iface = "reth19899"
	// 80 IPv6 VIPs: advert is 40 + 8 + 16*(80+1) = 1344 bytes — legal on MTU
	// 1500, exceeds MTU 1280.
	vips := make([]string, 80)
	for i := range vips {
		vips[i] = capacityBoundaryVIP(true, i+1)
	}
	if err := checkAdvertCapacityForMTU(vips, 1500); err != nil {
		t.Fatalf("precondition: 80 IPv6 VIPs must fit in MTU 1500: %v", err)
	}
	if err := checkAdvertCapacityForMTU(vips, 1280); err == nil {
		t.Fatal("precondition: 80 IPv6 VIPs must exceed MTU 1280")
	}

	key := instanceKey{iface: iface, groupID: 101}
	orig := newInstance(Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		Preempt:          true,
		VirtualAddresses: vips,
	}, &net.Interface{Name: iface, Index: 1, MTU: 1500}, m.eventCh, nil)
	m.mu.Lock()
	m.instances[key] = orig
	m.mu.Unlock()

	desired := []*Instance{{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		Preempt:          true,
		VirtualAddresses: vips,
	}}

	// Step 1: initial steady state is ready.
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 1, MTU: 1500}, nil
	}
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("step 1 UpdateInstances: %v", err)
	}
	if ready, reasons := m.RGVRRPReady(1, true); !ready {
		t.Fatalf("step 1 RGVRRPReady = false, want true: %v", reasons)
	}

	// Step 2: ifindex drifts to 2, but recreated link has too-small MTU 1280.
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 2, MTU: 1280}, nil
	}
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("step 2 UpdateInstances: %v", err)
	}
	if ready, _ := m.RGVRRPReady(1, true); ready {
		t.Fatal("step 2: RGVRRPReady must be false after drift + MTU rejection")
	}
	m.mu.RLock()
	stillOrig := m.instances[key] == orig
	m.mu.RUnlock()
	if !stillOrig {
		t.Fatal("step 2: original instance should be retained after MTU rejection")
	}

	// Step 3: subsequent transient probe error MUST NOT erase rebind debt.
	m.resolveIface = func(string) (*net.Interface, error) {
		return nil, errors.New("transient netlink probe error")
	}
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("step 3 UpdateInstances: %v", err)
	}
	if ready, reasons := m.RGVRRPReady(1, true); ready {
		t.Fatalf("step 3: RGVRRPReady falsely reported true after transient probe error following MTU rejection (reasons=%v)", reasons)
	}

	// Step 4: recreated link returns with valid MTU 1500 -> rebind succeeds and readiness recovers.
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 2, MTU: 1500}, nil
	}
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("step 4 UpdateInstances: %v", err)
	}
	if ready, reasons := m.RGVRRPReady(1, true); !ready {
		t.Fatalf("step 4: RGVRRPReady = false after successful rebind: %v", reasons)
	}
	m.mu.RLock()
	rebound := m.instances[key]
	m.mu.RUnlock()
	if rebound == orig || rebound.iface.Index != 2 {
		t.Fatalf("step 4: instance not replaced with ifindex 2 (same=%v idx=%d)",
			rebound == orig, rebound.iface.Index)
	}
	if _, run, stop := rec.snapshot(); run != 1 || stop != 1 {
		t.Fatalf("expected 1 replacement run and 1 old stop, got run=%d stop=%d", run, stop)
	}
}

func TestIfindexDriftMTUFailureClearsWhenOriginalBindingVerified_19899(t *testing.T) {
	m, rec := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	const iface = "reth19899-orig"
	vips := make([]string, 80)
	for i := range vips {
		vips[i] = capacityBoundaryVIP(true, i+1)
	}
	key := instanceKey{iface: iface, groupID: 101}
	orig := newInstance(Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		Preempt:          true,
		VirtualAddresses: vips,
	}, &net.Interface{Name: iface, Index: 1, MTU: 1500}, m.eventCh, nil)
	m.mu.Lock()
	m.instances[key] = orig
	m.mu.Unlock()

	desired := []*Instance{{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		Preempt:          true,
		VirtualAddresses: vips,
	}}

	// Drift + MTU rejection -> probe error -> original ifindex=1 verified.
	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 2, MTU: 1280}, nil
	}
	_ = m.UpdateInstances(desired)
	m.resolveIface = func(string) (*net.Interface, error) {
		return nil, errors.New("probe hiccup")
	}
	_ = m.UpdateInstances(desired)
	if ready, _ := m.RGVRRPReady(1, true); ready {
		t.Fatal("RGVRRPReady must stay false while rebind is unresolved")
	}

	m.resolveIface = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 1, MTU: 1500}, nil
	}
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("UpdateInstances original binding verified: %v", err)
	}
	if ready, reasons := m.RGVRRPReady(1, true); !ready {
		t.Fatalf("RGVRRPReady = false after original ifindex verified: %v", reasons)
	}
	if _, run, stop := rec.snapshot(); run != 0 || stop != 0 {
		t.Fatalf("expected no rebuild when original binding verified, got run=%d stop=%d", run, stop)
	}
}
