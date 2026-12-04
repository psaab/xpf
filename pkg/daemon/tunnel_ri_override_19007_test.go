package daemon

import (
	"net"
	"reflect"
	"sync"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// masterTrackingBindOps19007 models rtnetlink master transitions and per-link
// addresses on top of reconcileFakeLinkOps so ApplyTunnels's idempotence guard
// (pkg/routing/vrf.go: attrs.MasterIndex == vrfIndex) and address reconciliation
// are exercised across repeated applies.
type masterTrackingBindOps19007 struct {
	*reconcileFakeLinkOps
	mu       sync.Mutex
	nextIdx  int
	binds    []string
	unbounds []string
	addrs    map[string][]netlink.Addr
	addrDels []string
}

func newMasterTrackingBindOps19007() *masterTrackingBindOps19007 {
	return &masterTrackingBindOps19007{
		reconcileFakeLinkOps: newReconcileFakeLinkOps(),
		nextIdx:              100,
		addrs:                map[string][]netlink.Addr{},
	}
}

func (m *masterTrackingBindOps19007) addVRF(name string, idx int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.links[name] = &netlink.Vrf{
		LinkAttrs: netlink.LinkAttrs{Name: name, Index: idx, Flags: net.FlagUp},
	}
}

func (m *masterTrackingBindOps19007) LinkByName(name string) (netlink.Link, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconcileFakeLinkOps.LinkByName(name)
}

func (m *masterTrackingBindOps19007) LinkAdd(l netlink.Link) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l.Attrs().Index == 0 {
		m.nextIdx++
		l.Attrs().Index = m.nextIdx
	}
	return m.reconcileFakeLinkOps.LinkAdd(l)
}

func (m *masterTrackingBindOps19007) LinkDel(l netlink.Link) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.addrs, l.Attrs().Name)
	return m.reconcileFakeLinkOps.LinkDel(l)
}

func (m *masterTrackingBindOps19007) LinkList() ([]netlink.Link, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]netlink.Link, 0, len(m.links))
	for _, link := range m.links {
		out = append(out, link)
	}
	return out, nil
}

func (m *masterTrackingBindOps19007) LinkSetMaster(l, master netlink.Link) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.binds = append(m.binds, l.Attrs().Name+"->"+master.Attrs().Name)
	l.Attrs().MasterIndex = master.Attrs().Index
	return nil
}

func (m *masterTrackingBindOps19007) LinkSetNoMaster(l netlink.Link) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unbounds = append(m.unbounds, l.Attrs().Name)
	l.Attrs().MasterIndex = 0
	return nil
}

func (m *masterTrackingBindOps19007) AddrAdd(l netlink.Link, addr *netlink.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	name := l.Attrs().Name
	for _, existing := range m.addrs[name] {
		if existing.IPNet.String() == addr.IPNet.String() {
			return nil
		}
	}
	m.addrs[name] = append(m.addrs[name], *addr)
	return nil
}

func (m *masterTrackingBindOps19007) AddrDel(l netlink.Link, addr *netlink.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	name := l.Attrs().Name
	m.addrDels = append(m.addrDels, name+":"+addr.IPNet.String())
	kept := m.addrs[name][:0]
	for _, existing := range m.addrs[name] {
		if existing.IPNet.String() != addr.IPNet.String() {
			kept = append(kept, existing)
		}
	}
	m.addrs[name] = kept
	return nil
}

func (m *masterTrackingBindOps19007) AddrList(l netlink.Link, _ int) ([]netlink.Addr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.addrs[l.Attrs().Name]
	out := make([]netlink.Addr, len(list))
	copy(out, list)
	return out, nil
}

func (m *masterTrackingBindOps19007) recordedBinds() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.binds...)
}

func (m *masterTrackingBindOps19007) recordedUnbounds() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.unbounds...)
}

func (m *masterTrackingBindOps19007) recordedAddrDels() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.addrDels...)
}

func (m *masterTrackingBindOps19007) linkMaster(name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.links[name]; ok && l != nil && l.Attrs() != nil {
		return l.Attrs().MasterIndex
	}
	return -1
}

func compileStrict19007(t *testing.T, lines []string) *config.Config {
	t.Helper()
	tree := &config.ConfigTree{}
	for _, line := range lines {
		path, err := config.ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	return cfg
}

// TestParentUnit0TunnelRIOverrideEmitsOnlyEffectiveRI19007 verifies #19007:
// when an interface-level GRE tunnel declares routing-instance A and unit 0
// overrides routing-instance B on the same Linux device (#13139), the daemon
// emits only the effective unit-0 tunnel (B), never A then B, and a
// steady-state re-apply performs zero master rebinds and zero address deletes.
func TestParentUnit0TunnelRIOverrideEmitsOnlyEffectiveRI19007(t *testing.T) {
	cfg := compileStrict19007(t, []string{
		"set system dataplane-type userspace",
		"set interfaces gr-0/0/0 tunnel source 192.0.2.1",
		"set interfaces gr-0/0/0 tunnel destination 192.0.2.2",
		"set interfaces gr-0/0/0 tunnel routing-instance destination vrfA",
		"set interfaces gr-0/0/0 unit 0 tunnel routing-instance destination vrfB",
		"set interfaces gr-0/0/0 unit 0 family inet address 10.10.10.1/30",
		"set routing-instances vrfA instance-type virtual-router",
		"set routing-instances vrfB instance-type virtual-router",
	})

	applied := collectAppliedTunnels(cfg)
	if len(applied) != 1 {
		t.Fatalf("#19007: collectAppliedTunnels returned %d records, want 1 effective unit-0 tunnel: %+v",
			len(applied), applied)
	}
	if applied[0].Name != "gr-0-0-0" || applied[0].RoutingInstance != "vrfB" || applied[0].RIListMember != "" {
		t.Fatalf("#19007: collected tunnel = %+v, want Name=gr-0-0-0 RoutingInstance=vrfB RIListMember=\"\"", applied[0])
	}
	if !reflect.DeepEqual(applied[0].Addresses, []string{"10.10.10.1/30"}) {
		t.Fatalf("#19007: collected tunnel Addresses = %v, want [10.10.10.1/30]", applied[0].Addresses)
	}

	ops := newMasterTrackingBindOps19007()
	ops.addVRF("vrf-vrfA", 77)
	ops.addVRF("vrf-vrfB", 78)
	d := &Daemon{
		routing:      routing.NewManagerWithLinkOpsForTest(ops),
		linkByNameFn: ops.LinkByName,
	}

	// First apply: creates the anchor and binds directly to vrf-vrfB (never vrf-vrfA).
	d.bindRoutingInstanceMembers(cfg)
	if err := d.routing.ApplyTunnels(collectAppliedTunnels(cfg)); err != nil {
		t.Fatalf("first ApplyTunnels: %v", err)
	}
	if got, want := ops.recordedBinds(), []string{"gr-0-0-0->vrf-vrfB"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("#19007: first apply master binds = %v, want %v (must not bind A then B)", got, want)
	}
	if got := ops.recordedUnbounds(); len(got) != 0 {
		t.Fatalf("#19007: first apply unexpected unbounds = %v", got)
	}
	if got := ops.recordedAddrDels(); len(got) != 0 {
		t.Fatalf("#19007: first apply deleted addresses = %v", got)
	}
	if got := ops.linkMaster("gr-0-0-0"); got != 78 {
		t.Fatalf("#19007: master after first apply = %d, want vrf-vrfB (78)", got)
	}

	// Steady-state re-apply on the converged device: zero master transitions,
	// zero unbinds, zero address deletes.
	bindsBefore := len(ops.recordedBinds())
	d.bindRoutingInstanceMembers(cfg)
	if err := d.routing.ApplyTunnels(collectAppliedTunnels(cfg)); err != nil {
		t.Fatalf("steady-state ApplyTunnels: %v", err)
	}
	if got := ops.recordedBinds()[bindsBefore:]; len(got) != 0 {
		t.Fatalf("#19007: steady-state re-apply performed master rebinds %v (B->A->B flap), want zero", got)
	}
	if got := ops.recordedUnbounds(); len(got) != 0 {
		t.Fatalf("#19007: steady-state re-apply performed unbounds %v, want zero", got)
	}
	if got := ops.recordedAddrDels(); len(got) != 0 {
		t.Fatalf("#19007: steady-state re-apply deleted addresses %v, want zero", got)
	}
	if got := ops.linkMaster("gr-0-0-0"); got != 78 {
		t.Fatalf("#19007: master after steady-state apply = %d, want vrf-vrfB (78)", got)
	}
}

// TestParentOnlyTunnelRIBindsParentAndConverges19007 is the positive control:
// a parent GRE stanza with routing-instance A and no unit-0 tunnel override
// still binds to vrf-vrfA and performs zero rebinds on steady-state re-apply.
func TestParentOnlyTunnelRIBindsParentAndConverges19007(t *testing.T) {
	cfg := compileStrict19007(t, []string{
		"set system dataplane-type userspace",
		"set interfaces gr-0/0/0 tunnel source 192.0.2.1",
		"set interfaces gr-0/0/0 tunnel destination 192.0.2.2",
		"set interfaces gr-0/0/0 tunnel routing-instance destination vrfA",
		"set interfaces gr-0/0/0 unit 0 family inet address 10.10.10.1/30",
		"set routing-instances vrfA instance-type virtual-router",
	})

	applied := collectAppliedTunnels(cfg)
	if len(applied) != 1 || applied[0].Name != "gr-0-0-0" || applied[0].RoutingInstance != "vrfA" {
		t.Fatalf("parent-only collected tunnels = %+v, want single gr-0-0-0 in vrfA", applied)
	}

	ops := newMasterTrackingBindOps19007()
	ops.addVRF("vrf-vrfA", 77)
	d := &Daemon{
		routing:      routing.NewManagerWithLinkOpsForTest(ops),
		linkByNameFn: ops.LinkByName,
	}

	d.bindRoutingInstanceMembers(cfg)
	if err := d.routing.ApplyTunnels(collectAppliedTunnels(cfg)); err != nil {
		t.Fatalf("first ApplyTunnels: %v", err)
	}
	if got, want := ops.recordedBinds(), []string{"gr-0-0-0->vrf-vrfA"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("parent-only first apply binds = %v, want %v", got, want)
	}
	if got := ops.linkMaster("gr-0-0-0"); got != 77 {
		t.Fatalf("parent-only master = %d, want vrf-vrfA (77)", got)
	}

	bindsBefore := len(ops.recordedBinds())
	d.bindRoutingInstanceMembers(cfg)
	if err := d.routing.ApplyTunnels(collectAppliedTunnels(cfg)); err != nil {
		t.Fatalf("second ApplyTunnels: %v", err)
	}
	if got := ops.recordedBinds()[bindsBefore:]; len(got) != 0 {
		t.Fatalf("parent-only steady-state re-apply performed rebinds %v, want zero", got)
	}
}

// TestDistinctUnitTunnelDoesNotShadowParentRI19007 verifies scoping: a unit 1
// tunnel resolves to its own Linux device (gr-0-0-0u1) and must NOT shadow the
// interface-level tunnel on gr-0-0-0.
func TestDistinctUnitTunnelDoesNotShadowParentRI19007(t *testing.T) {
	cfg := compileStrict19007(t, []string{
		"set system dataplane-type userspace",
		"set interfaces gr-0/0/0 tunnel source 192.0.2.1",
		"set interfaces gr-0/0/0 tunnel destination 192.0.2.2",
		"set interfaces gr-0/0/0 tunnel routing-instance destination vrfA",
		"set interfaces gr-0/0/0 unit 0 family inet address 10.10.10.1/30",
		"set interfaces gr-0/0/0 unit 1 tunnel source 192.0.2.5",
		"set interfaces gr-0/0/0 unit 1 tunnel destination 192.0.2.6",
		"set interfaces gr-0/0/0 unit 1 tunnel routing-instance destination vrfB",
		"set interfaces gr-0/0/0 unit 1 family inet address 10.10.20.1/30",
		"set routing-instances vrfA instance-type virtual-router",
		"set routing-instances vrfB instance-type virtual-router",
	})

	applied := collectAppliedTunnels(cfg)
	if len(applied) != 2 {
		t.Fatalf("distinct-unit collected %d tunnels, want 2: %+v", len(applied), applied)
	}
	gotRI := map[string]string{}
	for _, tc := range applied {
		gotRI[tc.Name] = tc.RoutingInstance
	}
	if gotRI["gr-0-0-0"] != "vrfA" || gotRI["gr-0-0-0u1"] != "vrfB" {
		t.Fatalf("distinct-unit RIs = %v, want gr-0-0-0->vrfA and gr-0-0-0u1->vrfB", gotRI)
	}

	ops := newMasterTrackingBindOps19007()
	ops.addVRF("vrf-vrfA", 77)
	ops.addVRF("vrf-vrfB", 78)
	d := &Daemon{
		routing:      routing.NewManagerWithLinkOpsForTest(ops),
		linkByNameFn: ops.LinkByName,
	}

	if err := d.routing.ApplyTunnels(applied); err != nil {
		t.Fatalf("first ApplyTunnels: %v", err)
	}
	if len(ops.recordedBinds()) != 2 || ops.linkMaster("gr-0-0-0") != 77 || ops.linkMaster("gr-0-0-0u1") != 78 {
		t.Fatalf("first apply binds=%v masters=(gr-0-0-0:%d, gr-0-0-0u1:%d)",
			ops.recordedBinds(), ops.linkMaster("gr-0-0-0"), ops.linkMaster("gr-0-0-0u1"))
	}

	bindsBefore := len(ops.recordedBinds())
	if err := d.routing.ApplyTunnels(collectAppliedTunnels(cfg)); err != nil {
		t.Fatalf("second ApplyTunnels: %v", err)
	}
	if got := ops.recordedBinds()[bindsBefore:]; len(got) != 0 {
		t.Fatalf("distinct-unit steady-state re-apply performed rebinds %v, want zero", got)
	}
}

// TestTunnelsWithTheirOwnRIStanzaUnitOverride19007 verifies stanza-ownership
// detection mirrors collectAppliedTunnels unit precedence on a shared device.
func TestTunnelsWithTheirOwnRIStanzaUnitOverride19007(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"gr-0/0/0": {
				Name:   "gr-0/0/0",
				Tunnel: &config.TunnelConfig{Name: "gr-0-0-0", Mode: "gre", RoutingInstance: "vrfA"},
				Units: map[int]*config.InterfaceUnit{
					0: {
						Number: 0,
						Tunnel: &config.TunnelConfig{Name: "gr-0-0-0", Mode: "gre", RoutingInstance: ""},
					},
				},
			},
		}},
	}
	if owners := tunnelsWithTheirOwnRIStanza(cfg); owners["gr-0-0-0"] {
		t.Fatalf("shadowed parent RI stanza must not claim gr-0-0-0 when unit 0 clears it: %v", owners)
	}
}
