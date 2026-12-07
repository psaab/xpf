package daemon

import (
	"net"
	"reflect"
	"sort"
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

func (m *masterTrackingBindOps19007) linkAddrs(name string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.addrs[name]))
	for _, a := range m.addrs[name] {
		out = append(out, a.IPNet.String())
	}
	sort.Strings(out)
	return out
}

func (m *masterTrackingBindOps19007) hasLink(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.links[name]
	return ok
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
	if owners := tunnelsWithTheirOwnRIStanza(cfg); !owners["gr-0-0-0"] || !owners["gr-0-0-0u1"] {
		t.Fatalf("distinct-unit stanza owners = %v, want both gr-0-0-0 and gr-0-0-0u1", owners)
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
				Name: "gr-0/0/0",
				Tunnel: &config.TunnelConfig{
					Name: "gr-0-0-0", Mode: "gre",
					Source: "192.0.2.1", Destination: "192.0.2.2",
					RoutingInstance: "vrfA",
				},
				Units: map[int]*config.InterfaceUnit{
					0: {
						Number: 0,
						Tunnel: &config.TunnelConfig{
							Name: "gr-0-0-0", Mode: "gre",
							Source: "192.0.2.1", Destination: "192.0.2.2",
							RoutingInstance: "",
						},
					},
				},
			},
		}},
	}
	if owners := tunnelsWithTheirOwnRIStanza(cfg); owners["gr-0-0-0"] {
		t.Fatalf("shadowed parent RI stanza must not claim gr-0-0-0 when unit 0 clears it: %v", owners)
	}
}

const (
	wg19007Priv  = "3de6404700006875ca73c26dfc1f4a50fa627601e24664d40310b975b40514c2"
	wg19007PeerX = "7359c9b96d8163cea105619230a228503e6ae19b4997f0e440c1f04cc46627a0"
	wg19007PeerA = "6e2cc0919a4d6127938b531ab7cd6e69a908a780fd2b73083b31cba690abc177"
	wg19007PeerB = "892f9db59473d45dad1b10a68e562115cc633c972e1664b1660990309792c228"
)

// TestUnusableUnit0GREDoesNotSuppressParentWireguard19007 verifies Seat 1 F1:
// an unusable unit 0 GRE stanza sharing Linux device "wg0" must NOT suppress
// a valid interface-level WireGuard tunnel (and interface-level WireGuard
// stays authoritative on "wg0", matching EmitTunnelEndpointNames), nor may an
// unusable unit claim stanza ownership in tunnelsWithTheirOwnRIStanza.
func TestUnusableUnit0GREDoesNotSuppressParentWireguard19007(t *testing.T) {
	cfg := &config.Config{
		System: config.SystemConfig{DataplaneType: "userspace"},
		Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"wg0": {
				Name: "wg0",
				Tunnel: &config.TunnelConfig{
					Name:              "wg0",
					Mode:              config.TunnelModeWireGuard,
					WgListenPort:      51820,
					WgLocalPrivkeyHex: config.NewSecret(wg19007Priv),
					RoutingInstance:   "vrfA",
					WgPeers: []config.WgPeerConfig{{
						PublicKeyHex: wg19007PeerX,
						AllowedIPs:   []string{"10.100.0.0/24"},
					}},
				},
				Units: map[int]*config.InterfaceUnit{
					0: {
						Number: 0,
						Tunnel: &config.TunnelConfig{
							Name:            "wg0",
							Mode:            config.TunnelModeGRE, // no Source/Destination -> unusable
							RoutingInstance: "",
						},
					},
				},
			},
		}},
	}

	// Precondition: dataplane emitter emits bare "wg0" as WireGuard when the
	// only unit overrides mode to non-WG (#19424).
	emitted := config.EmitTunnelEndpointNames(cfg)
	if len(emitted) != 1 || emitted[0].Name != "wg0" || emitted[0].Tunnel.Mode != config.TunnelModeWireGuard {
		t.Fatalf("fixture precondition: EmitTunnelEndpointNames = %+v, want single wg0 wireguard", emitted)
	}

	applied := collectAppliedTunnels(cfg)
	if len(applied) != 1 {
		t.Fatalf("#19007: collectAppliedTunnels returned %d records, want 1 authoritative wg0 wireguard: %+v",
			len(applied), applied)
	}
	if applied[0].Name != "wg0" || applied[0].Mode != config.TunnelModeWireGuard || applied[0].RoutingInstance != "vrfA" {
		t.Fatalf("#19007: collected tunnel = %+v, want wg0 wireguard in vrfA", applied[0])
	}
	if owners := tunnelsWithTheirOwnRIStanza(cfg); !owners["wg0"] {
		t.Fatalf("#19007: tunnelsWithTheirOwnRIStanza = %v, want wg0 owned by authoritative parent WG stanza", owners)
	}

	// Reverse polarity: parent WG has NO RI stanza while unusable GRE unit 0
	// carries a RoutingInstance; the dropped unusable unit must NOT claim
	// stanza ownership on wg0.
	cfg.Interfaces.Interfaces["wg0"].Tunnel.RoutingInstance = ""
	cfg.Interfaces.Interfaces["wg0"].Units[0].Tunnel.RoutingInstance = "vrfB"
	if owners := tunnelsWithTheirOwnRIStanza(cfg); owners["wg0"] {
		t.Fatalf("#19007: unusable non-WG unit 0 must not claim stanza ownership on wg0: %v", owners)
	}
}

// TestNonInheritedParentTunnelSuppressed19007 verifies Seat 1 F2 (#13139/#12520
// parity): a non-WG interface-level tunnel is suppressed in both
// collectAppliedTunnels and tunnelsWithTheirOwnRIStanza whenever (a) every
// configured unit defines its own unit.Tunnel (e.g., unit 1 only, no unit 0),
// or (b) len(Units) == 0 && AuthoredUnits (all authored units quarantined).
func TestNonInheritedParentTunnelSuppressed19007(t *testing.T) {
	// (a) Strict-valid config: parent gr-0/0/0 points to mgmt, but only unit 1
	// exists with its own tunnel (gr-0-0-0u1 -> vrfB). No unit inherits parent
	// gr-0-0-0, so gr-0-0-0 must NOT be emitted or bound to vrf-mgmt.
	cfg := compileStrict19007(t, []string{
		"set system dataplane-type userspace",
		"set interfaces gr-0/0/0 tunnel source 192.0.2.1",
		"set interfaces gr-0/0/0 tunnel destination 192.0.2.2",
		"set interfaces gr-0/0/0 tunnel routing-instance destination mgmt",
		"set interfaces gr-0/0/0 unit 1 tunnel source 192.0.2.5",
		"set interfaces gr-0/0/0 unit 1 tunnel destination 192.0.2.6",
		"set interfaces gr-0/0/0 unit 1 tunnel routing-instance destination vrfB",
		"set interfaces gr-0/0/0 unit 1 family inet address 10.10.20.1/30",
		"set routing-instances vrfB instance-type virtual-router",
	})

	applied := collectAppliedTunnels(cfg)
	if len(applied) != 1 || applied[0].Name != "gr-0-0-0u1" || applied[0].RoutingInstance != "vrfB" {
		t.Fatalf("#19007: unit-1-only collected = %+v, want only gr-0-0-0u1->vrfB (no phantom gr-0-0-0->mgmt)", applied)
	}
	owners := tunnelsWithTheirOwnRIStanza(cfg)
	if owners["gr-0-0-0"] || !owners["gr-0-0-0u1"] {
		t.Fatalf("#19007: unit-1-only stanza owners = %v, want only gr-0-0-0u1", owners)
	}

	ops := newMasterTrackingBindOps19007()
	ops.addVRF("vrf-mgmt", 76)
	ops.addVRF("vrf-vrfB", 78)
	d := &Daemon{
		routing:      routing.NewManagerWithLinkOpsForTest(ops),
		linkByNameFn: ops.LinkByName,
	}
	if err := d.routing.ApplyTunnels(applied); err != nil {
		t.Fatalf("ApplyTunnels: %v", err)
	}
	if got, want := ops.recordedBinds(), []string{"gr-0-0-0u1->vrf-vrfB"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("#19007: unit-1-only binds = %v, want %v (must not bind phantom gr-0-0-0)", got, want)
	}
	if ops.hasLink("gr-0-0-0") {
		t.Fatalf("#19007: phantom anchor gr-0-0-0 was created for non-inherited parent tunnel")
	}

	// (b) AuthoredUnits == true with len(Units) == 0 (all authored units
	// quarantined on lenient path): bare-name parent fallback must not activate.
	quarantinedCfg := &config.Config{
		System: config.SystemConfig{DataplaneType: "userspace"},
		Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"gr-0/0/0": {
				Name:          "gr-0/0/0",
				AuthoredUnits: true,
				Tunnel: &config.TunnelConfig{
					Name: "gr-0-0-0", Mode: config.TunnelModeGRE,
					Source: "192.0.2.1", Destination: "192.0.2.2",
					RoutingInstance: "vrfA",
				},
			},
		}},
	}
	if got := collectAppliedTunnels(quarantinedCfg); len(got) != 0 {
		t.Fatalf("#19007: AuthoredUnits with empty Units collected %+v, want 0", got)
	}
	if got := tunnelsWithTheirOwnRIStanza(quarantinedCfg); len(got) != 0 {
		t.Fatalf("#19007: AuthoredUnits with empty Units stanza owners = %v, want empty", got)
	}
}

// TestSharedDeviceConsolidationPreservesSiblingAddrsAndConverges19007 verifies
// Seat 1 F3 across #6941, #7786, and GRE inheriting-sibling configs:
//   - per-interface consolidation emits ONE TunnelConfig per Linux device;
//   - Addresses from inheriting siblings (ifc.Tunnel.Addresses) and shared-device
//     units are merged without duplicates and without mutating cfg in place;
//   - WireGuard WgPeers are merged across shared-device units;
//   - first and steady-state ApplyTunnels converge with zero AddrDel and zero
//     VRF master flaps.
func TestSharedDeviceConsolidationPreservesSiblingAddrsAndConverges19007(t *testing.T) {
	t.Run("wg_6941_inheriting_unit0_and_shared_unit3", func(t *testing.T) {
		cfg := compileStrict19007(t, []string{
			"set system dataplane-type userspace",
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key " + wg19007Priv,
			"set interfaces wg0 tunnel wireguard peer " + wg19007PeerX + " allowed-ips 10.100.0.0/24",
			"set interfaces wg0 tunnel routing-instance destination vrfA",
			"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
			"set interfaces wg0 unit 3 family inet address 10.66.3.1/24",
			"set interfaces wg0 unit 3 tunnel wireguard peer " + wg19007PeerA + " allowed-ips 10.200.1.0/24",
			"set routing-instances vrfA instance-type virtual-router",
		})
		parentAddrsBefore := append([]string(nil), cfg.Interfaces.Interfaces["wg0"].Tunnel.Addresses...)
		unit3AddrsBefore := append([]string(nil), cfg.Interfaces.Interfaces["wg0"].Units[3].Tunnel.Addresses...)

		applied := collectAppliedTunnels(cfg)
		if len(applied) != 1 {
			t.Fatalf("#6941: collectAppliedTunnels returned %d records, want 1: %+v", len(applied), applied)
		}
		if applied[0].Name != "wg0" || applied[0].RoutingInstance != "vrfA" {
			t.Fatalf("#6941: collected = %+v, want wg0 in vrfA", applied[0])
		}
		if got, want := applied[0].Addresses, []string{"10.66.0.1/24", "10.66.3.1/24"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("#6941: consolidated Addresses = %v, want %v", got, want)
		}
		if len(applied[0].WgPeers) != 2 {
			t.Fatalf("#6941: consolidated WgPeers count = %d, want 2: %+v", len(applied[0].WgPeers), applied[0].WgPeers)
		}
		// Must not mutate cfg in place.
		if !reflect.DeepEqual(cfg.Interfaces.Interfaces["wg0"].Tunnel.Addresses, parentAddrsBefore) ||
			!reflect.DeepEqual(cfg.Interfaces.Interfaces["wg0"].Units[3].Tunnel.Addresses, unit3AddrsBefore) {
			t.Fatalf("#6941: collectAppliedTunnels mutated cfg Addresses in place")
		}

		ops := newMasterTrackingBindOps19007()
		ops.addVRF("vrf-vrfA", 77)
		d := &Daemon{routing: routing.NewManagerWithLinkOpsForTest(ops), linkByNameFn: ops.LinkByName}
		if err := d.routing.ApplyTunnels(applied); err != nil {
			t.Fatalf("first ApplyTunnels: %v", err)
		}
		if got, want := ops.linkAddrs("wg0"), []string{"10.66.0.1/24", "10.66.3.1/24"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("#6941: installed wg0 addrs = %v, want %v", got, want)
		}
		bindsBefore := len(ops.recordedBinds())
		if err := d.routing.ApplyTunnels(collectAppliedTunnels(cfg)); err != nil {
			t.Fatalf("steady-state ApplyTunnels: %v", err)
		}
		if got := ops.recordedAddrDels(); len(got) != 0 {
			t.Fatalf("#6941: unexpected AddrDels = %v, want zero", got)
		}
		if got := ops.recordedBinds()[bindsBefore:]; len(got) != 0 {
			t.Fatalf("#6941: steady-state rebinds = %v, want zero", got)
		}
	})

	t.Run("wg_7786_multi_unit_shared_device", func(t *testing.T) {
		cfg := compileStrict19007(t, []string{
			"set system dataplane-type userspace",
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820",
			"set interfaces wg0 tunnel wireguard private-key " + wg19007Priv,
			"set interfaces wg0 tunnel wireguard peer " + wg19007PeerX + " allowed-ips 10.100.0.0/24",
			"set interfaces wg0 tunnel routing-instance destination vrfA",
			"set interfaces wg0 unit 1 family inet address 10.66.1.1/24",
			"set interfaces wg0 unit 1 tunnel wireguard peer " + wg19007PeerA + " allowed-ips 10.200.1.0/24",
			"set interfaces wg0 unit 2 family inet address 10.66.2.1/24",
			"set interfaces wg0 unit 2 tunnel wireguard peer " + wg19007PeerB + " allowed-ips 10.200.2.0/24",
			"set routing-instances vrfA instance-type virtual-router",
		})

		applied := collectAppliedTunnels(cfg)
		if len(applied) != 1 {
			t.Fatalf("#7786: collectAppliedTunnels returned %d records, want 1 consolidated wg0: %+v", len(applied), applied)
		}
		if got, want := applied[0].Addresses, []string{"10.66.1.1/24", "10.66.2.1/24"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("#7786: consolidated Addresses = %v, want %v", got, want)
		}
		if len(applied[0].WgPeers) != 3 {
			t.Fatalf("#7786: consolidated WgPeers count = %d, want 3: %+v", len(applied[0].WgPeers), applied[0].WgPeers)
		}
		if applied[0].RoutingInstance != "vrfA" {
			t.Fatalf("#7786: consolidated RoutingInstance = %q, want vrfA", applied[0].RoutingInstance)
		}

		ops := newMasterTrackingBindOps19007()
		ops.addVRF("vrf-vrfA", 77)
		d := &Daemon{routing: routing.NewManagerWithLinkOpsForTest(ops), linkByNameFn: ops.LinkByName}
		if err := d.routing.ApplyTunnels(applied); err != nil {
			t.Fatalf("first ApplyTunnels: %v", err)
		}
		if got, want := ops.linkAddrs("wg0"), []string{"10.66.1.1/24", "10.66.2.1/24"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("#7786: installed wg0 addrs = %v, want %v", got, want)
		}
		bindsBefore := len(ops.recordedBinds())
		if err := d.routing.ApplyTunnels(collectAppliedTunnels(cfg)); err != nil {
			t.Fatalf("steady-state ApplyTunnels: %v", err)
		}
		if got := ops.recordedAddrDels(); len(got) != 0 {
			t.Fatalf("#7786: unexpected AddrDels (address thrash) = %v, want zero", got)
		}
		if got := ops.recordedBinds()[bindsBefore:]; len(got) != 0 {
			t.Fatalf("#7786: steady-state rebinds = %v, want zero", got)
		}
	})

	t.Run("gre_unit0_override_with_inheriting_unit1_sibling", func(t *testing.T) {
		cfg := compileStrict19007(t, []string{
			"set system dataplane-type userspace",
			"set interfaces gr-0/0/0 tunnel source 192.0.2.1",
			"set interfaces gr-0/0/0 tunnel destination 192.0.2.2",
			"set interfaces gr-0/0/0 tunnel routing-instance destination vrfA",
			"set interfaces gr-0/0/0 unit 0 tunnel key 42",
			"set interfaces gr-0/0/0 unit 0 family inet address 10.10.10.1/30",
			"set interfaces gr-0/0/0 unit 1 family inet address 10.10.20.1/30",
			"set routing-instances vrfA instance-type virtual-router",
		})
		parentAddrsBefore := append([]string(nil), cfg.Interfaces.Interfaces["gr-0/0/0"].Tunnel.Addresses...)
		unit0AddrsBefore := append([]string(nil), cfg.Interfaces.Interfaces["gr-0/0/0"].Units[0].Tunnel.Addresses...)

		applied := collectAppliedTunnels(cfg)
		if len(applied) != 1 {
			t.Fatalf("GRE sibling consolidation returned %d records, want 1: %+v", len(applied), applied)
		}
		if applied[0].Name != "gr-0-0-0" || applied[0].Key != 42 || applied[0].RoutingInstance != "vrfA" {
			t.Fatalf("GRE consolidated tunnel = %+v, want gr-0-0-0 key=42 vrfA", applied[0])
		}
		if got, want := applied[0].Addresses, []string{"10.10.10.1/30", "10.10.20.1/30"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("GRE consolidated Addresses = %v, want %v", got, want)
		}
		if !reflect.DeepEqual(cfg.Interfaces.Interfaces["gr-0/0/0"].Tunnel.Addresses, parentAddrsBefore) ||
			!reflect.DeepEqual(cfg.Interfaces.Interfaces["gr-0/0/0"].Units[0].Tunnel.Addresses, unit0AddrsBefore) {
			t.Fatalf("GRE consolidation mutated cfg Addresses in place")
		}

		ops := newMasterTrackingBindOps19007()
		ops.addVRF("vrf-vrfA", 77)
		d := &Daemon{routing: routing.NewManagerWithLinkOpsForTest(ops), linkByNameFn: ops.LinkByName}
		if err := d.routing.ApplyTunnels(applied); err != nil {
			t.Fatalf("first ApplyTunnels: %v", err)
		}
		if got, want := ops.linkAddrs("gr-0-0-0"), []string{"10.10.10.1/30", "10.10.20.1/30"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("GRE installed addrs = %v, want %v", got, want)
		}
		bindsBefore := len(ops.recordedBinds())
		if err := d.routing.ApplyTunnels(collectAppliedTunnels(cfg)); err != nil {
			t.Fatalf("steady-state ApplyTunnels: %v", err)
		}
		if got := ops.recordedAddrDels(); len(got) != 0 {
			t.Fatalf("GRE unexpected AddrDels = %v, want zero", got)
		}
		if got := ops.recordedBinds()[bindsBefore:]; len(got) != 0 {
			t.Fatalf("GRE steady-state rebinds = %v, want zero", got)
		}
	})
}
