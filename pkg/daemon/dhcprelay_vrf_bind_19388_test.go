package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dhcprelay"
	"github.com/vishvananda/netlink"
)

func resolveRelayVRF19388(cfg *config.Config, ifname string) string {
	resolve := dhcpRelayVRFDeviceResolver(cfg)
	if resolve == nil {
		return ""
	}
	return resolve(ifname)
}

func relayVRFCfgText19388() string {
	return `
interfaces {
    fxp0 {
        unit 0 { family inet { address 192.0.2.10/24; } family inet6 { address 2001:db8:ff::10/64; } }
    }
    ge-0/0/0 {
        unit 0 { family inet { address 10.0.0.1/24; } family inet6 { address 2001:db8:0::1/64; } }
    }
    ge-0/0/1 {
        vlan-tagging;
        unit 80 { vlan-id 180; family inet { address 10.0.80.1/24; } family inet6 { address 2001:db8:80::1/64; } }
    }
    ge-0/0/2 {
        unit 0 { family inet { address 10.0.2.1/24; } family inet6 { address 2001:db8:2::1/64; } }
    }
}
routing-instances {
    tenant-a {
        instance-type virtual-router;
        interface ge-0/0/1.80;
    }
    vrf-cust {
        instance-type virtual-router;
        interface ge-0/0/2.0;
    }
}
forwarding-options {
    dhcp-relay {
        server-group sg4 { 198.51.100.1; }
        group g4 {
            active-server-group sg4;
            interface fxp0.0;
            interface ge-0/0/0.0;
            interface ge-0/0/1.80;
            interface ge-0/0/2.0;
        }
        dhcpv6 {
            server-group sg6 { 2001:db8:100::1; }
            group g6 {
                active-server-group sg6;
                interface fxp0.0;
                interface ge-0/0/0.0;
                interface ge-0/0/1.80;
                interface ge-0/0/2.0;
            }
        }
    }
}
`
}

// TestReconcileDHCPRelayWiresVRFScope19388 pins that reconcileDHCPRelay installs
// the config-derived VRF scope resolver on Manager before Apply for BOTH DHCPv4
// and DHCPv6:
//   - default-VRF interface (ge-0/0/0.0) -> ""
//   - VLAN tenant virtual-router interface (ge-0/0/1.80 -> ge-0-0-1.180) -> "vrf-tenant-a"
//   - vrf-prefixed instance name (vrf-cust) -> "vrf-vrf-cust" (#16664)
//   - management interface (fxp0.0) -> "vrf-mgmt" (#11392)
func TestReconcileDHCPRelayWiresVRFScope19388(t *testing.T) {
	tree, perrs := config.NewParser(relayVRFCfgText19388()).Parse()
	if len(perrs) > 0 {
		t.Fatalf("fixture must parse: %v", perrs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("fixture must compile: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Daemon{daemonCtx: ctx, dhcpRelay: dhcprelay.NewManager()}
	defer d.dhcpRelay.Stop()

	if err := d.reconcileDHCPRelay(cfg); err != nil {
		t.Fatalf("reconcileDHCPRelay: %v", err)
	}

	wantKernel := map[string]string{
		"fxp0.0":      "fxp0",
		"ge-0/0/0.0":  "ge-0-0-0",
		"ge-0/0/1.80": "ge-0-0-1.180",
		"ge-0/0/2.0":  "ge-0-0-2",
	}
	wantVRF := map[string]string{
		"fxp0.0":      config.ManagementVRFDeviceName,
		"ge-0/0/0.0":  "",
		"ge-0/0/1.80": "vrf-tenant-a",
		"ge-0/0/2.0":  "vrf-vrf-cust",
	}

	seenV4 := map[string]bool{}
	seenV6 := map[string]bool{}
	for _, st := range d.dhcpRelay.Stats() {
		if st.Family == "inet6" {
			seenV6[st.Interface] = true
		} else {
			seenV4[st.Interface] = true
		}
		if got := st.KernelInterface; got != wantKernel[st.Interface] {
			t.Errorf("family=%q interface=%q KernelInterface = %q, want %q", st.Family, st.Interface, got, wantKernel[st.Interface])
		}
		if got := st.VRFDevice; got != wantVRF[st.Interface] {
			t.Errorf("family=%q interface=%q VRFDevice = %q, want %q (#19388)", st.Family, st.Interface, got, wantVRF[st.Interface])
		}
	}
	for iface := range wantVRF {
		if !seenV4[iface] {
			t.Errorf("missing DHCPv4 stats row for %s", iface)
		}
		if !seenV6[iface] {
			t.Errorf("missing DHCPv6 stats row for %s", iface)
		}
	}
}

// TestDHCPRelayVRFDeviceEdgeCases19388 pins edge cases in dhcpRelayVRFDeviceResolver:
//   - nil config returns "";
//   - management-class devices stay scoped to vrf-mgmt even if a lenient config
//     lists them in a tenant routing-instance (#11392);
//   - forwarding-type routing-instances (no Linux VRF device) resolve to "";
//   - conflicting / quarantined RI member devices resolve to "" (#11060);
//   - explicit tunnel routing-instance stanzas resolve via
//     RoutingInstanceMemberLinuxNameOwners (#11310).
func TestDHCPRelayVRFDeviceEdgeCases19388(t *testing.T) {
	if got := resolveRelayVRF19388(nil, "ge-0/0/0.0"); got != "" {
		t.Fatalf("nil cfg VRF device = %q, want empty", got)
	}
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0":     {Name: "fxp0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
				"ge-0/0/3": {Name: "ge-0/0/3", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
				"ge-0/0/4": {Name: "ge-0/0/4", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
				"gr-0/0/0": {
					Name: "gr-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number: 0,
							Tunnel: &config.TunnelConfig{
								Name:            "gr-0-0-0",
								Mode:            "gre",
								RoutingInstance: "tun-ri",
							},
						},
					},
				},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "tenant-a", InstanceType: "virtual-router", Interfaces: []string{"fxp0.0", "ge-0/0/4.0"}},
			{Name: "tenant-b", InstanceType: "virtual-router", Interfaces: []string{"ge-0/0/4.0"}},
			{Name: "fbf", InstanceType: "forwarding", Interfaces: []string{"ge-0/0/3.0"}},
			{Name: "tun-ri", InstanceType: "virtual-router"},
		},
	}
	if got := resolveRelayVRF19388(cfg, "fxp0.0"); got != config.ManagementVRFDeviceName {
		t.Fatalf("management interface VRF device = %q, want %q", got, config.ManagementVRFDeviceName)
	}
	if got := resolveRelayVRF19388(cfg, "ge-0/0/3.0"); got != "" {
		t.Fatalf("forwarding-instance interface VRF device = %q, want empty", got)
	}
	if got := resolveRelayVRF19388(cfg, "ge-0/0/4.0"); got != "" {
		t.Fatalf("conflicting RI member ge-0/0/4.0 VRF device = %q, want empty (#11060)", got)
	}
	if got := resolveRelayVRF19388(cfg, "gr-0/0/0.0"); got != "vrf-tun-ri" {
		t.Fatalf("tunnel RI stanza gr-0/0/0.0 VRF device = %q, want vrf-tun-ri (#11310)", got)
	}
}

type syncLogBuffer19388 struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer19388) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer19388) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func (b *syncLogBuffer19388) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestReconcileDHCPRelayWiresVRFMasterMoveSeq19388 pins that reconcileDHCPRelay
// wires d.routing.VRFMasterMoveSeq onto d.dhcpRelay when d.routing != nil:
// an unchanged config does not restart ge-0/0/1.0, whereas advancing
// VRFMasterMoveSeq("ge-0-0-1") via BindInterfaceToVRF causes the next
// reconcileDHCPRelay on the SAME config to restart ge-0/0/1.0.
func TestReconcileDHCPRelayWiresVRFMasterMoveSeq19388(t *testing.T) {
	d, ops := newMgmtVRFReassertDaemon11448(t, map[string]int{})
	ops.links["vrf-tenant"] = &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-tenant", Index: 88}}
	ops.links["ge-0-0-1"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 15, MasterIndex: 0}}

	var logs syncLogBuffer19388
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.daemonCtx = ctx
	d.dhcpRelay = dhcprelay.NewManager()
	t.Cleanup(d.dhcpRelay.Stop)

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "tenant", InstanceType: "virtual-router", TableID: 101, Interfaces: []string{"ge-0/0/1.0"}},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			DHCPRelay: &config.DHCPRelayConfig{
				ServerGroups: map[string]*config.DHCPRelayServerGroup{
					"sg": {Name: "sg", Servers: []string{"192.0.2.1"}},
				},
				Groups: map[string]*config.DHCPRelayGroup{
					"g": {Name: "g", ActiveServerGroup: "sg", Interfaces: []string{"ge-0/0/1.0"}},
				},
			},
		},
	}

	if err := d.reconcileDHCPRelay(cfg); err != nil {
		t.Fatalf("initial reconcileDHCPRelay: %v", err)
	}
	logs.Reset()

	// Unchanged VRFMasterMoveSeq -> must NOT restart.
	if err := d.reconcileDHCPRelay(cfg); err != nil {
		t.Fatalf("steady-state reconcileDHCPRelay: %v", err)
	}
	if got := logs.String(); strings.Contains(got, "restarting (config or VRF changed)") {
		t.Fatalf("unexpected restart on unchanged VRFMasterMoveSeq: %s", got)
	}

	// Move ge-0-0-1 into vrf-tenant via d.routing -> advances VRFMasterMoveSeq.
	if err := d.routing.BindInterfaceToVRF("ge-0-0-1", "tenant"); err != nil {
		t.Fatalf("BindInterfaceToVRF: %v", err)
	}
	if got := d.routing.VRFMasterMoveSeq("ge-0-0-1"); got != 1 {
		t.Fatalf("VRFMasterMoveSeq(ge-0-0-1) = %d, want 1", got)
	}
	logs.Reset()

	if err := d.reconcileDHCPRelay(cfg); err != nil {
		t.Fatalf("post-move reconcileDHCPRelay: %v", err)
	}
	if got := logs.String(); !strings.Contains(got, "restarting (config or VRF changed)") ||
		!strings.Contains(got, "interface=ge-0/0/1.0") {
		t.Fatalf("reconcileDHCPRelay did not restart ge-0/0/1.0 after VRFMasterMoveSeq advance (logs=%s)", got)
	}
}

// TestRebindRIMembersReconcilesDHCPRelay19388 pins that background tenant VRF
// reassert triggers reconcileDHCPRelay when a routing-instance member is
// re-bound into its VRF (incrementing VRFMasterMoveSeq), and skips it on a
// clean no-op tick.
func TestRebindRIMembersReconcilesDHCPRelay19388(t *testing.T) {
	d, ops := newMgmtVRFReassertDaemon11448(t, map[string]int{})
	// Add vrf-tenant (index 88) and an unbound ge-0-0-1 (MasterIndex 0).
	ops.links["vrf-tenant"] = &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-tenant", Index: 88}}
	ops.links["ge-0-0-1"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 15, MasterIndex: 0}}

	var reconciles atomic.Int32
	d.dhcpRelay = dhcprelay.NewManager()
	defer d.dhcpRelay.Stop()
	d.dhcpRelayReconcileForTest = func(*config.Config) error {
		reconciles.Add(1)
		return nil
	}

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "tenant", InstanceType: "virtual-router", TableID: 101, Interfaces: []string{"ge-0/0/1.0"}},
		},
		ForwardingOptions: config.ForwardingOptionsConfig{
			DHCPRelay: &config.DHCPRelayConfig{
				ServerGroups: map[string]*config.DHCPRelayServerGroup{
					"sg": {Name: "sg", Servers: []string{"192.0.2.1"}},
				},
				Groups: map[string]*config.DHCPRelayGroup{
					"g": {Name: "g", ActiveServerGroup: "sg", Interfaces: []string{"ge-0/0/1.0"}},
				},
			},
		},
	}

	// First pass binds ge-0-0-1 into vrf-tenant -> must reconcile DHCP relay.
	d.rebindRIMembersOutsideTheirVRF(cfg)
	if got := reconciles.Load(); got != 1 {
		t.Fatalf("reconcileDHCPRelay calls after VRF re-bind = %d, want 1", got)
	}
	if seq := d.routing.VRFMasterMoveSeq("ge-0-0-1"); seq != 1 {
		t.Fatalf("VRFMasterMoveSeq(ge-0-0-1) = %d, want 1", seq)
	}

	// Second pass: member is already in vrf-tenant -> no move, no reconcile churn.
	d.rebindRIMembersOutsideTheirVRF(cfg)
	if got := reconciles.Load(); got != 1 {
		t.Fatalf("reconcileDHCPRelay calls after steady-state tick = %d, want 1 (no churn)", got)
	}
}

// TestReassertMgmtVRFReconcilesDHCPRelay19388 pins that background management
// VRF reassert (reassertMgmtVRFOnce) reconciles d.dhcpRelay when a management
// interface drifts out of vrf-mgmt and is re-bound, and stays quiet on a clean
// steady-state tick (#19388).
func TestReassertMgmtVRFReconcilesDHCPRelay19388(t *testing.T) {
	d, _ := newMgmtVRFReassertDaemon11448(t, map[string]int{"em0": 77, "fxp0": 0})
	prevRouteReconcile := mgmtVRFRouteReconcileFn
	mgmtVRFRouteReconcileFn = func(*Daemon) error { return nil }
	t.Cleanup(func() { mgmtVRFRouteReconcileFn = prevRouteReconcile })

	st, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := st.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	const mgmtRelaySet = `
set interfaces fxp0 unit 0 family inet address 192.0.2.10/24
set forwarding-options dhcp-relay server-group mgmt-sg 198.51.100.1
set forwarding-options dhcp-relay group mgmt-g active-server-group mgmt-sg
set forwarding-options dhcp-relay group mgmt-g interface fxp0.0
`
	if _, err := st.LoadSet(mgmtRelaySet); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := st.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	d.store = st

	var reconciles atomic.Int32
	d.dhcpRelay = dhcprelay.NewManager()
	defer d.dhcpRelay.Stop()
	d.dhcpRelayReconcileForTest = func(*config.Config) error {
		reconciles.Add(1)
		return nil
	}

	// First tick re-binds drifted fxp0 -> must reconcile DHCP relay.
	d.reassertMgmtVRFOnce(context.Background())
	if got := reconciles.Load(); got != 1 {
		t.Fatalf("reconcileDHCPRelay calls after mgmt VRF re-bind = %d, want 1", got)
	}
	if seq := d.routing.VRFMasterMoveSeq("fxp0"); seq != 1 {
		t.Fatalf("VRFMasterMoveSeq(fxp0) = %d, want 1", seq)
	}

	// Second tick: em0 and fxp0 are both in vrf-mgmt -> no churn.
	d.reassertMgmtVRFOnce(context.Background())
	if got := reconciles.Load(); got != 1 {
		t.Fatalf("reconcileDHCPRelay calls after steady-state mgmt tick = %d, want 1", got)
	}
}
