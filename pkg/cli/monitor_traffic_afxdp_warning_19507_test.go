package cli

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type monitorTrafficUserspaceDP19507 struct {
	*dataplane.Manager
	loaded bool
	status dpuserspace.ProcessStatus
	err    error
}

func (d *monitorTrafficUserspaceDP19507) IsLoaded() bool {
	return d.loaded
}

func (d *monitorTrafficUserspaceDP19507) Status() (dpuserspace.ProcessStatus, error) {
	return d.status, d.err
}

type monitorTrafficNonUserspaceDP19507 struct {
	*dataplane.Manager
	loaded bool
}

func (d *monitorTrafficNonUserspaceDP19507) IsLoaded() bool {
	return d.loaded
}

func installStubTcpdump19507(t *testing.T) {
	t.Helper()
	binDir := t.TempDir()
	stub := filepath.Join(binDir, "tcpdump")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write stub tcpdump: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func newMonitorTrafficStore19507(t *testing.T) *configstore.Store {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"chassis cluster cluster-id 1 node 0",
		"chassis cluster authentication-key test-cluster-secret-key-19507",
		"chassis cluster control-interface em0",
		"chassis cluster peer-address 10.99.0.2",
		"chassis cluster fabric-peer-address 10.98.0.2",
		"chassis cluster reth-count 2",
		"chassis cluster redundancy-group 0 node 0 priority 200",
		"chassis cluster redundancy-group 1 node 0 priority 200",
		"interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"interfaces fxp0 unit 0 family inet address 10.136.0.1/24",
		"interfaces lo0 unit 0 family inet address 127.0.0.1/32",
		"interfaces ge-0/0/0 vlan-tagging",
		"interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
		"interfaces ge-0/0/0 unit 100 vlan-id 100",
		"interfaces ge-0/0/0 unit 100 family inet address 10.0.100.1/24",
		"interfaces xe-0/0/0 unit 0 family inet address 10.0.10.1/24",
		"interfaces et-0/0/0 unit 0 family inet address 10.0.11.1/24",
		"interfaces ge-0/0/1 gigether-options redundant-parent reth0",
		"interfaces reth0 vlan-tagging",
		"interfaces reth0 redundant-ether-options redundancy-group 1",
		"interfaces reth0 unit 0 family inet address 10.0.2.1/24",
		"interfaces reth0 unit 80 vlan-id 80",
		"interfaces reth0 unit 80 family inet address 10.0.80.1/24",
		"interfaces fab0 fabric-options member-interfaces ge-0/0/2",
		"interfaces fab0 unit 0 family inet address 10.98.0.1/24",
		"interfaces ge-0/0/2 vlan-tagging",
		"interfaces ge-0/0/2 unit 0 family inet address 10.98.1.1/24",
		"interfaces ge-0/0/2 unit 200 vlan-id 200",
		"interfaces ge-0/0/2 unit 200 family inet address 10.98.200.1/24",
		"interfaces ge-0/0/5 unit 0 family inet address 10.0.5.1/24",
		"interfaces ge-0/0/7 unit 0 family inet address 10.0.7.1/24",
		"interfaces gr-0/0/0 tunnel source 10.0.1.1",
		"interfaces gr-0/0/0 tunnel destination 10.0.1.2",
		"interfaces gr-0/0/0 unit 0 family inet address 10.200.0.1/30",
		"security zones security-zone trust interfaces ge-0/0/0.0",
		"security zones security-zone trust interfaces ge-0/0/0.100",
		"security zones security-zone trust interfaces xe-0/0/0.0",
		"security zones security-zone trust interfaces et-0/0/0.0",
		"security zones security-zone untrust interfaces reth0.0",
		"security zones security-zone untrust interfaces reth0.80",
		"security zones security-zone untrust interfaces gr-0/0/0.0",
		"security zones functional-zone management interfaces fxp0.0",
		"security zones functional-zone management interfaces em0.0",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return store
}

func newStandaloneMonitorTrafficStore19507(t *testing.T) *configstore.Store {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf-standalone.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"interfaces fxp0 unit 0 family inet address 10.136.0.1/24",
		"interfaces ge-0/0/0 vlan-tagging",
		"interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
		"interfaces ge-0/0/0 unit 100 vlan-id 100",
		"interfaces ge-0/0/0 unit 100 family inet address 10.0.100.1/24",
		"security zones security-zone trust interfaces ge-0/0/0.0",
		"security zones security-zone trust interfaces ge-0/0/0.100",
		"security zones functional-zone management interfaces fxp0.0",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return store
}

func runMonitorTrafficCaptured19507(t *testing.T, c *CLI, args ...string) string {
	t.Helper()
	var runErr error
	out := captureStdout(t, func() {
		runErr = c.handleMonitorTraffic(args)
	})
	if runErr != nil {
		t.Fatalf("handleMonitorTraffic(%v) error = %v\noutput:\n%s", args, runErr, out)
	}
	return out
}

type afxdpWarningExpectation19507 struct {
	wantBound      string
	expectParent   bool
	clustered      bool
	wantFabricHint bool
}

func assertAFXDPWarning19507(t *testing.T, label, out string, exp afxdpWarningExpectation19507) {
	t.Helper()
	for _, needle := range []string{
		"WARNING:",
		"AF_XDP",
		"AF_PACKET",
		"tcpdump",
		"slow-path",
		"0 packets captured",
		"monitor interface " + exp.wantBound,
		"Capturing on ",
	} {
		if !strings.Contains(out, needle) {
			t.Errorf("%s: output missing %q;\ngot:\n%s", label, needle, out)
		}
	}
	if exp.expectParent {
		wantPhrase := "uses AF_XDP-bound parent " + exp.wantBound
		if !strings.Contains(out, wantPhrase) {
			t.Errorf("%s: output missing %q;\ngot:\n%s", label, wantPhrase, out)
		}
	} else {
		wantPhrase := exp.wantBound + " is AF_XDP-bound"
		if !strings.Contains(out, wantPhrase) {
			t.Errorf("%s: output missing %q;\ngot:\n%s", label, wantPhrase, out)
		}
	}
	if exp.clustered {
		if !strings.Contains(out, "show chassis cluster data-plane statistics") {
			t.Errorf("%s: clustered output missing cluster data-plane statistics hint;\ngot:\n%s", label, out)
		}
	} else {
		if strings.Contains(out, "show chassis cluster") {
			t.Errorf("%s: standalone output must not recommend cluster commands;\ngot:\n%s", label, out)
		}
		if !strings.Contains(out, "show chassis forwarding") {
			t.Errorf("%s: standalone output missing standalone forwarding hint;\ngot:\n%s", label, out)
		}
	}
	hasFabricHint := strings.Contains(out, "show chassis cluster fabric statistics")
	if exp.wantFabricHint && !hasFabricHint {
		t.Errorf("%s: expected fabric telemetry hint;\ngot:\n%s", label, out)
	}
	if !exp.wantFabricHint && hasFabricHint {
		t.Errorf("%s: unexpected fabric telemetry hint;\ngot:\n%s", label, out)
	}
}

func assertNoWarning19507(t *testing.T, label, out string) {
	t.Helper()
	if !strings.Contains(out, "Capturing on ") {
		t.Errorf("%s: expected capture banner before tcpdump;\ngot:\n%s", label, out)
	}
	if strings.Contains(out, "WARNING:") {
		t.Errorf("%s: unexpected WARNING emitted;\ngot:\n%s", label, out)
	}
}

func TestMonitorTrafficAFXDPWarning19507_LiveUserspaceBindings(t *testing.T) {
	installStubTcpdump19507(t)
	store := newMonitorTrafficStore19507(t)

	dp := &monitorTrafficUserspaceDP19507{
		Manager: dataplane.New(),
		loaded:  true,
		status: dpuserspace.ProcessStatus{
			PID:             4242,
			Enabled:         true,
			ForwardingArmed: true,
			Bindings: []dpuserspace.BindingStatus{
				{Interface: "ge-0-0-0", Bound: true, XSKRegistered: true, Ready: true, Armed: true},
				{Interface: "xe-0-0-0", Bound: true, XSKRegistered: true, Ready: true},
				{Interface: "et-0-0-0", XSKRegistered: true},
				{Interface: "ge-0-0-1", Bound: true, Ready: true},
				{Interface: "ge-0-0-2", Bound: true, XSKRegistered: true, Ready: true},
				// Present in status with desired-state Armed=true (e.g. bind failure
				// or link-cycle stop_workers quiesce) but NOT Bound/XSKRegistered/Ready.
				{Interface: "ge-0-0-5", Registered: true, Armed: true},
			},
		},
	}
	c := &CLI{store: store, dp: dp}

	warnCases := []struct {
		iface        string
		wantBound    string
		expectParent bool
		wantFabric   bool
	}{
		{iface: "ge-0/0/0", wantBound: "ge-0-0-0"},
		{iface: "ge-0/0/0.0", wantBound: "ge-0-0-0"},
		{iface: "ge-0-0-0", wantBound: "ge-0-0-0"},
		{iface: "ge-0/0/0.100", wantBound: "ge-0-0-0", expectParent: true},
		{iface: "xe-0/0/0", wantBound: "xe-0-0-0"},
		{iface: "et-0/0/0", wantBound: "et-0-0-0"},
		{iface: "reth0", wantBound: "ge-0-0-1"},
		{iface: "reth0.80", wantBound: "ge-0-0-1", expectParent: true},
		{iface: "fab0", wantBound: "ge-0-0-2", expectParent: true, wantFabric: true},
		{iface: "ge-0/0/2", wantBound: "ge-0-0-2", wantFabric: true},
		{iface: "ge-0/0/2.200", wantBound: "ge-0-0-2", expectParent: true, wantFabric: true},
	}
	for _, tc := range warnCases {
		t.Run("warn_"+tc.iface, func(t *testing.T) {
			out := runMonitorTrafficCaptured19507(t, c, "interface", tc.iface, "count", "1")
			assertAFXDPWarning19507(t, tc.iface, out, afxdpWarningExpectation19507{
				wantBound:      tc.wantBound,
				expectParent:   tc.expectParent,
				clustered:      true,
				wantFabricHint: tc.wantFabric,
			})
		})
	}

	silentCases := []string{
		"em0",
		"em0.0",
		"fxp0",
		"fxp0.0",
		"lo0",
		"ge-0/0/5",
		"ge-0/0/7",
		"gr-0/0/0",
	}
	for _, iface := range silentCases {
		t.Run("silent_"+iface, func(t *testing.T) {
			out := runMonitorTrafficCaptured19507(t, c, "interface", iface, "count", "1")
			assertNoWarning19507(t, iface, out)
		})
	}

	t.Run("silent_unbound_fab0", func(t *testing.T) {
		cUnbound := &CLI{
			store: store,
			dp: &monitorTrafficUserspaceDP19507{
				Manager: dataplane.New(),
				loaded:  true,
				status: dpuserspace.ProcessStatus{
					PID:     4242,
					Enabled: true,
				},
			},
		}
		out := runMonitorTrafficCaptured19507(t, cUnbound, "interface", "fab0", "count", "1")
		assertNoWarning19507(t, "unbound fab0", out)
	})
}

func TestMonitorTrafficAFXDPWarning19507_StandaloneTelemetry(t *testing.T) {
	installStubTcpdump19507(t)
	store := newStandaloneMonitorTrafficStore19507(t)

	dp := &monitorTrafficUserspaceDP19507{
		Manager: dataplane.New(),
		loaded:  true,
		status: dpuserspace.ProcessStatus{
			PID:             4242,
			Enabled:         true,
			ForwardingArmed: true,
			Bindings: []dpuserspace.BindingStatus{
				{Interface: "ge-0-0-0", Bound: true, XSKRegistered: true, Ready: true},
			},
		},
	}
	c := &CLI{store: store, dp: dp}

	for _, tc := range []struct {
		iface        string
		expectParent bool
	}{
		{iface: "ge-0/0/0"},
		{iface: "ge-0/0/0.0"},
		{iface: "ge-0/0/0.100", expectParent: true},
	} {
		t.Run("standalone_"+tc.iface, func(t *testing.T) {
			out := runMonitorTrafficCaptured19507(t, c, "interface", tc.iface, "count", "1")
			assertAFXDPWarning19507(t, "standalone "+tc.iface, out, afxdpWarningExpectation19507{
				wantBound:    "ge-0-0-0",
				expectParent: tc.expectParent,
				clustered:    false,
			})
		})
	}

	outMgmt := runMonitorTrafficCaptured19507(t, c, "interface", "fxp0", "count", "1")
	assertNoWarning19507(t, "standalone fxp0", outMgmt)
}

func TestMonitorTrafficAFXDPWarning19507_SurvivesLiveIndirection(t *testing.T) {
	installStubTcpdump19507(t)
	store := newMonitorTrafficStore19507(t)

	t.Run("userspace_backend", func(t *testing.T) {
		backend := &monitorTrafficUserspaceDP19507{
			Manager: dataplane.New(),
			loaded:  true,
			status: dpuserspace.ProcessStatus{
				PID:             4242,
				Enabled:         true,
				ForwardingArmed: true,
				Bindings: []dpuserspace.BindingStatus{
					{Interface: "ge-0-0-0", Bound: true, XSKRegistered: true, Ready: true},
				},
			},
		}
		c, _ := newCLIWithLiveIndirection(t, backend)
		c.store = store

		outData := runMonitorTrafficCaptured19507(t, c, "interface", "ge-0/0/0", "count", "1")
		assertAFXDPWarning19507(t, "live-indirection ge-0/0/0", outData, afxdpWarningExpectation19507{
			wantBound: "ge-0-0-0",
			clustered: true,
		})

		outControl := runMonitorTrafficCaptured19507(t, c, "interface", "em0", "count", "1")
		assertNoWarning19507(t, "live-indirection em0", outControl)
	})

	t.Run("loaded_non_userspace_backend", func(t *testing.T) {
		backend := &monitorTrafficNonUserspaceDP19507{Manager: dataplane.New(), loaded: true}
		c, _ := newCLIWithLiveIndirection(t, backend)
		c.store = store

		outFab := runMonitorTrafficCaptured19507(t, c, "interface", "fab0", "count", "1")
		for _, needle := range []string{"WARNING:", "AF_PACKET", "show chassis cluster fabric statistics", "Capturing on "} {
			if !strings.Contains(outFab, needle) {
				t.Errorf("live-indirection loaded non-userspace fab0 missing %q;\ngot:\n%s", needle, outFab)
			}
		}
		outData := runMonitorTrafficCaptured19507(t, c, "interface", "ge-0/0/0", "count", "1")
		assertNoWarning19507(t, "live-indirection loaded non-userspace ge-0/0/0", outData)
	})

	t.Run("emptied_indirection_cell_silent", func(t *testing.T) {
		c, _ := newCLIWithLiveIndirection(t, nil)
		c.store = store

		for _, iface := range []string{"ge-0/0/0", "fab0", "em0"} {
			out := runMonitorTrafficCaptured19507(t, c, "interface", iface, "count", "1")
			assertNoWarning19507(t, "emptied-cell "+iface, out)
		}
	})
}

func TestMonitorTrafficAFXDPWarning19507_StatusErrorFallsBackToConfig(t *testing.T) {
	installStubTcpdump19507(t)
	store := newMonitorTrafficStore19507(t)

	t.Run("loaded_userspace_dp_falls_back", func(t *testing.T) {
		dp := &monitorTrafficUserspaceDP19507{
			Manager: dataplane.New(),
			loaded:  true,
			err:     errors.New("helper status socket temporarily unavailable"),
		}
		c := &CLI{store: store, dp: dp}

		for _, tc := range []struct {
			iface        string
			wantBound    string
			expectParent bool
			wantFabric   bool
		}{
			{iface: "ge-0/0/0", wantBound: "ge-0-0-0"},
			{iface: "ge-0/0/0.100", wantBound: "ge-0-0-0", expectParent: true},
			{iface: "reth0", wantBound: "ge-0-0-1"},
			{iface: "reth0.80", wantBound: "ge-0-0-1", expectParent: true},
			{iface: "fab0", wantBound: "ge-0-0-2", expectParent: true, wantFabric: true},
			{iface: "ge-0/0/2", wantBound: "ge-0-0-2", wantFabric: true},
			{iface: "ge-0/0/2.200", wantBound: "ge-0-0-2", expectParent: true, wantFabric: true},
		} {
			t.Run("fallback_warn_"+tc.iface, func(t *testing.T) {
				out := runMonitorTrafficCaptured19507(t, c, "interface", tc.iface, "count", "1")
				assertAFXDPWarning19507(t, "fallback "+tc.iface, out, afxdpWarningExpectation19507{
					wantBound:      tc.wantBound,
					expectParent:   tc.expectParent,
					clustered:      true,
					wantFabricHint: tc.wantFabric,
				})
			})
		}

		for _, iface := range []string{"em0", "fxp0", "lo0", "ge-0/0/7", "gr-0/0/0"} {
			t.Run("fallback_silent_"+iface, func(t *testing.T) {
				out := runMonitorTrafficCaptured19507(t, c, "interface", iface, "count", "1")
				assertNoWarning19507(t, "fallback "+iface, out)
			})
		}
	})

	t.Run("unloaded_userspace_dp_stays_silent", func(t *testing.T) {
		dp := &monitorTrafficUserspaceDP19507{
			Manager: dataplane.New(),
			loaded:  false,
			err:     errors.New("userspace dataplane helper not running"),
		}
		c := &CLI{store: store, dp: dp}

		for _, iface := range []string{"ge-0/0/0", "ge-0/0/0.100", "reth0", "reth0.80", "fab0", "em0", "fxp0"} {
			out := runMonitorTrafficCaptured19507(t, c, "interface", iface, "count", "1")
			assertNoWarning19507(t, "unloaded-userspace "+iface, out)
		}
	})
}

func TestMonitorTrafficAFXDPWarning19507_NonUserspaceAndNilDataplane(t *testing.T) {
	installStubTcpdump19507(t)
	store := newMonitorTrafficStore19507(t)

	t.Run("nil_dp_silent", func(t *testing.T) {
		c := &CLI{store: store}
		for _, iface := range []string{"ge-0/0/0", "reth0", "fab0", "em0", "fxp0"} {
			out := runMonitorTrafficCaptured19507(t, c, "interface", iface, "count", "1")
			assertNoWarning19507(t, "nil-dp "+iface, out)
		}
	})

	t.Run("non_userspace_unloaded_silent", func(t *testing.T) {
		c := &CLI{store: store, dp: &monitorTrafficNonUserspaceDP19507{Manager: dataplane.New(), loaded: false}}
		for _, iface := range []string{"ge-0/0/0", "reth0", "fab0", "em0", "fxp0"} {
			out := runMonitorTrafficCaptured19507(t, c, "interface", iface, "count", "1")
			assertNoWarning19507(t, "unloaded "+iface, out)
		}
	})

	t.Run("non_userspace_loaded_warns_only_fabric", func(t *testing.T) {
		c := &CLI{store: store, dp: &monitorTrafficNonUserspaceDP19507{Manager: dataplane.New(), loaded: true}}
		for _, iface := range []string{"ge-0/0/0", "ge-0/0/0.100", "reth0", "em0", "fxp0"} {
			out := runMonitorTrafficCaptured19507(t, c, "interface", iface, "count", "1")
			assertNoWarning19507(t, "non-userspace-loaded "+iface, out)
		}
		outFab := runMonitorTrafficCaptured19507(t, c, "interface", "fab0", "count", "1")
		for _, needle := range []string{"WARNING:", "AF_PACKET", "show chassis cluster fabric statistics", "Capturing on "} {
			if !strings.Contains(outFab, needle) {
				t.Errorf("non-userspace loaded fab0 missing %q;\ngot:\n%s", needle, outFab)
			}
		}
	})
}

func TestMonitorTrafficAFXDPWarning19507_PerUnitTunnelAndCustomFabric(t *testing.T) {
	dp := &monitorTrafficUserspaceDP19507{
		Manager: dataplane.New(),
		loaded:  true,
		status: dpuserspace.ProcessStatus{
			PID:     4242,
			Enabled: true,
			Bindings: []dpuserspace.BindingStatus{
				{Interface: "ge-0-0-0", Bound: true, XSKRegistered: true},
				{Interface: "ge-0-0-2", Bound: true, XSKRegistered: true},
			},
		},
	}

	t.Run("per_unit_tunnel_on_bound_physical_nic_stays_silent", func(t *testing.T) {
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/0": {
						Name: "ge-0/0/0",
						Units: map[int]*config.InterfaceUnit{
							0: {Number: 0},
							10: {
								Number: 10,
								Tunnel: &config.TunnelConfig{Name: "gre-u10", Mode: "gre"},
							},
						},
					},
				},
			},
		}
		c := &CLI{dp: dp}
		if got := c.monitorTrafficVisibilityWarning(cfg, "ge-0/0/0.10", "gre-u10", "gre-u10"); got != "" {
			t.Fatalf("per-unit tunnel ge-0/0/0.10 on bound parent emitted warning:\n%s", got)
		}
	})

	t.Run("custom_cluster_fabric_interface_and_vlan_member", func(t *testing.T) {
		cfg := &config.Config{
			Chassis: config.ChassisConfig{
				Cluster: &config.ClusterConfig{
					FabricInterface: "link-fab0",
				},
			},
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"link-fab0": {
						Name:              "link-fab0",
						LocalFabricMember: "ge-0/0/2.200",
					},
				},
			},
		}
		c := &CLI{dp: dp}
		got := c.monitorTrafficVisibilityWarning(cfg, "link-fab0", "link-fab0", "link-fab0")
		for _, needle := range []string{
			"WARNING:",
			"uses AF_XDP-bound parent ge-0-0-2",
			"monitor interface ge-0-0-2",
			"show chassis cluster data-plane statistics",
			"show chassis cluster fabric statistics",
		} {
			if !strings.Contains(got, needle) {
				t.Errorf("custom fabric interface warning missing %q;\ngot:\n%s", needle, got)
			}
		}
	})
}

func TestMonitorTrafficAFXDPWarning19507_TerminalSanitization(t *testing.T) {
	got := formatUserspaceMonitorTrafficWarning("bad\x1b[31m.100", "bad\x1b[31m", true, true)
	if strings.Contains(got, "\x1b") {
		t.Fatalf("warning contains raw ESC byte:\n%q", got)
	}
	if !strings.Contains(got, `\x1b[31m`) {
		t.Fatalf("warning did not escape CSI sequence:\n%s", got)
	}
}

func TestMonitorTrafficAFXDPWarning19507_AllowHostInterface(t *testing.T) {
	installStubTcpdump19507(t)
	store := newMonitorTrafficStore19507(t)

	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("net.Interfaces: %v", err)
	}
	var hostIface string
	for _, ifc := range ifaces {
		if _, cp := dataplane.ControlPlaneNetdevNameClass(ifc.Name); cp {
			continue
		}
		if strings.HasPrefix(ifc.Name, "fab") {
			continue
		}
		if _, configured := resolveConfiguredMonitorTrafficInterface(store.ActiveConfig(), ifc.Name); configured {
			continue
		}
		hostIface = ifc.Name
		break
	}
	if hostIface == "" {
		t.Fatalf("no unconfigured non-control-plane host interface found")
	}

	boundDP := &monitorTrafficUserspaceDP19507{
		Manager: dataplane.New(),
		loaded:  true,
		status: dpuserspace.ProcessStatus{
			PID:     4242,
			Enabled: true,
			Bindings: []dpuserspace.BindingStatus{
				{Interface: hostIface, Bound: true, XSKRegistered: true},
			},
		},
	}
	cBound := &CLI{store: store, dp: boundDP}
	outBound := runMonitorTrafficCaptured19507(t, cBound, "interface", hostIface, monitorTrafficHostInterfaceFlag, "count", "1")
	assertAFXDPWarning19507(t, "allow-host bound "+hostIface, outBound, afxdpWarningExpectation19507{
		wantBound: hostIface,
		clustered: true,
	})

	unboundDP := &monitorTrafficUserspaceDP19507{
		Manager: dataplane.New(),
		loaded:  true,
		status: dpuserspace.ProcessStatus{
			PID:     4242,
			Enabled: true,
		},
	}
	cUnbound := &CLI{store: store, dp: unboundDP}
	outUnbound := runMonitorTrafficCaptured19507(t, cUnbound, "interface", hostIface, monitorTrafficHostInterfaceFlag, "count", "1")
	assertNoWarning19507(t, "allow-host unbound "+hostIface, outUnbound)
}
