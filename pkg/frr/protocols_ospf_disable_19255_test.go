package frr

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19255: OSPFv2 `area X interface Y disable` appended Y to interfaceOrder
// before checking iface.Disable, leaving renderedAreaByInterface[Y] unset and
// emitting a nameless `interface \nexit\n!\n` block that failed every FRR
// reload (`frr-reload.py` / `vtysh -m -f`). Same-area resolved aliases also
// bypassed `u.Disable = u.Disable || src.Disable` in both OSPFv2 and OSPFv3,
// and disabled+enabled across different areas duplicated interfaceOrder.

func TestOSPFInterfaceDisableNoNamelessBlock19255(t *testing.T) {
	t.Run("ospfv2 sole disabled interface", func(t *testing.T) {
		logs, restore := captureSlog12186()
		defer restore()
		ospf := &config.OSPFConfig{Areas: []*config.OSPFArea{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFInterface{
				{Name: "ge-0/0/1.0", Disable: true},
			}},
		}}
		got := New().generateProtocols(ospf, nil, nil, nil, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if strings.Contains(got, "\ninterface ") || strings.HasPrefix(got, "interface ") {
			t.Fatalf("sole disabled interface must emit no interface block:\n%s", got)
		}
		if strings.Contains(logs.String(), "#9820") {
			t.Fatalf("disabled interface emitted spurious #9820 invalid-area warning: %s", logs.String())
		}
	})

	t.Run("ospfv3 sole disabled interface", func(t *testing.T) {
		logs, restore := captureSlog12186()
		defer restore()
		v3 := &config.OSPFv3Config{Areas: []*config.OSPFv3Area{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFv3Interface{
				{Name: "ge-0/0/1.0", Disable: true},
			}},
		}}
		got := New().generateProtocols(nil, v3, nil, nil, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if strings.Contains(got, "\ninterface ") || strings.HasPrefix(got, "interface ") {
			t.Fatalf("sole disabled OSPFv3 interface must emit no interface block:\n%s", got)
		}
		if strings.Contains(logs.String(), "#9820") {
			t.Fatalf("disabled OSPFv3 interface emitted spurious #9820 invalid-area warning: %s", logs.String())
		}
	})

	t.Run("routing-instance ospfv2 and ospfv3 disabled interface", func(t *testing.T) {
		cfg := compileTree12186(t, true,
			"set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24",
			"set routing-instances BLUE instance-type virtual-router",
			"set routing-instances BLUE interface ge-0/0/1.0",
			"set routing-instances BLUE interface ge-0/0/2.0",
			"set routing-instances BLUE protocols ospf area 0.0.0.0 interface ge-0/0/1.0 disable",
			"set routing-instances BLUE protocols ospf area 0.0.0.0 interface ge-0/0/2.0 cost 20",
			"set routing-instances BLUE protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 disable",
			"set routing-instances BLUE protocols ospf3 area 0.0.0.0 interface ge-0/0/2.0 cost 30",
		)
		if len(cfg.RoutingInstances) != 1 {
			t.Fatalf("want 1 routing instance, got %d", len(cfg.RoutingInstances))
		}
		ri := cfg.RoutingInstances[0]
		fc := &FullConfig{
			IfNameResolver: cfg.ResolveKernelIfName,
			Instances: []InstanceConfig{{
				VRFName: "vrf-BLUE",
				OSPF:    ri.OSPF,
				OSPFv3:  ri.OSPFv3,
			}},
		}
		got := New().buildManagedSection(fc)
		assertNoBareInterfaceLine19255(t, got)
		if strings.Contains(got, "ge-0-0-1") {
			t.Fatalf("disabled VRF OSPF/OSPFv3 interface rendered:\n%s", got)
		}
		if n := countInterfaceBlocks12186(got, "ge-0-0-2"); n != 2 {
			t.Fatalf("want 2 ge-0-0-2 blocks (OSPFv2 + OSPFv3), got %d:\n%s", n, got)
		}
		if !strings.Contains(got, " ip ospf cost 20\n") || !strings.Contains(got, " ipv6 ospf6 cost 30\n") {
			t.Fatalf("enabled VRF OSPF/OSPFv3 sibling missing:\n%s", got)
		}
	})
}

func TestOSPFMultiAreaDisableEnableRendersOnce19255(t *testing.T) {
	t.Run("ospfv2 disabled-area0 then enabled-area1", func(t *testing.T) {
		logs, restore := captureSlog12186()
		defer restore()
		ospf := &config.OSPFConfig{Areas: []*config.OSPFArea{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFInterface{{Name: "eth0", Disable: true, Passive: true, Cost: 10}}},
			{ID: "0.0.0.1", Interfaces: []*config.OSPFInterface{{Name: "eth0", Cost: 25}}},
		}}
		got := New().generateProtocols(ospf, nil, nil, nil, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if n := countInterfaceBlocks12186(got, "eth0"); n != 1 {
			t.Fatalf("want 1 eth0 block, got %d:\n%s", n, got)
		}
		if !strings.Contains(got, " ip ospf area 0.0.0.1\n") || !strings.Contains(got, " ip ospf cost 25\n") {
			t.Fatalf("enabled area 0.0.0.1 settings missing:\n%s", got)
		}
		if strings.Contains(got, "passive-interface eth0") || strings.Contains(got, "ip ospf cost 10") {
			t.Fatalf("disabled area 0.0.0.0 settings leaked into area 0.0.0.1:\n%s", got)
		}
		if strings.Contains(logs.String(), "dropping an OSPF interface assigned to multiple areas") {
			t.Fatalf("disabled area must not trigger #11400 multi-area warning: %s", logs.String())
		}
	})

	t.Run("ospfv2 enabled-area0 then disabled-area1", func(t *testing.T) {
		logs, restore := captureSlog12186()
		defer restore()
		ospf := &config.OSPFConfig{Areas: []*config.OSPFArea{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFInterface{{Name: "eth0", Cost: 10}}},
			{ID: "0.0.0.1", Interfaces: []*config.OSPFInterface{{Name: "eth0", Disable: true, Passive: true, Cost: 25}}},
		}}
		got := New().generateProtocols(ospf, nil, nil, nil, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if n := countInterfaceBlocks12186(got, "eth0"); n != 1 {
			t.Fatalf("want 1 eth0 block, got %d:\n%s", n, got)
		}
		if !strings.Contains(got, " ip ospf area 0.0.0.0\n") || !strings.Contains(got, " ip ospf cost 10\n") {
			t.Fatalf("enabled area 0.0.0.0 settings missing:\n%s", got)
		}
		if strings.Contains(got, "passive-interface eth0") || strings.Contains(got, "ip ospf cost 25") {
			t.Fatalf("disabled area 0.0.0.1 settings leaked:\n%s", got)
		}
		if strings.Contains(logs.String(), "dropping an OSPF interface assigned to multiple areas") {
			t.Fatalf("disabled area must not trigger #11400 multi-area warning: %s", logs.String())
		}
	})

	t.Run("ospfv3 disabled-area0 then enabled-area1", func(t *testing.T) {
		logs, restore := captureSlog12186()
		defer restore()
		v3 := &config.OSPFv3Config{Areas: []*config.OSPFv3Area{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFv3Interface{{Name: "eth0", Disable: true, Cost: 10}}},
			{ID: "0.0.0.1", Interfaces: []*config.OSPFv3Interface{{Name: "eth0", Cost: 25}}},
		}}
		got := New().generateProtocols(nil, v3, nil, nil, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if n := countInterfaceBlocks12186(got, "eth0"); n != 1 {
			t.Fatalf("want 1 eth0 block, got %d:\n%s", n, got)
		}
		if !strings.Contains(got, " ipv6 ospf6 area 0.0.0.1\n") || !strings.Contains(got, " ipv6 ospf6 cost 25\n") {
			t.Fatalf("enabled OSPFv3 area 0.0.0.1 settings missing:\n%s", got)
		}
		if strings.Contains(logs.String(), "dropping an OSPFv3 interface assigned to multiple areas") {
			t.Fatalf("disabled area must not trigger #11400 multi-area warning: %s", logs.String())
		}
	})

	t.Run("ospfv3 enabled-area0 then disabled-area1", func(t *testing.T) {
		logs, restore := captureSlog12186()
		defer restore()
		v3 := &config.OSPFv3Config{Areas: []*config.OSPFv3Area{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFv3Interface{{Name: "eth0", Cost: 10}}},
			{ID: "0.0.0.1", Interfaces: []*config.OSPFv3Interface{{Name: "eth0", Disable: true, Cost: 25}}},
		}}
		got := New().generateProtocols(nil, v3, nil, nil, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if n := countInterfaceBlocks12186(got, "eth0"); n != 1 {
			t.Fatalf("want 1 eth0 block, got %d:\n%s", n, got)
		}
		if !strings.Contains(got, " ipv6 ospf6 area 0.0.0.0\n") || !strings.Contains(got, " ipv6 ospf6 cost 10\n") {
			t.Fatalf("enabled OSPFv3 area 0.0.0.0 settings missing:\n%s", got)
		}
		if strings.Contains(logs.String(), "dropping an OSPFv3 interface assigned to multiple areas") {
			t.Fatalf("disabled area must not trigger #11400 multi-area warning: %s", logs.String())
		}
	})
}

func TestOSPFResolvedAliasDisableWins19255(t *testing.T) {
	for _, proto := range []string{"ospf", "ospf3"} {
		for _, areas := range [][2]string{{"0", "0"}, {"0", "0.0.0.0"}, {"0.0.0.0", "0"}} {
			for _, disableFirst := range []bool{true, false} {
				order := "enabled-first"
				if disableFirst {
					order = "disable-first"
				}
				name := proto + "-" + areas[0] + "-" + areas[1] + "-" + order
				t.Run(name, func(t *testing.T) {
					disableCmd := "set protocols " + proto + " area " + areas[0] + " interface ge-0/0/1 disable"
					enableCostCmd := "set protocols " + proto + " area " + areas[1] + " interface ge-0/0/1.0 cost 10"
					enablePassiveCmd := "set protocols " + proto + " area " + areas[1] + " interface ge-0/0/1.0 passive"
					cmds := []string{
						"set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24",
						"set protocols " + proto + " area 0.0.0.0 interface ge-0/0/2.0 cost 5",
					}
					if disableFirst {
						cmds = append(cmds, disableCmd, enableCostCmd, enablePassiveCmd)
					} else {
						cmds = append(cmds, enableCostCmd, enablePassiveCmd, disableCmd)
					}
					cfg := compileTree12186(t, true, cmds...)
					got := renderManaged12186(cfg)
					assertNoBareInterfaceLine19255(t, got)
					if strings.Contains(got, "ge-0-0-1") {
						t.Fatalf("resolved-alias disable must suppress ge-0-0-1 (including passive-interface):\n%s", got)
					}
					if n := countInterfaceBlocks12186(got, "ge-0-0-2"); n != 1 {
						t.Fatalf("enabled sibling ge-0-0-2 must still render once, got %d:\n%s", n, got)
					}
				})
			}
		}
	}
}

func TestProtocolEmptyInterfaceNameBelt19255(t *testing.T) {
	m := New()

	t.Run("ospfv2", func(t *testing.T) {
		ospf := &config.OSPFConfig{Areas: []*config.OSPFArea{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFInterface{
				nil,
				{Name: "", Passive: true},
				{Name: "eth0 bad", Cost: 5},
				{Name: "ge-0-0-0", Cost: 10},
			}},
		}}
		got := m.generateProtocols(ospf, nil, nil, nil, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if strings.Contains(got, "passive-interface \n") || strings.Contains(got, "eth0 bad") {
			t.Fatalf("unrenderable OSPFv2 interface name leaked:\n%s", got)
		}
		if n := countInterfaceBlocks12186(got, "ge-0-0-0"); n != 1 {
			t.Fatalf("valid OSPFv2 sibling must render once, got %d:\n%s", n, got)
		}
	})

	t.Run("ospfv3", func(t *testing.T) {
		v3 := &config.OSPFv3Config{Areas: []*config.OSPFv3Area{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFv3Interface{
				nil,
				{Name: ""},
				{Name: "eth0 bad"},
				{Name: "ge-0-0-0", Cost: 10},
			}},
		}}
		got := m.generateProtocols(nil, v3, nil, nil, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if strings.Contains(got, "eth0 bad") {
			t.Fatalf("unrenderable OSPFv3 interface name leaked:\n%s", got)
		}
		if n := countInterfaceBlocks12186(got, "ge-0-0-0"); n != 1 {
			t.Fatalf("valid OSPFv3 sibling must render once, got %d:\n%s", n, got)
		}
	})

	t.Run("isis", func(t *testing.T) {
		isis := &config.ISISConfig{
			NET:   "49.0001.0100.0000.0001.00",
			Level: "level-2",
			Interfaces: []*config.ISISInterface{
				nil,
				{Name: ""},
				{Name: "eth0 bad"},
				{Name: "ge-0-0-0"},
			},
		}
		got := m.generateProtocols(nil, nil, nil, nil, isis, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if strings.Contains(got, "eth0 bad") {
			t.Fatalf("unrenderable IS-IS interface name leaked:\n%s", got)
		}
		if n := countInterfaceBlocks12186(got, "ge-0-0-0"); n != 1 {
			t.Fatalf("valid IS-IS sibling must render once, got %d:\n%s", n, got)
		}
	})

	t.Run("rip", func(t *testing.T) {
		rip := &config.RIPConfig{
			Interfaces: []string{"", "eth0 bad", "ge-0-0-0"},
			Passive:    []string{"", "eth0 bad", "ge-0-0-0"},
			AuthType:   "md5",
			AuthKey:    config.NewSecret("rip-key-19255"),
		}
		got := m.generateProtocols(nil, nil, nil, rip, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if strings.Contains(got, " network \n") || strings.Contains(got, " passive-interface \n") || strings.Contains(got, "eth0 bad") {
			t.Fatalf("unrenderable RIP interface name leaked:\n%s", got)
		}
		if n := countInterfaceBlocks12186(got, "ge-0-0-0"); n != 1 {
			t.Fatalf("valid RIP sibling must render once, got %d:\n%s", n, got)
		}
	})
}

func runVtyshMarkFile19255(t *testing.T, vtysh, rendered string) ([]byte, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "frr.conf")
	if err := os.WriteFile(path, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, vtysh, "-m", "-f", path,
		"--config_dir", dir, "--vty_socket", dir).CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("vtysh -m -f did not finish: %v\n%s", ctx.Err(), output)
	}
	return output, err
}

func TestOSPFInterfaceDisableVtyshValidation19255(t *testing.T) {
	vtysh := frrVtyshBinary12185(t)

	cases := []struct {
		name string
		cmds []string
	}{
		{
			name: "ospfv2 sole disabled interface",
			cmds: []string{
				"set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 disable",
			},
		},
		{
			name: "ospfv2 mixed enabled and disabled",
			cmds: []string{
				"set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24",
				"set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 disable",
				"set protocols ospf area 0.0.0.0 interface ge-0/0/2.0 cost 10",
			},
		},
		{
			name: "ospfv2 resolved-alias disable precedence",
			cmds: []string{
				"set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24",
				"set protocols ospf area 0.0.0.0 interface ge-0/0/1 disable",
				"set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 cost 10",
				"set protocols ospf area 0.0.0.0 interface ge-0/0/2.0 cost 20",
			},
		},
		{
			name: "ospfv3 mixed enabled and disabled",
			cmds: []string{
				"set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8::1/64",
				"set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 disable",
				"set protocols ospf3 area 0.0.0.0 interface ge-0/0/2.0 cost 10",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := compileTree12186(t, true, tc.cmds...)
			rendered := renderManaged12186(cfg)
			assertNoBareInterfaceLine19255(t, rendered)
			if out, err := validateRenderedRouting11417(t, vtysh, rendered); err != nil {
				t.Fatalf("vtysh -C -f rejected rendered config: %v\n%s\nconfig:\n%s", err, out, rendered)
			}
			if out, err := runVtyshMarkFile19255(t, vtysh, rendered); err != nil {
				t.Fatalf("vtysh -m -f rejected rendered config: %v\n%s\nconfig:\n%s", err, out, rendered)
			}
		})
	}

	t.Run("negative control bare interface line rejected by vtysh", func(t *testing.T) {
		broken := "router ospf\nexit\n!\ninterface \nexit\n!\n"
		out, err := validateRenderedRouting11417(t, vtysh, broken)
		if err == nil {
			t.Fatalf("vtysh -C -f did not reject bare `interface ` line:\n%s", out)
		}
		if !strings.Contains(string(out), "Command incomplete") {
			t.Fatalf("vtysh -C -f failure did not report Command incomplete: %v\n%s", err, out)
		}
		out, err = runVtyshMarkFile19255(t, vtysh, broken)
		if err == nil {
			t.Fatalf("vtysh -m -f did not reject bare `interface ` line:\n%s", out)
		}
		if !strings.Contains(string(out), "Command incomplete") {
			t.Fatalf("vtysh -m -f failure did not report Command incomplete: %v\n%s", err, out)
		}
	})
}

func TestOSPFInterfaceSettingsDisableAlignment19255(t *testing.T) {
	t.Run("disabled area0 plus enabled area1 broadcast suppresses p2p fallback", func(t *testing.T) {
		logs, restore := captureSlog12186()
		defer restore()
		ospf := &config.OSPFConfig{Areas: []*config.OSPFArea{
			nil,
			{ID: "0.0.0.0", Interfaces: []*config.OSPFInterface{{Name: "eth0", Disable: true}}},
			{ID: "0.0.0.1", Interfaces: []*config.OSPFInterface{{Name: "eth0", NetworkType: "broadcast"}}},
		}}
		fc := &FullConfig{
			OSPF:                  ospf,
			InterfacePointToPoint: map[string]bool{"eth0": true},
		}
		got := New().buildManagedSection(fc)
		assertNoBareInterfaceLine19255(t, got)
		if strings.Contains(got, " ip ospf network point-to-point\n") {
			t.Fatalf("conflicting p2p fallback emitted despite active area1 broadcast:\n%s", got)
		}
		if n := strings.Count(got, " ip ospf network broadcast\n"); n != 1 {
			t.Fatalf("want 1 broadcast line, got %d:\n%s", n, got)
		}
		if n := strings.Count(got, " ip ospf area 0.0.0.1\n"); n != 1 {
			t.Fatalf("want 1 area 0.0.0.1 activation, got %d:\n%s", n, got)
		}
		if strings.Contains(logs.String(), "dropping an OSPF interface assigned to multiple areas") {
			t.Fatalf("unexpected multi-area drop warning: %s", logs.String())
		}
	})

	t.Run("disabled broadcast fragment does not suppress p2p fallback", func(t *testing.T) {
		ospf := &config.OSPFConfig{Areas: []*config.OSPFArea{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFInterface{{Name: "eth0", NetworkType: "broadcast", Disable: true}}},
		}}
		fc := &FullConfig{
			OSPF:                  ospf,
			InterfacePointToPoint: map[string]bool{"eth0": true},
		}
		got := New().buildManagedSection(fc)
		assertNoBareInterfaceLine19255(t, got)
		if n := strings.Count(got, " ip ospf network point-to-point\n"); n != 1 {
			t.Fatalf("disabled OSPF fragment must not suppress p2p fallback, got %d:\n%s", n, got)
		}
		if strings.Contains(got, " ip ospf network broadcast\n") {
			t.Fatalf("disabled OSPF broadcast leaked:\n%s", got)
		}
	})

	t.Run("no duplicate warnings when buildManagedSection runs interface settings and OSPF", func(t *testing.T) {
		logs, restore := captureSlog12186()
		defer restore()
		ospf := &config.OSPFConfig{Areas: []*config.OSPFArea{
			{ID: "0.0.0.0", Interfaces: []*config.OSPFInterface{{Name: "eth0", Cost: 10}}},
			{ID: "0.0.0.1", Interfaces: []*config.OSPFInterface{{Name: "eth0", Cost: 20}}},
		}}
		fc := &FullConfig{
			OSPF:                  ospf,
			InterfacePointToPoint: map[string]bool{"eth0": true},
		}
		_ = New().buildManagedSection(fc)
		if n := strings.Count(logs.String(), "dropping an OSPF interface assigned to multiple areas"); n != 1 {
			t.Fatalf("want exactly 1 #11400 warning across buildManagedSection, got %d:\n%s", n, logs.String())
		}
	})
}

func TestOSPFVirtualLinkResolvedAliasDisabledTransit19255(t *testing.T) {
	for _, disableFirst := range []bool{true, false} {
		name := "enabled-first"
		if disableFirst {
			name = "disable-first"
		}
		t.Run(name, func(t *testing.T) {
			logs, restore := captureSlog12186()
			defer restore()
			disableCmd := "set protocols ospf area 0.0.0.1 interface ge-0/0/1 disable"
			enableCmd := "set protocols ospf area 0.0.0.1 interface ge-0/0/1.0 cost 10"
			cmds := []string{
				"set protocols ospf area 0.0.0.1 virtual-link 10.0.0.2",
			}
			if disableFirst {
				cmds = append(cmds, disableCmd, enableCmd)
			} else {
				cmds = append(cmds, enableCmd, disableCmd)
			}
			cfg := compileTree12186(t, true, cmds...)
			got := renderManaged12186(cfg)
			assertNoBareInterfaceLine19255(t, got)
			if strings.Contains(got, "virtual-link") {
				t.Fatalf("VL must be omitted when sole transit interface is disabled via resolved alias:\n%s", got)
			}
			if strings.Contains(got, "ge-0-0-1") {
				t.Fatalf("resolved-alias disabled transit interface rendered:\n%s", got)
			}
			logsStr := logs.String()
			if !strings.Contains(logsStr, "omitting an OSPF virtual-link whose transit area renders no interface (#16631)") {
				t.Fatalf("expected #16631 VL drop warning, got:\n%s", logsStr)
			}
			if strings.Contains(logsStr, "transit_interface_present=true") || strings.Contains(logsStr, "ha_kept=true") {
				t.Fatalf("disabled transit alias must not claim transit_interface_present=true / ha_kept=true:\n%s", logsStr)
			}
		})
	}
}

func TestOSPFPassiveDefaultNoPassiveDisable19255(t *testing.T) {
	t.Run("direct no-passive plus disable", func(t *testing.T) {
		ospf := &config.OSPFConfig{
			PassiveDefault: true,
			Areas: []*config.OSPFArea{{
				ID: "0.0.0.0",
				Interfaces: []*config.OSPFInterface{
					{Name: "ge-0/0/0.0", NoPassive: true},
					{Name: "ge-0/0/1.0", NoPassive: true, Disable: true},
				},
			}},
		}
		got := New().generateProtocols(ospf, nil, nil, nil, nil, "", 0, nil, nil)
		assertNoBareInterfaceLine19255(t, got)
		if !strings.Contains(got, " passive-interface default\n") {
			t.Fatalf("passive-interface default missing:\n%s", got)
		}
		if !strings.Contains(got, " no passive-interface ge-0/0/0.0\n") {
			t.Fatalf("enabled sibling no passive-interface missing:\n%s", got)
		}
		if strings.Contains(got, "ge-0/0/1.0") {
			t.Fatalf("disabled NoPassive interface leaked:\n%s", got)
		}
	})

	for _, disableFirst := range []bool{true, false} {
		name := "resolved-alias-enabled-first"
		if disableFirst {
			name = "resolved-alias-disable-first"
		}
		t.Run(name, func(t *testing.T) {
			cfg := compileTree12186(t, true,
				"set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24",
			)
			disFrag := &config.OSPFInterface{Name: "ge-0/0/1", Disable: true}
			enFrag := &config.OSPFInterface{Name: "ge-0/0/1.0", NoPassive: true}
			ifaces := []*config.OSPFInterface{{Name: "ge-0/0/2.0", NoPassive: true}}
			if disableFirst {
				ifaces = append(ifaces, disFrag, enFrag)
			} else {
				ifaces = append(ifaces, enFrag, disFrag)
			}
			fc := &FullConfig{
				IfNameResolver: cfg.ResolveKernelIfName,
				OSPF: &config.OSPFConfig{
					PassiveDefault: true,
					Areas: []*config.OSPFArea{{
						ID:         "0.0.0.0",
						Interfaces: ifaces,
					}},
				},
			}
			got := New().buildManagedSection(fc)
			assertNoBareInterfaceLine19255(t, got)
			if !strings.Contains(got, " no passive-interface ge-0-0-2\n") {
				t.Fatalf("enabled sibling no passive-interface missing:\n%s", got)
			}
			if strings.Contains(got, "ge-0-0-1") {
				t.Fatalf("resolved-alias disabled NoPassive interface leaked:\n%s", got)
			}
		})
	}
}
