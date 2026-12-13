package config

import (
	"strings"
	"testing"
)

// #15654: L2 content under `family ethernet-switching` / `family bridge`
// (access/trunk VLAN configuration) and filter/policer/sample bindings
// under those families compiled to nothing on strict commit — only the
// generic #10707 advisory, or nothing at all for the braced bridge form.
// compileInterfaces builds only inet/inet6 units, so the gate in
// validateUnsupportedInterfaceStanzasAST now fails closed (strict) /
// warns (lenient) for that content, and policer bindings can no longer
// bypass #12656 by hiding under an L2 family.

func assertStrictReject15654(t *testing.T, tree *ConfigTree, want ...string) {
	t.Helper()
	_, err := CompileConfig(tree)
	if err == nil {
		t.Fatalf("strict compile must reject #15654 content %v", want)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("strict error %q must contain %q", err, w)
		}
	}
}

func assertLenientWarns15654(t *testing.T, tree *ConfigTree, want ...string) {
	t.Helper()
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("lenient compile must boot: %v", err)
	}
	for _, warning := range cfg.Warnings {
		if !strings.Contains(warning, "#15654") {
			continue
		}
		ok := true
		for _, w := range want {
			if !strings.Contains(warning, w) {
				ok = false
				break
			}
		}
		if ok {
			return
		}
	}
	t.Fatalf("lenient warnings %q lack a #15654 warning containing %v", cfg.Warnings, want)
}

// #19575 supersedes the #15654 L2-content rejection: `family ethernet-switching`
// and `family bridge` access/trunk VLAN config and `filter input|output` are now
// natively compiled and enforced by userspace-dp. Unconsumed `policer` and `sample`
// bindings (and `ccc`/`vpls` bindings) remain fail-closed under #15654.
func TestL2FamilyContentCompiled19575(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(*testing.T) *ConfigTree
		check func(*testing.T, *InterfaceUnit)
	}{
		{"es access hier", func(t *testing.T) *ConfigTree {
			return hierTree(t, "interfaces { ge-0/0/0 { unit 0 { family ethernet-switching { port-mode access; vlan { members 100; } } } } }")
		}, func(t *testing.T, u *InterfaceUnit) {
			if u.BridgeMode != "access" || len(u.BridgeVLANMembers) != 1 || u.BridgeVLANMembers[0] != 100 {
				t.Fatalf("unexpected L2 unit: %+v", u)
			}
		}},
		{"es trunk hier", func(t *testing.T) *ConfigTree {
			return hierTree(t, "interfaces { ge-0/0/0 { unit 0 { family ethernet-switching { interface-mode trunk; vlan { members [ 100 200 ]; } } } } }")
		}, func(t *testing.T, u *InterfaceUnit) {
			if u.BridgeMode != "trunk" || len(u.BridgeVLANMembers) != 2 {
				t.Fatalf("unexpected L2 trunk unit: %+v", u)
			}
		}},
		{"es access flat port-mode", func(t *testing.T) *ConfigTree {
			return flatTreeFromSets(t, "set interfaces ge-0/0/0 unit 0 family ethernet-switching port-mode access")
		}, func(t *testing.T, u *InterfaceUnit) {
			if u.BridgeMode != "access" {
				t.Fatalf("unexpected flat L2 unit: %+v", u)
			}
		}},
		{"es native vlan hier", func(t *testing.T) *ConfigTree {
			return hierTree(t, "interfaces { ge-0/0/0 { unit 0 { family ethernet-switching { native-vlan-id 10; } } } }")
		}, func(t *testing.T, u *InterfaceUnit) {
			if u.BridgeNativeVLAN != 10 {
				t.Fatalf("unexpected native VLAN: %+v", u)
			}
		}},
		{"bridge filter input hier", func(t *testing.T) *ConfigTree {
			return hierTree(t, "firewall { family bridge { filter f1 { term t { then accept; } } } } interfaces { ge-0/0/0 { unit 0 { family bridge { interface-mode trunk; vlan { members 100; } filter { input f1; } } } } }")
		}, func(t *testing.T, u *InterfaceUnit) {
			if u.BridgeMode != "trunk" || u.FilterInputBridge != "f1" {
				t.Fatalf("unexpected bridge filter unit: %+v", u)
			}
		}},
		{"bridge filter flat", func(t *testing.T) *ConfigTree {
			return flatTreeFromSets(t,
				"set firewall family bridge filter f1 term t then accept",
				"set interfaces ge-0/0/0 unit 0 family bridge filter input f1")
		}, func(t *testing.T, u *InterfaceUnit) {
			if u.FilterInputBridge != "f1" {
				t.Fatalf("unexpected flat bridge filter unit: %+v", u)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := CompileConfig(tc.build(t))
			if err != nil {
				t.Fatalf("strict compile must accept #19575 L2 config: %v", err)
			}
			u := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]
			if u == nil || !u.FamilyBridge {
				t.Fatalf("missing compiled L2 unit: %+v", u)
			}
			tc.check(t, u)
		})
	}
}

func TestL2FamilyBindingsRejected15654(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(*testing.T) *ConfigTree
		want  []string
	}{
		{"es policer flat", func(t *testing.T) *ConfigTree {
			return flatTreeFromSets(t, "set interfaces ge-0/0/0 unit 0 family ethernet-switching policer input p1")
		}, []string{"#15654", "ethernet-switching", "policer input"}},
		{"es policer hier", func(t *testing.T) *ConfigTree {
			return hierTree(t, "interfaces { ge-0/0/0 { unit 0 { family ethernet-switching { policer { input p1; } } } } }")
		}, []string{"#15654", "ethernet-switching", "policer input"}},
		{"bridge policer flat", func(t *testing.T) *ConfigTree {
			return flatTreeFromSets(t, "set interfaces ge-0/0/0 unit 0 family bridge policer output p1")
		}, []string{"#15654", "bridge", "policer output"}},
		{"es sample hier", func(t *testing.T) *ConfigTree {
			return hierTree(t, "interfaces { ge-0/0/0 { unit 0 { family ethernet-switching { sample { input; } } } } }")
		}, []string{"#15654", "ethernet-switching", "sample input"}},
		{"es sample flat", func(t *testing.T) *ConfigTree {
			return flatTreeFromSets(t, "set interfaces ge-0/0/0 unit 0 family ethernet-switching sample input")
		}, []string{"#15654", "ethernet-switching", "sample input"}},
		{"ccc policer flat", func(t *testing.T) *ConfigTree {
			return flatTreeFromSets(t, "set interfaces ge-0/0/0 unit 0 family ccc policer output p1")
		}, []string{"#15654", "ccc", "policer output"}},
		{"vpls policer hier", func(t *testing.T) *ConfigTree {
			return hierTree(t, "interfaces { ge-0/0/0 { unit 0 { family vpls { policer { output p1; } } } } }")
		}, []string{"#15654", "vpls", "policer output"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertStrictReject15654(t, tc.build(t), tc.want...)
			assertLenientWarns15654(t, tc.build(t), tc.want...)
		})
	}
}

// The acceptance regression shape: trunk + members + an unconsumed policer binding
// must never strict-commit as a warned no-op, while trunk + filter compiles cleanly (#19575).
func TestL2TrunkWithFilterAndPolicer15654(t *testing.T) {
	tree := hierTree(t, "firewall { family bridge { filter f1 { term t { then accept; } } } } interfaces { ge-0/0/0 { unit 0 { family ethernet-switching { interface-mode trunk; vlan { members [ 100 200 ]; } filter { input f1; } } } } }")
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("strict trunk+filter must compile cleanly under #19575, got %v", err)
	}
	if u := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]; u == nil || u.FilterInputBridge != "f1" {
		t.Fatalf("expected FilterInputBridge=f1, got %+v", u)
	}
	tree = hierTree(t, "interfaces { ge-0/0/0 { unit 0 { family ethernet-switching { interface-mode trunk; vlan { members [ 100 200 ]; } policer { input p1; } } } } }")
	assertStrictReject15654(t, tree, "#15654", "policer input")
}

// Controls: supported and bare shapes are untouched.
func TestL2FamilyControls15654(t *testing.T) {
	// Supported inet filter still commits and populates the typed hook.
	cfg := assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0/0/0 unit 0 family inet filter input f1",
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		"set firewall family inet filter f1 term t then accept"))
	if u := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]; u == nil || u.FilterInputV4 != "f1" {
		t.Fatalf("inet control lost its filter hook: %+v", u)
	}
	// Bare L2 / other-AF families with no authored content stay clean.
	for _, set := range []string{
		"set interfaces ge-0/0/0 unit 0 family bridge",
		"set interfaces ge-0/0/0 unit 0 family ethernet-switching",
		"set interfaces ge-0/0/0 unit 0 family mpls",
	} {
		cfg, err := CompileConfig(flatTreeFromSets(t, set))
		if err != nil {
			t.Fatalf("bare %q must remain accepted: %v", set, err)
		}
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "#15654") {
				t.Fatalf("bare %q drew a #15654 warning: %q", set, w)
			}
		}
	}
	// Inactive L2 content is pruned before compilation and must not fail.
	assertCommitAccepts(t, hierTree(t, "interfaces { ge-0/0/0 { inactive: unit 0 { family ethernet-switching { interface-mode trunk; vlan { members 100; } } } unit 0 { family inet { address 10.0.0.1/24; } } } }"))
}
