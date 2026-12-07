package dataplane

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestResolveInterfaceRefBareWGNotHijackedByUnit0ModeOverride19424 pins R1 F2:
// when unit 0 overrides an interface-level WireGuard tunnel to a non-WG mode
// (giving unit 0 dedicated device `wg0u0`), a bare `"wg0"` reference must
// still resolve to `"wg0"` (not `"wg0u0"`), while `"wg0.0"` resolves to
// `"wg0u0"`. Both resolveInterfaceRef and mirrorKernelName are pinned.
func TestResolveInterfaceRefBareWGNotHijackedByUnit0ModeOverride19424(t *testing.T) {
	const (
		priv  = "3de6404700006875ca73c26dfc1f4a50fa627601e24664d40310b975b40514c2"
		peerX = "5a9303297e0c6babb14de8cfcc2a84491da7f760ec8bd9729494f71d17829980"
	)
	cmds := []string{
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key " + priv,
		"set interfaces wg0 tunnel wireguard peer " + peerX + " allowed-ips 10.100.0.0/24",
		"set interfaces wg0 unit 0 family inet address 10.66.0.1/24",
		"set interfaces wg0 unit 0 tunnel mode gre",
		"set interfaces wg0 unit 0 tunnel source 10.1.1.1",
		"set interfaces wg0 unit 0 tunnel destination 10.1.1.2",
		// Control: ordinary non-WG unit 0 shares base device gr-0-0-0.
		"set interfaces gr-0/0/0 unit 0 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 0 tunnel source 10.2.2.1",
		"set interfaces gr-0/0/0 unit 0 tunnel destination 10.2.2.2",
	}
	tree := &config.ConfigTree{}
	for _, cmd := range cmds {
		p, err := config.ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(p); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	if phys, _, _, _ := resolveInterfaceRef("wg0", cfg); phys != "wg0" {
		t.Errorf("resolveInterfaceRef(\"wg0\") = %q, want \"wg0\" (unit 0 dedicated device wg0u0 must not hijack bare wg0)", phys)
	}
	if phys, _, _, _ := resolveInterfaceRef("wg0.0", cfg); phys != "wg0u0" {
		t.Errorf("resolveInterfaceRef(\"wg0.0\") = %q, want \"wg0u0\"", phys)
	}
	if got := mirrorKernelName(cfg, "wg0"); got != "wg0" {
		t.Errorf("mirrorKernelName(\"wg0\") = %q, want \"wg0\"", got)
	}
	if got := mirrorKernelName(cfg, "wg0.0"); got != "wg0u0" {
		t.Errorf("mirrorKernelName(\"wg0.0\") = %q, want \"wg0u0\"", got)
	}

	// Control: non-WG gr-0/0/0 unit 0 still resolves both bare and .0 to gr-0-0-0.
	if phys, _, _, _ := resolveInterfaceRef("gr-0/0/0", cfg); phys != "gr-0-0-0" {
		t.Errorf("resolveInterfaceRef(\"gr-0/0/0\") = %q, want \"gr-0-0-0\"", phys)
	}
	if phys, _, _, _ := resolveInterfaceRef("gr-0/0/0.0", cfg); phys != "gr-0-0-0" {
		t.Errorf("resolveInterfaceRef(\"gr-0/0/0.0\") = %q, want \"gr-0-0-0\"", phys)
	}
}
