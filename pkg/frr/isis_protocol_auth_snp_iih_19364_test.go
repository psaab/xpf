package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// extractFRRStanza19364 returns the lines from header (exclusive of trailing
// newline) through its closing "exit" line, or "" if not present.
func extractFRRStanza19364(rendered, header string) string {
	lines := strings.Split(rendered, "\n")
	for i, line := range lines {
		if line != header {
			continue
		}
		var out []string
		for j := i; j < len(lines); j++ {
			out = append(out, lines[j])
			if lines[j] == "exit" {
				break
			}
		}
		return strings.Join(out, "\n") + "\n"
	}
	return ""
}

// TestISISProtocolAuthSNPValidateAndIIHInheritance19364 verifies that
// protocol-level IS-IS authentication emits `authenticate snp validate` on
// both area-password and domain-password and inherits `isis password` onto
// interfaces without an explicit per-interface override across all auth types,
// IS-IS levels, and default/VRF scopes (#19364).
func TestISISProtocolAuthSNPValidateAndIIHInheritance19364(t *testing.T) {
	authCases := []struct {
		authType string
		wantAlg  string
	}{
		{authType: "md5", wantAlg: "md5"},
		{authType: "simple", wantAlg: "clear"},
		{authType: "text", wantAlg: "clear"},
	}
	levelCases := []struct {
		level      string
		wantISType string
	}{
		{level: "level-1", wantISType: " is-type level-1\n"},
		{level: "level-2", wantISType: " is-type level-2-only\n"},
		{level: "level-1-2", wantISType: " is-type level-1-2\n"},
		{level: "", wantISType: " is-type level-2-only\n"},
	}
	vrfs := []struct {
		vrf        string
		wantHeader string
	}{
		{vrf: "", wantHeader: "router isis xpf"},
		{vrf: "vrf-BLUE", wantHeader: "router isis xpf vrf vrf-BLUE"},
	}

	m := New()
	for _, ac := range authCases {
		for _, lc := range levelCases {
			for _, vc := range vrfs {
				name := ac.authType + "/" + lc.level + "/vrf=" + vc.vrf
				t.Run(name, func(t *testing.T) {
					isis := &config.ISISConfig{
						NET:      "49.0001.0100.0000.0001.00",
						Level:    lc.level,
						AuthType: ac.authType,
						AuthKey:  config.NewSecret("protoSecret"),
						Interfaces: []*config.ISISInterface{
							{Name: "ge-0-0-0"},
						},
					}
					got := m.generateProtocols(nil, nil, nil, nil, isis, vc.vrf, 0, nil, nil)
					routerBlock := extractFRRStanza19364(got, vc.wantHeader)
					if routerBlock == "" {
						t.Fatalf("missing router stanza %q in:\n%s", vc.wantHeader, got)
					}
					for _, want := range []string{
						lc.wantISType,
						" area-password " + ac.wantAlg + " protoSecret authenticate snp validate\n",
						" domain-password " + ac.wantAlg + " protoSecret authenticate snp validate\n",
					} {
						if !strings.Contains(routerBlock, want) {
							t.Errorf("router stanza missing %q:\n%s", want, routerBlock)
						}
					}
					ifaceBlock := extractFRRStanza19364(got, "interface ge-0-0-0")
					if ifaceBlock == "" {
						t.Fatalf("missing interface ge-0-0-0 stanza in:\n%s", got)
					}
					wantIfacePass := " isis password " + ac.wantAlg + " protoSecret\n"
					if !strings.Contains(ifaceBlock, wantIfacePass) {
						t.Errorf("interface did not inherit protocol-level IIH password %q:\n%s", wantIfacePass, ifaceBlock)
					}
				})
			}
		}
	}
}

// TestISISPerInterfaceAuthOverridesProtocolLevel19364 verifies that an
// explicit per-interface authentication-key/type overrides protocol-level auth
// on that interface while sibling interfaces inherit protocol-level auth.
func TestISISPerInterfaceAuthOverridesProtocolLevel19364(t *testing.T) {
	m := New()
	t.Run("global md5 with clear and md5 per-interface overrides", func(t *testing.T) {
		isis := &config.ISISConfig{
			NET:      "49.0001.0100.0000.0001.00",
			Level:    "level-1-2",
			AuthType: "md5",
			AuthKey:  config.NewSecret("globalKey"),
			Interfaces: []*config.ISISInterface{
				{Name: "ge-0-0-0"},
				{Name: "ge-0-0-1", AuthType: "simple", AuthKey: config.NewSecret("ifaceClearKey")},
				{Name: "ge-0-0-2", AuthType: "md5", AuthKey: config.NewSecret("ifaceMD5Key")},
			},
		}
		got := m.generateProtocols(nil, nil, nil, nil, isis, "", 0, nil, nil)

		if0 := extractFRRStanza19364(got, "interface ge-0-0-0")
		if !strings.Contains(if0, " isis password md5 globalKey\n") || strings.Count(if0, " isis password ") != 1 {
			t.Errorf("ge-0-0-0 should inherit global md5 password once:\n%s", if0)
		}
		if1 := extractFRRStanza19364(got, "interface ge-0-0-1")
		if !strings.Contains(if1, " isis password clear ifaceClearKey\n") || strings.Contains(if1, "globalKey") || strings.Count(if1, " isis password ") != 1 {
			t.Errorf("ge-0-0-1 should override with clear ifaceClearKey only:\n%s", if1)
		}
		if2 := extractFRRStanza19364(got, "interface ge-0-0-2")
		if !strings.Contains(if2, " isis password md5 ifaceMD5Key\n") || strings.Contains(if2, "globalKey") || strings.Count(if2, " isis password ") != 1 {
			t.Errorf("ge-0-0-2 should override with md5 ifaceMD5Key only:\n%s", if2)
		}
	})

	t.Run("global simple with md5 per-interface override", func(t *testing.T) {
		isis := &config.ISISConfig{
			NET:      "49.0001.0100.0000.0001.00",
			Level:    "level-2",
			AuthType: "simple",
			AuthKey:  config.NewSecret("globalClear"),
			Interfaces: []*config.ISISInterface{
				{Name: "ge-0-0-0"},
				{Name: "ge-0-0-1", AuthType: "md5", AuthKey: config.NewSecret("ifaceMD5")},
			},
		}
		got := m.generateProtocols(nil, nil, nil, nil, isis, "", 0, nil, nil)

		if0 := extractFRRStanza19364(got, "interface ge-0-0-0")
		if !strings.Contains(if0, " isis password clear globalClear\n") {
			t.Errorf("ge-0-0-0 should inherit global clear password:\n%s", if0)
		}
		if1 := extractFRRStanza19364(got, "interface ge-0-0-1")
		if !strings.Contains(if1, " isis password md5 ifaceMD5\n") || strings.Contains(if1, "globalClear") {
			t.Errorf("ge-0-0-1 should override with md5 ifaceMD5:\n%s", if1)
		}
	})
}

// TestISISPassiveAndLoopbackInheritProtocolAuth19364 pins that passive and
// loopback IS-IS interfaces inherit protocol-level `isis password` (matching
// RIP and avoiding any unauthenticated-hello window when `passive` is removed
// via frr-reload), while disabled interfaces remain omitted.
func TestISISPassiveAndLoopbackInheritProtocolAuth19364(t *testing.T) {
	isis := &config.ISISConfig{
		NET:      "49.0001.0100.0000.0001.00",
		Level:    "level-2",
		AuthType: "md5",
		AuthKey:  config.NewSecret("globalSec"),
		Interfaces: []*config.ISISInterface{
			{Name: "lo0", Passive: true},
			{Name: "ge-0-0-1", Passive: true, AuthType: "simple", AuthKey: config.NewSecret("passiveOverride")},
			{Name: "ge-0-0-2", Disable: true},
		},
	}
	got := New().generateProtocols(nil, nil, nil, nil, isis, "", 0, nil, nil)

	lo := extractFRRStanza19364(got, "interface lo0")
	if !strings.Contains(lo, " isis passive\n") || !strings.Contains(lo, " isis password md5 globalSec\n") {
		t.Errorf("passive loopback lo0 must emit isis passive and inherit isis password:\n%s", lo)
	}
	if1 := extractFRRStanza19364(got, "interface ge-0-0-1")
	if !strings.Contains(if1, " isis passive\n") || !strings.Contains(if1, " isis password clear passiveOverride\n") || strings.Contains(if1, "globalSec") {
		t.Errorf("passive ge-0-0-1 must keep explicit per-interface override:\n%s", if1)
	}
	if strings.Contains(got, "interface ge-0-0-2") {
		t.Errorf("disabled ge-0-0-2 must not be rendered:\n%s", got)
	}
}

// TestISISProtocolAuthCompileAndVRFParity19364 exercises the strict compiler
// through Manager.buildManagedSection across both global and VRF routing
// instances and verifies #14399/#9105 strict gates remain intact.
func TestISISProtocolAuthCompileAndVRFParity19364(t *testing.T) {
	src := `
interfaces {
	ge-0/0/0 { unit 0 { family iso; } }
	ge-0/0/1 { unit 0 { family iso; } }
	ge-0/0/2 { unit 0 { family iso; } }
	lo0 { unit 0 { family iso { address 49.0001.0100.0000.0001.00; } } }
}
protocols {
	isis {
		net 49.0001.0100.0000.0001.00;
		level level-1-2;
		authentication-type md5;
		authentication-key globalMD5Key;
		interface ge-0/0/0.0;
		interface ge-0/0/1.0 {
			authentication-type simple;
			authentication-key overrideClrKey;
		}
		interface lo0.0 {
			passive;
		}
	}
}
routing-instances {
	BLUE {
		instance-type virtual-router;
		interface ge-0/0/2.0;
		protocols {
			isis {
				net 49.0001.0100.0000.0002.00;
				level level-2;
				authentication-type simple;
				authentication-key vrfClrKey;
				interface ge-0/0/2.0;
			}
		}
	}
}`
	tree, perrs := config.NewParser(src).Parse()
	if len(perrs) > 0 {
		t.Fatalf("parse: %v", perrs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	fc := &FullConfig{
		ISIS: cfg.Protocols.ISIS,
		Instances: []InstanceConfig{{
			Name:    "BLUE",
			VRFName: "vrf-BLUE",
			TableID: 101,
			ISIS:    cfg.RoutingInstances[0].ISIS,
		}},
		IfNameResolver: cfg.ResolveKernelIfName,
	}
	got := New().buildManagedSection(fc)

	globalRouter := extractFRRStanza19364(got, "router isis xpf")
	for _, want := range []string{
		" is-type level-1-2\n",
		" area-password md5 globalMD5Key authenticate snp validate\n",
		" domain-password md5 globalMD5Key authenticate snp validate\n",
	} {
		if !strings.Contains(globalRouter, want) {
			t.Errorf("global router isis missing %q:\n%s", want, globalRouter)
		}
	}
	if0 := extractFRRStanza19364(got, "interface ge-0-0-0")
	if !strings.Contains(if0, " isis password md5 globalMD5Key\n") {
		t.Errorf("ge-0-0-0 missing inherited global MD5 password:\n%s", if0)
	}
	if1 := extractFRRStanza19364(got, "interface ge-0-0-1")
	if !strings.Contains(if1, " isis password clear overrideClrKey\n") || strings.Contains(if1, "globalMD5Key") {
		t.Errorf("ge-0-0-1 missing per-interface override:\n%s", if1)
	}
	vrfRouter := extractFRRStanza19364(got, "router isis xpf vrf vrf-BLUE")
	for _, want := range []string{
		" is-type level-2-only\n",
		" area-password clear vrfClrKey authenticate snp validate\n",
		" domain-password clear vrfClrKey authenticate snp validate\n",
	} {
		if !strings.Contains(vrfRouter, want) {
			t.Errorf("VRF router isis missing %q:\n%s", want, vrfRouter)
		}
	}
	if2 := extractFRRStanza19364(got, "interface ge-0-0-2")
	if !strings.Contains(if2, " isis password clear vrfClrKey\n") || strings.Contains(if2, "globalMD5Key") {
		t.Errorf("VRF ge-0-0-2 must inherit VRF clear key, not global:\n%s", if2)
	}

	// #14399 strict gate: per-interface authentication-type without key is
	// still rejected even when protocol-level authentication-key is set.
	keylessIfaceSrc := `
protocols {
	isis {
		net 49.0001.0100.0000.0001.00;
		authentication-type md5;
		authentication-key globalMD5Key;
		interface ge-0/0/0.0 {
			authentication-type md5;
		}
	}
}`
	tree2, perrs2 := config.NewParser(keylessIfaceSrc).Parse()
	if len(perrs2) > 0 {
		t.Fatalf("parse keyless iface: %v", perrs2)
	}
	if _, err := config.CompileConfig(tree2); err == nil || !strings.Contains(err.Error(), "#14399") {
		t.Errorf("expected #14399 strict rejection for keyless interface authentication-type, got: %v", err)
	}
}

// TestISISProtocolAuthFailClosedAndSecretScrub19364 verifies #14977/#19296/
// #19496/#14399 fail-closed handling and #19295 secret redaction with the new
// authenticate snp validate and inherited isis password lines.
func TestISISProtocolAuthFailClosedAndSecretScrub19364(t *testing.T) {
	m := New()

	// Bad global auth omits the whole stanza and every interface (no inherited
	// isis password or interface activation leaks).
	badGlobals := map[string]*config.ISISConfig{
		"space in global key": {
			NET: "49.0001.0100.0000.0001.00", AuthType: "md5", AuthKey: config.NewSecret("bad key"),
			Interfaces: []*config.ISISInterface{{Name: "ge-0-0-0"}},
		},
		"keyless global type": {
			NET: "49.0001.0100.0000.0001.00", AuthType: "md5",
			Interfaces: []*config.ISISInterface{{Name: "ge-0-0-0"}},
		},
		"overlong global key": {
			NET: "49.0001.0100.0000.0001.00", AuthType: "md5", AuthKey: config.NewSecret(strings.Repeat("x", config.MaxISISAuthKeyLen+1)),
			Interfaces: []*config.ISISInterface{{Name: "ge-0-0-0"}},
		},
		"ipv6 global key": {
			NET: "49.0001.0100.0000.0001.00", AuthType: "md5", AuthKey: config.NewSecret("2001:db8::1"),
			Interfaces: []*config.ISISInterface{{Name: "ge-0-0-0"}},
		},
	}
	for name, isis := range badGlobals {
		t.Run("bad global/"+name, func(t *testing.T) {
			got := m.generateProtocols(nil, nil, nil, nil, isis, "", 0, nil, nil)
			if strings.Contains(got, "router isis") || strings.Contains(got, "interface ge-0-0-0") || strings.Contains(got, "password") {
				t.Fatalf("bad global IS-IS auth rendered stanza or interface:\n%s", got)
			}
		})
	}

	// Bad per-interface auth (unrenderable key OR keyless authentication-type)
	// alongside healthy global auth must withhold ONLY that interface — never
	// silently fall back to inheriting the global key — while healthy siblings
	// still inherit the global key.
	mixed := &config.ISISConfig{
		NET:      "49.0001.0100.0000.0001.00",
		Level:    "level-2",
		AuthType: "md5",
		AuthKey:  config.NewSecret("healthyGlobalKey"),
		Interfaces: []*config.ISISInterface{
			{Name: "ge-0-0-0", AuthType: "md5"},                                     // keyless type (#14399/#14977)
			{Name: "ge-0-0-1", AuthType: "md5", AuthKey: config.NewSecret("bad k")}, // unrenderable key (#14977)
			{Name: "ge-0-0-2"}, // healthy inheriting sibling
		},
	}
	gotMixed := m.generateProtocols(nil, nil, nil, nil, mixed, "", 0, nil, nil)
	if !strings.Contains(gotMixed, " area-password md5 healthyGlobalKey authenticate snp validate\n") ||
		!strings.Contains(gotMixed, " domain-password md5 healthyGlobalKey authenticate snp validate\n") {
		t.Fatalf("healthy global auth missing authenticate snp validate:\n%s", gotMixed)
	}
	for _, omitted := range []string{"interface ge-0-0-0", "interface ge-0-0-1"} {
		if strings.Contains(gotMixed, omitted) {
			t.Errorf("broken per-interface auth %q was activated instead of withheld fail-closed:\n%s", omitted, gotMixed)
		}
	}
	if2 := extractFRRStanza19364(gotMixed, "interface ge-0-0-2")
	if !strings.Contains(if2, " isis password md5 healthyGlobalKey\n") {
		t.Errorf("healthy sibling ge-0-0-2 did not inherit healthyGlobalKey:\n%s", if2)
	}

	// Control: plain IS-IS without any auth renders zero password lines.
	plain := &config.ISISConfig{
		NET:        "49.0001.0100.0000.0001.00",
		Level:      "level-2",
		Interfaces: []*config.ISISInterface{{Name: "ge-0-0-0"}},
	}
	gotPlain := m.generateProtocols(nil, nil, nil, nil, plain, "", 0, nil, nil)
	if strings.Contains(gotPlain, "password") || strings.Contains(gotPlain, "authenticate snp") {
		t.Errorf("plain unauthenticated IS-IS emitted unexpected auth lines:\n%s", gotPlain)
	}

	// #19295 secret redaction: extractFRRAuthSecrets must extract the key
	// cleanly (without trailing authenticate snp validate), and scrubFRROutput
	// must redact area-password/domain-password (preserving authenticate snp
	// validate) and inherited isis password.
	secrets := extractFRRAuthSecrets(gotMixed)
	if len(secrets) != 1 || secrets[0] != "healthyGlobalKey" {
		t.Errorf("extractFRRAuthSecrets = %q, want [healthyGlobalKey]", secrets)
	}
	scrubbed := scrubFRROutput(gotMixed, secrets...)
	if strings.Contains(scrubbed, "healthyGlobalKey") {
		t.Errorf("scrubFRROutput leaked healthyGlobalKey:\n%s", scrubbed)
	}
	for _, want := range []string{
		" area-password md5 <redacted> authenticate snp validate\n",
		" domain-password md5 <redacted> authenticate snp validate\n",
		" isis password md5 <redacted>\n",
	} {
		if !strings.Contains(scrubbed, want) {
			t.Errorf("scrubbed output missing %q:\n%s", want, scrubbed)
		}
	}
}
