package frr

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19296: render-time fail-closed belts for over-long BGP (>80 bytes) and
// IS-IS (>254 bytes) authentication keys arriving via tolerant load / HA-sync
// or direct construction. An over-long BGP password must exclude the neighbor
// in validNeighbors (no remote-as, no AF activation, no BFD peer — never
// leaving a passwordless peer); an over-long IS-IS global key must omit the
// whole IS-IS stanza + interfaces, while a per-interface key omits only that
// interface.

func captureLogs19296(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &logs
}

func TestBGPOverlongPasswordExcludesNeighborFailClosed19296(t *testing.T) {
	key80 := strings.Repeat("a", 80)
	key81 := strings.Repeat("b", 81)
	utf8_80 := strings.Repeat("é", 40) // 40 runes, 80 bytes
	utf8_82 := strings.Repeat("é", 41) // 41 runes, 82 bytes

	for _, vrf := range []string{"", "VRF-A"} {
		name := "default"
		if vrf != "" {
			name = "vrf-" + vrf
		}
		t.Run(name, func(t *testing.T) {
			logs := captureLogs19296(t)
			m := New()
			bgp := &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "10.0.0.1", PeerAS: 65002, FamilyInet: true, BFD: true, AuthPassword: config.NewSecret(key81)},
					{Address: "2001:db8::1", PeerAS: 65002, FamilyInet6: true, BFD: true, AuthPassword: config.NewSecret(utf8_82)},
					{Address: "10.0.0.2", PeerAS: 65003, FamilyInet: true, BFD: true, AuthPassword: config.NewSecret(key80)},
					{Address: "2001:db8::2", PeerAS: 65004, FamilyInet6: true, AuthPassword: config.NewSecret(utf8_80)},
					{Address: "10.0.0.3", PeerAS: 65005, FamilyInet: true},
				},
			}
			got := m.generateProtocols(nil, nil, bgp, nil, nil, vrf, 0, nil, nil)

			// Over-long IPv4 and IPv6 peers must be completely absent (no remote-as,
			// no password, no activate, no BFD peer).
			for _, bad := range []string{"10.0.0.1", "2001:db8::1", key81, utf8_82} {
				if strings.Contains(got, bad) {
					t.Fatalf("over-long BGP neighbor/key %q leaked into rendered config:\n%s", bad, got)
				}
			}
			// Healthy siblings (80-byte ASCII, 80-byte UTF-8, passwordless) must render.
			for _, want := range []string{
				" neighbor 10.0.0.2 remote-as 65003\n",
				" neighbor 10.0.0.2 password " + key80 + "\n",
				"  neighbor 10.0.0.2 activate\n",
				" neighbor 2001:db8::2 remote-as 65004\n",
				" neighbor 2001:db8::2 password " + utf8_80 + "\n",
				"  neighbor 2001:db8::2 activate\n",
				" neighbor 10.0.0.3 remote-as 65005\n",
				" peer 10.0.0.2",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("healthy BGP neighbor missing %q:\n%s", want, got)
				}
			}
			if !strings.Contains(logs.String(), "19296") {
				t.Errorf("expected #19296 warning in logs, got %q", logs.String())
			}
			if strings.Contains(logs.String(), key81) || strings.Contains(logs.String(), utf8_82) {
				t.Errorf("warning leaked password value: %q", logs.String())
			}
		})
	}
}

func TestISISOverlongAuthKeyFailClosed19296(t *testing.T) {
	key254 := strings.Repeat("a", 254)
	key255 := strings.Repeat("b", 255)
	utf8_256 := strings.Repeat("é", 128) // 256 bytes

	t.Run("global overlong omits entire IS-IS stanza", func(t *testing.T) {
		for _, vrf := range []string{"", "VRF-A"} {
			logs := captureLogs19296(t)
			isis := &config.ISISConfig{
				NET:      "49.0001.0100.0000.0001.00",
				Level:    "level-2",
				AuthType: "md5",
				AuthKey:  config.NewSecret(key255),
				Interfaces: []*config.ISISInterface{
					{Name: "ge-0/0/1.0", AuthType: "md5", AuthKey: config.NewSecret("short"), BFD: true, BFDInterval: 100, BFDMultiplier: 3},
					{Name: "ge-0/0/2.0", AuthType: "md5", AuthKey: config.NewSecret(key255)},
				},
			}
			got := New().generateProtocols(nil, nil, nil, nil, isis, vrf, 0, nil, nil)
			if strings.Contains(got, "router isis") || strings.Contains(got, "ip router isis") || strings.Contains(got, "bfd") || strings.Contains(got, key255) {
				t.Fatalf("vrf=%q: over-long global IS-IS key still emitted stanza/interface/bfd:\n%s", vrf, got)
			}
			if strings.Count(logs.String(), "19296") != 1 {
				t.Errorf("vrf=%q: expected exactly 1 #19296 warning (no per-interface duplicate when global fails), logs=%q", vrf, logs.String())
			}
			if strings.Contains(logs.String(), "#14977") {
				t.Errorf("vrf=%q: redundant #14977 warning emitted alongside #19296: logs=%q", vrf, logs.String())
			}
			if strings.Contains(logs.String(), key255) {
				t.Errorf("vrf=%q: warning leaked key: %q", vrf, logs.String())
			}
		}
	})

	t.Run("per-interface overlong omits only bad interface across default and VRF", func(t *testing.T) {
		for _, vrf := range []string{"", "VRF-A"} {
			logs := captureLogs19296(t)
			isis := &config.ISISConfig{
				NET:      "49.0001.0100.0000.0001.00",
				Level:    "level-2",
				AuthType: "md5",
				AuthKey:  config.NewSecret(key254),
				Interfaces: []*config.ISISInterface{
					{Name: "ge-0/0/1.0", AuthType: "md5", AuthKey: config.NewSecret(key255), Level: "level-1", Metric: 50, Passive: true, BFD: true, BFDInterval: 100, BFDMultiplier: 3},
					{Name: "ge-0/0/2.0", AuthType: "md5", AuthKey: config.NewSecret(utf8_256), BFD: true, BFDInterval: 200, BFDMultiplier: 3},
					{Name: "ge-0/0/3.0", AuthType: "md5", AuthKey: config.NewSecret(key254)},
					{Name: "ge-0/0/4.0", Disable: true, AuthType: "md5", AuthKey: config.NewSecret(key255)},
				},
			}
			got := New().generateProtocols(nil, nil, nil, nil, isis, vrf, 0, nil, nil)
			for _, bad := range []string{"interface ge-0/0/1.0", "interface ge-0/0/2.0", "interface ge-0/0/4.0", "isis bfd", "profile ", "isis circuit-type", "isis metric 50", "isis passive", key255, utf8_256} {
				if strings.Contains(got, bad) {
					t.Fatalf("vrf=%q: over-long/disabled IS-IS interface artifact %q rendered:\n%s", vrf, bad, got)
				}
			}
			for _, want := range []string{
				" area-password md5 " + key254 + " authenticate snp validate\n",
				" domain-password md5 " + key254 + " authenticate snp validate\n",
				"interface ge-0/0/3.0\n",
				" isis password md5 " + key254 + "\n",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("vrf=%q: healthy IS-IS stanza/interface missing %q:\n%s", vrf, want, got)
				}
			}
			// Exactly 2 #19296 warnings (ge-0/0/1.0 and ge-0/0/2.0; disabled ge-0/0/4.0 must not warn).
			if strings.Count(logs.String(), "19296") != 2 {
				t.Errorf("vrf=%q: expected 2 #19296 warnings (disabled iface skipped), logs=%q", vrf, logs.String())
			}
			if strings.Contains(logs.String(), "ge-0/0/4.0") {
				t.Errorf("vrf=%q: disabled IS-IS interface logged warning: %q", vrf, logs.String())
			}
			if strings.Contains(logs.String(), "#14977") {
				t.Errorf("vrf=%q: redundant #14977 warning emitted alongside #19296: logs=%q", vrf, logs.String())
			}
			if strings.Contains(logs.String(), key255) || strings.Contains(logs.String(), utf8_256) {
				t.Errorf("vrf=%q: warning leaked IS-IS key: %q", vrf, logs.String())
			}
		}
	})
}

func encodeJunos9ForFRRTest19296(t *testing.T, plain string) string {
	t.Helper()
	alpha := []byte("QzF3n6/9CAtpu0OB1IREhcSyrleKvMW8LXx7N-dVbwsY2g4oaJZGUDjiHkq.mPf5T")
	alphaNum := make([]int, 256)
	for i, b := range alpha {
		alphaNum[b] = i
	}
	encoding := [][]int{{1, 4, 32}, {1, 16, 32}, {1, 8, 32}, {1, 64}, {1, 32}, {1, 4, 16, 128}, {1, 32, 64}}
	out := []byte("$9$i")
	prev := byte('i')
	for idx := 0; idx < len(plain); idx++ {
		dec := encoding[idx%len(encoding)]
		gaps := make([]byte, len(dec))
		rem := int(plain[idx])
		for j := len(dec) - 1; j >= 0; j-- {
			gaps[j] = byte(rem / dec[j])
			rem %= dec[j]
		}
		for _, g := range gaps {
			nb := alpha[(alphaNum[prev]+int(g)+1)%len(alpha)]
			out = append(out, nb)
			prev = nb
		}
	}
	enc := string(out)
	if got, err := config.DecodeJunos9Secret(enc); err != nil || got != plain {
		t.Fatalf("encodeJunos9ForFRRTest19296 roundtrip failed: err=%v gotLen=%d wantLen=%d", err, len(got), len(plain))
	}
	return enc
}

// End-to-end tolerant compile -> FRR render for Junos `$9$` credentials:
// an 80-byte plaintext encoded as a >200-byte `$9$` blob must render, while
// an 81-byte plaintext encoded as `$9$` must exclude the BGP neighbor fail-
// closed (both compiled via CompileConfigLenient and direct unprocessed input).
func TestBGPAndISISJunos9PostDecodeRenderBelt19296(t *testing.T) {
	key80 := strings.Repeat("p", 80)
	key81 := strings.Repeat("q", 81)
	enc80 := encodeJunos9ForFRRTest19296(t, key80)
	enc81 := encodeJunos9ForFRRTest19296(t, key81)
	key254 := strings.Repeat("r", 254)
	key255 := strings.Repeat("s", 255)
	enc254 := encodeJunos9ForFRRTest19296(t, key254)
	enc255 := encodeJunos9ForFRRTest19296(t, key255)

	src := `protocols {
		bgp {
			local-as 65001;
			group G {
				peer-as 65002;
				neighbor 10.0.1.1 { authentication-key "` + enc81 + `"; }
				neighbor 10.0.1.2 { authentication-key "` + enc80 + `"; }
			}
		}
		isis {
			net 49.0001.0100.0000.0001.00;
			authentication-type md5;
			authentication-key "` + enc254 + `";
			interface ge-0/0/1.0 { authentication-type md5; authentication-key "` + enc255 + `"; }
			interface ge-0/0/2.0 { authentication-type md5; authentication-key "` + enc254 + `"; }
		}
	}`
	tree, perrs := config.NewParser(src).Parse()
	if len(perrs) > 0 {
		t.Fatalf("parse: %v", perrs)
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	got := New().generateProtocols(nil, nil, cfg.Protocols.BGP, nil, cfg.Protocols.ISIS, "", 0, nil, nil)
	if strings.Contains(got, "10.0.1.1") || strings.Contains(got, key81) || strings.Contains(got, enc81) {
		t.Fatalf("compiled $9$ 81-byte BGP neighbor was not excluded fail-closed:\n%s", got)
	}
	if !strings.Contains(got, " neighbor 10.0.1.2 remote-as 65002\n") ||
		!strings.Contains(got, " neighbor 10.0.1.2 password "+key80+"\n") {
		t.Fatalf("compiled $9$ 80-byte BGP neighbor did not render decoded key:\n%s", got)
	}
	if strings.Contains(got, "interface ge-0/0/1.0") || strings.Contains(got, key255) {
		t.Fatalf("compiled $9$ 255-byte IS-IS interface was not omitted fail-closed:\n%s", got)
	}
	if !strings.Contains(got, " area-password md5 "+key254+" authenticate snp validate\n") ||
		!strings.Contains(got, "interface ge-0/0/2.0\n") ||
		!strings.Contains(got, " isis password md5 "+key254+"\n") {
		t.Fatalf("compiled $9$ 254-byte IS-IS keys did not render:\n%s", got)
	}

	// Direct unprocessed $9$ inputs (bypassing CompileConfigLenient).
	directBGP := &config.BGPConfig{
		LocalAS: 65001,
		Neighbors: []*config.BGPNeighbor{
			{Address: "10.0.2.1", PeerAS: 65002, AuthPassword: config.NewSecret(enc81)},
			{Address: "10.0.2.2", PeerAS: 65002, AuthPassword: config.NewSecret(enc80)},
		},
	}
	gotDirect := New().generateProtocols(nil, nil, directBGP, nil, nil, "", 0, nil, nil)
	if strings.Contains(gotDirect, "10.0.2.1") || strings.Contains(gotDirect, key81) {
		t.Fatalf("unprocessed $9$ 81-byte BGP neighbor was not excluded fail-closed:\n%s", gotDirect)
	}
	if !strings.Contains(gotDirect, " neighbor 10.0.2.2 password "+key80+"\n") {
		t.Fatalf("unprocessed $9$ 80-byte BGP neighbor did not render decoded key:\n%s", gotDirect)
	}

	directISIS := &config.ISISConfig{
		NET:      "49.0001.0100.0000.0001.00",
		Level:    "level-2",
		AuthType: "md5",
		AuthKey:  config.NewSecret(enc254),
		Interfaces: []*config.ISISInterface{
			{Name: "ge-0/0/1.0", AuthType: "md5", AuthKey: config.NewSecret(enc255)},
			{Name: "ge-0/0/2.0", AuthType: "md5", AuthKey: config.NewSecret(enc254)},
		},
	}
	gotDirectISIS := New().generateProtocols(nil, nil, nil, nil, directISIS, "", 0, nil, nil)
	if strings.Contains(gotDirectISIS, "interface ge-0/0/1.0") || strings.Contains(gotDirectISIS, key255) {
		t.Fatalf("unprocessed $9$ 255-byte IS-IS interface was not omitted fail-closed:\n%s", gotDirectISIS)
	}
	if !strings.Contains(gotDirectISIS, " area-password md5 "+key254+" authenticate snp validate\n") ||
		!strings.Contains(gotDirectISIS, " isis password md5 "+key254+"\n") {
		t.Fatalf("unprocessed $9$ 254-byte IS-IS keys did not render decoded:\n%s", gotDirectISIS)
	}
}

// Direct caller of renderBGP16125 bypassing generateProtocolsSection19329's
// validNeighbors pre-pass must still fail closed on the entire neighbor:
// zero remote-as, zero AF activation, zero RR allow-outbound-policy, zero BFD.
func TestRenderBGPDirectCallerFailClosed19296(t *testing.T) {
	logs := captureLogs19296(t)
	key80 := strings.Repeat("a", 80)
	key81 := strings.Repeat("b", 81)
	m := New()
	bgp := &config.BGPConfig{
		LocalAS: 65001,
		Neighbors: []*config.BGPNeighbor{
			{
				Address:              "10.0.9.1",
				PeerAS:               65001, // iBGP RR client so bgpRRAllowsOutboundPolicy16800 would fire if not excluded
				FamilyInet:           true,
				RouteReflectorClient: true,
				BFD:                  true,
				BFDInterval:          100,
				BFDMultiplier:        3,
				AuthPassword:         config.NewSecret(key81),
			},
			{
				Address:      "10.0.9.2",
				PeerAS:       65002,
				FamilyInet:   true,
				AuthPassword: config.NewSecret(key80),
			},
		},
	}
	var b strings.Builder
	bfd := newBFDSection()
	m.renderBGP16125(&b, bgp, bgp.Neighbors, "", "", 0, nil, nil, nil, nil, nil, false, bfd)
	got := b.String() + bfd.render()
	for _, bad := range []string{"10.0.9.1", "bgp route-reflector allow-outbound-policy", "bfd", key81} {
		if strings.Contains(got, bad) {
			t.Fatalf("direct renderBGP16125 leaked %q for over-long neighbor:\n%s", bad, got)
		}
	}
	for _, want := range []string{
		" neighbor 10.0.9.2 remote-as 65002\n",
		" neighbor 10.0.9.2 password " + key80 + "\n",
		"  neighbor 10.0.9.2 activate\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("direct renderBGP16125 dropped healthy neighbor %q:\n%s", want, got)
		}
	}
	if !strings.Contains(logs.String(), "19296") || strings.Contains(logs.String(), key81) {
		t.Errorf("direct renderBGP16125 logs missing #19296 or leaked key: %q", logs.String())
	}
}
