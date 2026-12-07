package frr

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19496: FRR's frr-reload.py rewrites every ":"-bearing word that parses as
// Python ipaddress.ip_network(word, strict=False) or ipaddress.IPv6Address(word)
// on every routing authentication line. The render belt authTokenOrOmit must
// refuse IPv6-parsable secrets (plain and post-$9$-decode) so every protocol
// caller fails closed on the enclosing capability rather than sending a
// silently mutated key to vtysh, while continuing to render non-IPv6
// colon-bearing keys verbatim.

func TestAuthTokenOrOmitRejectsIPv6Forms19496(t *testing.T) {
	encAddr := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1")
	encCIDR := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1/64")
	encColonOK := encodeJunos9ForFRRTest19296(t, "my:secret:key")

	// Capture slog output to verify no secret leaks in warnings.
	var logBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(origLogger) })

	for _, tc := range []struct {
		name   string
		secret config.Secret
		wantOK bool
		want   string
	}{
		{"IPv6Address uppercase", config.NewSecret("DEAD:BEEF::1"), false, ""},
		{"IPv6Address uncompressed", config.NewSecret("FE80::0001"), false, ""},
		{"IPv6Address scoped", config.NewSecret("FE80::0001%eth0"), false, ""},
		{"IPv6Address canonical", config.NewSecret("dead:beef::1"), false, ""},
		{"IPv6Address ipv4-mapped hex", config.NewSecret("::ffff:c000:0201"), false, ""},
		{"ip_network non-strict CIDR", config.NewSecret("DEAD:BEEF::1/64"), false, ""},
		{"ip_network leading-zero prefixlen", config.NewSecret("2001:db8::/032"), false, ""},
		{"ip_network scoped CIDR", config.NewSecret("FE80::0001%eth0/64"), false, ""},
		{"ip_network canonical CIDR", config.NewSecret("2001:db8::/32"), false, ""},
		{"$9$ encoded IPv6Address", config.NewSecret(encAddr), false, ""},
		{"$9$ encoded non-strict CIDR", config.NewSecret(encCIDR), false, ""},
		{"non-IPv6 colon password", config.NewSecret("my:secret:key"), true, "my:secret:key"},
		{"non-IPv6 numeric colons", config.NewSecret("10:20:30"), true, "10:20:30"},
		{"non-IPv6 MAC-shaped password", config.NewSecret("ab:cd:ef:01:23:45"), true, "ab:cd:ef:01:23:45"},
		{"$9$ encoded non-IPv6 colon password", config.NewSecret(encColonOK), true, "my:secret:key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logBuf.Reset()
			s := tc.secret
			got, ok := authTokenOrOmit("bgp", &s)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("authTokenOrOmit = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantOK)
			}
			if !tc.wantOK {
				logged := logBuf.String()
				if !strings.Contains(logged, "19496") {
					t.Errorf("expected #19496 warning log, got: %q", logged)
				}
				if raw := tc.secret.Reveal(); strings.Contains(logged, raw) {
					t.Errorf("warning log leaked secret value: %q", logged)
				}
				if strings.Contains(logged, "DEAD:BEEF") || strings.Contains(logged, "FE80::") {
					t.Errorf("warning log leaked decoded secret value: %q", logged)
				}
			}
		})
	}
}

func TestBGPFailClosedOnIPv6AuthKey19496(t *testing.T) {
	encAddr := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1")
	encCIDR := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1/64")

	for _, tc := range []struct {
		name string
		pw   string
	}{
		{"IPv6Address", "DEAD:BEEF::1"},
		{"non-strict CIDR", "DEAD:BEEF::1/64"},
		{"$9$ IPv6Address", encAddr},
		{"$9$ non-strict CIDR", encCIDR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			bgp := &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "10.0.0.1", PeerAS: 65002, AuthPassword: config.NewSecret(tc.pw), FamilyInet: true, BFD: true},
					{Address: "10.0.0.2", PeerAS: 65003, AuthPassword: config.NewSecret("my:secret:key"), FamilyInet: true},
				},
			}
			got := m.generateProtocols(nil, nil, bgp, nil, nil, "", 0, nil, nil)
			// Bad neighbor must fail closed completely: no remote-as, password, activate, or BFD.
			if strings.Contains(got, "10.0.0.1") {
				t.Errorf("BGP neighbor with IPv6-parsable password was not excluded fail-closed:\n%s", got)
			}
			// Healthy sibling with colon-bearing non-IPv6 password must render verbatim.
			if !strings.Contains(got, " neighbor 10.0.0.2 password my:secret:key\n") {
				t.Errorf("healthy BGP sibling with colon-bearing non-IPv6 password missing:\n%s", got)
			}

			// Direct renderBGP16125 caller must enforce the same fail-closed exclusion.
			var direct strings.Builder
			bfd := newBFDSection()
			m.renderBGP16125(&direct, bgp, bgp.Neighbors, "", "", 0, nil, nil, nil, nil, nil, false, bfd)
			if strings.Contains(direct.String(), "10.0.0.1") {
				t.Errorf("direct renderBGP16125 failed open for IPv6-parsable password:\n%s", direct.String())
			}
			if !strings.Contains(direct.String(), " neighbor 10.0.0.2 password my:secret:key\n") {
				t.Errorf("direct renderBGP16125 omitted healthy sibling:\n%s", direct.String())
			}
		})
	}
}

func TestOSPFFailClosedOnIPv6AuthKey19496(t *testing.T) {
	encAddr := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1")
	encCIDR := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1/64")

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"IPv6Address", "DEAD:BEEF::1"},
		{"non-strict CIDR", "DEAD:BEEF::1/64"},
		{"$9$ IPv6Address", encAddr},
		{"$9$ non-strict CIDR", encCIDR},
	} {
		t.Run("md5-single-"+tc.name, func(t *testing.T) {
			m := New()
			ospf := &config.OSPFConfig{
				Areas: []*config.OSPFArea{{
					ID: "0.0.0.0",
					Interfaces: []*config.OSPFInterface{
						{
							Name: "eth0", AuthType: "md5",
							AuthMD5Keys: []config.OSPFMD5Key12186{{ID: 1, Key: config.NewSecret(tc.key)}},
						},
						{
							Name: "eth1", AuthType: "md5",
							AuthMD5Keys: []config.OSPFMD5Key12186{{ID: 1, Key: config.NewSecret("my:secret:key")}},
						},
					},
				}},
			}
			got := m.generateProtocols(ospf, nil, nil, nil, nil, "", 0, nil, nil)
			if strings.Contains(got, "interface eth0\n") {
				t.Errorf("OSPF MD5 interface with only IPv6-parsable key must be omitted fail-closed:\n%s", got)
			}
			if !strings.Contains(got, " ip ospf message-digest-key 1 md5 my:secret:key\n") {
				t.Errorf("healthy OSPF MD5 sibling with colon-bearing non-IPv6 key missing:\n%s", got)
			}
		})
	}

	t.Run("md5-rollover-keeps-healthy-key", func(t *testing.T) {
		m := New()
		ospf := &config.OSPFConfig{
			Areas: []*config.OSPFArea{{
				ID: "0.0.0.0",
				Interfaces: []*config.OSPFInterface{{
					Name: "eth0", AuthType: "md5",
					AuthMD5Keys: []config.OSPFMD5Key12186{
						{ID: 1, Key: config.NewSecret("DEAD:BEEF::1/64")},
						{ID: 2, Key: config.NewSecret("my:roll:key")},
					},
				}},
			}},
		}
		got := m.generateProtocols(ospf, nil, nil, nil, nil, "", 0, nil, nil)
		if strings.Contains(got, "message-digest-key 1") {
			t.Errorf("IPv6-parsable OSPF rollover key 1 must be withheld:\n%s", got)
		}
		if !strings.Contains(got, " ip ospf message-digest-key 2 md5 my:roll:key\n") {
			t.Errorf("healthy OSPF rollover key 2 must still render:\n%s", got)
		}
	})

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"IPv6Address", "A::1"},
		{"non-strict CIDR", "::1/64"},
	} {
		t.Run("simple-"+tc.name, func(t *testing.T) {
			m := New()
			ospf := &config.OSPFConfig{
				Areas: []*config.OSPFArea{{
					ID: "0.0.0.0",
					Interfaces: []*config.OSPFInterface{
						{Name: "eth0", AuthType: "simple", AuthKey: config.NewSecret(tc.key)},
						{Name: "eth1", AuthType: "simple", AuthKey: config.NewSecret("a:b:c")},
					},
				}},
			}
			got := m.generateProtocols(ospf, nil, nil, nil, nil, "", 0, nil, nil)
			if strings.Contains(got, "interface eth0\n") {
				t.Errorf("OSPF simple interface with IPv6-parsable key must be omitted fail-closed:\n%s", got)
			}
			if !strings.Contains(got, " ip ospf authentication-key a:b:c\n") {
				t.Errorf("healthy OSPF simple sibling with colon-bearing non-IPv6 key missing:\n%s", got)
			}
		})
	}
}

func TestISISFailClosedOnIPv6AuthKey19496(t *testing.T) {
	encAddr := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1")
	encCIDR := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1/64")

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"IPv6Address", "DEAD:BEEF::1"},
		{"non-strict CIDR", "DEAD:BEEF::1/64"},
		{"$9$ IPv6Address", encAddr},
		{"$9$ non-strict CIDR", encCIDR},
	} {
		t.Run("global-"+tc.name, func(t *testing.T) {
			m := New()
			isis := &config.ISISConfig{
				NET:      "49.0001.0100.0000.0001.00",
				AuthType: "md5",
				AuthKey:  config.NewSecret(tc.key),
				Interfaces: []*config.ISISInterface{
					{Name: "eth0"},
				},
			}
			got := m.generateProtocols(nil, nil, nil, nil, isis, "", 0, nil, nil)
			if strings.Contains(got, "router isis") || strings.Contains(got, "ip router isis") {
				t.Errorf("IS-IS stanza with IPv6-parsable global key must be omitted fail-closed:\n%s", got)
			}
		})

		t.Run("interface-"+tc.name, func(t *testing.T) {
			m := New()
			isis := &config.ISISConfig{
				NET:      "49.0001.0100.0000.0001.00",
				AuthType: "md5",
				AuthKey:  config.NewSecret("my:secret:key"),
				Interfaces: []*config.ISISInterface{
					{Name: "eth0", AuthType: "md5", AuthKey: config.NewSecret(tc.key)},
					{Name: "eth1", AuthType: "md5", AuthKey: config.NewSecret("10:20:30")},
				},
			}
			got := m.generateProtocols(nil, nil, nil, nil, isis, "", 0, nil, nil)
			if strings.Contains(got, "interface eth0\n") {
				t.Errorf("IS-IS interface with IPv6-parsable key must be omitted fail-closed:\n%s", got)
			}
			if !strings.Contains(got, " area-password md5 my:secret:key authenticate snp validate\n") {
				t.Errorf("healthy IS-IS global colon-bearing non-IPv6 password missing:\n%s", got)
			}
			if !strings.Contains(got, " isis password md5 10:20:30\n") {
				t.Errorf("healthy IS-IS sibling interface colon-bearing non-IPv6 password missing:\n%s", got)
			}
		})
	}
}

func TestRIPFailClosedOnIPv6AuthKey19496(t *testing.T) {
	encAddr := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1")
	encCIDR := encodeJunos9ForFRRTest19296(t, "DEAD:BEEF::1/64")

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"IPv6Address", "DEAD:BEEF::1"},
		{"non-strict CIDR", "DEAD:BEEF::1/64"},
		{"$9$ IPv6Address", encAddr},
		{"$9$ non-strict CIDR", encCIDR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			rip := &config.RIPConfig{
				AuthType:   "md5",
				AuthKey:    config.NewSecret(tc.key),
				Interfaces: []string{"eth0"},
			}
			got := m.generateProtocols(nil, nil, nil, rip, nil, "", 0, nil, nil)
			if strings.Contains(got, "router rip") || strings.Contains(got, "ip rip authentication") {
				t.Errorf("RIP with IPv6-parsable key must be omitted fail-closed:\n%s", got)
			}
		})
	}

	t.Run("colon-bearing-non-IPv6-renders", func(t *testing.T) {
		m := New()
		rip := &config.RIPConfig{
			AuthType:   "md5",
			AuthKey:    config.NewSecret("my:secret:key"),
			Interfaces: []string{"eth0"},
		}
		got := m.generateProtocols(nil, nil, nil, rip, nil, "", 0, nil, nil)
		if !strings.Contains(got, " ip rip authentication string my:secret:key\n") {
			t.Errorf("RIP colon-bearing non-IPv6 password must render verbatim:\n%s", got)
		}
	})
}
