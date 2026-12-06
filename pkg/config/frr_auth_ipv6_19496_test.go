package config

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// #19496: FRR's /usr/lib/frr/frr-reload.py passes every ":"-bearing config
// line (excluding only "evpn mh es" prefixes and "ipv6 add" substrings)
// through get_normalized_ipv6_line(), rewriting every ":"-bearing word that
// parses via ipaddress.ip_network(word, strict=False) (when "/" is present) or
// ipaddress.IPv6Address(word). Routing authentication keys that parse as IPv6
// literals or prefixes are silently lowercased, zero-compressed, or host-bit
// masked on reload while /etc/frr/frr.conf retains the original key.

type ipv6AuthTokenCase19496 struct {
	token string
	want  bool
}

var ipv6AuthTokenCorpus19496 = []ipv6AuthTokenCase19496{
	// IPv6Address forms (non-canonical and canonical).
	{"DEAD:BEEF::1", true},
	{"dead:beef::1", true},
	{"FE80::0001", true},
	{"fe80::1", true},
	{"A::1", true},
	{"DEAD::1", true},
	{"::1", true},
	{"::01", true},
	{"::00001", false}, // 5 hex digits in a single hextet -> invalid IPv6
	{"0:0:0:0:0:0:0:1", true},
	{"0000::", true},
	{"::", true},
	{"::ffff:192.0.2.1", true},
	{"::FFFF:192.0.2.1", true},
	{"::ffff:c000:0201", true},
	{"::1.2.3.4", true},
	{"0000::1.2.3.4", true},
	{"1:2:3:4:5:6:7:8", true},
	{"A:B:C:D:E:F:0:1", true},
	{"0000:0000:0000:0000:0000:0000:255.255.255.255", true},
	// IPv6Address with RFC 4007 %scope_id.
	{"fe80::1%eth0", true},
	{"FE80::0001%eth0", true},
	{"FE80::0001%my:tag", true},
	// Non-strict ip_network CIDR forms.
	{"DEAD:BEEF::1/64", true},
	{"dead:beef::/64", true},
	{"A::1/64", true},
	{"::1/64", true},
	{"::1/128", true},
	{"::/0", true},
	{"::/128", true},
	{"2001:db8::/32", true},
	{"2001:db8::/032", true},
	{"2001:db8::1/0", true},
	{"::1/00128", true},
	{"::1/064", true},
	{"1:2:3:4:5:6:7:8/000", true},
	{"1:2:3:4:5:6:7:8/000000000000000000000128", true},
	{"::ffff:192.0.2.1/96", true},
	{"::ffff:0:0/96", true},
	{"FE80::0001%eth0/64", true},
	{"FE80::%eth0/64", true},
	{"fe80::1%1/64", true},
	// Non-IPv6 colon-bearing and ordinary passwords (MUST remain accepted).
	{"", false},
	{"goodsecret", false},
	{"S3cr3t!", false},
	{"my:secret:key", false},
	{"a:b", false},
	{"a:b:c", false},
	{"foo:bar:baz", false},
	{"10:20:30", false},
	{"dead:beef:cafe", false},
	{"DEAD:BEEF:CAFE", false},
	{"ab:cd:ef:01:23:45", false},
	{"secret::key", false},
	{"10.0.0.1/24", false},
	{"fe80::1%", false},
	{"fe80::1%a%b", false},
	{"1:2:3:4:5:6:7:8/129", false},
	{"1:2:3:4:5:6:7:8/", false},
	{"2001:db8::/+64", false},
	{"2001:db8::/-1", false},
	{"2001:db8::/64/64", false},
	{"2001:db8::/64%eth0", false},
	{"2001:db8::/ffff:ffff::", false},
	{"2001:db8::/255.255.255.0", false},
	{"DEAD:BEEF::1/notamask", false},
	{"::01.2.3.4", false},
	{"1.2.3.4%foo:bar", false},
	{"1.2.3.4%foo:bar/24", false},
	{"1::2::3", false},
	{":::1", false},
	{"1:2:3:4:5:6:7:8:9", false},
	{"1:2:3:4:5:6:7:8::", false},
	{"1:2:3:4:5:6::1.2.3.4", false},
	{"1:2:3:4:5::1.2.3.4", true},
	{"1:2:3:4:5:6:7:192.0.2.1", false},
	{"::0.0.0.0", true},
	{"::00.0.0.0", false},
	{"1::", true},
	{":1", false},
	{"1:", false},
	{"::0:0:0:0:0:0:0", true},
	{"::0:0:0:0:0:0:0:0", false},
	{"2001:db8::/9999999999999999999999999", false},
}

func TestFRRReloadParsesAsIPv619496(t *testing.T) {
	for _, tc := range ipv6AuthTokenCorpus19496 {
		if got := FRRReloadParsesAsIPv6(tc.token); got != tc.want {
			t.Errorf("FRRReloadParsesAsIPv6(%q) = %v, want %v", tc.token, got, tc.want)
		}
	}
}

// TestFRRReloadParsesAsIPv6PythonParity19496 pins FRRReloadParsesAsIPv6
// against Python 3's ipaddress.ip_network(word, strict=False) and
// ipaddress.IPv6Address(word) — the exact stdlib functions imported by
// /usr/lib/frr/frr-reload.py get_normalized_ipv6_line().
func TestFRRReloadParsesAsIPv6PythonParity19496(t *testing.T) {
	tokens := make([]string, len(ipv6AuthTokenCorpus19496))
	for i, tc := range ipv6AuthTokenCorpus19496 {
		tokens[i] = tc.token
	}
	payload, err := json.Marshal(tokens)
	if err != nil {
		t.Fatalf("marshal tokens: %v", err)
	}
	const pyScript = `
import json, sys
from ipaddress import IPv6Address, ip_network

def frr_parses(word):
    if ":" not in word:
        return False
    if "/" in word:
        try:
            ip_network(word, strict=False)
            return True
        except ValueError:
            pass
    try:
        IPv6Address(word)
        return True
    except ValueError:
        return False

words = json.loads(sys.stdin.read())
print(json.dumps([frr_parses(w) for w in words]))
`
	cmd := exec.Command("python3", "-c", pyScript)
	cmd.Stdin = strings.NewReader(string(payload))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python3 ipaddress parity probe failed: %v\n%s", err, string(out))
	}
	var pyResults []bool
	if err := json.Unmarshal(out, &pyResults); err != nil {
		t.Fatalf("unmarshal python3 parity output %q: %v", string(out), err)
	}
	if len(pyResults) != len(tokens) {
		t.Fatalf("python3 returned %d results, want %d", len(pyResults), len(tokens))
	}
	for i, tok := range tokens {
		got := FRRReloadParsesAsIPv6(tok)
		if got != pyResults[i] {
			t.Errorf("parity mismatch for %q: Go FRRReloadParsesAsIPv6=%v, Python ipaddress=%v",
				tok, got, pyResults[i])
		}
	}

	// When /usr/lib/frr/frr-reload.py is installed on the host, verify its
	// actual get_normalized_ipv6_line() mutates representative auth lines.
	if _, statErr := os.Stat("/usr/lib/frr/frr-reload.py"); statErr == nil {
		const pyReloadCheck = `
import importlib.util, importlib.machinery, sys
loader = importlib.machinery.SourceFileLoader("frr_reload", "/usr/lib/frr/frr-reload.py")
spec = importlib.util.spec_from_loader("frr_reload", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
checks = [
    ("neighbor 10.0.0.1 password DEAD:BEEF::1", "neighbor 10.0.0.1 password dead:beef::1"),
    ("neighbor 10.0.0.1 password DEAD:BEEF::1/64", "neighbor 10.0.0.1 password dead:beef::/64"),
    ("ip ospf message-digest-key 1 md5 FE80::0001", "ip ospf message-digest-key 1 md5 fe80::1"),
    ("ip ospf authentication-key A::1/64", "ip ospf authentication-key a::/64"),
    ("area-password md5 DEAD:BEEF::1", "area-password md5 dead:beef::1"),
    ("isis password md5 DEAD:BEEF::1/64", "isis password md5 dead:beef::/64"),
    ("ip rip authentication string DEAD:BEEF::1", "ip rip authentication string dead:beef::1"),
    ("neighbor 10.0.0.1 password my:secret:key", "neighbor 10.0.0.1 password my:secret:key"),
]
for raw, want in checks:
    got = mod.get_normalized_mac_ip_line(raw)
    if got != want:
        sys.stderr.write(f"mismatch for {raw!r}: got {got!r}, want {want!r}\n")
        sys.exit(1)
`
		rcmd := exec.Command("python3", "-c", pyReloadCheck)
		if rout, rerr := rcmd.CombinedOutput(); rerr != nil {
			t.Fatalf("live /usr/lib/frr/frr-reload.py check failed: %v\n%s", rerr, string(rout))
		}
	}
}

func TestValidateFRRAuthValuesStrictIPv6Direct19496(t *testing.T) {
	encAddr := encodeJunos9ForTest19296(t, "DEAD:BEEF::1")
	encCIDR := encodeJunos9ForTest19296(t, "DEAD:BEEF::1/64")
	encShortAddr := encodeJunos9ForTest19296(t, "A::1")
	encShortCIDR := encodeJunos9ForTest19296(t, "::1/64")
	encColonOK := encodeJunos9ForTest19296(t, "my:secret:key")

	tests := []struct {
		name      string
		cfg       *Config
		wantErr   bool
		wantField string
		secret    string
	}{
		// BGP (IPv6Address, CIDR, $9$, VRF, colon-safe)
		{
			name: "bgp IPv6Address",
			cfg: &Config{Protocols: ProtocolsConfig{BGP: &BGPConfig{
				Neighbors: []*BGPNeighbor{{Address: "10.0.0.1", GroupName: "ext", AuthPassword: NewSecret("DEAD:BEEF::1")}},
			}}},
			wantErr: true, wantField: "protocols bgp group ext neighbor 10.0.0.1 authentication-key", secret: "DEAD:BEEF::1",
		},
		{
			name: "bgp non-strict CIDR",
			cfg: &Config{Protocols: ProtocolsConfig{BGP: &BGPConfig{
				Neighbors: []*BGPNeighbor{{Address: "10.0.0.1", AuthPassword: NewSecret("DEAD:BEEF::1/64")}},
			}}},
			wantErr: true, wantField: "protocols bgp neighbor 10.0.0.1 authentication-key", secret: "DEAD:BEEF::1/64",
		},
		{
			name: "bgp $9$ IPv6Address",
			cfg: &Config{Protocols: ProtocolsConfig{BGP: &BGPConfig{
				Neighbors: []*BGPNeighbor{{Address: "10.0.0.1", AuthPassword: NewSecret(encAddr)}},
			}}},
			wantErr: true, wantField: "protocols bgp neighbor 10.0.0.1 authentication-key", secret: encAddr,
		},
		{
			name: "bgp $9$ non-strict CIDR",
			cfg: &Config{Protocols: ProtocolsConfig{BGP: &BGPConfig{
				Neighbors: []*BGPNeighbor{{Address: "10.0.0.1", AuthPassword: NewSecret(encCIDR)}},
			}}},
			wantErr: true, wantField: "protocols bgp neighbor 10.0.0.1 authentication-key", secret: encCIDR,
		},
		{
			name: "bgp VRF IPv6Address",
			cfg: &Config{RoutingInstances: []*RoutingInstanceConfig{{
				Name: "VR1",
				BGP: &BGPConfig{
					Neighbors: []*BGPNeighbor{{Address: "10.0.0.2", AuthPassword: NewSecret("FE80::0001")}},
				},
			}}},
			wantErr: true, wantField: "routing-instance VR1 protocols bgp neighbor 10.0.0.2 authentication-key", secret: "FE80::0001",
		},
		{
			name: "bgp colon-bearing non-IPv6 accepted",
			cfg: &Config{Protocols: ProtocolsConfig{BGP: &BGPConfig{
				Neighbors: []*BGPNeighbor{{Address: "10.0.0.1", AuthPassword: NewSecret("my:secret:key")}},
			}}},
			wantErr: false,
		},
		{
			name: "bgp $9$ colon-bearing non-IPv6 accepted",
			cfg: &Config{Protocols: ProtocolsConfig{BGP: &BGPConfig{
				Neighbors: []*BGPNeighbor{{Address: "10.0.0.1", AuthPassword: NewSecret(encColonOK)}},
			}}},
			wantErr: false,
		},
		// OSPF MD5 and simple
		{
			name: "ospf md5 IPv6Address",
			cfg: &Config{Protocols: ProtocolsConfig{OSPF: &OSPFConfig{
				Areas: []*OSPFArea{{ID: "0.0.0.0", Interfaces: []*OSPFInterface{{
					Name: "ge-0/0/0.0", AuthType: "md5",
					AuthMD5Keys: []OSPFMD5Key12186{{ID: 1, Key: NewSecret("DEAD:BEEF::1")}},
				}}}},
			}}},
			wantErr: true, wantField: "protocols ospf area 0.0.0.0 interface ge-0/0/0.0 md5 1 key", secret: "DEAD:BEEF::1",
		},
		{
			name: "ospf md5 rollover second key non-strict CIDR",
			cfg: &Config{Protocols: ProtocolsConfig{OSPF: &OSPFConfig{
				Areas: []*OSPFArea{{ID: "0.0.0.0", Interfaces: []*OSPFInterface{{
					Name: "ge-0/0/0.0", AuthType: "md5",
					AuthMD5Keys: []OSPFMD5Key12186{
						{ID: 1, Key: NewSecret("my:good:key")},
						{ID: 2, Key: NewSecret("DEAD:BEEF::1/64")},
					},
				}}}},
			}}},
			wantErr: true, wantField: "protocols ospf area 0.0.0.0 interface ge-0/0/0.0 md5 2 key", secret: "DEAD:BEEF::1/64",
		},
		{
			name: "ospf md5 $9$ IPv6Address",
			cfg: &Config{Protocols: ProtocolsConfig{OSPF: &OSPFConfig{
				Areas: []*OSPFArea{{ID: "0.0.0.0", Interfaces: []*OSPFInterface{{
					Name: "ge-0/0/0.0", AuthType: "md5",
					AuthMD5Keys: []OSPFMD5Key12186{{ID: 1, Key: NewSecret(encAddr)}},
				}}}},
			}}},
			wantErr: true, wantField: "md5 1 key", secret: encAddr,
		},
		{
			name: "ospf simple IPv6Address",
			cfg: &Config{Protocols: ProtocolsConfig{OSPF: &OSPFConfig{
				Areas: []*OSPFArea{{ID: "0.0.0.0", Interfaces: []*OSPFInterface{{
					Name: "ge-0/0/0.0", AuthType: "simple", AuthKey: NewSecret("A::1"),
				}}}},
			}}},
			wantErr: true, wantField: "protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication-key", secret: "A::1",
		},
		{
			name: "ospf simple $9$ non-strict CIDR",
			cfg: &Config{Protocols: ProtocolsConfig{OSPF: &OSPFConfig{
				Areas: []*OSPFArea{{ID: "0.0.0.0", Interfaces: []*OSPFInterface{{
					Name: "ge-0/0/0.0", AuthType: "simple", AuthKey: NewSecret(encShortCIDR),
				}}}},
			}}},
			wantErr: true, wantField: "authentication-key", secret: encShortCIDR,
		},
		{
			name: "ospf simple $9$ IPv6Address",
			cfg: &Config{Protocols: ProtocolsConfig{OSPF: &OSPFConfig{
				Areas: []*OSPFArea{{ID: "0.0.0.0", Interfaces: []*OSPFInterface{{
					Name: "ge-0/0/0.0", AuthType: "simple", AuthKey: NewSecret(encShortAddr),
				}}}},
			}}},
			wantErr: true, wantField: "authentication-key", secret: encShortAddr,
		},
		{
			name: "ospf colon-bearing non-IPv6 accepted",
			cfg: &Config{Protocols: ProtocolsConfig{OSPF: &OSPFConfig{
				Areas: []*OSPFArea{{ID: "0.0.0.0", Interfaces: []*OSPFInterface{{
					Name: "ge-0/0/0.0", AuthType: "md5",
					AuthMD5Keys: []OSPFMD5Key12186{{ID: 1, Key: NewSecret("my:secret:key")}},
				}}}},
			}}},
			wantErr: false,
		},
		// IS-IS global and per-interface
		{
			name: "isis global IPv6Address",
			cfg: &Config{Protocols: ProtocolsConfig{ISIS: &ISISConfig{
				AuthType: "md5", AuthKey: NewSecret("DEAD:BEEF::1"),
			}}},
			wantErr: true, wantField: "protocols isis authentication-key", secret: "DEAD:BEEF::1",
		},
		{
			name: "isis global non-strict CIDR",
			cfg: &Config{Protocols: ProtocolsConfig{ISIS: &ISISConfig{
				AuthType: "md5", AuthKey: NewSecret("DEAD:BEEF::1/64"),
			}}},
			wantErr: true, wantField: "protocols isis authentication-key", secret: "DEAD:BEEF::1/64",
		},
		{
			name: "isis interface $9$ non-strict CIDR",
			cfg: &Config{Protocols: ProtocolsConfig{ISIS: &ISISConfig{
				Interfaces: []*ISISInterface{{Name: "ge-0/0/0.0", AuthType: "md5", AuthKey: NewSecret(encCIDR)}},
			}}},
			wantErr: true, wantField: "protocols isis interface ge-0/0/0.0 authentication-key", secret: encCIDR,
		},
		{
			name: "isis colon-bearing non-IPv6 accepted",
			cfg: &Config{Protocols: ProtocolsConfig{ISIS: &ISISConfig{
				AuthType:   "md5",
				AuthKey:    NewSecret("my:secret:key"),
				Interfaces: []*ISISInterface{{Name: "ge-0/0/0.0", AuthType: "md5", AuthKey: NewSecret("10:20:30")}},
			}}},
			wantErr: false,
		},
		// RIP
		{
			name: "rip IPv6Address",
			cfg: &Config{Protocols: ProtocolsConfig{RIP: &RIPConfig{
				AuthType: "md5", AuthKey: NewSecret("DEAD:BEEF::1"),
			}}},
			wantErr: true, wantField: "protocols rip authentication-key", secret: "DEAD:BEEF::1",
		},
		{
			name: "rip non-strict CIDR",
			cfg: &Config{Protocols: ProtocolsConfig{RIP: &RIPConfig{
				AuthType: "md5", AuthKey: NewSecret("DEAD:BEEF::1/64"),
			}}},
			wantErr: true, wantField: "protocols rip authentication-key", secret: "DEAD:BEEF::1/64",
		},
		{
			name: "rip $9$ IPv6Address",
			cfg: &Config{Protocols: ProtocolsConfig{RIP: &RIPConfig{
				AuthType: "md5", AuthKey: NewSecret(encAddr),
			}}},
			wantErr: true, wantField: "protocols rip authentication-key", secret: encAddr,
		},
		{
			name: "rip colon-bearing non-IPv6 accepted",
			cfg: &Config{Protocols: ProtocolsConfig{RIP: &RIPConfig{
				AuthType: "md5", AuthKey: NewSecret("my:secret:key"),
			}}},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFRRAuthValuesStrict(tc.cfg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateFRRAuthValuesStrict err=%v, wantErr=%v", err, tc.wantErr)
			}
			if tc.wantErr {
				msg := err.Error()
				if !strings.Contains(msg, tc.wantField) {
					t.Errorf("error missing field %q: %v", tc.wantField, err)
				}
				if !strings.Contains(msg, "19496") {
					t.Errorf("error missing #19496 reference: %v", err)
				}
				if tc.secret != "" && strings.Contains(msg, tc.secret) {
					t.Errorf("error leaks secret value: %v", err)
				}
			}
		})
	}
}

func TestValidateFRRAuthValuesStrictProvenance19496(t *testing.T) {
	// #15990 single-decode contract: a Junos9Decoded secret whose plaintext
	// literally begins with "$9$" must NOT be decoded a second time.
	encAddr := encodeJunos9ForTest19296(t, "DEAD:BEEF::1")
	literalJunos9 := NewSecret(encAddr)
	literalJunos9.SetJunos9Provenance(Junos9Decoded)
	cfg := &Config{Protocols: ProtocolsConfig{BGP: &BGPConfig{
		Neighbors: []*BGPNeighbor{{Address: "10.0.0.1", AuthPassword: literalJunos9}},
	}}}
	if err := validateFRRAuthValuesStrict(cfg); err != nil {
		t.Fatalf("Junos9Decoded plaintext beginning with $9$ must not be double-decoded: %v", err)
	}

	// A Junos9Undecodable blob retained on tolerant load is skipped by the IPv6 gate.
	undec := NewSecret("$9$broken")
	undec.SetJunos9Provenance(Junos9Undecodable)
	cfgUndec := &Config{Protocols: ProtocolsConfig{BGP: &BGPConfig{
		Neighbors: []*BGPNeighbor{{Address: "10.0.0.1", AuthPassword: undec}},
	}}}
	if err := validateFRRAuthValuesStrict(cfgUndec); err != nil {
		t.Fatalf("Junos9Undecodable retained blob should not trigger #19496: %v", err)
	}
}

func TestFRRAuthIPv6CommitAndLenientPipeline19496(t *testing.T) {
	encAddr := encodeJunos9ForTest19296(t, "DEAD:BEEF::1")
	encCIDR := encodeJunos9ForTest19296(t, "DEAD:BEEF::1/64")
	encShortAddr := encodeJunos9ForTest19296(t, "A::1")
	encShortCIDR := encodeJunos9ForTest19296(t, "::1/64")

	for _, tc := range []struct {
		name           string
		lines          []string
		wantSchemaOK   bool
		wantCompileOK  bool
		secretToRedact string
	}{
		// BGP
		{
			name: "bgp neighbor IPv6Address rejected",
			lines: []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp group G peer-as 65002",
				"set protocols bgp group G neighbor 10.0.0.2 authentication-key DEAD:BEEF::1",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1",
		},
		{
			name: "bgp neighbor non-strict CIDR rejected",
			lines: []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp group G peer-as 65002",
				"set protocols bgp group G neighbor 10.0.0.2 authentication-key DEAD:BEEF::1/64",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1/64",
		},
		{
			name: "bgp group inherited IPv6Address rejected",
			lines: []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp group G peer-as 65002",
				"set protocols bgp group G authentication-key FE80::0001",
				"set protocols bgp group G neighbor 10.0.0.2",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "FE80::0001",
		},
		{
			name: "bgp top-level inherited non-strict CIDR rejected",
			lines: []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp authentication-key DEAD:BEEF::1/64",
				"set protocols bgp group G peer-as 65002",
				"set protocols bgp group G neighbor 10.0.0.2",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1/64",
		},
		{
			name: "bgp top-level zero neighbors IPv6Address rejected by schema",
			lines: []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp authentication-key DEAD:BEEF::1",
			},
			wantSchemaOK: false, wantCompileOK: true, secretToRedact: "DEAD:BEEF::1",
		},
		{
			name: "bgp neighbor $9$ IPv6Address rejected",
			lines: []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp group G peer-as 65002",
				`set protocols bgp group G neighbor 10.0.0.2 authentication-key "` + encAddr + `"`,
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: encAddr,
		},
		{
			name: "bgp neighbor $9$ non-strict CIDR rejected",
			lines: []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp group G peer-as 65002",
				`set protocols bgp group G neighbor 10.0.0.2 authentication-key "` + encCIDR + `"`,
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: encCIDR,
		},
		{
			name: "bgp routing-instance IPv6Address rejected",
			lines: []string{
				"set routing-instances VR1 instance-type virtual-router",
				"set routing-instances VR1 protocols bgp local-as 65010",
				"set routing-instances VR1 protocols bgp group G peer-as 65011",
				"set routing-instances VR1 protocols bgp group G neighbor 10.0.0.2 authentication-key DEAD:BEEF::1",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1",
		},
		{
			name: "bgp colon-bearing non-IPv6 accepted",
			lines: []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp group G peer-as 65002",
				"set protocols bgp group G neighbor 10.0.0.2 authentication-key my:secret:key",
			},
			wantSchemaOK: true, wantCompileOK: true,
		},
		// OSPF MD5 and simple
		{
			name: "ospf md5 IPv6Address rejected",
			lines: []string{
				"set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key DEAD:BEEF::1",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1",
		},
		{
			name: "ospf md5 non-strict CIDR rejected",
			lines: []string{
				"set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key DEAD:BEEF::1/64",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1/64",
		},
		{
			name: "ospf md5 $9$ CIDR rejected",
			lines: []string{
				`set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "` + encCIDR + `"`,
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: encCIDR,
		},
		{
			name: "ospf simple IPv6Address rejected",
			lines: []string{
				"set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication simple-password A::1",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "A::1",
		},
		{
			name: "ospf simple non-strict CIDR rejected",
			lines: []string{
				"set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication simple-password ::1/64",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "::1/64",
		},
		{
			name: "ospf simple $9$ IPv6Address rejected",
			lines: []string{
				`set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication simple-password "` + encShortAddr + `"`,
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: encShortAddr,
		},
		{
			name: "ospf simple $9$ non-strict CIDR rejected",
			lines: []string{
				`set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication simple-password "` + encShortCIDR + `"`,
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: encShortCIDR,
		},
		{
			name: "ospf md5 colon-bearing non-IPv6 accepted",
			lines: []string{
				"set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key my:secret:key",
			},
			wantSchemaOK: true, wantCompileOK: true,
		},
		// IS-IS global and interface
		{
			name: "isis global IPv6Address rejected",
			lines: []string{
				"set protocols isis net 49.0001.0100.0000.0001.00",
				"set protocols isis authentication-type md5",
				"set protocols isis authentication-key DEAD:BEEF::1",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1",
		},
		{
			name: "isis interface non-strict CIDR rejected",
			lines: []string{
				"set protocols isis net 49.0001.0100.0000.0001.00",
				"set protocols isis interface ge-0/0/0.0 authentication-type md5",
				"set protocols isis interface ge-0/0/0.0 authentication-key DEAD:BEEF::1/64",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1/64",
		},
		{
			name: "isis global $9$ IPv6Address rejected",
			lines: []string{
				"set protocols isis net 49.0001.0100.0000.0001.00",
				"set protocols isis authentication-type md5",
				`set protocols isis authentication-key "` + encAddr + `"`,
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: encAddr,
		},
		{
			name: "isis colon-bearing non-IPv6 accepted",
			lines: []string{
				"set protocols isis net 49.0001.0100.0000.0001.00",
				"set protocols isis authentication-type md5",
				"set protocols isis authentication-key my:secret:key",
				"set protocols isis interface ge-0/0/0.0 authentication-type md5",
				"set protocols isis interface ge-0/0/0.0 authentication-key 10:20:30",
			},
			wantSchemaOK: true, wantCompileOK: true,
		},
		// RIP
		{
			name: "rip IPv6Address rejected",
			lines: []string{
				"set protocols rip authentication-type md5",
				"set protocols rip authentication-key DEAD:BEEF::1",
				"set protocols rip neighbor ge-0/0/0.0",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1",
		},
		{
			name: "rip non-strict CIDR rejected",
			lines: []string{
				"set protocols rip authentication-type md5",
				"set protocols rip authentication-key DEAD:BEEF::1/64",
				"set protocols rip neighbor ge-0/0/0.0",
			},
			wantSchemaOK: false, wantCompileOK: false, secretToRedact: "DEAD:BEEF::1/64",
		},
		{
			name: "rip colon-bearing non-IPv6 accepted",
			lines: []string{
				"set protocols rip authentication-type md5",
				"set protocols rip authentication-key my:secret:key",
				"set protocols rip neighbor ge-0/0/0.0",
			},
			wantSchemaOK: true, wantCompileOK: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// 1. SchemaValidate (CheckText / CommitCheck surface)
			sErr := SchemaValidate(flatTreeFromSets(t, tc.lines...))
			if (sErr == nil) != tc.wantSchemaOK {
				t.Fatalf("SchemaValidate accepted=%v, want %v (err=%v)", sErr == nil, tc.wantSchemaOK, sErr)
			}
			if !tc.wantSchemaOK {
				if !strings.Contains(sErr.Error(), "19496") {
					t.Errorf("SchemaValidate error missing #19496: %v", sErr)
				}
				if tc.secretToRedact != "" && strings.Contains(sErr.Error(), tc.secretToRedact) {
					t.Errorf("SchemaValidate error leaks secret: %v", sErr)
				}
			}

			// 2. CompileConfig (strict compiled gate)
			_, strictErr := CompileConfig(flatTreeFromSets(t, tc.lines...))
			if (strictErr == nil) != tc.wantCompileOK {
				t.Fatalf("CompileConfig accepted=%v, want %v (err=%v)", strictErr == nil, tc.wantCompileOK, strictErr)
			}
			if !tc.wantCompileOK {
				if !strings.Contains(strictErr.Error(), "19496") {
					t.Errorf("CompileConfig error missing #19496: %v", strictErr)
				}
				if tc.secretToRedact != "" && strings.Contains(strictErr.Error(), tc.secretToRedact) {
					t.Errorf("CompileConfig error leaks secret: %v", strictErr)
				}
			}

			// 3. CompileConfigLenient (#1960: persisted config still boots + warns)
			lenientCfg, lenientErr := CompileConfigLenient(flatTreeFromSets(t, tc.lines...))
			if lenientErr != nil {
				t.Fatalf("CompileConfigLenient rejected (#1960): %v", lenientErr)
			}
			if !tc.wantCompileOK {
				warned := false
				for _, w := range lenientCfg.Warnings {
					if strings.Contains(w, "19496") {
						warned = true
					}
					if tc.secretToRedact != "" && strings.Contains(w, tc.secretToRedact) {
						t.Errorf("lenient warning leaks secret: %q", w)
					}
				}
				if !warned {
					t.Errorf("CompileConfigLenient did not warn for #19496; warnings=%v", lenientCfg.Warnings)
				}
			}
		})
	}
}
