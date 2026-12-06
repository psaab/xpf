package config

import (
	"strings"
	"testing"
)

// #19562: since #15024 named-gateway VPNs render their swanctl connection
// under the gateway name while child SA names remain <vpn> or <vpn>-<selector>.
// The #9624 commit gate must check the ACTUAL rendered connection and child
// names:
//   - reject gateway-connection vs child-SA collisions across distinct VPNs;
//   - allow two VPNs intentionally sharing the SAME gateway object (#15024);
//   - allow a single VPN named after its own gateway;
//   - NOT falsely reject a named-gateway VPN with traffic selectors on its
//     unrendered bare VPN name (inverse drift).

func buildTree19562(t *testing.T, lines []string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	for _, cmd := range lines {
		path, err := ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("FIXTURE: ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("FIXTURE: SetPath(%q): %v", cmd, err)
		}
	}
	return tree
}

func TestIPsecGatewayNamedConnectionVsChildSA19562(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lines   []string
		vpns    []string
		reject  bool
		saName  string
		vpnList string
	}{
		{
			name: "gateway hq-dc (dc1) vs child hq-dc (hq selector dc)",
			lines: []string{
				"set security ike gateway hq-dc address 198.51.100.1",
				"set security ike gateway gw-hq address 198.51.100.2",
				"set security ipsec vpn dc1 ike gateway hq-dc",
				"set security ipsec vpn dc1 bind-interface st0.0",
				"set security ipsec vpn dc1 pre-shared-key ascii-text secret-dc1",
				"set security ipsec vpn hq ike gateway gw-hq",
				"set security ipsec vpn hq bind-interface st0.1",
				"set security ipsec vpn hq pre-shared-key ascii-text secret-hq",
				"set security ipsec vpn hq traffic-selector dc local-ip 10.1.0.0/24",
				"set security ipsec vpn hq traffic-selector dc remote-ip 10.9.1.0/24",
			},
			vpns:    []string{"dc1", "hq"},
			reject:  true,
			saName:  "hq-dc",
			vpnList: `"dc1", "hq"`,
		},
		{
			name: "gateway hq (dc1) vs selectorless child hq (gw-hq)",
			lines: []string{
				"set security ike gateway hq address 198.51.100.1",
				"set security ike gateway gw-hq address 198.51.100.2",
				"set security ipsec vpn dc1 ike gateway hq",
				"set security ipsec vpn dc1 bind-interface st0.0",
				"set security ipsec vpn dc1 pre-shared-key ascii-text secret-dc1",
				"set security ipsec vpn hq ike gateway gw-hq",
				"set security ipsec vpn hq bind-interface st0.1",
				"set security ipsec vpn hq pre-shared-key ascii-text secret-hq",
			},
			vpns:    []string{"dc1", "hq"},
			reject:  true,
			saName:  "hq",
			vpnList: `"dc1", "hq"`,
		},
		{
			name: "gateway hq-dc (dc1) vs inline VPN hq selector dc",
			lines: []string{
				"set security ike gateway hq-dc address 198.51.100.1",
				"set security ipsec vpn dc1 ike gateway hq-dc",
				"set security ipsec vpn dc1 bind-interface st0.0",
				"set security ipsec vpn dc1 pre-shared-key ascii-text secret-dc1",
				"set security ipsec vpn hq ike gateway 198.51.100.2",
				"set security ipsec vpn hq bind-interface st0.1",
				"set security ipsec vpn hq pre-shared-key ascii-text secret-hq",
				"set security ipsec vpn hq traffic-selector dc local-ip 10.1.0.0/24",
				"set security ipsec vpn hq traffic-selector dc remote-ip 10.9.1.0/24",
			},
			vpns:    []string{"dc1", "hq"},
			reject:  true,
			saName:  "hq-dc",
			vpnList: `"dc1", "hq"`,
		},
		{
			name: "shared gateway hq with dc1 and child named hq",
			lines: []string{
				"set security ike gateway hq address 198.51.100.1",
				"set security ipsec vpn dc1 ike gateway hq",
				"set security ipsec vpn dc1 bind-interface st0.0",
				"set security ipsec vpn dc1 pre-shared-key ascii-text shared-secret",
				"set security ipsec vpn hq ike gateway hq",
				"set security ipsec vpn hq bind-interface st0.1",
				"set security ipsec vpn hq pre-shared-key ascii-text shared-secret",
			},
			vpns:    []string{"dc1", "hq"},
			reject:  true,
			saName:  "hq",
			vpnList: `"dc1", "hq"`,
		},
		{
			name: "inverse drift: named-gateway a-b (selector c, g1) beside a (selector b, g2)",
			lines: []string{
				"set security ike gateway g1 address 198.51.100.1",
				"set security ike gateway g2 address 198.51.100.2",
				"set security ipsec vpn a-b ike gateway g1",
				"set security ipsec vpn a-b bind-interface st0.0",
				"set security ipsec vpn a-b pre-shared-key ascii-text secret-ab",
				"set security ipsec vpn a-b traffic-selector c local-ip 10.1.0.0/24",
				"set security ipsec vpn a-b traffic-selector c remote-ip 10.9.1.0/24",
				"set security ipsec vpn a ike gateway g2",
				"set security ipsec vpn a bind-interface st0.1",
				"set security ipsec vpn a pre-shared-key ascii-text secret-a",
				"set security ipsec vpn a traffic-selector b local-ip 10.2.0.0/24",
				"set security ipsec vpn a traffic-selector b remote-ip 10.9.2.0/24",
			},
			vpns:   []string{"a", "a-b"},
			reject: false,
		},
		{
			name: "CONTROL: two VPNs sharing one gateway object (#15024)",
			lines: []string{
				"set security ike gateway gw-shared address 198.51.100.1",
				"set security ipsec vpn vpn1 ike gateway gw-shared",
				"set security ipsec vpn vpn1 bind-interface st0.0",
				"set security ipsec vpn vpn1 pre-shared-key ascii-text shared-secret",
				"set security ipsec vpn vpn1 traffic-selector ts1 local-ip 10.1.0.0/24",
				"set security ipsec vpn vpn1 traffic-selector ts1 remote-ip 10.9.1.0/24",
				"set security ipsec vpn vpn2 ike gateway gw-shared",
				"set security ipsec vpn vpn2 bind-interface st0.1",
				"set security ipsec vpn vpn2 pre-shared-key ascii-text shared-secret",
				"set security ipsec vpn vpn2 traffic-selector ts2 local-ip 10.2.0.0/24",
				"set security ipsec vpn vpn2 traffic-selector ts2 remote-ip 10.9.2.0/24",
			},
			vpns:   []string{"vpn1", "vpn2"},
			reject: false,
		},
		{
			name: "CONTROL: single VPN named after its own gateway",
			lines: []string{
				"set security ike gateway branch1 address 198.51.100.1",
				"set security ipsec vpn branch1 ike gateway branch1",
				"set security ipsec vpn branch1 bind-interface st0.0",
				"set security ipsec vpn branch1 pre-shared-key ascii-text secret-b1",
			},
			vpns:   []string{"branch1"},
			reject: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := CompileConfig(buildTree19562(t, tc.lines))
			if tc.reject {
				if err == nil {
					t.Errorf("strict commit must reject colliding SA %q", tc.saName)
				} else if msg := err.Error(); !strings.Contains(msg, `"`+tc.saName+`"`) || !strings.Contains(msg, tc.vpnList) {
					t.Errorf("error must name SA %q and VPNs %s, got: %v", tc.saName, tc.vpnList, err)
				}
			} else {
				if err != nil {
					t.Errorf("strict commit must accept, got: %v", err)
				} else {
					for _, v := range tc.vpns {
						if cfg.Security.IPsec.VPNs[v] == nil {
							t.Errorf("FIXTURE: VPN %q must compile", v)
						}
					}
				}
			}

			lenient, lerr := CompileConfigLenient(buildTree19562(t, tc.lines))
			if lerr != nil {
				t.Fatalf("tolerant load must not fail: %v", lerr)
			}
			warned := false
			for _, w := range lenient.Warnings {
				if strings.Contains(w, "ipsec SA name collision") {
					warned = true
				}
			}
			if warned != tc.reject {
				t.Errorf("tolerant-path ipsec SA name collision warning = %v, want %v (warnings=%q)",
					warned, tc.reject, lenient.Warnings)
			}
			for _, v := range tc.vpns {
				if lenient.Security.IPsec.VPNs[v] == nil {
					t.Errorf("FIXTURE: tolerant load must keep VPN %q", v)
				}
			}
		})
	}
}
