package ipsec

import (
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestTypedSliceEndpointsRenderAndFamilyHint17252 verifies that pkg/ipsec
// consumes IPsecGateway.Addresses, IPsecVPN.GatewayRef, and
// IPsecVPN.InlineEndpoints directly (even when the deprecated Address /
// Gateway string projections are left empty), joins remote_addrs only at the
// swanctl output seam, and deep-copies the new slices in PrepareConfig.
func TestTypedSliceEndpointsRenderAndFamilyHint17252(t *testing.T) {
	m := &Manager{configDir: "/tmp", configPath: "/tmp/xpf.conf"}

	t.Run("named gateway using Addresses and GatewayRef only", func(t *testing.T) {
		cfg := &config.IPsecConfig{
			Gateways: map[string]*config.IPsecGateway{
				"gw-typed": {
					Name:         "gw-typed",
					Addresses:    []string{"198.51.100.1", "198.51.100.2"},
					LocalAddress: "198.51.100.10",
				},
			},
			VPNs: map[string]*config.IPsecVPN{
				"vpn-typed": {
					Name:             "vpn-typed",
					GatewayRef:       "gw-typed",
					PSK:              config.NewSecret("typed-secret"),
					EstablishTunnels: "immediately",
				},
			},
		}

		text, rendered, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		if !rendered["gw-typed"] {
			t.Fatalf("gw-typed not rendered: %v\n%s", rendered, text)
		}
		conn := parseSwanctlDoc(t, text).at(t, "connections", "gw-typed")
		conn.requireSetting(t, "remote_addrs", "198.51.100.1,198.51.100.2")
		conn.requireSetting(t, "local_addrs", "198.51.100.10")
		conn.at(t, "remote").hasNoSetting(t, "id")
		blk := parseSecretBlocks(t, text)["ike-gw-typed"]
		for _, want := range []string{"198.51.100.1", "198.51.100.2"} {
			if !containsStr(blk.ids, want) {
				t.Errorf("ike-gw-typed id selectors %v missing %q", blk.ids, want)
			}
		}

		// Family hint uses gw.Addresses directly when gw.Address is empty.
		if got := gatewayRemoteFamilyHint(&config.IPsecGateway{
			Name:      "gw-v6",
			Addresses: []string{"peer.example.com", "2001:db8::1", "198.51.100.1"},
		}); got != 6 {
			t.Errorf("gatewayRemoteFamilyHint(typed Addresses) = %d, want 6", got)
		}
	})

	t.Run("inline endpoints using InlineEndpoints only", func(t *testing.T) {
		cfg := &config.IPsecConfig{
			VPNs: map[string]*config.IPsecVPN{
				"inline-multi": {
					Name:            "inline-multi",
					InlineEndpoints: []string{"203.0.113.1", "203.0.113.2"},
					PSK:             config.NewSecret("inline-secret"),
				},
				"inline-single": {
					Name:            "inline-single",
					InlineEndpoints: []string{"203.0.113.9"},
					PSK:             config.NewSecret("inline-single-secret"),
				},
			},
		}

		text, rendered, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		if !rendered["inline-multi"] || !rendered["inline-single"] {
			t.Fatalf("inline VPNs not rendered: %v\n%s", rendered, text)
		}
		doc := parseSwanctlDoc(t, text)
		multi := doc.at(t, "connections", "inline-multi")
		multi.requireSetting(t, "remote_addrs", "203.0.113.1,203.0.113.2")
		multi.at(t, "remote").hasNoSetting(t, "id")

		single := doc.at(t, "connections", "inline-single")
		single.requireSetting(t, "remote_addrs", "203.0.113.9")
		single.at(t, "remote").requireSetting(t, "id", `"203.0.113.9"`)
	})

	t.Run("PrepareConfig deep copies Addresses and InlineEndpoints", func(t *testing.T) {
		src := &config.Config{
			Security: config.SecurityConfig{
				IPsec: config.IPsecConfig{
					Gateways: map[string]*config.IPsecGateway{
						"gw": {
							Name:      "gw",
							Addresses: []string{"198.51.100.1", "198.51.100.2"},
							Address:   "198.51.100.1,198.51.100.2",
						},
					},
					VPNs: map[string]*config.IPsecVPN{
						"inline": {
							Name:            "inline",
							InlineEndpoints: []string{"203.0.113.1", "203.0.113.2"},
						},
					},
				},
			},
		}
		prepared := PrepareConfig(src)
		prepared.Gateways["gw"].Addresses[0] = "192.0.2.99"
		prepared.VPNs["inline"].InlineEndpoints[0] = "192.0.2.88"

		if !reflect.DeepEqual(src.Security.IPsec.Gateways["gw"].Addresses, []string{"198.51.100.1", "198.51.100.2"}) {
			t.Fatalf("PrepareConfig aliased gw.Addresses: %v", src.Security.IPsec.Gateways["gw"].Addresses)
		}
		if !reflect.DeepEqual(src.Security.IPsec.VPNs["inline"].InlineEndpoints, []string{"203.0.113.1", "203.0.113.2"}) {
			t.Fatalf("PrepareConfig aliased vpn.InlineEndpoints: %v", src.Security.IPsec.VPNs["inline"].InlineEndpoints)
		}
	})
}
