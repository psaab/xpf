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
// swanctl output seam, keeps ExpectedLoadedConns aligned with rendered
// remote_addrs, and deep-copies the new slices in PrepareConfig.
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

		// ExpectedLoadedConns parity on typed-only structs (Address/Gateway empty).
		loaded, err := ExpectedLoadedConns(&config.Config{
			Security: config.SecurityConfig{IPsec: *cfg},
		})
		if err != nil {
			t.Fatalf("ExpectedLoadedConns: %v", err)
		}
		lc := loaded["gw-typed"]
		if lc == nil {
			t.Fatalf("ExpectedLoadedConns missing gw-typed: %+v", loaded)
		}
		if !reflect.DeepEqual(lc.RemoteAddrs, []string{"198.51.100.1", "198.51.100.2"}) {
			t.Fatalf("ExpectedLoadedConns RemoteAddrs = %v, want [198.51.100.1 198.51.100.2]", lc.RemoteAddrs)
		}
		if !reflect.DeepEqual(lc.LocalAddrs, []string{"198.51.100.10"}) {
			t.Fatalf("ExpectedLoadedConns LocalAddrs = %v, want [198.51.100.10]", lc.LocalAddrs)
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

		secrets := parseSecretBlocks(t, text)
		multiSecret, ok := secrets["ike-inline-multi"]
		if !ok {
			t.Fatalf("missing ike-inline-multi secret block:\n%s", text)
		}
		if !reflect.DeepEqual(multiSecret.ids, []string{"203.0.113.1", "203.0.113.2"}) {
			t.Errorf("ike-inline-multi id selectors = %v, want [203.0.113.1 203.0.113.2]", multiSecret.ids)
		}
		singleSecret, ok := secrets["ike-inline-single"]
		if !ok {
			t.Fatalf("missing ike-inline-single secret block:\n%s", text)
		}
		if !reflect.DeepEqual(singleSecret.ids, []string{"203.0.113.9"}) {
			t.Errorf("ike-inline-single id selectors = %v, want [203.0.113.9]", singleSecret.ids)
		}

		loaded, err := ExpectedLoadedConns(&config.Config{
			Security: config.SecurityConfig{IPsec: *cfg},
		})
		if err != nil {
			t.Fatalf("ExpectedLoadedConns(inline): %v", err)
		}
		if got := loaded["inline-multi"].RemoteAddrs; !reflect.DeepEqual(got, []string{"203.0.113.1", "203.0.113.2"}) {
			t.Fatalf("ExpectedLoadedConns inline-multi RemoteAddrs = %v, want [203.0.113.1 203.0.113.2]", got)
		}
		if got := loaded["inline-single"].RemoteAddrs; !reflect.DeepEqual(got, []string{"203.0.113.9"}) {
			t.Fatalf("ExpectedLoadedConns inline-single RemoteAddrs = %v, want [203.0.113.9]", got)
		}
	})

	t.Run("non-normalized Addresses slice parity between render and ExpectedLoadedConns", func(t *testing.T) {
		cfg := &config.IPsecConfig{
			Gateways: map[string]*config.IPsecGateway{
				"gw-raw": {
					Name:         "gw-raw",
					Addresses:    []string{"", "198.51.100.1", "198.51.100.2", "   "},
					LocalAddress: "198.51.100.10",
				},
			},
			VPNs: map[string]*config.IPsecVPN{
				"vpn-raw": {
					Name:       "vpn-raw",
					GatewayRef: "gw-raw",
					PSK:        config.NewSecret("raw-secret"),
				},
			},
		}
		text, _, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		conn := parseSwanctlDoc(t, text).at(t, "connections", "gw-raw")
		conn.requireSetting(t, "remote_addrs", "198.51.100.1,198.51.100.2")

		loaded, err := ExpectedLoadedConns(&config.Config{
			Security: config.SecurityConfig{IPsec: *cfg},
		})
		if err != nil {
			t.Fatalf("ExpectedLoadedConns(raw): %v", err)
		}
		if got := loaded["gw-raw"].RemoteAddrs; !reflect.DeepEqual(got, []string{"198.51.100.1", "198.51.100.2"}) {
			t.Fatalf("ExpectedLoadedConns gw-raw RemoteAddrs = %v, want [198.51.100.1 198.51.100.2]", got)
		}
		if got := swanctlAddrSlice([]string{"", "198.51.100.1,198.51.100.2", "   "}); !reflect.DeepEqual(got, []string{"198.51.100.1", "198.51.100.2"}) {
			t.Fatalf("swanctlAddrSlice(embedded comma) = %v, want [198.51.100.1 198.51.100.2]", got)
		}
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
