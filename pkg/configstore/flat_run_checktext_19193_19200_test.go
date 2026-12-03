package configstore

import (
	"reflect"
	"strings"
	"testing"
)

// #19193 / #19200: operator commit-gate (CheckText = SchemaValidate +
// CompileConfig) verification for the flat-run fixes and fail-closed controls.
func TestCheckTextFlatRunFixes19193And19200(t *testing.T) {
	t.Run("dhcp-relay active-server-group flat run matches oracle", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			oracle string
			run    string
		}{
			{
				name: "with group",
				oracle: strings.Join([]string{
					"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
					"set forwarding-options dhcp-relay active-server-group G1",
					"set forwarding-options dhcp-relay server-group G2 10.0.0.2",
					"set forwarding-options dhcp-relay group R interface ge-0/0/1.0",
				}, "\n"),
				run: strings.Join([]string{
					"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
					"set forwarding-options dhcp-relay active-server-group G1 server-group G2 10.0.0.2",
					"set forwarding-options dhcp-relay group R interface ge-0/0/1.0",
				}, "\n"),
			},
			{
				name: "without group",
				oracle: strings.Join([]string{
					"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
					"set forwarding-options dhcp-relay active-server-group G1",
					"set forwarding-options dhcp-relay server-group G2 10.0.0.2",
				}, "\n"),
				run: strings.Join([]string{
					"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
					"set forwarding-options dhcp-relay active-server-group G1 server-group G2 10.0.0.2",
				}, "\n"),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				want, err := CheckText(tc.oracle, -1)
				if err != nil {
					t.Fatalf("CheckText(oracle): %v", err)
				}
				got, err := CheckText(tc.run, -1)
				if err != nil {
					t.Fatalf("CheckText(run): %v", err)
				}
				if !reflect.DeepEqual(got.ForwardingOptions.DHCPRelay, want.ForwardingOptions.DHCPRelay) {
					t.Fatalf("CheckText DHCPRelay mismatch:\n got: %+v\nwant: %+v",
						got.ForwardingOptions.DHCPRelay, want.ForwardingOptions.DHCPRelay)
				}
			})
		}
	})

	t.Run("dhcp-relay fail-open bypass shapes rejected by CheckText", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			text string
		}{
			{
				name: "bypass1 unknown trailing tokens on active-server-group head with known child",
				text: "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group G1 bogus foo { server-group G2 10.0.0.2; } group R { interface ge-0/0/1.0; } } }",
			},
			{
				name: "bypass2a nested valueless active-server-group grandchild",
				text: "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group G1 { active-server-group { bogus foo; } } group R { interface ge-0/0/1.0; } } }",
			},
			{
				name: "bypass2b nested active-server-group grandchild with unknown child",
				text: "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group G1 { active-server-group G2 { bogus foo; } } group R { interface ge-0/0/1.0; } } }",
			},
			{
				name: "bypass3 flat-set nested active-server-group with unknown trailing tokens",
				text: strings.Join([]string{
					"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
					"set forwarding-options dhcp-relay active-server-group G1 active-server-group G2 bogus foo",
					"set forwarding-options dhcp-relay group R interface ge-0/0/1.0",
				}, "\n"),
			},
			{
				name: "flat-set active-server-group with unknown tail",
				text: strings.Join([]string{
					"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
					"set forwarding-options dhcp-relay active-server-group G1 bogus foo",
					"set forwarding-options dhcp-relay group R interface ge-0/0/1.0",
				}, "\n"),
			},
			{
				name: "braced childless active-server-group with unknown trailing tokens",
				text: "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group G1 bogus foo; group R { interface ge-0/0/1.0; } } }",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := CheckText(tc.text, -1); err == nil {
					t.Fatalf("CheckText unexpectedly accepted %s", tc.name)
				}
			})
		}
	})

	t.Run("static route flat-set strict-admitted matches oracle and braced fused rejected", func(t *testing.T) {
		oracleText := strings.Join([]string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set routing-instances blue instance-type virtual-router",
			"set routing-options static route 10.20.0.0/24 next-table blue.inet.0",
			"set routing-options static route 10.20.0.0/24 preference 120",
		}, "\n")
		flatText := strings.Join([]string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set routing-instances blue instance-type virtual-router",
			"set routing-options static route 10.20.0.0/24 next-table blue.inet.0 preference 120",
		}, "\n")
		want, err := CheckText(oracleText, -1)
		if err != nil {
			t.Fatalf("CheckText(oracle): %v", err)
		}
		got, err := CheckText(flatText, -1)
		if err != nil {
			t.Fatalf("CheckText(flat static route): %v", err)
		}
		if !reflect.DeepEqual(got.RoutingOptions.StaticRoutes, want.RoutingOptions.StaticRoutes) {
			t.Fatalf("CheckText static routes differ:\n got: %+v\nwant: %+v",
				got.RoutingOptions.StaticRoutes, want.RoutingOptions.StaticRoutes)
		}

		bracedFused := `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } } }
routing-instances { blue { instance-type virtual-router; } }
routing-options { static { route 10.20.0.0/24 { next-table blue.inet.0 preference 120; } } }`
		if _, err := CheckText(bracedFused, -1); err == nil {
			t.Fatal("CheckText must reject braced fused static route statement (#8437)")
		}
	})

	t.Run("pki closed-world leaf runs and unknown keywords rejected by CheckText", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			text string
		}{
			{"braced enrollment run", `security { pki { ca-profile corp { enrollment { retry 5 retry-interval 30; } } } }`},
			{"flat enrollment run", `set security pki ca-profile corp enrollment retry 5 retry-interval 30`},
			{"unknown enrollment leaf", `set security pki ca-profile corp enrollment bogus 1`},
			{"braced crl run", `security { pki { ca-profile corp { revocation-check { crl { refresh-interval 12 url http://crl.example.com/ca.crl; } } } } }`},
			{"flat crl run", `set security pki ca-profile corp revocation-check crl refresh-interval 12 url http://crl.example.com/ca.crl`},
			{"unknown crl leaf", `set security pki ca-profile corp revocation-check crl bogus 1`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := CheckText(tc.text, -1); err == nil {
					t.Fatalf("CheckText unexpectedly accepted %s", tc.name)
				}
			})
		}
	})

	t.Run("wireguard listen-port bogus tail rejected by CheckText", func(t *testing.T) {
		const (
			keyA = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
			keyB = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
		)
		bad := strings.Join([]string{
			"set interfaces wg0 tunnel mode wireguard",
			"set interfaces wg0 tunnel wireguard listen-port 51820 bogus x",
			"set interfaces wg0 tunnel wireguard private-key " + keyA,
			"set interfaces wg0 tunnel wireguard peer " + keyB + " allowed-ips 10.0.0.0/24",
		}, "\n")
		if _, err := CheckText(bad, -1); err == nil {
			t.Fatal("CheckText must reject listen-port with trailing bogus tokens")
		}
	})
}
