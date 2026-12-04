package config

import (
	"reflect"
	"strings"
	"testing"
)

// TestTwoLevelSliceC18771 verifies canonical braced vs two-level packed
// compilation parity (both strict and lenient) across all 16 groups (42
// previously COMMITS-DIFFERENT rows) resolved by #18771 Slice C, with positive
// non-vacuity assertions against a statement-removed baseline so empty-vs-empty
// agreement can never pass.
func TestTwoLevelSliceC18771(t *testing.T) {
	const (
		wgPriv   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		wgAlt    = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
		wgPub    = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
		wgAltPub = "22334455667788990011aabbccddeeff22334455667788990011aabbccddeeff"
		wgPsk    = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
		netISO   = "49.0001.0100.0000.0001.00"
	)

	type tc struct {
		name     string
		baseline string
		braced   string
		packed   string
		check    func(*testing.T, *Config)
	}

	cases := []tc{
		{
			name:     "bridge-domains/domain-type",
			baseline: `bridge-domains { bd0 { vlan-id-list 100; } }`,
			braced:   `bridge-domains { bd0 { vlan-id-list 100; domain-type bridge; } }`,
			packed:   `bridge-domains { bd0 { vlan-id-list 100; } } bridge-domains bd0 domain-type bridge;`,
			check: func(t *testing.T, cfg *Config) {
				if len(cfg.BridgeDomains) != 1 || cfg.BridgeDomains[0].DomainType != "bridge" {
					t.Fatalf("bridge-domains = %+v, want domain-type bridge", cfg.BridgeDomains)
				}
			},
		},
		{
			name:     "bridge-domains/routing-interface",
			baseline: `interfaces { irb { unit 0 { family inet { address 10.0.100.1/24; } } } } bridge-domains { bd0 { vlan-id-list 100; } }`,
			braced:   `interfaces { irb { unit 0 { family inet { address 10.0.100.1/24; } } } } bridge-domains { bd0 { vlan-id-list 100; routing-interface irb.0; } }`,
			packed:   `interfaces { irb { unit 0 { family inet { address 10.0.100.1/24; } } } } bridge-domains { bd0 { vlan-id-list 100; } } bridge-domains bd0 routing-interface irb.0;`,
			check: func(t *testing.T, cfg *Config) {
				if len(cfg.BridgeDomains) != 1 || cfg.BridgeDomains[0].RoutingInterface != "irb.0" {
					t.Fatalf("bridge-domains = %+v, want routing-interface irb.0", cfg.BridgeDomains)
				}
			},
		},
		{
			name:     "interfaces/aggregated-ether-options/lacp-active-periodic-compose",
			baseline: `interfaces { ae0 { aggregated-ether-options { minimum-links 1; } } }`,
			braced:   `interfaces { ae0 { aggregated-ether-options { minimum-links 1; lacp { active; periodic fast; } } } }`,
			packed:   `interfaces { ae0 { aggregated-ether-options { minimum-links 1; } aggregated-ether-options lacp active; aggregated-ether-options lacp periodic fast; } }`,
			check: func(t *testing.T, cfg *Config) {
				opts := cfg.Interfaces.Interfaces["ae0"].AggregatedEtherOpts
				if opts == nil || !opts.LACPActive || opts.LACPPeriodic != "fast" || opts.MinimumLinks != 1 {
					t.Fatalf("ae0 opts = %+v, want active/fast/min=1", opts)
				}
			},
		},
		{
			name:     "interfaces/aggregated-ether-options/lacp-passive",
			baseline: `interfaces { ae0 { aggregated-ether-options { minimum-links 1; } } }`,
			braced:   `interfaces { ae0 { aggregated-ether-options { minimum-links 1; lacp { passive; } } } }`,
			packed:   `interfaces { ae0 { aggregated-ether-options { minimum-links 1; } aggregated-ether-options lacp passive; } }`,
			check: func(t *testing.T, cfg *Config) {
				opts := cfg.Interfaces.Interfaces["ae0"].AggregatedEtherOpts
				if opts == nil || !opts.LACPPassive {
					t.Fatalf("ae0 opts = %+v, want passive", opts)
				}
			},
		},
		{
			name:     "interfaces/tunnel/wireguard/listen-port-private-key-peer",
			baseline: `interfaces { wg0 { tunnel { mode wireguard; wireguard { listen-port 51810; private-key ` + wgAlt + `; peer ` + wgAltPub + ` { allowed-ips 10.9.0.0/24; } } } } }`,
			braced:   `interfaces { wg0 { tunnel { mode wireguard; wireguard { listen-port 51820; private-key ` + wgPriv + `; peer ` + wgPub + ` { allowed-ips 10.1.0.0/24; endpoint 198.51.100.2:51820; preshared-key ` + wgPsk + `; } } } } }`,
			packed:   `interfaces { wg0 { tunnel mode wireguard; tunnel wireguard listen-port 51820; tunnel wireguard private-key ` + wgPriv + `; tunnel wireguard peer ` + wgPub + ` { allowed-ips 10.1.0.0/24; endpoint 198.51.100.2:51820; preshared-key ` + wgPsk + `; } } }`,
			check: func(t *testing.T, cfg *Config) {
				tn := cfg.Interfaces.Interfaces["wg0"].Tunnel
				if tn == nil || tn.WgListenPort != 51820 || tn.WgLocalPrivkeyHex.Reveal() != wgPriv || len(tn.WgPeers) != 1 || tn.WgPeers[0].PublicKeyHex != wgPub {
					t.Fatalf("wg0 tunnel = %+v", tn)
				}
			},
		},
		{
			name:     "interfaces/unit/tunnel/wireguard/listen-port-private-key-peer",
			baseline: `interfaces { wg0 { unit 0 { tunnel { mode wireguard; wireguard { listen-port 51811; private-key ` + wgAlt + `; peer ` + wgAltPub + ` { allowed-ips 10.9.0.0/24; } } } } } }`,
			braced:   `interfaces { wg0 { unit 0 { tunnel { mode wireguard; wireguard { listen-port 51821; private-key ` + wgPriv + `; peer ` + wgPub + ` { allowed-ips 10.2.0.0/24; endpoint 198.51.100.3:51821; } } } } } }`,
			packed:   `interfaces { wg0 { unit 0 { tunnel mode wireguard; tunnel wireguard listen-port 51821; tunnel wireguard private-key ` + wgPriv + `; tunnel wireguard peer ` + wgPub + ` { allowed-ips 10.2.0.0/24; endpoint 198.51.100.3:51821; } } } }`,
			check: func(t *testing.T, cfg *Config) {
				tn := cfg.Interfaces.Interfaces["wg0"].Units[0].Tunnel
				if tn == nil || tn.WgListenPort != 51821 || tn.WgLocalPrivkeyHex.Reveal() != wgPriv || len(tn.WgPeers) != 1 || tn.WgPeers[0].PublicKeyHex != wgPub {
					t.Fatalf("wg0.0 tunnel = %+v", tn)
				}
			},
		},
		{
			name:     "interfaces/unit/family/inet/address-preferred-primary-mtu-tb-unnumbered",
			baseline: `interfaces { lo0 { unit 0 { family inet { address 192.0.2.1/32; } } } ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; address 10.0.0.2/24; } } } ge-0/0/1 { unit 0 { family inet; } } ge-0/0/2 { unit 0 { family inet; } } ge-0/0/3 { unit 0 { family inet; } } }`,
			braced:   `interfaces { lo0 { unit 0 { family inet { address 192.0.2.1/32; } } } ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24 { primary; } address 10.0.0.2/24 { preferred; } } } } ge-0/0/1 { unit 0 { family inet { mtu 1400; } } } ge-0/0/2 { unit 0 { family inet { targeted-broadcast; } } } ge-0/0/3 { unit 0 { family inet { unnumbered-address lo0.0; } } } }`,
			packed:   `interfaces { lo0 { unit 0 { family inet { address 192.0.2.1/32; } } } ge-0/0/0 { unit 0 { family inet address 10.0.0.1/24 primary; family inet address 10.0.0.2/24 preferred; } } ge-0/0/1 { unit 0 family inet mtu 1400; } ge-0/0/2 { unit 0 family inet targeted-broadcast; } ge-0/0/3 { unit 0 family inet unnumbered-address lo0.0; } }`,
			check: func(t *testing.T, cfg *Config) {
				u0 := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]
				u1 := cfg.Interfaces.Interfaces["ge-0/0/1"].Units[0]
				u2 := cfg.Interfaces.Interfaces["ge-0/0/2"].Units[0]
				u3 := cfg.Interfaces.Interfaces["ge-0/0/3"].Units[0]
				if u0.PrimaryAddress != "10.0.0.1/24" || u0.PreferredAddress != "10.0.0.2/24" || u1.MTU != 1400 || !u2.TargetedBroadcast || u3.UnnumberedInet != "lo0.0" {
					t.Fatalf("inet units = (%+v, %+v, %+v, %+v)", u0, u1, u2, u3)
				}
			},
		},
		{
			name:     "interfaces/unit/family/inet6/address-preferred-primary-dad-dhcpv6",
			baseline: `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::1/64; address 2001:db8::2/64; } } } ge-0/0/1 { unit 0 { family inet6; } } ge-0/0/2 { unit 0 { family inet6; } } }`,
			braced:   `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::1/64 { primary; } address 2001:db8::2/64 { preferred; } } } } ge-0/0/1 { unit 0 { family inet6 { dad-disable; } } } ge-0/0/2 { unit 0 { family inet6 { dhcpv6; } } } }`,
			packed:   `interfaces { ge-0/0/0 { unit 0 { family inet6 address 2001:db8::1/64 primary; family inet6 address 2001:db8::2/64 preferred; } } ge-0/0/1 { unit 0 family inet6 dad-disable; } ge-0/0/2 { unit 0 family inet6 dhcpv6; } }`,
			check: func(t *testing.T, cfg *Config) {
				u0 := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]
				u1 := cfg.Interfaces.Interfaces["ge-0/0/1"].Units[0]
				u2 := cfg.Interfaces.Interfaces["ge-0/0/2"].Units[0]
				if u0.PrimaryAddressV6 != "2001:db8::1/64" || u0.PreferredAddressV6 != "2001:db8::2/64" || !u1.DADDisable || !u2.DHCPv6 {
					t.Fatalf("inet6 units = (%+v, %+v, %+v)", u0, u1, u2)
				}
			},
		},
		{
			name:     "interfaces/unit/family/iso/address",
			baseline: `interfaces { lo0 { unit 0 { family iso; } } }`,
			braced:   `interfaces { lo0 { unit 0 { family iso { address ` + netISO + `; } } } }`,
			packed:   `interfaces { lo0 { unit 0 family iso address ` + netISO + `; } }`,
			check: func(t *testing.T, cfg *Config) {
				u := cfg.Interfaces.Interfaces["lo0"].Units[0]
				if len(u.ISOAddresses) != 1 || u.ISOAddresses[0] != netISO {
					t.Fatalf("lo0.0 iso = %v, want [%s]", u.ISOAddresses, netISO)
				}
			},
		},
		{
			name:     "routing-instances/description-instance-type-interface",
			baseline: `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } } routing-instances { vr1 { instance-type virtual-router; } }`,
			braced:   `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } } routing-instances { vr1 { description "edge-vrf"; instance-type virtual-router; interface ge-0/0/1.0; } }`,
			packed:   `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } } routing-instances vr1 description "edge-vrf" instance-type virtual-router interface ge-0/0/1.0;`,
			check: func(t *testing.T, cfg *Config) {
				if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].Description != "edge-vrf" || cfg.RoutingInstances[0].InstanceType != "virtual-router" || len(cfg.RoutingInstances[0].Interfaces) != 1 || cfg.RoutingInstances[0].Interfaces[0] != "ge-0/0/1.0" {
					t.Fatalf("routing-instances = %+v", cfg.RoutingInstances)
				}
			},
		},
		{
			name:     "security/address-book/named-description-address-set",
			baseline: `security { address-book { b1 { address a1 10.0.0.1/32; } } }`,
			braced:   `security { address-book { b1 { description "branch-book"; address a1 10.0.0.1/32; address-set s1 { address a1; } } } }`,
			packed:   `security { address-book b1 description "branch-book"; address-book b1 address a1 10.0.0.1/32; address-book b1 address-set s1 { address a1; } }`,
			check: func(t *testing.T, cfg *Config) {
				nb := cfg.Security.NamedAddressBooks["b1"]
				if nb == nil || nb.Description != "branch-book" || nb.AddressSets["s1"] == nil || len(nb.AddressSets["s1"].Addresses) != 1 {
					t.Fatalf("named address-book b1 = %+v", nb)
				}
			},
		},
		{
			name:     "security/log/source-address",
			baseline: `security { log { mode stream; } }`,
			braced:   `security { log { mode stream; source-address 192.0.2.10; } }`,
			packed:   `security { log mode stream; } security log source-address 192.0.2.10;`,
			check: func(t *testing.T, cfg *Config) {
				if cfg.Security.Log.Mode != "stream" || cfg.Security.Log.SourceAddress != "192.0.2.10" {
					t.Fatalf("security log = %+v", cfg.Security.Log)
				}
			},
		},
		{
			name:     "security/nat/source/pool/persistent-nat-and-port-unpeeled",
			baseline: `security { nat { source { pool p1 { address 198.51.100.10/32; } } } }`,
			braced:   `security { nat { source { pool p1 { address 198.51.100.10/32; persistent-nat { permit target-host; inactivity-timeout 600; } port { no-translation; random-allocation; } } } } }`,
			packed:   `security { nat { source { pool p1 address 198.51.100.10/32; pool p1 persistent-nat permit target-host; pool p1 persistent-nat inactivity-timeout 600; pool p1 port no-translation; pool p1 port random-allocation; } } }`,
			check: func(t *testing.T, cfg *Config) {
				p := cfg.Security.NAT.SourcePools["p1"]
				if p == nil || p.PersistentNAT == nil || p.PersistentNAT.Permit != PersistentNATPermitTargetHost || p.PersistentNAT.InactivityTimeout != 600 || !p.PortNoTranslation || !p.PortRandomAllocation {
					t.Fatalf("source pool p1 = %+v", p)
				}
			},
		},
		{
			name:     "security/nat/source/pool/port-no-random-allocation-and-peeled",
			baseline: `security { nat { source { pool p1 { address 198.51.100.10/32; } } } }`,
			braced:   `security { nat { source { pool p1 { address 198.51.100.10/32; persistent-nat { permit any-remote-host; } port { no-random-allocation; } } } } }`,
			packed:   `security { nat { source { pool { p1 address 198.51.100.10/32; p1 persistent-nat permit any-remote-host; p1 port no-random-allocation; } } } }`,
			check: func(t *testing.T, cfg *Config) {
				p := cfg.Security.NAT.SourcePools["p1"]
				if p == nil || p.PersistentNAT == nil || p.PersistentNAT.Permit != PersistentNATPermitAnyRemoteHost || !p.PortNoRandomAllocationAuthored {
					t.Fatalf("peeled source pool p1 = %+v", p)
				}
			},
		},
		{
			name:     "security/pki/ca-profile-and-ca-identity",
			baseline: `security { }`,
			braced:   `security { pki { ca-profile ca1 { ca-identity corp-ca; } } }`,
			packed:   `security pki ca-profile ca1; security { pki ca-profile ca1 ca-identity corp-ca; }`,
			check: func(t *testing.T, cfg *Config) {
				if cfg.Security.PKI == nil || cfg.Security.PKI.CAProfiles["ca1"] == nil || cfg.Security.PKI.CAProfiles["ca1"].CAIDentity != "corp-ca" {
					t.Fatalf("pki = %+v", cfg.Security.PKI)
				}
			},
		},
		{
			name:     "security/zones/functional-zone/management/description",
			baseline: `security { zones { functional-zone { management { host-inbound-traffic { system-services { ssh; } } } } } }`,
			braced:   `security { zones { functional-zone { management { description "oob-mgmt"; host-inbound-traffic { system-services { ssh; } } } } } }`,
			packed:   `security { zones { functional-zone { management { host-inbound-traffic { system-services { ssh; } } } } functional-zone management description "oob-mgmt"; } }`,
			check: func(t *testing.T, cfg *Config) {
				z := cfg.Security.Zones["management"]
				if z == nil || !z.Functional || z.Description != "oob-mgmt" {
					t.Fatalf("management zone = %+v", z)
				}
			},
		},
		{
			name:     "services/flow-monitoring/version9-and-ipfix-templates",
			baseline: `services { flow-monitoring { version9 { template t9 { flow-active-timeout 60; } } version-ipfix { template ti { flow-active-timeout 60; } } } }`,
			braced:   `services { flow-monitoring { version9 { template t9 { flow-active-timeout 60; template-refresh-rate { seconds 30; } } } version-ipfix { template ti { flow-active-timeout 60; template-refresh-rate { seconds 45; } ipv4-template { export-extension flow-dir; } ipv6-template { export-extension app-id; } } } } }`,
			packed:   `services { flow-monitoring { version9 template t9 flow-active-timeout 60; version9 template t9 template-refresh-rate seconds 30; version-ipfix template ti flow-active-timeout 60; version-ipfix template ti template-refresh-rate seconds 45; version-ipfix template ti ipv4-template export-extension flow-dir; version-ipfix template ti ipv6-template export-extension app-id; } }`,
			check: func(t *testing.T, cfg *Config) {
				fm := cfg.Services.FlowMonitoring
				if fm == nil || fm.Version9 == nil || fm.Version9.Templates["t9"] == nil || fm.Version9.Templates["t9"].TemplateRefreshRate != 30 {
					t.Fatalf("version9 = %+v", fm)
				}
				ti := fm.VersionIPFIX.Templates["ti"]
				if ti == nil || ti.TemplateRefreshRate != 45 || ti.FlowActiveTimeout != 60 || len(ti.ExportExtensions) != 2 {
					t.Fatalf("version-ipfix ti = %+v", ti)
				}
			},
		},
		{
			name:     "system/services/web-management/api-auth-and-https",
			baseline: `system { services { web-management { https { } } } }`,
			braced:   `system { services { web-management { https { system-generated-certificate; } api-auth { class operator; expires 2099-01-01; } } } }`,
			packed:   `system { services { web-management https system-generated-certificate; web-management api-auth class operator; web-management api-auth expires 2099-01-01; } }`,
			check: func(t *testing.T, cfg *Config) {
				wantExp, err := ParseAPIAuthExpiry("2099-01-01")
				if err != nil {
					t.Fatalf("ParseAPIAuthExpiry: %v", err)
				}
				wm := cfg.System.Services.WebManagement
				if wm == nil || !wm.HTTPS || !wm.SystemGeneratedCert || wm.APIAuth == nil || wm.APIAuth.DefaultClass != "operator" || !wm.APIAuth.DefaultExpiresAt.Equal(wantExp) {
					t.Fatalf("web-management = %+v, want expires=%v", wm, wantExp)
				}
			},
		},
	}

	compileStrict := func(t *testing.T, text string) *Config {
		t.Helper()
		tree := parseHierText(t, text)
		if err := SchemaValidate(tree); err != nil {
			t.Fatalf("SchemaValidate(%s): %v", text, err)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig(%s): %v", text, err)
		}
		return cfg
	}
	compileLenient := func(t *testing.T, text string) *Config {
		t.Helper()
		cfg, err := CompileConfigLenient(parseHierText(t, text))
		if err != nil {
			t.Fatalf("CompileConfigLenient(%s): %v", text, err)
		}
		return cfg
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			baseS := compileStrict(t, c.baseline)
			bracedS := compileStrict(t, c.braced)
			packedS := compileStrict(t, c.packed)
			if reflect.DeepEqual(baseS, bracedS) {
				t.Fatalf("vacuous strict test: braced equals baseline")
			}
			c.check(t, bracedS)
			if !reflect.DeepEqual(bracedS, packedS) {
				t.Fatalf("strict braced != packed\nbraced: %+v\npacked: %+v", bracedS, packedS)
			}

			baseL := compileLenient(t, c.baseline)
			bracedL := compileLenient(t, c.braced)
			packedL := compileLenient(t, c.packed)
			if reflect.DeepEqual(baseL, bracedL) {
				t.Fatalf("vacuous lenient test: braced equals baseline")
			}
			c.check(t, bracedL)
			if !reflect.DeepEqual(bracedL, packedL) {
				t.Fatalf("lenient braced != packed\nbraced: %+v\npacked: %+v", bracedL, packedL)
			}
		})
	}
}

// TestTwoLevelSliceC18771PreservesGates verifies that #18771 Slice C preserves
// every security, closed-world, secret-scrubbing, and parser gate:
//   - #14412 credential refusal & secret non-leakage (WireGuard private-key,
//     web-management api-auth)
//   - #14448/#18787 api-auth cross-sibling duplicate-scalar conflict refusal
//   - #15778 closed-world rejection of unknown trailing tokens without
//     compiling bailed packed tails on log, source pool, api-auth, bridge-domains
//   - #14626 rule-level persistent-nat strict multi-field & lenient fail-closed
//   - #12636 scheduler packed weekday refusal
//   - #6662 system login packed refusal
//   - destination pool port stays excluded (no cross-container bleed)
func TestTwoLevelSliceC18771PreservesGates(t *testing.T) {
	t.Run("wireguard_private_key_never_leaks_on_error_or_warning", func(t *testing.T) {
		const secretKey = "deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef"
		for _, src := range []string{
			`interfaces { wg0 { tunnel mode wireguard; tunnel wireguard private-key ` + secretKey + ` bogus-extra-token; } }`,
			`interfaces { wg0 { unit 0 { tunnel mode wireguard; tunnel wireguard private-key ` + secretKey + ` bogus-extra-token; } } }`,
		} {
			tree := parseHierText(t, src)
			schemaErr := SchemaValidate(tree)
			if schemaErr != nil && strings.Contains(schemaErr.Error(), secretKey) {
				t.Fatalf("SchemaValidate leaked wireguard private-key: %v", schemaErr)
			}
			cfg, compileErr := CompileConfig(tree)
			if compileErr != nil && strings.Contains(compileErr.Error(), secretKey) {
				t.Fatalf("CompileConfig leaked wireguard private-key: %v", compileErr)
			}
			if schemaErr == nil && compileErr == nil {
				t.Fatalf("expected strict rejection on malformed packed wireguard private-key (%s)", src)
			}
			if cfg != nil && strings.Contains(strings.Join(cfg.Warnings, "\n"), secretKey) {
				t.Fatalf("CompileConfig warnings leaked wireguard private-key: %v", cfg.Warnings)
			}
			lcfg, lerr := CompileConfigLenient(parseHierText(t, src))
			if lerr != nil && strings.Contains(lerr.Error(), secretKey) {
				t.Fatalf("CompileConfigLenient leaked wireguard private-key: %v", lerr)
			}
			if lerr == nil && (lcfg == nil || len(lcfg.Warnings) == 0) {
				t.Fatalf("expected lenient error or warning on malformed packed wireguard private-key (%s)", src)
			}
			if lcfg != nil && strings.Contains(strings.Join(lcfg.Warnings, "\n"), secretKey) {
				t.Fatalf("CompileConfigLenient warnings leaked wireguard private-key: %v", lcfg.Warnings)
			}
		}
	})

	t.Run("api_auth_credential_14412_and_secret_non_leakage", func(t *testing.T) {
		const secretVal = "SUPERSECRET-APIAUTH-18771-TOKEN"
		src := `system { services { web-management api-auth class operator Authentication-Key ` + secretVal + `; } }`
		if err := SchemaValidate(parseHierText(t, src)); err == nil {
			t.Fatal("SchemaValidate accepted dropped #14412 credential on packed api-auth")
		} else if strings.Contains(err.Error(), secretVal) {
			t.Fatalf("SchemaValidate leaked secret: %v", err)
		}
		lcfg, err := CompileConfigLenient(parseHierText(t, src))
		if err != nil {
			t.Fatalf("lenient compile failed: %v", err)
		}
		warns := strings.Join(lcfg.Warnings, "\n")
		if strings.Contains(warns, secretVal) {
			t.Fatalf("lenient warnings leaked secret: %s", warns)
		}
		if lcfg.System.Services != nil && lcfg.System.Services.WebManagement != nil &&
			lcfg.System.Services.WebManagement.APIAuth != nil &&
			lcfg.System.Services.WebManagement.APIAuth.DefaultClass == "operator" {
			t.Fatal("bailed packed api-auth tail was compiled instead of declined")
		}
	})

	t.Run("api_auth_cross_sibling_conflict_14448_18787", func(t *testing.T) {
		src := `system { services { web-management { api-auth { class super-user; } } web-management api-auth class read-only; } }`
		if _, err := CompileConfig(parseHierText(t, src)); err == nil {
			t.Fatal("strict compile accepted conflicting braced + two-level packed api-auth class (#14448)")
		}
		lcfg, err := CompileConfigLenient(parseHierText(t, src))
		if err != nil {
			t.Fatalf("lenient compile failed: %v", err)
		}
		if len(lcfg.Warnings) == 0 {
			t.Fatal("lenient compile emitted no warning on conflicting api-auth class")
		}
		if lcfg.System.Services.WebManagement.APIAuth.DefaultClass != "read-only" {
			t.Fatalf("lenient last-wins class = %q, want read-only", lcfg.System.Services.WebManagement.APIAuth.DefaultClass)
		}
	})

	t.Run("closed_world_15778_declines_and_never_compiles_bailed_tails", func(t *testing.T) {
		// security log: unknown trailing token rejected strictly, bailed tail not compiled.
		logSrc := `security log source-address 192.0.2.1 bogus-unknown;`
		if err := SchemaValidate(parseHierText(t, logSrc)); err == nil {
			t.Fatal("SchemaValidate accepted unknown trailing token on security log")
		}
		if lcfg, err := CompileConfigLenient(parseHierText(t, logSrc)); err != nil {
			t.Fatalf("lenient log: %v", err)
		} else if lcfg.Security.Log.SourceAddress != "" {
			t.Fatalf("bailed security log tail compiled source-address=%q", lcfg.Security.Log.SourceAddress)
		}

		// security nat source pool (unpeeled + peeled): unknown trailing token rejected, bailed tail not compiled.
		for _, poolSrc := range []string{
			`security { nat { source { pool p1 persistent-nat permit target-host bogus-unknown; } } }`,
			`security { nat { source { pool { p1 persistent-nat permit target-host bogus-unknown; } } } }`,
		} {
			if err := SchemaValidate(parseHierText(t, poolSrc)); err == nil {
				t.Fatalf("SchemaValidate accepted unknown trailing token on %s", poolSrc)
			}
			lcfg, err := CompileConfigLenient(parseHierText(t, poolSrc))
			if err != nil {
				t.Fatalf("lenient pool: %v", err)
			}
			if p := lcfg.Security.NAT.SourcePools["p1"]; p != nil && p.PersistentNAT != nil {
				t.Fatalf("bailed source pool tail compiled on %s: %+v", poolSrc, p)
			}
		}
		// Under `port`, an unknown token matches port's single-port wildcard and
		// is rejected strictly by CompileConfig's port-range validator, matching
		// braced `port { no-translation; bogus-unknown; }`.
		portBadSrc := `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port no-translation bogus-unknown; } } }`
		if _, err := CompileConfig(parseHierText(t, portBadSrc)); err == nil {
			t.Fatal("CompileConfig accepted unknown trailing token under source pool port")
		}

		// system services web-management api-auth: unknown trailing token rejected, bailed tail not compiled.
		wmSrc := `system { services { web-management api-auth class operator bogus-unknown; } }`
		if err := SchemaValidate(parseHierText(t, wmSrc)); err == nil {
			t.Fatal("SchemaValidate accepted unknown trailing token on api-auth")
		}
		if lcfg, err := CompileConfigLenient(parseHierText(t, wmSrc)); err != nil {
			t.Fatalf("lenient api-auth: %v", err)
		} else if lcfg.System.Services != nil && lcfg.System.Services.WebManagement != nil &&
			lcfg.System.Services.WebManagement.APIAuth != nil &&
			lcfg.System.Services.WebManagement.APIAuth.DefaultClass == "operator" {
			t.Fatal("bailed api-auth tail compiled DefaultClass=operator")
		}

		// bridge-domains: bailed packed tail must not compile members or mint
		// a phantom empty BridgeDomainConfig, and #16792 must reject overlong
		// names on packed `domain-type` lines.
		for _, bdBad := range []string{
			`bridge-domains bd0 interface ge-0/0/0.0 bogus-unknown;`,
			`bridge-domains { bd0 bogus; }`,
			`bridge-domains bd0 bogus;`,
		} {
			if lcfg, err := CompileConfigLenient(parseHierText(t, bdBad)); err != nil {
				t.Fatalf("lenient bridge-domains (%s): %v", bdBad, err)
			} else if len(lcfg.BridgeDomains) != 0 {
				t.Fatalf("bailed bridge-domains tail (%s) minted phantom BD: %+v", bdBad, lcfg.BridgeDomains)
			}
		}
		if _, err := CompileConfig(parseHierText(t, `bridge-domains verylongbridgename domain-type bridge;`)); err == nil || !strings.Contains(err.Error(), "#16792") {
			t.Fatalf("expected #16792 rejection on packed overlong bridge-domain name, got %v", err)
		}
	})

	t.Run("api_auth_packed_tail_hashing_redaction_and_duplicate_scalar", func(t *testing.T) {
		const (
			pw     = "SuperSecretPassword12345"
			secKey = "SuperSecretAPIKey1234567890"
			live   = "MY-LIVE-SECRET-123456"
		)
		// 1. Packed multi-statement credentials MUST be bcrypt-hashed by
		// HashAPIAuthSecretsWithInvalidPaths and malformed tags detected by
		// HasMalformedAPIAuthSecretTag.
		for _, tc := range []struct {
			name   string
			src    string
			secret string
			badSrc string
		}{
			{
				name:   "class_then_user_password",
				src:    `system { services { web-management { api-auth class operator user alice password ` + pw + `; } } }`,
				secret: pw,
				badSrc: `system { services { web-management { api-auth class operator user alice password "$xpf-bcrypt$malformed"; } } }`,
			},
			{
				name:   "class_then_key_secret",
				src:    `system { services { web-management { api-auth class operator key k1 secret ` + secKey + `; } } }`,
				secret: secKey,
				badSrc: `system { services { web-management { api-auth class operator key k1 secret "$xpf-bcrypt$malformed"; } } }`,
			},
			{
				name:   "class_then_api_key",
				src:    `system { services { web-management { api-auth class operator api-key ` + secKey + `; } } }`,
				secret: secKey,
				badSrc: `system { services { web-management { api-auth class operator api-key "$xpf-bcrypt$malformed"; } } }`,
			},
			{
				name:   "user_class_then_password",
				src:    `system { services { web-management { api-auth user alice class operator password ` + pw + `; } } }`,
				secret: pw,
				badSrc: `system { services { web-management { api-auth user alice class operator password "$xpf-bcrypt$malformed"; } } }`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree := parseHierText(t, tc.src)
				if err := SchemaValidate(tree); err != nil {
					t.Fatalf("SchemaValidate(%s): %v", tc.name, err)
				}
				changed, invalidPaths, err := HashAPIAuthSecretsWithInvalidPaths(tree)
				if err != nil {
					t.Fatalf("HashAPIAuthSecretsWithInvalidPaths: %v", err)
				}
				if !changed || len(invalidPaths) != 0 {
					t.Fatalf("changed=%v invalidPaths=%v, want true/empty", changed, invalidPaths)
				}
				rendered := tree.Format()
				if strings.Contains(rendered, tc.secret) {
					t.Fatalf("cleartext secret survived HashAPIAuthSecretsWithInvalidPaths:\n%s", rendered)
				}
				if !strings.Contains(rendered, apiAuthBcryptPrefix) {
					t.Fatalf("expected bcrypt verifier in hashed tree:\n%s", rendered)
				}
				if !ConfigTreesEquivalentForSync(tree, parseHierText(t, tc.src)) {
					t.Fatalf("ConfigTreesEquivalentForSync rejected matching cleartext vs hashed packed api-auth")
				}
				if !HasMalformedAPIAuthSecretTag(parseHierText(t, tc.badSrc)) {
					t.Fatalf("HasMalformedAPIAuthSecretTag missed malformed tag in %s", tc.badSrc)
				}
			})
		}

		// 2. Non-adjacent `api-auth class read-only key k1 secret ...` must
		// redact in RedactedClone, FormatCompareRedacted, SchemaValidate, and
		// lenient #10707 warnings (including trailing <4-byte token `ab`).
		goodRedSrc := `system { services { web-management { api-auth class read-only key k1 secret ` + live + `; } } }`
		goodRedTree := parseHierText(t, goodRedSrc)
		if out := goodRedTree.RedactedClone().Format(); strings.Contains(out, live) {
			t.Fatalf("RedactedClone leaked packed api-auth key secret:\n%s", out)
		}
		if diff := FormatCompareRedacted(parseHierText(t, `system { }`), goodRedTree); strings.Contains(diff, live) {
			t.Fatalf("FormatCompareRedacted leaked packed api-auth key secret:\n%s", diff)
		}
		declinedRedSrc := `system { services { web-management { api-auth class read-only key k1 secret ` + live + ` ab; } } }`
		if err := SchemaValidate(parseHierText(t, declinedRedSrc)); err == nil {
			t.Fatal("SchemaValidate accepted trailing unknown token `ab` on packed api-auth key secret")
		} else if strings.Contains(err.Error(), live) || strings.Contains(err.Error(), `"ab"`) {
			t.Fatalf("SchemaValidate leaked secret or short trailing token: %v", err)
		}
		if lcfg, err := CompileConfigLenient(parseHierText(t, declinedRedSrc)); err != nil {
			t.Fatalf("lenient declined api-auth: %v", err)
		} else {
			w := strings.Join(lcfg.Warnings, "\n")
			if strings.Contains(w, live) || strings.Contains(w, `"ab"`) {
				t.Fatalf("lenient warnings leaked secret or short trailing token: %s", w)
			}
		}

		// 3. Monolithic `api-auth api-key <ALL>` fold parity (#10825/#18771):
		// when `api-key` heads the `api-auth` tail, `("api-auth", "api-key")`
		// folds every trailing token onto one `api-key` child, so hashing and
		// `HasMalformedAPIAuthSecretTag` must cover every trailing token across
		// bracket boundaries, quoted keywords, apply keywords, two-level
		// `web-management api-auth`, and `groups`.
		const (
			keyOne = "key-one-1234567890"
			keyTwo = "key-two-1234567890"
		)
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "bracket_then_trailing_key",
				src:  `system { services { web-management { api-auth api-key [ ` + keyOne + ` ] ` + keyTwo + `; } } }`,
			},
			{
				name: "two_level_web_mgmt_bracket_then_key",
				src:  `system { services { web-management api-auth api-key [ ` + keyOne + ` ] ` + keyTwo + `; } }`,
			},
			{
				name: "apply_groups_except_then_key",
				src:  `system { services { web-management { api-auth api-key ` + keyOne + ` apply-groups-except ` + keyTwo + `; } } }`,
			},
			{
				name: "quoted_keyword_then_key",
				src:  `system { services { web-management { api-auth api-key ` + keyOne + ` "metrics-require-auth" ` + keyTwo + `; } } }`,
			},
			{
				name: "groups_bracket_then_key",
				src:  `groups { g1 { system { services { web-management { api-auth api-key [ ` + keyOne + ` ] ` + keyTwo + `; } } } } } apply-groups g1;`,
			},
		} {
			t.Run("monolithic_api_key_"+tc.name, func(t *testing.T) {
				tree := parseHierText(t, tc.src)
				if err := SchemaValidate(tree); err != nil {
					t.Fatalf("SchemaValidate(%s): %v", tc.name, err)
				}
				changed, invalidPaths, err := HashAPIAuthSecretsWithInvalidPaths(tree)
				if err != nil {
					t.Fatalf("HashAPIAuthSecretsWithInvalidPaths(%s): %v", tc.name, err)
				}
				if !changed || len(invalidPaths) != 0 {
					t.Fatalf("(%s) changed=%v invalidPaths=%v, want true/empty", tc.name, changed, invalidPaths)
				}
				rendered := tree.Format()
				if strings.Contains(rendered, keyOne) || strings.Contains(rendered, keyTwo) {
					t.Fatalf("(%s) cleartext API key survived hashing:\n%s", tc.name, rendered)
				}
				if !ConfigTreesEquivalentForSync(tree, parseHierText(t, tc.src)) {
					t.Fatalf("(%s) ConfigTreesEquivalentForSync failed on hashed monolithic api-key tail", tc.name)
				}
			})
		}
		for _, badTagSrc := range []string{
			`system { services { web-management { api-auth api-key [ ` + keyOne + ` ] "$xpf-bcrypt$malformed"; } } }`,
			`system { services { web-management { api-auth api-key ` + keyOne + ` apply-groups-except "$xpf-bcrypt$malformed"; } } }`,
		} {
			if !HasMalformedAPIAuthSecretTag(parseHierText(t, badTagSrc)) {
				t.Fatalf("HasMalformedAPIAuthSecretTag returned false on %s", badTagSrc)
			}
			if _, _, err := HashAPIAuthSecretsWithInvalidPaths(parseHierText(t, badTagSrc)); err == nil {
				t.Fatalf("HashAPIAuthSecretsWithInvalidPaths accepted malformed tag on %s", badTagSrc)
			}
		}

		// 3b. Non-`api-key`-headed packed `api-auth` lines follow
		// `packedBodyChildrenWithDecline` 1-to-1: bracketed `api-key [ ... ]`
		// followed by valid sibling `expires` hashes only the keys and keeps
		// `expires` intact, while unbracketed `api-key` followed by an unknown
		// trailing token (`bogus-typo` or `metric-require-auth`) declines
		// without corrupting the unknown token into `$xpf-invalid$`/`$xpf-bcrypt$`.
		bracketedSiblingSrc := `system { services { web-management { api-auth class read-only api-key [ ` + keyOne + ` ` + keyTwo + ` ] expires 2099-01-01; } } }`
		{
			tree := parseHierText(t, bracketedSiblingSrc)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate(bracketedSibling): %v", err)
			}
			changed, invalidPaths, err := HashAPIAuthSecretsWithInvalidPaths(tree)
			if err != nil || !changed || len(invalidPaths) != 0 {
				t.Fatalf("bracketedSibling hash: changed=%v invalidPaths=%v err=%v", changed, invalidPaths, err)
			}
			rendered := tree.Format()
			if strings.Contains(rendered, keyOne) || strings.Contains(rendered, keyTwo) || strings.Contains(rendered, apiAuthInvalidBcryptPrefix) {
				t.Fatalf("bracketedSibling leaked or corrupted:\n%s", rendered)
			}
			if !strings.Contains(rendered, "expires 2099-01-01") {
				t.Fatalf("bracketedSibling corrupted trailing expires:\n%s", rendered)
			}
		}
		for _, tc := range []struct {
			name  string
			token string
		}{
			{name: "short_unknown_bogus_typo", token: "bogus-typo"},
			{name: "long_unknown_metric_require_auth", token: "metric-require-auth"},
		} {
			src := `system { services { web-management { api-auth class read-only api-key ` + keyOne + ` ` + tc.token + `; } } }`
			tree := parseHierText(t, src)
			if err := SchemaValidate(tree); err == nil {
				t.Fatalf("(%s) SchemaValidate accepted declined trailing unknown token", tc.name)
			}
			changed, invalidPaths, err := HashAPIAuthSecretsWithInvalidPaths(tree)
			if err != nil || !changed || len(invalidPaths) != 0 {
				t.Fatalf("(%s) hash: changed=%v invalidPaths=%v err=%v", tc.name, changed, invalidPaths, err)
			}
			rendered := tree.Format()
			if strings.Contains(rendered, keyOne) {
				t.Fatalf("(%s) cleartext key survived hashing:\n%s", tc.name, rendered)
			}
			if strings.Contains(rendered, apiAuthInvalidBcryptPrefix) {
				t.Fatalf("(%s) unknown token corrupted into $xpf-invalid$:\n%s", tc.name, rendered)
			}
			if !strings.Contains(rendered, tc.token) {
				t.Fatalf("(%s) unknown token %q was corrupted by hashing:\n%s", tc.name, tc.token, rendered)
			}
		}

		// 3c. Braced-body `api-auth api-key ... { ... }` (`declineLeafBody14343`),
		// ancestor-packed `services web-management api-auth api-key ... class ...`,
		// and standalone `api-key` child nodes under packed `api-auth <stmt> { ... }`.
		const (
			alphaKey = "machine-generated-key-alpha-1"
			betaKey  = "machine-generated-key-beta-2"
			horsePw  = "correct-horse-battery"
		)
		for _, tc := range []struct {
			name        string
			src         string
			secrets     []string
			wantInTree  []string
			wantCompile bool
		}{
			{
				name:        "1A_braced_body_class_expires",
				src:         `system { services { web-management { https { system-generated-certificate; } api-auth api-key "` + alphaKey + `" { class read-only; expires 2099-01-01; } } } }`,
				secrets:     []string{alphaKey},
				wantInTree:  []string{"class read-only", "expires 2099-01-01"},
				wantCompile: true,
			},
			{
				name:        "1B_packed_class_with_braced_expires",
				src:         `system { services { web-management { api-auth api-key "` + alphaKey + `" class read-only { expires 2099-01-01; } } } }`,
				secrets:     []string{alphaKey},
				wantInTree:  []string{"class read-only", "expires 2099-01-01"},
				wantCompile: true,
			},
			{
				name:        "1B_packed_user_with_braced_password",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key "` + alphaKey + `" user admin { password "` + horsePw + `"; } } } }`,
				secrets:     []string{alphaKey, horsePw},
				wantInTree:  []string{"user admin"},
				wantCompile: true,
			},
			{
				name:        "1B_two_level_web_mgmt_packed_class_with_braced_expires",
				src:         `system { services { web-management api-auth api-key "` + alphaKey + `" class read-only { expires 2099-01-01; } } }`,
				secrets:     []string{alphaKey},
				wantInTree:  []string{"class read-only", "expires 2099-01-01"},
				wantCompile: true,
			},
			{
				name:        "1C_services_packed_api_key_then_class",
				src:         `system { services web-management api-auth api-key "` + alphaKey + `" class read-only; }`,
				secrets:     []string{alphaKey},
				wantInTree:  []string{"class read-only"},
				wantCompile: false,
			},
			{
				name:        "2_packed_class_braced_child_api_key_unbracketed",
				src:         `system { services { web-management { api-auth class read-only { expires 2099-01-01; api-key "` + alphaKey + `" "` + betaKey + `"; } } } }`,
				secrets:     []string{alphaKey, betaKey},
				wantInTree:  []string{"class read-only", "expires 2099-01-01"},
				wantCompile: true,
			},
			{
				name:        "2_packed_class_braced_child_api_key_bracket_then_key",
				src:         `system { services { web-management { api-auth class read-only { expires 2099-01-01; api-key [ "` + alphaKey + `" ] "` + betaKey + `"; } } } }`,
				secrets:     []string{alphaKey, betaKey},
				wantInTree:  []string{"class read-only", "expires 2099-01-01"},
				wantCompile: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree := parseHierText(t, tc.src)
				changed, invalidPaths, err := HashAPIAuthSecretsWithInvalidPaths(tree)
				if err != nil {
					t.Fatalf("HashAPIAuthSecretsWithInvalidPaths(%s): %v", tc.name, err)
				}
				if !changed || len(invalidPaths) != 0 {
					t.Fatalf("(%s) changed=%v invalidPaths=%v, want true/empty", tc.name, changed, invalidPaths)
				}
				rendered := tree.Format()
				for _, sec := range tc.secrets {
					if strings.Contains(rendered, sec) {
						t.Fatalf("(%s) cleartext secret %q survived hashing:\n%s", tc.name, sec, rendered)
					}
				}
				if strings.Contains(rendered, apiAuthInvalidBcryptPrefix) {
					t.Fatalf("(%s) unexpected $xpf-invalid$ corruption:\n%s", tc.name, rendered)
				}
				for _, want := range tc.wantInTree {
					if !strings.Contains(rendered, want) {
						t.Fatalf("(%s) expected %q intact after hashing:\n%s", tc.name, want, rendered)
					}
				}
				if !ConfigTreesEquivalentForSync(tree, parseHierText(t, tc.src)) {
					t.Fatalf("(%s) ConfigTreesEquivalentForSync failed", tc.name)
				}
				if tc.wantCompile {
					if err := SchemaValidate(tree); err != nil {
						t.Fatalf("SchemaValidate(%s): %v", tc.name, err)
					}
					if _, err := CompileConfig(tree); err != nil {
						t.Fatalf("CompileConfig(%s): %v", tc.name, err)
					}
				}
			})
		}
		for _, badTagSrc := range []string{
			`system { services { web-management { api-auth class read-only { api-key "` + alphaKey + `" "$xpf-bcrypt$malformed"; } } } }`,
			`system { services { web-management { api-auth class read-only { api-key [ "` + alphaKey + `" ] "$xpf-bcrypt$malformed"; } } } }`,
		} {
			if !HasMalformedAPIAuthSecretTag(parseHierText(t, badTagSrc)) {
				t.Fatalf("HasMalformedAPIAuthSecretTag returned false on %s", badTagSrc)
			}
		}

		// 3d. R5 F1/F2/F3 edge cases:
		// - F1: stranding-declined `api-auth api-key ...` beside a following
		//   `api-auth` child (`expires 2099-01-01;`) expands via `packedBody`
		//   rather than monolithic fold, so `class operator` / `user admin
		//   password ...` are never corrupted into `$xpf-invalid$`.
		// - F2: root-packed `system services web-management api-auth api-key ...`
		//   stops at closing `]` and at `web-management`/`services`/`system`
		//   sibling keywords (`http`, `ssh root-login allow`).
		// - F3: braced `user`/`key` container boundaries prevent misplaced
		//   `api-key` or `key ... secret` inside `user { ... }` from popping
		//   back to `api-auth`.
		const (
			rootAlpha = "machine-generated-key-alpha"
			rootBravo = "machine-generated-key-bravo"
			twelvePw  = "twelvechars1"
		)
		for _, tc := range []struct {
			name        string
			src         string
			secrets     []string
			wantInTree  []string
			wantCompile bool
		}{
			{
				name:        "F1_stranding_declined_class_operator",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + rootAlpha + ` class operator; expires 2099-01-01; } } }`,
				secrets:     []string{rootAlpha},
				wantInTree:  []string{"class operator"},
				wantCompile: true,
			},
			{
				name:        "F1_stranding_declined_user_password",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + rootAlpha + ` user admin password "` + twelvePw + `"; expires 2099-01-01; } } }`,
				secrets:     []string{rootAlpha, twelvePw},
				wantInTree:  []string{"user admin password"},
				wantCompile: true,
			},
			{
				name:        "F2_root_packed_stops_at_https",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key ` + rootAlpha + ` https system-generated-certificate;`,
				secrets:     []string{rootAlpha},
				wantInTree:  []string{"https system-generated-certificate"},
				wantCompile: true,
			},
			{
				name:        "F2_root_packed_stops_at_http",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key ` + rootAlpha + ` http;`,
				secrets:     []string{rootAlpha},
				wantInTree:  []string{"http"},
				wantCompile: false,
			},
			{
				name:        "F2_root_packed_stops_at_ssh",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key ` + rootAlpha + ` ssh root-login allow;`,
				secrets:     []string{rootAlpha},
				wantInTree:  []string{"ssh root-login allow"},
				wantCompile: true,
			},
			{
				name:        "F2_root_packed_bracketed_stops_before_https",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key [ ` + rootAlpha + ` ` + rootBravo + ` ] https system-generated-certificate;`,
				secrets:     []string{rootAlpha, rootBravo},
				wantInTree:  []string{"https system-generated-certificate"},
				wantCompile: true,
			},
			{
				name:        "F2_root_packed_bracketed_stops_before_http",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key [ ` + rootAlpha + ` ` + rootBravo + ` ] http;`,
				secrets:     []string{rootAlpha, rootBravo},
				wantInTree:  []string{"http"},
				wantCompile: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree := parseHierText(t, tc.src)
				changed, invalidPaths, err := HashAPIAuthSecretsWithInvalidPaths(tree)
				if err != nil {
					t.Fatalf("HashAPIAuthSecretsWithInvalidPaths(%s): %v", tc.name, err)
				}
				if !changed || len(invalidPaths) != 0 {
					t.Fatalf("(%s) changed=%v invalidPaths=%v, want true/empty", tc.name, changed, invalidPaths)
				}
				rendered := tree.Format()
				for _, sec := range tc.secrets {
					if strings.Contains(rendered, sec) {
						t.Fatalf("(%s) cleartext secret %q survived hashing:\n%s", tc.name, sec, rendered)
					}
				}
				if strings.Contains(rendered, apiAuthInvalidBcryptPrefix) {
					t.Fatalf("(%s) unexpected $xpf-invalid$ corruption:\n%s", tc.name, rendered)
				}
				for _, want := range tc.wantInTree {
					if !strings.Contains(rendered, want) {
						t.Fatalf("(%s) expected %q intact after hashing:\n%s", tc.name, want, rendered)
					}
				}
				if !ConfigTreesEquivalentForSync(tree, parseHierText(t, tc.src)) {
					t.Fatalf("(%s) ConfigTreesEquivalentForSync failed", tc.name)
				}
				if tc.wantCompile {
					if _, err := CompileConfig(tree); err != nil {
						t.Fatalf("CompileConfig(%s): %v", tc.name, err)
					}
				}
			})
		}
		for _, tc := range []struct {
			src                string
			wantSchemaRejected bool
		}{
			{`system { services { web-management { api-auth { user admin { api-key "short"; } } } } }`, true},
			{`system { services { web-management { api-auth user admin { key k1 { secret "short"; } } } } }`, true},
			{`system { services { web-management { api-auth { user { admin api-key "short"; } } } } }`, false},
			{`system { services { web-management { api-auth { user admin class read-only { api-key "short"; } } } } }`, true},
			{`system { services { web-management { api-auth { class read-only { api-key "short"; } } } } }`, true},
			{`system { services { web-management { api-auth { user admin { class read-only { password "short"; } } } } } }`, true},
			{`system { services { web-management { api-auth user admin class read-only { password "short"; } } } }`, true},
		} {
			tree := parseHierText(t, tc.src)
			changed, invalidPaths, err := HashAPIAuthSecretsWithInvalidPaths(tree)
			if err != nil || changed || len(invalidPaths) != 0 {
				t.Fatalf("F3/R6 misplaced child under braced boundary must stay untouched (%s): changed=%v invalidPaths=%v err=%v", tc.src, changed, invalidPaths, err)
			}
			if strings.Contains(tree.Format(), apiAuthInvalidBcryptPrefix) {
				t.Fatalf("F3/R6 misplaced child mutated into $xpf-invalid$ (%s):\n%s", tc.src, tree.Format())
			}
			if tc.wantSchemaRejected {
				if err := SchemaValidate(tree); err == nil {
					t.Fatalf("F3/R6 SchemaValidate must reject misplaced child: %s", tc.src)
				}
			}
			if cfg, err := CompileConfig(tree); err == nil && cfg.System.Services != nil && cfg.System.Services.WebManagement != nil && cfg.System.Services.WebManagement.APIAuth != nil {
				auth := cfg.System.Services.WebManagement.APIAuth
				if len(auth.APIKeys) != 0 || len(auth.Users) != 0 || len(auth.Keys) != 0 {
					t.Fatalf("F3/R6 misplaced child must never compile into credentials (%s): %+v", tc.src, auth)
				}
			}
		}

		// 3e. R6 edge cases:
		// - 1A/1B: `apiAuthStrandingDeclined18771` skips `Inactive` siblings
		//   (matching WithoutInactive before normalizeCompactStanzas).
		// - 2A/2B: walking from `systemSchema9792()` covers root-packed and
		//   `services`-packed multi-sibling `https ... api-auth ...` lines.
		// - Depth guard: a group named `web-management` never triggers
		//   `isMonolithicFold`.
		for _, tc := range []struct {
			name        string
			src         string
			secrets     []string
			wantInTree  []string
			wantCompile bool
			wantHTTPS   bool
			wantUser    string
		}{
			{
				name:        "R6_1A_inactive_sibling_does_not_decline_monolithic_api_key",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + rootAlpha + ` ` + rootBravo + `; inactive: expires 2099-01-01; } } }`,
				secrets:     []string{rootAlpha, rootBravo},
				wantInTree:  []string{"inactive: expires 2099-01-01"},
				wantCompile: true,
			},
			{
				name:        "R6_1B_inactive_sibling_before_active_stranding_sibling",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + rootAlpha + ` class operator; inactive: http; expires 2099-01-01; } } }`,
				secrets:     []string{rootAlpha},
				wantInTree:  []string{"class operator", "inactive: http"},
				wantCompile: true,
			},
			{
				name:        "R6_2A_root_packed_api_auth_then_https_then_api_auth_user",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key ` + rootAlpha + ` https system-generated-certificate api-auth user admin password "` + horsePw + `";`,
				secrets:     []string{rootAlpha, horsePw},
				wantInTree:  []string{"https system-generated-certificate", "user admin password"},
				wantCompile: true,
				wantHTTPS:   true,
				wantUser:    "admin",
			},
			{
				name:        "R6_2B_root_packed_https_then_api_auth_user",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management https system-generated-certificate api-auth user admin password "` + horsePw + `";`,
				secrets:     []string{horsePw},
				wantInTree:  []string{"https system-generated-certificate", "user admin password"},
				wantCompile: true,
				wantHTTPS:   true,
				wantUser:    "admin",
			},
			{
				name:        "R6_2B_services_packed_https_then_api_auth_user",
				src:         `system { services { web-management { api-auth { expires 2099-01-01; } } } services web-management https system-generated-certificate api-auth user admin password "` + horsePw + `"; }`,
				secrets:     []string{horsePw},
				wantInTree:  []string{"https system-generated-certificate", "user admin password"},
				wantCompile: true,
				wantHTTPS:   true,
				wantUser:    "admin",
			},
			{
				name:        "R6_group_named_web_management_stranding_declined",
				src:         `groups { web-management { system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + rootAlpha + ` class operator; expires 2099-01-01; } } } } } apply-groups web-management;`,
				secrets:     []string{rootAlpha},
				wantInTree:  []string{"class operator"},
				wantCompile: true,
			},
			{
				name:        "R6_group_named_web_management_packed_node_depth_guard",
				src:         `groups { web-management system services web-management api-auth api-key ` + rootAlpha + ` class operator; }`,
				secrets:     []string{rootAlpha},
				wantInTree:  []string{"class operator"},
				wantCompile: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree := parseHierText(t, tc.src)
				changed, invalidPaths, err := HashAPIAuthSecretsWithInvalidPaths(tree)
				if err != nil {
					t.Fatalf("HashAPIAuthSecretsWithInvalidPaths(%s): %v", tc.name, err)
				}
				if !changed || len(invalidPaths) != 0 {
					t.Fatalf("(%s) changed=%v invalidPaths=%v, want true/empty", tc.name, changed, invalidPaths)
				}
				rendered := tree.Format()
				for _, sec := range tc.secrets {
					if strings.Contains(rendered, sec) {
						t.Fatalf("(%s) cleartext secret %q survived hashing:\n%s", tc.name, sec, rendered)
					}
				}
				if strings.Contains(rendered, apiAuthInvalidBcryptPrefix) {
					t.Fatalf("(%s) unexpected $xpf-invalid$ corruption:\n%s", tc.name, rendered)
				}
				for _, want := range tc.wantInTree {
					if !strings.Contains(rendered, want) {
						t.Fatalf("(%s) expected %q intact after hashing:\n%s", tc.name, want, rendered)
					}
				}
				if !ConfigTreesEquivalentForSync(tree, parseHierText(t, tc.src)) {
					t.Fatalf("(%s) ConfigTreesEquivalentForSync failed", tc.name)
				}
				if tc.wantCompile {
					cfg, err := CompileConfig(tree)
					if err != nil {
						t.Fatalf("CompileConfig(%s): %v", tc.name, err)
					}
					if tc.wantHTTPS && (cfg.System.Services == nil || cfg.System.Services.WebManagement == nil || !cfg.System.Services.WebManagement.SystemGeneratedCert) {
						t.Fatalf("(%s) expected SystemGeneratedCert=true", tc.name)
					}
					if tc.wantUser != "" {
						found := false
						if cfg.System.Services != nil && cfg.System.Services.WebManagement != nil && cfg.System.Services.WebManagement.APIAuth != nil {
							for _, u := range cfg.System.Services.WebManagement.APIAuth.Users {
								if u.Username == tc.wantUser {
									found = true
									break
								}
							}
						}
						if !found {
							t.Fatalf("(%s) expected compiled APIAuth user %q", tc.name, tc.wantUser)
						}
					}
				}
			})
		}
		for _, badTagSrc := range []string{
			`system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + rootAlpha + ` "$xpf-bcrypt$malformed"; inactive: expires 2099-01-01; } } }`,
			`system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key ` + rootAlpha + ` https system-generated-certificate api-auth user admin password "$xpf-bcrypt$malformed";`,
			`system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management https system-generated-certificate api-auth user admin password "$xpf-bcrypt$malformed";`,
			`system { services { web-management { api-auth { expires 2099-01-01; } } } services web-management https system-generated-certificate api-auth user admin password "$xpf-bcrypt$malformed"; }`,
		} {
			if !HasMalformedAPIAuthSecretTag(parseHierText(t, badTagSrc)) {
				t.Fatalf("R6 HasMalformedAPIAuthSecretTag returned false on %s", badTagSrc)
			}
		}

		// 4. Packed `services web-management { api-auth class ...; }` sibling
		// cannot bypass #14448 duplicate-scalar conflict rejection.
		dupSrc := `system { services { web-management { api-auth { class read-only; } } } services web-management { api-auth class super-user; } }`
		if _, err := CompileConfig(parseHierText(t, dupSrc)); err == nil || !strings.Contains(err.Error(), "#14448") {
			t.Fatalf("expected #14448 strict rejection on packed services web-management api-auth conflict, got %v", err)
		}
		if lcfg, err := CompileConfigLenient(parseHierText(t, dupSrc)); err != nil {
			t.Fatalf("lenient #14448: %v", err)
		} else if !strings.Contains(strings.Join(lcfg.Warnings, "\n"), "#14448") {
			t.Fatalf("expected #14448 lenient warning, got %v", lcfg.Warnings)
		}
	})

	t.Run("security_log_packed_tail_preserves_3350_and_3349", func(t *testing.T) {
		tlsSrc := `security { log source-address 192.0.2.1 stream s1 host 192.0.2.10 transport protocol tls tls-profile my-pinned-ca; }`
		if _, err := CompileConfig(parseHierText(t, tlsSrc)); err == nil || !strings.Contains(err.Error(), "tls-profile") {
			t.Fatalf("expected #3350 strict rejection on packed security log tls-profile, got %v", err)
		}
		portSrc := `security { log source-address 192.0.2.1 stream s1 host 192.0.2.10 port 99999; }`
		if _, err := CompileConfig(parseHierText(t, portSrc)); err == nil || !strings.Contains(err.Error(), "invalid syslog port") {
			t.Fatalf("expected #3349 strict rejection on packed security log invalid stream port, got %v", err)
		}
	})

	t.Run("source_pool_packed_tail_port_ranges_non_address_and_scrubbing", func(t *testing.T) {
		// Parity checks for `port range`, `port <N>`, and non-`address` packed tails.
		for _, tc := range []struct {
			name   string
			braced string
			packed string
		}{
			{
				name:   "port_range_to",
				braced: `security { nat { source { pool p1 { address 198.51.100.10/32; port { range 5000 to 6000; } } } } }`,
				packed: `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port range 5000 to 6000; } } }`,
			},
			{
				name:   "port_range_low_high",
				braced: `security { nat { source { pool p1 { address 198.51.100.10/32; port { range low 5000 high 6000; } } } } }`,
				packed: `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port range low 5000 high 6000; } } }`,
			},
			{
				name:   "port_single",
				braced: `security { nat { source { pool p1 { address 198.51.100.10/32; port { 8080; } } } } }`,
				packed: `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port 8080; } } }`,
			},
			{
				name:   "routing_instance_packed_with_body",
				braced: `routing-instances { vr1 { instance-type virtual-router; } } security { nat { source { pool p1 { routing-instance vr1; address 198.51.100.10/32; } } } }`,
				packed: `routing-instances { vr1 { instance-type virtual-router; } } security { nat { source { pool p1 routing-instance vr1 { address 198.51.100.10/32; } } } }`,
			},
			{
				name:   "port_overloading_factor_packed_with_body",
				braced: `security { nat { source { pool p1 { port-overloading-factor 4; address 198.51.100.10/32; } } } }`,
				packed: `security { nat { source { pool p1 port-overloading-factor 4 { address 198.51.100.10/32; } } } }`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bTree := parseHierText(t, tc.braced)
				pTree := parseHierText(t, tc.packed)
				if err := SchemaValidate(pTree); err != nil {
					t.Fatalf("SchemaValidate(%s): %v", tc.name, err)
				}
				bCfg, err := CompileConfig(bTree)
				if err != nil {
					t.Fatalf("braced CompileConfig(%s): %v", tc.name, err)
				}
				pCfg, err := CompileConfig(pTree)
				if err != nil {
					t.Fatalf("packed CompileConfig(%s): %v", tc.name, err)
				}
				if !reflect.DeepEqual(bCfg, pCfg) {
					t.Fatalf("%s: braced != packed\nbraced: %+v\npacked: %+v", tc.name, bCfg.Security.NAT.SourcePools["p1"], pCfg.Security.NAT.SourcePools["p1"])
				}
			})
		}

		// Negative fail-closed cases (no error-clearing by later tokens).
		for _, tc := range []struct {
			name      string
			src       string
			noLeakSub string
		}{
			{
				name: "reversed_range",
				src:  `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port range 6000 to 5000; } } }`,
			},
			{
				name: "bogus_then_valid_port",
				src:  `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port bogus-unknown 8080; } } }`,
			},
			{
				name: "bogus_then_no_translation",
				src:  `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port bogus-unknown no-translation; } } }`,
			},
			{
				name: "missing_range_keyword",
				src:  `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port 5000 to 6000; } } }`,
			},
			{
				name:      "url_userinfo_scrubbed",
				src:       `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port "https://user:secretpass@example.com"; } } }`,
				noLeakSub: "secretpass",
			},
			{
				name:      "private_key_secret_scrubbed",
				src:       `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port private-key MYSECRET; } } }`,
				noLeakSub: "MYSECRET",
			},
			{
				name:      "range_private_key_secret_scrubbed",
				src:       `security { nat { source { pool p1 { address 198.51.100.10/32; } pool p1 port range private-key MYSECRET; } } }`,
				noLeakSub: "MYSECRET",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sErr := SchemaValidate(parseHierText(t, tc.src))
				_, cErr := CompileConfig(parseHierText(t, tc.src))
				if sErr == nil && cErr == nil {
					t.Fatalf("%s: expected strict rejection", tc.name)
				}
				if tc.noLeakSub != "" {
					if sErr != nil && strings.Contains(sErr.Error(), tc.noLeakSub) {
						t.Fatalf("%s: SchemaValidate leaked %q: %v", tc.name, tc.noLeakSub, sErr)
					}
					if cErr != nil && strings.Contains(cErr.Error(), tc.noLeakSub) {
						t.Fatalf("%s: CompileConfig leaked %q: %v", tc.name, tc.noLeakSub, cErr)
					}
				}
				lcfg, err := CompileConfigLenient(parseHierText(t, tc.src))
				if err != nil {
					t.Fatalf("%s: lenient compile: %v", tc.name, err)
				}
				p := lcfg.Security.NAT.SourcePools["p1"]
				if p == nil || p.PortRangeInvalidSpec == "" || p.PortNoTranslation {
					t.Fatalf("%s: lenient pool must fail closed (PortRangeInvalidSpec=%q PortNoTranslation=%v)", tc.name, p.PortRangeInvalidSpec, p.PortNoTranslation)
				}
				if tc.noLeakSub != "" && (strings.Contains(p.PortRangeInvalidSpec, tc.noLeakSub) || strings.Contains(strings.Join(lcfg.Warnings, "\n"), tc.noLeakSub)) {
					t.Fatalf("%s: lenient state leaked %q (spec=%q warnings=%v)", tc.name, tc.noLeakSub, p.PortRangeInvalidSpec, lcfg.Warnings)
				}
			})
		}
	})

	t.Run("rule_level_persistent_nat_14626_stays_intact", func(t *testing.T) {
		goodSrc := `security {
			zones { security-zone trust; security-zone untrust; }
			nat { source {
				pool p1 { address 198.51.100.10/32; }
				rule-set rs1 {
					from zone trust; to zone untrust;
					rule r1 {
						match { source-address 10.0.0.0/24; }
						then { source-nat { pool p1 persistent-nat permit target-host inactivity-timeout 600; } }
					}
				}
			} }
		}`
		cfg, err := CompileConfig(parseHierText(t, goodSrc))
		if err != nil {
			t.Fatalf("strict rule-level persistent-nat failed: %v", err)
		}
		pnat, ok := cfg.Security.NAT.Source[0].Rules[0].EffectivePersistentNAT(cfg)
		if !ok || pnat == nil || pnat.Permit != PersistentNATPermitTargetHost || pnat.InactivityTimeout != 600 {
			t.Fatalf("effective persistent-nat = (%+v, %v), want target-host/600", pnat, ok)
		}

		badSrc := `security {
			zones { security-zone trust; security-zone untrust; }
			nat { source {
				pool p1 { address 198.51.100.10/32; persistent-nat { permit any-remote-host; inactivity-timeout 300; } }
				rule-set rs1 {
					from zone trust; to zone untrust;
					rule r1 {
						match { source-address 10.0.0.0/24; }
						then { source-nat { pool p1 persistent-nat max-sessions 100; } }
					}
				}
			} }
		}`
		if _, err := CompileConfig(parseHierText(t, badSrc)); err == nil {
			t.Fatal("strict compile accepted malformed rule-level persistent-nat max-sessions 100")
		}
		lcfg, err := CompileConfigLenient(parseHierText(t, badSrc))
		if err != nil {
			t.Fatalf("lenient compile failed: %v", err)
		}
		if lcfg.Security.NAT.Source[0].Rules[0].rulePersistentNAT.Invalid == "" {
			t.Fatal("lenient rule-level persistent-nat lost fail-closed Invalid marker (#14626)")
		}
	})

	t.Run("scheduler_packed_weekday_12636_and_login_6662_stay_rejected", func(t *testing.T) {
		schedSrc := `schedulers { scheduler s1 monday { start-time 09:00; stop-time 17:00; } }`
		if err := SchemaValidate(parseHierText(t, schedSrc)); err == nil {
			t.Fatal("SchemaValidate disarmed #12636 scheduler packed weekday rejection")
		}
		loginSrc := `system { login { user ops class super-user; } }`
		if _, err := CompileConfig(parseHierText(t, loginSrc)); err == nil {
			t.Fatal("CompileConfig disarmed #6662 packed system login rejection")
		}
	})

	t.Run("destination_pool_port_stays_untouched", func(t *testing.T) {
		destTree := parseHierText(t, `security { nat { destination { pool d1 port 8080; } } }`)
		if changed := normalizeCompactStanzas(destTree); changed != 0 {
			t.Fatalf("destination pool port was folded (%d changes), violating #8690 gate-collateral exclusion", changed)
		}
	})
}
