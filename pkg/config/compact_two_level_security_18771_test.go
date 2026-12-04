package config

import (
	"reflect"
	"strings"
	"testing"
)

// TestTwoLevelSecuritySliceA18771 pins braced-vs-two-level-packed equivalence
// across every security and forwarding pair admitted by #18771 Slice A:
//   - firewall family {inet,inet6,any} filter / implicit firewall filter
//     `interface-specific` (4 sites)
//   - security {ike,ipsec} gateway `dead-peer-detection` (10 sites) and
//     security ike policy `local-certificate` (1 site)
//   - security nat source `pool-utilization-alarm` (2 sites)
//   - security pki ca-profile `enrollment` (3 sites) and
//     `revocation-check` (3 sites)
//   - security address-book `global description`, zone-local
//     `address-book description`, named book one-level `description`, and
//     `security log report` (4 sites)
//
// Each row asserts a positive control on the braced compile, exact compiled
// section equality on strict compile, and zero packedTailGate18771 DROP
// verdicts on the packed form so reverting any admission or PKI packed-tail
// reader fails loudly.
func TestTwoLevelSecuritySliceA18771(t *testing.T) {
	const baseIfs = `interfaces { ge-0/0/0 { unit 0 { family inet { address 198.51.100.1/24; } } } } `

	rows := []struct {
		name    string
		braced  string
		packed  string
		check   func(*Config) bool
		section func(*Config) any
	}{
		// Group 1: firewall interface-specific (4 sites).
		{
			name:   "firewall family inet filter interface-specific",
			braced: `firewall { family inet { filter f1 { interface-specific; } } }`,
			packed: `firewall { family inet filter f1 interface-specific; }`,
			check: func(c *Config) bool {
				f := c.Firewall.FiltersInet["f1"]
				return f != nil && f.InterfaceSpecific
			},
			section: func(c *Config) any { return c.Firewall.FiltersInet["f1"] },
		},
		{
			name:   "firewall family inet6 filter interface-specific",
			braced: `firewall { family inet6 { filter f6 { interface-specific; } } }`,
			packed: `firewall { family inet6 filter f6 interface-specific; }`,
			check: func(c *Config) bool {
				f := c.Firewall.FiltersInet6["f6"]
				return f != nil && f.InterfaceSpecific
			},
			section: func(c *Config) any { return c.Firewall.FiltersInet6["f6"] },
		},
		{
			name:   "firewall family any filter interface-specific",
			braced: `firewall { family any { filter fa { interface-specific; } } }`,
			packed: `firewall { family any filter fa interface-specific; }`,
			check: func(c *Config) bool {
				f := c.Firewall.FiltersInet["fa"]
				f6 := c.Firewall.FiltersInet6["fa"]
				return f != nil && f.InterfaceSpecific && f6 != nil && f6.InterfaceSpecific
			},
			section: func(c *Config) any {
				return [2]*FirewallFilter{c.Firewall.FiltersInet["fa"], c.Firewall.FiltersInet6["fa"]}
			},
		},
		{
			name:   "firewall implicit filter interface-specific",
			braced: `firewall { filter f0 { interface-specific; } }`,
			packed: `firewall filter f0 interface-specific;`,
			check: func(c *Config) bool {
				f := c.Firewall.FiltersInet["f0"]
				return f != nil && f.InterfaceSpecific
			},
			section: func(c *Config) any { return c.Firewall.FiltersInet["f0"] },
		},

		// Group 2: security ike & ipsec gateway dead-peer-detection (10 sites)
		// and security ike policy local-certificate (1 site).
		{
			name:   "security ike gateway dead-peer-detection modes and timers",
			braced: baseIfs + `security { ike { proposal p1 { authentication-method pre-shared-keys; dh-group group14; authentication-algorithm sha-256; encryption-algorithm aes-256-cbc; } policy pol1 { mode main; proposals p1; pre-shared-key ascii-text "secret-psk-1234567890"; } gateway gw1 { ike-policy pol1; address 192.0.2.1; external-interface ge-0/0/0.0; dead-peer-detection { always-send; interval 15; threshold 4; } } } }`,
			packed: baseIfs + `security { ike { proposal p1 { authentication-method pre-shared-keys; dh-group group14; authentication-algorithm sha-256; encryption-algorithm aes-256-cbc; } policy pol1 { mode main; proposals p1; pre-shared-key ascii-text "secret-psk-1234567890"; } gateway gw1 dead-peer-detection always-send; gateway gw1 dead-peer-detection interval 15; gateway gw1 dead-peer-detection threshold 4; gateway gw1 { ike-policy pol1; address 192.0.2.1; external-interface ge-0/0/0.0; } } }`,
			check: func(c *Config) bool {
				gw := c.Security.IPsec.Gateways["gw1"]
				return gw != nil && gw.DPDEnable && gw.DeadPeerDetect == "always-send" && gw.DPDInterval == 15 && gw.DPDThreshold == 4
			},
			section: func(c *Config) any { return *c.Security.IPsec.Gateways["gw1"] },
		},
		{
			name:   "security ike gateway dead-peer-detection optimized",
			braced: baseIfs + `security { ike { proposal p1 { authentication-method pre-shared-keys; dh-group group14; authentication-algorithm sha-256; encryption-algorithm aes-256-cbc; } policy pol1 { mode main; proposals p1; pre-shared-key ascii-text "secret-psk-1234567890"; } gateway gw1 { ike-policy pol1; address 192.0.2.1; external-interface ge-0/0/0.0; dead-peer-detection { optimized; } } } }`,
			packed: baseIfs + `security { ike { proposal p1 { authentication-method pre-shared-keys; dh-group group14; authentication-algorithm sha-256; encryption-algorithm aes-256-cbc; } policy pol1 { mode main; proposals p1; pre-shared-key ascii-text "secret-psk-1234567890"; } gateway gw1 dead-peer-detection optimized; gateway gw1 { ike-policy pol1; address 192.0.2.1; external-interface ge-0/0/0.0; } } }`,
			check: func(c *Config) bool {
				gw := c.Security.IPsec.Gateways["gw1"]
				return gw != nil && gw.DPDEnable && gw.DeadPeerDetect == "optimized"
			},
			section: func(c *Config) any { return *c.Security.IPsec.Gateways["gw1"] },
		},
		{
			name:   "security ike gateway dead-peer-detection probe-idle-tunnel",
			braced: baseIfs + `security { ike { proposal p1 { authentication-method pre-shared-keys; dh-group group14; authentication-algorithm sha-256; encryption-algorithm aes-256-cbc; } policy pol1 { mode main; proposals p1; pre-shared-key ascii-text "secret-psk-1234567890"; } gateway gw1 { ike-policy pol1; address 192.0.2.1; external-interface ge-0/0/0.0; dead-peer-detection { probe-idle-tunnel; } } } }`,
			packed: baseIfs + `security { ike { proposal p1 { authentication-method pre-shared-keys; dh-group group14; authentication-algorithm sha-256; encryption-algorithm aes-256-cbc; } policy pol1 { mode main; proposals p1; pre-shared-key ascii-text "secret-psk-1234567890"; } gateway gw1 dead-peer-detection probe-idle-tunnel; gateway gw1 { ike-policy pol1; address 192.0.2.1; external-interface ge-0/0/0.0; } } }`,
			check: func(c *Config) bool {
				gw := c.Security.IPsec.Gateways["gw1"]
				return gw != nil && gw.DPDEnable && gw.DeadPeerDetect == "probe-idle-tunnel"
			},
			section: func(c *Config) any { return *c.Security.IPsec.Gateways["gw1"] },
		},
		{
			name:   "security ipsec gateway dead-peer-detection modes and timers",
			braced: baseIfs + `security { ipsec { gateway gw1 { address 192.0.2.1; external-interface ge-0/0/0.0; dead-peer-detection { probe-idle-tunnel; interval 20; threshold 3; } } } }`,
			packed: baseIfs + `security { ipsec { gateway gw1 dead-peer-detection probe-idle-tunnel; gateway gw1 dead-peer-detection interval 20; gateway gw1 dead-peer-detection threshold 3; gateway gw1 { address 192.0.2.1; external-interface ge-0/0/0.0; } } }`,
			check: func(c *Config) bool {
				gw := c.Security.IPsec.Gateways["gw1"]
				return gw != nil && gw.DPDEnable && gw.DeadPeerDetect == "probe-idle-tunnel" && gw.DPDInterval == 20 && gw.DPDThreshold == 3
			},
			section: func(c *Config) any { return *c.Security.IPsec.Gateways["gw1"] },
		},
		{
			name:   "security ike policy local-certificate",
			braced: `security { ike { proposal p1 { authentication-method rsa-signatures; dh-group group14; authentication-algorithm sha-256; encryption-algorithm aes-256-cbc; } policy pol1 { mode main; proposals p1; local-certificate gw-cert.pem; } } }`,
			packed: `security { ike { proposal p1 { authentication-method rsa-signatures; dh-group group14; authentication-algorithm sha-256; encryption-algorithm aes-256-cbc; } } ike policy pol1 local-certificate gw-cert.pem; ike { policy pol1 { mode main; proposals p1; } } }`,
			check: func(c *Config) bool {
				pol := c.Security.IPsec.IKEPolicies["pol1"]
				return pol != nil && pol.LocalCertificate == "gw-cert.pem"
			},
			section: func(c *Config) any { return *c.Security.IPsec.IKEPolicies["pol1"] },
		},

		// Group 3: security nat source pool-utilization-alarm (2 sites).
		{
			name:   "security nat source pool-utilization-alarm raise then clear",
			braced: `security { nat { source { pool-utilization-alarm { raise-threshold 85; clear-threshold 70; } } } }`,
			packed: `security { nat { source pool-utilization-alarm raise-threshold 85; source pool-utilization-alarm clear-threshold 70; } }`,
			check: func(c *Config) bool {
				a := c.Security.NAT.PoolUtilizationAlarm
				return a != nil && a.RaiseThreshold == 85 && a.ClearThreshold == 70
			},
			section: func(c *Config) any { return *c.Security.NAT.PoolUtilizationAlarm },
		},
		{
			name:   "security nat source pool-utilization-alarm clear then raise",
			braced: `security { nat { source { pool-utilization-alarm { clear-threshold 70; raise-threshold 85; } } } }`,
			packed: `security { nat { source pool-utilization-alarm clear-threshold 70; source pool-utilization-alarm raise-threshold 85; } }`,
			check: func(c *Config) bool {
				a := c.Security.NAT.PoolUtilizationAlarm
				return a != nil && a.RaiseThreshold == 85 && a.ClearThreshold == 70
			},
			section: func(c *Config) any { return *c.Security.NAT.PoolUtilizationAlarm },
		},
		{
			name:   "security nat source pool-utilization-alarm raise-only default clear",
			braced: `security { nat { source { pool-utilization-alarm { raise-threshold 85; } } } }`,
			packed: `security { nat { source pool-utilization-alarm raise-threshold 85; } }`,
			check: func(c *Config) bool {
				a := c.Security.NAT.PoolUtilizationAlarm
				return a != nil && a.RaiseThreshold == 85 && a.ClearThreshold == 75
			},
			section: func(c *Config) any { return *c.Security.NAT.PoolUtilizationAlarm },
		},

		// Group 4: security pki ca-profile enrollment (3 sites) and
		// revocation-check (3 sites).
		{
			name:   "security pki ca-profile enrollment url retry retry-interval",
			braced: `security { pki { ca-profile corp { enrollment { url "https://ca.example.net/scep"; retry 5; retry-interval 30; } } } }`,
			packed: `security { pki { ca-profile corp enrollment url "https://ca.example.net/scep"; ca-profile corp enrollment retry 5; ca-profile corp enrollment retry-interval 30; } }`,
			check: func(c *Config) bool {
				p := c.Security.PKI.CAProfiles["corp"]
				return p != nil &&
					p.EnrollmentURL == "https://ca.example.net/scep" &&
					p.EnrollmentRetry == "5" &&
					p.EnrollmentRetryInterval == "30"
			},
			section: func(c *Config) any { return *c.Security.PKI.CAProfiles["corp"] },
		},
		{
			name:   "security pki ca-profile revocation-check disable",
			braced: `security { pki { ca-profile corp { revocation-check { disable; } } } }`,
			packed: `security { pki { ca-profile corp revocation-check disable; } }`,
			check: func(c *Config) bool {
				p := c.Security.PKI.CAProfiles["corp"]
				return p != nil && p.RevocationCheck == "disable"
			},
			section: func(c *Config) any { return *c.Security.PKI.CAProfiles["corp"] },
		},
		{
			name:   "security pki ca-profile revocation-check use-ocsp",
			braced: `security { pki { ca-profile corp { revocation-check { use-ocsp; } } } }`,
			packed: `security { pki { ca-profile corp revocation-check use-ocsp; } }`,
			check: func(c *Config) bool {
				p := c.Security.PKI.CAProfiles["corp"]
				return p != nil && p.RevocationCheck == "use-ocsp"
			},
			section: func(c *Config) any { return *c.Security.PKI.CAProfiles["corp"] },
		},
		{
			name:   "security pki ca-profile revocation-check crl url",
			braced: `security { pki { ca-profile corp { revocation-check { crl { url "http://crl.example.net/ca.crl"; } } } } }`,
			packed: `security { pki { ca-profile corp { revocation-check crl url "http://crl.example.net/ca.crl"; } } }`,
			check: func(c *Config) bool {
				p := c.Security.PKI.CAProfiles["corp"]
				return p != nil && p.RevocationCheck == "crl" && p.CRLURL == "http://crl.example.net/ca.crl"
			},
			section: func(c *Config) any { return *c.Security.PKI.CAProfiles["corp"] },
		},

		// Group 5: security address-book, zones address-book, and security log.
		{
			name:   "security address-book global description",
			braced: `security { address-book { global { description "corp global"; address a1 10.0.0.1/32; } } }`,
			packed: `security { address-book global description "corp global"; address-book { global { address a1 10.0.0.1/32; } } }`,
			check: func(c *Config) bool {
				ab := c.Security.AddressBook
				return ab != nil && ab.Description == "corp global" && ab.Addresses["a1"] != nil
			},
			section: func(c *Config) any { return *c.Security.AddressBook },
		},
		{
			name:   "security address-book named one-level description",
			braced: `security { zones { security-zone trust { } } address-book { b1 { description "named book"; attach { zone trust; } address a1 10.0.0.1/32; } } }`,
			packed: `security { zones { security-zone trust { } } address-book { b1 description "named book"; b1 { attach { zone trust; } address a1 10.0.0.1/32; } } }`,
			check: func(c *Config) bool {
				nb := c.Security.NamedAddressBooks["b1"]
				return nb != nil && nb.Description == "named book" && nb.Addresses["a1"] != nil
			},
			section: func(c *Config) any { return *c.Security.NamedAddressBooks["b1"] },
		},
		{
			name:   "security zones security-zone address-book description",
			braced: `security { zones { security-zone trust { address-book { description "zone book"; address a1 10.0.0.1/32; } } } }`,
			packed: `security { zones { security-zone trust address-book description "zone book"; security-zone trust { address-book { address a1 10.0.0.1/32; } } } }`,
			check: func(c *Config) bool {
				z := c.Security.Zones["trust"]
				return z != nil && z.AddressBook != nil && z.AddressBook.Description == "zone book" && z.AddressBook.Addresses["a1"] != nil
			},
			section: func(c *Config) any { return *c.Security.Zones["trust"].AddressBook },
		},
		{
			name:   "security log report",
			braced: `security { log { report; } }`,
			packed: `security log report;`,
			check: func(c *Config) bool {
				return c.Security.Log.Report
			},
			section: func(c *Config) any { return c.Security.Log.Report },
		},
	}

	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			bracedCfg := compileHierStrict(t, r.braced)
			if !r.check(bracedCfg) {
				t.Fatalf("POSITIVE CONTROL: braced spelling did not compile expected value:\n%s", r.braced)
			}
			packedCfg := compileHierStrict(t, r.packed)
			if !r.check(packedCfg) {
				t.Fatalf("packed spelling committed but dropped the expected value (#18771):\n%s", r.packed)
			}
			if !reflect.DeepEqual(r.section(bracedCfg), r.section(packedCfg)) {
				t.Fatalf("braced vs packed compiled different sections:\n  braced: %+v\n  packed: %+v",
					r.section(bracedCfg), r.section(packedCfg))
			}

			gated := packedTailMustCompile18771(t, r.packed, strictCompileOpts(), nil)
			for _, v := range packedTailVerdicts18771(gated) {
				if v == "DROP" {
					t.Fatalf("packedTailGate18771 still reports DROP on admitted spelling:\n%s\n%s",
						r.packed, packedTailDiagnosticText18771(gated))
				}
			}
		})
	}
}

// TestTwoLevelSecuritySliceA18771PreservesGates verifies that:
//   - leaving `pool persistent-nat` unadmitted preserves #14626 multi-field
//     rule-level persistent-nat compilation on strict AND fail-closed malformed
//     tail handling on lenient;
//   - cross-block `pool-utilization-alarm` merges never disarm #2079 validation;
//   - folded sibling `security pki` `revocation-check` overrides follow
//     last-wins semantics matching braced blocks;
//   - #6662 `system login` remains strictly refused.
func TestTwoLevelSecuritySliceA18771PreservesGates(t *testing.T) {
	t.Run("rule-level multi-field persistent-nat compiles strictly (#14626)", func(t *testing.T) {
		const valid = `security {
			zones { security-zone trust { } security-zone untrust { } }
			nat { source {
				pool p1 { address 198.51.100.10/32; }
				rule-set rs1 {
					from zone trust;
					to zone untrust;
					rule r1 {
						match { source-address 10.0.0.0/24; }
						then { source-nat { pool p1 persistent-nat permit target-host inactivity-timeout 600; } }
					}
				}
			} }
		}`
		cfg := compileHierStrict(t, valid)
		if len(cfg.Security.NAT.Source) != 1 || len(cfg.Security.NAT.Source[0].Rules) != 1 {
			t.Fatalf("unexpected source NAT rule count: %+v", cfg.Security.NAT.Source)
		}
		pnat, ok := cfg.Security.NAT.Source[0].Rules[0].EffectivePersistentNAT(cfg)
		if !ok || pnat == nil || pnat.Permit != PersistentNATPermitTargetHost || pnat.InactivityTimeout != 600 {
			t.Fatalf("effective persistent-nat = (%+v, %v), want target-host / 600", pnat, ok)
		}
	})

	t.Run("rule-level persistent-nat malformed tail stays fail-closed on lenient (#14626)", func(t *testing.T) {
		const malformed = `security {
			zones { security-zone trust { } security-zone untrust { } }
			nat { source {
				pool p1 { address 198.51.100.10/32; persistent-nat { permit any-remote-host; inactivity-timeout 300; } }
				rule-set rs1 {
					from zone trust;
					to zone untrust;
					rule r1 {
						match { source-address 10.0.0.0/24; }
						then { source-nat { pool p1 persistent-nat max-sessions 100; } }
					}
				}
			} }
		}`
		if _, err := CompileConfig(parseHierText(t, malformed)); err == nil {
			t.Fatal("strict compile accepted malformed rule-level persistent-nat max-sessions 100")
		}
		cfg := compileHierLenient(t, malformed)
		rule := cfg.Security.NAT.Source[0].Rules[0]
		if rule.rulePersistentNAT.Invalid == "" {
			t.Fatal("lenient compile silently discarded malformed rule-level persistent-nat tail instead of marking Invalid (#14626)")
		}
		if !strings.Contains(strings.Join(cfg.Warnings, "\n"), "max-sessions") {
			t.Fatalf("lenient warnings did not mention malformed token max-sessions: %v", cfg.Warnings)
		}
		pnat, ok := rule.EffectivePersistentNAT(cfg)
		if !ok || pnat == nil || pnat.Permit != PersistentNATPermitAnyRemoteHost || pnat.InactivityTimeout != 300 {
			t.Fatalf("lenient fallback did not preserve pool persistent-nat: (%+v, %v)", pnat, ok)
		}
	})

	t.Run("pool-utilization-alarm cross-nat block preserves explicit clear-threshold", func(t *testing.T) {
		const crossNAT = `security {
			nat { source { pool-utilization-alarm { raise-threshold 80; clear-threshold 55; } } }
			nat { destination { pool d1 { address 10.0.0.1/32; } } }
		}`
		cfg := compileHierStrict(t, crossNAT)
		a := cfg.Security.NAT.PoolUtilizationAlarm
		if a == nil || a.RaiseThreshold != 80 || a.ClearThreshold != 55 {
			t.Fatalf("cross-nat sibling overwrote explicit clear-threshold: got %+v, want raise=80 clear=55", a)
		}
	})

	t.Run("pool-utilization-alarm cross-block invalid clear-threshold stays strict-refused (#2079)", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "invalid clear-threshold 95 before raise-threshold 85",
				src:  `security { nat { source pool-utilization-alarm clear-threshold 95; source pool-utilization-alarm raise-threshold 85; } }`,
			},
			{
				name: "invalid clear-threshold 0 before raise-threshold 85",
				src:  `security { nat { source pool-utilization-alarm clear-threshold 0; source pool-utilization-alarm raise-threshold 85; } }`,
			},
			{
				name: "raise-threshold 85 before non-numeric clear-threshold abc",
				src:  `security { nat { source pool-utilization-alarm raise-threshold 85; source pool-utilization-alarm clear-threshold abc; } }`,
			},
			{
				name: "clear-threshold 70 followed by non-numeric clear-threshold abc",
				src:  `security { nat { source pool-utilization-alarm raise-threshold 85; source pool-utilization-alarm clear-threshold 70; source pool-utilization-alarm clear-threshold abc; } }`,
			},
			{
				name: "invalid clear-threshold 95 followed by unrelated nat destination block",
				src: `security {
					nat { source { pool-utilization-alarm { raise-threshold 80; clear-threshold 95; } } }
					nat { destination { pool d1 { address 10.0.0.1/32; } } }
				}`,
			},
			{
				name: "invalid clear-threshold 0 followed by unrelated nat destination block",
				src: `security {
					nat { source { pool-utilization-alarm { raise-threshold 80; clear-threshold 0; } } }
					nat { destination { pool d1 { address 10.0.0.1/32; } } }
				}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := CompileConfig(parseHierText(t, tc.src)); err == nil {
					t.Fatalf("strict compile accepted invalid cross-block pool-utilization-alarm:\n%s", tc.src)
				}
			})
		}
	})

	t.Run("security pki revocation-check folded sibling override is last-wins", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			src      string
			wantMode string
			wantURL  string
		}{
			{
				name:     "crl then disable",
				src:      `security { pki { ca-profile corp revocation-check crl; ca-profile corp revocation-check disable; } }`,
				wantMode: "disable",
			},
			{
				name:     "disable then crl",
				src:      `security { pki { ca-profile corp revocation-check disable; ca-profile corp revocation-check crl; } }`,
				wantMode: "crl",
			},
			{
				name:     "crl url then disable",
				src:      `security { pki { ca-profile corp { revocation-check crl url "http://crl.example.net/ca.crl"; } ca-profile corp revocation-check disable; } }`,
				wantMode: "disable",
				wantURL:  "http://crl.example.net/ca.crl",
			},
			{
				name:     "disable then crl url",
				src:      `security { pki { ca-profile corp revocation-check disable; ca-profile corp { revocation-check crl url "http://crl.example.net/ca.crl"; } } }`,
				wantMode: "crl",
				wantURL:  "http://crl.example.net/ca.crl",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := compileHierStrict(t, tc.src)
				prof := cfg.Security.PKI.CAProfiles["corp"]
				if prof == nil || prof.RevocationCheck != tc.wantMode || prof.CRLURL != tc.wantURL {
					t.Fatalf("got %+v, want RevocationCheck=%q CRLURL=%q", prof, tc.wantMode, tc.wantURL)
				}
			})
		}
	})

	t.Run("system login packed body stays strict-refused (#6662)", func(t *testing.T) {
		const badLogin = `system { login { user admin class super-user; } }`
		if _, err := CompileConfig(parseHierText(t, badLogin)); err == nil {
			t.Fatal("strict compile accepted packed system login user body (#6662)")
		}
	})
}
