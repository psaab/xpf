package config

import (
	"reflect"
	"strings"
	"testing"
)

// TestTwoLevelSliceB18771 pins braced-vs-two-level-packed equivalence on both
// strict and lenient paths across all three families admitted by #18771 Slice B:
//   - system services dynamic-dns provider <name> <leaf> (24 sites)
//   - system services dhcp-local-server {dynamic-dns,expired-leases-processing} (23 sites)
//   - system services dhcpv6-local-server {dynamic-dns,expired-leases-processing} (23 sites)
//
// Each row asserts a positive control on the braced compile, exact compiled
// section equality on strict and lenient compiles, and zero packedTailGate18771
// DROP, PARTIAL, or SKIPPED-CAP verdicts on the packed form so reverting any
// admission or multi-sibling compiler merge fails loudly.
func TestTwoLevelSliceB18771(t *testing.T) {
	rows := []struct {
		name    string
		braced  string
		packed  string
		check   func(*Config) bool
		section func(*Config) any
	}{
		{
			name: "system services dynamic-dns rfc2136 provider multi-sibling",
			braced: `system { services { dynamic-dns {
				forced-refresh 12h;
				error-backoff-max 30m;
				provider p1 {
					backend rfc2136;
					update-server 192.0.2.53;
					forward-zone dyn.example.com;
					reverse-zone 2.0.192.in-addr.arpa;
					tsig-key ddns-key;
					tsig-algorithm hmac-sha256;
					tsig-secret "dGVzdHNlY3JldA==";
					require-tsig;
					source-address 192.0.2.1;
					destination-interface ge-0/0/0.0;
					routing-instance wan;
				}
			} } }`,
			packed: `system { services {
				dynamic-dns provider p1 backend rfc2136;
				dynamic-dns provider p1 update-server 192.0.2.53;
				dynamic-dns provider p1 forward-zone dyn.example.com;
				dynamic-dns provider p1 reverse-zone 2.0.192.in-addr.arpa;
				dynamic-dns provider p1 tsig-key ddns-key;
				dynamic-dns provider p1 tsig-algorithm hmac-sha256;
				dynamic-dns provider p1 tsig-secret "dGVzdHNlY3JldA==";
				dynamic-dns provider p1 require-tsig;
				dynamic-dns provider p1 source-address 192.0.2.1;
				dynamic-dns provider p1 destination-interface ge-0/0/0.0;
				dynamic-dns provider p1 routing-instance wan;
				dynamic-dns { forced-refresh 12h; error-backoff-max 30m; }
			} }`,
			check: func(c *Config) bool {
				if c.System.Services == nil || c.System.Services.DynamicDNS == nil {
					return false
				}
				cat := c.System.Services.DynamicDNS
				p := cat.Providers["p1"]
				return cat.ForcedRefreshSeconds == 43200 &&
					cat.ErrorBackoffMaxSeconds == 1800 &&
					p != nil &&
					p.Backend == "rfc2136" &&
					p.UpdateServer == "192.0.2.53" &&
					p.ForwardZone == "dyn.example.com" &&
					p.ReverseZone == "2.0.192.in-addr.arpa" &&
					p.TSIGKeyName == "ddns-key" &&
					p.TSIGAlgorithm == "hmac-sha256" &&
					p.TSIGSecret.Reveal() == "dGVzdHNlY3JldA==" &&
					p.RequireTSIG &&
					p.SourceAddress == "192.0.2.1" &&
					p.DestinationInterface == "ge-0/0/0.0" &&
					p.RoutingInstance == "wan"
			},
			section: func(c *Config) any { return c.System.Services.DynamicDNS },
		},
		{
			name: "system services dynamic-dns http cloudflare and route53 providers",
			braced: `system { services { dynamic-dns {
				provider cf {
					backend cloudflare;
					api-token "cf-token-1234";
					zone example.net;
					checkip-url https://checkip.example.net;
					checkip-allowlist 198.51.100.1;
				}
				provider r53 {
					backend route53;
					aws-access-key AKIAEXAMPLE;
					aws-secret-key "aws-secret-1234";
					aws-region us-west-2;
					hosted-zone-id Z123456ABCDEF;
				}
				provider gen {
					backend generic;
					server https://ddns.example.net;
					username ddnsuser;
					password "ddnspass-1234";
					url-template "https://ddns.example.net/update?h=%h&ip=%i";
					ok-response good;
				}
			} } }`,
			packed: `system { services {
				dynamic-dns provider cf backend cloudflare;
				dynamic-dns provider cf api-token "cf-token-1234";
				dynamic-dns provider cf zone example.net;
				dynamic-dns provider cf checkip-url https://checkip.example.net;
				dynamic-dns provider cf checkip-allowlist 198.51.100.1;
				dynamic-dns provider r53 backend route53;
				dynamic-dns provider r53 aws-access-key AKIAEXAMPLE;
				dynamic-dns provider r53 aws-secret-key "aws-secret-1234";
				dynamic-dns provider r53 aws-region us-west-2;
				dynamic-dns provider r53 hosted-zone-id Z123456ABCDEF;
				dynamic-dns provider gen backend generic;
				dynamic-dns provider gen server https://ddns.example.net;
				dynamic-dns provider gen username ddnsuser;
				dynamic-dns provider gen password "ddnspass-1234";
				dynamic-dns provider gen url-template "https://ddns.example.net/update?h=%h&ip=%i";
				dynamic-dns provider gen ok-response good;
			} }`,
			check: func(c *Config) bool {
				if c.System.Services == nil || c.System.Services.DynamicDNS == nil {
					return false
				}
				provs := c.System.Services.DynamicDNS.Providers
				cf, r53, gen := provs["cf"], provs["r53"], provs["gen"]
				return cf != nil && cf.Backend == "cloudflare" && cf.APIToken.Reveal() == "cf-token-1234" && cf.Zone == "example.net" &&
					r53 != nil && r53.Backend == "route53" && r53.AWSAccessKeyID == "AKIAEXAMPLE" && r53.AWSSecretAccessKey.Reveal() == "aws-secret-1234" && r53.AWSRegion == "us-west-2" && r53.HostedZoneID == "Z123456ABCDEF" &&
					gen != nil && gen.Backend == "generic" && gen.Server == "https://ddns.example.net" && gen.Username == "ddnsuser" && gen.Password.Reveal() == "ddnspass-1234" && gen.OKResponse == "good"
			},
			section: func(c *Config) any { return c.System.Services.DynamicDNS },
		},
		{
			name: "system services dynamic-dns sibling provider last-wins override",
			braced: `system { services { dynamic-dns {
				provider p1 { backend rfc2136; update-server 192.0.2.1; }
				provider p1 { update-server 192.0.2.2; }
			} } }`,
			packed: `system { services {
				dynamic-dns provider p1 backend rfc2136;
				dynamic-dns provider p1 update-server 192.0.2.1;
				dynamic-dns provider p1 update-server 192.0.2.2;
			} }`,
			check: func(c *Config) bool {
				if c.System.Services == nil || c.System.Services.DynamicDNS == nil {
					return false
				}
				p := c.System.Services.DynamicDNS.Providers["p1"]
				return p != nil && p.Backend == "rfc2136" && p.UpdateServer == "192.0.2.2"
			},
			section: func(c *Config) any { return c.System.Services.DynamicDNS },
		},
		{
			name: "system services dhcp-local-server dynamic-dns and expired-leases-processing",
			braced: `system { services { dhcp-local-server {
				dhcp-socket-type udp;
				dynamic-dns {
					enable;
					domain lan.example.com;
					ttl 600;
					hostname-source fqdn;
					conflict-policy skip-existing;
					backend rfc2136;
					update-server 192.0.2.53;
					forward-zone lan.example.com;
					reverse-zone 10.in-addr.arpa;
					tsig-key dhcp-key;
					tsig-algorithm hmac-sha256;
					tsig-secret "c2VjcmV0";
					require-tsig;
					source-address 192.0.2.1;
					destination-interface ge-0/0/0.0;
					routing-instance mgmt;
				}
				expired-leases-processing {
					enable;
					reclaim-timer 15;
					flush-timer 30;
					hold-time 900;
					max-leases 0;
					max-time 0;
					unwarned-cycles 4;
				}
			} } }`,
			packed: `system { services {
				dhcp-local-server dhcp-socket-type udp;
				dhcp-local-server dynamic-dns enable;
				dhcp-local-server dynamic-dns domain lan.example.com;
				dhcp-local-server dynamic-dns ttl 600;
				dhcp-local-server dynamic-dns hostname-source fqdn;
				dhcp-local-server dynamic-dns conflict-policy skip-existing;
				dhcp-local-server dynamic-dns backend rfc2136;
				dhcp-local-server dynamic-dns update-server 192.0.2.53;
				dhcp-local-server dynamic-dns forward-zone lan.example.com;
				dhcp-local-server dynamic-dns reverse-zone 10.in-addr.arpa;
				dhcp-local-server dynamic-dns tsig-key dhcp-key;
				dhcp-local-server dynamic-dns tsig-algorithm hmac-sha256;
				dhcp-local-server dynamic-dns tsig-secret "c2VjcmV0";
				dhcp-local-server dynamic-dns require-tsig;
				dhcp-local-server dynamic-dns source-address 192.0.2.1;
				dhcp-local-server dynamic-dns destination-interface ge-0/0/0.0;
				dhcp-local-server dynamic-dns routing-instance mgmt;
				dhcp-local-server expired-leases-processing enable;
				dhcp-local-server expired-leases-processing reclaim-timer 15;
				dhcp-local-server expired-leases-processing flush-timer 30;
				dhcp-local-server expired-leases-processing hold-time 900;
				dhcp-local-server expired-leases-processing max-leases 0;
				dhcp-local-server expired-leases-processing max-time 0;
				dhcp-local-server expired-leases-processing unwarned-cycles 4;
			} }`,
			check: func(c *Config) bool {
				d := c.System.DHCPServer.DynamicDNS
				lsc := c.System.DHCPServer.DHCPLocalServer
				if d == nil || lsc == nil || lsc.ExpiredLeases == nil {
					return false
				}
				e := lsc.ExpiredLeases
				return lsc.SocketType == "udp" &&
					d.Enabled && d.Domain == "lan.example.com" && d.TTLSeconds == 600 &&
					d.HostnameSource == "fqdn" && d.ConflictPolicy == "skip-existing" &&
					d.Backend == "rfc2136" && d.UpdateServer == "192.0.2.53" &&
					d.ForwardZone == "lan.example.com" && d.ReverseZone == "10.in-addr.arpa" &&
					d.TSIGKeyName == "dhcp-key" && d.TSIGAlgorithm == "hmac-sha256" &&
					d.TSIGSecret.Reveal() == "c2VjcmV0" && d.RequireTSIG &&
					d.SourceAddress == "192.0.2.1" && d.DestinationInterface == "ge-0/0/0.0" &&
					d.RoutingInstance == "mgmt" &&
					e.Enabled && e.ReclaimTimerWait == 15 && e.FlushReclaimedTimerWait == 30 &&
					e.HoldReclaimedTime == 900 &&
					e.MaxReclaimLeasesSet && e.MaxReclaimLeases == 0 &&
					e.MaxReclaimTimeSet && e.MaxReclaimTime == 0 &&
					e.UnwarnedReclaimCycles == 4
			},
			section: func(c *Config) any { return c.System.DHCPServer },
		},
		{
			name: "system services dhcpv6-local-server dynamic-dns and expired-leases-processing independent of v4",
			braced: `system { services {
				dhcp-local-server {
					dynamic-dns { enable; domain v4.example.com; ttl 300; update-server 192.0.2.53; tsig-key k4; tsig-algorithm hmac-sha256; tsig-secret "czQ="; }
					expired-leases-processing { enable; reclaim-timer 10; }
				}
				dhcpv6-local-server {
					dynamic-dns {
						enable;
						domain v6.example.com;
						ttl 900;
						hostname-source mac-fallback;
						conflict-policy strict-fail;
						backend rfc2136;
						update-server 2001:db8::53;
						forward-zone v6.example.com;
						reverse-zone 8.b.d.0.1.0.0.2.ip6.arpa;
						tsig-key dhcp6-key;
						tsig-algorithm hmac-sha512;
						tsig-secret "djZzZWNyZXQ=";
						require-tsig;
						source-address 2001:db8::1;
						destination-interface ge-0/0/1.0;
						routing-instance mgmt6;
					}
					expired-leases-processing {
						enable;
						reclaim-timer 20;
						flush-timer 40;
						hold-time 1200;
						max-leases 0;
						max-time 0;
						unwarned-cycles 7;
					}
				}
			} }`,
			packed: `system { services {
				dhcp-local-server dynamic-dns enable;
				dhcp-local-server dynamic-dns domain v4.example.com;
				dhcp-local-server dynamic-dns ttl 300;
				dhcp-local-server dynamic-dns update-server 192.0.2.53;
				dhcp-local-server dynamic-dns tsig-key k4;
				dhcp-local-server dynamic-dns tsig-algorithm hmac-sha256;
				dhcp-local-server dynamic-dns tsig-secret "czQ=";
				dhcp-local-server expired-leases-processing enable;
				dhcp-local-server expired-leases-processing reclaim-timer 10;
				dhcpv6-local-server dynamic-dns enable;
				dhcpv6-local-server dynamic-dns domain v6.example.com;
				dhcpv6-local-server dynamic-dns ttl 900;
				dhcpv6-local-server dynamic-dns hostname-source mac-fallback;
				dhcpv6-local-server dynamic-dns conflict-policy strict-fail;
				dhcpv6-local-server dynamic-dns backend rfc2136;
				dhcpv6-local-server dynamic-dns update-server 2001:db8::53;
				dhcpv6-local-server dynamic-dns forward-zone v6.example.com;
				dhcpv6-local-server dynamic-dns reverse-zone 8.b.d.0.1.0.0.2.ip6.arpa;
				dhcpv6-local-server dynamic-dns tsig-key dhcp6-key;
				dhcpv6-local-server dynamic-dns tsig-algorithm hmac-sha512;
				dhcpv6-local-server dynamic-dns tsig-secret "djZzZWNyZXQ=";
				dhcpv6-local-server dynamic-dns require-tsig;
				dhcpv6-local-server dynamic-dns source-address 2001:db8::1;
				dhcpv6-local-server dynamic-dns destination-interface ge-0/0/1.0;
				dhcpv6-local-server dynamic-dns routing-instance mgmt6;
				dhcpv6-local-server expired-leases-processing enable;
				dhcpv6-local-server expired-leases-processing reclaim-timer 20;
				dhcpv6-local-server expired-leases-processing flush-timer 40;
				dhcpv6-local-server expired-leases-processing hold-time 1200;
				dhcpv6-local-server expired-leases-processing max-leases 0;
				dhcpv6-local-server expired-leases-processing max-time 0;
				dhcpv6-local-server expired-leases-processing unwarned-cycles 7;
			} }`,
			check: func(c *Config) bool {
				d4, d6 := c.System.DHCPServer.DynamicDNS, c.System.DHCPServer.DynamicDNSv6
				l4, l6 := c.System.DHCPServer.DHCPLocalServer, c.System.DHCPServer.DHCPv6LocalServer
				if d4 == nil || d6 == nil || l4 == nil || l6 == nil || l4.ExpiredLeases == nil || l6.ExpiredLeases == nil {
					return false
				}
				e6 := l6.ExpiredLeases
				return d4.Domain == "v4.example.com" && d4.TTLSeconds == 300 && l4.ExpiredLeases.ReclaimTimerWait == 10 &&
					d6.Enabled && d6.Domain == "v6.example.com" && d6.TTLSeconds == 900 &&
					d6.HostnameSource == "mac-fallback" && d6.ConflictPolicy == "strict-fail" &&
					d6.UpdateServer == "2001:db8::53" && d6.TSIGKeyName == "dhcp6-key" &&
					d6.TSIGAlgorithm == "hmac-sha512" && d6.TSIGSecret.Reveal() == "djZzZWNyZXQ=" &&
					d6.RequireTSIG && d6.RoutingInstance == "mgmt6" &&
					e6.Enabled && e6.ReclaimTimerWait == 20 && e6.FlushReclaimedTimerWait == 40 &&
					e6.HoldReclaimedTime == 1200 &&
					e6.MaxReclaimLeasesSet && e6.MaxReclaimLeases == 0 &&
					e6.MaxReclaimTimeSet && e6.MaxReclaimTime == 0 &&
					e6.UnwarnedReclaimCycles == 7
			},
			section: func(c *Config) any { return c.System.DHCPServer },
		},
	}

	parseStrict := func(t *testing.T, text string) *Config {
		t.Helper()
		tr, pe := NewParser(text).Parse()
		if len(pe) > 0 {
			t.Fatalf("parse failed: %v\n%s", pe[0], text)
		}
		if err := SchemaValidate(tr); err != nil {
			t.Fatalf("SchemaValidate failed: %v\n%s", err, text)
		}
		cfg, err := CompileConfig(tr)
		if err != nil {
			t.Fatalf("CompileConfig failed: %v\n%s", err, text)
		}
		return cfg
	}

	parseLenient := func(t *testing.T, text string) *Config {
		t.Helper()
		tr, pe := NewParser(text).Parse()
		if len(pe) > 0 {
			t.Fatalf("parse failed: %v\n%s", pe[0], text)
		}
		cfg, err := CompileConfigLenient(tr)
		if err != nil {
			t.Fatalf("CompileConfigLenient failed: %v\n%s", err, text)
		}
		return cfg
	}

	for _, r := range rows {
		r := r
		t.Run(r.name, func(t *testing.T) {
			wantStrict := parseStrict(t, r.braced)
			if !r.check(wantStrict) {
				t.Fatalf("positive control failed on braced strict compile:\n%s", r.braced)
			}
			gotStrict := parseStrict(t, r.packed)
			if !reflect.DeepEqual(r.section(gotStrict), r.section(wantStrict)) {
				t.Fatalf("strict compiled section differs:\n got: %#v\nwant: %#v", r.section(gotStrict), r.section(wantStrict))
			}

			wantLenient := parseLenient(t, r.braced)
			if !r.check(wantLenient) {
				t.Fatalf("positive control failed on braced lenient compile:\n%s", r.braced)
			}
			gotLenient := parseLenient(t, r.packed)
			if !reflect.DeepEqual(r.section(gotLenient), r.section(wantLenient)) {
				t.Fatalf("lenient compiled section differs:\n got: %#v\nwant: %#v", r.section(gotLenient), r.section(wantLenient))
			}

			gated := packedTailMustCompile18771(t, r.packed, strictCompileOpts(), nil)
			for _, v := range packedTailVerdicts18771(gated) {
				if v == "DROP" || v == "PARTIAL" || v == "SKIPPED-CAP" {
					t.Fatalf("packedTailGate18771 reports unexpected %s on admitted spelling:\n%s\n%s",
						v, r.packed, packedTailDiagnosticText18771(gated))
				}
			}
		})
	}
}

// TestTwoLevelSliceB18771PreservesGates verifies negative controls and strict
// validation parity across all Slice B families:
//   - packedTail SchemaValidate rejects invalid typed leaves identically to braced
//   - split-block dynamic-dns plaintext HTTP credential rejection (#4861/#14386)
//   - #12636 scheduler packed-weekday strict rejection stays armed
func TestTwoLevelSliceB18771PreservesGates(t *testing.T) {
	t.Run("packed_schema_validate_parity", func(t *testing.T) {
		cases := []struct {
			name    string
			braced  string
			packed  string
			wantSub string
		}{
			{
				name:    "ddns provider invalid backend",
				braced:  `system { services { dynamic-dns { provider p1 { backend bogus; } } } }`,
				packed:  `system { services { dynamic-dns provider p1 backend bogus; } }`,
				wantSub: "bogus",
			},
			{
				name:    "ddns provider invalid install-id",
				braced:  `system { services { dynamic-dns { provider p1 { install-id zzzzzzzz; } } } }`,
				packed:  `system { services { dynamic-dns provider p1 install-id zzzzzzzz; } }`,
				wantSub: "install-id",
			},
			{
				name:    "dhcpv4 dynamic-dns invalid ttl 0",
				braced:  `system { services { dhcp-local-server { dynamic-dns { ttl 0; } } } }`,
				packed:  `system { services { dhcp-local-server dynamic-dns ttl 0; } }`,
				wantSub: "ttl",
			},
			{
				name:    "dhcpv4 dynamic-dns invalid conflict-policy",
				braced:  `system { services { dhcp-local-server { dynamic-dns { conflict-policy bogus; } } } }`,
				packed:  `system { services { dhcp-local-server dynamic-dns conflict-policy bogus; } }`,
				wantSub: "bogus",
			},
			{
				name:    "dhcpv4 expired-leases reclaim-timer 0",
				braced:  `system { services { dhcp-local-server { expired-leases-processing { reclaim-timer 0; } } } }`,
				packed:  `system { services { dhcp-local-server expired-leases-processing reclaim-timer 0; } }`,
				wantSub: "reclaim-timer",
			},
			{
				name:    "dhcpv6 expired-leases max-time overflow",
				braced:  `system { services { dhcpv6-local-server { expired-leases-processing { max-time 99999; } } } }`,
				packed:  `system { services { dhcpv6-local-server expired-leases-processing max-time 99999; } }`,
				wantSub: "max-time",
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				for label, src := range map[string]string{"braced": tc.braced, "packed": tc.packed} {
					tr, pe := NewParser(src).Parse()
					if len(pe) > 0 {
						t.Fatalf("%s parse failed: %v", label, pe[0])
					}
					err := SchemaValidate(tr)
					if err == nil {
						t.Fatalf("%s unexpectedly passed SchemaValidate:\n%s", label, src)
					}
					if !strings.Contains(err.Error(), tc.wantSub) {
						t.Fatalf("%s SchemaValidate error = %v, want substring %q", label, err, tc.wantSub)
					}
				}
			})
		}
	})

	t.Run("cross_block_ddns_plaintext_http_rejected", func(t *testing.T) {
		const splitPacked = `system { services {
			dynamic-dns provider p1 backend dyndns2;
			dynamic-dns provider p1 server http://evil.example.com/update;
			dynamic-dns provider p1 username u1;
			dynamic-dns provider p1 password "secret-pw";
		} }`
		tr, pe := NewParser(splitPacked).Parse()
		if len(pe) > 0 {
			t.Fatalf("parse failed: %v", pe[0])
		}
		if _, err := CompileConfig(tr); err == nil || !strings.Contains(err.Error(), "https://") {
			t.Fatalf("strict CompileConfig error = %v, want https:// TLS rejection across split dynamic-dns blocks", err)
		}

		tr2, _ := NewParser(splitPacked).Parse()
		cfg, err := CompileConfigLenient(tr2)
		if err != nil {
			t.Fatalf("lenient CompileConfigLenient failed: %v", err)
		}
		if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
			t.Fatalf("lenient path kept plaintext HTTP provider p1 instead of dropping it (#14386)")
		}
		foundWarn := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "https://") && strings.Contains(w, "provider dropped") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("lenient path missing plaintext HTTP drop warning: %v", cfg.Warnings)
		}
	})

	t.Run("scheduler_packed_weekday_12636_stays_rejected", func(t *testing.T) {
		for _, src := range []string{
			`schedulers { scheduler S monday { start-time 09:00:00; stop-time 17:00:00; } }`,
			`schedulers { scheduler S monday start-time 09:00:00; }`,
			`schedulers { scheduler S daily all-day; }`,
		} {
			tr, pe := NewParser(src).Parse()
			if len(pe) > 0 {
				t.Fatalf("parse failed: %v", pe[0])
			}
			err := SchemaValidate(tr)
			if err == nil {
				t.Fatalf("#12636 gate disarmed: SchemaValidate accepted %s", src)
			}
			if !strings.Contains(err.Error(), "put weekday windows inside the scheduler block") {
				t.Fatalf("#12636 error = %v, want weekday-window refusal substring for %s", err, src)
			}
		}
	})

	t.Run("packed_tail_credential_and_unknown_suffix_rejected", func(t *testing.T) {
		cases := []struct {
			name         string
			src          string
			wantErrSubs  []string
			forbidErrSub []string
			wantWarnSub  string
			forbidSub    []string
			checkClean   func(*testing.T, *Config)
		}{
			{
				name:        "ddns provider case-variant Tsig-Secret (#14412)",
				src:         `system { services { dynamic-dns { provider p1 backend rfc2136 Tsig-Secret "SECRET18771"; } } }`,
				wantErrSubs: []string{"#14412", "Tsig-Secret"},
				wantWarnSub: "Tsig-Secret",
				forbidSub:   []string{"SECRET18771"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "ddns provider case-variant Api-Token (#14412)",
				src:         `system { services { dynamic-dns { provider p1 Api-Token "SECRET18771"; } } }`,
				wantErrSubs: []string{"#14412", "Api-Token"},
				wantWarnSub: "Api-Token",
				forbidSub:   []string{"SECRET18771"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "ddns provider case-variant Aws-Secret-Key (#14412)",
				src:         `system { services { dynamic-dns { provider p1 Aws-Secret-Key "SECRET18771"; } } }`,
				wantErrSubs: []string{"#14412", "Aws-Secret-Key"},
				wantWarnSub: "Aws-Secret-Key",
				forbidSub:   []string{"SECRET18771"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "dhcp dynamic-dns case-variant Tsig-Secret (#14412)",
				src:         `system { services { dhcp-local-server { dynamic-dns backend rfc2136 Tsig-Secret "SECRET18771"; } } }`,
				wantErrSubs: []string{"#14412", "Tsig-Secret"},
				wantWarnSub: "Tsig-Secret",
				forbidSub:   []string{"SECRET18771"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.DHCPServer.DynamicDNS != nil {
						t.Fatalf("bailed packed tail compiled dhcp dynamic-dns: %+v", cfg.System.DHCPServer.DynamicDNS)
					}
				},
			},
			{
				name:        "dhcp expired-leases max-time overflow with trailing unknown (#16691)",
				src:         `system { services { dhcp-local-server expired-leases-processing max-time 99999 extra; } }`,
				wantErrSubs: []string{"unknown configuration keyword", "extra"},
				wantWarnSub: "extra",
				checkClean: func(t *testing.T, cfg *Config) {
					if lsc := cfg.System.DHCPServer.DHCPLocalServer; lsc != nil && lsc.ExpiredLeases != nil {
						t.Fatalf("bailed packed tail compiled expired-leases-processing: %+v", lsc.ExpiredLeases)
					}
				},
			},
			{
				name:        "dhcp dynamic-dns bogus conflict-policy with trailing unknown",
				src:         `system { services { dhcp-local-server dynamic-dns conflict-policy bogus extra; } }`,
				wantErrSubs: []string{"unknown configuration keyword", "extra"},
				wantWarnSub: "extra",
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.DHCPServer.DynamicDNS != nil {
						t.Fatalf("bailed packed tail compiled dhcp dynamic-dns: %+v", cfg.System.DHCPServer.DynamicDNS)
					}
				},
			},
			{
				name:        "ddns provider bogus backend with trailing unknown",
				src:         `system { services { dynamic-dns provider p1 backend bogus extra; } }`,
				wantErrSubs: []string{"unknown configuration keyword", "extra"},
				wantWarnSub: "extra",
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "ddns provider multi-token unquoted api-token never leaks tail",
				src:         `system { services { dynamic-dns { provider p1 api-token part1 SUPERSECRET_PART2; } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "<redacted>"},
				wantWarnSub: "<redacted>",
				forbidSub:   []string{"part1", "SUPERSECRET_PART2"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "ddns provider short <4-byte secret tail never leaks",
				src:         `system { services { dynamic-dns { provider p1 api-token foo bar; } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "<redacted>"},
				wantWarnSub: "<redacted>",
				forbidSub:   []string{"foo", "bar"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "ddns provider short password and aws-secret-key tails never leak",
				src:         `system { services { dynamic-dns { provider p1 password foo bar; } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "<redacted>"},
				wantWarnSub: "<redacted>",
				forbidSub:   []string{"foo", "bar"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "ddns provider aws-secret-key multi-token tail never leaks",
				src:         `system { services { dynamic-dns { provider p1 aws-secret-key foo bar; } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "<redacted>"},
				wantWarnSub: "<redacted>",
				forbidSub:   []string{"foo", "bar"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "dhcp dynamic-dns multi-token unquoted tsig-secret never leaks tail",
				src:         `system { services { dhcp-local-server dynamic-dns tsig-secret part1 SUPERSECRET_PART2; } }`,
				wantErrSubs: []string{"unknown configuration keyword", "<redacted>"},
				wantWarnSub: "<redacted>",
				forbidSub:   []string{"part1", "SUPERSECRET_PART2"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.DHCPServer.DynamicDNS != nil {
						t.Fatalf("bailed packed tail compiled dhcp dynamic-dns: %+v", cfg.System.DHCPServer.DynamicDNS)
					}
				},
			},
			{
				name:        "ddns provider trailing quoted credential-bearing URL redacted",
				src:         `system { services { dynamic-dns { provider p1 backend rfc2136 "https://user:SUPERSECRET@example.com"; } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "https://<redacted>@example.com"},
				wantWarnSub: "https://<redacted>@example.com",
				forbidSub:   []string{"SUPERSECRET", "user:"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "ddns provider trailing schemeless credential URL redacted",
				src:         `system { services { dynamic-dns { provider p1 backend rfc2136 "user:SUPERSECRET@example.com"; } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "<redacted>@example.com"},
				wantWarnSub: "<redacted>@example.com",
				forbidSub:   []string{"SUPERSECRET", "user:"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "ddns provider unquoted URL continuation redacted",
				src:         `system { services { dynamic-dns { provider p1 server "https://a.example.com/u?k=part1" SUPERSECRET_PART2; } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "<redacted>"},
				wantWarnSub: "<redacted>",
				forbidSub:   []string{"part1", "SUPERSECRET_PART2"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:         "ddns provider quoted trailing unknown token identifies exact token",
				src:          `system { services { dynamic-dns { provider p1 backend rfc2136 "extra"; } } }`,
				wantErrSubs:  []string{"unknown configuration keyword", `"extra"`},
				forbidErrSub: []string{`"backend"`},
				wantWarnSub:  `"extra"`,
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:         "dhcp expired-leases quoted trailing unknown token identifies exact token",
				src:          `system { services { dhcp-local-server expired-leases-processing max-time 99999 "extra"; } }`,
				wantErrSubs:  []string{"unknown configuration keyword", `"extra"`},
				forbidErrSub: []string{`"max-time"`},
				wantWarnSub:  `"extra"`,
				checkClean: func(t *testing.T, cfg *Config) {
					if lsc := cfg.System.DHCPServer.DHCPLocalServer; lsc != nil && lsc.ExpiredLeases != nil {
						t.Fatalf("bailed packed tail compiled expired-leases-processing: %+v", lsc.ExpiredLeases)
					}
				},
			},
			{
				name:         "ddns provider trailing apply-groups on wildcard-nil container identifies apply-groups",
				src:          `system { services { dynamic-dns { provider p1 backend rfc2136 apply-groups g1; } } }`,
				wantErrSubs:  []string{"unknown configuration keyword", `"apply-groups"`},
				forbidErrSub: []string{`"backend"`},
				wantWarnSub:  `"apply-groups"`,
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:         "ddns provider trailing apply-groups-except on wildcard-nil container identifies apply-groups-except",
				src:          `system { services { dynamic-dns { provider p1 backend rfc2136 apply-groups-except g1; } } }`,
				wantErrSubs:  []string{"unknown configuration keyword", `"apply-groups-except"`},
				forbidErrSub: []string{`"backend"`},
				wantWarnSub:  `"apply-groups-except"`,
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "peeled ddns provider case-variant Tsig-Secret (#14412)",
				src:         `system { services { dynamic-dns { provider { p1 Tsig-Secret "SECRET18771"; } } } }`,
				wantErrSubs: []string{"#14412", "Tsig-Secret"},
				wantWarnSub: "Tsig-Secret",
				forbidSub:   []string{"SECRET18771"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed peeled packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "peeled ddns provider bogus backend with trailing unknown",
				src:         `system { services { dynamic-dns { provider { p1 backend bogus extra; } } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "extra"},
				wantWarnSub: "extra",
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed peeled packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "peeled ddns provider short <4-byte secret tail never leaks",
				src:         `system { services { dynamic-dns { provider { p1 api-token foo bar; } } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "<redacted>"},
				wantWarnSub: "<redacted>",
				forbidSub:   []string{"foo", "bar"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed peeled packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
			{
				name:        "peeled ddns provider trailing credential URL redacted",
				src:         `system { services { dynamic-dns { provider { p1 backend rfc2136 "https://user:SUPERSECRET@example.com"; } } } }`,
				wantErrSubs: []string{"unknown configuration keyword", "https://<redacted>@example.com"},
				wantWarnSub: "https://<redacted>@example.com",
				forbidSub:   []string{"SUPERSECRET", "user:"},
				checkClean: func(t *testing.T, cfg *Config) {
					if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil && cfg.System.Services.DynamicDNS.Providers["p1"] != nil {
						t.Fatalf("bailed peeled packed tail compiled provider p1: %+v", cfg.System.Services.DynamicDNS.Providers["p1"])
					}
				},
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				tr, pe := NewParser(tc.src).Parse()
				if len(pe) > 0 {
					t.Fatalf("parse failed: %v", pe[0])
				}
				err := SchemaValidate(tr)
				if err == nil {
					t.Fatalf("SchemaValidate accepted invalid packed tail:\n%s", tc.src)
				}
				for _, sub := range tc.wantErrSubs {
					if !strings.Contains(err.Error(), sub) {
						t.Fatalf("SchemaValidate error = %v, want substring %q", err, sub)
					}
				}
				for _, sub := range tc.forbidErrSub {
					if strings.Contains(err.Error(), sub) {
						t.Fatalf("SchemaValidate error = %v, must not blame %q", err, sub)
					}
				}
				for _, secret := range tc.forbidSub {
					if strings.Contains(err.Error(), secret) {
						t.Fatalf("SchemaValidate error leaked secret %q: %v", secret, err)
					}
				}

				tr2, _ := NewParser(tc.src).Parse()
				cfg, err := CompileConfigLenient(tr2)
				if err != nil {
					t.Fatalf("CompileConfigLenient failed: %v", err)
				}
				tc.checkClean(t, cfg)
				foundWarn := false
				for _, w := range cfg.Warnings {
					if strings.Contains(w, "#10707") && strings.Contains(w, tc.wantWarnSub) {
						foundWarn = true
					}
					for _, secret := range tc.forbidSub {
						if strings.Contains(w, secret) {
							t.Fatalf("lenient warning leaked secret %q: %q", secret, w)
						}
					}
				}
				if !foundWarn {
					t.Fatalf("lenient path missing #10707 warning for %q; warnings=%v", tc.wantWarnSub, cfg.Warnings)
				}
			})
		}

		// Multi/BracketedClosed leaves without absorbBareValues under packedTail
		// containers must still catch #14412 on Tsig-Secret without leaking
		// the secret value (and warn on the pre-normalization #10707 walker
		// where applicable).
		multiCases := []struct {
			name           string
			src            string
			wantErrSub     string
			checkOpenWorld bool
		}{
			{
				name:       "security address-book attach multi zone bare followed by Tsig-Secret",
				src:        `security { address-book { b1 { attach zone trust Tsig-Secret "SECRET18771"; } } }`,
				wantErrSub: "#14412",
			},
			{
				name:       "security address-book attach multi zone bracketed followed by Tsig-Secret",
				src:        `security { address-book { b1 { attach zone [ trust ] Tsig-Secret "SECRET18771"; } } }`,
				wantErrSub: "#14412",
			},
			{
				name:           "cos classifier multi BracketedClosed leaf followed by Tsig-Secret",
				src:            `class-of-service { classifiers { dscp c1 forwarding-class ef loss-priority low code-points [ ef ] Tsig-Secret "SECRET18771"; } }`,
				wantErrSub:     "#14412",
				checkOpenWorld: true,
			},
			{
				name:           "cos classifier multi bare leaf followed by Tsig-Secret",
				src:            `class-of-service { classifiers { dscp c1 forwarding-class ef loss-priority low code-points ef Tsig-Secret "SECRET18771"; } }`,
				wantErrSub:     "#14412",
				checkOpenWorld: true,
			},
		}
		for _, mc := range multiCases {
			mc := mc
			t.Run(mc.name, func(t *testing.T) {
				tr, pe := NewParser(mc.src).Parse()
				if len(pe) > 0 {
					t.Fatalf("parse failed: %v", pe[0])
				}
				err := SchemaValidate(tr)
				if err == nil {
					t.Fatalf("SchemaValidate accepted dropped #14412 credential:\n%s", mc.src)
				}
				if !strings.Contains(err.Error(), mc.wantErrSub) || !strings.Contains(err.Error(), "Tsig-Secret") {
					t.Fatalf("SchemaValidate error = %v, want %q naming Tsig-Secret", err, mc.wantErrSub)
				}
				if strings.Contains(err.Error(), "SECRET18771") {
					t.Fatalf("SchemaValidate error leaked secret value: %v", err)
				}
				if mc.checkOpenWorld {
					warns := warnUnknownRoutingLeaves10707(tr)
					found := false
					for _, w := range warns {
						if strings.Contains(w, "#10707") && strings.Contains(w, "Tsig-Secret") {
							found = true
						}
						if strings.Contains(w, "SECRET18771") {
							t.Fatalf("#10707 warning leaked secret value: %q", w)
						}
					}
					if !found {
						t.Fatalf("warnUnknownRoutingLeaves10707 missing #10707 warning for Tsig-Secret; warnings=%v", warns)
					}
				}
			})
		}

		// Also verify an unquoted credential-bearing URL token in AST Keys
		// (as produced by flat set / non-quoted provenance) is redacted on
		// both strict SchemaValidate and lenient CompileConfigLenient.
		t.Run("unquoted_ast_credential_url_redacted", func(t *testing.T) {
			buildTree := func() *ConfigTree {
				return &ConfigTree{
					Children: []*Node{{
						Keys: []string{"system"},
						Children: []*Node{{
							Keys: []string{"services"},
							Children: []*Node{{
								Keys: []string{"dynamic-dns"},
								Children: []*Node{{
									Keys: []string{"provider", "p1", "backend", "rfc2136", "https://user:SUPERSECRET@example.com"},
								}},
							}},
						}},
					}},
				}
			}
			err := SchemaValidate(buildTree())
			if err == nil || !strings.Contains(err.Error(), "https://<redacted>@example.com") {
				t.Fatalf("SchemaValidate error = %v, want redacted URL", err)
			}
			if strings.Contains(err.Error(), "SUPERSECRET") || strings.Contains(err.Error(), "user:") {
				t.Fatalf("SchemaValidate error leaked URL credential: %v", err)
			}
			cfg, err := CompileConfigLenient(buildTree())
			if err != nil {
				t.Fatalf("CompileConfigLenient failed: %v", err)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "#10707") && strings.Contains(w, "https://<redacted>@example.com") {
					found = true
				}
				if strings.Contains(w, "SUPERSECRET") || strings.Contains(w, "user:") {
					t.Fatalf("lenient warning leaked URL credential: %q", w)
				}
			}
			if !found {
				t.Fatalf("lenient path missing #10707 redacted URL warning; warnings=%v", cfg.Warnings)
			}
		})

		// Direct SSOT verification on security log stream category (bare and
		// BracketedClosed) — proves packedBodyChildrenWithDecline +
		// declinedPackedTailDiag pinpoint Tsig-Secret even when BracketedClosed
		// is set on the node.
		streamSchema := schemaForPath("security", "log", "stream")
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "security log stream category bare followed by Tsig-Secret",
				src:  `security { log { stream s1 category policy Tsig-Secret "SECRET18771"; } }`,
			},
			{
				name: "security log stream category bracketed followed by Tsig-Secret",
				src:  `security { log { stream s1 category [ policy ] Tsig-Secret "SECRET18771"; } }`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tr, pe := NewParser(tc.src).Parse()
				if len(pe) > 0 {
					t.Fatalf("parse failed: %v", pe[0])
				}
				streamNode := tr.FindChild("security").FindChild("log").FindChild("stream")
				_, decline := packedBodyChildrenWithDecline(streamNode, streamSchema)
				if !decline.declined {
					t.Fatalf("expected packedBodyChildrenWithDecline to decline on %s", tc.src)
				}
				credTok, unknownTok, _ := declinedPackedTailDiag([]string{"security", "log", "stream", "s1"}, streamNode, streamSchema, 2, decline)
				if credTok != "Tsig-Secret" || unknownTok != "" {
					t.Fatalf("declinedPackedTailDiag = (%q, %q), want (\"Tsig-Secret\", \"\")", credTok, unknownTok)
				}
				if err := SchemaValidate(tr); err == nil || !strings.Contains(err.Error(), "Tsig-Secret") || strings.Contains(err.Error(), "SECRET18771") {
					t.Fatalf("SchemaValidate error = %v, want rejection naming Tsig-Secret without secret", err)
				}
			})
		}
	})

	t.Run("peeled_provider_named_provider", func(t *testing.T) {
		// Invalid peeled provider named "provider" with duplicate "provider" in
		// its packed tail: explicit peeledness must select peeledSchema (args=0)
		// so SchemaValidate rejects, lenient warns, and the bailed tail is NOT
		// compiled into Providers["provider"].
		const invalidPeeled = `system { services { dynamic-dns { provider { provider provider backend rfc2136; } } } }`
		trBad, pe := NewParser(invalidPeeled).Parse()
		if len(pe) > 0 {
			t.Fatalf("parse failed: %v", pe[0])
		}
		err := SchemaValidate(trBad)
		if err == nil || !strings.Contains(err.Error(), "unknown configuration keyword") || !strings.Contains(err.Error(), `"provider"`) {
			t.Fatalf("SchemaValidate error = %v, want unknown keyword \"provider\"", err)
		}
		trBadLen, _ := NewParser(invalidPeeled).Parse()
		cfgBad, err := CompileConfigLenient(trBadLen)
		if err != nil {
			t.Fatalf("CompileConfigLenient failed: %v", err)
		}
		if cfgBad.System.Services != nil && cfgBad.System.Services.DynamicDNS != nil && cfgBad.System.Services.DynamicDNS.Providers["provider"] != nil {
			t.Fatalf("invalid peeled provider named \"provider\" compiled bailed tail: %+v", cfgBad.System.Services.DynamicDNS.Providers["provider"])
		}
		foundWarn := false
		for _, w := range cfgBad.Warnings {
			if strings.Contains(w, "#10707") && strings.Contains(w, `"provider"`) {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("lenient path missing #10707 warning for invalid peeled provider named \"provider\"; warnings=%v", cfgBad.Warnings)
		}

		// Valid peeled and flat providers named "provider" both compile cleanly.
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "valid_peeled_packed",
				src:  `system { services { dynamic-dns { provider { provider backend rfc2136; } } } }`,
			},
			{
				name: "valid_flat_packed",
				src:  `system { services { dynamic-dns { provider provider backend rfc2136; } } }`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tr, pe := NewParser(tc.src).Parse()
				if len(pe) > 0 {
					t.Fatalf("parse failed: %v", pe[0])
				}
				if err := SchemaValidate(tr); err != nil {
					t.Fatalf("SchemaValidate rejected valid provider named \"provider\": %v", err)
				}
				cfg, err := CompileConfig(tr)
				if err != nil {
					t.Fatalf("CompileConfig failed: %v", err)
				}
				p := cfg.System.Services.DynamicDNS.Providers["provider"]
				if p == nil || p.Backend != "rfc2136" {
					t.Fatalf("provider \"provider\" = %+v, want backend rfc2136", p)
				}
			})
		}
	})

	t.Run("cross_system_root_ddns_merge_and_tls", func(t *testing.T) {
		const multiRoot = `
system { services { dynamic-dns {
	forced-refresh 12h;
	provider p1 { backend rfc2136; update-server 192.0.2.1; tsig-key k1; tsig-secret "czE="; }
	provider p2 { backend cloudflare; api-token "tok2"; zone example.net; }
} } }
system { services { dynamic-dns {
	error-backoff-max 45m;
	provider p1 { update-server 192.0.2.2; require-tsig; }
	provider p3 { backend route53; aws-access-key AKIA3; aws-secret-key "sec3"; hosted-zone-id Z3; }
} } }`
		for _, mode := range []string{"strict", "lenient"} {
			tr, pe := NewParser(multiRoot).Parse()
			if len(pe) > 0 {
				t.Fatalf("%s parse failed: %v", mode, pe[0])
			}
			var cfg *Config
			var err error
			if mode == "strict" {
				if err = SchemaValidate(tr); err != nil {
					t.Fatalf("strict SchemaValidate: %v", err)
				}
				cfg, err = CompileConfig(tr)
			} else {
				cfg, err = CompileConfigLenient(tr)
			}
			if err != nil {
				t.Fatalf("%s compile failed: %v", mode, err)
			}
			if cfg.System.Services == nil || cfg.System.Services.DynamicDNS == nil {
				t.Fatalf("%s missing DynamicDNS catalog", mode)
			}
			cat := cfg.System.Services.DynamicDNS
			if cat.ForcedRefreshSeconds != 43200 || cat.ErrorBackoffMaxSeconds != 2700 {
				t.Fatalf("%s tunables = (%d, %d), want (43200, 2700)", mode, cat.ForcedRefreshSeconds, cat.ErrorBackoffMaxSeconds)
			}
			p1, p2, p3 := cat.Providers["p1"], cat.Providers["p2"], cat.Providers["p3"]
			if p1 == nil || p1.Backend != "rfc2136" || p1.UpdateServer != "192.0.2.2" || p1.TSIGKeyName != "k1" || p1.TSIGSecret.Reveal() != "czE=" || !p1.RequireTSIG {
				t.Fatalf("%s merged p1 mismatch: %+v", mode, p1)
			}
			if p2 == nil || p2.Backend != "cloudflare" || p2.APIToken.Reveal() != "tok2" || p2.Zone != "example.net" {
				t.Fatalf("%s preserved p2 mismatch: %+v", mode, p2)
			}
			if p3 == nil || p3.Backend != "route53" || p3.AWSAccessKeyID != "AKIA3" || p3.HostedZoneID != "Z3" {
				t.Fatalf("%s added p3 mismatch: %+v", mode, p3)
			}
		}

		// Split plaintext-HTTP credentialed provider across two top-level system roots
		// (both orderings) must strict-reject and lenient-drop (#4861/#14386).
		splitRoots := []struct {
			name string
			src  string
		}{
			{
				name: "creds_then_http",
				src: `
system { services { dynamic-dns { provider p1 { backend dyndns2; username u1; password "secret-pw"; } } } }
system { services { dynamic-dns { provider p1 { server http://evil.example.com/update; } } } }`,
			},
			{
				name: "http_then_creds",
				src: `
system { services { dynamic-dns { provider p1 { server http://evil.example.com/update; } } } }
system { services { dynamic-dns { provider p1 { backend dyndns2; username u1; password "secret-pw"; } } } }`,
			},
		}
		for _, sc := range splitRoots {
			sc := sc
			t.Run(sc.name, func(t *testing.T) {
				tr, pe := NewParser(sc.src).Parse()
				if len(pe) > 0 {
					t.Fatalf("parse failed: %v", pe[0])
				}
				if _, err := CompileConfig(tr); err == nil || !strings.Contains(err.Error(), "https://") {
					t.Fatalf("strict CompileConfig error = %v, want https:// rejection across system roots", err)
				}

				tr2, _ := NewParser(sc.src).Parse()
				cfg, err := CompileConfigLenient(tr2)
				if err != nil {
					t.Fatalf("CompileConfigLenient failed: %v", err)
				}
				if cfg.System.Services != nil && cfg.System.Services.DynamicDNS != nil {
					t.Fatalf("lenient path kept DynamicDNS after dropping sole plaintext HTTP provider: %+v", cfg.System.Services.DynamicDNS)
				}
				foundWarn := false
				for _, w := range cfg.Warnings {
					if strings.Contains(w, "https://") && strings.Contains(w, "provider dropped") {
						foundWarn = true
						break
					}
				}
				if !foundWarn {
					t.Fatalf("lenient path missing plaintext HTTP drop warning: %v", cfg.Warnings)
				}
			})
		}
	})

	t.Run("repeated_ddns_engine_tunables_within_one_block", func(t *testing.T) {
		const validRepeated = `system { services { dynamic-dns {
			forced-refresh 12h;
			forced-refresh 6h;
			error-backoff-max 30m;
			error-backoff-max 15m;
		} } }`
		tr, pe := NewParser(validRepeated).Parse()
		if len(pe) > 0 {
			t.Fatalf("parse failed: %v", pe[0])
		}
		cfg, err := CompileConfig(tr)
		if err != nil {
			t.Fatalf("CompileConfig valid repeated tunables: %v", err)
		}
		cat := cfg.System.Services.DynamicDNS
		if cat == nil || cat.ForcedRefreshSeconds != 21600 || cat.ErrorBackoffMaxSeconds != 900 {
			t.Fatalf("repeated tunables last-wins = %+v, want (21600, 900)", cat)
		}

		const invalidThenValid = `system { services { dynamic-dns {
			forced-refresh 24hh;
			forced-refresh 6h;
		} } }`
		trBad, pe := NewParser(invalidThenValid).Parse()
		if len(pe) > 0 {
			t.Fatalf("parse failed: %v", pe[0])
		}
		if _, err := CompileConfig(trBad); err == nil || !strings.Contains(err.Error(), "24hh") {
			t.Fatalf("strict CompileConfig error = %v, want invalid forced-refresh 24hh rejection", err)
		}
		trBad2, _ := NewParser(invalidThenValid).Parse()
		cfgLen, err := CompileConfigLenient(trBad2)
		if err != nil {
			t.Fatalf("CompileConfigLenient failed: %v", err)
		}
		if cfgLen.System.Services == nil || cfgLen.System.Services.DynamicDNS == nil || cfgLen.System.Services.DynamicDNS.ForcedRefreshSeconds != 21600 {
			t.Fatalf("lenient repeated tunables = %+v, want ForcedRefreshSeconds=21600", cfgLen.System.Services)
		}
		foundWarn := false
		for _, w := range cfgLen.Warnings {
			if strings.Contains(w, "24hh") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("lenient repeated tunables missing warning for 24hh: %v", cfgLen.Warnings)
		}

		// Mixed header-packed + braced block: header-packed Keys[1:] precede
		// braced children in source order, so last-wins picks 6h (21600s).
		const mixedHeaderBraced = `system { services { dynamic-dns forced-refresh 12h { forced-refresh 6h; } } }`
		for _, mode := range []string{"strict", "lenient"} {
			trMix, pe := NewParser(mixedHeaderBraced).Parse()
			if len(pe) > 0 {
				t.Fatalf("%s parse failed: %v", mode, pe[0])
			}
			var cfgMix *Config
			var err error
			if mode == "strict" {
				cfgMix, err = CompileConfig(trMix)
			} else {
				cfgMix, err = CompileConfigLenient(trMix)
			}
			if err != nil {
				t.Fatalf("%s mixed header-packed + braced failed: %v", mode, err)
			}
			if cfgMix.System.Services == nil || cfgMix.System.Services.DynamicDNS == nil || cfgMix.System.Services.DynamicDNS.ForcedRefreshSeconds != 21600 {
				t.Fatalf("%s mixed header-packed + braced ForcedRefreshSeconds = %+v, want 21600 (6h)", mode, cfgMix.System.Services)
			}
		}

		const mixedInvalidHeaderBraced = `system { services { dynamic-dns forced-refresh 24hh { forced-refresh 6h; } } }`
		trMixBad, pe := NewParser(mixedInvalidHeaderBraced).Parse()
		if len(pe) > 0 {
			t.Fatalf("parse failed: %v", pe[0])
		}
		if _, err := CompileConfig(trMixBad); err == nil || !strings.Contains(err.Error(), "24hh") {
			t.Fatalf("strict mixed invalid header-packed error = %v, want 24hh rejection", err)
		}
		trMixBadLen, _ := NewParser(mixedInvalidHeaderBraced).Parse()
		cfgMixBadLen, err := CompileConfigLenient(trMixBadLen)
		if err != nil {
			t.Fatalf("lenient mixed invalid header-packed failed: %v", err)
		}
		if cfgMixBadLen.System.Services == nil || cfgMixBadLen.System.Services.DynamicDNS == nil || cfgMixBadLen.System.Services.DynamicDNS.ForcedRefreshSeconds != 21600 {
			t.Fatalf("lenient mixed invalid header-packed = %+v, want 21600 (6h)", cfgMixBadLen.System.Services)
		}
		foundMixWarn := false
		for _, w := range cfgMixBadLen.Warnings {
			if strings.Contains(w, "24hh") {
				foundMixWarn = true
				break
			}
		}
		if !foundMixWarn {
			t.Fatalf("lenient mixed invalid header-packed missing warning for 24hh: %v", cfgMixBadLen.Warnings)
		}
	})
}
