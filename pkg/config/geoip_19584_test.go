package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGeoIPConfigServicesPoliciesAndFilters_19584(t *testing.T) {
	src := `
services {
    geoip {
        country-db /var/lib/xpf/geoip/dbip-country-lite.mmdb;
        asn-db /var/lib/xpf/geoip/dbip-asn-lite.mmdb;
        auto-update {
            provider maxmind;
            url "https://user:pass@geo.example.com/country.mmdb?token=SECRET1";
            asn-url "https://geo.example.com/asn.mmdb?license_key=SECRET2";
            api-token "SUPER-SECRET-TOKEN";
            interval 86400;
            sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef;
        }
    }
}
security {
    zones {
        security-zone untrust;
        security-zone trust;
    }
    policies {
        from-zone untrust to-zone trust {
            policy allow-us-cf {
                match {
                    source-address any;
                    destination-address any;
                    application any;
                    source-country [ us de ];
                    destination-country ru;
                    destination-country-excluded;
                    source-asn [ 13335 AS15169 ];
                }
                then {
                    permit;
                }
            }
        }
        global {
            policy block-bad-asn {
                match {
                    source-address any;
                    destination-address any;
                    application any;
                    source-asn 64500;
                    source-asn-excluded;
                }
                then {
                    deny;
                }
            }
        }
    }
}
firewall {
    family inet {
        filter edge-in {
            term block-ru {
                from {
                    source-country ru;
                    destination-asn-except 13335;
                }
                then {
                    count ru-drops;
                    discard;
                }
            }
            term allow-rest {
                then accept;
            }
        }
    }
    family inet6 {
        filter edge-in6 {
            term allow-jp {
                from {
                    source-country-except cn;
                    source-asn 4200000001;
                }
                then accept;
            }
        }
    }
}
`
	tree, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse failed: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}

	if cfg.Services.GeoIP == nil {
		t.Fatal("Services.GeoIP is nil")
	}
	if cfg.Services.GeoIP.CountryDB != "/var/lib/xpf/geoip/dbip-country-lite.mmdb" {
		t.Errorf("CountryDB = %q", cfg.Services.GeoIP.CountryDB)
	}
	if cfg.Services.GeoIP.ASNDB != "/var/lib/xpf/geoip/dbip-asn-lite.mmdb" {
		t.Errorf("ASNDB = %q", cfg.Services.GeoIP.ASNDB)
	}
	if cfg.Services.GeoIP.AutoUpdate == nil || cfg.Services.GeoIP.AutoUpdate.Provider != "maxmind" || cfg.Services.GeoIP.AutoUpdate.Interval != 86400 {
		t.Fatalf("unexpected AutoUpdate: %+v", cfg.Services.GeoIP.AutoUpdate)
	}

	// JSON redaction check: none of the secrets may survive json.Marshal.
	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	for _, secret := range []string{"SECRET1", "SECRET2", "SUPER-SECRET-TOKEN", "user:pass"} {
		if strings.Contains(string(rawJSON), secret) {
			t.Errorf("secret %q leaked into marshaled config JSON", secret)
		}
	}

	// Verify policy match fields.
	pol := cfg.Security.Policies[0].Policies[0]
	if len(pol.Match.SourceCountries) != 2 || pol.Match.SourceCountries[0] != "US" || pol.Match.SourceCountries[1] != "DE" {
		t.Errorf("policy SourceCountries = %v, want [US DE]", pol.Match.SourceCountries)
	}
	if len(pol.Match.DestinationCountries) != 1 || pol.Match.DestinationCountries[0] != "RU" || !pol.Match.DestinationCountryExcluded {
		t.Errorf("policy DestinationCountries = %v excluded=%v", pol.Match.DestinationCountries, pol.Match.DestinationCountryExcluded)
	}
	if len(pol.Match.SourceASNs) != 2 || pol.Match.SourceASNs[0] != 13335 || pol.Match.SourceASNs[1] != 15169 {
		t.Errorf("policy SourceASNs = %v, want [13335 15169]", pol.Match.SourceASNs)
	}

	gpol := cfg.Security.GlobalPolicies[0]
	if len(gpol.Match.SourceASNs) != 1 || gpol.Match.SourceASNs[0] != 64500 || !gpol.Match.SourceASNExcluded {
		t.Errorf("global policy SourceASNs = %v excluded=%v", gpol.Match.SourceASNs, gpol.Match.SourceASNExcluded)
	}

	// Verify firewall filter terms.
	t4 := cfg.Firewall.FiltersInet["edge-in"].Terms[0]
	if len(t4.SourceCountries) != 1 || t4.SourceCountries[0] != "RU" {
		t.Errorf("v4 term SourceCountries = %v, want [RU]", t4.SourceCountries)
	}
	if len(t4.DestASNsExcept) != 1 || t4.DestASNsExcept[0] != 13335 {
		t.Errorf("v4 term DestASNsExcept = %v, want [13335]", t4.DestASNsExcept)
	}
	t6 := cfg.Firewall.FiltersInet6["edge-in6"].Terms[0]
	if len(t6.SourceCountriesExcept) != 1 || t6.SourceCountriesExcept[0] != "CN" {
		t.Errorf("v6 term SourceCountriesExcept = %v, want [CN]", t6.SourceCountriesExcept)
	}
	if len(t6.SourceASNs) != 1 || t6.SourceASNs[0] != 4200000001 {
		t.Errorf("v6 term SourceASNs = %v, want [4200000001]", t6.SourceASNs)
	}
}

func TestGeoIPConfigStrictValidationRejectsBadCodesAndConflicts_19584(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
		want string
	}{
		{
			name: "invalid_policy_country",
			cfg: `
security {
    zones { security-zone untrust; security-zone trust; }
    policies {
        from-zone untrust to-zone trust {
            policy bad {
                match { source-address any; destination-address any; application any; source-country ZZ; }
                then { deny; }
            }
        }
    }
}`,
			want: "country code",
		},
		{
			name: "invalid_policy_asn",
			cfg: `
security {
    zones { security-zone untrust; security-zone trust; }
    policies {
        from-zone untrust to-zone trust {
            policy bad {
                match { source-address any; destination-address any; application any; source-asn 0; }
                then { deny; }
            }
        }
    }
}`,
			want: "ASN",
		},
		{
			name: "invalid_filter_country",
			cfg: `
firewall {
    family inet {
        filter f {
            term t {
                from { source-country XX; }
                then discard;
            }
        }
    }
}`,
			want: "country code",
		},
		{
			name: "filter_country_positive_and_except_mutex",
			cfg: `
firewall {
    family inet {
        filter f {
            term t {
                from { source-country US; source-country-except DE; }
                then discard;
            }
        }
    }
}`,
			want: "mutually exclusive",
		},
		{
			name: "filter_asn_positive_and_except_mutex",
			cfg: `
firewall {
    family inet {
        filter f {
            term t {
                from { source-asn 13335; source-asn-except 15169; }
                then discard;
            }
        }
    }
}`,
			want: "mutually exclusive",
		},
		{
			name: "geoip_auto_update_bad_provider",
			cfg:  `services { geoip { auto-update { provider bogus; } } }`,
			want: "unknown provider",
		},
		{
			name: "geoip_auto_update_bad_url",
			cfg:  `services { geoip { auto-update { url "ftp://example.com/db.mmdb"; } } }`,
			want: "invalid HTTP/HTTPS URL",
		},
		{
			name: "geoip_auto_update_bad_sha256",
			cfg:  `services { geoip { auto-update { sha256 not-hex; } } }`,
			want: "64-character hex",
		},
		{
			name: "geoip_auto_update_bad_interval",
			cfg:  `services { geoip { auto-update { interval 10; } } }`,
			want: "interval",
		},
		{
			name: "orphan_policy_source_country_excluded",
			cfg: `
security {
    zones { security-zone untrust; security-zone trust; }
    policies {
        from-zone untrust to-zone trust {
            policy bad {
                match { source-address any; destination-address any; application any; source-country-excluded; }
                then { permit; }
            }
        }
    }
}`,
			want: "source-country-excluded requires at least one source-country",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, errs := NewParser(tc.cfg).Parse()
			if len(errs) > 0 {
				t.Fatalf("Parse failed: %v", errs)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig succeeded, want error containing %q", tc.want)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("CompileConfig error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}
