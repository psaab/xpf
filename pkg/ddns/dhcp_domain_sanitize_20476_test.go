package ddns

import (
	"context"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestDHCPDomainCanonicalizedConsistentlyAcrossFQDNAndRFC213620476(t *testing.T) {
	for _, tc := range []struct {
		name          string
		rawDomain     string
		wantSanitized string
		wantFQDN      string
		wantZone      string
	}{
		{
			name:          "uppercase with trailing dot",
			rawDomain:     "EXAMPLE.COM.",
			wantSanitized: "example.com",
			wantFQDN:      "laptop.example.com",
			wantZone:      "example.com.",
		},
		{
			name:          "non-LDH underscore domain sanitized identically for FQDN and zone",
			rawDomain:     "dhcp_clients.example.com",
			wantSanitized: "dhcpclients.example.com",
			wantFQDN:      "laptop.dhcpclients.example.com",
			wantZone:      "dhcpclients.example.com.",
		},
		{
			name:          "doubled dot domain sanitized identically for FQDN and zone",
			rawDomain:     "lan..example.com",
			wantSanitized: "lan.example.com",
			wantFQDN:      "laptop.lan.example.com",
			wantZone:      "lan.example.com.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.DHCPDynamicDNSConfig{
				Enabled:         true,
				Domain:          tc.rawDomain,
				Backend:         "rfc2136",
				RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: "192.0.2.53:53"},
			}
			pol := policyFromConfig(cfg)
			if pol.domain != tc.wantSanitized {
				t.Fatalf("policyFromConfig.domain = %q, want %q", pol.domain, tc.wantSanitized)
			}
			fqdn, err := deriveFQDN("laptop", "", "mac:aa:bb:cc:dd:ee:01", pol.domain, pol.hostnameSource)
			if err != nil || fqdn != tc.wantFQDN {
				t.Fatalf("deriveFQDN = (%q, %v), want (%q, nil)", fqdn, err, tc.wantFQDN)
			}

			// Verify rfc2136Updater.resolveForwardZone and discoverZone match
			// the configured domain directly without walking SOA to an enclosing zone.
			srv := newFakeDNSServer(t, nil)
			srv.setAuthoritativeZones([]string{"example.com."})
			cfg.UpdateServer = srv.addrUDP
			u, err := newRFC2136Updater(pol, cfg.RFC2136Endpoint, nil, nil, nil)
			if err != nil {
				t.Fatalf("newRFC2136Updater: %v", err)
			}
			if got := u.resolveForwardZone(fqdn); got != tc.wantZone {
				t.Fatalf("resolveForwardZone(%q) = %q, want %q", fqdn, got, tc.wantZone)
			}
			if got := u.discoverZone(context.Background(), fqdn, false); got != tc.wantZone {
				t.Fatalf("discoverZone(%q) = %q, want %q (must not walk SOA to enclosing zone)", fqdn, got, tc.wantZone)
			}

			// Also verify direct construction with an unsanitized ddnsPolicy
			// still canonicalizes defaultDomain defensively.
			rawPol := pol
			rawPol.domain = tc.rawDomain
			uRaw, err := newRFC2136Updater(rawPol, cfg.RFC2136Endpoint, nil, nil, nil)
			if err != nil {
				t.Fatalf("newRFC2136Updater(rawPol): %v", err)
			}
			if got := uRaw.resolveForwardZone(fqdn); got != tc.wantZone {
				t.Fatalf("rawPol resolveForwardZone(%q) = %q, want %q", fqdn, got, tc.wantZone)
			}
		})
	}
}
