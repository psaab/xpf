package config

import (
	"strings"
	"testing"
)

func TestValidateDDNSBackendWarningsFlagsNonLDHDomain20476(t *testing.T) {
	hasDomainWarn := func(warns []string) bool {
		for _, w := range warns {
			if strings.Contains(w, "not a canonical LDH DNS domain") {
				return true
			}
		}
		return false
	}

	for _, bad := range []string{"dhcp_clients.example.com", "lan..example.com", "-bad.example.com", "bad-.example.com"} {
		cfg4 := &Config{
			System: SystemConfig{
				DHCPServer: DHCPServerConfig{
					DynamicDNS: &DHCPDynamicDNSConfig{
						Enabled:         true,
						Domain:          bad,
						RFC2136Endpoint: RFC2136Endpoint{UpdateServer: "192.0.2.53:53"},
					},
				},
			},
		}
		if warns := validateDDNSBackendWarnings(cfg4); !hasDomainWarn(warns) {
			t.Errorf("v4 domain %q: expected non-LDH domain warning, got %v", bad, warns)
		}

		cfg6 := &Config{
			System: SystemConfig{
				DHCPServer: DHCPServerConfig{
					DynamicDNSv6: &DHCPDynamicDNSConfig{
						Enabled:         true,
						Domain:          bad,
						RFC2136Endpoint: RFC2136Endpoint{UpdateServer: "192.0.2.53:53"},
					},
				},
			},
		}
		if warns := validateDDNSBackendWarnings(cfg6); !hasDomainWarn(warns) {
			t.Errorf("v6 domain %q: expected non-LDH domain warning, got %v", bad, warns)
		}
	}

	for _, good := range []string{"", "example.com", "EXAMPLE.COM.", "dhcp-clients.example.net"} {
		cfg := &Config{
			System: SystemConfig{
				DHCPServer: DHCPServerConfig{
					DynamicDNS: &DHCPDynamicDNSConfig{
						Enabled:         true,
						Domain:          good,
						RFC2136Endpoint: RFC2136Endpoint{UpdateServer: "192.0.2.53:53"},
					},
				},
			},
		}
		if warns := validateDDNSBackendWarnings(cfg); hasDomainWarn(warns) {
			t.Errorf("valid domain %q: unexpected non-LDH domain warning: %v", good, warns)
		}
	}
}
