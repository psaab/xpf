package config

import (
	"strings"
	"testing"
)

// TestDHCPv4HostInboundAdvisoryHonorsSocketTypeUDP20473 proves #20473:
// with `dhcp-socket-type udp` and a zone omitting `system-services dhcp`, the
// #6460 advisory must state that host-inbound drops DHCPv4 requests (agreeing
// with #7318) instead of falsely asserting an AF_PACKET raw bypass. Under
// default/`raw`, the existing AF_PACKET bypass wording is preserved.
func TestDHCPv4HostInboundAdvisoryHonorsSocketTypeUDP20473(t *testing.T) {
	t.Run("udp-socket-type-no-raw-bypass-contradiction", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.1/24",
			"set security zones security-zone lan interfaces ge-0/0/0.0",
			"set security zones security-zone lan host-inbound-traffic system-services ssh",
			"set system services dhcp-local-server dhcp-socket-type udp",
			"set system services dhcp-local-server group lan-grp interface ge-0/0/0.0",
		)
		var warn6460, warn7318 string
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "(#6460)") {
				warn6460 = w
			}
			if strings.Contains(w, "dhcp-socket-type udp") && strings.Contains(w, "RELAYED and RENEWING") {
				warn7318 = w
			}
		}
		if warn7318 == "" {
			t.Fatalf("expected #7318 dhcp-socket-type udp advisory in warnings=%v", cfg.Warnings)
		}
		if warn6460 == "" {
			t.Fatalf("expected #6460 advisory for missing dhcp host-inbound token in warnings=%v", cfg.Warnings)
		}
		if strings.Contains(warn6460, "REGARDLESS") || strings.Contains(warn6460, "AF_PACKET") {
			t.Fatalf("#6460 advisory contradicts #7318 under udp socket type: %s", warn6460)
		}
		if !strings.Contains(warn6460, "host-inbound drops these requests") {
			t.Fatalf("#6460 advisory under udp must report host-inbound drops: %s", warn6460)
		}
	})

	t.Run("default-raw-socket-type-preserves-bypass-advisory", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.1/24",
			"set security zones security-zone lan interfaces ge-0/0/0.0",
			"set security zones security-zone lan host-inbound-traffic system-services ssh",
			"set system services dhcp-local-server group lan-grp interface ge-0/0/0.0",
		)
		var warn6460 string
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "(#6460)") {
				warn6460 = w
			}
		}
		if warn6460 == "" {
			t.Fatalf("expected #6460 advisory in warnings=%v", cfg.Warnings)
		}
		if !strings.Contains(warn6460, "REGARDLESS") || !strings.Contains(warn6460, "AF_PACKET") {
			t.Fatalf("default raw socket type must retain AF_PACKET bypass guidance: %s", warn6460)
		}
	})
}
