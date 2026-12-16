package config

import (
	"strings"
	"testing"
)

// TestJunosHostAppGapHonorsReplaceSemantics20538 proves #20538:
// zoneAdmittedTokens must evaluate each eligible interface via
// InterfaceHostInboundEffective (#6515 replace semantics + #7490 DHCP server
// withholding) rather than unconditionally adding zone-level tokens.
func TestJunosHostAppGapHonorsReplaceSemantics20538(t *testing.T) {
	t.Run("all-overridden-zone-no-false-positive", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.1/24",
			"set security zones security-zone untrust host-inbound-traffic system-services ssh",
			"set security zones security-zone untrust host-inbound-traffic system-services https",
			"set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ssh",
			"set security policies from-zone untrust to-zone junos-host policy app-only match source-address any",
			"set security policies from-zone untrust to-zone junos-host policy app-only match destination-address any",
			"set security policies from-zone untrust to-zone junos-host policy app-only match application junos-ssh",
			"set security policies from-zone untrust to-zone junos-host policy app-only then permit",
		)
		for _, w := range junosHostWarnings7374(t, cfg) {
			if strings.Contains(w, "application-restricted permit") {
				t.Fatalf("zone-level https is replaced on the sole interface ge-0/0/0.0 (#6515) and must not trigger #7374 app-gap warning: %s", w)
			}
		}
	})

	t.Run("mixed-zone-inheriting-interface-still-warns", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.1/24",
			"set interfaces ge-0/0/1 unit 0 family inet address 10.0.3.1/24",
			"set security zones security-zone untrust host-inbound-traffic system-services ssh",
			"set security zones security-zone untrust host-inbound-traffic system-services https",
			"set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ssh",
			"set security zones security-zone untrust interfaces ge-0/0/1.0",
			"set security policies from-zone untrust to-zone junos-host policy app-only match source-address any",
			"set security policies from-zone untrust to-zone junos-host policy app-only match destination-address any",
			"set security policies from-zone untrust to-zone junos-host policy app-only match application junos-ssh",
			"set security policies from-zone untrust to-zone junos-host policy app-only then permit",
		)
		found := false
		for _, w := range junosHostWarnings7374(t, cfg) {
			if strings.Contains(w, "application-restricted permit") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("mixed zone where ge-0/0/1.0 inherits zone-level https must still emit #7374 app-gap warning")
		}
	})

	t.Run("all-non-lifeline-overridden-with-lifeline-present-silent", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set interfaces fxp0 unit 0 family inet address 192.0.2.10/24",
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.1/24",
			"set security zones security-zone untrust host-inbound-traffic system-services ssh",
			"set security zones security-zone untrust host-inbound-traffic system-services https",
			"set security zones security-zone untrust interfaces fxp0.0",
			"set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ssh",
			"set security policies from-zone untrust to-zone junos-host policy app-only match source-address any",
			"set security policies from-zone untrust to-zone junos-host policy app-only match destination-address any",
			"set security policies from-zone untrust to-zone junos-host policy app-only match application junos-ssh",
			"set security policies from-zone untrust to-zone junos-host policy app-only then permit",
		)
		for _, w := range junosHostWarnings7374(t, cfg) {
			if strings.Contains(w, "application-restricted permit") {
				t.Fatalf("fxp0.0 lifeline does not inherit coarse host-inbound gating and must not cause a false-positive #7374 app-gap warning: %s", w)
			}
		}
	})

	t.Run("dhcp-server-withheld-zone-token-not-counted-7490", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.1/24",
			"set system services dhcp-local-server group lan interface ge-0/0/0.0",
			"set security zones security-zone lan host-inbound-traffic system-services ssh",
			"set security zones security-zone lan host-inbound-traffic system-services dhcp",
			"set security zones security-zone lan interfaces ge-0/0/0.0",
			"set security policies from-zone lan to-zone junos-host policy app-only match source-address any",
			"set security policies from-zone lan to-zone junos-host policy app-only match destination-address any",
			"set security policies from-zone lan to-zone junos-host policy app-only match application junos-ssh",
			"set security policies from-zone lan to-zone junos-host policy app-only then permit",
		)
		for _, w := range junosHostWarnings7374(t, cfg) {
			if strings.Contains(w, "application-restricted permit") {
				t.Fatalf("#7490 withheld zone-level dhcp on DHCP server interface ge-0/0/0.0 must not trigger #7374 app-gap warning: %s", w)
			}
		}
	})
}
