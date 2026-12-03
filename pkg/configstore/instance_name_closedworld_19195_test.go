package configstore

import (
	"strings"
	"testing"
)

// #19195: end-to-end strict-commit (CheckText) TRUE/FALSE twins across all 21
// new #9091 instance-name containers (the 3 newly armed containers, the 17
// schema-walk-closed containers, and the 1 compiler-prewalk-closed container
// forwarding-options dhcp-relay dhcpv6 group). Every valid body must commit
// cleanly and every unknown-keyword twin (`xpfbogus 5` / `tll 2`) placed inside
// the member's OWN body must be rejected at strict commit.
func TestCheckTextInstanceNameClosedWorld19195(t *testing.T) {
	bgpGlobal := func(body string) string {
		return "routing-options { autonomous-system 65001; }\nprotocols { bgp { " + body + " } }\n"
	}
	bgpRI := func(body string) string {
		return "routing-instances { V { instance-type virtual-router; routing-options { autonomous-system 65001; } protocols { bgp { " + body + " } } } }\n"
	}

	cases := []struct {
		name    string
		valid   string
		invalid string
		wantTok string
	}{
		// 1. Newly armed: routing-options generate route (global + RI).
		{
			name:    "global generate route braced",
			valid:   `routing-options { generate { route 10.0.0.0/8 { discard; } } }`,
			invalid: `routing-options { generate { route 10.0.0.0/8 { discard; xpfbogus 5; } } }`,
			wantTok: "xpfbogus",
		},
		{
			name:    "global generate route peeled packed",
			valid:   `routing-options { generate { route { 10.0.0.0/8 discard; } } }`,
			invalid: `routing-options { generate { route { 10.0.0.0/8 xpfbogus 5; } } }`,
			wantTok: "xpfbogus",
		},
		{
			name:    "global generate route set",
			valid:   "set routing-options generate route 10.0.0.0/8 discard",
			invalid: "set routing-options generate route 10.0.0.0/8 discard xpfbogus 5",
			wantTok: "xpfbogus",
		},
		{
			name:    "ri generate route braced",
			valid:   `routing-instances { V { instance-type virtual-router; routing-options { generate { route 10.0.0.0/8 { discard; } } } } }`,
			invalid: `routing-instances { V { instance-type virtual-router; routing-options { generate { route 10.0.0.0/8 { discard; xpfbogus 5; } } } } }`,
			wantTok: "xpfbogus",
		},
		// 2. Newly armed: system ntp authentication-key (braced + Junos one-line + non-vacuous secret non-leakage).
		// Under `authentication-key`, schemaErrorf / schemaPathErrorf redacts
		// path/keyword tokens so credential material cannot leak (#8258/#16731).
		{
			name:    "system ntp authentication-key braced",
			valid:   `system { ntp { authentication-key 5 { type md5; value NTPSECRET19195; } } }`,
			invalid: `system { ntp { authentication-key 5 { type md5; value NTPSECRET19195; xpfbogus 5; } } }`,
			wantTok: "unknown configuration keyword",
		},
		{
			name:    "system ntp authentication-key set one-line",
			valid:   "set system ntp authentication-key 5 type md5 value NTPSECRET19195",
			invalid: "set system ntp authentication-key 5 type md5 xpfbogus 5",
			wantTok: "system ntp authentication-key",
		},
		{
			name:    "system ntp authentication-key set secret trailing unknown",
			valid:   "set system ntp authentication-key 5 type md5 value NTPSECRET19195",
			invalid: "set system ntp authentication-key 5 type md5 value NTPSECRET19195 xpfbogus 5",
			wantTok: "system ntp authentication-key",
		},
		{
			name:    "system ntp authentication-key hier one-line secret trailing unknown",
			valid:   `system { ntp { authentication-key 5 type md5 value NTPSECRET19195; } }`,
			invalid: `system { ntp { authentication-key 5 type md5 value NTPSECRET19195 xpfbogus 5; } }`,
			wantTok: "unknown configuration keyword",
		},
		{
			name:    "system ntp authentication-key peeled packed secret trailing unknown",
			valid:   `system { ntp { authentication-key { 5 type md5 value NTPSECRET19195; } } }`,
			invalid: `system { ntp { authentication-key { 5 value NTPSECRET19195 xpfbogus 5; } } }`,
			wantTok: "unknown configuration keyword",
		},
		{
			name:    "system ntp authentication-key braced secret as unknown keyword",
			valid:   `system { ntp { authentication-key 5 { type md5; value NTPSECRET19195; } } }`,
			invalid: `system { ntp { authentication-key 5 { NTPSECRET19195; } } }`,
			wantTok: "unknown configuration keyword",
		},
		// 3. Newly armed: system syslog time-format (braced + peeled packed + inline + set).
		{
			name:    "system syslog time-format braced",
			valid:   `system { syslog { time-format { year; millisecond; } } }`,
			invalid: `system { syslog { time-format { year; xpfbogus 5; } } }`,
			wantTok: "xpfbogus",
		},
		{
			name:    "system syslog time-format peeled packed",
			valid:   `system { syslog { time-format { year millisecond; } } }`,
			invalid: `system { syslog { time-format { year xpfbogus 5; } } }`,
			wantTok: "xpfbogus",
		},
		{
			name:    "system syslog time-format inline block",
			valid:   `system { syslog { time-format year { millisecond; } } }`,
			invalid: `system { syslog { time-format year { xpfbogus 5; } } }`,
			wantTok: "xpfbogus",
		},
		{
			name:    "system syslog time-format set",
			valid:   "set system syslog time-format year millisecond",
			invalid: "set system syslog time-format year xpfbogus 5",
			wantTok: "xpfbogus",
		},
		// 4. Schema-walk-closed: BGP multihop (6 paths: top/group/neighbor × global/RI + 4 #19195 ttl bypass shapes).
		{
			name:    "global bgp multihop",
			valid:   bgpGlobal(`multihop { ttl 2; } group g1 { type external; peer-as 65002; neighbor 192.0.2.1; }`),
			invalid: bgpGlobal(`multihop { tll 2; } group g1 { type external; peer-as 65002; neighbor 192.0.2.1; }`),
			wantTok: "tll",
		},
		{
			name:    "global bgp group multihop",
			valid:   bgpGlobal(`group g1 { type external; peer-as 65002; multihop { ttl 2; } neighbor 192.0.2.1; }`),
			invalid: bgpGlobal(`group g1 { type external; peer-as 65002; multihop { tll 2; } neighbor 192.0.2.1; }`),
			wantTok: "tll",
		},
		{
			name:    "global bgp neighbor multihop",
			valid:   bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl 2; } } }`),
			invalid: bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl 2; xpfbogus 5; } } }`),
			wantTok: "xpfbogus",
		},
		{
			name: "global bgp group multihop set ttl trailing",
			valid: "set routing-options autonomous-system 65001\n" +
				"set protocols bgp group g1 type external\n" +
				"set protocols bgp group g1 peer-as 65002\n" +
				"set protocols bgp group g1 multihop ttl 2\n" +
				"set protocols bgp group g1 neighbor 192.0.2.1",
			invalid: "set routing-options autonomous-system 65001\n" +
				"set protocols bgp group g1 type external\n" +
				"set protocols bgp group g1 peer-as 65002\n" +
				"set protocols bgp group g1 multihop ttl 2 xpfbogus 5\n" +
				"set protocols bgp group g1 neighbor 192.0.2.1",
			wantTok: "xpfbogus",
		},
		{
			name: "global bgp group multihop set ttl second line",
			valid: "set routing-options autonomous-system 65001\n" +
				"set protocols bgp group g1 type external\n" +
				"set protocols bgp group g1 peer-as 65002\n" +
				"set protocols bgp group g1 multihop ttl 2\n" +
				"set protocols bgp group g1 neighbor 192.0.2.1",
			invalid: "set routing-options autonomous-system 65001\n" +
				"set protocols bgp group g1 type external\n" +
				"set protocols bgp group g1 peer-as 65002\n" +
				"set protocols bgp group g1 multihop ttl 2\n" +
				"set protocols bgp group g1 multihop ttl xpfbogus 5\n" +
				"set protocols bgp group g1 neighbor 192.0.2.1",
			wantTok: "xpfbogus",
		},
		{
			name:    "global bgp neighbor multihop ttl nested block",
			valid:   bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl 2; } } }`),
			invalid: bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl 2 { xpfbogus 5; } } } }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "global bgp neighbor multihop ttl block extra stmt",
			valid:   bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl 2; } } }`),
			invalid: bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl { 2; xpfbogus 5; } } } }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "ri bgp multihop",
			valid:   bgpRI(`multihop { ttl 2; } group g1 { type external; peer-as 65002; neighbor 192.0.2.1; }`),
			invalid: bgpRI(`multihop { tll 2; } group g1 { type external; peer-as 65002; neighbor 192.0.2.1; }`),
			wantTok: "tll",
		},
		{
			name:    "ri bgp group multihop",
			valid:   bgpRI(`group g1 { type external; peer-as 65002; multihop { ttl 2; } neighbor 192.0.2.1; }`),
			invalid: bgpRI(`group g1 { type external; peer-as 65002; multihop { tll 2; } neighbor 192.0.2.1; }`),
			wantTok: "tll",
		},
		{
			name:    "ri bgp neighbor multihop",
			valid:   bgpRI(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl 2; } } }`),
			invalid: bgpRI(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { multihop { ttl 2; xpfbogus 5; } } }`),
			wantTok: "xpfbogus",
		},
		// 5. Schema-walk-closed: BGP prefix-limit teardown (8 paths: group/neighbor × inet/inet6 × global/RI, braced + packed).
		{
			name:    "global bgp group inet teardown",
			valid:   bgpGlobal(`group g1 { type external; peer-as 65002; family inet { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } neighbor 192.0.2.1; }`),
			invalid: bgpGlobal(`group g1 { type external; peer-as 65002; family inet { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } neighbor 192.0.2.1; }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "global bgp group inet teardown packed",
			valid:   bgpGlobal(`group g1 { type external; peer-as 65002; family inet { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } neighbor 192.0.2.1; }`),
			invalid: bgpGlobal(`group g1 { type external; peer-as 65002; family inet { unicast { prefix-limit { maximum 100; teardown 75 xpfbogus 5; } } } neighbor 192.0.2.1; }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "global bgp group inet6 teardown",
			valid:   bgpGlobal(`group g1 { type external; peer-as 65002; family inet6 { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } neighbor 2001:db8::1; }`),
			invalid: bgpGlobal(`group g1 { type external; peer-as 65002; family inet6 { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } neighbor 2001:db8::1; }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "global bgp neighbor inet teardown",
			valid:   bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { family inet { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } } }`),
			invalid: bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { family inet { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } } }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "global bgp neighbor inet6 teardown",
			valid:   bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 2001:db8::1 { family inet6 { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } } }`),
			invalid: bgpGlobal(`group g1 { type external; peer-as 65002; neighbor 2001:db8::1 { family inet6 { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } } }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "ri bgp group inet teardown",
			valid:   bgpRI(`group g1 { type external; peer-as 65002; family inet { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } neighbor 192.0.2.1; }`),
			invalid: bgpRI(`group g1 { type external; peer-as 65002; family inet { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } neighbor 192.0.2.1; }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "ri bgp group inet6 teardown",
			valid:   bgpRI(`group g1 { type external; peer-as 65002; family inet6 { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } neighbor 2001:db8::1; }`),
			invalid: bgpRI(`group g1 { type external; peer-as 65002; family inet6 { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } neighbor 2001:db8::1; }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "ri bgp neighbor inet teardown",
			valid:   bgpRI(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { family inet { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } } }`),
			invalid: bgpRI(`group g1 { type external; peer-as 65002; neighbor 192.0.2.1 { family inet { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } } }`),
			wantTok: "xpfbogus",
		},
		{
			name:    "ri bgp neighbor inet6 teardown",
			valid:   bgpRI(`group g1 { type external; peer-as 65002; neighbor 2001:db8::1 { family inet6 { unicast { prefix-limit { maximum 100; teardown 75 idle-timeout 30; } } } } }`),
			invalid: bgpRI(`group g1 { type external; peer-as 65002; neighbor 2001:db8::1 { family inet6 { unicast { prefix-limit { maximum 100; teardown { idle-timeout 30; xpfbogus 5; } } } } } }`),
			wantTok: "xpfbogus",
		},
		// 6. Schema-walk-closed (ntp peer, dhcp/dhcpv6 address-range) & compiler-prewalk-closed (dhcp-relay dhcpv6 group).
		{
			name:    "system ntp peer",
			valid:   `system { ntp { peer 192.0.2.1 { prefer; } } }`,
			invalid: `system { ntp { peer 192.0.2.1 { prefer; xpfbogus 5; } } }`,
			wantTok: "xpfbogus",
		},
		{
			name:    "forwarding-options dhcp-relay dhcpv6 group",
			valid:   `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::1/64; } } } } forwarding-options { dhcp-relay { dhcpv6 { server-group sg6 { 2001:db8:1::5; } group g6 { active-server-group sg6; interface ge-0/0/0.0; } } } }`,
			invalid: `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::1/64; } } } } forwarding-options { dhcp-relay { dhcpv6 { server-group sg6 { 2001:db8:1::5; } group g6 { active-server-group sg6; interface ge-0/0/0.0; xpfbogus 5; } } } }`,
			wantTok: "xpfbogus",
		},
		{
			name:    "dhcp-local-server pool address-range",
			valid:   `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.1.1/24; } } } } system { services { dhcp-local-server { group g1 { interface ge-0/0/0.0; pool p1 { subnet 10.0.1.0/24; address-range { low 10.0.1.100; high 10.0.1.200; } } } } } }`,
			invalid: `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.1.1/24; } } } } system { services { dhcp-local-server { group g1 { interface ge-0/0/0.0; pool p1 { subnet 10.0.1.0/24; address-range { low 10.0.1.100; high 10.0.1.200; xpfbogus 5; } } } } } }`,
			wantTok: "xpfbogus",
		},
		{
			name:    "dhcpv6-local-server pool address-range",
			valid:   `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8:1::1/64; } } } } system { services { dhcpv6-local-server { group g6 { interface ge-0/0/0.0; pool p6 { subnet 2001:db8:1::/64; address-range { low 2001:db8:1::100; high 2001:db8:1::200; } } } } } }`,
			invalid: `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8:1::1/64; } } } } system { services { dhcpv6-local-server { group g6 { interface ge-0/0/0.0; pool p6 { subnet 2001:db8:1::/64; address-range { low 2001:db8:1::100; high 2001:db8:1::200; xpfbogus 5; } } } } } }`,
			wantTok: "xpfbogus",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CheckText(tc.valid, -1); err != nil {
				t.Fatalf("CheckText rejected valid TRUE twin: %v", err)
			}
			_, err := CheckText(tc.invalid, -1)
			if err == nil {
				t.Fatalf("CheckText ACCEPTED unknown keyword %q in FALSE twin", tc.wantTok)
			}
			if !strings.Contains(err.Error(), tc.wantTok) {
				t.Fatalf("CheckText rejection must name %q, got: %v", tc.wantTok, err)
			}
			if strings.Contains(err.Error(), "NTPSECRET19195") {
				t.Fatalf("CheckText rejection leaked secret: %v", err)
			}
		})
	}
}
