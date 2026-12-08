package grpcapi

import (
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19371: Completion live values and operational DynamicFn candidates were
// previously adjudicated solely against the consumed cursor prefix and bare
// 1-2 word HintRoots prefixes. Any deeper/instance-level deny-configuration
// regex (e.g. "^security zones security-zone mgmt", "^interfaces fxp0",
// "^security address-book global", "^security nat source pool cgn-") never
// matched the bare root, so TAB leaked denied object names, descriptions,
// and CIDRs at home cursors, cross-hierarchy cursors, and operational DynamicFn
// slots.

const complete19371Config = `
system {
    login {
        class deny-mgmt-zone {
            permissions [ view configure ];
            deny-configuration "^security zones security-zone mgmt";
        }
        class deny-fxp0 {
            permissions [ view configure ];
            deny-configuration "^interfaces fxp0";
        }
        class deny-ge0-unit1 {
            permissions [ view configure ];
            deny-configuration "^interfaces ge-0/0/0 unit 1";
        }
        class deny-global-ab {
            permissions [ view configure ];
            deny-configuration "^security address-book global";
        }
        class deny-db-net {
            permissions [ view configure ];
            deny-configuration "^security address-book global address db-net";
        }
        class deny-cgn-pool {
            permissions [ view configure ];
            deny-configuration "^security nat source pool cgn-";
        }
        class deny-secret-app {
            permissions [ view configure ];
            deny-configuration "^applications application secret-app";
        }
        class deny-secret-pol {
            permissions [ view configure ];
            deny-configuration "^security policies from-zone trust to-zone untrust policy secret-pol";
        }
        class deny-secret-vrf {
            permissions [ view configure ];
            deny-configuration "^routing-instances secret-vrf";
        }
        class deny-secret-scr {
            permissions [ view configure ];
            deny-configuration "^security screen ids-option secret-scr";
        }
        class allow-sec-deny-mgmt {
            permissions [ view configure ];
            allow-configuration "^security";
            deny-configuration "^security zones security-zone mgmt";
        }
        class allow-pol-and-trust {
            permissions [ view configure ];
            allow-configuration "(^security policies)|(^security zones security-zone trust)";
        }
        class deny-zones-except-trust {
            permissions [ view configure ];
            deny-configuration "^security zones$";
            allow-configuration "(^security policies)|(^security zones security-zone trust$)";
        }
        class deny-show-cfg-mgmt {
            permissions [ view ];
            deny-commands "^show configuration security zones security-zone mgmt";
        }
        class deny-show-if-fxp0 {
            permissions [ view ];
            deny-commands "^show interfaces fxp0";
        }
        class deny-term-app {
            permissions [ view configure ];
            deny-configuration "^applications application term-secret$";
        }
        class deny-show-cfg-sec-exact {
            permissions [ view ];
            deny-commands "^show configuration security$";
        }
        class deny-policies-root {
            permissions [ view control ];
            deny-configuration "^security policies";
        }
        class deny-trust-untrust-pair {
            permissions [ view control ];
            deny-configuration "^security policies from-zone trust to-zone untrust";
        }
        class allow-show-cfg-zone-exact {
            permissions [ view ];
            allow-commands "^show configuration security zones security-zone$";
        }
        class allow-show-cfg-bare {
            permissions [ view ];
            allow-commands "^show configuration$";
        }
        class deny-show-cfg-sec-except-trust {
            permissions [ view ];
            deny-commands "^show configuration security$";
            allow-commands "(^show configuration security zones security-zone$)|(^show configuration security zones security-zone trust$)";
        }
        class open-view {
            permissions [ view configure ];
        }
        user u1 { class deny-mgmt-zone; }
        user u2 { class deny-fxp0; }
        user u3 { class deny-ge0-unit1; }
        user u4 { class deny-global-ab; }
        user u5 { class deny-db-net; }
        user u6 { class deny-cgn-pool; }
        user u7 { class deny-secret-app; }
        user u8 { class deny-secret-pol; }
        user u9 { class deny-secret-vrf; }
        user u10 { class deny-secret-scr; }
        user u11 { class allow-sec-deny-mgmt; }
        user u12 { class allow-pol-and-trust; }
        user u13 { class deny-zones-except-trust; }
        user u14 { class deny-show-cfg-mgmt; }
        user u15 { class deny-show-if-fxp0; }
        user u16 { class deny-term-app; }
        user u17 { class deny-show-cfg-sec-exact; }
        user u18 { class deny-policies-root; }
        user u19 { class deny-trust-untrust-pair; }
        user u20 { class allow-show-cfg-zone-exact; }
        user u21 { class allow-show-cfg-bare; }
        user u22 { class deny-show-cfg-sec-except-trust; }
        user open { class open-view; }
    }
}
security {
    zones {
        security-zone trust {
            description "PUBLIC-TRUST-DESC";
            interfaces [ ge-0/0/0.0 ];
        }
        security-zone untrust {
            description "PUBLIC-UNTRUST-DESC";
            interfaces [ ge-0/0/1.0 ];
        }
        security-zone mgmt {
            description "SECRET-MGMT-ZONE-DESC";
            interfaces [ fxp0.0 ];
        }
    }
    address-book {
        global {
            address web-net 203.0.113.0/24;
            address db-net 198.51.100.0/24;
        }
    }
    nat {
        source {
            pool cgn-pool1 { address { 100.64.0.0/24; } }
            pool pub-pool1 { address { 198.18.0.0/24; } }
            rule-set rs1 {
                from zone trust;
                to zone untrust;
                rule r1 {
                    match { source-address 10.0.0.0/24; }
                    then { source-nat { pool pub-pool1; } }
                }
            }
        }
    }
    screen {
        ids-option pub-scr { tcp { land; } }
        ids-option secret-scr { tcp { land; } }
    }
    policies {
        from-zone trust to-zone untrust {
            policy pub-pol {
                description "PUBLIC-POL-DESC";
                match { source-address web-net; destination-address any; application pub-app; }
                then { permit; }
            }
            policy secret-pol {
                description "SECRET-POL-DESC";
                match { source-address db-net; destination-address any; application secret-app; }
                then { permit; }
            }
        }
    }
}
applications {
    application pub-app {
        description "PUBLIC-APP-DESC";
        protocol tcp;
        destination-port 8080;
    }
    application secret-app {
        description "SECRET-APP-DESC";
        protocol tcp;
        destination-port 9443;
    }
    application term-secret {
        description "SECRET-TERM-APP-DESC";
        term t1 { protocol tcp; destination-port 8443; }
    }
}
interfaces {
    ge-0/0/0 {
        description "PUBLIC-GE0-DESC";
        vlan-tagging;
        unit 0 { description "UNIT0-PUB-DESC"; vlan-id 10; family inet { address 10.0.0.1/24; } }
        unit 1 { description "UNIT1-SECRET-DESC"; vlan-id 20; family inet { address 10.0.2.1/24; } }
    }
    ge-0/0/1 {
        description "PUBLIC-GE1-DESC";
        unit 0 { family inet { address 10.0.1.1/24; } }
    }
    fxp0 {
        description "SECRET-FXP0-DESC";
        unit 0 { family inet { address 192.0.2.10/24; } }
    }
}
firewall {
    family inet {
        filter pub-flt { term t1 { then accept; } }
        filter secret-flt { term t1 { then discard; } }
    }
}
routing-instances {
    pub-vrf { instance-type forwarding; }
    secret-vrf { instance-type forwarding; }
}
`

func complete19371Server(t *testing.T) *Server {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(complete19371Config); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()
	return &Server{store: store}
}

func respBlob19371(resp *pb.CompleteResponse) string {
	return strings.Join(resp.Candidates, " ") + " " + strings.Join(resp.Descriptions, " ")
}

func TestCompletePerCandidateHomeCursors19371(t *testing.T) {
	s := complete19371Server(t)

	cases := []struct {
		name         string
		class        string
		line         string
		cfgMode      bool
		wantPresent  []string
		wantOmitted  []string
		controlCheck string
	}{
		{
			name:         "config set security-zone denies mgmt and desc, keeps trust",
			class:        "deny-mgmt-zone",
			line:         "set security zones security-zone ",
			cfgMode:      true,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "op show configuration security-zone denies mgmt and desc, keeps trust",
			class:        "deny-mgmt-zone",
			line:         "show configuration security zones security-zone ",
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "config set interfaces denies fxp0 and desc, keeps ge-0/0/0",
			class:        "deny-fxp0",
			line:         "set interfaces ",
			cfgMode:      true,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0", "SECRET-FXP0-DESC"},
			controlCheck: "fxp0",
		},
		{
			name:         "config set interfaces unit denies unit 1 and desc, keeps unit 0",
			class:        "deny-ge0-unit1",
			line:         "set interfaces ge-0/0/0 unit ",
			cfgMode:      true,
			wantPresent:  []string{"0"},
			wantOmitted:  []string{"1", "UNIT1-SECRET-DESC"},
			controlCheck: "1",
		},
		{
			name:         "config set nat source pool denies cgn-pool1, keeps pub-pool1",
			class:        "deny-cgn-pool",
			line:         "set security nat source pool ",
			cfgMode:      true,
			wantPresent:  []string{"pub-pool1"},
			wantOmitted:  []string{"cgn-pool1"},
			controlCheck: "cgn-pool1",
		},
		{
			name:         "config set policy denies secret-pol and desc, keeps pub-pol",
			class:        "deny-secret-pol",
			line:         "set security policies from-zone trust to-zone untrust policy ",
			cfgMode:      true,
			wantPresent:  []string{"pub-pol"},
			wantOmitted:  []string{"secret-pol", "SECRET-POL-DESC"},
			controlCheck: "secret-pol",
		},
		{
			name:         "config set application denies secret-app and desc, keeps pub-app",
			class:        "deny-secret-app",
			line:         "set applications application ",
			cfgMode:      true,
			wantPresent:  []string{"pub-app"},
			wantOmitted:  []string{"secret-app", "SECRET-APP-DESC"},
			controlCheck: "secret-app",
		},
		{
			name:         "groups unwrapped cursor denies mgmt and desc, keeps trust",
			class:        "deny-mgmt-zone",
			line:         "set groups g1 security zones security-zone ",
			cfgMode:      true,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "show configuration deny-commands per-candidate denies mgmt, keeps trust",
			class:        "deny-show-cfg-mgmt",
			line:         "show configuration security zones security-zone ",
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := doComplete14144(t, s, "open-view", tc.line, tc.cfgMode)
			if !hasCand14144(ctrl, tc.controlCheck) {
				t.Fatalf("control open-view %q missing %q (got %v); test would be vacuous", tc.line, tc.controlCheck, ctrl.Candidates)
			}
			resp := doComplete14144(t, s, tc.class, tc.line, tc.cfgMode)
			blob := respBlob19371(resp)
			for _, want := range tc.wantPresent {
				if !hasCand14144(resp, want) {
					t.Errorf("%s (%s): missing allowed sibling %q in %v", tc.class, tc.line, want, resp.Candidates)
				}
			}
			for _, secret := range tc.wantOmitted {
				if strings.Contains(blob, secret) {
					t.Errorf("%s (%s): leaked denied token %q in candidates=%v descriptions=%v", tc.class, tc.line, secret, resp.Candidates, resp.Descriptions)
				}
			}
		})
	}
}

func TestCompletePerCandidateCrossHierarchyCursors19371(t *testing.T) {
	s := complete19371Server(t)

	cases := []struct {
		name         string
		class        string
		line         string
		wantPresent  []string
		wantOmitted  []string
		controlCheck string
	}{
		{
			name:         "deny global address-book omits web-net/db-net and CIDRs at policy source-address",
			class:        "deny-global-ab",
			line:         "set security policies from-zone trust to-zone untrust policy pub-pol match source-address ",
			wantPresent:  []string{"any", "any-ipv4", "any-ipv6"},
			wantOmitted:  []string{"web-net", "db-net", "203.0.113.0/24", "198.51.100.0/24"},
			controlCheck: "db-net",
		},
		{
			name:         "deny single address db-net omits db-net and CIDR, keeps web-net at policy source-address",
			class:        "deny-db-net",
			line:         "set security policies from-zone trust to-zone untrust policy pub-pol match source-address ",
			wantPresent:  []string{"web-net", "any"},
			wantOmitted:  []string{"db-net", "198.51.100.0/24"},
			controlCheck: "db-net",
		},
		{
			name:         "deny mgmt zone omits mgmt at policy from-zone, keeps trust/untrust",
			class:        "deny-mgmt-zone",
			line:         "set security policies from-zone ",
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "deny fxp0 omits fxp0 at OSPF interface, keeps ge-0/0/0",
			class:        "deny-fxp0",
			line:         "set protocols ospf area 0.0.0.0 interface ",
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0", "SECRET-FXP0-DESC"},
			controlCheck: "fxp0",
		},
		{
			name:         "deny secret-app omits secret-app at policy application, keeps pub-app",
			class:        "deny-secret-app",
			line:         "set security policies from-zone trust to-zone untrust policy pub-pol match application ",
			wantPresent:  []string{"pub-app", "junos-http", "any"},
			wantOmitted:  []string{"secret-app", "SECRET-APP-DESC"},
			controlCheck: "secret-app",
		},
		{
			name:         "deny cgn- pool omits cgn-pool1 at NAT rule pool, keeps pub-pool1",
			class:        "deny-cgn-pool",
			line:         "set security nat source rule-set rs1 rule r1 then source-nat pool ",
			wantPresent:  []string{"pub-pool1"},
			wantOmitted:  []string{"cgn-pool1"},
			controlCheck: "cgn-pool1",
		},
		{
			name:         "allow ^security + deny mgmt zone omits mgmt at policy from-zone, keeps trust",
			class:        "allow-sec-deny-mgmt",
			line:         "set security policies from-zone ",
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "narrow allowlist (policies | trust zone) offers trust only at policy from-zone",
			class:        "allow-pol-and-trust",
			line:         "set security policies from-zone ",
			wantPresent:  []string{"trust"},
			wantOmitted:  []string{"mgmt", "untrust", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "dollar-anchored deny ^security zones$ with allow trust exception offers trust only",
			class:        "deny-zones-except-trust",
			line:         "set security policies from-zone ",
			wantPresent:  []string{"trust"},
			wantOmitted:  []string{"mgmt", "untrust", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := doComplete14144(t, s, "open-view", tc.line, true)
			if !hasCand14144(ctrl, tc.controlCheck) {
				t.Fatalf("control open-view %q missing %q (got %v); test would be vacuous", tc.line, tc.controlCheck, ctrl.Candidates)
			}
			resp := doComplete14144(t, s, tc.class, tc.line, true)
			blob := respBlob19371(resp)
			for _, want := range tc.wantPresent {
				if !hasCand14144(resp, want) {
					t.Errorf("%s (%s): missing allowed sibling %q in %v", tc.class, tc.line, want, resp.Candidates)
				}
			}
			for _, secret := range tc.wantOmitted {
				if strings.Contains(blob, secret) {
					t.Errorf("%s (%s): leaked denied token %q in candidates=%v descriptions=%v", tc.class, tc.line, secret, resp.Candidates, resp.Descriptions)
				}
			}
		})
	}
}

func TestCompletePerCandidateOperationalDynamicFns19371(t *testing.T) {
	s := complete19371Server(t)

	cases := []struct {
		name         string
		class        string
		line         string
		cfgMode      bool
		wantPresent  []string
		wantOmitted  []string
		controlCheck string
	}{
		{
			name:         "show interfaces denies fxp0, keeps ge-0/0/0",
			class:        "deny-fxp0",
			line:         "show interfaces ",
			cfgMode:      false,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0"},
			controlCheck: "fxp0",
		},
		{
			name:         "config-mode run show interfaces denies fxp0, keeps ge-0/0/0",
			class:        "deny-fxp0",
			line:         "run show interfaces ",
			cfgMode:      true,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0"},
			controlCheck: "fxp0",
		},
		{
			name:         "show interfaces with deny-commands ^show interfaces fxp0 omits fxp0",
			class:        "deny-show-if-fxp0",
			line:         "show interfaces ",
			cfgMode:      false,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0"},
			controlCheck: "fxp0",
		},
		{
			name:         "show security zones denies mgmt, keeps trust/untrust",
			class:        "deny-mgmt-zone",
			line:         "show security zones ",
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt"},
			controlCheck: "mgmt",
		},
		{
			name:         "config-mode run show security zones denies mgmt, keeps trust",
			class:        "deny-mgmt-zone",
			line:         "run show security zones ",
			cfgMode:      true,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt"},
			controlCheck: "mgmt",
		},
		{
			name:         "show security policies from-zone denies mgmt, keeps trust/untrust",
			class:        "deny-mgmt-zone",
			line:         "show security policies from-zone ",
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt"},
			controlCheck: "mgmt",
		},
		{
			name:         "show security policies policy denies secret-pol, keeps pub-pol",
			class:        "deny-secret-pol",
			line:         "show security policies from-zone trust to-zone untrust policy ",
			cfgMode:      false,
			wantPresent:  []string{"pub-pol"},
			wantOmitted:  []string{"secret-pol"},
			controlCheck: "secret-pol",
		},
		{
			name:         "show security nat source pool denies cgn-pool1, keeps pub-pool1",
			class:        "deny-cgn-pool",
			line:         "show security nat source pool ",
			cfgMode:      false,
			wantPresent:  []string{"pub-pool1"},
			wantOmitted:  []string{"cgn-pool1"},
			controlCheck: "cgn-pool1",
		},
		{
			name:         "show route instance denies secret-vrf, keeps pub-vrf",
			class:        "deny-secret-vrf",
			line:         "show route instance ",
			cfgMode:      false,
			wantPresent:  []string{"pub-vrf"},
			wantOmitted:  []string{"secret-vrf"},
			controlCheck: "secret-vrf",
		},
		{
			name:         "show route table denies secret-vrf tables, keeps inet.0 and pub-vrf",
			class:        "deny-secret-vrf",
			line:         "show route table ",
			cfgMode:      false,
			wantPresent:  []string{"inet.0", "pub-vrf.inet.0"},
			wantOmitted:  []string{"secret-vrf.inet.0", "secret-vrf.inet6.0"},
			controlCheck: "secret-vrf.inet.0",
		},
		{
			name:         "show security screen ids-option denies secret-scr, keeps pub-scr",
			class:        "deny-secret-scr",
			line:         "show security screen ids-option ",
			cfgMode:      false,
			wantPresent:  []string{"pub-scr"},
			wantOmitted:  []string{"secret-scr"},
			controlCheck: "secret-scr",
		},
		{
			name:         "monitor traffic interface denies fxp0, keeps ge-0/0/0",
			class:        "deny-fxp0",
			line:         "monitor traffic interface ",
			cfgMode:      false,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0"},
			controlCheck: "fxp0",
		},
		{
			name:         "test policy from-zone denies mgmt, keeps trust",
			class:        "deny-mgmt-zone",
			line:         "test policy from-zone ",
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt"},
			controlCheck: "mgmt",
		},
		{
			name:         "ping routing-instance denies secret-vrf, keeps pub-vrf",
			class:        "deny-secret-vrf",
			line:         "ping 192.0.2.1 routing-instance ",
			cfgMode:      false,
			wantPresent:  []string{"pub-vrf"},
			wantOmitted:  []string{"secret-vrf"},
			controlCheck: "secret-vrf",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := doComplete14144(t, s, "open-view", tc.line, tc.cfgMode)
			if !hasCand14144(ctrl, tc.controlCheck) {
				t.Fatalf("control open-view %q missing %q (got %v); test would be vacuous", tc.line, tc.controlCheck, ctrl.Candidates)
			}
			resp := doComplete14144(t, s, tc.class, tc.line, tc.cfgMode)
			for _, want := range tc.wantPresent {
				if !hasCand14144(resp, want) {
					t.Errorf("%s (%s): missing allowed sibling %q in %v", tc.class, tc.line, want, resp.Candidates)
				}
			}
			for _, secret := range tc.wantOmitted {
				if hasCand14144(resp, secret) {
					t.Errorf("%s (%s): leaked denied candidate %q in %v", tc.class, tc.line, secret, resp.Candidates)
				}
			}
		})
	}
}

// TestCompletePerCandidateR2Findings19371 exercises the R2 gRPC regressions
// end-to-end: term-bearing custom applications, $-anchored deny-commands under
// `show configuration groups <g> ...`, and `show security match-policies`
// (including reversed Options order).
func TestCompletePerCandidateR2Findings19371(t *testing.T) {
	s := complete19371Server(t)

	// Finding #1: term-bearing custom app denied by $-anchored parent regex.
	for _, line := range []string{
		"set applications application ",
		"set applications application-set ",
		"set security policies from-zone trust to-zone untrust policy pub-pol match application ",
	} {
		ctrl := doComplete14144(t, s, "open-view", line, true)
		if !hasCand14144(ctrl, "term-secret") {
			t.Fatalf("control %q missing term-secret (got %v); vacuous", line, ctrl.Candidates)
		}
		resp := doComplete14144(t, s, "deny-term-app", line, true)
		blob := respBlob19371(resp)
		for _, secret := range []string{"term-secret", "term-secret-t1", "SECRET-TERM-APP-DESC"} {
			if strings.Contains(blob, secret) {
				t.Errorf("deny-term-app (%q) leaked %q in candidates=%v descriptions=%v", line, secret, resp.Candidates, resp.Descriptions)
			}
		}
	}

	// Finding #4: $-anchored deny-commands "^show configuration security$"
	// must block `show configuration groups g1 security zones security-zone `.
	ctrlGrp := doComplete14144(t, s, "open-view", "show configuration groups g1 security zones security-zone ", false)
	if !hasCand14144(ctrlGrp, "trust") {
		t.Fatalf("control show configuration groups missing trust (got %v); vacuous", ctrlGrp.Candidates)
	}
	respGrp := doComplete14144(t, s, "deny-show-cfg-sec-exact", "show configuration groups g1 security zones security-zone ", false)
	if len(respGrp.Candidates) != 0 {
		t.Errorf("deny-show-cfg-sec-exact leaked under groups: %v", respGrp.Candidates)
	}

	// Finding #6: show security match-policies denied when ^security policies denied.
	for _, line := range []string{
		"show security match-policies from-zone ",
		"show security match-policies ingress-interface ",
	} {
		ctrl := doComplete14144(t, s, "open-view", line, false)
		if !hasCand14144(ctrl, "trust") && !hasCand14144(ctrl, "ge-0/0/0") {
			t.Fatalf("control %q vacuous: %v", line, ctrl.Candidates)
		}
		resp := doComplete14144(t, s, "deny-policies-root", line, false)
		for _, leaked := range []string{"trust", "untrust", "mgmt", "ge-0/0/0", "fxp0"} {
			if hasCand14144(resp, leaked) {
				t.Errorf("deny-policies-root (%q) leaked %q: %v", line, leaked, resp.Candidates)
			}
		}
	}

	// Finding #7: reversed Options order `to-zone untrust from-zone ` omits
	// trust under deny ^security policies from-zone trust to-zone untrust.
	revLine := "show security match-policies to-zone untrust from-zone "
	ctrlRev := doComplete14144(t, s, "open-view", revLine, false)
	if !hasCand14144(ctrlRev, "trust") || !hasCand14144(ctrlRev, "mgmt") {
		t.Fatalf("control %q missing trust/mgmt (got %v); vacuous", revLine, ctrlRev.Candidates)
	}
	respRev := doComplete14144(t, s, "deny-trust-untrust-pair", revLine, false)
	if hasCand14144(respRev, "trust") {
		t.Errorf("deny-trust-untrust-pair (%q) leaked trust: %v", revLine, respRev.Candidates)
	}
	if !hasCand14144(respRev, "mgmt") {
		t.Errorf("deny-trust-untrust-pair (%q) over-denied mgmt: %v", revLine, respRev.Candidates)
	}

	// R3: $-anchored intermediate allow-commands must not leak deeper live
	// zone candidates; bare allow-commands "^show configuration$" still allows
	// them; deny "^show configuration security$" + allow exception on trust
	// allows trust and omits mgmt/untrust.
	zoneShowLine := "show configuration security zones security-zone "
	respMid := doComplete14144(t, s, "allow-show-cfg-zone-exact", zoneShowLine, false)
	midBlob := respBlob19371(respMid)
	for _, secret := range []string{"trust", "untrust", "mgmt", "SECRET-MGMT-ZONE-DESC", "PUBLIC-TRUST-DESC"} {
		if strings.Contains(midBlob, secret) {
			t.Errorf("allow-show-cfg-zone-exact leaked %q in candidates=%v descriptions=%v", secret, respMid.Candidates, respMid.Descriptions)
		}
	}
	respBare := doComplete14144(t, s, "allow-show-cfg-bare", zoneShowLine, false)
	if !hasCand14144(respBare, "trust") || !hasCand14144(respBare, "mgmt") {
		t.Errorf("allow-show-cfg-bare over-denied zone candidates: %v", respBare.Candidates)
	}
	respExc := doComplete14144(t, s, "deny-show-cfg-sec-except-trust", zoneShowLine, false)
	if !hasCand14144(respExc, "trust") {
		t.Errorf("deny-show-cfg-sec-except-trust over-denied allowed exception trust: %v", respExc.Candidates)
	}
	if hasCand14144(respExc, "mgmt") || hasCand14144(respExc, "untrust") {
		t.Errorf("deny-show-cfg-sec-except-trust leaked non-exception zones: %v", respExc.Candidates)
	}
}
