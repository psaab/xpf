package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// #19371: CLI twin of grpcapi's per-candidate completion authorization tests.
// Proves completeForHelp and cliCompleter.Do (TAB) omit denied object names,
// descriptions, and CIDRs under instance-level deny-configuration /
// allow-configuration / deny-commands rules at home cursors, cross-hierarchy
// cursors, groups cursors, and operational DynamicFn slots while keeping
// allowed sibling candidates offered.

const completion19371Config = `system {
    login {
        class deny-mgmt-zone {
            permissions [ view configure control trace ];
            deny-configuration "^security zones security-zone mgmt";
        }
        class deny-fxp0 {
            permissions [ view configure control trace ];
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
            permissions [ view configure control ];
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
            permissions [ view configure control trace ];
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

func completion19371Store(t *testing.T) *configstore.Store {
	t.Helper()
	st := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := st.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := st.LoadOverride(completion19371Config); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := st.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	st.ExitConfigure()
	return st
}

func completion19371CLI(t *testing.T, class string, configMode bool) (*CLI, *cliCompleter) {
	t.Helper()
	st := completion19371Store(t)
	if configMode {
		if err := st.EnterConfigureSession(localConfigSessionID); err != nil {
			t.Fatalf("EnterConfigureSession: %v", err)
		}
	}
	c := &CLI{store: st, userClass: class}
	return c, &cliCompleter{cli: c}
}

func candsBlob19371(cands []completionCandidate) string {
	parts := make([]string, 0, len(cands)*2)
	for _, c := range cands {
		parts = append(parts, c.name, c.desc)
	}
	return strings.Join(parts, " ")
}

func TestCompletionPerCandidateHomeAndCrossHierarchy19371(t *testing.T) {
	cases := []struct {
		name         string
		class        string
		words        []string
		cfgMode      bool
		wantPresent  []string
		wantOmitted  []string
		controlCheck string
	}{
		{
			name:         "config set security-zone denies mgmt and desc, keeps trust",
			class:        "deny-mgmt-zone",
			words:        []string{"set", "security", "zones", "security-zone"},
			cfgMode:      true,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "op show configuration security-zone denies mgmt and desc, keeps trust",
			class:        "deny-mgmt-zone",
			words:        []string{"show", "configuration", "security", "zones", "security-zone"},
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "config set interfaces denies fxp0 and desc, keeps ge-0/0/0",
			class:        "deny-fxp0",
			words:        []string{"set", "interfaces"},
			cfgMode:      true,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0", "SECRET-FXP0-DESC"},
			controlCheck: "fxp0",
		},
		{
			name:         "config set interfaces unit denies unit 1 and desc, keeps unit 0",
			class:        "deny-ge0-unit1",
			words:        []string{"set", "interfaces", "ge-0/0/0", "unit"},
			cfgMode:      true,
			wantPresent:  []string{"0"},
			wantOmitted:  []string{"1", "UNIT1-SECRET-DESC"},
			controlCheck: "1",
		},
		{
			name:         "config set nat source pool denies cgn-pool1, keeps pub-pool1",
			class:        "deny-cgn-pool",
			words:        []string{"set", "security", "nat", "source", "pool"},
			cfgMode:      true,
			wantPresent:  []string{"pub-pool1"},
			wantOmitted:  []string{"cgn-pool1"},
			controlCheck: "cgn-pool1",
		},
		{
			name:         "cross-hierarchy policy source-address with deny global address-book omits names and CIDRs",
			class:        "deny-global-ab",
			words:        []string{"set", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "pub-pol", "match", "source-address"},
			cfgMode:      true,
			wantPresent:  []string{"any", "any-ipv4", "any-ipv6"},
			wantOmitted:  []string{"web-net", "db-net", "203.0.113.0/24", "198.51.100.0/24"},
			controlCheck: "db-net",
		},
		{
			name:         "cross-hierarchy policy source-address with deny db-net omits db-net/CIDR, keeps web-net",
			class:        "deny-db-net",
			words:        []string{"set", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "pub-pol", "match", "source-address"},
			cfgMode:      true,
			wantPresent:  []string{"web-net", "any"},
			wantOmitted:  []string{"db-net", "198.51.100.0/24"},
			controlCheck: "db-net",
		},
		{
			name:         "cross-hierarchy policy from-zone denies mgmt, keeps trust/untrust",
			class:        "deny-mgmt-zone",
			words:        []string{"set", "security", "policies", "from-zone"},
			cfgMode:      true,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "cross-hierarchy OSPF interface denies fxp0, keeps ge-0/0/0",
			class:        "deny-fxp0",
			words:        []string{"set", "protocols", "ospf", "area", "0.0.0.0", "interface"},
			cfgMode:      true,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0", "SECRET-FXP0-DESC"},
			controlCheck: "fxp0",
		},
		{
			name:         "cross-hierarchy policy application denies secret-app, keeps pub-app",
			class:        "deny-secret-app",
			words:        []string{"set", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "pub-pol", "match", "application"},
			cfgMode:      true,
			wantPresent:  []string{"pub-app", "junos-http", "any"},
			wantOmitted:  []string{"secret-app", "SECRET-APP-DESC"},
			controlCheck: "secret-app",
		},
		{
			name:         "groups unwrapped cursor denies mgmt, keeps trust",
			class:        "deny-mgmt-zone",
			words:        []string{"set", "groups", "g1", "security", "zones", "security-zone"},
			cfgMode:      true,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "allow ^security + deny mgmt zone omits mgmt, keeps trust",
			class:        "allow-sec-deny-mgmt",
			words:        []string{"set", "security", "policies", "from-zone"},
			cfgMode:      true,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "narrow allowlist (policies | trust zone) offers trust only",
			class:        "allow-pol-and-trust",
			words:        []string{"set", "security", "policies", "from-zone"},
			cfgMode:      true,
			wantPresent:  []string{"trust"},
			wantOmitted:  []string{"mgmt", "untrust", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "dollar-anchored deny ^security zones$ with allow trust exception offers trust only",
			class:        "deny-zones-except-trust",
			words:        []string{"set", "security", "policies", "from-zone"},
			cfgMode:      true,
			wantPresent:  []string{"trust"},
			wantOmitted:  []string{"mgmt", "untrust", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
		{
			name:         "show configuration deny-commands per-candidate denies mgmt, keeps trust",
			class:        "deny-show-cfg-mgmt",
			words:        []string{"show", "configuration", "security", "zones", "security-zone"},
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt", "SECRET-MGMT-ZONE-DESC"},
			controlCheck: "mgmt",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			openCLI, _ := completion19371CLI(t, "open-view", tc.cfgMode)
			ctrl := openCLI.completeForHelp(tc.words, "")
			if !hasCandNamed(ctrl, tc.controlCheck) {
				t.Fatalf("control open-view %v missing %q (got %v); test would be vacuous", tc.words, tc.controlCheck, candNames(ctrl))
			}

			c, _ := completion19371CLI(t, tc.class, tc.cfgMode)
			got := c.completeForHelp(tc.words, "")
			blob := candsBlob19371(got)
			for _, want := range tc.wantPresent {
				if !hasCandNamed(got, want) {
					t.Errorf("%s (%v): missing allowed sibling %q in %v", tc.class, tc.words, want, candNames(got))
				}
			}
			for _, secret := range tc.wantOmitted {
				if strings.Contains(blob, secret) {
					t.Errorf("%s (%v): leaked denied token %q in %v", tc.class, tc.words, secret, got)
				}
			}
		})
	}
}

func TestCompletionPerCandidateOperationalDynamicFns19371(t *testing.T) {
	cases := []struct {
		name         string
		class        string
		words        []string
		cfgMode      bool
		wantPresent  []string
		wantOmitted  []string
		controlCheck string
	}{
		{
			name:         "show interfaces denies fxp0, keeps ge-0/0/0",
			class:        "deny-fxp0",
			words:        []string{"show", "interfaces"},
			cfgMode:      false,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0"},
			controlCheck: "fxp0",
		},
		{
			name:         "config-mode run show interfaces denies fxp0, keeps ge-0/0/0",
			class:        "deny-fxp0",
			words:        []string{"run", "show", "interfaces"},
			cfgMode:      true,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0"},
			controlCheck: "fxp0",
		},
		{
			name:         "show interfaces deny-commands ^show interfaces fxp0 omits fxp0",
			class:        "deny-show-if-fxp0",
			words:        []string{"show", "interfaces"},
			cfgMode:      false,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0"},
			controlCheck: "fxp0",
		},
		{
			name:         "show security zones denies mgmt, keeps trust/untrust",
			class:        "deny-mgmt-zone",
			words:        []string{"show", "security", "zones"},
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt"},
			controlCheck: "mgmt",
		},
		{
			name:         "show security policies from-zone denies mgmt, keeps trust/untrust",
			class:        "deny-mgmt-zone",
			words:        []string{"show", "security", "policies", "from-zone"},
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt"},
			controlCheck: "mgmt",
		},
		{
			name:         "show security policies policy denies secret-pol, keeps pub-pol",
			class:        "deny-secret-pol",
			words:        []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"},
			cfgMode:      false,
			wantPresent:  []string{"pub-pol"},
			wantOmitted:  []string{"secret-pol"},
			controlCheck: "secret-pol",
		},
		{
			name:         "show security nat source pool denies cgn-pool1, keeps pub-pool1",
			class:        "deny-cgn-pool",
			words:        []string{"show", "security", "nat", "source", "pool"},
			cfgMode:      false,
			wantPresent:  []string{"pub-pool1"},
			wantOmitted:  []string{"cgn-pool1"},
			controlCheck: "cgn-pool1",
		},
		{
			name:         "show route instance denies secret-vrf, keeps pub-vrf",
			class:        "deny-secret-vrf",
			words:        []string{"show", "route", "instance"},
			cfgMode:      false,
			wantPresent:  []string{"pub-vrf"},
			wantOmitted:  []string{"secret-vrf"},
			controlCheck: "secret-vrf",
		},
		{
			name:         "show route table denies secret-vrf tables, keeps inet.0 and pub-vrf",
			class:        "deny-secret-vrf",
			words:        []string{"show", "route", "table"},
			cfgMode:      false,
			wantPresent:  []string{"inet.0", "pub-vrf.inet.0"},
			wantOmitted:  []string{"secret-vrf.inet.0", "secret-vrf.inet6.0"},
			controlCheck: "secret-vrf.inet.0",
		},
		{
			name:         "show security screen ids-option denies secret-scr, keeps pub-scr",
			class:        "deny-secret-scr",
			words:        []string{"show", "security", "screen", "ids-option"},
			cfgMode:      false,
			wantPresent:  []string{"pub-scr"},
			wantOmitted:  []string{"secret-scr"},
			controlCheck: "secret-scr",
		},
		{
			name:         "monitor traffic interface denies fxp0, keeps ge-0/0/0",
			class:        "deny-fxp0",
			words:        []string{"monitor", "traffic", "interface"},
			cfgMode:      false,
			wantPresent:  []string{"ge-0/0/0", "ge-0/0/1"},
			wantOmitted:  []string{"fxp0"},
			controlCheck: "fxp0",
		},
		{
			name:         "test policy from-zone denies mgmt, keeps trust",
			class:        "deny-mgmt-zone",
			words:        []string{"test", "policy", "from-zone"},
			cfgMode:      false,
			wantPresent:  []string{"trust", "untrust"},
			wantOmitted:  []string{"mgmt"},
			controlCheck: "mgmt",
		},
		{
			name:         "ping routing-instance denies secret-vrf, keeps pub-vrf",
			class:        "deny-secret-vrf",
			words:        []string{"ping", "192.0.2.1", "routing-instance"},
			cfgMode:      false,
			wantPresent:  []string{"pub-vrf"},
			wantOmitted:  []string{"secret-vrf"},
			controlCheck: "secret-vrf",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			openCLI, _ := completion19371CLI(t, "open-view", tc.cfgMode)
			ctrl := openCLI.completeForHelp(tc.words, "")
			if !hasCandNamed(ctrl, tc.controlCheck) {
				t.Fatalf("control open-view %v missing %q (got %v); test would be vacuous", tc.words, tc.controlCheck, candNames(ctrl))
			}

			c, _ := completion19371CLI(t, tc.class, tc.cfgMode)
			got := c.completeForHelp(tc.words, "")
			for _, want := range tc.wantPresent {
				if !hasCandNamed(got, want) {
					t.Errorf("%s (%v): missing allowed sibling %q in %v", tc.class, tc.words, want, candNames(got))
				}
			}
			for _, secret := range tc.wantOmitted {
				if hasCandNamed(got, secret) {
					t.Errorf("%s (%v): leaked denied candidate %q in %v", tc.class, tc.words, secret, candNames(got))
				}
			}
		})
	}
}

// TestCompletionTabDoPerCandidate19371 drives cliCompleter.Do (TAB) directly on
// unique prefixes of denied and allowed instances to prove TAB never completes
// a denied object while still completing its allowed sibling.
func TestCompletionTabDoPerCandidate19371(t *testing.T) {
	_, ccOpen := completion19371CLI(t, "open-view", true)
	lineMgmt := []rune("set security zones security-zone mg")
	if suffixes, _ := ccOpen.Do(lineMgmt, len(lineMgmt)); len(suffixes) == 0 {
		t.Fatalf("open control: TAB on %q returned no suffix (vacuous)", string(lineMgmt))
	}

	_, ccDenyMgmt := completion19371CLI(t, "deny-mgmt-zone", true)
	if suffixes, _ := ccDenyMgmt.Do(lineMgmt, len(lineMgmt)); len(suffixes) != 0 {
		t.Errorf("deny-mgmt-zone TAB leaked suffix %q for denied mgmt zone", suffixes)
	}
	lineTrust := []rune("set security zones security-zone tr")
	if suffixes, _ := ccDenyMgmt.Do(lineTrust, len(lineTrust)); len(suffixes) == 0 {
		t.Errorf("deny-mgmt-zone TAB failed to complete allowed trust zone")
	}

	_, ccDenyFxp0 := completion19371CLI(t, "deny-fxp0", false)
	lineFxp := []rune("show interfaces fx")
	if suffixes, _ := ccDenyFxp0.Do(lineFxp, len(lineFxp)); len(suffixes) != 0 {
		t.Errorf("deny-fxp0 operational TAB leaked suffix %q for denied fxp0", suffixes)
	}
	lineGe := []rune("show interfaces ge-0/0/1")
	if suffixes, _ := ccDenyFxp0.Do(lineGe, len(lineGe)); len(suffixes) == 0 {
		t.Errorf("deny-fxp0 operational TAB failed to complete allowed ge-0/0/1")
	}
}

// TestCompletionPerCandidateR2Findings19371 mirrors gRPC's R2 regression
// tests on the local CLI surface (`completeForHelp`).
func TestCompletionPerCandidateR2Findings19371(t *testing.T) {
	// Finding #1: term-bearing custom app denied by $-anchored parent regex.
	for _, words := range [][]string{
		{"set", "applications", "application"},
		{"set", "applications", "application-set"},
		{"set", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "pub-pol", "match", "application"},
	} {
		openCLI, _ := completion19371CLI(t, "open-view", true)
		ctrl := openCLI.completeForHelp(words, "")
		if !hasCandNamed(ctrl, "term-secret") {
			t.Fatalf("control %v missing term-secret (got %v); vacuous", words, candNames(ctrl))
		}
		c, _ := completion19371CLI(t, "deny-term-app", true)
		got := c.completeForHelp(words, "")
		blob := candsBlob19371(got)
		for _, secret := range []string{"term-secret", "term-secret-t1", "SECRET-TERM-APP-DESC"} {
			if strings.Contains(blob, secret) {
				t.Errorf("deny-term-app (%v) leaked %q in %v", words, secret, got)
			}
		}
	}

	// Finding #4: $-anchored deny-commands "^show configuration security$"
	// must block `show configuration groups g1 security zones security-zone `.
	grpWords := []string{"show", "configuration", "groups", "g1", "security", "zones", "security-zone"}
	openOp, _ := completion19371CLI(t, "open-view", false)
	if ctrl := openOp.completeForHelp(grpWords, ""); !hasCandNamed(ctrl, "trust") {
		t.Fatalf("control show configuration groups missing trust (got %v); vacuous", candNames(ctrl))
	}
	cGrp, _ := completion19371CLI(t, "deny-show-cfg-sec-exact", false)
	if got := cGrp.completeForHelp(grpWords, ""); len(got) != 0 {
		t.Errorf("deny-show-cfg-sec-exact leaked under groups: %v", candNames(got))
	}

	// Finding #6: show security match-policies denied when ^security policies denied.
	for _, words := range [][]string{
		{"show", "security", "match-policies", "from-zone"},
		{"show", "security", "match-policies", "ingress-interface"},
	} {
		ctrl := openOp.completeForHelp(words, "")
		if !hasCandNamed(ctrl, "trust") && !hasCandNamed(ctrl, "ge-0/0/0") {
			t.Fatalf("control %v vacuous: %v", words, candNames(ctrl))
		}
		cPol, _ := completion19371CLI(t, "deny-policies-root", false)
		got := cPol.completeForHelp(words, "")
		for _, leaked := range []string{"trust", "untrust", "mgmt", "ge-0/0/0", "fxp0"} {
			if hasCandNamed(got, leaked) {
				t.Errorf("deny-policies-root (%v) leaked %q: %v", words, leaked, candNames(got))
			}
		}
	}

	// Finding #7: reversed Options order `to-zone untrust from-zone ` omits
	// trust under deny ^security policies from-zone trust to-zone untrust.
	revWords := []string{"show", "security", "match-policies", "to-zone", "untrust", "from-zone"}
	if ctrl := openOp.completeForHelp(revWords, ""); !hasCandNamed(ctrl, "trust") || !hasCandNamed(ctrl, "mgmt") {
		t.Fatalf("control %v missing trust/mgmt (got %v); vacuous", revWords, candNames(ctrl))
	}
	cPair, _ := completion19371CLI(t, "deny-trust-untrust-pair", false)
	gotRev := cPair.completeForHelp(revWords, "")
	if hasCandNamed(gotRev, "trust") {
		t.Errorf("deny-trust-untrust-pair (%v) leaked trust: %v", revWords, candNames(gotRev))
	}
	if !hasCandNamed(gotRev, "mgmt") {
		t.Errorf("deny-trust-untrust-pair (%v) over-denied mgmt: %v", revWords, candNames(gotRev))
	}

	// R3: $-anchored intermediate allow-commands must not leak deeper live
	// zone candidates; bare allow-commands "^show configuration$" still allows
	// them; deny "^show configuration security$" + allow exception on trust
	// allows trust and omits mgmt/untrust.
	zoneShowWords := []string{"show", "configuration", "security", "zones", "security-zone"}
	cMid, _ := completion19371CLI(t, "allow-show-cfg-zone-exact", false)
	gotMid := cMid.completeForHelp(zoneShowWords, "")
	midBlob := candsBlob19371(gotMid)
	for _, secret := range []string{"trust", "untrust", "mgmt", "SECRET-MGMT-ZONE-DESC", "PUBLIC-TRUST-DESC"} {
		if strings.Contains(midBlob, secret) {
			t.Errorf("allow-show-cfg-zone-exact leaked %q in %v", secret, gotMid)
		}
	}
	cBare, _ := completion19371CLI(t, "allow-show-cfg-bare", false)
	gotBare := cBare.completeForHelp(zoneShowWords, "")
	if !hasCandNamed(gotBare, "trust") || !hasCandNamed(gotBare, "mgmt") {
		t.Errorf("allow-show-cfg-bare over-denied zone candidates: %v", candNames(gotBare))
	}
	cExc, _ := completion19371CLI(t, "deny-show-cfg-sec-except-trust", false)
	gotExc := cExc.completeForHelp(zoneShowWords, "")
	if !hasCandNamed(gotExc, "trust") {
		t.Errorf("deny-show-cfg-sec-except-trust over-denied allowed exception trust: %v", candNames(gotExc))
	}
	if hasCandNamed(gotExc, "mgmt") || hasCandNamed(gotExc, "untrust") {
		t.Errorf("deny-show-cfg-sec-except-trust leaked non-exception zones: %v", candNames(gotExc))
	}
}
