package config

import (
	"reflect"
	"strings"
	"testing"
)

// #19194: doubly-elided `security zones functional-zone management { ... }`
// compiled identically to an EMPTY config because `(zones, functional-zone)`
// was not admitted to compactNormalizeInScope. These cells pin the #8938
// braced-vs-elided matrix with an explicit EMPTY row so SAME is non-vacuous.

func TestFunctionalZoneManagementElision19194(t *testing.T) {
	const baseIf = `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } } } `

	compileAll := func(t *testing.T, src string) (*Config, *Config) {
		t.Helper()
		tr, perrs := NewParser(src).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse(%q): %v", src, perrs)
		}
		if err := SchemaValidate(tr); err != nil {
			t.Fatalf("SchemaValidate(%q): %v", src, err)
		}
		strictCfg, err := CompileConfig(tr)
		if err != nil {
			t.Fatalf("CompileConfig(%q): %v", src, err)
		}
		trL, _ := NewParser(src).Parse()
		lenientCfg, err := CompileConfigLenient(trL)
		if err != nil {
			t.Fatalf("CompileConfigLenient(%q): %v", src, err)
		}
		return strictCfg, lenientCfg
	}

	// EMPTY row: no functional-zone configured at all.
	emptyStrict, emptyLenient := compileAll(t, baseIf)
	if z := emptyStrict.Security.Zones["management"]; z != nil {
		t.Fatalf("EMPTY strict row unexpectedly compiled management zone: %+v", z)
	}
	if z := emptyLenient.Security.Zones["management"]; z != nil {
		t.Fatalf("EMPTY lenient row unexpectedly compiled management zone: %+v", z)
	}

	bracedSrc := baseIf + `security { zones { functional-zone management { interfaces { ge-0/0/0.0; } host-inbound-traffic { system-services { ssh; ping; } } description mgmt-zone; } } }`
	bracedStrict, bracedLenient := compileAll(t, bracedSrc)
	bracedZone := bracedStrict.Security.Zones["management"]
	if bracedZone == nil || !bracedZone.Functional {
		t.Fatalf("braced row did not compile functional management zone: %+v", bracedZone)
	}
	if !reflect.DeepEqual(bracedZone.Interfaces, []string{"ge-0/0/0.0"}) {
		t.Fatalf("braced interfaces = %v, want [ge-0/0/0.0]", bracedZone.Interfaces)
	}
	if bracedZone.Description != "mgmt-zone" {
		t.Fatalf("braced description = %q, want mgmt-zone", bracedZone.Description)
	}

	elidedSpellings := []struct {
		name string
		src  string
	}{
		{
			name: "doubly-elided management header",
			src:  baseIf + `security zones functional-zone management { interfaces { ge-0/0/0.0; } host-inbound-traffic { system-services { ssh; ping; } } description mgmt-zone; }`,
		},
		{
			name: "doubly-elided functional-zone block",
			src:  baseIf + `security zones functional-zone { management { interfaces { ge-0/0/0.0; } host-inbound-traffic { system-services { ssh; ping; } } description mgmt-zone; } }`,
		},
		{
			name: "singly-elided zones functional-zone management",
			src:  baseIf + `security { zones functional-zone management { interfaces { ge-0/0/0.0; } host-inbound-traffic { system-services { ssh; ping; } } description mgmt-zone; } }`,
		},
		{
			name: "singly-elided security zones",
			src:  baseIf + `security zones { functional-zone management { interfaces { ge-0/0/0.0; } host-inbound-traffic { system-services { ssh; ping; } } description mgmt-zone; } }`,
		},
	}

	for _, tc := range elidedSpellings {
		t.Run(tc.name, func(t *testing.T) {
			gotStrict, gotLenient := compileAll(t, tc.src)
			gotZone := gotStrict.Security.Zones["management"]
			if gotZone == nil {
				t.Fatalf("elided spelling compiled to EMPTY (management zone lost; #19194)")
			}
			if !reflect.DeepEqual(gotZone, bracedZone) {
				t.Fatalf("strict management zone mismatch:\n got: %+v\nwant: %+v", gotZone, bracedZone)
			}
			if !reflect.DeepEqual(gotLenient.Security.Zones["management"], bracedLenient.Security.Zones["management"]) {
				t.Fatalf("lenient management zone mismatch:\n got: %+v\nwant: %+v",
					gotLenient.Security.Zones["management"], bracedLenient.Security.Zones["management"])
			}
		})
	}

	// Negative control: closed-world validation still rejects an unknown child
	// inside the doubly-elided functional-zone management block.
	t.Run("doubly-elided unknown child refused", func(t *testing.T) {
		badSrc := baseIf + `security zones functional-zone management { bogus-knob 1; }`
		tr, perrs := NewParser(badSrc).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse: %v", perrs)
		}
		if err := SchemaValidate(tr); err == nil {
			t.Fatal("SchemaValidate accepted unknown child bogus-knob inside doubly-elided functional-zone management")
		}
	})
}

// TestDepth2MeasuredSamePairs19194_19201 measures every pair that entered the
// #8929 depth-2 un-admitted population since wantPopulation=30, comparing
// fully-braced vs doubly-elided against an explicit EMPTY row so every SAME
// verdict is non-vacuous.
func TestDepth2MeasuredSamePairs19194_19201(t *testing.T) {
	compileStrict := func(t *testing.T, src string) *Config {
		t.Helper()
		tr, perrs := NewParser(src).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse(%q): %v", src, perrs)
		}
		if err := SchemaValidate(tr); err != nil {
			t.Fatalf("SchemaValidate(%q): %v", src, err)
		}
		cfg, err := CompileConfig(tr)
		if err != nil {
			t.Fatalf("CompileConfig(%q): %v", src, err)
		}
		return cfg
	}

	cases := []struct {
		pair   string
		empty  string
		braced string
		elided string
		read   func(*Config) string
	}{
		{
			pair:   "alg pptp",
			empty:  ``,
			braced: `security { alg { pptp { disable; } } }`,
			elided: `security alg pptp { disable; }`,
			read: func(c *Config) string {
				if c.Security.ALG.PPTPDisable {
					return "pptp-disable=true"
				}
				return "pptp-disable=false"
			},
		},
		{
			pair:   "ntp peer",
			empty:  ``,
			braced: `system { ntp { peer 192.0.2.1 { prefer; } } }`,
			elided: `system ntp peer 192.0.2.1 { prefer; }`,
			read: func(c *Config) string {
				opt := c.System.NTPPeerOptions["192.0.2.1"]
				prefer := "false"
				if opt.Prefer {
					prefer = "true"
				}
				return strings.Join(c.System.NTPPeers, ",") + "|prefer=" + prefer
			},
		},
		{
			pair:   "ntp authentication-key",
			empty:  ``,
			braced: `system { ntp { authentication-key 1 { type md5; value secret; } } }`,
			elided: `system ntp authentication-key 1 { type md5; value secret; }`,
			read: func(c *Config) string {
				for _, w := range c.Warnings {
					if strings.Contains(w, "authentication-key") {
						return "advisory:authentication-key"
					}
				}
				return "no-advisory"
			},
		},
		{
			pair:   "syslog archive",
			empty:  ``,
			braced: `system { syslog { archive { size 100k; files 5; } } }`,
			elided: `system syslog archive { size 100k; files 5; }`,
			read: func(c *Config) string {
				for _, w := range c.Warnings {
					if strings.Contains(w, "archive") {
						return "advisory:archive"
					}
				}
				return "no-advisory"
			},
		},
		{
			pair:   "syslog console",
			empty:  ``,
			braced: `system { syslog { console { any error; structured-data; } } }`,
			elided: `system syslog console { any error; structured-data; }`,
			read: func(c *Config) string {
				hasConsole := false
				hasStructuredData := false
				for _, w := range c.Warnings {
					if strings.Contains(w, "console") {
						hasConsole = true
					}
					if strings.Contains(w, "structured-data") {
						hasStructuredData = true
					}
				}
				if hasConsole && hasStructuredData {
					return "advisory:console+structured-data"
				}
				if hasConsole {
					return "advisory:console-only"
				}
				return "no-advisory"
			},
		},
		{
			pair:   "syslog time-format",
			empty:  ``,
			braced: `system { syslog { time-format { year; } } }`,
			elided: `system syslog time-format { year; }`,
			read: func(c *Config) string {
				for _, w := range c.Warnings {
					if strings.Contains(w, "time-format") {
						return "advisory:time-format"
					}
				}
				return "no-advisory"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.pair, func(t *testing.T) {
			emptyVal := tc.read(compileStrict(t, tc.empty))
			bracedVal := tc.read(compileStrict(t, tc.braced))
			elidedVal := tc.read(compileStrict(t, tc.elided))
			if bracedVal == emptyVal {
				t.Fatalf("vacuous probe for %q: braced (%q) == empty (%q)", tc.pair, bracedVal, emptyVal)
			}
			if elidedVal != bracedVal {
				t.Fatalf("%q diverged: elided=%q, braced=%q (empty=%q)", tc.pair, elidedVal, bracedVal, emptyVal)
			}
		})
	}
}
