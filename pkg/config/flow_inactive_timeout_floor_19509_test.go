package config

import (
	"strconv"
	"strings"
	"testing"
)

// #19509: `flow-inactive-timeout` accepted positive values below the userspace
// BPF session-counter mirror refresh cadence (10s nominal / 13s 2x-HA + 1s
// daemon poll = 14s, giving runtime-derived floor MinFlowInactiveTimeoutSeconds
// = 15s). Any value in 1..14s (especially <= 10s) caused FlowTracker to expire
// continuously active flows as idle on every mirror refresh cycle.
//
// Three layers share MinFlowInactiveTimeoutSeconds:
//   - setSchema (ValidateFlowInactiveTimeout): strict operator commit rejects
//     1..14, <0, >u32max while accepting 0 (default 15s) and 15..u32max.
//   - validateFlowExportSecondsStrict: compiler-side defense-in-depth for
//     direct CompileConfig callers; downgraded to cfg.Warnings under
//     CompileConfigLenient (#1960 no-brick for persisted/peer-synced configs).
//   - flowexport.inactiveSecondsToDuration: consumer backstop (1..14 -> 15s).

func flowInactiveCmds19509(family, seconds string) []string {
	return []string{
		"set services flow-monitoring " + family + " template t flow-inactive-timeout " + seconds,
		"set forwarding-options sampling instance s input rate 1000",
		"set forwarding-options sampling instance s family inet output flow-server 10.0.0.1 port 2055 " + family + " template t",
	}
}

func flowInactiveHier19509(family, seconds string) string {
	return `services {
    flow-monitoring {
        ` + family + ` { template t { flow-inactive-timeout ` + seconds + `; } }
    }
}
forwarding-options {
    sampling {
        instance s {
            input { rate 1000; }
            family inet {
                output {
                    flow-server 10.0.0.1 { port 2055; ` + family + ` { template t; } }
                }
            }
        }
    }
}`
}

func parseHierTree19509(t *testing.T, text string) *ConfigTree {
	t.Helper()
	tree, errs := NewParser(text).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse hierarchical config: %v", errs)
	}
	return tree
}

func TestFlowInactiveTimeoutFloor_SchemaValidate_19509(t *testing.T) {
	if MinFlowInactiveTimeoutSeconds != 15 {
		t.Fatalf("MinFlowInactiveTimeoutSeconds = %d, want 15", MinFlowInactiveTimeoutSeconds)
	}
	for _, family := range []string{"version9", "version-ipfix"} {
		for _, bad := range []string{"-1", "1", "5", "10", "14", "4294967296", "notanint"} {
			flatTree := buildTreeFromSet(t, []string{
				"set services flow-monitoring " + family + " template t flow-inactive-timeout " + bad,
			})
			if err := SchemaValidate(flatTree); err == nil {
				t.Errorf("%s flat: SchemaValidate accepted flow-inactive-timeout %s; want reject", family, bad)
			}
			hierTree := parseHierTree19509(t, `services { flow-monitoring { `+family+` { template t { flow-inactive-timeout `+bad+`; } } } }`)
			if err := SchemaValidate(hierTree); err == nil {
				t.Errorf("%s hier: SchemaValidate accepted flow-inactive-timeout %s; want reject", family, bad)
			}
		}
		for _, good := range []string{"0", "15", "16", "30", "4294967295"} {
			flatTree := buildTreeFromSet(t, []string{
				"set services flow-monitoring " + family + " template t flow-inactive-timeout " + good,
			})
			if err := SchemaValidate(flatTree); err != nil {
				t.Errorf("%s flat: SchemaValidate rejected valid flow-inactive-timeout %s: %v", family, good, err)
			}
			hierTree := parseHierTree19509(t, `services { flow-monitoring { `+family+` { template t { flow-inactive-timeout `+good+`; } } } }`)
			if err := SchemaValidate(hierTree); err != nil {
				t.Errorf("%s hier: SchemaValidate rejected valid flow-inactive-timeout %s: %v", family, good, err)
			}
		}
	}
}

func TestFlowInactiveTimeoutFloor_CompileStrictAndLenient_19509(t *testing.T) {
	for _, family := range []string{"version9", "version-ipfix"} {
		for _, bad := range []string{"1", "5", "10", "14"} {
			// Strict CompileConfig (flat + hierarchical) must reject naming the leaf and floor.
			for _, tc := range []struct {
				shape string
				tree  *ConfigTree
			}{
				{"flat", buildTreeFromSet(t, flowInactiveCmds19509(family, bad))},
				{"hier", parseHierTree19509(t, flowInactiveHier19509(family, bad))},
			} {
				_, err := CompileConfig(tc.tree)
				if err == nil {
					t.Fatalf("%s %s: CompileConfig accepted flow-inactive-timeout %s; want reject", family, tc.shape, bad)
				}
				for _, want := range []string{"flow-monitoring", family, "flow-inactive-timeout", bad, strconv.FormatInt(MinFlowInactiveTimeoutSeconds, 10)} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("%s %s (%s): error %q missing %q", family, tc.shape, bad, err.Error(), want)
					}
				}
			}

			// Lenient load / peer-sync (#1960) must warn without bricking boot.
			cfg, err := CompileConfigLenient(buildTreeFromSet(t, flowInactiveCmds19509(family, bad)))
			if err != nil {
				t.Fatalf("%s: CompileConfigLenient must NOT hard-reject %s: %v", family, bad, err)
			}
			warned := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "flow-inactive-timeout") && strings.Contains(w, "below the minimum") {
					warned = true
					break
				}
			}
			if !warned {
				t.Errorf("%s (%s): CompileConfigLenient missing below-floor warning; warnings=%v", family, bad, cfg.Warnings)
			}
		}

		// Overflow on flow-inactive-timeout must report the disjoint range "0 or 15-<MaxDurationSeconds>".
		overflow := strconv.FormatInt(MaxDurationSeconds+1, 10)
		_, overErr := CompileConfig(buildTreeFromSet(t, flowInactiveCmds19509(family, overflow)))
		if overErr == nil {
			t.Fatalf("%s: CompileConfig accepted overflow flow-inactive-timeout %s", family, overflow)
		}
		wantRange := "0 or " + strconv.FormatInt(MinFlowInactiveTimeoutSeconds, 10) + "-" + strconv.FormatInt(MaxDurationSeconds, 10)
		if !strings.Contains(overErr.Error(), wantRange) {
			t.Errorf("%s: overflow error %q missing disjoint range %q", family, overErr.Error(), wantRange)
		}

		// Valid boundary and sentinel values must compile cleanly on strict path.
		for _, good := range []string{"0", "15", "30", strconv.FormatInt(MaxDurationSeconds, 10)} {
			for _, tc := range []struct {
				shape string
				tree  *ConfigTree
			}{
				{"flat", buildTreeFromSet(t, flowInactiveCmds19509(family, good))},
				{"hier", parseHierTree19509(t, flowInactiveHier19509(family, good))},
			} {
				if _, err := CompileConfig(tc.tree); err != nil {
					t.Errorf("%s %s: CompileConfig rejected valid flow-inactive-timeout %s: %v", family, tc.shape, good, err)
				}
			}
		}
	}
}
