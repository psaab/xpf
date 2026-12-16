package config

import (
	"strings"
	"testing"
)

// TestNamelessBridgeTermsNeutralizedAndAlarmed20454 proves #20454:
// packed nameless terms under `firewall family bridge` and
// `firewall family ethernet-switching` (#19575) must be neutralized on tolerant
// load into an unconstrained discard placeholder at their authored ordinal (ahead
// of any later accept term) and reported by NamelessTermAlarmWarnings17257,
// while strict commit continues to reject them.
func TestNamelessBridgeTermsNeutralizedAndAlarmed20454(t *testing.T) {
	for _, fam := range []string{"bridge", "ethernet-switching"} {
		t.Run(fam, func(t *testing.T) {
			text := `firewall {
    family ` + fam + ` {
        filter l2-in {
            term { }
            term allow-rest {
                then { accept; }
            }
        }
    }
}
`
			tree, perrs := NewParser(text).Parse()
			if len(perrs) > 0 {
				t.Fatalf("Parse: %v", perrs)
			}
			// Strict commit must reject the nameless term.
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("expected strict CompileConfig to reject nameless %s term", fam)
			}
			// Tolerant load must retain an unconstrained discard placeholder at ordinal 0.
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient: %v", err)
			}
			f := cfg.Firewall.FiltersBridge["l2-in"]
			if f == nil {
				t.Fatalf("missing FiltersBridge[l2-in]")
			}
			if len(f.Terms) < 2 {
				t.Fatalf("expected >= 2 terms (placeholder + allow-rest), got %d: %+v", len(f.Terms), f.Terms)
			}
			first := f.Terms[0]
			if !first.nameless || first.Action != FilterActionDiscard {
				t.Fatalf("term[0] = %+v, want nameless=true Action=discard at authored ordinal 0", first)
			}
			if !firewallTermFromUnconstrained(first) {
				t.Fatalf("placeholder term[0] must be unconstrained discard, got %+v", first)
			}
			if f.Terms[1].Name != "allow-rest" || f.Terms[1].Action != FilterActionAccept {
				t.Fatalf("term[1] = %+v, want allow-rest accept after placeholder", f.Terms[1])
			}

			// Persistent alarm must report the retained bridge nameless term.
			alarms := NamelessTermAlarmWarnings17257(cfg)
			found := false
			for _, a := range alarms {
				if strings.Contains(a, "l2-in") && strings.Contains(a, "bridge") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("NamelessTermAlarmWarnings17257 = %v, want bridge alarm naming l2-in", alarms)
			}
		})
	}
}
