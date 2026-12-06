package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/policymatch"
)

// TestMatchPoliciesFunctionalZone19294 pins #19294 on the local CLI surfaces
// (`show security match-policies`, `test policy`, and `show security zones
// detail`): transit queries naming functional-zone management render the
// dedicated functional-zone transit deny (never PERMIT or Default deny),
// `management -> junos-host` stays policy-exempt (HostInboundUnmatched), and
// `show security zones detail` reports the functional zone as host-only.
func TestMatchPoliciesFunctionalZone19294(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure() error = %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 192.168.100.1/24; } } }
}
security {
    zones {
        functional-zone management {
            host-inbound-traffic { system-services { ssh; } }
            interfaces { ge-0/0/2.0; }
        }
        security-zone trust { interfaces { ge-0/0/0.0; } }
        security-zone untrust { interfaces { ge-0/0/1.0; } }
    }
    policies {
        default-policy permit-all;
        from-zone any to-zone any {
            policy wild-allow {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
        from-zone any to-zone junos-host {
            policy host-deny {
                match { source-address any; destination-address any; application any; }
                then { deny; }
            }
        }
        global {
            policy g-allow {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride() error = %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit() error = %v", err)
	}
	c := &CLI{store: store}
	cfg := store.ActiveConfig()

	show := func(args []string) string {
		t.Helper()
		return captureStdout(t, func() {
			if err := c.showMatchPolicies(cfg, args); err != nil {
				t.Fatalf("showMatchPolicies() error = %v", err)
			}
		})
	}

	out := show([]string{"from-zone", "management", "to-zone", "untrust", "protocol", "tcp", "destination-port", "80"})
	if !strings.Contains(out, "Functional zone transit denied (management -> untrust)") || !strings.Contains(out, policymatch.FunctionalZoneTransitShowLine) {
		t.Fatalf("show: want functional-zone transit deny, got:\n%s", out)
	}
	if strings.Contains(out, "wild-allow") || strings.Contains(out, "g-allow") {
		t.Fatalf("show: functional-zone transit must not match wildcard/global policy:\n%s", out)
	}

	outTest := captureStdout(t, func() {
		if err := c.testPolicy([]string{"from-zone", "trust", "to-zone", "management", "protocol", "tcp", "destination-port", "80"}); err != nil {
			t.Fatalf("testPolicy() error = %v", err)
		}
	})
	if !strings.Contains(outTest, "Functional zone transit denied (trust -> management)") || !strings.Contains(outTest, policymatch.FunctionalZoneTransitShowLine) {
		t.Fatalf("test policy: want functional-zone transit deny, got:\n%s", outTest)
	}

	// Host-inbound from functional management is exempt from `any -> junos-host` deny.
	outHost := show([]string{"from-zone", "management", "to-zone", "junos-host", "protocol", "tcp", "destination-port", "22"})
	if !strings.Contains(outHost, "No matching to-zone junos-host policy") || strings.Contains(outHost, "host-deny") {
		t.Fatalf("show: management -> junos-host must be policy-exempt, got:\n%s", outHost)
	}

	// Control: trust -> untrust still matches wild-allow.
	outCtrl := show([]string{"from-zone", "trust", "to-zone", "untrust", "protocol", "tcp", "destination-port", "80"})
	if !strings.Contains(outCtrl, "wild-allow") {
		t.Fatalf("show control: trust -> untrust should match wild-allow, got:\n%s", outCtrl)
	}

	// `show security zones detail` for functional management reports host-only
	// policy-exempt posture (no wildcard, global, or default-permit lines).
	outZone := captureStdout(t, func() {
		if err := c.showZonesDisplay(cfg, true, "management"); err != nil {
			t.Fatalf("showZonesDisplay(management) error = %v", err)
		}
	})
	if !strings.Contains(outZone, "Policy summary (functional zone") {
		t.Fatalf("show zones detail: want functional-zone policy summary, got:\n%s", outZone)
	}
	for _, forbidden := range []string{"wild-allow", "g-allow", "[default]"} {
		if strings.Contains(outZone, forbidden) {
			t.Fatalf("show zones detail: functional management must not list %q:\n%s", forbidden, outZone)
		}
	}
}
