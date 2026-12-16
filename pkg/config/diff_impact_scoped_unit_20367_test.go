package config

import (
	"strings"
	"testing"
)

// TestPlanConfigImpactScopedBelowUnit20367 verifies that scoping compare impact
// below `interfaces <if> unit <n>` preserves compound ancestor key tuples
// (`unit <n>`) so port-restarting unit attributes (tunnel, vlan-id,
// encapsulation, disable) retain port-restart classification matching the
// unscoped plan, while non-restart attributes below unit stay hot-snapshot
// (#20367).
func TestPlanConfigImpactScopedBelowUnit20367(t *testing.T) {
	tests := []struct {
		name           string
		oldCfg         string
		newCfg         string
		scope          []string
		wantImpact     ImpactTier
		wantRestartWhy string
		wantPort       string
	}{
		{
			name: "tunnel container scoped at tunnel",
			oldCfg: `interfaces {
    gr-0/0/0 {
        unit 0 {
            tunnel {
                source 192.0.2.1;
                destination 198.51.100.1;
            }
        }
    }
}`,
			newCfg: `interfaces {
    gr-0/0/0 {
        unit 0 {
            tunnel {
                source 192.0.2.1;
                destination 198.51.100.2;
            }
        }
    }
}`,
			scope:          []string{"interfaces", "gr-0/0/0", "unit", "0", "tunnel"},
			wantImpact:     ImpactPortRestart,
			wantRestartWhy: "unit tunnel",
			wantPort:       "gr-0/0/0",
		},
		{
			name: "tunnel leaf scoped below tunnel",
			oldCfg: `interfaces {
    gr-0/0/0 {
        unit 0 {
            tunnel {
                source 192.0.2.1;
                destination 198.51.100.1;
            }
        }
    }
}`,
			newCfg: `interfaces {
    gr-0/0/0 {
        unit 0 {
            tunnel {
                source 192.0.2.1;
                destination 198.51.100.2;
            }
        }
    }
}`,
			scope:          []string{"interfaces", "gr-0/0/0", "unit", "0", "tunnel", "destination"},
			wantImpact:     ImpactPortRestart,
			wantRestartWhy: "unit tunnel",
			wantPort:       "gr-0/0/0",
		},
		{
			name: "vlan-id scoped at vlan-id",
			oldCfg: `interfaces {
    ge-0/0/0 {
        vlan-tagging;
        unit 100 {
            vlan-id 100;
        }
    }
}`,
			newCfg: `interfaces {
    ge-0/0/0 {
        vlan-tagging;
        unit 100 {
            vlan-id 200;
        }
    }
}`,
			scope:          []string{"interfaces", "ge-0/0/0", "unit", "100", "vlan-id"},
			wantImpact:     ImpactPortRestart,
			wantRestartWhy: "unit vlan-id",
			wantPort:       "ge-0/0/0",
		},
		{
			name: "encapsulation scoped at encapsulation",
			oldCfg: `interfaces {
    ge-0/0/0 {
        unit 0 {
            encapsulation ethernet;
        }
    }
}`,
			newCfg: `interfaces {
    ge-0/0/0 {
        unit 0 {
            encapsulation vlan-bridge;
        }
    }
}`,
			scope:          []string{"interfaces", "ge-0/0/0", "unit", "0", "encapsulation"},
			wantImpact:     ImpactPortRestart,
			wantRestartWhy: "unit encapsulation",
			wantPort:       "ge-0/0/0",
		},
		{
			name: "disable scoped at disable",
			oldCfg: `interfaces {
    ge-0/0/0 {
        unit 0 {
            description "lan";
        }
    }
}`,
			newCfg: `interfaces {
    ge-0/0/0 {
        unit 0 {
            description "lan";
            disable;
        }
    }
}`,
			scope:      []string{"interfaces", "ge-0/0/0", "unit", "0", "disable"},
			wantImpact: ImpactPortRestart,
			wantPort:   "ge-0/0/0",
		},
		{
			name: "address change below unit remains hot-snapshot",
			oldCfg: `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}`,
			newCfg: `interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.2/24;
            }
        }
    }
}`,
			scope:      []string{"interfaces", "ge-0/0/0", "unit", "0", "family", "inet"},
			wantImpact: ImpactHotSnapshot,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldTree := mustParseTree(t, tt.oldCfg)
			newTree := mustParseTree(t, tt.newCfg)

			unscoped := PlanConfigImpact(oldTree, newTree)
			scoped := PlanConfigImpactAtPath(oldTree, newTree, tt.scope)

			if scoped.MaxImpact != tt.wantImpact {
				t.Fatalf("scoped MaxImpact = %q, want %q (unscoped=%q, changes=%+v)",
					scoped.MaxImpact, tt.wantImpact, unscoped.MaxImpact, scoped.Changes)
			}
			if scoped.MaxImpact != unscoped.MaxImpact {
				t.Fatalf("scoped MaxImpact (%q) != unscoped MaxImpact (%q)", scoped.MaxImpact, unscoped.MaxImpact)
			}
			if tt.wantRestartWhy != "" {
				foundWhy := false
				for _, ch := range scoped.Changes {
					if strings.Contains(ch.RestartWhy, tt.wantRestartWhy) {
						foundWhy = true
						break
					}
				}
				if !foundWhy {
					t.Fatalf("scoped Changes missing RestartWhy containing %q: %+v", tt.wantRestartWhy, scoped.Changes)
				}
			}
			if tt.wantPort != "" {
				foundPort := false
				for _, p := range scoped.Ports {
					if p == tt.wantPort {
						foundPort = true
						break
					}
				}
				if !foundPort {
					t.Fatalf("scoped Ports = %v, want %q", scoped.Ports, tt.wantPort)
				}
			}
		})
	}
}
