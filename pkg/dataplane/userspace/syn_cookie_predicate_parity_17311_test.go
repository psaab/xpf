package userspace

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

const synCookieUnkeyedClusterWarning17311 = "use a per-node random cookie key"

func hasSynCookieUnkeyedClusterWarning17311(warnings []string) bool {
	for _, w := range warnings {
		if strings.Contains(w, synCookieUnkeyedClusterWarning17311) {
			return true
		}
	}
	return false
}

func compileLenientSet17311(t *testing.T, lines []string) *config.Config {
	t.Helper()
	tree := &config.ConfigTree{}
	for _, line := range lines {
		path, err := config.ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	return cfg
}

func compileLenientHierarchy17311(t *testing.T, text string) *config.Config {
	t.Helper()
	tree, errs := config.NewParser(text).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse: %v", errs)
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	return cfg
}

// #17311 (R4-Q29-01): The #9173 unkeyed-cluster advisory in pkg/config and the
// userspace dataplane builders (buildSYNCookieKeys, buildSnapshot, and
// helperVisibleSecretDigest9161) must share config.UserspaceSynCookieProtectionActive
// so an excluded zone/profile never fires a false advisory or derives unused
// cookie keys.
//
// FAIL-ON-REVERT: reverting any exclusion in config.UserspaceSynCookieProtectionActive
// (such as #13148's ZoneQuarantineExclusionsForConfig check, #11575's
// DroppedEnforcementChild check, or #16006's BadNumericUnresolved check) reds
// BOTH the advisory cell (ValidateConfig / cfg.Warnings) AND the enforcement
// cells (buildSYNCookieKeys / buildSnapshot / helperVisibleSecretDigest9161).
func TestSynCookieProtectionParity17311(t *testing.T) {
	baseCluster := []string{
		"set system dataplane-type userspace",
		"set chassis cluster cluster-id 1",
		"set chassis cluster node 0",
		"set security flow syn-flood-protection-mode syn-cookie",
		"set security screen ids-option syn-prof tcp syn-flood attack-threshold 100",
	}

	cases := []struct {
		name          string
		build         func(t *testing.T) (*config.Config, bool) // returns cfg and whether cfg.Warnings came unmodified from compile
		verifyPremise func(t *testing.T, cfg *config.Config)
		wantActive    bool
	}{
		{
			name: "quarantined_collision_loser_zone",
			build: func(t *testing.T) (*config.Config, bool) {
				lines := append(append([]string(nil), baseCluster...),
					"set security screen ids-option live-prof tcp land",
					"set security zones security-zone zzq17760 screen live-prof",
					"set security zones security-zone zzq8100 screen syn-prof",
				)
				return compileLenientSet17311(t, lines), true
			},
			verifyPremise: func(t *testing.T, cfg *config.Config) {
				t.Helper()
				if _, excluded := config.ZoneQuarantineExclusionsForConfig(cfg)["zzq8100"]; !excluded {
					t.Fatalf("premise broken: zzq8100 must be quarantined")
				}
				if z := cfg.Security.Zones["zzq8100"]; z == nil || z.ScreenProfile != "syn-prof" {
					t.Fatalf("premise broken: zzq8100 must bind syn-prof, got %+v", z)
				}
			},
			wantActive: false,
		},
		{
			name: "quarantined_reserved_zone_junos_host",
			build: func(t *testing.T) (*config.Config, bool) {
				lines := append(append([]string(nil), baseCluster...),
					"set security zones security-zone junos-host screen syn-prof",
				)
				return compileLenientSet17311(t, lines), true
			},
			verifyPremise: func(t *testing.T, cfg *config.Config) {
				t.Helper()
				if _, excluded := config.ZoneQuarantineExclusionsForConfig(cfg)["junos-host"]; !excluded {
					t.Fatalf("premise broken: junos-host must be quarantined")
				}
				if z := cfg.Security.Zones["junos-host"]; z == nil || z.ScreenProfile != "syn-prof" {
					t.Fatalf("premise broken: junos-host must bind syn-prof, got %+v", z)
				}
			},
			wantActive: false,
		},
		{
			name: "dropped_enforcement_child_zone_lenient",
			build: func(t *testing.T) (*config.Config, bool) {
				return compileLenientHierarchy17311(t, `
system {
    dataplane-type userspace;
}
chassis {
    cluster {
        cluster-id 1;
        node 0;
    }
}
security {
    flow {
        syn-flood-protection-mode syn-cookie;
    }
    screen {
        ids-option syn-prof {
            tcp {
                syn-flood {
                    attack-threshold 100;
                }
            }
        }
    }
    zones {
        security-zone trust {
            screen syn-prof;
            bogus-child;
        }
    }
}
`), true
			},
			verifyPremise: func(t *testing.T, cfg *config.Config) {
				t.Helper()
				if z := cfg.Security.Zones["trust"]; z == nil || !z.DroppedEnforcementChild {
					t.Fatalf("premise broken: trust must be poisoned (DroppedEnforcementChild), got %+v", z)
				}
			},
			wantActive: false,
		},
		{
			name: "dropped_enforcement_child_zone_with_screen_profile",
			build: func(t *testing.T) (*config.Config, bool) {
				lines := append(append([]string(nil), baseCluster...),
					"set security zones security-zone trust screen syn-prof",
				)
				cfg := compileLenientSet17311(t, lines)
				cfg.Security.Zones["trust"].DroppedEnforcementChild = true
				return cfg, false
			},
			verifyPremise: func(t *testing.T, cfg *config.Config) {
				t.Helper()
				z := cfg.Security.Zones["trust"]
				if z == nil || !z.DroppedEnforcementChild || z.ScreenProfile != "syn-prof" {
					t.Fatalf("premise broken: trust must have DroppedEnforcementChild && ScreenProfile=syn-prof, got %+v", z)
				}
			},
			wantActive: false,
		},
		{
			name: "bad_numeric_unresolved_profile",
			build: func(t *testing.T) (*config.Config, bool) {
				lines := append(append([]string(nil), baseCluster...),
					"set security screen ids-option syn-prof limit-session source-ip-based foo",
					"set security zones security-zone trust screen syn-prof",
				)
				return compileLenientSet17311(t, lines), true
			},
			verifyPremise: func(t *testing.T, cfg *config.Config) {
				t.Helper()
				p := cfg.Security.Screen["syn-prof"]
				if p == nil || !p.BadNumericUnresolved || p.TCP.SynFlood == nil || p.TCP.SynFlood.AttackThreshold <= 0 {
					t.Fatalf("premise broken: syn-prof must be BadNumericUnresolved with AttackThreshold>0, got %+v", p)
				}
			},
			wantActive: false,
		},
		{
			name: "non_syn_cookie_mode_control",
			build: func(t *testing.T) (*config.Config, bool) {
				return compileLenientSet17311(t, []string{
					"set system dataplane-type userspace",
					"set chassis cluster cluster-id 1",
					"set chassis cluster node 0",
					"set security screen ids-option syn-prof tcp syn-flood attack-threshold 100",
					"set security zones security-zone trust screen syn-prof",
				}), true
			},
			verifyPremise: func(t *testing.T, cfg *config.Config) {
				t.Helper()
				if cfg.Security.Flow.SynFloodProtectionMode != "" {
					t.Fatalf("premise broken: expected empty syn-flood-protection-mode, got %q", cfg.Security.Flow.SynFloodProtectionMode)
				}
			},
			wantActive: false,
		},
		{
			name: "non_syn_flood_screen_control",
			build: func(t *testing.T) (*config.Config, bool) {
				lines := append(append([]string(nil), baseCluster...),
					"set security screen ids-option land-only tcp land",
					"set security zones security-zone trust screen land-only",
				)
				return compileLenientSet17311(t, lines), true
			},
			verifyPremise: func(t *testing.T, cfg *config.Config) {
				t.Helper()
				if z := cfg.Security.Zones["trust"]; z == nil || z.ScreenProfile != "land-only" {
					t.Fatalf("premise broken: trust must bind land-only, got %+v", z)
				}
			},
			wantActive: false,
		},
		{
			name: "healthy_zone",
			build: func(t *testing.T) (*config.Config, bool) {
				lines := append(append([]string(nil), baseCluster...),
					"set security zones security-zone trust screen syn-prof",
				)
				return compileLenientSet17311(t, lines), true
			},
			verifyPremise: func(t *testing.T, cfg *config.Config) {
				t.Helper()
				if _, excluded := config.ZoneQuarantineExclusionsForConfig(cfg)["trust"]; excluded {
					t.Fatalf("premise broken: trust must not be quarantined")
				}
				if p := cfg.Security.Screen["syn-prof"]; p == nil || p.BadNumericUnresolved {
					t.Fatalf("premise broken: syn-prof must be resolved, got %+v", p)
				}
			},
			wantActive: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, compiledUnmodified := tc.build(t)
			tc.verifyPremise(t, cfg)

			// 1. Canonical predicate.
			if got := config.UserspaceSynCookieProtectionActive(cfg); got != tc.wantActive {
				t.Errorf("config.UserspaceSynCookieProtectionActive = %v, want %v", got, tc.wantActive)
			}

			// 2. Advisory surface (#9173 unkeyed-cluster warning).
			valWarnings := config.ValidateConfig(cfg)
			hasWarn := hasSynCookieUnkeyedClusterWarning17311(valWarnings)
			if hasWarn != tc.wantActive {
				t.Errorf("ValidateConfig #9173 warning present = %v, want %v (warnings=%v)", hasWarn, tc.wantActive, valWarnings)
			}
			if compiledUnmodified {
				if compiledWarn := hasSynCookieUnkeyedClusterWarning17311(cfg.Warnings); compiledWarn != hasWarn {
					t.Errorf("CompileConfigLenient cfg.Warnings #9173 present = %v, ValidateConfig = %v", compiledWarn, hasWarn)
				}
			}

			// 3. Direct key-builder enforcement surface.
			key, ring := buildSYNCookieKeys(cfg, synCookieNow())
			keysActive := key != "" || (ring != nil && len(ring.Bases) > 0)
			if keysActive != tc.wantActive {
				t.Errorf("buildSYNCookieKeys active = %v (key=%q ring=%+v), want %v", keysActive, key, ring, tc.wantActive)
			}
			if tc.wantActive {
				if key == "" || ring == nil || len(ring.Bases) == 0 {
					t.Errorf("buildSYNCookieKeys: expected non-empty key and ring bases, got key=%q ring=%+v", key, ring)
				}
			} else {
				if key != "" || ring != nil {
					t.Errorf("buildSYNCookieKeys: expected empty key and nil ring, got key=%q ring=%+v", key, ring)
				}
			}

			// 4. Full snapshot builder enforcement surface and advisory parity.
			snap := mustBuildSnapshot(t, cfg, config.UserspaceConfig{}, 1, 1)
			snapRingActive := snap.SYNCookieKeyRing != nil && len(snap.SYNCookieKeyRing.Bases) > 0
			if snapRingActive != tc.wantActive {
				t.Errorf("buildSnapshot SYNCookieKeyRing active = %v (ring=%+v), want %v", snapRingActive, snap.SYNCookieKeyRing, tc.wantActive)
			}
			if (snap.SYNCookieMasterKey != "") != tc.wantActive {
				t.Errorf("buildSnapshot SYNCookieMasterKey non-empty = %v (%q), want %v", snap.SYNCookieMasterKey != "", snap.SYNCookieMasterKey, tc.wantActive)
			}
			if hasWarn != snapRingActive {
				t.Errorf("advisory/snapshot parity broken: #9173 warning=%v != (len(BuildSnapshot.SYNCookieKeyRing.Bases) > 0)=%v", hasWarn, snapRingActive)
			}

			// 5. Overlay secret-digest caller (manager_overlay.go): changing the
			// cluster auth key must change the digest iff SYN-cookie protection
			// is active.
			cfg.Chassis.Cluster.ControlLinkAuthKey = config.NewSecret("cluster-psk-alpha-17311")
			d1 := helperVisibleSecretDigest9161(cfg)
			cfg.Chassis.Cluster.ControlLinkAuthKey = config.NewSecret("cluster-psk-beta-17311")
			d2 := helperVisibleSecretDigest9161(cfg)
			if gotChanged := (d1 != d2); gotChanged != tc.wantActive {
				t.Errorf("helperVisibleSecretDigest9161 changed on auth-key rotation = %v, want %v", gotChanged, tc.wantActive)
			}
		})
	}
}
