package config

import (
	"strings"
	"testing"
)

// #17311 (R4-Q29-01): ValidateConfig's #9173 unkeyed-cluster SYN-cookie
// advisory must use the single canonical UserspaceSynCookieProtectionActive
// predicate so quarantined zones, DroppedEnforcementChild zones, and
// BadNumericUnresolved profiles do not trigger a false warning.
func TestUserspaceSynCookieProtectionActiveAndAdvisory17311(t *testing.T) {
	if UserspaceSynCookieProtectionActive(nil) {
		t.Fatalf("UserspaceSynCookieProtectionActive(nil) = true, want false")
	}

	baseCluster := []string{
		"set system dataplane-type userspace",
		"set chassis cluster cluster-id 1",
		"set chassis cluster node 0",
		"set security flow syn-flood-protection-mode syn-cookie",
		"set security screen ids-option syn-prof tcp syn-flood attack-threshold 100",
	}

	cases := []struct {
		name       string
		build      func(t *testing.T) *Config
		wantActive bool
	}{
		{
			name: "quarantined_collision_loser_zone",
			build: func(t *testing.T) *Config {
				lines := append(append([]string(nil), baseCluster...),
					"set security screen ids-option live-prof tcp land",
					"set security zones security-zone zzq17760 screen live-prof",
					"set security zones security-zone zzq8100 screen syn-prof",
				)
				cfg, err := CompileConfigLenient(buildTree(t, lines))
				if err != nil {
					t.Fatalf("CompileConfigLenient: %v", err)
				}
				return cfg
			},
			wantActive: false,
		},
		{
			name: "quarantined_reserved_zone_junos_host",
			build: func(t *testing.T) *Config {
				lines := append(append([]string(nil), baseCluster...),
					"set security zones security-zone junos-host screen syn-prof",
				)
				cfg, err := CompileConfigLenient(buildTree(t, lines))
				if err != nil {
					t.Fatalf("CompileConfigLenient: %v", err)
				}
				return cfg
			},
			wantActive: false,
		},
		{
			name: "dropped_enforcement_child_zone",
			build: func(t *testing.T) *Config {
				lines := append(append([]string(nil), baseCluster...),
					"set security zones security-zone trust screen syn-prof",
				)
				cfg, err := CompileConfigLenient(buildTree(t, lines))
				if err != nil {
					t.Fatalf("CompileConfigLenient: %v", err)
				}
				cfg.Security.Zones["trust"].DroppedEnforcementChild = true
				return cfg
			},
			wantActive: false,
		},
		{
			name: "bad_numeric_unresolved_profile",
			build: func(t *testing.T) *Config {
				lines := append(append([]string(nil), baseCluster...),
					"set security screen ids-option syn-prof limit-session source-ip-based foo",
					"set security zones security-zone trust screen syn-prof",
				)
				cfg, err := CompileConfigLenient(buildTree(t, lines))
				if err != nil {
					t.Fatalf("CompileConfigLenient: %v", err)
				}
				return cfg
			},
			wantActive: false,
		},
		{
			name: "non_syn_cookie_mode_control",
			build: func(t *testing.T) *Config {
				cfg, err := CompileConfigLenient(buildTree(t, []string{
					"set system dataplane-type userspace",
					"set chassis cluster cluster-id 1",
					"set chassis cluster node 0",
					"set security screen ids-option syn-prof tcp syn-flood attack-threshold 100",
					"set security zones security-zone trust screen syn-prof",
				}))
				if err != nil {
					t.Fatalf("CompileConfigLenient: %v", err)
				}
				return cfg
			},
			wantActive: false,
		},
		{
			name: "healthy_zone",
			build: func(t *testing.T) *Config {
				lines := append(append([]string(nil), baseCluster...),
					"set security zones security-zone trust screen syn-prof",
				)
				cfg, err := CompileConfigLenient(buildTree(t, lines))
				if err != nil {
					t.Fatalf("CompileConfigLenient: %v", err)
				}
				return cfg
			},
			wantActive: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.build(t)
			if got := UserspaceSynCookieProtectionActive(cfg); got != tc.wantActive {
				t.Errorf("UserspaceSynCookieProtectionActive = %v, want %v", got, tc.wantActive)
			}
			warnings := strings.Join(ValidateConfig(cfg), "\n")
			hasWarn := strings.Contains(warnings, synCookieUnkeyedClusterWarning9173)
			if hasWarn != tc.wantActive {
				t.Errorf("#9173 advisory warning present = %v, want %v (warnings=%s)", hasWarn, tc.wantActive, warnings)
			}
		})
	}
}
