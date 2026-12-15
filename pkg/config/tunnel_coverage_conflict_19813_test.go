package config

import (
	"fmt"
	"slices"
	"testing"
)

func buildTunnelCoverageFixture19813(n int, duplicateFirst bool) *Config {
	cfg := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{},
		},
		Security: SecurityConfig{
			Zones: map[string]*ZoneConfig{
				"vpn": {
					Name: "vpn",
					HostInboundTraffic: &HostInboundTraffic{
						SystemServices: []string{"ike"},
					},
				},
			},
			IPsec: IPsecConfig{
				VPNs: map[string]*IPsecVPN{},
			},
		},
	}
	for i := 0; i < n; i++ {
		ref := fmt.Sprintf("st0.%d", i)
		cfg.Security.Zones["vpn"].Interfaces = append(cfg.Security.Zones["vpn"].Interfaces, ref)
		cfg.Security.IPsec.VPNs[fmt.Sprintf("vpn-%d", i)] = &IPsecVPN{
			Name:          fmt.Sprintf("vpn-%d", i),
			BindInterface: ref,
		}
	}
	if duplicateFirst && n > 0 {
		cfg.Security.Zones["contest"] = &ZoneConfig{
			Name:       "contest",
			Interfaces: []string{"st0.0"},
		}
	}
	return cfg
}

func TestTunnelCoverageConflictAnalysisConstantCalls19813(t *testing.T) {
	var calls int
	prev := zoneInterfaceMembershipConflictsHook
	zoneInterfaceMembershipConflictsHook = func() { calls++ }
	t.Cleanup(func() { zoneInterfaceMembershipConflictsHook = prev })

	counts := []int{0, 1, 100}
	covCalls := make([]int, 0, len(counts))
	exemptCalls := make([]int, 0, len(counts))

	for _, n := range counts {
		cfg := buildTunnelCoverageFixture19813(n, false)

		calls = 0
		cov := junosHostZoneNetdevCoverageMap(cfg)
		covCalls = append(covCalls, calls)

		vpnCov := cov["vpn"]
		if len(vpnCov.Scoped) != n {
			t.Fatalf("n=%d: coverage netdev count = %d, want %d", n, len(vpnCov.Scoped), n)
		}

		// When n==0, pass a synthetic netdev so junosHostZoneExemptNetdevs runs
		// past its early-return guard and exercises the tunnel loop too.
		ndArg := vpnCov.Scoped
		if len(ndArg) == 0 {
			ndArg = []string{"dummy0"}
		}
		calls = 0
		ikeNds, _, _, _ := junosHostZoneExemptNetdevs(cfg, "vpn", cfg.Security.Zones["vpn"], ndArg, nil)
		exemptCalls = append(exemptCalls, calls)
		if n > 0 && len(ikeNds) != n {
			t.Fatalf("n=%d: exempt ike netdev count = %d, want %d", n, len(ikeNds), n)
		}
	}

	// Call counts must remain constant across 0, 1, and 100 unique tunnel units.
	if covCalls[0] != covCalls[1] || covCalls[1] != covCalls[2] {
		t.Fatalf("junosHostZoneNetdevCoverageMap conflict-analysis calls scaled with tunnel count: %v (#19813)", covCalls)
	}
	if exemptCalls[0] != exemptCalls[1] || exemptCalls[1] != exemptCalls[2] {
		t.Fatalf("junosHostZoneExemptNetdevs conflict-analysis calls scaled with tunnel count: %v (#19813)", exemptCalls)
	}
}

func TestTunnelCoverageQuarantinedDuplicateStillExcluded19813(t *testing.T) {
	cfg := buildTunnelCoverageFixture19813(3, true)
	cov := junosHostZoneNetdevCoverageMap(cfg)
	vpnCov := cov["vpn"]
	st0Dev, ok := cfg.SecureTunnelNetdevForRef("st0.0")
	if !ok {
		t.Fatalf("premise: st0.0 must resolve to a secure-tunnel netdev")
	}
	st1Dev, ok := cfg.SecureTunnelNetdevForRef("st0.1")
	if !ok {
		t.Fatalf("premise: st0.1 must resolve to a secure-tunnel netdev")
	}
	if slices.Contains(vpnCov.Scoped, st0Dev) {
		t.Fatalf("quarantined duplicate st0.0 (%s) leaked into coverage netdevs: %v", st0Dev, vpnCov.Scoped)
	}
	if !slices.Contains(vpnCov.Scoped, st1Dev) {
		t.Fatalf("ordinary bound tunnel st0.1 (%s) missing from coverage netdevs: %v", st1Dev, vpnCov.Scoped)
	}

	// Even if the caller passes st0.0's netdev into junosHostZoneExemptNetdevs,
	// the quarantined ref must not produce an IKE exemption.
	probeNetdevs := append(slices.Clone(vpnCov.Scoped), st0Dev)
	ikeNds, _, _, _ := junosHostZoneExemptNetdevs(cfg, "vpn", cfg.Security.Zones["vpn"], probeNetdevs, nil)
	if slices.Contains(ikeNds, st0Dev) {
		t.Fatalf("quarantined duplicate st0.0 (%s) leaked into IKE exemptions: %v", st0Dev, ikeNds)
	}
	if !slices.Contains(ikeNds, st1Dev) {
		t.Fatalf("ordinary bound tunnel st0.1 (%s) missing from IKE exemptions: %v", st1Dev, ikeNds)
	}
}
