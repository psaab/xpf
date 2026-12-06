package cli

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/natshow"
)

type natSummarySessionCLIDP19506 struct {
	*dataplane.Manager
	loaded    bool
	result    *dataplane.ApplyResult
	v4        []dataplane.SessionValue
	v6        []dataplane.SessionValueV6
	iterV4Err error
	iterV6Err error
}

func (d *natSummarySessionCLIDP19506) IsLoaded() bool { return d.loaded }

func (d *natSummarySessionCLIDP19506) LastApplyResult() *dataplane.ApplyResult {
	if d.result == nil {
		return nil
	}
	return d.result.Clone()
}

func (d *natSummarySessionCLIDP19506) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	for _, v := range d.v4 {
		if !fn(dataplane.SessionKey{}, v) {
			break
		}
	}
	return d.iterV4Err
}

func (d *natSummarySessionCLIDP19506) IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	for _, v := range d.v6 {
		if !fn(dataplane.SessionKeyV6{}, v) {
			break
		}
	}
	return d.iterV6Err
}

func TestShowNATSourceSummaryStableZoneID19506(t *testing.T) {
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")
	if trustID <= 0xFFFF || untrustID <= 0xFFFF {
		t.Fatalf("test premise broken: expected StableZoneID > 0xFFFF, got trust=%d untrust=%d", trustID, untrustID)
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust":   {Name: "trust"},
				"untrust": {Name: "untrust"},
			},
			NAT: config.NATConfig{
				Source: []*config.NATRuleSet{{
					Name:     "trust-to-untrust",
					FromZone: "trust",
					ToZone:   "untrust",
					Rules: []*config.NATRule{{
						Name: "r1",
						Then: config.NATThen{Interface: true},
					}},
				}},
			},
		},
	}

	dp := &natSummarySessionCLIDP19506{
		Manager: dataplane.New(),
		loaded:  true,
		result: &dataplane.ApplyResult{
			ZoneIDs: map[string]uint32{
				"trust":   trustID,
				"untrust": untrustID,
			},
		},
		v4: []dataplane.SessionValue{
			{Flags: dataplane.SessFlagSNAT, IngressZone: uint16(trustID), EgressZone: uint16(untrustID)},
			{Flags: dataplane.SessFlagSNAT, IngressZone: uint16(trustID), EgressZone: uint16(untrustID)},
			// Reverse session must not be counted.
			{IsReverse: 1, Flags: dataplane.SessFlagSNAT, IngressZone: uint16(untrustID), EgressZone: uint16(trustID)},
		},
		v6: []dataplane.SessionValueV6{
			{Flags: dataplane.SessFlagSNAT, IngressZone: uint16(trustID), EgressZone: uint16(untrustID)},
		},
	}

	c := &CLI{dp: dp}
	out := captureStdout(t, func() {
		if err := c.showNATSourceSummary(cfg); err != nil {
			t.Fatalf("showNATSourceSummary: %v", err)
		}
	})

	if !strings.Contains(out, "Total active translations: 3\n") {
		t.Fatalf("source summary missing Total active translations: 3:\n%s", out)
	}
	wantRuleSetRow := fmt.Sprintf("%-30s %-12d", "trust -> untrust", 3)
	if !strings.Contains(out, wantRuleSetRow) {
		t.Fatalf("source summary missing rule-set row %q (zones with StableZoneID > 0xFFFF dropped?):\n%s", wantRuleSetRow, out)
	}
	// Interface-mode pool row must report measured count 3, not "unknown".
	wantPoolRow := fmt.Sprintf("%-20s %-20s %-8s %-8s %-12s %-12s",
		"trust/untrust (interface)", "interface", "N/A", "3", "N/A", "N/A")
	if !strings.Contains(out, wantPoolRow) {
		t.Fatalf("source summary missing interface pool row %q (usedKnown not set?):\n%s", wantPoolRow, out)
	}

	// Parity with pkg/natshow.RenderSourceRuleDetail on the same fixture.
	var nsBuf bytes.Buffer
	natshow.RenderSourceRuleDetail(context.Background(), &nsBuf, cfg, dp, dp.LastApplyResult)
	if !strings.Contains(nsBuf.String(), "Rule-set trust-to-untrust: sessions for this zone pair: 3") {
		t.Fatalf("natshow parity check failed:\n%s", nsBuf.String())
	}
}

func TestShowNATSourceSummaryInterfacePoolUsedKnownStates19506(t *testing.T) {
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")
	zoneScopedCfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust":   {Name: "trust"},
				"untrust": {Name: "untrust"},
			},
			NAT: config.NATConfig{
				Source: []*config.NATRuleSet{{
					Name:     "rs",
					FromZone: "trust",
					ToZone:   "untrust",
					Rules:    []*config.NATRule{{Name: "r1", Then: config.NATThen{Interface: true}}},
				}},
			},
		},
	}
	nonZoneScopedCfg := func(rs *config.NATRuleSet) *config.Config {
		return &config.Config{
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"trust":   {Name: "trust"},
					"untrust": {Name: "untrust"},
				},
				NAT: config.NATConfig{
					Source: []*config.NATRuleSet{rs},
				},
			},
		}
	}
	aliasLoserCfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"alpha":   {Name: "alpha"},
				"beta":    {Name: "beta"},
				"untrust": {Name: "untrust"},
			},
			NAT: config.NATConfig{
				Source: []*config.NATRuleSet{{
					Name:     "rs-alias-loser",
					FromZone: "beta",
					ToZone:   "untrust",
					Rules:    []*config.NATRule{{Name: "r1", Then: config.NATThen{Interface: true}}},
				}},
			},
		},
	}

	tests := []struct {
		name     string
		cfg      *config.Config
		dp       cliRuntime
		wantName string
		wantUsed string
	}{
		{
			name: "idle loaded dataplane reports 0",
			cfg:  zoneScopedCfg,
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{"trust": trustID, "untrust": untrustID}},
			},
			wantName: "trust/untrust (interface)",
			wantUsed: "0",
		},
		{
			name:     "nil dataplane reports unknown",
			cfg:      zoneScopedCfg,
			dp:       nil,
			wantName: "trust/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "unloaded dataplane reports unknown",
			cfg:  zoneScopedCfg,
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  false,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{"trust": trustID, "untrust": untrustID}},
			},
			wantName: "trust/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "nil apply result reports unknown",
			cfg:  zoneScopedCfg,
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  nil,
			},
			wantName: "trust/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "empty apply ZoneIDs reports unknown",
			cfg:  zoneScopedCfg,
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{}},
			},
			wantName: "trust/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "stale apply ZoneIDs missing endpoint reports unknown",
			cfg:  zoneScopedCfg,
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{"trust": trustID}},
			},
			wantName: "trust/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "low-16-zero zone endpoint reports unknown",
			cfg:  zoneScopedCfg,
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{"trust": 0x00010000, "untrust": untrustID}},
			},
			wantName: "trust/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "low-16 alias loser endpoint reports unknown",
			cfg:  aliasLoserCfg,
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result: &dataplane.ApplyResult{ZoneIDs: map[string]uint32{
					"alpha":   0x00021234,
					"beta":    0x00011234,
					"untrust": untrustID,
				}},
			},
			wantName: "beta/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "v4 scan error with partial session reports unknown",
			cfg:  zoneScopedCfg,
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{"trust": trustID, "untrust": untrustID}},
				v4: []dataplane.SessionValue{
					{Flags: dataplane.SessFlagSNAT, IngressZone: uint16(trustID), EgressZone: uint16(untrustID)},
				},
				iterV4Err: fmt.Errorf("v4 walk failed"),
			},
			wantName: "trust/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "v6 scan error with partial session reports unknown",
			cfg:  zoneScopedCfg,
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{"trust": trustID, "untrust": untrustID}},
				v6: []dataplane.SessionValueV6{
					{Flags: dataplane.SessFlagSNAT, IngressZone: uint16(trustID), EgressZone: uint16(untrustID)},
				},
				iterV6Err: fmt.Errorf("v6 walk failed"),
			},
			wantName: "trust/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "from-interface non-zone-scoped interface pool reports unknown",
			cfg: nonZoneScopedCfg(&config.NATRuleSet{
				Name:          "rs-if",
				FromInterface: "ge-0/0/0.0",
				ToZone:        "untrust",
				Rules:         []*config.NATRule{{Name: "r1", Then: config.NATThen{Interface: true}}},
			}),
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{"trust": trustID, "untrust": untrustID}},
			},
			wantName: "interface ge-0/0/0.0/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "from-routing-instance non-zone-scoped interface pool reports unknown",
			cfg: nonZoneScopedCfg(&config.NATRuleSet{
				Name:                "rs-ri",
				FromRoutingInstance: "vrf-a",
				ToZone:              "untrust",
				Rules:               []*config.NATRule{{Name: "r1", Then: config.NATThen{Interface: true}}},
			}),
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{"trust": trustID, "untrust": untrustID}},
			},
			wantName: "routing-instance vrf-a/untrust (interface)",
			wantUsed: "unknown",
		},
		{
			name: "to-interface non-zone-scoped interface pool reports unknown",
			cfg: nonZoneScopedCfg(&config.NATRuleSet{
				Name:        "rs-to-if",
				FromZone:    "trust",
				ToInterface: "ge-0/0/1.0",
				Rules:       []*config.NATRule{{Name: "r1", Then: config.NATThen{Interface: true}}},
			}),
			dp: &natSummarySessionCLIDP19506{
				Manager: dataplane.New(),
				loaded:  true,
				result:  &dataplane.ApplyResult{ZoneIDs: map[string]uint32{"trust": trustID, "untrust": untrustID}},
			},
			wantName: "trust/interface ge-0/0/1.0 (interface)",
			wantUsed: "unknown",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := &CLI{dp: tc.dp}
			var out string
			_ = captureStderr(t, func() {
				out = captureStdout(t, func() {
					if err := c.showNATSourceSummary(tc.cfg); err != nil {
						t.Fatalf("showNATSourceSummary: %v", err)
					}
				})
			})
			wantRow := fmt.Sprintf("%-20s %-20s %-8s %-8s %-12s %-12s",
				tc.wantName, "interface", "N/A", tc.wantUsed, "N/A", "N/A")
			foundLine := false
			for _, line := range strings.Split(out, "\n") {
				if line == wantRow {
					foundLine = true
					break
				}
			}
			if !foundLine {
				t.Fatalf("want exact line %q in output:\n%s", wantRow, out)
			}
		})
	}
}

func TestShowNATSourceSummaryInterfaceQuarantinePair19506(t *testing.T) {
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")
	mkCfg := func(trustIfs, untrustIfs []string) *config.Config {
		return &config.Config{
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"trust":   {Name: "trust", Interfaces: trustIfs},
					"untrust": {Name: "untrust", Interfaces: untrustIfs},
				},
				NAT: config.NATConfig{
					Source: []*config.NATRuleSet{{
						Name:     "rs-src",
						FromZone: "trust",
						ToZone:   "untrust",
						Rules:    []*config.NATRule{{Name: "r1", Then: config.NATThen{Interface: true}}},
					}},
				},
			},
		}
	}
	dp := &natSummarySessionCLIDP19506{
		Manager: dataplane.New(),
		loaded:  true,
		result: &dataplane.ApplyResult{ZoneIDs: map[string]uint32{
			"trust":   trustID,
			"untrust": untrustID,
		}},
		v4: []dataplane.SessionValue{
			{Flags: dataplane.SessFlagSNAT, IngressZone: uint16(trustID), EgressZone: uint16(untrustID)},
		},
	}

	wantUnavailPool := fmt.Sprintf("%-20s %-20s %-8s %-8s %-12s %-12s",
		"trust/untrust (interface)", "interface", "N/A",
		config.ZoneQuarantineLiveCountersUnavailable,
		config.ZoneQuarantineLiveCountersUnavailable,
		config.ZoneQuarantineLiveCountersUnavailable)
	wantUnavailRS := fmt.Sprintf("%-30s %-12s",
		"trust -> untrust", config.ZoneQuarantineLiveCountersUnavailable)

	for _, tc := range []struct {
		name       string
		trustIfs   []string
		untrustIfs []string
		wantUnav   bool
	}{
		{"fully contested pair renders UNAVAILABLE", []string{"ge-0/0/0.0"}, []string{"ge-0/0/0.0"}, true},
		{"one-sidedly quarantined zone renders UNAVAILABLE", []string{"ge-0/0/0.0"}, []string{"ge-0/0/0.0", "ge-0/0/1.0"}, true},
		{"mixed healthy pair keeps measured count", []string{"ge-0/0/0.0", "ge-0/0/2.0"}, []string{"ge-0/0/0.0", "ge-0/0/1.0"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mkCfg(tc.trustIfs, tc.untrustIfs)
			if got := config.ZoneInterfaceQuarantineReason(cfg, "trust", "ge-0/0/0.0"); got == "" {
				t.Fatal("premise broken: ge-0/0/0.0 should be duplicate-membership quarantined")
			}
			c := &CLI{dp: dp}
			out := captureStdout(t, func() {
				if err := c.showNATSourceSummary(cfg); err != nil {
					t.Fatalf("showNATSourceSummary: %v", err)
				}
			})
			if tc.wantUnav {
				if !strings.Contains(out, wantUnavailPool) {
					t.Fatalf("missing UNAVAILABLE pool row %q:\n%s", wantUnavailPool, out)
				}
				if !strings.Contains(out, wantUnavailRS) {
					t.Fatalf("missing UNAVAILABLE rule-set row %q:\n%s", wantUnavailRS, out)
				}
				return
			}
			wantPool := fmt.Sprintf("%-20s %-20s %-8s %-8s %-12s %-12s",
				"trust/untrust (interface)", "interface", "N/A", "1", "N/A", "N/A")
			wantRS := fmt.Sprintf("%-30s %-12d", "trust -> untrust", 1)
			if !strings.Contains(out, wantPool) || !strings.Contains(out, wantRS) {
				t.Fatalf("mixed healthy pair lost measured rows %q / %q:\n%s", wantPool, wantRS, out)
			}
			if strings.Contains(out, config.ZoneQuarantineLiveCountersUnavailable) {
				t.Fatalf("mixed healthy pair rendered UNAVAILABLE:\n%s", out)
			}
		})
	}
}

func TestShowNATDestinationSummaryStableZoneID19506(t *testing.T) {
	untrustID := config.StableZoneID("untrust")
	dmzID := config.StableZoneID("dmz")
	if untrustID <= 0xFFFF || dmzID <= 0xFFFF {
		t.Fatalf("test premise broken: expected StableZoneID > 0xFFFF, got untrust=%d dmz=%d", untrustID, dmzID)
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"untrust": {Name: "untrust"},
				"dmz":     {Name: "dmz"},
			},
			NAT: config.NATConfig{
				Destination: &config.DestinationNATConfig{
					Pools: map[string]*config.NATPool{
						"web": {Name: "web", Address: "10.0.1.10", Port: 80},
					},
					RuleSets: []*config.NATRuleSet{{
						Name:     "dnat-rs",
						FromZone: "untrust",
						Rules:    []*config.NATRule{{Name: "r1", Then: config.NATThen{PoolName: "web"}}},
					}},
				},
			},
		},
	}

	dp := &natSummarySessionCLIDP19506{
		Manager: dataplane.New(),
		loaded:  true,
		result: &dataplane.ApplyResult{
			ZoneIDs: map[string]uint32{
				"untrust": untrustID,
				"dmz":     dmzID,
			},
		},
		v4: []dataplane.SessionValue{
			{Flags: dataplane.SessFlagDNAT, IngressZone: uint16(untrustID), EgressZone: uint16(dmzID)},
			{Flags: dataplane.SessFlagDNAT, IngressZone: uint16(untrustID), EgressZone: uint16(dmzID)},
			// Reverse session must not be counted.
			{IsReverse: 1, Flags: dataplane.SessFlagDNAT, IngressZone: uint16(dmzID), EgressZone: uint16(untrustID)},
		},
		v6: []dataplane.SessionValueV6{
			{Flags: dataplane.SessFlagDNAT, IngressZone: uint16(untrustID), EgressZone: uint16(dmzID)},
		},
	}

	c := &CLI{dp: dp}
	out := captureStdout(t, func() {
		if err := c.showNATDestinationSummary(cfg); err != nil {
			t.Fatalf("showNATDestinationSummary: %v", err)
		}
	})

	if !strings.Contains(out, "Total active translations: 3\n") {
		t.Fatalf("destination summary missing Total active translations: 3:\n%s", out)
	}
	wantRow := fmt.Sprintf("%-30s %-12d", "untrust -> ", 3)
	if !strings.Contains(out, wantRow) {
		t.Fatalf("destination summary missing row %q (zones with StableZoneID > 0xFFFF dropped?):\n%s", wantRow, out)
	}

	// Parity with pkg/natshow.RenderDestRuleDetail on the same fixture.
	var nsBuf bytes.Buffer
	natshow.RenderDestRuleDetail(context.Background(), &nsBuf, cfg, dp, dp.LastApplyResult)
	if !strings.Contains(nsBuf.String(), "Rule-set dnat-rs: sessions for this zone pair: 3") {
		t.Fatalf("natshow parity check failed:\n%s", nsBuf.String())
	}
}

func TestShowNATSummariesQuarantineSurvivorStableZoneID19506(t *testing.T) {
	if config.StableZoneID("zzq17760") != config.StableZoneID("zzq8100") {
		t.Fatal("test premise broken: zzq17760/zzq8100 no longer collide under StableZoneID")
	}
	collidingID := config.StableZoneID("zzq17760")
	untrustID := config.StableZoneID("untrust")

	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"zzq17760": {Name: "zzq17760"},
				"zzq8100":  {Name: "zzq8100"},
				"untrust":  {Name: "untrust"},
			},
			NAT: config.NATConfig{
				Source: []*config.NATRuleSet{
					{
						Name:     "survivor-rs",
						FromZone: "zzq17760",
						ToZone:   "untrust",
						Rules:    []*config.NATRule{{Name: "r1", Then: config.NATThen{Interface: true}}},
					},
					{
						Name:     "quarantined-rs",
						FromZone: "zzq8100",
						ToZone:   "untrust",
						Rules:    []*config.NATRule{{Name: "r2", Then: config.NATThen{Interface: true}}},
					},
				},
				Destination: &config.DestinationNATConfig{
					Pools: map[string]*config.NATPool{
						"web": {Name: "web", Address: "10.0.1.10"},
					},
					RuleSets: []*config.NATRuleSet{
						{
							Name:     "dnat-survivor",
							FromZone: "zzq17760",
							Rules:    []*config.NATRule{{Name: "dr1", Then: config.NATThen{PoolName: "web"}}},
						},
						{
							Name:     "dnat-quarantined",
							FromZone: "zzq8100",
							Rules:    []*config.NATRule{{Name: "dr2", Then: config.NATThen{PoolName: "web"}}},
						},
					},
				},
			},
		},
	}

	dp := &natSummarySessionCLIDP19506{
		Manager: dataplane.New(),
		loaded:  true,
		result: &dataplane.ApplyResult{
			ZoneIDs: map[string]uint32{
				"zzq17760": collidingID,
				"zzq8100":  collidingID,
				"untrust":  untrustID,
			},
		},
		v4: []dataplane.SessionValue{
			{Flags: dataplane.SessFlagSNAT, IngressZone: uint16(collidingID), EgressZone: uint16(untrustID)},
			{Flags: dataplane.SessFlagDNAT, IngressZone: uint16(collidingID), EgressZone: uint16(untrustID)},
		},
	}

	c := &CLI{dp: dp}
	srcOut := captureStdout(t, func() {
		if err := c.showNATSourceSummary(cfg); err != nil {
			t.Fatalf("showNATSourceSummary: %v", err)
		}
	})
	wantSrcSurvivor := fmt.Sprintf("%-30s %-12d", "zzq17760 -> untrust", 1)
	if !strings.Contains(srcOut, wantSrcSurvivor) {
		t.Fatalf("source summary missing survivor row %q:\n%s", wantSrcSurvivor, srcOut)
	}
	wantSrcSurvivorPool := fmt.Sprintf("%-20s %-20s %-8s %-8s %-12s %-12s",
		"zzq17760/untrust (interface)", "interface", "N/A", "1", "N/A", "N/A")
	if !strings.Contains(srcOut, wantSrcSurvivorPool) {
		t.Fatalf("source summary missing survivor interface pool row %q:\n%s", wantSrcSurvivorPool, srcOut)
	}
	wantSrcQuarPool := fmt.Sprintf("%-20s %-20s %-8s %-8s %-12s %-12s",
		"zzq8100/untrust (interface)", "interface", "N/A",
		config.ZoneQuarantineLiveCountersUnavailable,
		config.ZoneQuarantineLiveCountersUnavailable,
		config.ZoneQuarantineLiveCountersUnavailable)
	if !strings.Contains(srcOut, wantSrcQuarPool) {
		t.Fatalf("source summary missing quarantined interface pool row %q:\n%s", wantSrcQuarPool, srcOut)
	}
	wantSrcQuarRS := fmt.Sprintf("%-30s %-12s",
		"zzq8100 "+config.ZoneQuarantineReferenceQualifier+" -> untrust",
		config.ZoneQuarantineLiveCountersUnavailable)
	if !strings.Contains(srcOut, wantSrcQuarRS) {
		t.Fatalf("source summary missing quarantined rule-set row %q:\n%s", wantSrcQuarRS, srcOut)
	}

	dstOut := captureStdout(t, func() {
		if err := c.showNATDestinationSummary(cfg); err != nil {
			t.Fatalf("showNATDestinationSummary: %v", err)
		}
	})
	wantDstSurvivor := fmt.Sprintf("%-30s %-12d", "zzq17760 -> ", 1)
	if !strings.Contains(dstOut, wantDstSurvivor) {
		t.Fatalf("destination summary missing survivor row %q:\n%s", wantDstSurvivor, dstOut)
	}
	wantDstQuarRS := fmt.Sprintf("%-30s %-12s",
		"zzq8100 "+config.ZoneQuarantineReferenceQualifier+" -> ",
		config.ZoneQuarantineLiveCountersUnavailable)
	if !strings.Contains(dstOut, wantDstQuarRS) {
		t.Fatalf("destination summary missing quarantined rule-set row %q:\n%s", wantDstQuarRS, dstOut)
	}
}

func TestSurvivorZoneNames16DeterminismAndLow16Zero19506(t *testing.T) {
	zoneIDs := map[string]uint32{
		"beta":    0x00011234,
		"alpha":   0x00021234,
		"gamma":   0x00031234,
		"lowzero": 0x00010000,
		"rawzero": 0,
		"trust":   config.StableZoneID("trust"),
		"untrust": config.StableZoneID("untrust"),
	}
	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"beta":    {Name: "beta"},
				"alpha":   {Name: "alpha"},
				"gamma":   {Name: "gamma"},
				"lowzero": {Name: "lowzero"},
				"rawzero": {Name: "rawzero"},
				"trust":   {Name: "trust"},
				"untrust": {Name: "untrust"},
			},
		},
	}

	for i := range 200 {
		got := survivorZoneNames16(zoneIDs, cfg)
		if got[0x1234] != "alpha" {
			t.Fatalf("iteration %d: low-16 alias 0x1234 resolved to %q, want deterministic sorted-first \"alpha\"", i, got[0x1234])
		}
		if name, ok := got[0]; ok {
			t.Fatalf("iteration %d: low-16 zero entry mapped to %q, want absent (wire 0 means unassigned)", i, name)
		}
		if got[uint16(zoneIDs["trust"])] != "trust" {
			t.Fatalf("iteration %d: trust resolved to %q, want \"trust\"", i, got[uint16(zoneIDs["trust"])])
		}
		if got[uint16(zoneIDs["untrust"])] != "untrust" {
			t.Fatalf("iteration %d: untrust resolved to %q, want \"untrust\"", i, got[uint16(zoneIDs["untrust"])])
		}
	}
}
