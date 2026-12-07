package flowexport

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19509: verify the consumer backstop in v9TemplateContext / ipfixTemplateContext
// enforces config.MinFlowInactiveTimeoutSeconds (15s) for any leniently-loaded
// or peer-synced config with 1..14s, and verify the tracker non-vacuity property:
// sub-floor inactive timeouts (9s..14s) against the 10s nominal / 13s 2x-HA BPF
// mirror + 1s poll falsely expire continuously active flows, whereas the 15s
// floor keeps them active so FlowActiveTimeout fires on schedule without
// idle-marker churn, expires once after traffic stops, and preserves exact
// close-remainder accounting.

func TestInactiveTimeoutFloorResolver_19509(t *testing.T) {
	floor := time.Duration(config.MinFlowInactiveTimeoutSeconds) * time.Second
	if floor != 15*time.Second {
		t.Fatalf("MinFlowInactiveTimeoutSeconds floor = %v, want 15s", floor)
	}

	// Below-floor (1..14), unset (0), negative (-1), and overflow all resolve to 15s.
	for _, secs := range []int{-1, 0, 1, 5, 10, 14, int(config.MaxDurationSeconds) + 1} {
		v9tc := v9TemplateContext(&config.NetFlowV9Template{FlowInactiveTimeout: secs})
		if v9tc.inactiveTimeout != floor {
			t.Errorf("v9TemplateContext(inactive=%d) = %v, want %v", secs, v9tc.inactiveTimeout, floor)
		}
		ipfixtc := ipfixTemplateContext(&config.NetFlowIPFIXTemplate{FlowInactiveTimeout: secs})
		if ipfixtc.inactiveTimeout != floor {
			t.Errorf("ipfixTemplateContext(inactive=%d) = %v, want %v", secs, ipfixtc.inactiveTimeout, floor)
		}
	}

	// Exact floor (15s) and above pass through unchanged.
	for _, secs := range []int{15, 16, 30, 300, int(config.MaxDurationSeconds)} {
		want := time.Duration(secs) * time.Second
		v9tc := v9TemplateContext(&config.NetFlowV9Template{FlowInactiveTimeout: secs})
		if v9tc.inactiveTimeout != want {
			t.Errorf("v9TemplateContext(inactive=%d) = %v, want %v", secs, v9tc.inactiveTimeout, want)
		}
		ipfixtc := ipfixTemplateContext(&config.NetFlowIPFIXTemplate{FlowInactiveTimeout: secs})
		if ipfixtc.inactiveTimeout != want {
			t.Errorf("ipfixTemplateContext(inactive=%d) = %v, want %v", secs, ipfixtc.inactiveTimeout, want)
		}
	}

	// Wiring check through ResolveV9TemplateGroups / ResolveIPFIXTemplateGroups:
	// leniently-loaded templates with flow-inactive-timeout 10/5 must ship 15s.
	v9Svc := &config.ServicesConfig{
		FlowMonitoring: &config.FlowMonitoringConfig{
			Version9: &config.NetFlowV9Config{
				Templates: map[string]*config.NetFlowV9Template{
					"subfloor": {Name: "subfloor", FlowActiveTimeout: 60, FlowInactiveTimeout: 10},
				},
			},
		},
	}
	v9Groups := ResolveV9TemplateGroups(v9Svc, samplingFO(&config.FlowServer{
		Address: "10.0.0.1", Port: 2055, Version: config.FlowServerVersion9, Version9Template: "subfloor",
	}))
	if len(v9Groups) != 1 || v9Groups[0].FlowInactiveTimeout != floor {
		t.Fatalf("ResolveV9TemplateGroups(inactive=10) = %+v, want single group with %v", v9Groups, floor)
	}

	ipfixSvc := &config.ServicesConfig{
		FlowMonitoring: &config.FlowMonitoringConfig{
			VersionIPFIX: &config.NetFlowIPFIXConfig{
				Templates: map[string]*config.NetFlowIPFIXTemplate{
					"subfloor": {Name: "subfloor", FlowActiveTimeout: 60, FlowInactiveTimeout: 5},
				},
			},
		},
	}
	ipfixGroups := ResolveIPFIXTemplateGroups(ipfixSvc, samplingFO(&config.FlowServer{
		Address: "10.0.0.1", Port: 4739, Version: config.FlowServerVersionIPFIX, VersionIPFIXTemplate: "subfloor",
	}))
	if len(ipfixGroups) != 1 || ipfixGroups[0].FlowInactiveTimeout != floor {
		t.Fatalf("ResolveIPFIXTemplateGroups(inactive=5) = %+v, want single group with %v", ipfixGroups, floor)
	}
}

// TestInactiveTimeoutMirrorCadenceNonVacuity_19509 models the userspace BPF
// session-mirror refresh cadence (10s nominal / 13s 2x-HA, with slice jitter)
// polled every 1s with a 100ms CollectDueExports tick:
//   - Controls (non-vacuity): sub-floor timeouts (9s, 10s, and the exact
//     rejected boundary 14s = MinFlowInactiveTimeoutSeconds-1 under 13.1s
//     2x-HA mirror + late 1s poll at 14.05s) falsely expire continuously
//     active flows.
//   - Enforced 15s floor: the same continuously active flow stays live across
//     10s, 10.1s, 13s, and 13.1s (with late poll at 14.05s) cycles, emits exact
//     active interims at 60s and 120s, leaves IdleLen()==0 during active
//     traffic, emits exactly one inactive final after traffic stops, and closes
//     with exact baseline parity (interim + final + close remainder == lifetime).
func TestInactiveTimeoutMirrorCadenceNonVacuity_19509(t *testing.T) {
	key := FlowKey{SrcIP: "10.0.0.10", DstIP: "198.51.100.20", SrcPort: 41000, DstPort: 443, Protocol: 6}

	type simResult struct {
		activeInterims     int
		activePhaseIdles   int
		activePhaseIdleLen int
		silenceIdleFinals  int
		exportedPkts       uint64
		exportedBytes      uint64
		lastMirroredPkts   uint64
		lastMirroredBytes  uint64
		closeTracked       bool
		closeBasePkts      uint64
		closeBaseBytes     uint64
	}

	simulate := func(inactive, mirrorCycle, pollPhase time.Duration) simResult {
		tr := NewFlowTracker(60*time.Second, inactive)
		t0 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		tr.TrackFlowOpenSimple(key, t0)

		var res simResult
		var livePkts, liveBytes uint64
		var mirrorPkts, mirrorBytes uint64
		nextMirror := t0.Add(mirrorCycle)
		nextPoll := t0.Add(pollPhase)

		// Step at 50ms resolution (with CollectDueExports running on the real
		// 100ms batchTicker cadence, step%2 == 0) so sub-100ms poll/mirror
		// phase offsets are faithfully modeled.
		// Phase 1 [0..125s]: continuous traffic (10 pkts/s, 1000 bytes/s).
		// Phase 2 (125s..165s]: silence; one final mirror sweep after 125s
		// publishes the last active packets, then counters stay flat.
		for step := 1; step <= 3300; step++ {
			now := t0.Add(time.Duration(step) * 50 * time.Millisecond)
			if step <= 2500 && step%20 == 0 {
				livePkts += 10
				liveBytes += 1000
			}
			if !now.Before(nextMirror) {
				mirrorPkts = livePkts
				mirrorBytes = liveBytes
				nextMirror = nextMirror.Add(mirrorCycle)
			}
			if !now.Before(nextPoll) {
				tr.TouchBidirectional(key, now, mirrorPkts, mirrorBytes, 0, 0)
				nextPoll = nextPoll.Add(time.Second)
			}
			if step%2 == 0 {
				hadLive := tr.Len() > 0
				due := tr.CollectDueExports(now)
				for _, rec := range due {
					res.exportedPkts += rec.Packets
					res.exportedBytes += rec.Bytes
					movedIdle := tr.Len() == 0 && hadLive
					if step <= 2500 {
						if movedIdle {
							res.activePhaseIdles++
						} else {
							res.activeInterims++
						}
					} else if movedIdle {
						res.silenceIdleFinals++
					}
				}
			}
			if step == 2500 {
				res.activePhaseIdleLen = tr.IdleLen()
			}
		}
		res.lastMirroredPkts = mirrorPkts
		res.lastMirroredBytes = mirrorBytes
		base, tracked := tr.CloseWithBaseline(key)
		res.closeBasePkts, res.closeBaseBytes, res.closeTracked = base.Packets, base.Bytes, tracked
		return res
	}

	// Non-vacuity controls:
	//  - 9s on 10s exact mirror expires every cycle (activeInterims=0, idles>=10).
	//  - 10s on 13s 2x-HA mirror expires every cycle (activeInterims=0, idles>=8).
	//  - 10s on 10.1s slice-jittered mirror loses active interims (idles>=2).
	//  - 14s (MinFlowInactiveTimeoutSeconds-1) on 13.1s 2x-HA mirror when the
	//    1s poll fired just before the mirror sweep (pollPhase=50ms -> polls at
	//    13.05s and 14.05s, missing 13.10s by 950ms) falsely expires at 14.00s!
	for _, ctrl := range []struct {
		name        string
		inactive    time.Duration
		mirrorCycle time.Duration
		pollPhase   time.Duration
		minIdle     int
		maxActive   int
	}{
		{"9s_on_10s_exact_mirror", 9 * time.Second, 10 * time.Second, 500 * time.Millisecond, 10, 0},
		{"10s_on_13s_ha_mirror", 10 * time.Second, 13 * time.Second, 500 * time.Millisecond, 8, 0},
		{"10s_on_10.1s_slice_jitter", 10 * time.Second, 10*time.Second + 100*time.Millisecond, 500 * time.Millisecond, 2, 1},
		{"14s_boundary_on_13.1s_ha_late_poll", time.Duration(config.MinFlowInactiveTimeoutSeconds-1) * time.Second, 13*time.Second + 100*time.Millisecond, 50 * time.Millisecond, 1, 2},
	} {
		r := simulate(ctrl.inactive, ctrl.mirrorCycle, ctrl.pollPhase)
		if r.activePhaseIdles < ctrl.minIdle || r.activeInterims > ctrl.maxActive {
			t.Fatalf("non-vacuity (%s) failed: activeInterims=%d activePhaseIdles=%d; want activeInterims<=%d, activePhaseIdles>=%d",
				ctrl.name, r.activeInterims, r.activePhaseIdles, ctrl.maxActive, ctrl.minIdle)
		}
	}

	// Enforced 15s floor succeeds across nominal, slice-jittered, and worst-case
	// 2x-HA (13.1s + late poll at 14.05s) mirror cycles.
	floor := time.Duration(config.MinFlowInactiveTimeoutSeconds) * time.Second
	for _, tc := range []struct {
		name        string
		mirrorCycle time.Duration
		pollPhase   time.Duration
	}{
		{"10s_nominal", 10 * time.Second, 500 * time.Millisecond},
		{"10.1s_slice_jitter", 10*time.Second + 100*time.Millisecond, 500 * time.Millisecond},
		{"13s_2x_ha", 13 * time.Second, 500 * time.Millisecond},
		{"13.1s_2x_ha_late_poll", 13*time.Second + 100*time.Millisecond, 50 * time.Millisecond},
	} {
		r := simulate(floor, tc.mirrorCycle, tc.pollPhase)
		if r.activePhaseIdles != 0 {
			t.Errorf("%s: got %d spurious inactive expiries during continuous traffic", tc.name, r.activePhaseIdles)
		}
		if r.activePhaseIdleLen != 0 {
			t.Errorf("%s: activePhaseIdleLen=%d, want 0", tc.name, r.activePhaseIdleLen)
		}
		if r.activeInterims != 2 {
			t.Errorf("%s: activeInterims=%d over 125s (60s active timeout), want 2", tc.name, r.activeInterims)
		}
		if r.silenceIdleFinals != 1 {
			t.Errorf("%s: silenceIdleFinals=%d after traffic stopped, want 1", tc.name, r.silenceIdleFinals)
		}
		if r.exportedPkts != 1250 || r.exportedBytes != 125000 {
			t.Errorf("%s: exported=(%d pkts, %d bytes), want (1250, 125000)", tc.name, r.exportedPkts, r.exportedBytes)
		}
		if !r.closeTracked || r.closeBasePkts != 1250 || r.closeBaseBytes != 125000 {
			t.Errorf("%s: CloseWithBaseline tracked=%v base=(%d, %d), want true (1250, 125000)",
				tc.name, r.closeTracked, r.closeBasePkts, r.closeBaseBytes)
		}
		// Verify exact close remainder for an unmirrored 17-packet tail (no double count).
		const unmirroredTailPkts, unmirroredTailBytes uint64 = 17, 1700
		lifetimePkts := r.lastMirroredPkts + unmirroredTailPkts
		lifetimeBytes := r.lastMirroredBytes + unmirroredTailBytes
		remPkts := satSub(lifetimePkts, r.closeBasePkts)
		remBytes := satSub(lifetimeBytes, r.closeBaseBytes)
		if remPkts != unmirroredTailPkts || remBytes != unmirroredTailBytes {
			t.Errorf("%s: close remainder = (%d, %d), want (%d, %d)",
				tc.name, remPkts, remBytes, unmirroredTailPkts, unmirroredTailBytes)
		}
	}
}
