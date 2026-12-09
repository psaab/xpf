package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// #19317: verify Go->Rust snapshot wiring for global default-source-session-limit
// override/unlimited, per-profile limit-session source-ip-based unlimited, and
// per-reason drop counter ordinal 19 -> GlobalCtrScreenDefaultSessionLimit.
func TestDefaultSourceSessionLimitSnapshotWiring19317(t *testing.T) {
	t.Run("flow-default-unset", func(t *testing.T) {
		snap := buildFlowSnapshot(&config.Config{})
		if snap.DefaultSourceSessionLimit != 0 || snap.DefaultSourceSessionLimitDisable {
			t.Fatalf("unset flow snap = (%d, %v), want (0, false)",
				snap.DefaultSourceSessionLimit, snap.DefaultSourceSessionLimitDisable)
		}
	})

	t.Run("flow-global-unlimited", func(t *testing.T) {
		cfg := &config.Config{
			Security: config.SecurityConfig{
				Flow: config.FlowConfig{
					DefaultSourceSessionLimitSet: true,
					DefaultSourceSessionLimit:    0,
				},
			},
		}
		snap := buildFlowSnapshot(cfg)
		if !snap.DefaultSourceSessionLimitDisable || snap.DefaultSourceSessionLimit != 0 {
			t.Fatalf("unlimited flow snap = (%d, %v), want (0, true)",
				snap.DefaultSourceSessionLimit, snap.DefaultSourceSessionLimitDisable)
		}
	})

	t.Run("flow-global-override", func(t *testing.T) {
		cfg := &config.Config{
			Security: config.SecurityConfig{
				Flow: config.FlowConfig{
					DefaultSourceSessionLimitSet: true,
					DefaultSourceSessionLimit:    16384,
				},
			},
		}
		snap := buildFlowSnapshot(cfg)
		if snap.DefaultSourceSessionLimitDisable || snap.DefaultSourceSessionLimit != 16384 {
			t.Fatalf("override flow snap = (%d, %v), want (16384, false)",
				snap.DefaultSourceSessionLimit, snap.DefaultSourceSessionLimitDisable)
		}
	})

	t.Run("per-profile-unlimited-publishes-and-is-not-inert", func(t *testing.T) {
		cfg := &config.Config{
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"cgnat": {Name: "cgnat", ScreenProfile: "cgnat-no-limit"},
				},
				Screen: map[string]*config.ScreenProfile{
					"cgnat-no-limit": {
						Name: "cgnat-no-limit",
						LimitSession: config.LimitSessionScreen{
							SourceIPBasedUnlimited: true,
						},
					},
				},
			},
		}
		snaps := buildScreenSnapshots(cfg)
		if len(snaps) != 1 || !snaps[0].SessionLimitSrcUnlimited || snaps[0].SessionLimitSrc != 0 {
			t.Fatalf("buildScreenSnapshots = %+v, want 1 snapshot with SessionLimitSrcUnlimited=true", snaps)
		}
		if inert := ScreenInertProfileRefs(cfg); len(inert) != 0 {
			t.Fatalf("per-profile unlimited must not be classified inert; got %+v", inert)
		}
	})

	t.Run("default-session-limit-ordinal-is-distinct", func(t *testing.T) {
		const defaultOrd = 19
		const configuredOrd = 14
		if dataplane.ScreenReasonCounters[defaultOrd].Reason != "default-session-limit-src" {
			t.Fatalf("ordinal %d reason = %q, want default-session-limit-src",
				defaultOrd, dataplane.ScreenReasonCounters[defaultOrd].Reason)
		}
		if dataplane.ScreenReasonCounters[defaultOrd].Index != dataplane.GlobalCtrScreenDefaultSessionLimit {
			t.Fatalf("ordinal %d index = %d, want %d",
				defaultOrd, dataplane.ScreenReasonCounters[defaultOrd].Index, dataplane.GlobalCtrScreenDefaultSessionLimit)
		}
		if dataplane.ScreenReasonCounters[defaultOrd].Index == dataplane.ScreenReasonCounters[configuredOrd].Index {
			t.Fatalf("default quota counter index must differ from configured session-limit index")
		}
		if dataplane.GlobalCtrMax != 48 {
			t.Fatalf("GlobalCtrMax = %d, want 48 (must not cross live BPF pin ABI)", dataplane.GlobalCtrMax)
		}
	})

	t.Run("unlimited-beats-positive-source-ip-based-in-snapshot", func(t *testing.T) {
		cfg := &config.Config{
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"cgnat": {Name: "cgnat", ScreenProfile: "both"},
				},
				Screen: map[string]*config.ScreenProfile{
					"both": {
						Name: "both",
						LimitSession: config.LimitSessionScreen{
							SourceIPBased:          100,
							SourceIPBasedUnlimited: true,
						},
					},
				},
			},
		}
		snaps := buildScreenSnapshots(cfg)
		if len(snaps) != 1 || !snaps[0].SessionLimitSrcUnlimited || snaps[0].SessionLimitSrc != 0 {
			t.Fatalf("buildScreenSnapshots = %+v, want SessionLimitSrcUnlimited=true, SessionLimitSrc=0", snaps)
		}
	})

	t.Run("sync-bpf-counters-pushes-default-session-limit-to-userspace-only-offset", func(t *testing.T) {
		m := New()
		drops := make([]uint64, dataplane.ScreenReasonDropCount)
		drops[19] = 42
		drops[14] = 7
		status := &ProcessStatus{
			Bindings: []BindingStatus{
				{Slot: 0, ScreenDrops: 49, ScreenReasonDrops: drops},
			},
		}
		m.mu.Lock()
		m.syncBPFCountersLocked(status)
		m.mu.Unlock()
		if got := m.bpfShim.ReadUserspaceCounterOffset(dataplane.GlobalCtrScreenDefaultSessionLimit); got != 42 {
			t.Fatalf("default-session-limit-src offset = %d, want 42", got)
		}
		if got := m.bpfShim.ReadUserspaceCounterOffset(dataplane.GlobalCtrScreenSessionLimit); got != 7 {
			t.Fatalf("configured session-limit offset = %d, want 7", got)
		}
	})
}
