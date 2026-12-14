package eventengine

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/rpm"
)

func testRPMConfig19756(target, nextHop string) *config.Config {
	cfg := &config.Config{}
	if target != "" {
		cfg.Services.RPM = &config.RPMConfig{
			Probes: map[string]*config.RPMProbe{
				"wan": {
					Name: "wan",
					Tests: map[string]*config.RPMTest{
						"primary": {
							Name:      "primary",
							ProbeType: "icmp-ping",
							Target:    target,
							NextHop:   nextHop,
						},
					},
				},
			},
		}
	}
	return cfg
}

func TestRPMTargetChangeOrRemovalInvalidatesQueuedAction19756(t *testing.T) {
	failoverPol := &config.EventPolicy{
		Name:   "failover-wan",
		Events: []string{"ping_test_failed"},
		AttributesMatch: []string{
			"ping_test_failed.test-owner matches ^wan$",
			"ping_test_failed.test-name matches ^primary$",
		},
		ThenCommands: []string{"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.2"},
	}

	t.Run("TargetChangeWhileLockHeldDropsOldAction", func(t *testing.T) {
		e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failoverPol})
		defer e.Close()

		cfg1 := testRPMConfig19756("198.51.100.1", "")
		e.apply([]*config.EventPolicy{failoverPol}, cfg1, false)

		// Operator holds the config lock while the old measurement fails.
		if err := s.EnterConfigureSession("operator"); err != nil {
			t.Fatalf("EnterConfigureSession: %v", err)
		}
		e.HandleEvent(probeEvent19381("ping_test_failed", "wan", "primary"))
		waitFor(t, "action retrying on operator config lock", func() bool {
			return e.Stats().Retried >= 1
		})

		// Operator updates ONLY the RPM target without editing the event policy.
		cfg2 := testRPMConfig19756("198.51.100.2", "")
		e.apply([]*config.EventPolicy{failoverPol}, cfg2, false)
		s.ExitConfigureSession("operator")

		waitFor(t, "old-target action dropped stale", func() bool {
			return e.Stats().DroppedStale >= 1
		})
		if st := e.Stats(); st.Committed != 0 {
			t.Fatalf("old-target failover committed after target edit: stats=%+v", st)
		}
		if hasStaticRoute19381(s, "198.51.100.0/24") {
			t.Fatal("route committed from old RPM target after target change")
		}
	})

	t.Run("ProbeRemovalWhileLockHeldDropsOldAction", func(t *testing.T) {
		e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failoverPol})
		defer e.Close()

		cfg1 := testRPMConfig19756("198.51.100.1", "192.0.2.1")
		e.apply([]*config.EventPolicy{failoverPol}, cfg1, false)

		if err := s.EnterConfigureSession("operator"); err != nil {
			t.Fatalf("EnterConfigureSession: %v", err)
		}
		e.HandleEvent(probeEvent19381("ping_test_failed", "wan", "primary"))
		waitFor(t, "action retrying on operator config lock", func() bool {
			return e.Stats().Retried >= 1
		})

		// Operator removes the RPM test without touching the event policy.
		cfgRemoved := testRPMConfig19756("", "")
		e.apply([]*config.EventPolicy{failoverPol}, cfgRemoved, false)
		s.ExitConfigureSession("operator")

		waitFor(t, "removed-probe action dropped stale", func() bool {
			return e.Stats().DroppedStale >= 1
		})
		if st := e.Stats(); st.Committed != 0 {
			t.Fatalf("removed-probe action committed: stats=%+v", st)
		}
	})

	t.Run("UnrelatedEditControlPreservesValidAction", func(t *testing.T) {
		e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failoverPol})
		defer e.Close()

		cfg1 := testRPMConfig19756("198.51.100.1", "192.0.2.1")
		e.apply([]*config.EventPolicy{failoverPol}, cfg1, false)

		if err := s.EnterConfigureSession("operator"); err != nil {
			t.Fatalf("EnterConfigureSession: %v", err)
		}
		e.HandleEvent(probeEvent19381("ping_test_failed", "wan", "primary"))
		waitFor(t, "action retrying on operator config lock", func() bool {
			return e.Stats().Retried >= 1
		})

		// Unrelated edit: add a second probe while keeping ("wan","primary") identical.
		cfgUnrelated := testRPMConfig19756("198.51.100.1", "192.0.2.1")
		cfgUnrelated.Services.RPM.Probes["other"] = &config.RPMProbe{
			Name: "other",
			Tests: map[string]*config.RPMTest{
				"check": {Name: "check", ProbeType: "icmp-ping", Target: "203.0.113.1"},
			},
		}
		e.apply([]*config.EventPolicy{failoverPol}, cfgUnrelated, false)
		s.ExitConfigureSession("operator")

		waitFor(t, "unchanged-measurement action committed", func() bool {
			return e.Stats().Committed >= 1
		})
		if !hasStaticRoute19381(s, "198.51.100.0/24") {
			t.Fatal("control action dropped on unrelated RPM edit")
		}
	})

	t.Run("LateEventFromOldMeasurementIdentityIgnored", func(t *testing.T) {
		e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failoverPol})
		defer e.Close()

		cfgOld := testRPMConfig19756("198.51.100.1", "")
		oldID := rpm.ProbeMeasurementIdentity(cfgOld.Services.RPM.Probes["wan"].Tests["primary"], nil, cfgOld)

		cfgNew := testRPMConfig19756("198.51.100.2", "")
		e.apply([]*config.EventPolicy{failoverPol}, cfgNew, false)

		ev := probeEvent19381("ping_test_failed", "wan", "primary")
		ev.MeasurementIdentity = oldID

		// Synchronously verify evaluation rejects the stale-measurement event
		// before recording a probe verdict or triggering any policy (no worker
		// race that could yield a false PASS on revert).
		if triggered := e.evaluateEvent(ev); len(triggered) != 0 {
			t.Fatalf("evaluateEvent triggered %d policies for stale MeasurementIdentity, want 0", len(triggered))
		}
		e.mu.Lock()
		verdictSeq := e.verdicts.seq
		e.mu.Unlock()
		if verdictSeq != 0 {
			t.Fatalf("verdicts.seq = %d after stale-measurement event, want 0", verdictSeq)
		}

		e.HandleEvent(ev)
		if st := e.Stats(); st.Committed != 0 || st.QueueDepth != 0 {
			t.Fatalf("stale-measurement event was not ignored: stats=%+v", st)
		}
		if hasStaticRoute19381(s, "198.51.100.0/24") {
			t.Fatal("stale-measurement event committed route")
		}
	})

	t.Run("ABARevivalTargetV1ToV2ToV1DropsOldAction", func(t *testing.T) {
		e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failoverPol})
		defer e.Close()

		cfgV1 := testRPMConfig19756("198.51.100.1", "")
		e.apply([]*config.EventPolicy{failoverPol}, cfgV1, false)

		if err := s.EnterConfigureSession("operator"); err != nil {
			t.Fatalf("EnterConfigureSession: %v", err)
		}
		e.HandleEvent(probeEvent19381("ping_test_failed", "wan", "primary"))
		waitFor(t, "action retrying on operator config lock", func() bool {
			return e.Stats().Retried >= 1
		})

		// Change target V1 -> V2, then revert V2 -> V1 before releasing lock.
		// Monotonic measurement generation must prevent ABA revival of the
		// pre-change V1 action.
		cfgV2 := testRPMConfig19756("198.51.100.2", "")
		e.apply([]*config.EventPolicy{failoverPol}, cfgV2, false)
		e.apply([]*config.EventPolicy{failoverPol}, cfgV1, false)
		s.ExitConfigureSession("operator")

		waitFor(t, "ABA V1 action dropped stale", func() bool {
			return e.Stats().DroppedStale >= 1
		})
		if st := e.Stats(); st.Committed != 0 {
			t.Fatalf("ABA V1->V2->V1 revived old action: stats=%+v", st)
		}
		if hasStaticRoute19381(s, "198.51.100.0/24") {
			t.Fatal("route committed from pre-ABA V1 measurement")
		}
	})

	t.Run("ABARevivalRemoveAndReaddSameTargetDropsOldAction", func(t *testing.T) {
		e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failoverPol})
		defer e.Close()

		cfgV1 := testRPMConfig19756("198.51.100.1", "")
		e.apply([]*config.EventPolicy{failoverPol}, cfgV1, false)

		if err := s.EnterConfigureSession("operator"); err != nil {
			t.Fatalf("EnterConfigureSession: %v", err)
		}
		e.HandleEvent(probeEvent19381("ping_test_failed", "wan", "primary"))
		waitFor(t, "action retrying on operator config lock", func() bool {
			return e.Stats().Retried >= 1
		})

		// Delete probe then re-add identical target before releasing lock.
		cfgRemoved := testRPMConfig19756("", "")
		e.apply([]*config.EventPolicy{failoverPol}, cfgRemoved, false)
		e.apply([]*config.EventPolicy{failoverPol}, cfgV1, false)
		s.ExitConfigureSession("operator")

		waitFor(t, "removed/re-added action dropped stale", func() bool {
			return e.Stats().DroppedStale >= 1
		})
		if st := e.Stats(); st.Committed != 0 {
			t.Fatalf("remove+readd revived old action: stats=%+v", st)
		}
		if hasStaticRoute19381(s, "198.51.100.0/24") {
			t.Fatal("route committed from pre-removal measurement")
		}
	})
}
