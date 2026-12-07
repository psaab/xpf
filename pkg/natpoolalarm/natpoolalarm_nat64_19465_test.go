package natpoolalarm

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func cfgWithNAT64Only(raise, clear int, deterministic, addrOnly bool) *config.Config {
	cfg := &config.Config{}
	cfg.Security.NAT.PoolUtilizationAlarm = &config.PoolUtilizationAlarmConfig{
		RaiseThreshold: raise,
		ClearThreshold: clear,
	}
	pool := &config.NATPool{
		Name:              "p64",
		PortLow:           1,
		PortHigh:          100,
		Addresses:         []string{"198.51.100.1/32"},
		PortNoTranslation: addrOnly,
	}
	if deterministic {
		pool.Deterministic = &config.DeterministicNATConfig{
			BlockSize:   10,
			HostAddress: "2001:db8::/32",
		}
	}
	cfg.Security.NAT.SourcePools = map[string]*config.NATPool{"p64": pool}
	// NAT64-only: cfg.Security.NAT.Source is intentionally empty (#5144 makes
	// every valid NAT64 source pool NAT64-only).
	cfg.Security.NAT.NAT64 = []*config.NAT64RuleSet{
		{Name: "rs64", Prefix: "64:ff9b::/96", SourcePool: "p64"},
	}
	return cfg
}

// #19465: a NAT64-only PAT source pool must evaluate the utilization leg
// (raise -> hold -> clear with RT_NAT syslog and ActiveAlarms state).
func TestNAT64OnlyPoolUtilizationRaiseHoldClear19465(t *testing.T) {
	m, rec, vb := newMon()
	cfg := cfgWithNAT64Only(80, 70, false, false)

	// Below raise: silent.
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 79)))
	m.evaluate()
	if len(m.ActiveAlarms()) != 0 || len(rec.snapshot()) != 0 {
		t.Fatalf("below raise must not alarm; alarms=%+v lines=%+v", m.ActiveAlarms(), rec.snapshot())
	}

	// Cross raise threshold: raise once with RT_NAT syslog.
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 85)))
	m.evaluate()
	alarms := m.ActiveAlarms()
	if len(alarms) != 1 || alarms[0].PoolName != "p64" || alarms[0].CurrentPct != 85 {
		t.Fatalf("expected active NAT64 utilization alarm at 85%%, got %+v", alarms)
	}
	if got := countMatch(rec.snapshot(), raisedTag); got != 1 {
		t.Fatalf("expected 1 raise syslog line, got %d: %+v", got, rec.snapshot())
	}
	if !strings.Contains(rec.snapshot()[0].msg, `pool-name="p64"`) {
		t.Fatalf("raise syslog missing pool-name=p64: %s", rec.snapshot()[0].msg)
	}
	if reason := m.InapplicableReason("p64"); reason != "" {
		t.Fatalf("PAT NAT64 pool must not be inapplicable, got %q", reason)
	}

	// Hysteresis band [70, 80): hold without emitting.
	rec.reset()
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 75)))
	m.evaluate()
	if len(m.ActiveAlarms()) != 1 || m.ActiveAlarms()[0].CurrentPct != 75 {
		t.Fatalf("hysteresis band must hold and refresh pct, got %+v", m.ActiveAlarms())
	}
	if len(rec.snapshot()) != 0 {
		t.Fatalf("hysteresis hold must emit nothing, got %+v", rec.snapshot())
	}

	// Drop below clear threshold: clear once with RT_NAT syslog.
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 69)))
	m.evaluate()
	if len(m.ActiveAlarms()) != 0 {
		t.Fatalf("expected NAT64 utilization alarm cleared, got %+v", m.ActiveAlarms())
	}
	if got := countMatch(rec.snapshot(), clearedTag); got != 1 {
		t.Fatalf("expected 1 clear syslog line, got %d: %+v", got, rec.snapshot())
	}
}

// #19465: a NAT64-only source pool must evaluate the exhaustion leg (silent
// first-sight baseline -> raise on positive delta -> silent refresh on second
// positive delta -> clear after 3 clean ticks -> silent rebase on allocator
// rebuild with RT_NAT syslog and ActiveExhaustionAlarms state).
func TestNAT64OnlyPoolExhaustionRaiseAndClear19465(t *testing.T) {
	m, rec, vb := newMon()
	cfg := cfgWithNAT64Only(80, 70, false, false)

	tick := func(seq, allocID, exh uint64) {
		v := coherentView(cfg, PoolStatus{
			PoolName:        "p64",
			AddressCount:    1,
			PortLow:         1,
			PortHigh:        100,
			UsedPorts:       10,
			LiveFlows:       10,
			MaxTrackedFlows: 100,
			AllocatorID:     allocID,
			ExhaustionTotal: exh,
		})
		v.StatusSequence = seq
		v.ProcGen = 1
		vb.set(v)
		m.evaluate()
	}

	// First sighting baselines silently.
	tick(1, 99, 0)
	if len(m.ActiveExhaustionAlarms()) != 0 || len(rec.snapshot()) != 0 {
		t.Fatalf("first sighting must baseline silently; alarms=%+v lines=%+v",
			m.ActiveExhaustionAlarms(), rec.snapshot())
	}

	// Positive delta raises exhaustion alarm + RT_NAT syslog.
	tick(2, 99, 3)
	exh := m.ActiveExhaustionAlarms()
	if len(exh) != 1 || exh[0].PoolName != "p64" || exh[0].Events != 3 {
		t.Fatalf("expected active NAT64 exhaustion alarm (events=3), got %+v", exh)
	}
	if got := countMatch(rec.snapshot(), "NAT_POOL_EXHAUSTION_ALARM_RAISED"); got != 1 {
		t.Fatalf("expected 1 exhaustion raise syslog line, got %d: %+v", got, rec.snapshot())
	}

	// Second positive delta while raised refreshes Events with zero new syslog.
	rec.reset()
	tick(3, 99, 8)
	exh = m.ActiveExhaustionAlarms()
	if len(exh) != 1 || exh[0].Events != 5 {
		t.Fatalf("expected refreshed NAT64 exhaustion alarm (events=5), got %+v", exh)
	}
	if len(rec.snapshot()) != 0 {
		t.Fatalf("exhaustion refresh while raised must emit no syslog, got %+v", rec.snapshot())
	}

	// 2 clean ticks hold; 3rd clean tick clears.
	tick(4, 99, 8)
	tick(5, 99, 8)
	if len(m.ActiveExhaustionAlarms()) != 1 || len(rec.snapshot()) != 0 {
		t.Fatalf("2 clean ticks must hold exhaustion alarm; alarms=%+v lines=%+v",
			m.ActiveExhaustionAlarms(), rec.snapshot())
	}
	tick(6, 99, 8)
	if len(m.ActiveExhaustionAlarms()) != 0 {
		t.Fatalf("3rd clean tick must clear exhaustion alarm, got %+v", m.ActiveExhaustionAlarms())
	}
	if got := countMatch(rec.snapshot(), "NAT_POOL_EXHAUSTION_ALARM_CLEARED"); got != 1 {
		t.Fatalf("expected 1 exhaustion clear syslog line, got %d: %+v", got, rec.snapshot())
	}

	// Allocator rebuild (AllocatorID 99 -> 100) with restarted non-zero count
	// silently rebases without raising; a later delta on the new ID raises.
	rec.reset()
	tick(7, 100, 5)
	if len(m.ActiveExhaustionAlarms()) != 0 || len(rec.snapshot()) != 0 {
		t.Fatalf("allocator rebuild must rebase silently; alarms=%+v lines=%+v",
			m.ActiveExhaustionAlarms(), rec.snapshot())
	}
	tick(8, 100, 7)
	exh = m.ActiveExhaustionAlarms()
	if len(exh) != 1 || exh[0].Events != 2 {
		t.Fatalf("post-rebase delta must raise with events=2, got %+v", exh)
	}
}

// #19465: deterministic NAT64-only pools follow flow-only eligibility,
// InapplicableReason (including clearAll and unreference pruning), and
// exhaustion rules, whereas NAT64-only `port no-translation` pools still
// allocate translated ports in the helper and therefore evaluate the real
// ports leg instead of being misclassified as address-only.
func TestNAT64OnlyDeterministicAndAddrOnlyParity19465(t *testing.T) {
	t.Run("deterministic NAT64 pool excludes ports leg, watches flow leg and exhaustion", func(t *testing.T) {
		m, rec, vb := newMon()
		cfg := cfgWithNAT64Only(80, 70, true, false)

		// 95% ports with healthy flow leg must NOT raise.
		v := coherentView(cfg, PoolStatus{
			PoolName:        "p64",
			AddressCount:    1,
			PortLow:         1,
			PortHigh:        100,
			UsedPorts:       95,
			LiveFlows:       10,
			MaxTrackedFlows: 100,
			AllocatorID:     7,
			ExhaustionTotal: 0,
		})
		v.StatusSequence = 1
		vb.set(v)
		m.evaluate()
		if len(m.ActiveAlarms()) != 0 || m.InapplicableReason("p64") != "" {
			t.Fatalf("deterministic NAT64 pool with flow cap must stay silent & applicable; alarms=%+v reason=%q",
				m.ActiveAlarms(), m.InapplicableReason("p64"))
		}

		// At flow cap + exhaustion delta raises both utilization (flow leg) and exhaustion.
		v2 := coherentView(cfg, PoolStatus{
			PoolName:        "p64",
			AddressCount:    1,
			PortLow:         1,
			PortHigh:        100,
			UsedPorts:       10,
			LiveFlows:       90,
			MaxTrackedFlows: 100,
			AllocatorID:     7,
			ExhaustionTotal: 2,
		})
		v2.StatusSequence = 2
		vb.set(v2)
		m.evaluate()
		if len(m.ActiveAlarms()) != 1 || m.ActiveAlarms()[0].CurrentPct != 90 {
			t.Fatalf("deterministic NAT64 flow leg must raise at 90%%, got %+v", m.ActiveAlarms())
		}
		if len(m.ActiveExhaustionAlarms()) != 1 || m.ActiveExhaustionAlarms()[0].Events != 2 {
			t.Fatalf("deterministic NAT64 exhaustion leg must raise (events=2), got %+v", m.ActiveExhaustionAlarms())
		}

		// Legacy no-cap sample marks deterministic NAT64 pool inapplicable.
		v3 := coherentView(cfg, PoolStatus{
			PoolName:        "p64",
			AddressCount:    1,
			PortLow:         1,
			PortHigh:        100,
			UsedPorts:       95,
			LiveFlows:       0,
			MaxTrackedFlows: 0,
			AllocatorID:     7,
			ExhaustionTotal: 2,
		})
		v3.StatusSequence = 3
		vb.set(v3)
		m.evaluate()
		if len(m.ActiveAlarms()) != 0 {
			t.Fatalf("no-cap deterministic NAT64 pool must clear active utilization alarm, got %+v", m.ActiveAlarms())
		}
		if reason := m.InapplicableReason("p64"); !strings.Contains(reason, "cannot predict per-block exhaustion") {
			t.Fatalf("expected deterministic InapplicableReason, got %q", reason)
		}

		// Removing NAT64 rule-set prunes exhaustion alarm AND InapplicableReason.
		rec.reset()
		unreferenced := cfgWithNAT64Only(80, 70, true, false)
		unreferenced.Security.NAT.NAT64 = nil
		v4 := coherentView(unreferenced)
		v4.StatusSequence = 4
		vb.set(v4)
		m.evaluate()
		if len(m.ActiveExhaustionAlarms()) != 0 {
			t.Fatalf("unreferenced NAT64 pool must prune exhaustion alarm, got %+v", m.ActiveExhaustionAlarms())
		}
		if reason := m.InapplicableReason("p64"); reason != "" {
			t.Fatalf("unreferenced NAT64 pool must prune InapplicableReason, got %q", reason)
		}
		if got := countMatch(rec.snapshot(), "NAT_POOL_EXHAUSTION_ALARM_CLEARED"); got != 1 {
			t.Fatalf("expected 1 exhaustion clear on NAT64 unreference, got %d", got)
		}
	})

	t.Run("disabling pool-utilization-alarm clears InapplicableReason via clearAll", func(t *testing.T) {
		m, _, vb := newMon()
		cfg := cfgWithNAT64Only(80, 70, true, false)
		vb.set(coherentView(cfg, PoolStatus{
			PoolName:        "p64",
			AddressCount:    1,
			PortLow:         1,
			PortHigh:        100,
			UsedPorts:       95,
			MaxTrackedFlows: 0,
		}))
		m.evaluate()
		if reason := m.InapplicableReason("p64"); reason == "" {
			t.Fatal("precondition: deterministic no-cap NAT64 pool must be marked inapplicable")
		}
		disabled := cfgWithNAT64Only(80, 70, true, false)
		disabled.Security.NAT.PoolUtilizationAlarm = nil
		vb.set(coherentView(disabled))
		m.evaluate()
		if reason := m.InapplicableReason("p64"); reason != "" {
			t.Fatalf("clearAll on disabled alarm must clear InapplicableReason, got %q", reason)
		}
	})

	t.Run("NAT64-only port no-translation pool still evaluates real ports leg", func(t *testing.T) {
		m, rec, vb := newMon()
		cfg := cfgWithNAT64Only(80, 70, false, true)
		vb.set(coherentView(cfg, PoolStatus{
			PoolName:        "p64",
			AddressCount:    1,
			PortLow:         1024,
			PortHigh:        1123, // 100 ports
			UsedPorts:       85,   // 85% ports (>= raise 80%)
			LiveFlows:       10,   // 10% flows (< raise 80%, so only ports leg can raise)
			MaxTrackedFlows: 100,
		}))
		m.evaluate()
		alarms := m.ActiveAlarms()
		if len(alarms) != 1 || alarms[0].PoolName != "p64" || alarms[0].CurrentPct != 85 {
			t.Fatalf("NAT64-only port no-translation pool must evaluate real ports leg and raise at 85%%, got %+v", alarms)
		}
		if got := countMatch(rec.snapshot(), raisedTag); got != 1 {
			t.Fatalf("expected 1 raise syslog line, got %d", got)
		}
		if reason := m.InapplicableReason("p64"); reason != "" {
			t.Fatalf("NAT64-only port no-translation pool must not be inapplicable, got %q", reason)
		}
	})
}
