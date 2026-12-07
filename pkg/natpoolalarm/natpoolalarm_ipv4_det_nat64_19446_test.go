package natpoolalarm

import "testing"

// #19446: an IPv4-host deterministic pool referenced only by a `security nat
// nat64` rule-set silently falls back to round-robin PAT in the userspace
// dataplane (`deterministicNAT64V6Fields` rejects IPv4 hosts). The pool-alarm
// monitor must therefore evaluate its real PORTS leg (`flowOnly == false`)
// rather than misclassifying it as deterministic and silencing port-utilization
// alarms when `MaxTrackedFlows == 0` or ports exceed `raise-threshold`.
func TestNAT64OnlyIPv4DeterministicPoolMeasuresPortsLeg19446(t *testing.T) {
	m, rec, vb := newMon()
	cfg := cfgWithNAT64Only(80, 70, true, false)
	// Replace the IPv6 host prefix with an IPv4 host prefix (leniently loaded).
	cfg.Security.NAT.SourcePools["p64"].Deterministic.HostAddress = "100.64.0.0/28"

	// 90% port utilization with NO flow-cap telemetry (MaxTrackedFlows == 0):
	// an enforced deterministic pool would mark inapplicable and stay silent;
	// this NAT64-only IPv4 pool runs round-robin PAT and MUST raise at 90%.
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 90)))
	m.evaluate()
	alarms := m.ActiveAlarms()
	if len(alarms) != 1 || alarms[0].PoolName != "p64" || alarms[0].CurrentPct != 90 {
		t.Fatalf("#19446: NAT64-only IPv4 det pool falls back to PAT and must raise utilization alarm at 90%%, got %+v", alarms)
	}
	if reason := m.InapplicableReason("p64"); reason != "" {
		t.Fatalf("#19446: NAT64-only IPv4 det pool must not be marked inapplicable, got %q", reason)
	}
	if got := countMatch(rec.snapshot(), raisedTag); got != 1 {
		t.Fatalf("#19446: expected 1 raise syslog line, got %d", got)
	}

	// Drop below clear threshold -> clears cleanly.
	rec.reset()
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 60)))
	m.evaluate()
	if len(m.ActiveAlarms()) != 0 {
		t.Fatalf("#19446: expected utilization alarm cleared at 60%%, got %+v", m.ActiveAlarms())
	}
	if got := countMatch(rec.snapshot(), clearedTag); got != 1 {
		t.Fatalf("#19446: expected 1 clear syslog line, got %d", got)
	}

	// Control: genuine NAT64-only IPv6-host deterministic pool keeps ports leg
	// excluded (95% ports with healthy flow leg does NOT raise).
	mV6, _, vbV6 := newMon()
	cfgV6 := cfgWithNAT64Only(80, 70, true, false)
	vbV6.set(coherentView(cfgV6, poolStatusFlows("p64", 1, 1, 100, 95, 5, 100)))
	mV6.evaluate()
	if len(mV6.ActiveAlarms()) != 0 {
		t.Fatalf("#19446 control: enforced NAT64 IPv6 deterministic pool must keep ports leg excluded, got %+v", mV6.ActiveAlarms())
	}
}
