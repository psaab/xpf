package natpoolalarm

import (
	"strings"
	"testing"
	"time"
)

func TestRenderAlarmsDetail(t *testing.T) {
	alarms := []ActiveAlarm{
		{PoolName: "p1", CurrentPct: 85, RaiseThreshold: 80, ClearThreshold: 70, FirstSeen: time.Date(2026, 6, 20, 1, 2, 3, 0, time.UTC)},
		{PoolName: "p2", CurrentPct: 75, RaiseThreshold: 80, ClearThreshold: 70},
	}
	var b strings.Builder
	// Start after two pre-existing alarms (e.g. screen alarms numbered 1,2).
	got := RenderAlarms(&b, alarms, 2, true)
	if got != 4 {
		t.Fatalf("count = %d, want 4", got)
	}
	out := b.String()
	if !strings.Contains(out, "Alarm 3:") || !strings.Contains(out, "Alarm 4:") {
		t.Fatalf("numbering wrong:\n%s", out)
	}
	if !strings.Contains(out, "Class: NAT") || !strings.Contains(out, "Severity: Minor") {
		t.Fatalf("class/severity wrong:\n%s", out)
	}
	if !strings.Contains(out, "NAT source pool p1 utilization alarm active: current 85% (raise-threshold 80%, clear-threshold 70%)") {
		t.Fatalf("p1 description wrong:\n%s", out)
	}
	if !strings.Contains(out, "NAT source pool p2 utilization alarm held: current 75% (raise-threshold 80%, clear-threshold 70%)") {
		t.Fatalf("p2 held description wrong:\n%s", out)
	}
	if strings.Contains(out, "exceeds raise-threshold") {
		t.Fatalf("detail must not falsely assert 'exceeds raise-threshold':\n%s", out)
	}
	if !strings.Contains(out, "First seen: 2026-06-20 01:02:03") {
		t.Fatalf("first-seen line missing:\n%s", out)
	}
	// p2 has a zero FirstSeen → no first-seen line for it.
	if strings.Count(out, "First seen:") != 1 {
		t.Fatalf("zero FirstSeen must omit the first-seen line:\n%s", out)
	}
}

func TestRenderAlarmsSummary(t *testing.T) {
	alarms := []ActiveAlarm{{PoolName: "p1", CurrentPct: 85, RaiseThreshold: 80}}
	var b strings.Builder
	got := RenderAlarms(&b, alarms, 0, false)
	if got != 1 {
		t.Fatalf("summary count = %d, want 1", got)
	}
	if b.String() != "" {
		t.Fatalf("summary mode must write no body, got %q", b.String())
	}
}

func TestRenderAlarmsEmpty(t *testing.T) {
	var b strings.Builder
	got := RenderAlarms(&b, nil, 3, true)
	if got != 3 || b.String() != "" {
		t.Fatalf("empty alarms must not change count or write: count=%d out=%q", got, b.String())
	}
}

func TestMonitorHysteresis85To75To69RendersFactually19742(t *testing.T) {
	m, _, vb := newMon()
	cfg := cfgWithNAT64Only(80, 70, false, false)

	// 85% -> raises active alarm.
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 85)))
	m.evaluate()
	active85 := m.ActiveAlarms()
	if len(active85) != 1 || active85[0].CurrentPct != 85 || active85[0].RaiseThreshold != 80 || active85[0].ClearThreshold != 70 {
		t.Fatalf("85%% active alarms = %+v", active85)
	}
	var out85 strings.Builder
	RenderAlarms(&out85, active85, 0, true)
	if !strings.Contains(out85.String(), "NAT source pool p64 utilization alarm active: current 85% (raise-threshold 80%, clear-threshold 70%)") {
		t.Fatalf("85%% render = %q", out85.String())
	}

	// 80% exact equality -> active without falsely saying "exceeds".
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 80)))
	m.evaluate()
	var out80 strings.Builder
	RenderAlarms(&out80, m.ActiveAlarms(), 0, true)
	if !strings.Contains(out80.String(), "NAT source pool p64 utilization alarm active: current 80% (raise-threshold 80%, clear-threshold 70%)") {
		t.Fatalf("80%% render = %q", out80.String())
	}

	// 75% in hysteresis band -> held factually, never "75% exceeds 80%".
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 75)))
	m.evaluate()
	active75 := m.ActiveAlarms()
	if len(active75) != 1 || active75[0].CurrentPct != 75 || active75[0].ClearThreshold != 70 {
		t.Fatalf("75%% held alarms = %+v", active75)
	}
	var out75 strings.Builder
	RenderAlarms(&out75, active75, 0, true)
	if !strings.Contains(out75.String(), "NAT source pool p64 utilization alarm held: current 75% (raise-threshold 80%, clear-threshold 70%)") {
		t.Fatalf("75%% render = %q", out75.String())
	}
	if strings.Contains(out75.String(), "exceeds") {
		t.Fatalf("75%% held render must not claim 'exceeds': %q", out75.String())
	}

	// 69% below clear-threshold -> alarm clears and renders empty.
	vb.set(coherentView(cfg, poolStatus("p64", 1, 1, 100, 69)))
	m.evaluate()
	if got := m.ActiveAlarms(); len(got) != 0 {
		t.Fatalf("69%% active alarms = %+v, want empty", got)
	}
	var out69 strings.Builder
	if cnt := RenderAlarms(&out69, m.ActiveAlarms(), 0, true); cnt != 0 || out69.Len() != 0 {
		t.Fatalf("69%% render cnt=%d out=%q, want 0/empty", cnt, out69.String())
	}
}
