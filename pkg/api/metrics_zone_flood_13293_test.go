package api

import (
	"reflect"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// metrics_zone_flood_13293_test.go — #13293 (D4-10).
//
// ProcessStatus.ZoneFloodCounters / FloodCounterOverflowActive were populated
// by the helper (#3651) and decoded in Go, but no Prometheus emitter read them.
// Sibling ZoneCounterOverflowActive was exported (#6845); flood twin was not.

type zoneFloodOnlyCollector13293 struct {
	c      *xpfCollector
	status *dpuserspace.ProcessStatus
	cfg    *config.Config
}

func (z *zoneFloodOnlyCollector13293) Describe(ch chan<- *prometheus.Desc) {
	ch <- z.c.zoneFloodDropsTotal
	ch <- z.c.floodCounterOverflowActive
}

func (z *zoneFloodOnlyCollector13293) Collect(ch chan<- prometheus.Metric) {
	z.c.emitZoneFloodCounters(ch, z.status, z.cfg)
}

func gatherZoneFlood13293(t *testing.T, status *dpuserspace.ProcessStatus, cfg *config.Config) (map[string]float64, float64, bool) {
	t.Helper()
	apply := &dataplane.ApplyResult{ZoneIDs: map[string]uint32{
		"trust": config.StableZoneID("trust"), "untrust": config.StableZoneID("untrust"),
	}}
	dp := &descriptorCoverageDP{Manager: dataplane.New(), apply: apply}
	c := newCollector(&Server{dp: dp})
	reg := prometheus.NewRegistry()
	reg.MustRegister(&zoneFloodOnlyCollector13293{c: c, status: status, cfg: cfg})
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	out := map[string]float64{}
	overflow := 0.0
	hasOverflow := false
	for _, mf := range mfs {
		switch mf.GetName() {
		case "xpf_userspace_zone_flood_drops_total":
			for _, m := range mf.GetMetric() {
				var zone, kind string
				for _, l := range m.GetLabel() {
					if l.GetName() == "zone" {
						zone = l.GetValue()
					}
					if l.GetName() == "flood_type" {
						kind = l.GetValue()
					}
				}
				out[zone+"/"+kind] = m.GetCounter().GetValue()
			}
		case "xpf_userspace_flood_counter_overflow_active":
			ms := mf.GetMetric()
			if len(ms) != 1 {
				t.Fatalf("overflow metric count = %d, want 1", len(ms))
			}
			overflow = ms[0].GetGauge().GetValue()
			hasOverflow = true
		}
	}
	return out, overflow, hasOverflow
}

func testCfg13293() *config.Config {
	return &config.Config{Security: config.SecurityConfig{Zones: map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
	}}}
}

func TestZoneFloodCountersEmitted13293(t *testing.T) {
	cfg := testCfg13293()
	status := &dpuserspace.ProcessStatus{
		FloodCounterOverflowActive: true,
		ZoneFloodCounters: []dpuserspace.ZoneFloodCounterStatus{
			{ZoneID: config.StableZoneID("trust"), SynFloodEvents: 11, ICMPFloodEvents: 22, UDPFloodEvents: 33},
			{ZoneID: config.StableZoneID("untrust"), SynFloodEvents: 44, ICMPFloodEvents: 55, UDPFloodEvents: 66},
		},
	}
	got, overflow, hasOverflow := gatherZoneFlood13293(t, status, cfg)
	want := map[string]float64{
		"trust/syn_flood": 11, "trust/icmp_flood": 22, "trust/udp_flood": 33,
		"untrust/syn_flood": 44, "untrust/icmp_flood": 55, "untrust/udp_flood": 66,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("xpf_userspace_zone_flood_drops_total{%s} = %v, want %v (all=%v)", k, got[k], v, got)
		}
	}
	if !hasOverflow || overflow != 1 {
		t.Errorf("flood overflow gauge = %v present=%v, want 1", overflow, hasOverflow)
	}
}

func TestZoneFloodOverflowHealthyAndAbsent13293(t *testing.T) {
	cfg := testCfg13293()
	_, overflow, has := gatherZoneFlood13293(t, &dpuserspace.ProcessStatus{}, cfg)
	if !has || overflow != 0 {
		t.Errorf("healthy flood overflow = %v present=%v, want 0 present", overflow, has)
	}
	got, _, has := gatherZoneFlood13293(t, nil, cfg)
	if has || len(got) != 0 {
		t.Errorf("nil status must emit nothing, got overflowPresent=%v samples=%v", has, got)
	}
}

func TestZoneFloodUnknownZoneIDOmitted13293(t *testing.T) {
	cfg := testCfg13293()
	status := &dpuserspace.ProcessStatus{ZoneFloodCounters: []dpuserspace.ZoneFloodCounterStatus{
		{ZoneID: 9999, SynFloodEvents: 7},
	}}
	got, _, _ := gatherZoneFlood13293(t, status, cfg)
	if len(got) != 0 {
		t.Errorf("unknown zone ID must be omitted (no fabricated label), got %v", got)
	}
}

// Wiring: Collect must call the emitter after fetching status.
func TestCollectCallsZoneFloodEmitter13293(t *testing.T) {
	src := stripComments6845(readAPISource6845(t, "metrics.go"))
	const call = "c.emitZoneFloodCounters(ch, userspaceStatus"
	if !strings.Contains(src, call) {
		t.Fatalf("Collect does not call emitZoneFloodCounters; flood series emitted by nothing")
	}
	fetch := strings.Index(src, "userspaceStatus = fetchUserspaceStatus(dp)")
	if fetch < 0 || strings.Index(src, call) < fetch {
		t.Error("emitZoneFloodCounters called before status fetch")
	}
}

func assertZoneFloodSamples19504(t *testing.T, got, want map[string]float64) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("emitted %d flood samples, want %d\ngot:  %v\nwant: %v", len(got), len(want), got, want)
	}
	for k, w := range want {
		v, ok := got[k]
		if !ok {
			t.Errorf("missing xpf_userspace_zone_flood_drops_total{%s} (want %v; all=%v)", k, w, got)
			continue
		}
		if v != w {
			t.Errorf("xpf_userspace_zone_flood_drops_total{%s} = %v, want %v", k, v, w)
		}
	}
}

// #19504: idle slotted zones on a current helper (FloodCounterLayoutVersion > 0)
// must emit zero baselines for all three flood types so rate()/increase() see
// the first flood burst per zone.
func TestZoneFloodSlottedIdleZeroBaseline19504(t *testing.T) {
	cfg := testCfg13293()
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")

	idle := &dpuserspace.ProcessStatus{
		FloodCounterLayoutVersion:  1,
		FloodCounterSlottedZoneIDs: []uint32{untrustID, trustID},
	}
	gotIdle, overflow, hasOverflow := gatherZoneFlood13293(t, idle, cfg)
	if !hasOverflow || overflow != 0 {
		t.Errorf("idle overflow gauge = %v present=%v, want 0 present", overflow, hasOverflow)
	}
	assertZoneFloodSamples19504(t, gotIdle, map[string]float64{
		"trust/syn_flood":    0,
		"trust/icmp_flood":   0,
		"trust/udp_flood":    0,
		"untrust/syn_flood":  0,
		"untrust/icmp_flood": 0,
		"untrust/udp_flood":  0,
	})

	// First burst on trust/syn_flood advances 0 -> 17 while siblings and idle
	// zones remain present at 0.
	burst := &dpuserspace.ProcessStatus{
		FloodCounterLayoutVersion:  1,
		FloodCounterSlottedZoneIDs: []uint32{trustID, untrustID},
		ZoneFloodCounters: []dpuserspace.ZoneFloodCounterStatus{
			{ZoneID: trustID, SynFloodEvents: 17},
		},
	}
	gotBurst, _, _ := gatherZoneFlood13293(t, burst, cfg)
	assertZoneFloodSamples19504(t, gotBurst, map[string]float64{
		"trust/syn_flood":    17,
		"trust/icmp_flood":   0,
		"trust/udp_flood":    0,
		"untrust/syn_flood":  0,
		"untrust/icmp_flood": 0,
		"untrust/udp_flood":  0,
	})
}

// #19504: a published row emits all three flood types (including zero siblings),
// and overlaps / duplicates across ZoneFloodCounters and FloodCounterSlottedZoneIDs
// deduplicate without duplicate-series Gather errors.
func TestZoneFloodSiblingZerosAndDedup19504(t *testing.T) {
	cfg := testCfg13293()
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")

	status := &dpuserspace.ProcessStatus{
		FloodCounterLayoutVersion:  1,
		FloodCounterSlottedZoneIDs: []uint32{trustID, trustID, untrustID},
		ZoneFloodCounters: []dpuserspace.ZoneFloodCounterStatus{
			{ZoneID: trustID, SynFloodEvents: 9},
			{ZoneID: trustID, SynFloodEvents: 99, ICMPFloodEvents: 88},
		},
	}
	got, _, _ := gatherZoneFlood13293(t, status, cfg)
	assertZoneFloodSamples19504(t, got, map[string]float64{
		"trust/syn_flood":    9,
		"trust/icmp_flood":   0,
		"trust/udp_flood":    0,
		"untrust/syn_flood":  0,
		"untrust/icmp_flood": 0,
		"untrust/udp_flood":  0,
	})

	// Even with FloodCounterLayoutVersion == 0, an explicitly published row
	// proves that zone is measured and must emit its zero sibling flood types
	// without fabricating zeros for unmentioned zones.
	v0Row := &dpuserspace.ProcessStatus{
		ZoneFloodCounters: []dpuserspace.ZoneFloodCounterStatus{
			{ZoneID: trustID, UDPFloodEvents: 5},
		},
	}
	gotV0, _, _ := gatherZoneFlood13293(t, v0Row, cfg)
	assertZoneFloodSamples19504(t, gotV0, map[string]float64{
		"trust/syn_flood":  0,
		"trust/icmp_flood": 0,
		"trust/udp_flood":  5,
	})
}

// #19504: when FloodCounterOverflowActive is true (e.g. >63 zones or zid > u16::MAX),
// zones present in FloodCounterSlottedZoneIDs are still genuinely counted at zero
// and must emit zero baselines, while unslotted zones stay omitted.
func TestZoneFloodOverflowEmitsSlottedOnly19504(t *testing.T) {
	cfg := testCfg13293()
	trustID := config.StableZoneID("trust")

	status := &dpuserspace.ProcessStatus{
		FloodCounterLayoutVersion:  1,
		FloodCounterOverflowActive: true,
		FloodCounterSlottedZoneIDs: []uint32{trustID},
	}
	got, overflow, hasOverflow := gatherZoneFlood13293(t, status, cfg)
	if !hasOverflow || overflow != 1 {
		t.Errorf("overflow gauge = %v present=%v, want 1 present", overflow, hasOverflow)
	}
	assertZoneFloodSamples19504(t, got, map[string]float64{
		"trust/syn_flood":  0,
		"trust/icmp_flood": 0,
		"trust/udp_flood":  0,
	})
}

// #19504: pre-#3651 helpers (FloodCounterLayoutVersion == 0) must not get
// fabricated zero baselines, even if FloodCounterOverflowActive is false or
// slotted IDs are spuriously populated.
func TestZoneFloodVersionZeroNoFabricatedZeros19504(t *testing.T) {
	cfg := testCfg13293()
	trustID := config.StableZoneID("trust")

	gotEmpty, overflow, has := gatherZoneFlood13293(t, &dpuserspace.ProcessStatus{}, cfg)
	if !has || overflow != 0 {
		t.Errorf("version-0 overflow gauge = %v present=%v, want 0 present", overflow, has)
	}
	if len(gotEmpty) != 0 {
		t.Errorf("version-0 empty status must emit no flood series, got %v", gotEmpty)
	}

	gotSpurious, _, _ := gatherZoneFlood13293(t, &dpuserspace.ProcessStatus{
		FloodCounterLayoutVersion:  0,
		FloodCounterSlottedZoneIDs: []uint32{trustID},
	}, cfg)
	if len(gotSpurious) != 0 {
		t.Errorf("version-0 status must ignore FloodCounterSlottedZoneIDs, got %v", gotSpurious)
	}
}

// #19504: unknown and quarantined zone IDs in FloodCounterSlottedZoneIDs are
// omitted rather than assigned a fabricated or quarantined zone label.
func TestZoneFloodUnknownAndQuarantinedSlottedIDOmitted19504(t *testing.T) {
	cfg := testCfg13293()
	cfg.Security.Zones["junos-host"] = &config.ZoneConfig{Name: "junos-host"}
	trustID := config.StableZoneID("trust")
	reservedID := config.StableZoneID("junos-host")

	apply := &dataplane.ApplyResult{ZoneIDs: map[string]uint32{
		"trust":      trustID,
		"untrust":    config.StableZoneID("untrust"),
		"junos-host": reservedID,
	}}
	dp := &descriptorCoverageDP{Manager: dataplane.New(), apply: apply}
	c := newCollector(&Server{dp: dp})
	status := &dpuserspace.ProcessStatus{
		FloodCounterLayoutVersion:  1,
		FloodCounterSlottedZoneIDs: []uint32{9999, reservedID, trustID},
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(&zoneFloodOnlyCollector13293{c: c, status: status, cfg: cfg})
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "xpf_userspace_zone_flood_drops_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			var zone, kind string
			for _, l := range m.GetLabel() {
				if l.GetName() == "zone" {
					zone = l.GetValue()
				}
				if l.GetName() == "flood_type" {
					kind = l.GetValue()
				}
			}
			got[zone+"/"+kind] = m.GetCounter().GetValue()
		}
	}
	assertZoneFloodSamples19504(t, got, map[string]float64{
		"trust/syn_flood":  0,
		"trust/icmp_flood": 0,
		"trust/udp_flood":  0,
	})
}

// #19504: emitted flood-drop series follow deterministic sorted zone order and
// fixed flood_type order (syn_flood, icmp_flood, udp_flood).
func TestZoneFloodDeterministicOrder19504(t *testing.T) {
	cfg := testCfg13293()
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")

	apply := &dataplane.ApplyResult{ZoneIDs: map[string]uint32{
		"trust":   trustID,
		"untrust": untrustID,
	}}
	dp := &descriptorCoverageDP{Manager: dataplane.New(), apply: apply}
	c := newCollector(&Server{dp: dp})
	status := &dpuserspace.ProcessStatus{
		FloodCounterLayoutVersion:  1,
		FloodCounterSlottedZoneIDs: []uint32{untrustID, trustID},
		ZoneFloodCounters: []dpuserspace.ZoneFloodCounterStatus{
			{ZoneID: untrustID, ICMPFloodEvents: 3},
		},
	}
	ch := make(chan prometheus.Metric, 16)
	c.emitZoneFloodCounters(ch, status, cfg)
	close(ch)

	var order []string
	for m := range ch {
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("Write metric: %v", err)
		}
		if pb.Counter == nil {
			continue
		}
		var zone, kind string
		for _, l := range pb.GetLabel() {
			if l.GetName() == "zone" {
				zone = l.GetValue()
			}
			if l.GetName() == "flood_type" {
				kind = l.GetValue()
			}
		}
		order = append(order, zone+"/"+kind)
	}
	want := []string{
		"trust/syn_flood",
		"trust/icmp_flood",
		"trust/udp_flood",
		"untrust/syn_flood",
		"untrust/icmp_flood",
		"untrust/udp_flood",
	}
	if !reflect.DeepEqual(order, want) {
		t.Errorf("emission order = %v, want %v", order, want)
	}
}
