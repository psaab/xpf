package userspace

import (
	"testing"
)

// #19256: end-to-end snapshot verification that a unit-level
// output-traffic-control-profile beats interface-level direct shaping-rate /
// burst-size / scheduler-map on the emitted InterfaceSnapshot, while sibling
// units without a profile still inherit the interface-level bindings.
func TestUnitProfileOverridesInterfaceLevelInSnapshot19256(t *testing.T) {
	cfg := compileCoSCfg4021(t, []string{
		"set class-of-service forwarding-classes queue 0 best-effort",
		"set class-of-service schedulers be-sched transmit-rate 5g",
		"set class-of-service scheduler-maps SM-PORT forwarding-class best-effort scheduler be-sched",
		"set class-of-service scheduler-maps SM-CUST forwarding-class best-effort scheduler be-sched",
		"set class-of-service traffic-control-profiles CUST-10M shaping-rate 10m",
		"set class-of-service traffic-control-profiles CUST-10M scheduler-map SM-CUST",
		"set interfaces ge-0/0/2 vlan-tagging",
		"set interfaces ge-0/0/2 unit 50 vlan-id 50",
		"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
		"set interfaces ge-0/0/2 unit 80 vlan-id 80",
		"set interfaces ge-0/0/2 unit 80 family inet address 172.16.80.1/24",
		"set class-of-service interfaces ge-0/0/2 shaping-rate 1g burst-size 200k",
		"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
		"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile CUST-10M",
		"set security zones security-zone trust interfaces ge-0/0/2.50",
		"set security zones security-zone trust interfaces ge-0/0/2.80",
		"set system dataplane-type userspace",
	})

	snaps := buildInterfaceSnapshots(cfg)
	byName := make(map[string]InterfaceSnapshot, len(snaps))
	for _, s := range snaps {
		byName[s.Name] = s
	}

	s50, ok := byName["ge-0/0/2.50"]
	if !ok {
		t.Fatal("missing snapshot row for ge-0/0/2.50")
	}
	if s50.CoSShapingRateBytesPerSec != 1_250_000 {
		t.Fatalf("ge-0/0/2.50 CoSShapingRateBytesPerSec = %d, want 1250000", s50.CoSShapingRateBytesPerSec)
	}
	if s50.CoSBurstSize != 0 {
		t.Fatalf("ge-0/0/2.50 CoSBurstSize = %d, want 0 (#hb166 G-10)", s50.CoSBurstSize)
	}
	if s50.CoSSchedulerMap != "SM-CUST" {
		t.Fatalf("ge-0/0/2.50 CoSSchedulerMap = %q, want SM-CUST", s50.CoSSchedulerMap)
	}

	s80, ok := byName["ge-0/0/2.80"]
	if !ok {
		t.Fatal("missing snapshot row for ge-0/0/2.80")
	}
	if s80.CoSShapingRateBytesPerSec != 125_000_000 {
		t.Fatalf("ge-0/0/2.80 CoSShapingRateBytesPerSec = %d, want 125000000", s80.CoSShapingRateBytesPerSec)
	}
	if s80.CoSBurstSize != 200_000 {
		t.Fatalf("ge-0/0/2.80 CoSBurstSize = %d, want 200000", s80.CoSBurstSize)
	}
	if s80.CoSSchedulerMap != "SM-PORT" {
		t.Fatalf("ge-0/0/2.80 CoSSchedulerMap = %q, want SM-PORT", s80.CoSSchedulerMap)
	}
}
