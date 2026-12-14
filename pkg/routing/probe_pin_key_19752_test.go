package routing

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestProbeTestKeyInjectiveAndPinsDistinct19752(t *testing.T) {
	pairs := [][2]string{
		{"west/core", "http"},
		{"west", "core/http"},
		{"west\\", "core/http"},
		{"west", "\\core/http"},
		{"west\\/", "http"},
		{"west", "/http"},
		{"a/b/c", ""},
		{"a/b", "c"},
		{"a", "b/c"},
		{"", "a/b/c"},
	}
	seen := make(map[string][2]string, len(pairs))
	for _, p := range pairs {
		k := ProbeTestKey(p[0], p[1])
		if prev, dup := seen[k]; dup {
			t.Fatalf("ProbeTestKey collision: (%q,%q) and (%q,%q) both map to %q",
				prev[0], prev[1], p[0], p[1], k)
		}
		seen[k] = p
	}
	// Plain names preserve the readable "probe/test" form.
	if got := ProbeTestKey("WAN", "u5"); got != "WAN/u5" {
		t.Fatalf("ProbeTestKey(WAN, u5) = %q, want %q", got, "WAN/u5")
	}

	rpmCfg := &config.RPMConfig{
		Probes: map[string]*config.RPMProbe{
			"west/core": {
				Name: "west/core",
				Tests: map[string]*config.RPMTest{
					"http": {
						Name:                 "http",
						Target:               "198.51.100.1",
						NextHop:              "192.0.2.1",
						DestinationInterface: "ge-0/0/0.0",
					},
				},
			},
			"west": {
				Name: "west",
				Tests: map[string]*config.RPMTest{
					"core/http": {
						Name:                 "core/http",
						Target:               "198.51.100.2",
						NextHop:              "192.0.2.2",
						DestinationInterface: "ge-0/0/1.0",
					},
				},
			},
		},
	}

	pins := BuildProbePins(rpmCfg, nil, nil)
	if len(pins) != 2 {
		t.Fatalf("BuildProbePins returned %d pins, want 2: %+v", len(pins), pins)
	}
	if pins[0].TestKey == pins[1].TestKey {
		t.Fatalf("colliding TestKey %q for distinct probe/test pairs", pins[0].TestKey)
	}
	if pins[0].Mark == pins[1].Mark || pins[0].Table == pins[1].Table {
		t.Fatalf("expected distinct marks/tables: %+v vs %+v", pins[0], pins[1])
	}
	if pins[0].TestKey != ProbeTestKey("west", "core/http") || pins[1].TestKey != ProbeTestKey("west/core", "http") {
		t.Fatalf("unexpected pin order/keys: %q, %q", pins[0].TestKey, pins[1].TestKey)
	}
}
