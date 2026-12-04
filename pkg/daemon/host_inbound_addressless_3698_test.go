package daemon

import (
	"log/slog"
	"testing"

	"github.com/psaab/xpf/internal/testlog"
	"github.com/psaab/xpf/pkg/config"
)

// addresslessDaemonCfg builds a config with one zone (wan) whose interface has
// no address (the #3698 fail-open window) and one zone (trust) with a static
// address (scoped). withWANAddr controls whether wan's interface has resolved an
// address yet, simulating a DHCP lease landing.
func addresslessDaemonCfg(withWANAddr bool) *config.Config {
	cfg := &config.Config{}
	wan := &config.InterfaceUnit{Number: 0}
	if withWANAddr {
		wan.Addresses = []string{"203.0.113.9/24"}
	}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0-0-0": {Name: "ge-0-0-0", Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, Addresses: []string{"10.0.1.10/24"}},
		}},
		"ge-0-0-1": {Name: "ge-0-0-1", Units: map[int]*config.InterfaceUnit{0: wan}},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust": {Name: "trust", Interfaces: []string{"ge-0-0-0.0"}},
		"wan":   {Name: "wan", Interfaces: []string{"ge-0-0-1.0"}},
	}
	return cfg
}

// TestLogHostInboundAddresslessTransitions is the #3698 fail-on-revert proof for
// the daemon-side observability: an addressless enforcing zone logs a WARN once
// on ENTRY (not every apply), and an INFO on RECOVERY when it gains an address.
func TestLogHostInboundAddresslessTransitions(t *testing.T) {
	rec := testlog.Capture(t, slog.LevelDebug)

	d := &Daemon{}

	warnsFor := func(zone string) int {
		n := 0
		for _, r := range rec.Records() {
			if r.Level == slog.LevelWarn && r.Attrs["zone"] == zone {
				n++
			}
		}
		return n
	}
	infosFor := func(zone string) int {
		n := 0
		for _, r := range rec.Records() {
			if r.Level == slog.LevelInfo && r.Attrs["zone"] == zone {
				n++
			}
		}
		return n
	}

	// Apply 1: wan is addressless → exactly one WARN for wan, none for trust.
	d.logHostInboundAddresslessTransitions(addresslessDaemonCfg(false))
	if warnsFor("wan") != 1 {
		t.Fatalf("first apply: wan warns = %d, want 1", warnsFor("wan"))
	}
	if warnsFor("trust") != 0 {
		t.Errorf("scoped trust zone must not warn, got %d", warnsFor("trust"))
	}
	if d.hostInboundFailOpen.addresslessZones["wan"] != true {
		t.Errorf("state not tracked: hostInboundFailOpen.addresslessZones[wan] = %v", d.hostInboundFailOpen.addresslessZones["wan"])
	}

	// Apply 2: still addressless → NO new WARN (state-transition dedup).
	d.logHostInboundAddresslessTransitions(addresslessDaemonCfg(false))
	if warnsFor("wan") != 1 {
		t.Fatalf("second apply: wan warns = %d, want 1 (dedup — must not re-log a persisting window)", warnsFor("wan"))
	}

	// Apply 3: wan gains an address → one INFO recovery, no new WARN, state cleared.
	d.logHostInboundAddresslessTransitions(addresslessDaemonCfg(true))
	if infosFor("wan") != 1 {
		t.Errorf("recovery: wan infos = %d, want 1 (window closed)", infosFor("wan"))
	}
	if warnsFor("wan") != 1 {
		t.Errorf("recovery must not emit another warn, wan warns = %d", warnsFor("wan"))
	}
	if d.hostInboundFailOpen.addresslessZones["wan"] {
		t.Errorf("state not cleared after recovery: hostInboundFailOpen.addresslessZones[wan] still set")
	}
}
