package config

import (
	"strings"
	"testing"
)

func TestNonLTUnitEncapsulationRejectedStrict20329(t *testing.T) {
	rejectCases := []struct {
		name  string
		iface string
		encap string
	}{
		{"ge-frame-relay", "ge-0/0/1", "frame-relay"},
		{"ge-vlan", "ge-0/0/1", "vlan"},
		{"reth-frame-relay", "reth0", "frame-relay"},
		{"reth-vlan", "reth0", "vlan"},
	}

	for _, tc := range rejectCases {
		sets := []string{
			"set interfaces " + tc.iface + " unit 0 encapsulation " + tc.encap,
			"set interfaces " + tc.iface + " unit 0 family inet address 10.0.1.1/24",
		}
		t.Run("strict-"+tc.name, func(t *testing.T) {
			_, err := CompileConfig(flatTreeFromSets(t, sets...))
			if err == nil {
				t.Fatalf("%s: expected strict compile rejection, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), "encapsulation") || !strings.Contains(err.Error(), tc.encap) || !strings.Contains(err.Error(), "#20329") {
				t.Fatalf("%s: unexpected error %q", tc.name, err.Error())
			}
		})
		t.Run("lenient-"+tc.name, func(t *testing.T) {
			cfg, err := CompileConfigLenient(flatTreeFromSets(t, sets...))
			if err != nil {
				t.Fatalf("%s: lenient compile must not brick: %v", tc.name, err)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "#20329") && strings.Contains(w, tc.encap) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s: lenient compile missing #20329 warning; warnings=%v", tc.name, cfg.Warnings)
			}
		})
	}

	// Controls: ethernet on non-lt unit and valid paired lt-* ethernet units remain accepted.
	if _, err := CompileConfig(flatTreeFromSets(t,
		"set interfaces ge-0/0/1 unit 0 encapsulation ethernet",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
	)); err != nil {
		t.Fatalf("ge-0/0/1 unit 0 encapsulation ethernet control failed: %v", err)
	}
	if _, err := CompileConfig(flatTreeFromSets(t,
		"set interfaces lt-0/0/0 unit 1 encapsulation ethernet",
		"set interfaces lt-0/0/0 unit 1 peer-unit 2",
		"set interfaces lt-0/0/0 unit 1 family inet address 10.10.0.1/30",
		"set interfaces lt-0/0/0 unit 2 encapsulation ethernet",
		"set interfaces lt-0/0/0 unit 2 peer-unit 1",
		"set interfaces lt-0/0/0 unit 2 family inet address 10.10.0.2/30",
	)); err != nil {
		t.Fatalf("paired lt-* ethernet control failed: %v", err)
	}
}
