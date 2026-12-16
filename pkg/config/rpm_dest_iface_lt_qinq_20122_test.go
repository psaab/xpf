package config

import (
	"strings"
	"testing"
)

func TestRPMDestinationInterfaceRejectsLTAndAcceptsQinQ20122(t *testing.T) {
	baseSets := []string{
		"set interfaces lt-0/0/0 unit 1 encapsulation ethernet",
		"set interfaces lt-0/0/0 unit 1 peer-unit 2",
		"set interfaces lt-0/0/0 unit 1 family inet address 10.10.0.1/30",
		"set interfaces lt-0/0/0 unit 2 encapsulation ethernet",
		"set interfaces lt-0/0/0 unit 2 peer-unit 1",
		"set interfaces lt-0/0/0 unit 2 family inet address 10.10.0.2/30",
		"set interfaces ge-0/0/0 flexible-vlan-tagging",
		"set interfaces ge-0/0/0 unit 10 vlan-id 10",
		"set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.1/24",
		"set interfaces ge-0/0/0 unit 100 vlan-tags outer 0x88a8.100 inner 200",
		"set interfaces ge-0/0/0 unit 100 family inet address 10.0.100.1/24",
		"set interfaces ge-0/0/0 unit 200 vlan-id 200",
		"set interfaces ge-0/0/0 unit 200 inner-vlan-id 300",
		"set interfaces ge-0/0/0 unit 200 family inet address 10.0.200.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
	}

	rejectCases := []struct {
		name string
		dest string
		want string
	}{
		{"lt-unit", "lt-0/0/0.1", "logical-tunnel"},
		{"lt-linux-name", "lt-0-0-0.1", "logical-tunnel"},
		{"lt-bare", "lt-0/0/0", "logical-tunnel"},
	}

	for _, tc := range rejectCases {
		t.Run("strict-"+tc.name, func(t *testing.T) {
			sets := append(append([]string(nil), baseSets...),
				"set services rpm probe p1 test t1 target address 192.0.2.1",
				"set services rpm probe p1 test t1 destination-interface "+tc.dest,
			)
			_, err := CompileConfig(flatTreeFromSets(t, sets...))
			if err == nil {
				t.Fatalf("%s: expected strict compile rejection, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "#20122") {
				t.Fatalf("%s: unexpected error %q (want %q and #20122)", tc.name, err.Error(), tc.want)
			}
		})
		t.Run("lenient-"+tc.name, func(t *testing.T) {
			sets := append(append([]string(nil), baseSets...),
				"set services rpm probe p1 test t1 target address 192.0.2.1",
				"set services rpm probe p1 test t1 destination-interface "+tc.dest,
			)
			cfg, err := CompileConfigLenient(flatTreeFromSets(t, sets...))
			if err != nil {
				t.Fatalf("%s: lenient compile must not brick: %v", tc.name, err)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "#20122") && strings.Contains(w, tc.want) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s: lenient compile missing warning with %q/#20122; warnings=%v", tc.name, tc.want, cfg.Warnings)
			}
		})
	}

	// #20107 provisions real stacked 802.1ad+802.1Q QinQ kernel netdevs via
	// QinQSubInterfaceName and resolves them in ResolveKernelIfName, so valid
	// routed stacked QinQ units must be accepted and resolve to their stacked netdev.
	qinqCases := []struct {
		name  string
		dest  string
		outer int
		inner int
	}{
		{"qinq-vlan-tags", "ge-0/0/0.100", 100, 200},
		{"qinq-inner-vlan-id", "ge-0/0/0.200", 200, 300},
	}
	for _, tc := range qinqCases {
		t.Run("accept-"+tc.name, func(t *testing.T) {
			sets := append(append([]string(nil), baseSets...),
				"set services rpm probe p1 test t1 target address 192.0.2.1",
				"set services rpm probe p1 test t1 destination-interface "+tc.dest,
			)
			cfg, err := CompileConfig(flatTreeFromSets(t, sets...))
			if err != nil {
				t.Fatalf("%s: valid stacked QinQ destination-interface must compile (#20107): %v", tc.name, err)
			}
			wantDev := QinQSubInterfaceName("ge-0-0-0", tc.outer, tc.inner)
			if gotDev := cfg.ResolveKernelIfName(tc.dest); gotDev != wantDev {
				t.Fatalf("%s: ResolveKernelIfName(%q) = %q, want %q", tc.name, tc.dest, gotDev, wantDev)
			}
		})
	}

	// Controls: ordinary untagged and single-tag 802.1Q units must remain accepted.
	for _, dest := range []string{"ge-0/0/1.0", "ge-0/0/1", "ge-0/0/0.10"} {
		t.Run("accept-"+dest, func(t *testing.T) {
			sets := append(append([]string(nil), baseSets...),
				"set services rpm probe p1 test t1 target address 192.0.2.1",
				"set services rpm probe p1 test t1 destination-interface "+dest,
			)
			if _, err := CompileConfig(flatTreeFromSets(t, sets...)); err != nil {
				t.Fatalf("control destination-interface %s: unexpected error %v", dest, err)
			}
		})
	}
}
