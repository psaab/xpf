package config

import (
	"strings"
	"testing"
)

// TestGREUnitOutputFilterConflictAdvisory20521 proves #20521:
// inheriting GRE units sharing one tunnel netdev (one ifindex) with disagreeing
// output filters — including one filtered unit and one unfiltered (`<none>`)
// sibling — must emit a commit-time advisory naming the exact units and hook
// before Rust refuses the snapshot with InterfaceFilterSharedIfindexConflict.
func TestGREUnitOutputFilterConflictAdvisory20521(t *testing.T) {
	t.Run("single-filtered-unit-and-unfiltered-sibling-warns", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set firewall family inet filter out-a term t1 then accept",
			"set interfaces gr-0/0/0 tunnel source 192.0.2.1",
			"set interfaces gr-0/0/0 tunnel destination 192.0.2.2",
			"set interfaces gr-0/0/0 unit 0 family inet address 10.10.0.1/30",
			"set interfaces gr-0/0/0 unit 0 family inet filter output out-a",
			"set interfaces gr-0/0/0 unit 1 family inet address 10.10.1.1/30",
		)
		found := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "gr-0/0/0") &&
				strings.Contains(w, "inet output") &&
				strings.Contains(w, "<none>") &&
				strings.Contains(w, "InterfaceFilterSharedIfindexConflict") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected GRE output-filter shared-ifindex conflict advisory, got warnings=%v", cfg.Warnings)
		}
	})

	t.Run("two-different-v6-output-filters-warns", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set firewall family inet6 filter out6-a term t1 then accept",
			"set firewall family inet6 filter out6-b term t1 then discard",
			"set interfaces gr-0/0/0 tunnel source 192.0.2.1",
			"set interfaces gr-0/0/0 tunnel destination 192.0.2.2",
			"set interfaces gr-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
			"set interfaces gr-0/0/0 unit 0 family inet6 filter output out6-a",
			"set interfaces gr-0/0/0 unit 1 family inet6 address 2001:db8:2::1/64",
			"set interfaces gr-0/0/0 unit 1 family inet6 filter output out6-b",
		)
		found := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "gr-0/0/0") &&
				strings.Contains(w, "inet6 output") &&
				strings.Contains(w, "out6-a") &&
				strings.Contains(w, "out6-b") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected GRE inet6 output-filter conflict advisory, got warnings=%v", cfg.Warnings)
		}
	})

	t.Run("matching-output-filters-on-all-units-silent", func(t *testing.T) {
		cfg := compileSetStrict(t,
			"set firewall family inet filter out-same term t1 then accept",
			"set interfaces gr-0/0/0 tunnel source 192.0.2.1",
			"set interfaces gr-0/0/0 tunnel destination 192.0.2.2",
			"set interfaces gr-0/0/0 unit 0 family inet address 10.10.0.1/30",
			"set interfaces gr-0/0/0 unit 0 family inet filter output out-same",
			"set interfaces gr-0/0/0 unit 1 family inet address 10.10.1.1/30",
			"set interfaces gr-0/0/0 unit 1 family inet filter output out-same",
		)
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "InterfaceFilterSharedIfindexConflict") {
				t.Fatalf("identical output filters must not warn: %s", w)
			}
		}
	})
}
