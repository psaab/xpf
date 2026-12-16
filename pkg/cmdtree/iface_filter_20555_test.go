package cmdtree

import "testing"

// TestInterfaceSummaryFilterMatches20555 verifies #20555:
// dot-boundary anchoring and authored/kernel spelling normalization prevent
// numeric-prefix collisions (`reth0.5` vs `reth0.50`, `ge-0/0/1` vs
// `ge-0/0/10.0`) while accepting physical parents, exact units, and dash-form
// kernel spellings.
func TestInterfaceSummaryFilterMatches20555(t *testing.T) {
	tests := []struct {
		filter string
		member string
		want   bool
	}{
		{"", "reth0.50", true},
		{"reth0.50", "reth0.50", true},
		{"reth0.5", "reth0.50", false},
		{"reth0", "reth0.50", true},
		{"reth0", "reth01.0", false},
		{"ge-0/0/1", "ge-0/0/1.0", true},
		{"ge-0/0/1", "ge-0/0/10.0", false},
		{"ge-0-0-1", "ge-0/0/1.0", true},
		{"ge-0-0-1.0", "ge-0/0/1.0", true},
		{"ge-0-0-1", "ge-0/0/10.0", false},
		{"ge-0-0-1.5", "ge-0/0/1.50", false},
		{"lo", "lo.abc", true},
	}
	for _, tc := range tests {
		if got := InterfaceSummaryFilterMatches(tc.filter, tc.member); got != tc.want {
			t.Errorf("InterfaceSummaryFilterMatches(%q, %q) = %v, want %v", tc.filter, tc.member, got, tc.want)
		}
	}
}
