package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestRIPQNHLowestMetricWins20229 verifies that when multiple qualified next
// hops share one IPv4 static destination, RIP offset-list selection picks the
// lowest representable metric regardless of next-hop lexical order or
// interface-only sorting, while preserving metric-16 infinity when 16 is the
// lowest configured metric (#20229).
func TestRIPQNHLowestMetricWins20229(t *testing.T) {
	m := New()
	fc := &FullConfig{
		StaticRoutes: []*config.StaticRoute{
			{
				// "192.0.2.10" sorts lexicographically BEFORE "192.0.2.9".
				// Before #20229, metric 25 (clamped to RIP infinity offset 15)
				// beat metric 3 (offset 2).
				Destination: "10.229.1.0/24",
				Preference:  5,
				NextHops: []config.NextHopEntry{
					{Address: "192.0.2.10", Metric: 25, HasMetric: true},
					{Address: "192.0.2.9", Metric: 3, HasMetric: true},
				},
			},
			{
				// Interface-only QNH (empty nextHop "") sorts BEFORE IP gateway;
				// metric 2 on gateway must still beat metric 16 on interface-only.
				Destination: "10.229.2.0/24",
				Preference:  5,
				NextHops: []config.NextHopEntry{
					{Interface: "ge-0/0/1.0", Metric: 16, HasMetric: true},
					{Address: "192.0.2.50", Metric: 2, HasMetric: true},
				},
			},
			{
				// Control: when the lowest representable metric is 16, RIP still
				// advertises infinity (offset 15).
				Destination: "10.229.3.0/24",
				Preference:  5,
				NextHops: []config.NextHopEntry{
					{Address: "192.0.2.60", Metric: 20, HasMetric: true},
					{Address: "192.0.2.61", Metric: 16, HasMetric: true},
				},
			},
		},
		RIP: &config.RIPConfig{
			Interfaces:   []string{"ge-0/0/1.0"},
			Redistribute: []string{"static"},
		},
	}

	got := m.buildManagedSection(fc)
	acl1 := ripQNHMetricACLName12531("global", "10.229.1.0/24")
	acl2 := ripQNHMetricACLName12531("global", "10.229.2.0/24")
	acl3 := ripQNHMetricACLName12531("global", "10.229.3.0/24")

	for _, want := range []string{
		" offset-list " + acl1 + " out 2\n",  // metric 3 -> offset 2 (not 15)
		" offset-list " + acl2 + " out 1\n",  // metric 2 -> offset 1 (not 15)
		" offset-list " + acl3 + " out 15\n", // lowest metric 16 -> infinity offset 15
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing expected RIP offset-list %q in rendered config:\n%s", strings.TrimSpace(want), got)
		}
	}
	if strings.Contains(got, " offset-list "+acl1+" out 15\n") {
		t.Errorf("10.229.1.0/24 selected lexicographically first metric-25 gateway instead of metric 3:\n%s", got)
	}
	if strings.Contains(got, " offset-list "+acl2+" out 15\n") {
		t.Errorf("10.229.2.0/24 selected interface-only metric-16 entry instead of metric 2:\n%s", got)
	}
}
