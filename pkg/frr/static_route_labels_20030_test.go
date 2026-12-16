package frr

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestStaticRouteMPLSLabelRendering20030 verifies that outgoing MPLS imposition
// labels on static routes render FRR's canonical `label L1/L2/...` clause
// across IPv4, IPv6, VRF, FBF table, ECMP, and qualified next hops, while
// failing safe (omitting with a warning) on reserved explicit-null labels that
// FRR staticd rejects (#20030).
func TestStaticRouteMPLSLabelRendering20030(t *testing.T) {
	m := New()
	fc := &FullConfig{
		StaticRoutes: []*config.StaticRoute{
			{
				Destination: "10.10.0.0/24",
				Preference:  5,
				Labels:      []uint32{100, 200},
				NextHops: []config.NextHopEntry{
					{Address: "192.0.2.1"},
					{Address: "192.0.2.2", Preference: 20, HasPreference: true},
				},
			},
			{
				Destination: "10.11.0.0/24",
				Labels:      []uint32{300},
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.3"}},
			},
			{
				// Discard routes never carry an outgoing label stack.
				Destination: "10.12.0.0/24",
				Discard:     true,
				Preference:  5,
				Labels:      []uint32{400},
			},
		},
		Inet6StaticRoutes: []*config.StaticRoute{
			{
				Destination: "2001:db8:10::/48",
				Preference:  5,
				Labels:      []uint32{500, 600},
				NextHops: []config.NextHopEntry{
					{Address: "2001:db8::1"},
					{Address: "2001:db8::2", Preference: 25, HasPreference: true},
				},
			},
		},
		Instances: []InstanceConfig{
			{
				Name:    "BLUE",
				VRFName: "vrf-BLUE",
				StaticRoutes: []*config.StaticRoute{
					{
						Destination: "10.20.0.0/24",
						Preference:  5,
						Labels:      []uint32{700, 800},
						NextHops:    []config.NextHopEntry{{Address: "198.51.100.1"}},
					},
				},
				Inet6StaticRoutes: []*config.StaticRoute{
					{
						Destination: "2001:db8:20::/48",
						Preference:  5,
						Labels:      []uint32{900},
						NextHops:    []config.NextHopEntry{{Address: "2001:db8:20::1"}},
					},
				},
			},
			{
				Name:    "FBF",
				TableID: 100,
				StaticRoutes: []*config.StaticRoute{
					{
						Destination: "10.30.0.0/24",
						Preference:  5,
						Labels:      []uint32{1000},
						NextHops:    []config.NextHopEntry{{Address: "203.0.113.1"}},
					},
				},
			},
		},
	}

	got := m.buildManagedSection(fc)
	wantLines := []string{
		"ip route 10.10.0.0/24 192.0.2.1 5 label 100/200\n",
		"ip route 10.10.0.0/24 192.0.2.2 20 label 100/200\n",
		"ip route 10.11.0.0/24 192.0.2.3 5 label 300\n",
		"ip route 10.12.0.0/24 Null0 5\n",
		"ipv6 route 2001:db8:10::/48 2001:db8::1 5 label 500/600\n",
		"ipv6 route 2001:db8:10::/48 2001:db8::2 25 label 500/600\n",
		"ip route 10.20.0.0/24 198.51.100.1 5 label 700/800 vrf vrf-BLUE\n",
		"ipv6 route 2001:db8:20::/48 2001:db8:20::1 5 label 900 vrf vrf-BLUE\n",
		"ip route 10.30.0.0/24 203.0.113.1 5 label 1000 table 100\n",
	}
	for _, want := range wantLines {
		if !strings.Contains(got, want) {
			t.Errorf("missing expected line %q in rendered config:\n%s", strings.TrimSpace(want), got)
		}
	}
	if strings.Contains(got, "Null0 5 label") {
		t.Errorf("discard route must not carry a label clause:\n%s", got)
	}
}

// TestStaticRouteMPLSLabelReservedBelt20030 verifies that reserved labels
// (0..15, e.g. explicit-null 0/2) and oversized label stacks are omitted from
// FRR static routes with a warning rather than emitting syntax FRR staticd
// rejects (#20030).
func TestStaticRouteMPLSLabelReservedBelt20030(t *testing.T) {
	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	m := New()
	fc := &FullConfig{
		StaticRoutes: []*config.StaticRoute{
			{
				Destination: "10.40.0.0/24",
				Preference:  5,
				Labels:      []uint32{0}, // IPv4 explicit-null: FRR staticd rejects 0..15
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.40"}},
			},
			{
				Destination: "10.41.0.0/24",
				Preference:  5,
				Labels:      []uint32{16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28}, // > MaxMPLSStackDepth
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.41"}},
			},
		},
	}

	got := m.buildManagedSection(fc)
	if !strings.Contains(got, "ip route 10.40.0.0/24 192.0.2.40 5\n") {
		t.Errorf("reserved-label static route should still render plain IP route:\n%s", got)
	}
	if !strings.Contains(got, "ip route 10.41.0.0/24 192.0.2.41 5\n") {
		t.Errorf("oversized-stack static route should still render plain IP route:\n%s", got)
	}
	if strings.Contains(got, " label ") {
		t.Errorf("unsupported FRR label(s) must not emit a label clause:\n%s", got)
	}
	if !strings.Contains(logBuf.String(), "20030") {
		t.Errorf("expected warning mentioning #20030 on omitted labels, got logs:\n%s", logBuf.String())
	}
}
