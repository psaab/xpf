package ipmon

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestFilterOverlayForConfigLinearParseCountAndEdgeCases_19963 reproduces
// #19963: with R retained overlay entries backed by one R-route policy in the
// same routing instance (ordered adversarially in reverse of config order),
// FilterOverlayForConfig must parse each preferred-route prefix AT MOST ONCE
// (O(R), not O(R²)), preserve overlay entry order, and handle removed,
// metric-edited, interface-edited, literal-vs-interface flipped, and
// canonically equivalent prefixes identically.
func TestFilterOverlayForConfigLinearParseCountAndEdgeCases_19963(t *testing.T) {
	const routeCount = 64

	var parses atomic.Int64
	origParse := canonicalCIDRFn
	canonicalCIDRFn = func(s string) string {
		parses.Add(1)
		return origParse(s)
	}
	t.Cleanup(func() { canonicalCIDRFn = origParse })

	preferred := make([]*config.PreferredRoute, 0, routeCount+4)
	overlay := make([]config.RouteOverlayEntry, 0, routeCount+6)

	for i := 0; i < routeCount; i++ {
		cidr := fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
		gw := fmt.Sprintf("192.0.2.%d", (i%250)+1)
		preferred = append(preferred, &config.PreferredRoute{
			Destination:     cidr,
			NextHop:         gw,
			PreferredMetric: 5,
		})
	}
	// Add special cases:
	// 1. Non-canonical prefix spelling in config ("198.51.100.7/24" -> "198.51.100.0/24").
	preferred = append(preferred, &config.PreferredRoute{
		Destination:     "198.51.100.7/24",
		NextHop:         "192.0.2.251",
		PreferredMetric: 5,
	})
	// 2. Interface-typed next-hop route.
	preferred = append(preferred, &config.PreferredRoute{
		Destination:      "203.0.113.0/24",
		NextHopInterface: "ge-0/0/1.0",
		PreferredMetric:  7,
	})
	// 3. Literal route whose NextHop looks like an interface name (must not match interface-typed overlay).
	preferred = append(preferred, &config.PreferredRoute{
		Destination:     "198.18.0.0/24",
		NextHop:         "ge-0/0/2.0",
		PreferredMetric: 9,
	})

	// Build overlay in REVERSE order (worst case for linear scan) plus dropped cases.
	for i := routeCount - 1; i >= 0; i-- {
		cidr := fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
		gw := fmt.Sprintf("192.0.2.%d", (i%250)+1)
		overlay = append(overlay, config.RouteOverlayEntry{
			Destination: cidr,
			NextHop:     gw,
			Metric:      5,
			Policy:      "wan-large",
		})
	}
	// Retained canonically equivalent prefix.
	overlay = append(overlay, config.RouteOverlayEntry{
		Destination: "198.51.100.0/24",
		NextHop:     "192.0.2.251",
		Metric:      5,
		Policy:      "wan-large",
	})
	// Retained interface-typed entry (runtime resolved NextHop differs from NextHopInterface).
	overlay = append(overlay, config.RouteOverlayEntry{
		Destination:      "203.0.113.0/24",
		NextHop:          "192.0.2.254",
		NextHopInterface: "ge-0/0/1.0",
		Metric:           7,
		Policy:           "wan-large",
	})
	// Dropped: removed route.
	overlay = append(overlay, config.RouteOverlayEntry{
		Destination: "198.19.99.0/24",
		NextHop:     "192.0.2.1",
		Metric:      5,
		Policy:      "wan-large",
	})
	// Dropped: metric-changed route.
	overlay = append(overlay, config.RouteOverlayEntry{
		Destination: "10.0.0.0/24",
		NextHop:     "192.0.2.1",
		Metric:      99,
		Policy:      "wan-large",
	})
	// Dropped: interface-changed route.
	overlay = append(overlay, config.RouteOverlayEntry{
		Destination:      "203.0.113.0/24",
		NextHop:          "192.0.2.254",
		NextHopInterface: "ge-0/0/9.0",
		Metric:           7,
		Policy:           "wan-large",
	})
	// Dropped: interface-typed overlay against literal config entry with matching string.
	overlay = append(overlay, config.RouteOverlayEntry{
		Destination:      "198.18.0.0/24",
		NextHop:          "192.0.2.254",
		NextHopInterface: "ge-0/0/2.0",
		Metric:           9,
		Policy:           "wan-large",
	})

	ipmCfg := &config.IPMonitoringConfig{
		Policies: map[string]*config.IPMonitoringPolicy{
			"wan-large": {
				Name:            "wan-large",
				PreferredRoutes: preferred,
			},
			// Unreferenced policy must not be indexed or parsed at all.
			"unused-policy": {
				Name: "unused-policy",
				PreferredRoutes: []*config.PreferredRoute{
					{Destination: "172.16.0.0/16", NextHop: "192.0.2.1", PreferredMetric: 1},
				},
			},
		},
	}

	kept := FilterOverlayForConfig(overlay, ipmCfg)

	// Expect exact retained prefix of overlay (routeCount + 2 entries) in original order.
	wantKept := overlay[:routeCount+2]
	if !slices.Equal(kept, wantKept) {
		t.Fatalf("FilterOverlayForConfig mismatch: got len=%d, want len=%d", len(kept), len(wantKept))
	}

	// Parse count MUST be linear: exactly len(preferred) parses (never O(R²)).
	if got, want := parses.Load(), int64(len(preferred)); got != want {
		t.Fatalf("canonicalCIDR calls = %d, want %d (one parse per preferred route in referenced policy, #19963)", got, want)
	}
}
