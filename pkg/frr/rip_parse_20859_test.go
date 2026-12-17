package frr

import (
	"context"
	"testing"
)

func TestGetRIPRoutesSeparatesFromAndInterface20859(t *testing.T) {
	t.Parallel()

	t.Run("standard_from_column_leaves_interface_empty", func(t *testing.T) {
		canned := `Codes: R - RIP, C - connected, S - Static, O - OSPF, B - BGP
Sub-codes:
      (n) - normal, (s) - static, (d) - default, (r) - redistribute,
      (i) - interface, (a/S) - aggregated/Suppressed

   Network            Next Hop         Metric From            Tag Time
R(n) 10.0.0.0/24      10.0.0.1              1 192.168.1.1       0 00:01:23
C(i) 192.168.1.0/24   0.0.0.0               1 self              0
`
		m := &Manager{exec: &fakeExecutor{vtyshResp: map[string]string{"show ip rip": canned}}}
		routes, err := m.GetRIPRoutes(context.Background())
		if err != nil {
			t.Fatalf("GetRIPRoutes: %v", err)
		}
		if len(routes) != 2 {
			t.Fatalf("got %d routes, want 2: %+v", len(routes), routes)
		}
		if routes[0] != (RIPRouteEntry{
			Network:   "10.0.0.0/24",
			NextHop:   "10.0.0.1",
			Metric:    "1",
			From:      "192.168.1.1",
			Interface: "",
		}) {
			t.Fatalf("routes[0] = %+v, want From=192.168.1.1 and empty Interface", routes[0])
		}
		if routes[1] != (RIPRouteEntry{
			Network:   "192.168.1.0/24",
			NextHop:   "0.0.0.0",
			Metric:    "1",
			From:      "self",
			Interface: "",
		}) {
			t.Fatalf("routes[1] = %+v, want connected row with From=self and empty Interface", routes[1])
		}
	})

	t.Run("observed_interface_column_populates_interface_only_when_present", func(t *testing.T) {
		canned := `Codes: R - RIP, C - connected
Network            Next Hop         Metric From            Interface
10.0.0.0/24        10.0.0.1         1      192.168.1.1     ge-0-0-0
192.168.1.0/24     0.0.0.0          1      self            ge-0-0-1
`
		m := &Manager{exec: &fakeExecutor{vtyshResp: map[string]string{"show ip rip": canned}}}
		routes, err := m.GetRIPRoutes(context.Background())
		if err != nil {
			t.Fatalf("GetRIPRoutes: %v", err)
		}
		if len(routes) != 2 {
			t.Fatalf("got %d routes, want 2", len(routes))
		}
		if routes[0].NextHop != "10.0.0.1" || routes[0].From != "192.168.1.1" || routes[0].Interface != "ge-0-0-0" {
			t.Fatalf("routes[0] = %+v, want NextHop=10.0.0.1 From=192.168.1.1 Interface=ge-0-0-0", routes[0])
		}
		if routes[1].From != "self" || routes[1].Interface != "ge-0-0-1" {
			t.Fatalf("routes[1] = %+v, want From=self Interface=ge-0-0-1", routes[1])
		}
	})

	t.Run("interface_only_header_leaves_from_empty", func(t *testing.T) {
		canned := `Network            Next Hop         Metric Interface
192.168.2.0/24     0.0.0.0          1      ge-0-0-2
`
		m := &Manager{exec: &fakeExecutor{vtyshResp: map[string]string{"show ip rip": canned}}}
		routes, err := m.GetRIPRoutes(context.Background())
		if err != nil {
			t.Fatalf("GetRIPRoutes: %v", err)
		}
		if len(routes) != 1 || routes[0].From != "" || routes[0].Interface != "ge-0-0-2" {
			t.Fatalf("routes = %+v, want empty From and Interface=ge-0-0-2", routes)
		}
	})

	t.Run("frr_10_7_multiline_codes_legend_and_error_banner", func(t *testing.T) {
		canned := `Codes: R - RIP, C - connected, S - Static, O - OSPF, B - BGP
       K - kernel route, L - local, * - FIB route
Sub-codes:
      (n) - normal, (s) - static, (d) - default, (r) - redistribute,
      (i) - interface, (a/S) - aggregated/Suppressed

   Network            Next Hop         Metric From            Tag Time
R(n) 10.0.0.0/24      10.0.0.1              1 192.168.1.1       0 00:01:23
`
		m := &Manager{exec: &fakeExecutor{vtyshResp: map[string]string{"show ip rip": canned}}}
		routes, err := m.GetRIPRoutes(context.Background())
		if err != nil {
			t.Fatalf("GetRIPRoutes: %v", err)
		}
		if len(routes) != 1 || routes[0].Network != "10.0.0.0/24" || routes[0].From != "192.168.1.1" {
			t.Fatalf("routes = %+v, want single route 10.0.0.0/24 (no legend leakage)", routes)
		}

		// % RIP instance not found banner must yield 0 routes.
		mErr := &Manager{exec: &fakeExecutor{vtyshResp: map[string]string{"show ip rip": "% RIP instance not found\n"}}}
		errRoutes, err := mErr.GetRIPRoutes(context.Background())
		if err != nil {
			t.Fatalf("GetRIPRoutes(banner): %v", err)
		}
		if len(errRoutes) != 0 {
			t.Fatalf("error banner parsed as bogus routes: %+v", errRoutes)
		}
	})

	t.Run("wrapped_prefix_ecmp_continuation_and_truncated_code_line", func(t *testing.T) {
		canned := `Codes: R - RIP, C - connected, S - Static, O - OSPF, B - BGP
   Network            Next Hop         Metric From            Tag Time
R(n) 192.168.100.128/25
                      10.0.0.1              1 192.168.1.1       0 00:01:23
                      10.0.0.2              1 192.168.1.2       0 00:01:24
R(n) 10.9.0.0/24 10.9.0.1
R(n) 10.2.0.0/24      10.2.0.1              3 192.168.1.3       0 00:02:00
`
		m := &Manager{exec: &fakeExecutor{vtyshResp: map[string]string{"show ip rip": canned}}}
		routes, err := m.GetRIPRoutes(context.Background())
		if err != nil {
			t.Fatalf("GetRIPRoutes: %v", err)
		}
		if len(routes) != 3 {
			t.Fatalf("got %d routes, want 3 (wrapped + ECMP + valid, truncated skipped): %+v", len(routes), routes)
		}
		if routes[0] != (RIPRouteEntry{Network: "192.168.100.128/25", NextHop: "10.0.0.1", Metric: "1", From: "192.168.1.1"}) {
			t.Fatalf("wrapped route = %+v", routes[0])
		}
		if routes[1] != (RIPRouteEntry{Network: "192.168.100.128/25", NextHop: "10.0.0.2", Metric: "1", From: "192.168.1.2"}) {
			t.Fatalf("ECMP continuation route = %+v", routes[1])
		}
		if routes[2] != (RIPRouteEntry{Network: "10.2.0.0/24", NextHop: "10.2.0.1", Metric: "3", From: "192.168.1.3"}) {
			t.Fatalf("post-truncated route = %+v", routes[2])
		}
	})
}
