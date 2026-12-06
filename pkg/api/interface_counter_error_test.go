// #3464: a per-interface counter-read failure must be surfaced with a uniform
// degraded/unavailable signal across the REST surfaces and Prometheus, not
// handled divergently (one API drops the row, another shows a misleading clean
// 0, Prometheus silently omits the sample with no error metric). An operator
// must be able to tell "interface idle" (real 0) from "counter bridge
// unavailable" (read failed).
//
// Contract:
//   - REST /stats/interfaces (ifaceStatsHandler): KEEP the row with
//     InterfaceStats.Unavailable=true instead of dropping it (the old
//     `continue` made the interface vanish).
//   - REST /interfaces (interfacesHandler): KEEP the row, set Unavailable=true
//     instead of leaving a clean 0.
//   - Prometheus (collectInterfaceCounters): SKIP the per-interface sample (no
//     misleading 0) AND bump xpf_interface_counter_read_errors_total.
//
// FAIL-ON-REVERT:
//   - Restoring the `continue` in ifaceStatsHandler drops the lo row entirely,
//     so no row carries Unavailable=true -> the stats assertion goes RED.
//   - Dropping the interfacesHandler `else { is.Unavailable = true }` leaves the
//     resolved row at Unavailable=false -> the inventory assertion goes RED.
//   - Dropping the collectInterfaceCounters bump leaves
//     xpf_interface_counter_read_errors_total stuck at 0 -> the collector
//     assertion goes RED.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"

	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// ifaceCounterErrAPIDP is a loaded apiRuntimeDataPlane whose per-interface
// counter reads always fail, modeling a degraded counter bridge / userspace
// shim. Other reads embed the real (empty) Manager.
type ifaceCounterErrAPIDP struct {
	*dataplane.Manager
}

func (d *ifaceCounterErrAPIDP) IsLoaded() bool { return true }

func (d *ifaceCounterErrAPIDP) ReadInterfaceCounters(int) (dataplane.InterfaceCounterValue, error) {
	return dataplane.InterfaceCounterValue{}, errors.New("counter bridge degraded")
}

// requireLoopback skips the test when the loopback ("lo") cannot be resolved
// (a restricted sandbox may deny the netlink lookup). The descriptor-coverage
// store binds lo.0, and ResolveKernelIfName("lo.0")=="lo", so the read path is
// only reached where loopback resolves — same posture as
// TestCollectorDescriptorCoverage.
func requireLoopback(t *testing.T) {
	t.Helper()
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skipf("net.InterfaceByName(\"lo\") unavailable in this environment (%v)", err)
	}
}

func decodeInterfaceStats(t *testing.T, body []byte) []InterfaceStats {
	t.Helper()
	var resp struct {
		Success bool             `json:"success"`
		Data    []InterfaceStats `json:"data"`
		Error   string           `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v; body=%s", err, body)
	}
	if !resp.Success {
		t.Fatalf("response success=false, error=%q", resp.Error)
	}
	return resp.Data
}

func TestIfaceStatsHandlerKeepsRowWithUnavailableOnReadError(t *testing.T) {
	requireLoopback(t)
	s := &Server{
		store: newDescriptorCoverageStore(t),
		dp:    &ifaceCounterErrAPIDP{Manager: dataplane.New()},
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/stats/interfaces", nil)
	s.ifaceStatsHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("ifaceStatsHandler status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	rows := decodeInterfaceStats(t, rr.Body.Bytes())

	var degraded *InterfaceStats
	for i := range rows {
		if rows[i].Ifindex > 0 && rows[i].Unavailable {
			degraded = &rows[i]
			break
		}
	}
	if degraded == nil {
		t.Fatalf("no interface row carried Unavailable=true on a counter read failure "+
			"— the row must be KEPT with a degraded marker, not dropped (#3464). rows=%+v", rows)
	}
	// Counters must stay 0 (not authoritative under Unavailable), and the row
	// must not have leaked stale data.
	if degraded.RxPackets != 0 || degraded.TxPackets != 0 || degraded.RxBytes != 0 || degraded.TxBytes != 0 {
		t.Errorf("unavailable row carried nonzero counters %+v; want all 0", *degraded)
	}
}

func TestInterfacesHandlerFlagsUnavailableOnReadError(t *testing.T) {
	requireLoopback(t)
	s := &Server{
		store: newDescriptorCoverageStore(t),
		dp:    &ifaceCounterErrAPIDP{Manager: dataplane.New()},
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/interfaces", nil)
	s.interfacesHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("interfacesHandler status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	rows := decodeInterfaceStats(t, rr.Body.Bytes())

	// The resolved interface row (lo, Ifindex>0) must be flagged Unavailable;
	// a clean 0 would be indistinguishable from a real idle interface.
	var sawResolved bool
	for _, r := range rows {
		if r.Ifindex > 0 {
			sawResolved = true
			if !r.Unavailable {
				t.Errorf("resolved interface %q reported counters as a clean 0 on a read "+
					"failure (Unavailable=false) — must be flagged degraded (#3464). row=%+v", r.Name, r)
			}
		}
	}
	if !sawResolved {
		t.Fatalf("no resolved interface row present; fixture/loopback not wired. rows=%+v", rows)
	}
}

func TestCollectInterfaceCountersSkipsAndCountsReadErrors(t *testing.T) {
	requireLoopback(t)
	srv := &Server{store: newDescriptorCoverageStore(t)}
	c := newCollector(srv)
	dp := &ifaceCounterErrAPIDP{Manager: dataplane.New()}

	ch := make(chan prometheus.Metric, 64)
	c.collectInterfaceCounters(ch, dp)
	// #3464: the error-total sample is emitted by emitInterfaceCounterReadErrors
	// (called after collectInterfaceCounters in Collect). Mirror that order.
	c.emitInterfaceCounterReadErrors(ch)
	close(ch)

	var perInterfaceEmitted int
	var errTotal float64
	var sawErrTotal bool
	for m := range ch {
		desc := m.Desc().String()
		var pbm dto.Metric
		if err := m.Write(&pbm); err != nil {
			t.Fatalf("metric write: %v", err)
		}
		if strings.Contains(desc, "xpf_interface_counter_read_errors_total") {
			sawErrTotal = true
			errTotal = pbm.GetCounter().GetValue()
			continue
		}
		// Any xpf_interface_{packets,bytes}_total sample emitted on an
		// all-failing DP would be a misleading 0 — that is the bug.
		if strings.Contains(desc, "xpf_interface_") {
			perInterfaceEmitted++
		}
	}

	if perInterfaceEmitted != 0 {
		t.Errorf("collectInterfaceCounters emitted %d per-interface samples on an "+
			"all-failing DP; want 0 (skip, not a misleading 0)", perInterfaceEmitted)
	}
	if !sawErrTotal {
		t.Fatal("xpf_interface_counter_read_errors_total was not emitted")
	}
	if errTotal <= 0 {
		t.Errorf("xpf_interface_counter_read_errors_total = %v, want > 0 (a read failure "+
			"must bump the interface scrape-error counter)", errTotal)
	}
}

// #19503 supersedes #13273's missing-netdev bump: an absent kernel netdev
// (e.g., an HA peer-only interface such as fab1 on node0 or a logical-only
// RETH VLAN unit) is not a counter-bridge failure and must omit samples
// without bumping xpf_interface_counter_read_errors_total (reconciling with
// pkg/api/README.md and REST/gRPC handling).
func TestCollectInterfaceCountersMissingLinkOmitsWithoutReadError13273(t *testing.T) {
	const missingIfName = "ge-13273-absent"
	if _, err := net.InterfaceByName(missingIfName); err == nil {
		t.Fatalf("test precondition: %q unexpectedly exists", missingIfName)
	}
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure(): %v", err)
	}
	if _, err := store.LoadSet("set interfaces " + missingIfName + " unit 0 family inet"); err != nil {
		t.Fatalf("LoadSet(): %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit(): %v", err)
	}
	c := newCollector(&Server{store: store})
	ch := make(chan prometheus.Metric, 8)
	c.collectInterfaceCounters(ch, &ifaceCounterErrAPIDP{Manager: dataplane.New()})
	c.emitInterfaceCounterReadErrors(ch)
	close(ch)

	var errorTotal float64
	var sawErrTotal bool
	var perIfaceSamples int
	for metric := range ch {
		desc := metric.Desc().String()
		if strings.Contains(desc, "xpf_interface_counter_read_errors_total") {
			var pbm dto.Metric
			if err := metric.Write(&pbm); err != nil {
				t.Fatalf("metric.Write(): %v", err)
			}
			sawErrTotal = true
			errorTotal = pbm.GetCounter().GetValue()
			continue
		}
		if strings.Contains(desc, "xpf_interface_") {
			perIfaceSamples++
		}
	}
	if !sawErrTotal {
		t.Fatal("xpf_interface_counter_read_errors_total was not emitted")
	}
	if perIfaceSamples != 0 {
		t.Fatalf("emitted %d per-interface samples for absent netdev, want 0", perIfaceSamples)
	}
	if errorTotal != 0 {
		t.Fatalf("xpf_interface_counter_read_errors_total = %v for absent kernel netdev, want 0 (#19503)", errorTotal)
	}
}

type loadedUserspaceAdapterDP19503 struct {
	*dpuserspace.LegacyDataPlaneAdapter
}

func (d *loadedUserspaceAdapterDP19503) IsLoaded() bool { return true }

// #19503: realistic userspace firewall config containing lo0, fxp0, em0, fab0,
// peer-only fab1 (absent from kernel), tunnel gr-0/0/0, bound physical
// ge-0/0/0, and VLAN unit ge-0/0/0.50. Two consecutive scrapes with healthy
// helper status must leave xpf_interface_counter_read_errors_total == 0 while
// publishing live counters for ge-0/0/0; helper unavailability or a missing
// expected AF_XDP binding must increment xpf_interface_counter_read_errors_total.
func TestCollectInterfaceCountersHealthyUserspaceConfigZeroErrors19503(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure(): %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    lo0 {
        unit 0 { family inet { address 127.0.0.1/32; } }
    }
    fxp0 {
        unit 0 { family inet { address 192.0.2.1/24; } }
    }
    em0 {
        unit 0 { family inet { address 10.99.12.1/30; } }
    }
    fab0 {
        unit 0 { family inet { address 10.99.13.1/30; } }
    }
    fab1 {
        unit 0 { family inet { address 10.99.13.2/30; } }
    }
    gr-0/0/0 {
        tunnel {
            source 198.51.100.1;
            destination 198.51.100.2;
        }
        unit 0 { family inet { address 10.255.192.1/30; } }
    }
    ge-0/0/0 {
        vlan-tagging;
        unit 0 { family inet { address 10.0.0.1/24; } }
        unit 50 {
            vlan-id 50;
            family inet { address 172.16.50.1/24; }
        }
    }
}
security {
    zones {
        security-zone mgmt { interfaces { fxp0.0; } }
        security-zone control { interfaces { em0.0; fab0.0; fab1.0; } }
        security-zone sfmix { interfaces { gr-0/0/0.0; } }
        security-zone trust { interfaces { ge-0/0/0.0; } }
        security-zone wan { interfaces { ge-0/0/0.50; } }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride(): %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit(): %v", err)
	}

	fakeLinks := map[string]*net.Interface{
		"lo":          {Index: 1, Name: "lo"},
		"fxp0":        {Index: 2, Name: "fxp0"},
		"em0":         {Index: 3, Name: "em0"},
		"fab0":        {Index: 4, Name: "fab0"},
		"gr-0-0-0":    {Index: 12, Name: "gr-0-0-0"},
		"ge-0-0-0":    {Index: 7, Name: "ge-0-0-0"},
		"ge-0-0-0.50": {Index: 99, Name: "ge-0-0-0.50"},
		// fab1 intentionally absent (peer-only HA interface on node0).
	}
	origLookup := interfaceByName
	interfaceByName = func(name string) (*net.Interface, error) {
		if ifc, ok := fakeLinks[name]; ok {
			cp := *ifc
			return &cp, nil
		}
		return nil, errors.New("no such network interface")
	}
	t.Cleanup(func() { interfaceByName = origLookup })

	snap := &dpuserspace.ConfigSnapshot{
		Interfaces: []dpuserspace.InterfaceSnapshot{
			{Name: "lo0", LinuxName: "lo", Ifindex: 1},
			{Name: "fxp0", LinuxName: "fxp0", Ifindex: 2, Zone: "mgmt"},
			{Name: "em0", LinuxName: "em0", Ifindex: 3, Zone: "control"},
			{Name: "fab0", LinuxName: "fab0", Ifindex: 4, Zone: "control"},
			{Name: "gr-0/0/0", LinuxName: "gr-0-0-0", Ifindex: 12, Zone: "sfmix", Tunnel: true},
			{Name: "ge-0/0/0", LinuxName: "ge-0-0-0", Ifindex: 7, Zone: "trust"},
			{Name: "ge-0/0/0.0", LinuxName: "ge-0-0-0", Ifindex: 7, ParentIfindex: 7, ParentLinuxName: "ge-0-0-0", Zone: "trust", IsUnit: true},
			{Name: "ge-0/0/0.50", LinuxName: "ge-0-0-0.50", Ifindex: 99, ParentIfindex: 7, ParentLinuxName: "ge-0-0-0", VLANID: 50, Zone: "wan", IsUnit: true},
		},
	}

	mgr := dpuserspace.New()
	dp := &loadedUserspaceAdapterDP19503{LegacyDataPlaneAdapter: dpuserspace.NewLegacyDataPlaneAdapter(mgr)}
	c := newCollector(&Server{store: store})

	scrape := func(col *xpfCollector) (errTotal float64, ifacePackets map[string]float64) {
		t.Helper()
		ch := make(chan prometheus.Metric, 64)
		col.collectInterfaceCounters(ch, dp)
		col.emitInterfaceCounterReadErrors(ch)
		close(ch)
		ifacePackets = make(map[string]float64)
		var sawErr bool
		for m := range ch {
			desc := m.Desc().String()
			var pbm dto.Metric
			if err := m.Write(&pbm); err != nil {
				t.Fatalf("metric.Write(): %v", err)
			}
			if strings.Contains(desc, "xpf_interface_counter_read_errors_total") {
				sawErr = true
				errTotal = pbm.GetCounter().GetValue()
				continue
			}
			if strings.Contains(desc, "xpf_interface_packets_total") {
				var ifLabel, dirLabel string
				for _, lp := range pbm.Label {
					switch lp.GetName() {
					case "iface":
						ifLabel = lp.GetValue()
					case "direction":
						dirLabel = lp.GetValue()
					}
				}
				ifacePackets[ifLabel+":"+dirLabel] = pbm.GetCounter().GetValue()
			}
		}
		if !sawErr {
			t.Fatal("xpf_interface_counter_read_errors_total was not emitted")
		}
		return errTotal, ifacePackets
	}

	// Scrape 1 (healthy helper status): error counter stays 0, bound physical
	// ge-0/0/0 publishes real counters, unbound/VLAN/absent interfaces omitted.
	mgr.SeedInterfaceCountersStateForTest(&dpuserspace.ProcessStatus{
		PID: 1234,
		Bindings: []dpuserspace.BindingStatus{
			{Ifindex: 7, RXPackets: 100, RXBytes: 10000, TXPackets: 80, TXBytes: 8000},
		},
	}, snap)
	errTotal, pkts := scrape(c)
	if errTotal != 0 {
		t.Fatalf("scrape 1 healthy: xpf_interface_counter_read_errors_total = %v, want 0", errTotal)
	}
	if len(pkts) != 2 || pkts["ge-0/0/0:rx"] != 100 || pkts["ge-0/0/0:tx"] != 80 {
		t.Fatalf("scrape 1 healthy: packets = %v, want only ge-0/0/0 rx=100 tx=80", pkts)
	}

	// Scrape 2 (healthy helper status with updated counters): still 0 errors.
	mgr.SeedInterfaceCountersStateForTest(&dpuserspace.ProcessStatus{
		PID: 1234,
		Bindings: []dpuserspace.BindingStatus{
			{Ifindex: 7, RXPackets: 250, RXBytes: 25000, TXPackets: 190, TXBytes: 19000},
		},
	}, snap)
	errTotal, pkts = scrape(c)
	if errTotal != 0 {
		t.Fatalf("scrape 2 healthy: xpf_interface_counter_read_errors_total = %v, want 0", errTotal)
	}
	if len(pkts) != 2 || pkts["ge-0/0/0:rx"] != 250 || pkts["ge-0/0/0:tx"] != 190 {
		t.Fatalf("scrape 2 healthy: packets = %v, want only ge-0/0/0 rx=250 tx=190", pkts)
	}

	// Scrape 3 (helper status unavailable): error counter MUST increment and
	// ge-0/0/0 samples MUST be omitted.
	mgr.SeedInterfaceCountersStateForTest(nil, snap)
	errTotal, pkts = scrape(c)
	if errTotal <= 0 {
		t.Fatalf("scrape 3 helper unavailable: xpf_interface_counter_read_errors_total = %v, want > 0", errTotal)
	}
	if len(pkts) != 0 {
		t.Fatalf("scrape 3 helper unavailable: packets = %v, want empty (no misleading 0)", pkts)
	}

	// Fresh collector with healthy helper status whose expected AF_XDP binding
	// for ge-0/0/0 went missing: ONLY ge-0/0/0 increments the error counter (== 1).
	mgr.SeedInterfaceCountersStateForTest(&dpuserspace.ProcessStatus{PID: 1234}, snap)
	cMissingBinding := newCollector(&Server{store: store})
	errTotal, pkts = scrape(cMissingBinding)
	if errTotal != 1 {
		t.Fatalf("missing expected binding: xpf_interface_counter_read_errors_total = %v, want 1", errTotal)
	}
	if len(pkts) != 0 {
		t.Fatalf("missing expected binding: packets = %v, want empty", pkts)
	}
}

type ifaceCounterNotApplicableAPIDP struct {
	*dataplane.Manager
}

func (d *ifaceCounterNotApplicableAPIDP) IsLoaded() bool { return true }

func (d *ifaceCounterNotApplicableAPIDP) ReadInterfaceCounters(ifindex int) (dataplane.InterfaceCounterValue, error) {
	return dataplane.InterfaceCounterValue{}, fmt.Errorf("%w: no AF_XDP binding covers ifindex %d",
		dataplane.ErrInterfaceCountersNotApplicable, ifindex)
}

func TestRESTInterfaceHandlersMarkNotApplicableUnavailableWithoutFabricatingZero19503(t *testing.T) {
	requireLoopback(t)
	s := &Server{
		store: newDescriptorCoverageStore(t),
		dp:    &ifaceCounterNotApplicableAPIDP{Manager: dataplane.New()},
	}

	for _, tc := range []struct {
		path    string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{"/api/v1/interfaces", s.interfacesHandler},
		{"/api/v1/stats/interfaces", s.ifaceStatsHandler},
	} {
		t.Run(tc.path, func(t *testing.T) {
			rr := httptest.NewRecorder()
			tc.handler(rr, httptest.NewRequest("GET", tc.path, nil))
			if rr.Code != http.StatusOK {
				t.Fatalf("%s status = %d, want 200; body=%s", tc.path, rr.Code, rr.Body.String())
			}
			rows := decodeInterfaceStats(t, rr.Body.Bytes())
			var sawResolved bool
			for _, r := range rows {
				if r.Ifindex > 0 {
					sawResolved = true
					if !r.Unavailable {
						t.Errorf("%s resolved not-applicable row %q must carry Unavailable=true so 0 is not mistaken for idle: %+v", tc.path, r.Name, r)
					}
					if r.RxPackets != 0 || r.TxPackets != 0 || r.RxBytes != 0 || r.TxBytes != 0 {
						t.Errorf("%s resolved not-applicable row %q carried nonzero counters %+v; want all 0", tc.path, r.Name, r)
					}
				}
			}
			if !sawResolved {
				t.Fatalf("%s: no resolved interface row found: %+v", tc.path, rows)
			}
		})
	}
}
