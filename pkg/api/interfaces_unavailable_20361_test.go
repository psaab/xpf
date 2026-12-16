package api

import (
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

type ifaceCounterStaticDP20361 struct {
	*dataplane.Manager
	loaded bool
	ctrs   map[int]dataplane.InterfaceCounterValue
}

func (d *ifaceCounterStaticDP20361) IsLoaded() bool { return d.loaded }

func (d *ifaceCounterStaticDP20361) ReadInterfaceCounters(ifindex int) (dataplane.InterfaceCounterValue, error) {
	if v, ok := d.ctrs[ifindex]; ok {
		return v, nil
	}
	return dataplane.InterfaceCounterValue{}, dataplane.ErrInterfaceCountersNotApplicable
}

// TestInterfacesHandlerMarksUnloadedAndMissingNetdevUnavailable20361 pins #20361:
// GET /api/v1/interfaces must default InterfaceStats.Unavailable to true and
// clear it only after a successful dataplane counter read, so unloaded
// dataplanes and absent kernel netdevs never present unread zeros as
// authoritative idle measurements.
func TestInterfacesHandlerMarksUnloadedAndMissingNetdevUnavailable20361(t *testing.T) {
	// Pick a real kernel interface on this host so we exercise both existing
	// and missing netdev branches without skipping.
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Fatalf("net.Interfaces() returned (%d, %v), want >= 1 interface", len(ifaces), err)
	}
	realIface := ifaces[0]
	const missingName = "ge-0/0/99"

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	setCfg := "set interfaces " + realIface.Name + " unit 0 family inet address 192.0.2.1/24\n" +
		"set interfaces " + missingName + " unit 0 family inet address 198.51.100.1/24\n"
	if _, err := store.LoadSet(setCfg); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// 1. Unloaded dataplane (dp == nil and IsLoaded() == false): every row must
	// carry Unavailable=true.
	for _, tc := range []struct {
		name string
		dp   apiRuntimeDataPlane
	}{
		{"nil_dp", nil},
		{"unloaded_dp", &ifaceCounterStaticDP20361{Manager: dataplane.New(), loaded: false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{store: store, dp: tc.dp}
			rr := httptest.NewRecorder()
			s.interfacesHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/interfaces", nil))
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
			}
			rows := decodeInterfaceStats(t, rr.Body.Bytes())
			if len(rows) < 2 {
				t.Fatalf("expected >= 2 rows, got %+v", rows)
			}
			for _, r := range rows {
				if !r.Unavailable {
					t.Errorf("%s: row %q had Unavailable=false while dataplane unloaded: %+v", tc.name, r.Name, r)
				}
			}
		})
	}

	// 2. Loaded dataplane: existing netdev with successful measured-zero read
	// clears Unavailable=false, while absent netdev stays Unavailable=true.
	dpLoaded := &ifaceCounterStaticDP20361{
		Manager: dataplane.New(),
		loaded:  true,
		ctrs: map[int]dataplane.InterfaceCounterValue{
			realIface.Index: {RxPackets: 0, RxBytes: 0, TxPackets: 0, TxBytes: 0},
		},
	}
	s := &Server{store: store, dp: dpLoaded}
	rr := httptest.NewRecorder()
	s.interfacesHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/interfaces", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("loaded status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	rows := decodeInterfaceStats(t, rr.Body.Bytes())
	var sawReal, sawMissing bool
	for _, r := range rows {
		switch r.Name {
		case realIface.Name:
			sawReal = true
			if r.Unavailable {
				t.Errorf("measured idle row %q had Unavailable=true, want false: %+v", r.Name, r)
			}
		case missingName:
			sawMissing = true
			if !r.Unavailable {
				t.Errorf("absent netdev row %q had Unavailable=false, want true: %+v", r.Name, r)
			}
			if r.Ifindex != 0 {
				t.Errorf("absent netdev row %q had ifindex=%d, want 0", r.Name, r.Ifindex)
			}
		}
	}
	if !sawReal || !sawMissing {
		t.Fatalf("missing expected rows (sawReal=%v sawMissing=%v): %+v", sawReal, sawMissing, rows)
	}
}
