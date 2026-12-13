// #19503: Manager.ReadInterfaceCounters must distinguish design-unbound
// non-AF_XDP interfaces and logical VLAN children (which have no per-interface
// userspace counters and wrap dataplane.ErrInterfaceCountersNotApplicable)
// from real counter-read failures (unavailable helper status, unready
// snapshot, or an expected AF_XDP binding missing from helper status).
package userspace

import (
	"errors"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

func realisticUserspaceCounterSnapshot19503() *ConfigSnapshot {
	return &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{Name: "lo0", LinuxName: "lo", Ifindex: 1},
			{Name: "fxp0", LinuxName: "fxp0", Ifindex: 2, Zone: "mgmt"},
			{Name: "em0", LinuxName: "em0", Ifindex: 3, Zone: "control"},
			{Name: "fab0", LinuxName: "fab0", Ifindex: 4, Zone: "control"},
			{Name: "gr-0/0/0", LinuxName: "gr-0-0-0", Ifindex: 12, Zone: "sfmix", Tunnel: true},
			{Name: "ge-0/0/3", LinuxName: "ge-0-0-3", Ifindex: 8}, // unzoned
			{Name: "ge-0/0/0", LinuxName: "ge-0-0-0", Ifindex: 7, Zone: "trust"},
			{Name: "ge-0/0/0.0", LinuxName: "ge-0-0-0", Ifindex: 7, ParentIfindex: 7, ParentLinuxName: "ge-0-0-0", Zone: "trust", IsUnit: true},
			{Name: "ge-0/0/2", LinuxName: "ge-0-0-2", Ifindex: 9},
			{Name: "ge-0/0/2.50", LinuxName: "ge-0-0-2.50", Ifindex: 99, ParentIfindex: 9, ParentLinuxName: "ge-0-0-2", VLANID: 50, Zone: "wan", IsUnit: true},
			{Name: "ge-0/0/2.80", LinuxName: "ge-0-0-2.80", Ifindex: 100, ParentIfindex: 9, ParentLinuxName: "ge-0-0-2", VLANID: 80, Zone: "wan", IsUnit: true},
		},
		Fabrics: []FabricSnapshot{
			{Name: "fab0", ParentIfindex: 10, ParentLinuxName: "ge-0-0-4"},
		},
	}
}

func TestReadInterfaceCountersNotApplicableSentinelHealthy19503(t *testing.T) {
	m := New()
	seedStatus13273(m, ProcessStatus{
		PID: 1234,
		Bindings: []BindingStatus{
			{Ifindex: 7, RXPackets: 100, RXBytes: 10000, TXPackets: 80, TXBytes: 8000},
			{Ifindex: 9, RXPackets: 50, RXBytes: 5000, TXPackets: 40, TXBytes: 4000},
			{Ifindex: 10, RXPackets: 0, RXBytes: 0, TXPackets: 0, TXBytes: 0},
		},
	})
	m.lastSnapshot = realisticUserspaceCounterSnapshot19503()
	adapter := NewLegacyDataPlaneAdapter(m)

	// Bound physical interfaces (active and idle-zero) succeed with nil error.
	got, err := adapter.ReadInterfaceCounters(7)
	if err != nil {
		t.Fatalf("ReadInterfaceCounters(7 bound physical): %v", err)
	}
	want := dataplane.InterfaceCounterValue{RxPackets: 100, RxBytes: 10000, TxPackets: 80, TxBytes: 8000}
	if got != want {
		t.Fatalf("ReadInterfaceCounters(7) = %+v, want %+v", got, want)
	}
	gotIdle, err := adapter.ReadInterfaceCounters(10)
	if err != nil {
		t.Fatalf("ReadInterfaceCounters(10 idle fabric parent): %v", err)
	}
	if gotIdle != (dataplane.InterfaceCounterValue{}) {
		t.Fatalf("ReadInterfaceCounters(10) = %+v, want zero", gotIdle)
	}

	// Design-unbound non-AF_XDP interfaces and logical VLAN children must
	// return a non-nil error wrapping dataplane.ErrInterfaceCountersNotApplicable.
	notApplicableCases := []struct {
		name    string
		ifindex int
	}{
		{"lo0", 1},
		{"fxp0", 2},
		{"em0", 3},
		{"fab0", 4},
		{"unzoned ge-0/0/3", 8},
		{"tunnel gr-0/0/0", 12},
		{"VLAN child ge-0/0/2.50", 99},
		{"VLAN child ge-0/0/2.80", 100},
		{"unknown kernel netdev", 4242},
	}
	for _, tc := range notApplicableCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrs, err := adapter.ReadInterfaceCounters(tc.ifindex)
			if err == nil {
				t.Fatalf("ReadInterfaceCounters(%d %s) = %+v, nil error; want ErrInterfaceCountersNotApplicable", tc.ifindex, tc.name, ctrs)
			}
			if !errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
				t.Fatalf("ReadInterfaceCounters(%d %s) err = %v; want errors.Is(_, ErrInterfaceCountersNotApplicable)", tc.ifindex, tc.name, err)
			}
			if ctrs != (dataplane.InterfaceCounterValue{}) {
				t.Fatalf("ReadInterfaceCounters(%d %s) = %+v on error, want zero value", tc.ifindex, tc.name, ctrs)
			}
		})
	}
}

func TestReadInterfaceCountersRealErrorsNotSentinel19503(t *testing.T) {
	t.Run("helper status nil", func(t *testing.T) {
		m := New()
		m.lastSnapshot = realisticUserspaceCounterSnapshot19503()
		for _, ifindex := range []int{1, 2, 7, 99} {
			_, err := m.ReadInterfaceCounters(ifindex)
			if err == nil {
				t.Fatalf("ifindex %d: nil error with nil helper status", ifindex)
			}
			if errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
				t.Fatalf("ifindex %d: helper-unavailable error must NOT match ErrInterfaceCountersNotApplicable: %v", ifindex, err)
			}
		}
	})

	t.Run("helper status dead PID=0", func(t *testing.T) {
		m := New()
		seedStatus13273(m, ProcessStatus{PID: 0, Bindings: []BindingStatus{{Ifindex: 7, RXPackets: 10}}})
		m.lastSnapshot = realisticUserspaceCounterSnapshot19503()
		for _, ifindex := range []int{2, 7, 99} {
			_, err := m.ReadInterfaceCounters(ifindex)
			if err == nil {
				t.Fatalf("ifindex %d: nil error with PID=0 status", ifindex)
			}
			if errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
				t.Fatalf("ifindex %d: PID=0 status error must NOT match ErrInterfaceCountersNotApplicable: %v", ifindex, err)
			}
		}
	})

	t.Run("helper status stale", func(t *testing.T) {
		m := New()
		seedStatus13273(m, ProcessStatus{
			PID: 1234,
			Bindings: []BindingStatus{
				{Ifindex: 7, RXPackets: 100, RXBytes: 10000, TXPackets: 80, TXBytes: 8000},
			},
		})
		m.lastSnapshot = realisticUserspaceCounterSnapshot19503()
		staleAt := time.Now().Add(-helperWedgeMinSpan - time.Second)
		m.liveTrack.reset(1, staleAt, false)
		m.liveTrack.noteAnsweredStatus(1, staleAt)
		m.liveTrack.notePublishedStatus(1, staleAt)
		for _, ifindex := range []int{2, 7, 99} {
			got, err := m.ReadInterfaceCounters(ifindex)
			if err == nil {
				t.Fatalf("ifindex %d: nil error with stale helper status (got %+v)", ifindex, got)
			}
			if errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
				t.Fatalf("ifindex %d: stale helper status error must NOT match ErrInterfaceCountersNotApplicable: %v", ifindex, err)
			}
			if got != (dataplane.InterfaceCounterValue{}) {
				t.Fatalf("ifindex %d: got %+v on stale helper status, want zero value", ifindex, got)
			}
		}
		// #19492: an answered-but-unapplied status poll must NOT clear staleness.
		m.liveTrack.noteAnsweredStatus(1, time.Now())
		if _, err := m.ReadInterfaceCounters(7); err == nil || errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
			t.Fatalf("answered-but-unapplied status must keep stale error, got %v", err)
		}
		// Once a fresh status is published, normal counters and sentinel resume.
		m.liveTrack.notePublishedStatus(1, time.Now())
		if got, err := m.ReadInterfaceCounters(7); err != nil || got.RxPackets != 100 {
			t.Fatalf("after fresh status: ReadInterfaceCounters(7) = %+v, %v; want RxPackets=100, nil", got, err)
		}
		if _, err := m.ReadInterfaceCounters(99); !errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
			t.Fatalf("after fresh status: ReadInterfaceCounters(99) err = %v; want ErrInterfaceCountersNotApplicable", err)
		}
	})

	t.Run("snapshot not ready", func(t *testing.T) {
		m := New()
		seedStatus13273(m, ProcessStatus{PID: 1234, Bindings: []BindingStatus{{Ifindex: 7, RXPackets: 10}}})
		_, err := m.ReadInterfaceCounters(99)
		if err == nil {
			t.Fatal("ReadInterfaceCounters(99) with nil snapshot = nil error, want error")
		}
		if errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
			t.Fatalf("nil-snapshot error must NOT match ErrInterfaceCountersNotApplicable: %v", err)
		}
	})

	t.Run("expected AF_XDP bindings missing from healthy status", func(t *testing.T) {
		m := New()
		seedStatus13273(m, ProcessStatus{PID: 1234}) // no bindings populated!
		m.lastSnapshot = realisticUserspaceCounterSnapshot19503()
		for _, tc := range []struct {
			name    string
			ifindex int
		}{
			{"direct zoned physical ge-0/0/0", 7},
			{"VLAN parent physical ge-0/0/2", 9},
			{"fabric parent member ge-0/0/4", 10},
		} {
			_, err := m.ReadInterfaceCounters(tc.ifindex)
			if err == nil {
				t.Fatalf("%s (ifindex %d): nil error when expected binding missing", tc.name, tc.ifindex)
			}
			if errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
				t.Fatalf("%s (ifindex %d): missing expected binding must NOT match ErrInterfaceCountersNotApplicable: %v", tc.name, tc.ifindex, err)
			}
		}
		// Unbound non-AF_XDP and VLAN child rows still classify as not-applicable.
		for _, ifindex := range []int{1, 2, 3, 4, 8, 12, 99, 100} {
			_, err := m.ReadInterfaceCounters(ifindex)
			if !errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
				t.Fatalf("design-unbound/child ifindex %d err = %v; want ErrInterfaceCountersNotApplicable", ifindex, err)
			}
		}
	})

	t.Run("nil LegacyDataPlaneAdapter", func(t *testing.T) {
		var adapter *LegacyDataPlaneAdapter
		_, err := adapter.ReadInterfaceCounters(7)
		if err == nil {
			t.Fatal("nil adapter returned nil error")
		}
		if errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
			t.Fatalf("nil adapter error must NOT match ErrInterfaceCountersNotApplicable: %v", err)
		}
	})
}

func TestReadInterfaceCountersChildWithStrayBindingIsNotApplicable19503(t *testing.T) {
	m := New()
	seedStatus13273(m, ProcessStatus{
		PID: 1234,
		Bindings: []BindingStatus{
			{Ifindex: 9, RXPackets: 1000, RXBytes: 100000},
			{Ifindex: 99, RXPackets: 5, RXBytes: 500},
		},
	})
	m.lastSnapshot = realisticUserspaceCounterSnapshot19503()
	got, err := m.ReadInterfaceCounters(99)
	if !errors.Is(err, dataplane.ErrInterfaceCountersNotApplicable) {
		t.Fatalf("ReadInterfaceCounters(99 child with stray binding) = %+v, %v; want ErrInterfaceCountersNotApplicable", got, err)
	}
	if got != (dataplane.InterfaceCounterValue{}) {
		t.Fatalf("ReadInterfaceCounters(99) = %+v on error, want zero value", got)
	}
}
