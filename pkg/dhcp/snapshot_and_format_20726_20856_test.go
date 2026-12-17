package dhcp

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLeasesAndDelegatedPrefixesAtomicSnapshot20726(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var curNow atomic.Int64
	curNow.Store(base.UnixNano())
	restoreClock := SetClockForTesting(func() time.Time { return time.Unix(0, curNow.Load()).UTC() })
	defer restoreClock()
	restoreDebounce := SetRecompileDebounceForTesting(time.Millisecond)
	defer restoreDebounce()

	var recompileCalls atomic.Int32
	m := NewManagerForTesting(nil)
	m.onAddressChange = func() {
		recompileCalls.Add(1)
	}

	oldAddr := netip.MustParsePrefix("2001:db8:1::10/128")
	newAddr := netip.MustParsePrefix("2001:db8:2::20/128")
	oldPD := netip.MustParsePrefix("2001:db8:100::/56")
	newPD := netip.MustParsePrefix("2001:db8:200::/56")

	oldLease := &Lease{
		Interface: "eth0",
		Family:    AFInet6,
		Address:   oldAddr,
		Gateway:   netip.MustParseAddr("fe80::1"),
		LeaseTime: time.Hour,
		Obtained:  base,
	}
	newLease := &Lease{
		Interface: "eth0",
		Family:    AFInet6,
		Address:   newAddr,
		Gateway:   netip.MustParseAddr("fe80::2"),
		LeaseTime: time.Hour,
		Obtained:  base,
	}
	oldPDs := []DelegatedPrefix{{
		Interface:         "eth0",
		Prefix:            oldPD,
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
		Obtained:          base,
	}}
	newPDs := []DelegatedPrefix{{
		Interface:         "eth0",
		Prefix:            newPD,
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
		Obtained:          base,
	}}

	if err := m.CommitLeaseWithPDsForTesting("eth0", oldLease, nil, oldPDs, nil); err != nil {
		t.Fatalf("seed commit: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		toggle := false
		for {
			select {
			case <-stop:
				return
			default:
			}
			if toggle {
				_ = m.CommitLeaseWithPDsForTesting("eth0", oldLease, newLease, oldPDs, newPDs)
			} else {
				_ = m.CommitLeaseWithPDsForTesting("eth0", newLease, oldLease, newPDs, oldPDs)
			}
			toggle = !toggle
		}
	}()

	sawOld := false
	sawNew := false
	for i := 0; i < 400; i++ {
		leases, pds := m.LeasesAndDelegatedPrefixes()
		if len(leases) != 1 || len(pds) != 1 {
			close(stop)
			wg.Wait()
			t.Fatalf("iter %d: got %d leases, %d PDs, want 1 and 1", i, len(leases), len(pds))
		}
		addr := leases[0].Address
		pd := pds[0].Prefix
		switch {
		case addr == oldAddr && pd == oldPD:
			sawOld = true
		case addr == newAddr && pd == newPD:
			sawNew = true
		default:
			close(stop)
			wg.Wait()
			t.Fatalf("iter %d: torn snapshot pair address=%s prefix=%s", i, addr, pd)
		}
	}
	close(stop)
	wg.Wait()
	if !sawOld && !sawNew {
		t.Fatalf("expected at least one valid pair observation")
	}

	// Verify expiry pruning inside the lock schedules recompile after unlock.
	beforeRecompile := recompileCalls.Load()
	curNow.Store(base.Add(2 * time.Hour).UnixNano())
	leases, pds := m.LeasesAndDelegatedPrefixes()
	if len(leases) != 1 {
		t.Fatalf("leases after PD expiry = %d, want 1", len(leases))
	}
	if len(pds) != 0 {
		t.Fatalf("expired PDs not pruned: %+v", pds)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for recompileCalls.Load() <= beforeRecompile && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if recompileCalls.Load() <= beforeRecompile {
		t.Fatalf("expected scheduleRecompile after PD expiry pruning in LeasesAndDelegatedPrefixes")
	}
}

func TestLeaseFormatAnnotations20856(t *testing.T) {
	cases := []struct {
		name        string
		lease       *Lease
		wantIface   string
		wantCompact string
	}{
		{
			name:        "nil",
			lease:       nil,
			wantIface:   "",
			wantCompact: "",
		},
		{
			name: "populated",
			lease: &Lease{
				Address: netip.MustParsePrefix("2001:db8:100::10/64"),
				Gateway: netip.MustParseAddr("2001:db8:100::1"),
			},
			wantIface:   "Address: 2001:db8:100::10/64, Gateway: 2001:db8:100::1",
			wantCompact: "2001:db8:100::10/64 (gw 2001:db8:100::1)",
		},
		{
			name: "address_only",
			lease: &Lease{
				Address: netip.MustParsePrefix("2001:db8:100::10/64"),
			},
			wantIface:   "Address: 2001:db8:100::10/64",
			wantCompact: "2001:db8:100::10/64",
		},
		{
			name: "gateway_only",
			lease: &Lease{
				Gateway: netip.MustParseAddr("fe80::1"),
			},
			wantIface:   "Gateway: fe80::1",
			wantCompact: "none (gw fe80::1)",
		},
		{
			name:        "addressless_pd_only",
			lease:       &Lease{Interface: "ge-0-0-0", Family: AFInet6},
			wantIface:   "",
			wantCompact: "none",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.lease.FormatInterfaceAnnotation(); got != tc.wantIface {
				t.Errorf("FormatInterfaceAnnotation() = %q, want %q", got, tc.wantIface)
			}
			if got := tc.lease.FormatCompactAnnotation(); got != tc.wantCompact {
				t.Errorf("FormatCompactAnnotation() = %q, want %q", got, tc.wantCompact)
			}
		})
	}
}
