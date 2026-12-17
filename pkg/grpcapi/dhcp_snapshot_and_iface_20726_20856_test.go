package grpcapi

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dhcp"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestGRPCDHCPLeasesAtomicSnapshot20726(t *testing.T) {
	now := time.Now().UTC()
	m := dhcp.NewManagerForTesting(nil)
	srv := &Server{dhcp: m}

	oldAddr := netip.MustParsePrefix("2001:db8:1::10/128")
	newAddr := netip.MustParsePrefix("2001:db8:2::20/128")
	oldPD := netip.MustParsePrefix("2001:db8:100::/56")
	newPD := netip.MustParsePrefix("2001:db8:200::/56")

	oldLease := &dhcp.Lease{
		Interface: "ge-0-0-0",
		Family:    dhcp.AFInet6,
		Address:   oldAddr,
		LeaseTime: time.Hour,
		Obtained:  now,
	}
	newLease := &dhcp.Lease{
		Interface: "ge-0-0-0",
		Family:    dhcp.AFInet6,
		Address:   newAddr,
		LeaseTime: time.Hour,
		Obtained:  now,
	}
	oldPDs := []dhcp.DelegatedPrefix{{
		Interface:         "ge-0-0-0",
		Prefix:            oldPD,
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
		Obtained:          now,
	}}
	newPDs := []dhcp.DelegatedPrefix{{
		Interface:         "ge-0-0-0",
		Prefix:            newPD,
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
		Obtained:          now,
	}}

	if err := m.CommitLeaseWithPDsForTesting("ge-0-0-0", oldLease, nil, oldPDs, nil); err != nil {
		t.Fatalf("initial commit: %v", err)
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
				_ = m.CommitLeaseWithPDsForTesting("ge-0-0-0", oldLease, newLease, oldPDs, newPDs)
			} else {
				_ = m.CommitLeaseWithPDsForTesting("ge-0-0-0", newLease, oldLease, newPDs, oldPDs)
			}
			toggle = !toggle
		}
	}()

	for i := 0; i < 200; i++ {
		resp, err := srv.GetDHCPLeases(context.Background(), &pb.GetDHCPLeasesRequest{})
		if err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("iter %d: GetDHCPLeases: %v", i, err)
		}
		if len(resp.Leases) != 1 || len(resp.Leases[0].DelegatedPrefixes) != 1 {
			close(stop)
			wg.Wait()
			t.Fatalf("iter %d: unexpected leases %+v", i, resp.Leases)
		}
		addr := resp.Leases[0].Address
		pd := resp.Leases[0].DelegatedPrefixes[0].Prefix
		if !((addr == oldAddr.String() && pd == oldPD.String()) || (addr == newAddr.String() && pd == newPD.String())) {
			close(stop)
			wg.Wait()
			t.Fatalf("iter %d: mixed gRPC lease/PD pair address=%q prefix=%q", i, addr, pd)
		}
	}
	close(stop)
	wg.Wait()
}

func TestGRPCShowInterfacesDetailAddresslessDHCPv620856(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"set interfaces lo unit 0 family inet dhcp",
		"set interfaces lo unit 0 family inet6 dhcpv6",
		"set security zones security-zone untrust interfaces lo.0",
	} {
		if _, err := store.LoadSet(cmd); err != nil {
			t.Fatalf("LoadSet(%q): %v", cmd, err)
		}
	}
	cfg, err := store.Commit()
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	key, ok := cfg.DHCPLeaseKey("lo", 0)
	if !ok {
		t.Fatalf("DHCPLeaseKey(lo, 0) = false")
	}

	dm := dhcp.NewManagerForTesting(nil)
	dm.SeedLeaseForTesting(key, dhcp.AFInet, &dhcp.Lease{
		Interface: key,
		Family:    dhcp.AFInet,
		Address:   netip.MustParsePrefix("198.51.100.10/24"),
		Gateway:   netip.MustParseAddr("198.51.100.1"),
	})
	dm.SeedLeaseForTesting(key, dhcp.AFInet6, &dhcp.Lease{
		Interface: key,
		Family:    dhcp.AFInet6,
	})

	srv := &Server{store: store, dhcp: dm}
	resp, err := srv.ShowInterfacesDetail(context.Background(), &pb.ShowInterfacesDetailRequest{Filter: "lo"})
	if err != nil {
		t.Fatalf("ShowInterfacesDetail: %v", err)
	}
	if !strings.Contains(resp.Output, "DHCPv6: enabled") {
		t.Fatalf("missing DHCPv6 enabled line:\n%s", resp.Output)
	}
	if !strings.Contains(resp.Output, "Address: 198.51.100.10/24, Gateway: 198.51.100.1") {
		t.Fatalf("missing populated DHCPv4 line:\n%s", resp.Output)
	}
	if strings.Contains(resp.Output, "invalid Prefix") || strings.Contains(resp.Output, "invalid IP") {
		t.Fatalf("gRPC ShowInterfacesDetail leaked zero netip text:\n%s", resp.Output)
	}

	// Gateway-only DHCPv6 lease renders Gateway without invalid Prefix.
	dm.SeedLeaseForTesting(key, dhcp.AFInet6, &dhcp.Lease{
		Interface: key,
		Family:    dhcp.AFInet6,
		Gateway:   netip.MustParseAddr("fe80::1"),
	})
	resp2, err := srv.ShowInterfacesDetail(context.Background(), &pb.ShowInterfacesDetailRequest{Filter: "lo"})
	if err != nil {
		t.Fatalf("ShowInterfacesDetail gateway-only: %v", err)
	}
	if !strings.Contains(resp2.Output, "Gateway: fe80::1") {
		t.Fatalf("missing gateway-only DHCPv6 line:\n%s", resp2.Output)
	}
	if strings.Contains(resp2.Output, "invalid Prefix") || strings.Contains(resp2.Output, "invalid IP") {
		t.Fatalf("gRPC ShowInterfacesDetail leaked zero netip text for gateway-only lease:\n%s", resp2.Output)
	}
}
