package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dhcp"
)

func TestRESTDHCPLeasesAtomicSnapshot20726(t *testing.T) {
	now := time.Now().UTC()
	m := dhcp.NewManagerForTesting(nil)
	s := &Server{dhcp: m}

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

	for i := 0; i < 150; i++ {
		rec := httptest.NewRecorder()
		s.dhcpLeasesHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/dhcp/leases", nil))
		if rec.Code != http.StatusOK {
			close(stop)
			wg.Wait()
			t.Fatalf("iter %d: status=%d body=%s", i, rec.Code, rec.Body.String())
		}
		var env struct {
			Data []DHCPLeaseInfo `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("iter %d: unmarshal: %v", i, err)
		}
		if len(env.Data) != 1 || len(env.Data[0].DelegatedPrefixes) != 1 {
			close(stop)
			wg.Wait()
			t.Fatalf("iter %d: unexpected lease payload %+v", i, env.Data)
		}
		addr := env.Data[0].Address
		pd := env.Data[0].DelegatedPrefixes[0].Prefix
		if !((addr == oldAddr.String() && pd == oldPD.String()) || (addr == newAddr.String() && pd == newPD.String())) {
			close(stop)
			wg.Wait()
			t.Fatalf("iter %d: mixed REST lease/PD pair address=%q prefix=%q", i, addr, pd)
		}
	}
	close(stop)
	wg.Wait()

	// Addressless + multi-prefix retention control.
	m2 := dhcp.NewManagerForTesting(nil)
	m2.SeedLeaseForTesting("ge-0-0-1", dhcp.AFInet6, &dhcp.Lease{
		Interface: "ge-0-0-1",
		Family:    dhcp.AFInet6,
		LeaseTime: time.Hour,
		Obtained:  now,
	})
	m2.SeedDelegatedPrefixesForTesting("ge-0-0-1", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-1", Prefix: netip.MustParsePrefix("2001:db8:a::/56"), ValidLifetime: time.Hour},
		{Interface: "ge-0-0-1", Prefix: netip.MustParsePrefix("2001:db8:b::/56"), ValidLifetime: time.Hour},
	})
	s2 := &Server{dhcp: m2}
	rec := httptest.NewRecorder()
	s2.dhcpLeasesHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/dhcp/leases", nil))
	var env struct {
		Data []DHCPLeaseInfo `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal addressless: %v", err)
	}
	if len(env.Data) != 1 || env.Data[0].Address != "" || len(env.Data[0].DelegatedPrefixes) != 2 {
		t.Fatalf("addressless multi-PD payload = %+v, want 1 row with empty address and 2 PDs", env.Data)
	}
}

func TestRESTInterfacesDetailAddresslessDHCPv620856(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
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
		Address:   netip.MustParsePrefix("192.0.2.5/24"),
		Gateway:   netip.MustParseAddr("192.0.2.1"),
	})
	// Healthy addressless PD-only DHCPv6 lease (zero Address & zero Gateway).
	dm.SeedLeaseForTesting(key, dhcp.AFInet6, &dhcp.Lease{
		Interface: key,
		Family:    dhcp.AFInet6,
	})

	s := &Server{store: store, dhcp: dm}
	rr := httptest.NewRecorder()
	s.interfacesDetailHandler(rr, httptest.NewRequest(http.MethodGet, "/interfaces-detail", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	var resp Response
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	out, _ := resp.Data.(map[string]any)["output"].(string)
	if !strings.Contains(out, "DHCPv4: 192.0.2.5/24 (gw 192.0.2.1)") {
		t.Fatalf("missing populated DHCPv4 annotation:\n%s", out)
	}
	if !strings.Contains(out, "DHCPv6: none") {
		t.Fatalf("missing explicit absent DHCPv6 annotation:\n%s", out)
	}
	if strings.Contains(out, "invalid Prefix") || strings.Contains(out, "invalid IP") {
		t.Fatalf("REST interface detail leaked zero netip text:\n%s", out)
	}

	// Gateway-only DHCPv6 lease (PD-only with RA default router).
	dm.SeedLeaseForTesting(key, dhcp.AFInet6, &dhcp.Lease{
		Interface: key,
		Family:    dhcp.AFInet6,
		Gateway:   netip.MustParseAddr("fe80::1"),
	})
	rr2 := httptest.NewRecorder()
	s.interfacesDetailHandler(rr2, httptest.NewRequest(http.MethodGet, "/interfaces-detail", nil))
	var resp2 Response
	if err := json.Unmarshal(rr2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("unmarshal 2: %v", err)
	}
	out2, _ := resp2.Data.(map[string]any)["output"].(string)
	if !strings.Contains(out2, "DHCPv6: none (gw fe80::1)") {
		t.Fatalf("missing gateway-only DHCPv6 annotation:\n%s", out2)
	}
	if strings.Contains(out2, "invalid Prefix") || strings.Contains(out2, "invalid IP") {
		t.Fatalf("REST interface detail leaked zero netip text for gateway-only lease:\n%s", out2)
	}
}
