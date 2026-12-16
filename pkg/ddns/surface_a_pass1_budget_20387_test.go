package ddns

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func TestPass1BudgetExcludesSettledLocalScopesForCheckIP20387(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	up := newFakeUpdater()
	statePath := filepath.Join(t.TempDir(), "surface-a-20387.json")
	m := NewSurfaceAManagerForTesting(statePath, up, func() time.Time { return now })

	prov := &config.DDNSProvider{
		Name:    "prov1",
		Backend: "dyndns2",
		Server:  "https://ddns.example/nic/update",
	}
	catalog := map[string]*config.DDNSProvider{"prov1": prov}

	// Build 1 front-sorted checkip scope + 29 local interface scopes (N = 30).
	scopes := make([]SurfaceAScope, 0, 30)
	checkIPScope := SurfaceAScope{
		Key:      ScopeKey{Family: FamilyV4, Interface: "ge-0/0/0", Unit: 0, PolicyID: "prov1", FQDN: "a-checkip.example.net"},
		FQDN:     "a-checkip.example.net",
		TTL:      300,
		Source:   AddressSourceCheckIP,
		Provider: prov,
	}
	scopes = append(scopes, checkIPScope)
	for i := 1; i <= 29; i++ {
		ifName := fmt.Sprintf("ge-0/0/%d", i)
		fqdn := fmt.Sprintf("z-local-%02d.example.net", i)
		scopes = append(scopes, SurfaceAScope{
			Key:      ScopeKey{Family: FamilyV4, Interface: ifName, Unit: 0, PolicyID: "prov1", FQDN: fqdn},
			FQDN:     fqdn,
			TTL:      300,
			Source:   AddressSourceInterface,
			Provider: prov,
		})
	}

	// Pass 1 (initial): settle all 30 scopes.
	initialObs := func(_ context.Context, sc SurfaceAScope) (AddressObservation, bool) {
		if sc.Source == AddressSourceCheckIP {
			return AddressObservation{Addr: netip.MustParseAddr("198.51.100.1")}, true
		}
		return AddressObservation{Addr: netip.MustParseAddr("203.0.113.10")}, true
	}
	if err := m.Reconcile(context.Background(), scopes, initialObs, nil, catalog); err != nil {
		t.Fatalf("initial settle Reconcile: %v", err)
	}

	// Verify Pass 1 wire-work count excludes all 29 settled local scopes!
	m.mu.Lock()
	work := m.countPass1WorkLocked(scopes, func(ScopeKey) bool { return true }, now.Add(time.Minute))
	m.mu.Unlock()
	if work != 1 {
		t.Fatalf("countPass1WorkLocked(1 checkip + 29 settled local) = %d, want 1", work)
	}

	// Pass 2: 60s pass deadline (production surfaceAReconcileTimeout). With 29
	// settled local scopes, the front-sorted checkip scope must receive a full
	// observe deadline (>= 5s, NOT 1s from 60s/30/2) and publish a changed IP
	// cleanly without arming observe backoff; meanwhile a local scope that loses
	// its address (#4423 M03) must still observe and withdraw promptly.
	now = now.Add(5 * time.Minute)
	var observedCheckIPBudget time.Duration
	lostLocalIface := "ge-0/0/15"
	obs2 := func(obsCtx context.Context, sc SurfaceAScope) (AddressObservation, bool) {
		if sc.Source == AddressSourceCheckIP {
			if dl, ok := obsCtx.Deadline(); ok {
				observedCheckIPBudget = time.Until(dl)
			}
			return AddressObservation{Addr: netip.MustParseAddr("198.51.100.2")}, true
		}
		if sc.Key.Interface == lostLocalIface {
			return AddressObservation{}, true
		}
		return AddressObservation{Addr: netip.MustParseAddr("203.0.113.10")}, true
	}

	passCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := m.Reconcile(passCtx, scopes, obs2, nil, catalog); err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	if observedCheckIPBudget < 5*time.Second {
		t.Fatalf("front-sorted checkip observe budget = %v, want >= 5s (starved by settled local scopes!)", observedCheckIPBudget)
	}

	m.mu.Lock()
	rt := m.runtime[checkIPScope.scopeID()]
	obsFails := 0
	if rt != nil {
		obsFails = rt.observeFailures
	}
	_, lostStillOwned := m.state.get(scopes[15].effectiveKey(), surfaceAIdentity, "")
	m.mu.Unlock()
	if obsFails != 0 {
		t.Fatalf("checkip observeFailures = %d, want 0", obsFails)
	}
	if lostStillOwned {
		t.Fatalf("local scope %s lost its address but was not withdrawn in Pass 1", lostLocalIface)
	}
}
