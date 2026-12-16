package dhcp

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestShortLifetimeRADoesNotFlapOnRefresh20145(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	now := t0
	gw := netip.MustParseAddr("fe80::1")
	dest := netip.MustParsePrefix("2001:db8:4000::/48")

	var gwChanges int
	m := NewManagerForTesting(nil)
	m.nowForTest = func() time.Time { return now }
	m.onGatewayChange = func() { gwChanges++ }

	key := clientKey{iface: "wan0", family: AFInet6}
	baseLease := raLease(netip.Addr{}, t0, time.Hour)
	initial := applyIPv6RouterAdvertisements(nil, baseLease, []observedRouter{{
		addr:     gw,
		lifetime: 30 * time.Second,
		pref:     raPrefMedium,
		observed: t0,
		routes:   []observedRouteInformation{{destination: dest, lifetime: 30 * time.Second, observed: t0}},
	}}, t0)
	m.mu.Lock()
	m.leases[key] = initial
	m.mu.Unlock()
	disarmRecompile(m)
	gwChanges = 0

	// 1. nextIPv6WakeDelay must wake raCollectWindow (2s) before the 30s expiry
	// so the RS collection finishes before expiry rather than waking at 30s.
	if delay := nextIPv6WakeDelay(initial, t0, nil); delay != 30*time.Second-raCollectWindow {
		t.Fatalf("nextIPv6WakeDelay(30s router) = %v, want %v", delay, 30*time.Second-raCollectWindow)
	}

	// 2. Even if refresh runs right AT the 30s lifetime boundary, observing a
	// live router must NOT clear the gateway during the RS window or fire any
	// gateway-change / recompile flap.
	lease := initial
	for period := 1; period <= 3; period++ {
		now = t0.Add(time.Duration(period) * 30 * time.Second)
		var observedDuringRS netip.Addr
		m.routerAdvertisementsForTest = func(context.Context, string) []observedRouter {
			// Inspect live lease while RS collection is in flight: gateway must
			// still be present, never transiently cleared before RS completes.
			if cur := m.LeaseFor("wan0", AFInet6); cur != nil {
				observedDuringRS = cur.Gateway
			}
			// Simulate the 2s RS window passing and the live router answering.
			now = now.Add(raCollectWindow)
			return []observedRouter{{
				addr:     gw,
				lifetime: 30 * time.Second,
				pref:     raPrefMedium,
				observed: now,
				routes:   []observedRouteInformation{{destination: dest, lifetime: 30 * time.Second, observed: now}},
			}}
		}
		var ok bool
		lease, ok = m.refreshIPv6RouterState(context.Background(), key, "wan0", lease)
		if !ok {
			t.Fatalf("period %d: refreshIPv6RouterState returned ok=false", period)
		}
		if observedDuringRS != gw {
			t.Fatalf("period %d: gateway disappeared during RS window: got %v, want %v", period, observedDuringRS, gw)
		}
		if lease.Gateway != gw {
			t.Fatalf("period %d: refreshed gateway = %v, want %v", period, lease.Gateway, gw)
		}
		if gwChanges != 0 || recompileArmed(m) {
			t.Fatalf("period %d: healthy 30s router triggered flap (gwChanges=%d recompile=%v)", period, gwChanges, recompileArmed(m))
		}
	}

	// 3. Genuine router silence past expiry must still expire and remove gateway.
	now = lease.raGatewayExpiresAt.Add(time.Second)
	m.routerAdvertisementsForTest = func(context.Context, string) []observedRouter { return nil }
	lease, ok := m.refreshIPv6RouterState(context.Background(), key, "wan0", lease)
	if !ok {
		t.Fatal("silence refreshIPv6RouterState returned ok=false")
	}
	if lease.Gateway.IsValid() || len(lease.ClasslessRoutes) != 0 {
		t.Fatalf("expired silent router still retained state: gw=%v routes=%+v", lease.Gateway, lease.ClasslessRoutes)
	}
	if gwChanges != 1 || !recompileArmed(m) {
		t.Fatalf("genuine expiry did not notify once: gwChanges=%d recompile=%v", gwChanges, recompileArmed(m))
	}
	disarmRecompile(m)

	// 4. Explicit RouterLifetime=0 withdrawal must remove gateway promptly even
	// well before expiry.
	gwChanges = 0
	live := applyIPv6RouterAdvertisements(nil, baseLease, []observedRouter{{
		addr: gw, lifetime: 30 * time.Second, pref: raPrefMedium, observed: now,
	}}, now)
	m.mu.Lock()
	m.leases[key] = live
	m.mu.Unlock()
	m.routerAdvertisementsForTest = func(context.Context, string) []observedRouter {
		return []observedRouter{{addr: gw, lifetime: 0, pref: raPrefMedium, observed: now}}
	}
	withdrawn, ok := m.refreshIPv6RouterState(context.Background(), key, "wan0", live)
	if !ok {
		t.Fatal("withdrawal refreshIPv6RouterState returned ok=false")
	}
	if withdrawn.Gateway.IsValid() {
		t.Fatalf("explicit RouterLifetime=0 did not withdraw gateway: %v", withdrawn.Gateway)
	}
	if gwChanges != 1 {
		t.Fatalf("explicit withdrawal gwChanges = %d, want 1", gwChanges)
	}
}
