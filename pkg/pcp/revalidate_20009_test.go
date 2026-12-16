package pcp

import (
	"net/netip"
	"testing"
	"time"
)

type revalBackend20009 struct {
	*fakeBackend
	renewStatus PinStatus
	renewCalls  int
	pinCalls    int
	unpinCalls  int
}

func (b *revalBackend20009) Pin(req PinReq) (PinGrant, PinStatus) {
	b.pinCalls++
	return b.fakeBackend.Pin(req)
}

func (b *revalBackend20009) Renew(req PinRenewReq) (PinGrant, PinStatus) {
	b.renewCalls++
	if b.renewStatus != PinOK {
		return PinGrant{}, b.renewStatus
	}
	return b.fakeBackend.Renew(req)
}

func (b *revalBackend20009) Unpin(grant PinGrant) {
	b.unpinCalls++
	b.fakeBackend.Unpin(grant)
}

func TestRevalidateLeasesInvalidatesOnlyStaleLeases20009(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	be := &revalBackend20009{fakeBackend: newFakeBackend()}
	be.subs[netip.MustParseAddr("10.0.1.5")] = Subscriber{Rule: "rs/r1", Pool: "p1", VRF: 0}
	be.subs[netip.MustParseAddr("10.0.1.6")] = Subscriber{Rule: "rs/r2", Pool: "p2", VRF: 0}
	be.extIPs["p1"] = netip.MustParseAddr("198.51.100.10")
	be.extIPs["p2"] = netip.MustParseAddr("198.51.100.20")
	srv := New(DefaultConfig(), be, now)

	// Create two leases in two pools.
	req1 := Request{Version: Version, Opcode: OpMap, Lifetime: 600, ClientIP: netip.MustParseAddr("10.0.1.5"), Nonce: Nonce{1}, Protocol: 17, InternalPort: 5000}
	req2 := Request{Version: Version, Opcode: OpMap, Lifetime: 600, ClientIP: netip.MustParseAddr("10.0.1.6"), Nonce: Nonce{2}, Protocol: 17, InternalPort: 5001}
	if r1, _, err := DecodeResponse(srv.Handle(now, EncodeRequest(&req1), netip.MustParseAddrPort("10.0.1.5:5350"), 1)); err != nil || r1.Result != ResultSuccess {
		t.Fatalf("failed to create lease 1: resp=%+v err=%v", r1, err)
	}
	if r2, _, err := DecodeResponse(srv.Handle(now, EncodeRequest(&req2), netip.MustParseAddrPort("10.0.1.6:5350"), 1)); err != nil || r2.Result != ResultSuccess {
		t.Fatalf("failed to create lease 2: resp=%+v err=%v", r2, err)
	}

	later := now.Add(30 * time.Second)
	if ep := srv.Epoch(later); ep != 30 {
		t.Fatalf("epoch before revalidate = %d, want 30", ep)
	}

	// Pool p1 edited/removed; p2 remains valid.
	removed := srv.RevalidateLeases(later, func(v LeaseValidation) bool {
		return v.Pool == "p2"
	})
	if removed != 1 {
		t.Fatalf("RevalidateLeases removed = %d, want 1", removed)
	}
	if ep := srv.Epoch(later); ep != 0 {
		t.Fatalf("epoch after invalidation = %d, want 0 (RFC 6887 §8.5 reset)", ep)
	}
	leases := srv.LeasesAt(later)
	if len(leases) != 1 || leases[0].Pool != "p2" {
		t.Fatalf("remaining leases = %+v, want only p2", leases)
	}
	if be.unpinCalls != 1 {
		t.Fatalf("unpin calls = %d, want 1", be.unpinCalls)
	}
}

func TestRenewAfterRuleOrPoolEditRecoversImmediately20009(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	be := &revalBackend20009{fakeBackend: newFakeBackend()}
	be.extIPs["p1"] = netip.MustParseAddr("198.51.100.10")
	be.extIPs["p2"] = netip.MustParseAddr("198.51.100.20")
	clientIP := netip.MustParseAddr("10.0.1.5")
	be.subs[clientIP] = Subscriber{Rule: "rs/r1", Pool: "p1", VRF: 0}
	srv := New(DefaultConfig(), be, now)

	src := netip.AddrPortFrom(clientIP, 5350)
	req := Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     600,
		ClientIP:     clientIP,
		Nonce:        Nonce{1, 2, 3, 4},
		Protocol:     17,
		InternalPort: 5000,
	}
	raw1 := srv.Handle(now, EncodeRequest(&req), src, 1)
	resp1, _, err := DecodeResponse(raw1)
	if err != nil || resp1.Result != ResultSuccess || resp1.ExternalIP != netip.MustParseAddr("198.51.100.10") {
		t.Fatalf("initial MAP failed: resp=%+v err=%v", resp1, err)
	}

	// Case 1: NAT rule retargeted from p1 -> p2 while lease is still unexpired.
	be.subs[clientIP] = Subscriber{Rule: "rs/r1-new", Pool: "p2", VRF: 0}
	raw2 := srv.Handle(now.Add(15*time.Second), EncodeRequest(&req), src, 1)
	resp2, _, err := DecodeResponse(raw2)
	if err != nil || resp2.Result != ResultSuccess {
		t.Fatalf("renewal after rule/pool edit failed: resp=%+v err=%v", resp2, err)
	}
	if resp2.ExternalIP != netip.MustParseAddr("198.51.100.20") {
		t.Fatalf("renewal ExternalIP = %v, want new pool 198.51.100.20", resp2.ExternalIP)
	}
	leases := srv.LeasesAt(now.Add(15 * time.Second))
	if len(leases) != 1 || leases[0].Pool != "p2" {
		t.Fatalf("leases after rule/pool retarget = %+v, want single p2 lease", leases)
	}

	// Case 2: Same rule/pool name, but dataplane dropped the old idle pin on
	// pool range shrink so Renew returns PinCannotProvideExternal.
	be.renewStatus = PinCannotProvideExternal
	be.extIPs["p2"] = netip.MustParseAddr("198.51.100.30")
	// 2a: Renewal WITH PREFER_FAILURE must refuse AND remove the dead lease.
	prefReq := req
	prefReq.SuggestedIP = netip.MustParseAddr("198.51.100.20")
	prefReq.SuggestedPort = resp2.ExternalPort
	prefReq.Options = []Option{{Code: OptPreferFailure}}
	rawPF := srv.Handle(now.Add(30*time.Second), EncodeRequest(&prefReq), src, 1)
	respPF, _, err := DecodeResponse(rawPF)
	if err != nil || respPF.Result != ResultCannotProvideExternal {
		t.Fatalf("PREFER_FAILURE renewal on dropped pin = %+v err=%v, want CANNOT_PROVIDE_EXTERNAL", respPF, err)
	}
	if got := srv.LeasesAt(now.Add(30 * time.Second)); len(got) != 0 {
		t.Fatalf("stale lease remained after dropped-pin PREFER_FAILURE refusal: %+v", got)
	}

	// 2b: Re-create, then renew WITHOUT PREFER_FAILURE when Renew returns PinNoResources.
	be.renewStatus = PinOK
	raw3 := srv.Handle(now.Add(40*time.Second), EncodeRequest(&req), src, 1)
	resp3, _, err := DecodeResponse(raw3)
	if err != nil || resp3.Result != ResultSuccess {
		t.Fatalf("re-create MAP failed: %+v err=%v", resp3, err)
	}
	be.renewStatus = PinNoResources
	be.extIPs["p2"] = netip.MustParseAddr("198.51.100.40")
	raw4 := srv.Handle(now.Add(50*time.Second), EncodeRequest(&req), src, 1)
	resp4, _, err := DecodeResponse(raw4)
	if err != nil || resp4.Result != ResultSuccess {
		t.Fatalf("renewal without PREFER_FAILURE after dataplane pin drop failed: %+v err=%v", resp4, err)
	}
	if resp4.ExternalIP != netip.MustParseAddr("198.51.100.40") {
		t.Fatalf("reallocated ExternalIP = %v, want 198.51.100.40", resp4.ExternalIP)
	}

	// Case 3: Transient PinUnavailable must NOT drop an unexpired lease.
	be.renewStatus = PinUnavailable
	raw5 := srv.Handle(now.Add(60*time.Second), EncodeRequest(&req), src, 1)
	resp5, _, err := DecodeResponse(raw5)
	if err != nil || resp5.Result != ResultNoResources {
		t.Fatalf("transient PinUnavailable reply = %+v err=%v, want NO_RESOURCES", resp5, err)
	}
	if got := srv.LeasesAt(now.Add(60 * time.Second)); len(got) != 1 {
		t.Fatalf("transient PinUnavailable wrongly deleted unexpired lease: %+v", got)
	}
}
