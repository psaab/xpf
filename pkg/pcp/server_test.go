package pcp

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakePin struct {
	req     PinReq
	extIP   netip.Addr
	extPort uint16
	filters []Filter
	opcode  uint8
	ltSec   uint32
}

type fakeBackend struct {
	mu           sync.Mutex
	insideIfs    map[uint16]bool
	subs         map[netip.Addr]Subscriber
	locals       map[netip.Addr]bool
	extIPs       map[string]netip.Addr // pool -> default ext IP
	denyFilter   bool
	nextPort     uint16
	occupied     map[netip.AddrPort]uint32 // ext -> tokenID
	pins         map[uint32]*fakePin
	nextToken    uint32
	events       []LeaseEvent
	forcedStatus PinStatus
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		insideIfs: map[uint16]bool{1: true},
		subs: map[netip.Addr]Subscriber{
			netip.MustParseAddr("100.64.0.10"): {Rule: "cgnat-1", Pool: "pool1", VRF: 0},
			netip.MustParseAddr("100.64.0.11"): {Rule: "cgnat-1", Pool: "pool1", VRF: 0},
			netip.MustParseAddr("100.64.0.99"): {Rule: "cgnat-2", Pool: "pool2", VRF: 0},
			netip.MustParseAddr("127.0.0.1"):   {Rule: "loopback", Pool: "pool1", VRF: 0},
			netip.MustParseAddr("::1"):         {Rule: "loopback6", Pool: "pool6", VRF: 0, ExtAddr: netip.MustParseAddr("2001:db8:e::1")},
			netip.MustParseAddr("2001:db8::1"): {Rule: "cgnat-v6", Pool: "pool6", VRF: 0, ExtAddr: netip.MustParseAddr("2001:db8:e::1")},
		},
		locals: map[netip.Addr]bool{
			netip.MustParseAddr("100.64.0.1"): true,
		},
		extIPs: map[string]netip.Addr{
			"pool1": netip.MustParseAddr("203.0.113.10"),
			"pool2": netip.MustParseAddr("203.0.113.20"),
			"pool6": netip.MustParseAddr("2001:db8:e::1"),
		},
		nextPort:  40000,
		occupied:  make(map[netip.AddrPort]uint32),
		pins:      make(map[uint32]*fakePin),
		nextToken: 1,
	}
}

func (b *fakeBackend) IsInside(ifID uint16) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.insideIfs[ifID]
}

func (b *fakeBackend) Subscriber(addr netip.Addr, _ uint16) (Subscriber, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.subs[addr.Unmap()]
	return s, ok
}

func (b *fakeBackend) IsLocal(addr netip.Addr) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.locals[addr.Unmap()]
}

func (b *fakeBackend) Pin(req PinReq) (PinGrant, PinStatus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.forcedStatus != PinOK {
		return PinGrant{}, b.forcedStatus
	}
	extIP := req.ExtAddr
	if !extIP.IsValid() || extIP.IsUnspecified() {
		extIP = b.extIPs[req.Pool]
	}
	if !extIP.IsValid() {
		return PinGrant{}, PinNoResources
	}
	if req.SuggestedIP.IsValid() && req.SuggestedIP != extIP {
		if req.PreferFailure {
			return PinGrant{}, PinCannotProvideExternal
		}
	}
	port := req.PreferPort
	if port != 0 {
		ap := netip.AddrPortFrom(extIP, port)
		if _, busy := b.occupied[ap]; busy {
			if req.PreferFailure {
				return PinGrant{}, PinCannotProvideExternal
			}
			port = 0
		}
	}
	if port == 0 {
		for range 1000 {
			cand := b.nextPort
			b.nextPort++
			if b.nextPort < 1024 {
				b.nextPort = 40000
			}
			ap := netip.AddrPortFrom(extIP, cand)
			if _, busy := b.occupied[ap]; !busy {
				port = cand
				break
			}
		}
	}
	if port == 0 {
		return PinGrant{}, PinNoResources
	}
	tok := b.nextToken
	b.nextToken++
	ap := netip.AddrPortFrom(extIP, port)
	b.occupied[ap] = tok
	b.pins[tok] = &fakePin{
		req:     req,
		extIP:   extIP,
		extPort: port,
		filters: append([]Filter(nil), req.Filters...),
		opcode:  req.Opcode,
		ltSec:   req.LifetimeSec,
	}
	return PinGrant{
		ExtAddr: extIP,
		ExtPort: port,
		Pool:    req.Pool,
		Created: true,
		Token:   [2]uint32{tok, 0},
	}, PinOK
}

func (b *fakeBackend) Renew(req PinRenewReq) (PinGrant, PinStatus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.pins[req.Grant.Token[0]]
	if !ok {
		return PinGrant{}, PinUnavailable
	}
	p.filters = append([]Filter(nil), req.Filters...)
	p.opcode = req.Opcode
	p.ltSec = req.LifetimeSec
	return req.Grant, PinOK
}

func (b *fakeBackend) Unpin(grant PinGrant) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tok := grant.Token[0]
	if p, ok := b.pins[tok]; ok {
		delete(b.occupied, netip.AddrPortFrom(p.extIP, p.extPort))
		delete(b.pins, tok)
	}
}

func (b *fakeBackend) Filter(_ uint8, _, _ netip.AddrPort) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.denyFilter
}

func (b *fakeBackend) Log(ev LeaseEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, ev)
}

func sendReq(t *testing.T, srv *Server, now time.Time, src string, inIf uint16, req *Request) (Response, Request, bool) {
	t.Helper()
	wire := EncodeRequest(req)
	out := srv.Handle(now, wire, netip.MustParseAddrPort(src), inIf)
	if out == nil {
		return Response{}, Request{}, false
	}
	resp, decReq, err := DecodeResponse(out)
	if err != nil {
		t.Fatalf("DecodeResponse: %v", err)
	}
	return resp, decReq, true
}

func TestServerMapRenewDeleteAndFilter(t *testing.T) {
	be := newFakeBackend()
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	srv := New(DefaultConfig(), be, t0)
	client := netip.MustParseAddr("100.64.0.10")
	nonce := Nonce{0xaa, 0xbb, 0xcc, 1, 2, 3, 4, 5, 6, 7, 8, 9}

	// ANNOUNCE returns epoch 10 after 10s.
	resp, _, ok := sendReq(t, srv, t0.Add(10*time.Second), "100.64.0.10:50000", 1, &Request{
		Version:  Version,
		Opcode:   OpAnnounce,
		ClientIP: client,
	})
	if !ok || resp.Result != ResultSuccess || resp.Epoch != 10 {
		t.Fatalf("ANNOUNCE resp = %+v ok=%v", resp, ok)
	}

	// MAP with FILTER option and suggested port 45000.
	flt := Filter{PrefixLen: 120, RemotePort: 443, RemoteIP: netip.MustParseAddr("198.51.100.1")}
	resp, _, ok = sendReq(t, srv, t0.Add(11*time.Second), "100.64.0.10:50000", 1, &Request{
		Version:       Version,
		Opcode:        OpMap,
		Lifetime:      300,
		ClientIP:      client,
		Nonce:         nonce,
		Protocol:      6,
		InternalPort:  8080,
		SuggestedPort: 45000,
		Options:       []Option{EncodeFilterOption(flt)},
	})
	if !ok || resp.Result != ResultSuccess || resp.ExternalPort != 45000 || resp.Lifetime != 300 {
		t.Fatalf("MAP create resp = %+v ok=%v", resp, ok)
	}
	leases := srv.Leases()
	if len(leases) != 1 || len(leases[0].Filters) != 1 || leases[0].Filters[0] != flt {
		t.Fatalf("leases = %+v", leases)
	}
	if !strings.Contains(be.events[0].FormatAttribution(), "PCP_NAT_EVENT action=CREATE") {
		t.Fatalf("attribution = %q", be.events[0].FormatAttribution())
	}

	// Refresh with prefixLen=0 clears all filters.
	resp, _, ok = sendReq(t, srv, t0.Add(20*time.Second), "100.64.0.10:50000", 1, &Request{
		Version:       Version,
		Opcode:        OpMap,
		Lifetime:      600,
		ClientIP:      client,
		Nonce:         nonce,
		Protocol:      6,
		InternalPort:  8080,
		SuggestedPort: 45000,
		Options:       []Option{EncodeFilterOption(Filter{PrefixLen: 0})},
	})
	if !ok || resp.Result != ResultSuccess || resp.Lifetime != 600 {
		t.Fatalf("MAP refresh resp = %+v ok=%v", resp, ok)
	}
	if got := srv.Leases()[0].Filters; len(got) != 0 {
		t.Fatalf("filters after clear = %+v, want empty", got)
	}

	// Wrong nonce on delete -> NOT_AUTHORIZED with remaining lifetime.
	badNonce := Nonce{0xff}
	resp, _, ok = sendReq(t, srv, t0.Add(30*time.Second), "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     0,
		ClientIP:     client,
		Nonce:        badNonce,
		Protocol:     6,
		InternalPort: 8080,
	})
	if !ok || resp.Result != ResultNotAuthorized || resp.Lifetime == 0 {
		t.Fatalf("wrong nonce delete = %+v", resp)
	}

	// Valid delete releases lease and unpins backend.
	resp, _, ok = sendReq(t, srv, t0.Add(31*time.Second), "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     0,
		ClientIP:     client,
		Nonce:        nonce,
		Protocol:     6,
		InternalPort: 8080,
	})
	if !ok || resp.Result != ResultSuccess || len(srv.Leases()) != 0 || len(be.pins) != 0 {
		t.Fatalf("delete resp=%+v leases=%d pins=%d", resp, len(srv.Leases()), len(be.pins))
	}
}

func TestServerPreferFailureAtomic(t *testing.T) {
	be := newFakeBackend()
	// Pre-occupy external port 46000.
	be.occupied[netip.AddrPortFrom(netip.MustParseAddr("203.0.113.10"), 46000)] = 999

	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	srv := New(DefaultConfig(), be, t0)
	client := netip.MustParseAddr("100.64.0.10")

	// PREFER_FAILURE on occupied port -> CANNOT_PROVIDE_EXTERNAL and zero leaked pins.
	resp, _, ok := sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
		Version:       Version,
		Opcode:        OpMap,
		Lifetime:      300,
		ClientIP:      client,
		Nonce:         Nonce{1},
		Protocol:      17,
		InternalPort:  5060,
		SuggestedPort: 46000,
		Options:       []Option{EncodePreferFailureOption()},
	})
	if !ok || resp.Result != ResultCannotProvideExternal || len(be.pins) != 0 || len(srv.Leases()) != 0 {
		t.Fatalf("PREFER_FAILURE occupied = %+v pins=%d leases=%d", resp, len(be.pins), len(srv.Leases()))
	}

	// PREFER_FAILURE on reserved PCP port 5351 -> CANNOT_PROVIDE_EXTERNAL.
	resp, _, ok = sendReq(t, srv, t0.Add(time.Second), "100.64.0.10:50000", 1, &Request{
		Version:       Version,
		Opcode:        OpMap,
		Lifetime:      300,
		ClientIP:      client,
		Nonce:         Nonce{2},
		Protocol:      17,
		InternalPort:  5061,
		SuggestedPort: Port,
		Options:       []Option{EncodePreferFailureOption()},
	})
	if !ok || resp.Result != ResultCannotProvideExternal {
		t.Fatalf("PREFER_FAILURE 5351 = %+v", resp)
	}

	// PREFER_FAILURE with both suggested IP and port zero -> MALFORMED_OPTION.
	resp, _, ok = sendReq(t, srv, t0.Add(2*time.Second), "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     300,
		ClientIP:     client,
		Nonce:        Nonce{3},
		Protocol:     17,
		InternalPort: 5062,
		Options:      []Option{EncodePreferFailureOption()},
	})
	if !ok || resp.Result != ResultMalformedOption {
		t.Fatalf("PREFER_FAILURE zero suggestion = %+v", resp)
	}
}

func TestServerThirdPartyPrefixACL(t *testing.T) {
	be := newFakeBackend()
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	cfg := DefaultConfig()
	cfg.RatePerClient = 0
	srv := New(cfg, be, t0)

	makeTP := func(src, target string) (Response, bool) {
		resp, _, ok := sendReq(t, srv, t0, src+":50000", 1, &Request{
			Version:      Version,
			Opcode:       OpMap,
			Lifetime:     300,
			ClientIP:     netip.MustParseAddr(src),
			Nonce:        Nonce{7},
			Protocol:     6,
			InternalPort: 80,
			Options:      []Option{EncodeThirdPartyOption(netip.MustParseAddr(target))},
		})
		return resp, ok
	}

	// Disabled by default -> UNSUPP_OPTION.
	if resp, ok := makeTP("100.64.0.10", "100.64.0.11"); !ok || resp.Result != ResultUnsuppOption {
		t.Fatalf("disabled THIRD_PARTY = %+v", resp)
	}

	// Enabled without prefix-list -> fail-closed NOT_AUTHORIZED.
	cfg.AllowThirdParty = true
	srv.SetConfig(cfg)
	if resp, ok := makeTP("100.64.0.10", "100.64.0.11"); !ok || resp.Result != ResultNotAuthorized {
		t.Fatalf("empty-ACL THIRD_PARTY = %+v", resp)
	}

	// Enabled with prefix-list authorizing 100.64.0.10/32 only.
	cfg.ThirdPartyPrefixes = []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")}
	srv.SetConfig(cfg)
	// Unauthorized client 100.64.0.11 -> NOT_AUTHORIZED.
	if resp, ok := makeTP("100.64.0.11", "100.64.0.10"); !ok || resp.Result != ResultNotAuthorized {
		t.Fatalf("unlisted client THIRD_PARTY = %+v", resp)
	}
	// Authorized client targeting different NAT rule (100.64.0.99 in cgnat-2) -> NOT_AUTHORIZED.
	if resp, ok := makeTP("100.64.0.10", "100.64.0.99"); !ok || resp.Result != ResultNotAuthorized {
		t.Fatalf("cross-rule THIRD_PARTY = %+v", resp)
	}
	// Authorized client targeting same NAT rule (100.64.0.11 in cgnat-1) -> SUCCESS.
	if resp, ok := makeTP("100.64.0.10", "100.64.0.11"); !ok || resp.Result != ResultSuccess {
		t.Fatalf("authorized THIRD_PARTY = %+v", resp)
	}
}

func TestServerRateLimitsQuotaExpiryAndHASync(t *testing.T) {
	be1 := newFakeBackend()
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	cfg.MaxMappings = 2
	cfg.RatePerClient = 1 // burst = 4
	cfg.RateGlobal = 100
	srv1 := New(cfg, be1, t0)

	var syncedEvents []SyncEvent
	srv1.SetSyncHook(func(ev SyncEvent) {
		syncedEvents = append(syncedEvents, ev)
	})

	client := netip.MustParseAddr("100.64.0.10")
	// 1st and 2nd mappings succeed.
	for i := uint16(1); i <= 2; i++ {
		resp, _, ok := sendReq(t, srv1, t0, "100.64.0.10:50000", 1, &Request{
			Version:      Version,
			Opcode:       OpMap,
			Lifetime:     120,
			ClientIP:     client,
			Nonce:        Nonce{byte(i)},
			Protocol:     17,
			InternalPort: 1000 + i,
		})
		if !ok || resp.Result != ResultSuccess {
			t.Fatalf("map %d failed: %+v", i, resp)
		}
	}
	// 3rd mapping hits MaxMappings quota -> USER_EX_QUOTA.
	resp, _, ok := sendReq(t, srv1, t0, "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     120,
		ClientIP:     client,
		Nonce:        Nonce{3},
		Protocol:     17,
		InternalPort: 1003,
	})
	if !ok || resp.Result != ResultUserExQuota {
		t.Fatalf("3rd map = %+v, want USER_EX_QUOTA", resp)
	}
	// 4th request consumes last burst token; 5th is silently rate-limited.
	_, _, ok4 := sendReq(t, srv1, t0, "100.64.0.10:50000", 1, &Request{Version: Version, Opcode: OpAnnounce, ClientIP: client})
	_, _, ok5 := sendReq(t, srv1, t0, "100.64.0.10:50000", 1, &Request{Version: Version, Opcode: OpAnnounce, ClientIP: client})
	if !ok4 || ok5 {
		t.Fatalf("rate limit ok4=%v ok5=%v, want true/false", ok4, ok5)
	}

	// HA replication to standby server preserves leases, nonces, and epoch continuity.
	be2 := newFakeBackend()
	srv2 := New(cfg, be2, t0.Add(50*time.Second)) // standby started later
	exported := srv1.ExportSyncLeases(t0.Add(60 * time.Second))
	if len(exported) != 2 || len(syncedEvents) != 2 {
		t.Fatalf("exported=%d syncedEvents=%d, want 2/2", len(exported), len(syncedEvents))
	}
	for _, rec := range exported {
		if !srv2.ImportSyncLease(t0.Add(60*time.Second), rec) {
			t.Fatalf("ImportSyncLease failed for %+v", rec)
		}
	}
	if gotEpoch := srv2.Epoch(t0.Add(60 * time.Second)); gotEpoch < 60 {
		t.Fatalf("standby epoch = %d, want >= 60 for continuity", gotEpoch)
	}
	// Client refreshes on promoted standby using original nonce!
	resp, _, ok = sendReq(t, srv2, t0.Add(65*time.Second), "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     300,
		ClientIP:     client,
		Nonce:        Nonce{1},
		Protocol:     17,
		InternalPort: 1001,
	})
	if !ok || resp.Result != ResultSuccess {
		t.Fatalf("refresh on promoted standby = %+v", resp)
	}

	// Min-heap expiry reclaims leases on primary after 120s.
	if expired := srv1.Expire(t0.Add(121 * time.Second)); expired != 2 {
		t.Fatalf("expired = %d, want 2", expired)
	}
	if len(srv1.Leases()) != 0 || len(be1.pins) != 0 {
		t.Fatalf("post-expiry leases=%d pins=%d", len(srv1.Leases()), len(be1.pins))
	}
}

func TestListenerEndToEndIPv4AndIPv6(t *testing.T) {
	be := newFakeBackend()
	cfg := DefaultConfig()
	cfg.RatePerClient = 0
	srv := New(cfg, be, time.Now())

	bindings := []ListenBinding{
		{Network: "udp4", Address: "127.0.0.1:0", IfID: 1},
		{Network: "udp6", Address: "[::1]:0", IfID: 1},
	}
	ln, err := NewListener(srv, bindings)
	if err != nil {
		// Fall back to IPv4-only if IPv6 loopback is disabled in test environment.
		bindings = bindings[:1]
		ln, err = NewListener(srv, bindings)
		if err != nil {
			t.Fatalf("NewListener: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln.Start(ctx)
	defer func() { _ = ln.Close() }()

	for i, srvAddr := range ln.LocalAddrs() {
		network := bindings[i].Network
		conn, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(srvAddr))
		if err != nil {
			t.Fatalf("DialUDP %s: %v", srvAddr, err)
		}
		localAddr := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		reqWire := EncodeRequest(&Request{
			Version:       Version,
			Opcode:        OpMap,
			Lifetime:      300,
			ClientIP:      localAddr,
			Nonce:         Nonce{byte(i + 1), 9, 8, 7},
			Protocol:      17,
			InternalPort:  uint16(12345 + i),
			SuggestedPort: uint16(42000 + i),
		})
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(reqWire); err != nil {
			_ = conn.Close()
			t.Fatalf("Write %s: %v", network, err)
		}
		buf := make([]byte, MaxMessage)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("Read %s: %v", network, err)
		}
		resp, _, err := DecodeResponse(buf[:n])
		if err != nil {
			t.Fatalf("DecodeResponse %s: %v", network, err)
		}
		if resp.Result != ResultSuccess || resp.ExternalPort != uint16(42000+i) {
			t.Fatalf("%s resp = %+v", network, resp)
		}
	}
}

func TestServerFilterClearThenRestrictiveAndMerge(t *testing.T) {
	be := newFakeBackend()
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	cfg.RatePerClient = 0
	srv := New(cfg, be, t0)
	client := netip.MustParseAddr("100.64.0.10")
	nonce := Nonce{0x11, 0x22, 0x33}

	fltA := Filter{PrefixLen: 120, RemotePort: 443, RemoteIP: netip.MustParseAddr("198.51.100.0")}
	fltB := Filter{PrefixLen: 128, RemotePort: 8443, RemoteIP: netip.MustParseAddr("203.0.113.99")}

	// Create with FILTER(A).
	resp, _, ok := sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
		Version: Version, Opcode: OpMap, Lifetime: 300, ClientIP: client,
		Nonce: nonce, Protocol: 6, InternalPort: 8080,
		Options: []Option{EncodeFilterOption(fltA)},
	})
	if !ok || resp.Result != ResultSuccess {
		t.Fatalf("create = %+v", resp)
	}

	// Refresh with FILTER(B) without clear merges into [A, B].
	resp, _, ok = sendReq(t, srv, t0.Add(time.Second), "100.64.0.10:50000", 1, &Request{
		Version: Version, Opcode: OpMap, Lifetime: 300, ClientIP: client,
		Nonce: nonce, Protocol: 6, InternalPort: 8080,
		Options: []Option{EncodeFilterOption(fltB)},
	})
	if !ok || resp.Result != ResultSuccess {
		t.Fatalf("merge refresh = %+v", resp)
	}
	if got := srv.Leases()[0].Filters; len(got) != 2 {
		t.Fatalf("merged filters = %+v, want 2", got)
	}

	// Fail-on-revert: FILTER(clear, prefixLen=0) followed by FILTER(B) MUST
	// replace with [B], NEVER drop B and fail open!
	resp, _, ok = sendReq(t, srv, t0.Add(2*time.Second), "100.64.0.10:50000", 1, &Request{
		Version: Version, Opcode: OpMap, Lifetime: 300, ClientIP: client,
		Nonce: nonce, Protocol: 6, InternalPort: 8080,
		Options: []Option{
			EncodeFilterOption(Filter{PrefixLen: 0}),
			EncodeFilterOption(fltB),
		},
	})
	if !ok || resp.Result != ResultSuccess {
		t.Fatalf("clear+restrictive refresh = %+v", resp)
	}
	got := srv.Leases()[0].Filters
	if len(got) != 1 || got[0] != fltB {
		t.Fatalf("filters after clear+restrictive = %+v, want [%+v]", got, fltB)
	}
}

func TestServerPeerRulesThirdPartyValidationAndDeleteAll(t *testing.T) {
	be := newFakeBackend()
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	cfg.RatePerClient = 0
	cfg.AllowThirdParty = true
	cfg.ThirdPartyPrefixes = []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")}
	srv := New(cfg, be, t0)
	client := netip.MustParseAddr("100.64.0.10")

	// PEER with Lifetime == 0 is prohibited by RFC 6887 §12.1 -> MALFORMED_REQUEST.
	resp, _, ok := sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
		Version: Version, Opcode: OpPeer, Lifetime: 0, ClientIP: client,
		Nonce: Nonce{1}, Protocol: 17, InternalPort: 5000,
		RemoteIP: netip.MustParseAddr("198.51.100.1"), RemotePort: 53,
	})
	if !ok || resp.Result != ResultMalformedRequest {
		t.Fatalf("PEER lifetime=0 = %+v, want MALFORMED_REQUEST", resp)
	}

	// PEER with cross-AF RemoteIP -> MALFORMED_REQUEST.
	resp, _, ok = sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
		Version: Version, Opcode: OpPeer, Lifetime: 300, ClientIP: client,
		Nonce: Nonce{1}, Protocol: 17, InternalPort: 5000,
		RemoteIP: netip.MustParseAddr("2001:db8:2::1"), RemotePort: 53,
	})
	if !ok || resp.Result != ResultMalformedRequest {
		t.Fatalf("PEER cross-AF = %+v, want MALFORMED_REQUEST", resp)
	}

	// Two PEERs from same internal socket to distinct remotes do NOT collide.
	for i, rem := range []string{"198.51.100.1", "198.51.100.2"} {
		resp, _, ok = sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
			Version: Version, Opcode: OpPeer, Lifetime: 300, ClientIP: client,
			Nonce: Nonce{byte(i + 1)}, Protocol: 17, InternalPort: 5000,
			RemoteIP: netip.MustParseAddr(rem), RemotePort: 53,
		})
		if !ok || resp.Result != ResultSuccess {
			t.Fatalf("PEER %s = %+v", rem, resp)
		}
	}
	if len(srv.Leases()) != 2 {
		t.Fatalf("distinct PEER leases = %d, want 2", len(srv.Leases()))
	}

	// THIRD_PARTY naming loopback -> MALFORMED_REQUEST.
	resp, _, ok = sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
		Version: Version, Opcode: OpMap, Lifetime: 300, ClientIP: client,
		Nonce: Nonce{9}, Protocol: 6, InternalPort: 80,
		Options: []Option{EncodeThirdPartyOption(netip.MustParseAddr("127.0.0.1"))},
	})
	if !ok || resp.Result != ResultMalformedRequest {
		t.Fatalf("THIRD_PARTY loopback = %+v, want MALFORMED_REQUEST", resp)
	}

	// THIRD_PARTY naming unknown non-subscriber -> NOT_AUTHORIZED (not silent drop).
	resp, _, ok = sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
		Version: Version, Opcode: OpMap, Lifetime: 300, ClientIP: client,
		Nonce: Nonce{9}, Protocol: 6, InternalPort: 80,
		Options: []Option{EncodeThirdPartyOption(netip.MustParseAddr("100.64.99.99"))},
	})
	if !ok || resp.Result != ResultNotAuthorized {
		t.Fatalf("THIRD_PARTY non-subscriber = %+v ok=%v, want NOT_AUTHORIZED", resp, ok)
	}

	// MAP delete-all (Lifetime == 0 && InternalPort == 0 && Protocol == 0) deletes matching MAPs.
	delNonce := Nonce{0xaa}
	for _, port := range []uint16{8080, 8081} {
		resp, _, ok = sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
			Version: Version, Opcode: OpMap, Lifetime: 300, ClientIP: client,
			Nonce: delNonce, Protocol: 6, InternalPort: port,
		})
		if !ok || resp.Result != ResultSuccess {
			t.Fatalf("create map %d = %+v", port, resp)
		}
	}
	resp, _, ok = sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
		Version: Version, Opcode: OpMap, Lifetime: 0, ClientIP: client,
		Nonce: delNonce, Protocol: 0, InternalPort: 0,
	})
	if !ok || resp.Result != ResultSuccess {
		t.Fatalf("MAP delete-all = %+v", resp)
	}
	// Only the 2 PEER leases remain.
	if len(srv.Leases()) != 2 {
		t.Fatalf("leases after MAP delete-all = %d, want 2 PEER leases", len(srv.Leases()))
	}

	// UNSUPP_VERSION clears bytes 12..23 of the response header.
	v1Pkt := make([]byte, HeaderLen)
	v1Pkt[0] = 1
	copy(v1Pkt[12:24], []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	out := srv.Handle(t0, v1Pkt, netip.MustParseAddrPort("100.64.0.10:50000"), 1)
	if len(out) < HeaderLen || out[3] != ResultUnsuppVersion {
		t.Fatalf("v1 reply = %x", out)
	}
	for i := 12; i < 24; i++ {
		if out[i] != 0 {
			t.Fatalf("UNSUPP_VERSION byte %d = %x, want 0", i, out[i])
		}
	}
}
