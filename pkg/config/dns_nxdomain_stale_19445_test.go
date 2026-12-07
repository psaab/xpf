package config

import (
	"context"
	"encoding/binary"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// #19445 — authoritative not-found (NXDOMAIN / NODATA, which Go's net.Resolver
// returns as *net.DNSError{IsNotFound: true}) must clear prior DNSAddresses
// fail-closed rather than entering stale-while-error retention; per-family
// LookupIP queries prevent one family's SERVFAIL from being masked by the
// other family's NODATA or success; transient failures retain last-good
// prefixes only up to DNSMaxStaleAge before expiring fail-closed; operator
// visibility surfaces stale retention and expiry; and junos-host stays
// fail-closed on excluded authoritative-empty and unavailable/expired denies.

func cleanupDNSCacheKeys19445(t *testing.T, pairs ...[2]string) {
	t.Helper()
	clear := func() {
		dnsAnswerCache.Lock()
		for _, p := range pairs {
			k := dnsCacheKey(p[0], p[1])
			delete(dnsAnswerCache.m, k)
			delete(dnsAnswerCache.ok, k)
			delete(dnsAnswerCache.lastGood, k)
		}
		dnsAnswerCache.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

func TestDNSAuthoritativeNotFoundClearsStaleAndTransientRetainsBounded19445(t *testing.T) {
	const fqdn = "partner-19445.example.invalid"
	cleanupDNSCacheKeys19445(t, [2]string{fqdn, ""})

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	restoreClock := SetDNSClockForTest(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})
	t.Cleanup(restoreClock)
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var mode string
	stubLookup16595(t, func(fqdn string) ([]string, error) {
		switch mode {
		case "live":
			return []string{"203.0.113.10"}, nil
		case "notfound":
			return nil, &net.DNSError{Err: "no such host", Name: fqdn, IsNotFound: true}
		case "addr-err-empty":
			return nil, &net.AddrError{Err: "no suitable address found", Addr: fqdn}
		case "notfound-temp":
			return nil, &net.DNSError{Err: "temporary not found", Name: fqdn, IsNotFound: true, IsTemporary: true}
		case "notfound-timeout":
			return nil, &net.DNSError{Err: "timeout", Name: fqdn, IsNotFound: true, IsTimeout: true}
		case "servfail":
			return nil, &net.DNSError{Err: "server misbehaving", Name: fqdn, IsTemporary: true}
		default:
			return nil, &net.DNSError{Err: "i/o timeout", Name: fqdn, IsTimeout: true, IsTemporary: true}
		}
	})

	cfg, err := CompileConfig(soleFormTree(t, `address partner { dns-name `+fqdn+`; }`))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	a := cfg.Security.AddressBook.Addresses["partner"]

	// 1. Live resolution populates address and starts the freshness clock.
	mode = "live"
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); !reflect.DeepEqual(got, []string{"203.0.113.10/32"}) || a.DNSLookupFailed || a.DNSUnresolved {
		t.Fatalf("live state = %+v, want [203.0.113.10/32] clean", a)
	}

	// 2. Authoritative *net.DNSError{IsNotFound: true} MUST clear stale prefixes
	// fail-closed and clear DNSLookupFailed (not retain last-good).
	mode = "notfound"
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); len(got) != 0 {
		t.Fatalf("authoritative IsNotFound retained stale addresses: %v (want empty)", got)
	}
	if a.DNSLookupFailed || a.DNSUnresolved || !a.HasSuccessfulEmptyDNS() {
		t.Fatalf("authoritative IsNotFound state = %+v, want HasSuccessfulEmptyDNS (failed=false unresolved=false)", a)
	}

	// 2b. Single-family /etc/hosts *net.AddrError{"no suitable address found"}
	// also classifies as authoritative empty rather than transient error.
	mode = "live"
	RefreshDNSAddressBooks(cfg)
	mode = "addr-err-empty"
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); len(got) != 0 || a.DNSLookupFailed || !a.HasSuccessfulEmptyDNS() {
		t.Fatalf("AddrError no suitable address found state = %+v, want authoritative empty", a)
	}

	// 3. Recover live, then verify temporary/timeout IsNotFound errors stay
	// transient (do not prematurely clear last-good).
	mode = "live"
	RefreshDNSAddressBooks(cfg)
	for _, m := range []string{"notfound-temp", "notfound-timeout"} {
		mode = m
		RefreshDNSAddressBooks(cfg)
		if got := a.UsableValues(); !reflect.DeepEqual(got, []string{"203.0.113.10/32"}) || !a.DNSLookupFailed {
			t.Fatalf("%s must remain transient stale-while-error, got vals=%v failed=%v", m, got, a.DNSLookupFailed)
		}
	}

	// 4. Transient SERVFAIL retains last-good while age < DNSMaxStaleAge.
	mode = "live"
	RefreshDNSAddressBooks(cfg)
	advance(DNSMaxStaleAge - time.Second)
	mode = "servfail"
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); !reflect.DeepEqual(got, []string{"203.0.113.10/32"}) || !a.DNSLookupFailed {
		t.Fatalf("within max-stale age: got vals=%v failed=%v, want retained + failed", got, a.DNSLookupFailed)
	}

	// 5. Compile-time cache read past DNSMaxStaleAge expires stale prefixes
	// even before the next refresh runs.
	advance(2 * time.Second)
	cacheOnlyCfg, err := CompileConfig(soleFormTree(t, `address partner { dns-name `+fqdn+`; }`))
	if err != nil {
		t.Fatalf("compile expired cache: %v", err)
	}
	cacheOnlyAddr := cacheOnlyCfg.Security.AddressBook.Addresses["partner"]
	if got := cacheOnlyAddr.UsableValues(); len(got) != 0 || !cacheOnlyAddr.DNSLookupFailed || cacheOnlyAddr.DNSUnresolved {
		t.Fatalf("expired cache compile = %+v, want empty + DNSLookupFailed", cacheOnlyAddr)
	}

	// 6. Refresh past DNSMaxStaleAge expires stale prefixes fail-closed and
	// does NOT resurrect prior prefixes on subsequent failures.
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); len(got) != 0 || !a.DNSLookupFailed || a.DNSUnresolved {
		t.Fatalf("expired refresh = %+v, want empty + DNSLookupFailed", a)
	}
	staleClone := cfg.CloneForDNSRefresh()
	staleClone.Security.AddressBook.Addresses["partner"].DNSAddresses = []string{"203.0.113.10/32"}
	RefreshDNSAddressBooks(staleClone)
	if got := staleClone.Security.AddressBook.Addresses["partner"].UsableValues(); len(got) != 0 {
		t.Fatalf("expired entry resurrected prior addresses: %v", got)
	}
}

// startStubUDPServer19445 runs a minimal RFC 1035 UDP DNS responder on
// 127.0.0.1:0 so tests exercise Go's real net.Resolver.LookupIP("ip4"/"ip6")
// wire path for A (qtype 1), AAAA (qtype 28), NXDOMAIN, NODATA, and SERVFAIL.
func startStubUDPServer19445(t *testing.T, handler func(qtype uint16) (rcode uint16, ip net.IP)) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stub UDP DNS: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				continue
			}
			req := buf[:n]
			idx := 12
			for idx < n && req[idx] != 0 {
				idx += int(req[idx]) + 1
			}
			if idx+5 > n {
				continue
			}
			qend := idx + 5 // null byte + QTYPE(2) + QCLASS(2)
			qtype := binary.BigEndian.Uint16(req[idx+1 : idx+3])
			rcode, ip := handler(qtype)

			var rdata []byte
			var rrType uint16
			if rcode == 0 && ip != nil {
				switch qtype {
				case 1:
					if ip4 := ip.To4(); ip4 != nil {
						rrType = 1
						rdata = ip4
					}
				case 28:
					if ip.To4() == nil {
						if ip16 := ip.To16(); ip16 != nil {
							rrType = 28
							rdata = ip16
						}
					}
				}
			}

			resp := make([]byte, 0, qend+12+len(rdata))
			var hdr [12]byte
			copy(hdr[0:2], req[0:2])
			flags := uint16(0x8080) | (binary.BigEndian.Uint16(req[2:4]) & 0x0100) | (rcode & 0x000f)
			binary.BigEndian.PutUint16(hdr[2:4], flags)
			binary.BigEndian.PutUint16(hdr[4:6], 1)
			if len(rdata) > 0 {
				binary.BigEndian.PutUint16(hdr[6:8], 1)
			}
			resp = append(resp, hdr[:]...)
			resp = append(resp, req[12:qend]...)
			if len(rdata) > 0 {
				resp = append(resp,
					0xc0, 0x0c,
					byte(rrType>>8), byte(rrType),
					0x00, 0x01,
					0x00, 0x00, 0x00, 0x3c,
					byte(len(rdata)>>8), byte(len(rdata)),
				)
				resp = append(resp, rdata...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		<-done
	}
}

func TestDNSStubUDPServerNXDOMAINAndNODATAViaNetResolver19445(t *testing.T) {
	const fqdn = "wire-19445.example.invalid"
	cleanupDNSCacheKeys19445(t, [2]string{fqdn, ""})

	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	restoreClock := SetDNSClockForTest(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})
	t.Cleanup(restoreClock)

	var modeMu sync.RWMutex
	mode := "a-record"
	setMode := func(m string) {
		modeMu.Lock()
		mode = m
		modeMu.Unlock()
	}

	serverAddr, stopServer := startStubUDPServer19445(t, func(qtype uint16) (uint16, net.IP) {
		modeMu.RLock()
		m := mode
		modeMu.RUnlock()
		switch m {
		case "a-record":
			if qtype == 1 {
				return 0, net.ParseIP("203.0.113.42")
			}
			return 0, nil // NODATA for AAAA
		case "nxdomain":
			return 3, nil // RCODE=3 NXDOMAIN
		case "nodata":
			return 0, nil // RCODE=0 NOERROR, 0 answers (NODATA for all types)
		case "servfail":
			return 2, nil // RCODE=2 SERVFAIL
		default:
			return 2, nil
		}
	})
	t.Cleanup(stopServer)

	origResolver := dnsAddressResolver
	dnsAddressResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp4", serverAddr)
		},
	}
	t.Cleanup(func() { dnsAddressResolver = origResolver })

	cfg := jhTestConfig()
	cfg.Security.AddressBook.Addresses["dyn"] = &Address{Name: "dyn", DNSName: fqdn}
	cfg.Security.Policies = []*ZonePairPolicies{
		{FromZone: "untrust", ToZone: "junos-host", Policies: []*Policy{
			jhDeny("block-dyn", []string{"dyn"}, []string{"any"}),
			jhDeny("block-static", []string{"bad-net"}, []string{"any"}),
		}},
	}

	// 1. Live A answer via real net.Resolver.
	RefreshDNSAddressBooks(cfg)
	a := cfg.Security.AddressBook.Addresses["dyn"]
	if got := a.UsableValues(); !reflect.DeepEqual(got, []string{"203.0.113.42/32"}) || a.DNSLookupFailed || a.DNSUnresolved {
		t.Fatalf("live UDP resolve = %+v, want [203.0.113.42/32]", a)
	}

	// 2. Real SERVFAIL within DNSMaxStaleAge retains last-good and surfaces
	// [stale: lookup failed] in AddressDisplayValue + stale warning in ValidateConfig.
	setMode("servfail")
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); !reflect.DeepEqual(got, []string{"203.0.113.42/32"}) || !a.DNSLookupFailed {
		t.Fatalf("SERVFAIL within max-stale: got vals=%v failed=%v", got, a.DNSLookupFailed)
	}
	dispStale := AddressDisplayValue(a)
	if !strings.Contains(dispStale, "203.0.113.42/32") || !strings.Contains(dispStale, "[stale: lookup failed]") {
		t.Fatalf("stale display missing marker: %q", dispStale)
	}
	if !warningsContain19445(ValidateConfig(cfg), "retaining stale last-good addresses", "203.0.113.42/32") {
		t.Fatalf("ValidateConfig missing stale-retention warning: %v", ValidateConfig(cfg))
	}

	// 3. Real NXDOMAIN via net.Resolver clears stale prefixes fail-closed,
	// clears DNSLookupFailed, renders not-found marker, and preserves sibling
	// junos-host DENY rules.
	setMode("nxdomain")
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); len(got) != 0 || a.DNSLookupFailed || a.DNSUnresolved || !a.HasSuccessfulEmptyDNS() {
		t.Fatalf("NXDOMAIN state = %+v, want authoritative empty", a)
	}
	dispNX := AddressDisplayValue(a)
	if !strings.Contains(dispNX, "not found / no records") || !strings.Contains(dispNX, "matches nothing") || strings.Contains(dispNX, "stale") {
		t.Fatalf("NXDOMAIN display = %q", dispNX)
	}
	if !warningsContain19445(ValidateConfig(cfg), "resolved authoritatively to no addresses", "NXDOMAIN/NODATA") {
		t.Fatalf("ValidateConfig missing NXDOMAIN warning: %v", ValidateConfig(cfg))
	}
	proj := BuildJunosHostDenyProjection(cfg)
	if len(proj.Programs) != 1 || !proj.Programs[0].Representable {
		t.Fatalf("NXDOMAIN withdrew junos-host program: %+v", proj.Programs)
	}
	if !proj.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-static")] {
		t.Fatal("NXDOMAIN lost sibling static junos-host deny")
	}
	if proj.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-dyn")] {
		t.Fatal("NXDOMAIN empty rule must not be marked rendered")
	}

	// 4. Recover A record, then real NOERROR/NODATA via net.Resolver clears it.
	setMode("a-record")
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); !reflect.DeepEqual(got, []string{"203.0.113.42/32"}) {
		t.Fatalf("recovery = %v, want [203.0.113.42/32]", got)
	}
	setMode("nodata")
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); len(got) != 0 || a.DNSLookupFailed || a.DNSUnresolved || !a.HasSuccessfulEmptyDNS() {
		t.Fatalf("NODATA state = %+v, want authoritative empty", a)
	}

	// 5. Recover A record, then SERVFAIL past DNSMaxStaleAge expires fail-closed.
	setMode("a-record")
	RefreshDNSAddressBooks(cfg)
	clockMu.Lock()
	now = now.Add(DNSMaxStaleAge + time.Second)
	clockMu.Unlock()
	setMode("servfail")
	RefreshDNSAddressBooks(cfg)
	if got := a.UsableValues(); len(got) != 0 || !a.DNSLookupFailed || a.DNSUnresolved {
		t.Fatalf("expired SERVFAIL state = %+v, want empty + DNSLookupFailed", a)
	}
	dispExpired := AddressDisplayValue(a)
	if !strings.Contains(dispExpired, "lookup failed") || !strings.Contains(dispExpired, "matches nothing") {
		t.Fatalf("expired SERVFAIL display = %q", dispExpired)
	}
	if !warningsContain19445(ValidateConfig(cfg), "lookup failed", "max-stale age expired") {
		t.Fatalf("ValidateConfig missing expired-stale warning: %v", ValidateConfig(cfg))
	}
}

// TestDNSPerFamilySERVFAILNotMaskedByOppositeFamily19445 pins the Seat-1
// BLOCKER fix: querying per family via LookupIP("ip4"/"ip6", fqdn) prevents
// Go's combined LookupIPAddr from overwriting a TypeA SERVFAIL with TypeAAAA
// NODATA (or masking a family-scoped SERVFAIL with opposite-family success),
// and deduplicates wire queries by (fqdn, qtype) across sibling entries.
func TestDNSPerFamilySERVFAILNotMaskedByOppositeFamily19445(t *testing.T) {
	const fqdn = "per-family-19445.example.invalid"
	cleanupDNSCacheKeys19445(t,
		[2]string{fqdn, ""},
		[2]string{fqdn, "ipv4-only"},
		[2]string{fqdn, "ipv6-only"},
	)

	var modeMu sync.RWMutex
	mode := "both-live"
	setMode := func(m string) {
		modeMu.Lock()
		mode = m
		modeMu.Unlock()
	}
	var aQueries, aaaaQueries atomic.Int32

	serverAddr, stopServer := startStubUDPServer19445(t, func(qtype uint16) (uint16, net.IP) {
		switch qtype {
		case 1:
			aQueries.Add(1)
		case 28:
			aaaaQueries.Add(1)
		}
		modeMu.RLock()
		m := mode
		modeMu.RUnlock()
		switch m {
		case "both-live":
			if qtype == 1 {
				return 0, net.ParseIP("203.0.113.10")
			}
			return 0, net.ParseIP("2001:db8::10")
		case "a-servfail-aaaa-nodata":
			if qtype == 1 {
				return 2, nil // SERVFAIL
			}
			return 0, nil // NODATA
		case "a-live-aaaa-servfail":
			if qtype == 1 {
				return 0, net.ParseIP("203.0.113.10")
			}
			return 2, nil // SERVFAIL
		case "a-servfail-aaaa-live":
			if qtype == 1 {
				return 2, nil // SERVFAIL
			}
			return 0, net.ParseIP("2001:db8::10")
		default:
			return 2, nil
		}
	})
	t.Cleanup(stopServer)

	origResolver := dnsAddressResolver
	dnsAddressResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp4", serverAddr)
		},
	}
	t.Cleanup(func() { dnsAddressResolver = origResolver })

	cfg := &Config{}
	cfg.Security.AddressBook = &AddressBook{
		Addresses: map[string]*Address{
			"unscoped": {Name: "unscoped", DNSName: fqdn},
			"v4only":   {Name: "v4only", DNSName: fqdn, DNSFamily: "ipv4-only"},
			"v6only":   {Name: "v6only", DNSName: fqdn, DNSFamily: "ipv6-only"},
		},
	}

	// 1. Live dual-stack resolves all three entries with exactly 1 A + 1 AAAA
	// wire query total (deduped by (fqdn, qtype) across all three siblings).
	RefreshDNSAddressBooks(cfg)
	if got := aQueries.Load(); got != 1 {
		t.Fatalf("dedup A queries = %d, want 1", got)
	}
	if got := aaaaQueries.Load(); got != 1 {
		t.Fatalf("dedup AAAA queries = %d, want 1", got)
	}
	u := cfg.Security.AddressBook.Addresses["unscoped"]
	v4 := cfg.Security.AddressBook.Addresses["v4only"]
	v6 := cfg.Security.AddressBook.Addresses["v6only"]
	if !reflect.DeepEqual(u.UsableValues(), []string{"2001:db8::10/128", "203.0.113.10/32"}) {
		t.Fatalf("unscoped live = %v", u.UsableValues())
	}
	if !reflect.DeepEqual(v4.UsableValues(), []string{"203.0.113.10/32"}) {
		t.Fatalf("v4only live = %v", v4.UsableValues())
	}
	if !reflect.DeepEqual(v6.UsableValues(), []string{"2001:db8::10/128"}) {
		t.Fatalf("v6only live = %v", v6.UsableValues())
	}

	// 2. A=SERVFAIL + AAAA=NODATA: unscoped AND ipv4-only MUST retain stale
	// prefixes with DNSLookupFailed=true (NOT wipe to authoritative empty!).
	setMode("a-servfail-aaaa-nodata")
	RefreshDNSAddressBooks(cfg)
	if !u.DNSLookupFailed || !reflect.DeepEqual(u.UsableValues(), []string{"2001:db8::10/128", "203.0.113.10/32"}) {
		t.Fatalf("unscoped on A=SERVFAIL+AAAA=NODATA: vals=%v failed=%v, want stale retained + failed", u.UsableValues(), u.DNSLookupFailed)
	}
	if !v4.DNSLookupFailed || !reflect.DeepEqual(v4.UsableValues(), []string{"203.0.113.10/32"}) {
		t.Fatalf("v4only on A=SERVFAIL+AAAA=NODATA: vals=%v failed=%v, want stale retained + failed", v4.UsableValues(), v4.DNSLookupFailed)
	}
	if v6.DNSLookupFailed || len(v6.UsableValues()) != 0 {
		t.Fatalf("v6only on A=SERVFAIL+AAAA=NODATA: vals=%v failed=%v, want authoritative empty", v6.UsableValues(), v6.DNSLookupFailed)
	}

	// 3. Recover, then A=203.0.113.10 + AAAA=SERVFAIL: ipv6-only AND unscoped
	// MUST retain stale (NOT let A success mask AAAA SERVFAIL!).
	setMode("both-live")
	RefreshDNSAddressBooks(cfg)
	setMode("a-live-aaaa-servfail")
	RefreshDNSAddressBooks(cfg)
	if !v6.DNSLookupFailed || !reflect.DeepEqual(v6.UsableValues(), []string{"2001:db8::10/128"}) {
		t.Fatalf("v6only on A=live+AAAA=SERVFAIL: vals=%v failed=%v, want stale retained + failed", v6.UsableValues(), v6.DNSLookupFailed)
	}
	if !u.DNSLookupFailed || !reflect.DeepEqual(u.UsableValues(), []string{"2001:db8::10/128", "203.0.113.10/32"}) {
		t.Fatalf("unscoped on A=live+AAAA=SERVFAIL: vals=%v failed=%v, want stale retained + failed", u.UsableValues(), u.DNSLookupFailed)
	}
	if v4.DNSLookupFailed || !reflect.DeepEqual(v4.UsableValues(), []string{"203.0.113.10/32"}) {
		t.Fatalf("v4only on A=live+AAAA=SERVFAIL: vals=%v failed=%v, want live v4", v4.UsableValues(), v4.DNSLookupFailed)
	}

	// 4. Recover, then A=SERVFAIL + AAAA=2001:db8::10: ipv4-only AND unscoped
	// MUST retain stale (NOT let AAAA success mask A SERVFAIL!).
	setMode("both-live")
	RefreshDNSAddressBooks(cfg)
	setMode("a-servfail-aaaa-live")
	RefreshDNSAddressBooks(cfg)
	if !v4.DNSLookupFailed || !reflect.DeepEqual(v4.UsableValues(), []string{"203.0.113.10/32"}) {
		t.Fatalf("v4only on A=SERVFAIL+AAAA=live: vals=%v failed=%v, want stale retained + failed", v4.UsableValues(), v4.DNSLookupFailed)
	}
	if !u.DNSLookupFailed || !reflect.DeepEqual(u.UsableValues(), []string{"2001:db8::10/128", "203.0.113.10/32"}) {
		t.Fatalf("unscoped on A=SERVFAIL+AAAA=live: vals=%v failed=%v, want stale retained + failed", u.UsableValues(), u.DNSLookupFailed)
	}
	if v6.DNSLookupFailed || !reflect.DeepEqual(v6.UsableValues(), []string{"2001:db8::10/128"}) {
		t.Fatalf("v6only on A=SERVFAIL+AAAA=live: vals=%v failed=%v, want live v6", v6.UsableValues(), v6.DNSLookupFailed)
	}
}

// TestDNSAggregateTimeoutSnapshotConsistency19445 pins the Seat-1 MAJOR fix:
// a slow worker finishing after dnsResolveAggregateTimeout must never cause
// Loop 2 to stamp DNSLookupFailed=false on an entry whose Loop-1 cache write
// recorded failure/empty prefixes.
func TestDNSAggregateTimeoutSnapshotConsistency19445(t *testing.T) {
	const fqdn = "slow-timeout-19445.example.invalid"
	cleanupDNSCacheKeys19445(t, [2]string{fqdn, ""})

	origTimeout := dnsResolveAggregateTimeout
	dnsResolveAggregateTimeout = 15 * time.Millisecond
	t.Cleanup(func() { dnsResolveAggregateTimeout = origTimeout })

	workerDone := make(chan struct{})
	stubLookup16595(t, func(string) ([]string, error) {
		defer close(workerDone)
		time.Sleep(40 * time.Millisecond)
		return []string{"203.0.113.99"}, nil
	})

	cfg := &Config{}
	cfg.Security.AddressBook = &AddressBook{
		Addresses: map[string]*Address{
			"slow": {Name: "slow", DNSName: fqdn},
		},
	}
	RefreshDNSAddressBooks(cfg)
	<-workerDone

	a := cfg.Security.AddressBook.Addresses["slow"]
	if !a.DNSLookupFailed || len(a.DNSAddresses) != 0 {
		t.Fatalf("post-timeout state inconsistent: addrs=%v failed=%v (want empty + DNSLookupFailed=true)", a.DNSAddresses, a.DNSLookupFailed)
	}
}

// TestStrictCommitRejectsUnscopedAuthoritativeNotFound19445 verifies that
// strict CompileConfig continues rejecting an unscoped dns-name whose live
// lookup returned authoritative *net.DNSError{IsNotFound: true} (catching
// typo'd FQDNs at commit time).
func TestStrictCommitRejectsUnscopedAuthoritativeNotFound19445(t *testing.T) {
	const fqdn = "strict-nxdomain-19445.example.invalid"
	cleanupDNSCacheKeys19445(t, [2]string{fqdn, ""})

	stubLookup16595(t, func(name string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	})
	probe := &Config{}
	probe.Security.AddressBook = &AddressBook{
		Addresses: map[string]*Address{"gone": {Name: "gone", DNSName: fqdn}},
	}
	RefreshDNSAddressBooks(probe)

	tree := buildTree(t, []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set security address-book global address gone dns-name " + fqdn,
		"set security policies from-zone trust to-zone untrust policy allow-gone match source-address any",
		"set security policies from-zone trust to-zone untrust policy allow-gone match destination-address gone",
		"set security policies from-zone trust to-zone untrust policy allow-gone match application any",
		"set security policies from-zone trust to-zone untrust policy allow-gone then permit",
	})
	if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "does not fully resolve") {
		t.Fatalf("strict commit must reject unscoped authoritative not-found dns-name, got %v", err)
	}
}

// TestJunosHostExcludedEmptyAndStaleExpiredFailClosed19445 pins the Seat-2
// BLOCKER fix for junos-host kernel deny projection:
//   - excluded DENY/REJECT on pure authoritative-empty DNS lowers to SrcAny/DstAny
//     (enforcing `addr ∉ ∅` fail-closed on both v4 and v6), while excluded PERMIT
//     emits no return rule (fail-closed);
//   - unavailable/stale-expired DNS on DENY/REJECT (positive, excluded, or mixed
//     with static) neutralizes the unavailable side to non-excluded any + DROP
//     (#17722 parity) without suppressing sibling static denies;
//   - excluded PERMIT referencing unavailable/expired DNS (even mixed with static)
//     is skipped so it cannot widen to admit unknown DNS hosts.
func TestJunosHostExcludedEmptyAndStaleExpiredFailClosed19445(t *testing.T) {
	t.Run("excluded deny and reject on authoritative-empty enforce any while excluded permit matches nothing", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			action      PolicyAction
			wantVerdict JunosHostVerdict
		}{
			{"excluded deny", PolicyDeny, JunosHostDrop},
			{"excluded reject", PolicyReject, JunosHostReject},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := jhTestConfig()
				cfg.Security.AddressBook.Addresses["gone"] = &Address{
					Name: "gone", DNSName: "jh-gone-19445.example.invalid",
				}
				cfg.Security.Policies = []*ZonePairPolicies{
					{FromZone: "untrust", ToZone: "junos-host", Policies: []*Policy{
						{
							Name: "block-not-gone",
							Match: PolicyMatch{
								SourceAddresses:       []string{"gone"},
								SourceAddressExcluded: true,
								DestinationAddresses:  []string{"any"},
								Applications:          []string{"any"},
							},
							Action: tc.action,
						},
					}},
				}
				proj := BuildJunosHostDenyProjection(cfg)
				if len(proj.Programs) != 1 || !proj.Programs[0].Representable {
					t.Fatalf("expected representable program, got %+v", proj.Programs)
				}
				prog := proj.Programs[0]
				if len(prog.RulesV4) != 1 || !prog.RulesV4[0].SrcAny || prog.RulesV4[0].SrcExcluded || prog.RulesV4[0].Verdict != tc.wantVerdict {
					t.Fatalf("RulesV4 = %+v, want single non-excluded SrcAny %v rule", prog.RulesV4, tc.wantVerdict)
				}
				if len(prog.RulesV6) != 1 || !prog.RulesV6[0].SrcAny || prog.RulesV6[0].SrcExcluded || prog.RulesV6[0].Verdict != tc.wantVerdict {
					t.Fatalf("RulesV6 = %+v, want single non-excluded SrcAny %v rule", prog.RulesV6, tc.wantVerdict)
				}
				if !proj.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-not-gone")] {
					t.Fatal("excluded authoritative-empty deny/reject must be marked rendered")
				}
			})
		}

		// Excluded PERMIT on authoritative-empty must emit NO return rule (only terminal deny).
		cfgPermit := jhTestConfig()
		cfgPermit.Security.AddressBook.Addresses["gone"] = &Address{
			Name: "gone", DNSName: "jh-gone-permit-19445.example.invalid",
		}
		cfgPermit.Security.Policies = []*ZonePairPolicies{
			{FromZone: "untrust", ToZone: "junos-host", Policies: []*Policy{
				{
					Name: "permit-not-gone",
					Match: PolicyMatch{
						SourceAddresses:       []string{"gone"},
						SourceAddressExcluded: true,
						DestinationAddresses:  []string{"any"},
						Applications:          []string{"any"},
					},
					Action: PolicyPermit,
				},
			}},
		}
		projP := BuildJunosHostDenyProjection(cfgPermit)
		if len(projP.Programs) != 1 || !projP.Programs[0].Representable {
			t.Fatalf("permit program = %+v", projP.Programs)
		}
		for _, r := range append(projP.Programs[0].RulesV4, projP.Programs[0].RulesV6...) {
			if r.Verdict == JunosHostReturn {
				t.Fatalf("excluded permit on authoritative-empty DNS widened to return: %+v", r)
			}
		}
	})

	t.Run("stale-expired deny/reject neutralizes unavailable side to fail-closed DROP", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			srcAddrs []string
			excluded bool
			action   PolicyAction
		}{
			{"positive expired deny", []string{"expired"}, false, PolicyDeny},
			{"positive expired reject forces DROP", []string{"expired"}, false, PolicyReject},
			{"excluded expired deny", []string{"expired"}, true, PolicyDeny},
			{"mixed static+expired set deny", []string{"mixed-exp"}, false, PolicyDeny},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := jhTestConfig()
				cfg.Security.AddressBook.Addresses["expired"] = &Address{
					Name:            "expired",
					DNSName:         "jh-expired-19445.example.invalid",
					DNSLookupFailed: true,
				}
				cfg.Security.AddressBook.AddressSets = map[string]*AddressSet{
					"mixed-exp": {
						Name:      "mixed-exp",
						Addresses: []string{"bad-net", "expired"},
					},
				}
				cfg.Security.Policies = []*ZonePairPolicies{
					{FromZone: "untrust", ToZone: "junos-host", Policies: []*Policy{
						{
							Name: "block-exp",
							Match: PolicyMatch{
								SourceAddresses:       tc.srcAddrs,
								SourceAddressExcluded: tc.excluded,
								DestinationAddresses:  []string{"any"},
								Applications:          []string{"any"},
							},
							Action: tc.action,
						},
						jhDeny("block-static", []string{"bad-net"}, []string{"any"}),
					}},
				}
				proj := BuildJunosHostDenyProjection(cfg)
				if len(proj.Programs) != 1 || !proj.Programs[0].Representable {
					t.Fatalf("expired DNS withdrew program: %+v", proj.Programs)
				}
				prog := proj.Programs[0]
				if len(prog.RulesV4) < 1 || !prog.RulesV4[0].SrcAny || prog.RulesV4[0].SrcExcluded || prog.RulesV4[0].Verdict != JunosHostDrop {
					t.Fatalf("RulesV4[0] = %+v, want quarantined SrcAny DROP", prog.RulesV4)
				}
				if len(prog.RulesV6) < 1 || !prog.RulesV6[0].SrcAny || prog.RulesV6[0].SrcExcluded || prog.RulesV6[0].Verdict != JunosHostDrop {
					t.Fatalf("RulesV6[0] = %+v, want quarantined SrcAny DROP", prog.RulesV6)
				}
				if proj.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-exp")] {
					t.Fatal("quarantined expired DNS deny must keep #4168 warning (not marked rendered)")
				}
				if !proj.RenderedPolicyKeys[JunosHostZonePairPolicyKey("untrust", "block-static")] {
					t.Fatal("sibling static deny must remain rendered")
				}
			})
		}
	})

	t.Run("excluded permit with mixed static+expired DNS skips permit fail-closed", func(t *testing.T) {
		cfg := jhTestConfig()
		cfg.Security.AddressBook.Addresses["expired"] = &Address{
			Name:            "expired",
			DNSName:         "jh-expired-permit-19445.example.invalid",
			DNSLookupFailed: true,
		}
		cfg.Security.AddressBook.AddressSets = map[string]*AddressSet{
			"mixed-exp": {
				Name:      "mixed-exp",
				Addresses: []string{"bad-net", "expired"},
			},
		}
		cfg.Security.Policies = []*ZonePairPolicies{
			{FromZone: "untrust", ToZone: "junos-host", Policies: []*Policy{
				{
					Name: "permit-not-mixed-exp",
					Match: PolicyMatch{
						SourceAddresses:       []string{"mixed-exp"},
						SourceAddressExcluded: true,
						DestinationAddresses:  []string{"any"},
						Applications:          []string{"any"},
					},
					Action: PolicyPermit,
				},
			}},
		}
		proj := BuildJunosHostDenyProjection(cfg)
		if len(proj.Programs) != 1 || !proj.Programs[0].Representable {
			t.Fatalf("program = %+v", proj.Programs)
		}
		for _, r := range append(proj.Programs[0].RulesV4, proj.Programs[0].RulesV6...) {
			if r.Verdict == JunosHostReturn {
				t.Fatalf("excluded permit with unavailable DNS member must not carve: %+v", r)
			}
		}
	})
}

func TestDNSStaleDisplayAndCommitWarnings19445(t *testing.T) {
	ab := &AddressBook{
		Addresses: map[string]*Address{
			"live":        {Name: "live", DNSName: "live.example", DNSAddresses: []string{"198.51.100.1/32"}},
			"stale":       {Name: "stale", DNSName: "stale.example", DNSAddresses: []string{"198.51.100.2/32"}, DNSLookupFailed: true},
			"failed":      {Name: "failed", DNSName: "failed.example", DNSLookupFailed: true},
			"nxdomain":    {Name: "nxdomain", DNSName: "gone.example"},
			"familyempty": {Name: "familyempty", DNSName: "v4only.example", DNSFamily: "ipv6-only"},
			"cold":        {Name: "cold", DNSName: "cold.example", DNSUnresolved: true},
		},
	}

	if got := AddressDisplayValue(ab.Addresses["live"]); strings.Contains(got, "stale") || strings.Contains(got, "unresolved") {
		t.Errorf("live display unexpected marker: %q", got)
	}
	if got := AddressDisplayValue(ab.Addresses["stale"]); !strings.Contains(got, "198.51.100.2/32") || !strings.Contains(got, "[stale: lookup failed]") {
		t.Errorf("stale display = %q, want prefix + [stale: lookup failed]", got)
	}
	if got := AddressDisplayValue(ab.Addresses["failed"]); !strings.Contains(got, "lookup failed") || !strings.Contains(got, "matches nothing") {
		t.Errorf("failed-empty display = %q", got)
	}
	if got := AddressDisplayValue(ab.Addresses["nxdomain"]); !strings.Contains(got, "not found / no records") || !strings.Contains(got, "matches nothing") {
		t.Errorf("nxdomain display = %q", got)
	}
	if got := AddressDisplayValue(ab.Addresses["familyempty"]); !strings.Contains(got, "no matching ipv6-only records") || !strings.Contains(got, "matches nothing") {
		t.Errorf("familyempty display = %q", got)
	}
	if got := AddressDisplayValue(ab.Addresses["cold"]); !strings.Contains(got, "(unresolved — matches nothing)") {
		t.Errorf("cold display = %q", got)
	}

	var sb strings.Builder
	RenderAddressBook(&sb, ab)
	if !strings.Contains(sb.String(), "[stale: lookup failed]") {
		t.Errorf("RenderAddressBook missing stale marker:\n%s", sb.String())
	}

	cfg := &Config{}
	cfg.Security.AddressBook = ab
	warns := ValidateConfig(cfg)
	if !warningsContain19445(warns, `"stale"`, "retaining stale last-good addresses", "198.51.100.2/32") {
		t.Errorf("ValidateConfig missing stale warning: %v", warns)
	}
	if !warningsContain19445(warns, `"failed"`, "lookup failed", "no last-good address") {
		t.Errorf("ValidateConfig missing failed-empty warning: %v", warns)
	}
	if !warningsContain19445(warns, `"nxdomain"`, "resolved authoritatively to no addresses") {
		t.Errorf("ValidateConfig missing nxdomain warning: %v", warns)
	}
	if !warningsContain19445(warns, `"familyempty"`, "resolved successfully", `"ipv6-only"`) {
		t.Errorf("ValidateConfig missing family-empty warning: %v", warns)
	}
	if warningsContain19445(warns, `"live"`) {
		t.Errorf("live dns-name drew unexpected warning: %v", warns)
	}
}

func warningsContain19445(warnings []string, subs ...string) bool {
	for _, w := range warnings {
		all := true
		for _, s := range subs {
			if !strings.Contains(w, s) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}
