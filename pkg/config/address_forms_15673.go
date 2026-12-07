package config

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
)

// #15673 — native address-book value forms.
//
// Junos `address <name>` takes exactly one value form:
//   - a prefix (IP/CIDR) — stored in Address.Value (pre-existing);
//   - `range-address <low> { to { <high>; } }` (hierarchical) or
//     `range-address <low> to <high>` (flat) — expanded natively at compile
//     time via expandAddressRangeToCIDRCover (minimal CIDR cover, #16563)
//     into Address.ExpandedPrefixes;
//   - `wildcard-address <ip>/<wildcard-mask>` — Junos polarity (#16544):
//     the bits set in the wildcard mask are compared (care bits); a 0 bit
//     is ignored ("don't care"). The entry enforces the single prefix
//     formed by masking with the mask itself, with prefix length
//     popcount(mask), stored in ExpandedPrefixes. Non-contiguous masks
//     have no single CIDR equivalent and stay unimplemented.
//   - `dns-name <fqdn> [ipv4-only|ipv6-only]` — modelled in Address.DNSName /
//     DNSFamily; the current resolution lives in Address.DNSAddresses and is
//     refreshed by the daemon (RefreshDNSAddressBooks). A cold-cache compile
//     marks DNSUnresolved without claiming a lookup failure (#17782). A
//     transient lookup FAILURE keeps the last good answer (stale-while-error,
//     #16595, flagged by DNSLookupFailed) up to DNSMaxStaleAge (#19445), after
//     which retained prefixes expire fail-closed. An authoritative not-found
//     (NXDOMAIN / NODATA, *net.DNSError{IsNotFound: true}) or a successful
//     lookup with no usable address clears prior prefixes and is match-none
//     (fail-closed). Neither is an error.
//
// Unknown/future forms and any entry mixing a prefix with another form stay
// in UnimplementedForms (#9524) and are unusable.

// dnsResolveWorkers bounds concurrent dns-name lookups (#16601).
const dnsResolveWorkers = 8

// dnsResolveAggregateTimeout bounds one whole refresh batch (#16601).
// Package var so tests can shrink it to verify post-timeout consistency
// without waiting 10s (#19445).
var dnsResolveAggregateTimeout = 10 * time.Second

const dnsPerNameTimeout = 5 * time.Second

// DNSMaxStaleAge bounds how long last-good DNS prefixes may be retained across
// transient resolver failures (#19445). Once a failed entry's last confirmed
// answer reaches this age, retained prefixes expire fail-closed (DNSAddresses
// cleared, DNSLookupFailed kept true) so stale IPs cannot remain enforced
// indefinitely.
const DNSMaxStaleAge = time.Hour

// dnsNow is the clock used to enforce DNSMaxStaleAge; guarded by
// dnsAnswerCache's mutex so test overrides remain race-free (#19445).
var dnsNow = time.Now

// dnsAddressResolver is the net.Resolver used by lookupAddressDNSName;
// package-private seam so in-package tests can route real net.Resolver lookups
// to a local UDP stub DNS server without network access (#19445).
var dnsAddressResolver = net.DefaultResolver

// dnsAnswerCache is the daemon-owned answer cache compile reads
// (#16601). Compile performs NO network I/O: applyDNSName populates
// DNSAddresses only from this cache (miss => fail-closed empty marked
// DNSUnresolved). Resolution happens only in
// RefreshDNSAddressBooks, which callers must invoke OUTSIDE
// configstore s.mu and daemon applySem.
var dnsAnswerCache = struct {
	sync.RWMutex
	m map[string][]string
	// ok marks keys resolved successfully (even to empty); a success
	// that found no family-matching IPs or an authoritative not-found
	// (NXDOMAIN/NODATA) must NOT be re-looked-up by Peek. A failed/
	// timed-out lookup leaves ok false so Peek retries.
	ok map[string]bool
	// lastGood records when cached non-empty prefixes were last confirmed
	// (or first seeded from prior prefixes on a cold-cache failure),
	// enforcing DNSMaxStaleAge (#19445).
	lastGood map[string]time.Time
}{
	m:        make(map[string][]string),
	ok:       make(map[string]bool),
	lastGood: make(map[string]time.Time),
}

func dnsCurrentTime() time.Time {
	dnsAnswerCache.RLock()
	fn := dnsNow
	dnsAnswerCache.RUnlock()
	return fn()
}

// SetDNSClockForTest overrides the clock used for DNS max-stale expiry and
// returns a restore func. Exported for cross-package tests in pkg/daemon
// (#19445).
func SetDNSClockForTest(fn func() time.Time) func() {
	dnsAnswerCache.Lock()
	orig := dnsNow
	if fn == nil {
		dnsNow = time.Now
	} else {
		dnsNow = fn
	}
	dnsAnswerCache.Unlock()
	return func() {
		dnsAnswerCache.Lock()
		dnsNow = orig
		dnsAnswerCache.Unlock()
	}
}

func dnsCacheKey(fqdn, family string) string { return fqdn + "\x00" + family }

// dnsCacheGetState atomically reads a cached entry's prefixes, presence, and
// failure flag, expiring failed stale prefixes past DNSMaxStaleAge (#19445).
func dnsCacheGetState(fqdn, family string) (prefixes []string, present, failed bool) {
	now := dnsCurrentTime()
	dnsAnswerCache.RLock()
	defer dnsAnswerCache.RUnlock()
	k := dnsCacheKey(fqdn, family)
	v, ok := dnsAnswerCache.m[k]
	if !ok {
		return nil, false, false
	}
	failed = !dnsAnswerCache.ok[k]
	if failed && len(v) > 0 {
		if ts := dnsAnswerCache.lastGood[k]; !ts.IsZero() && now.Sub(ts) >= DNSMaxStaleAge {
			return nil, true, true
		}
	}
	return append([]string(nil), v...), true, failed
}

// dnsCachePutOK stores prefixes; success=false records the values
// (fail-closed for compile) without marking the key resolved, so a
// Peek in the daemon re-resolves instead of trusting a failure.
func dnsCachePutOK(fqdn, family string, prefixes []string, success bool) {
	now := dnsCurrentTime()
	dnsAnswerCache.Lock()
	defer dnsAnswerCache.Unlock()
	k := dnsCacheKey(fqdn, family)
	dnsAnswerCache.m[k] = append([]string(nil), prefixes...)
	if success {
		dnsAnswerCache.ok[k] = true
	} else {
		delete(dnsAnswerCache.ok, k)
	}
	if len(prefixes) > 0 {
		dnsAnswerCache.lastGood[k] = now
	} else {
		delete(dnsAnswerCache.lastGood, k)
	}
}

// dnsCacheRecordFailure records a transient lookup failure for (fqdn, family),
// retaining cached last-good prefixes while within DNSMaxStaleAge and expiring
// them fail-closed once DNSMaxStaleAge elapses (#16595, #19445). For a
// cache-cold entry carrying prior prefixes in fallback, it seeds the cache and
// starts the stale clock at now; once a cached entry is empty or expired,
// fallback is never resurrected.
func dnsCacheRecordFailure(fqdn, family string, fallback []string, now time.Time) []string {
	dnsAnswerCache.Lock()
	defer dnsAnswerCache.Unlock()
	k := dnsCacheKey(fqdn, family)
	cur, existed := dnsAnswerCache.m[k]
	delete(dnsAnswerCache.ok, k)
	if !existed {
		if len(fallback) > 0 {
			cp := append([]string(nil), fallback...)
			dnsAnswerCache.m[k] = cp
			dnsAnswerCache.lastGood[k] = now
			return append([]string(nil), cp...)
		}
		dnsAnswerCache.m[k] = nil
		delete(dnsAnswerCache.lastGood, k)
		return nil
	}
	if len(cur) == 0 {
		dnsAnswerCache.m[k] = nil
		delete(dnsAnswerCache.lastGood, k)
		return nil
	}
	ts := dnsAnswerCache.lastGood[k]
	if !ts.IsZero() && now.Sub(ts) >= DNSMaxStaleAge {
		dnsAnswerCache.m[k] = nil
		delete(dnsAnswerCache.lastGood, k)
		return nil
	}
	if ts.IsZero() {
		dnsAnswerCache.lastGood[k] = now
	}
	return append([]string(nil), cur...)
}

// SeedDNSAnswerCacheForTest pre-populates the answer cache so tests in
// other packages can drive compile/apply without network (#16601).
func SeedDNSAnswerCacheForTest(fqdn, family string, prefixes []string) func() {
	key := dnsCacheKey(fqdn, family)
	now := dnsCurrentTime()
	dnsAnswerCache.Lock()
	old, existed := dnsAnswerCache.m[key]
	oldOk := dnsAnswerCache.ok[key]
	oldLastGood, existedLastGood := dnsAnswerCache.lastGood[key]
	dnsAnswerCache.m[key] = append([]string(nil), prefixes...)
	dnsAnswerCache.ok[key] = true
	if len(prefixes) > 0 {
		dnsAnswerCache.lastGood[key] = now
	} else {
		delete(dnsAnswerCache.lastGood, key)
	}
	dnsAnswerCache.Unlock()
	return func() {
		dnsAnswerCache.Lock()
		if existed {
			dnsAnswerCache.m[key] = old
		} else {
			delete(dnsAnswerCache.m, key)
		}
		if oldOk {
			dnsAnswerCache.ok[key] = true
		} else {
			delete(dnsAnswerCache.ok, key)
		}
		if existedLastGood {
			dnsAnswerCache.lastGood[key] = oldLastGood
		} else {
			delete(dnsAnswerCache.lastGood, key)
		}
		dnsAnswerCache.Unlock()
	}
}

// PeekDNSNames lists distinct (fqdn,family) pairs in cfg not yet
// successfully resolved in the answer cache (#16601). Daemon callers
// use it to compile a text config WITHOUT network (e.g. a discarding
// SyncApply) and resolve only when there is something to resolve.
func PeekDNSNames(cfg *Config) [][2]string {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out [][2]string
	add := func(b *AddressBook) {
		if b == nil {
			return
		}
		for _, a := range b.Addresses {
			if a == nil || a.DNSName == "" {
				continue
			}
			k := dnsCacheKey(a.DNSName, a.DNSFamily)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			dnsAnswerCache.RLock()
			_, resolved := dnsAnswerCache.ok[k]
			dnsAnswerCache.RUnlock()
			if !resolved {
				out = append(out, [2]string{a.DNSName, a.DNSFamily})
			}
		}
	}
	add(cfg.Security.AddressBook)
	for _, nb := range cfg.Security.NamedAddressBooks {
		if nb != nil {
			add(&nb.AddressBook)
		}
	}
	for _, z := range cfg.Security.Zones {
		if z != nil {
			add(z.AddressBook)
		}
	}
	return out
}

// lookupAddressDNSName is an optional test override for resolving fqdn to IP
// strings (#16601). When nil (production), resolveDNSEntriesParallel queries
// dnsAddressResolver per address family via LookupIP("ip4"/"ip6", fqdn) so a
// transient SERVFAIL on one family cannot be masked by NODATA or success on
// the other family (#19445). Only RefreshDNSAddressBooks (outside all locks)
// may invoke resolution; compile never reaches it.
var lookupAddressDNSName func(fqdn string) ([]string, error)

// isDNSAuthoritativeNotFound reports whether err is a definitive DNS not-found
// answer (NXDOMAIN or NODATA, which Go's net.Resolver surfaces as
// *net.DNSError{IsNotFound: true}, or *net.AddrError{"no suitable address
// found"} from single-family /etc/hosts lookup). Temporary/timeout errors are
// excluded so transient resolver failures keep stale-while-error retention
// (#19445).
func isDNSAuthoritativeNotFound(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound && !dnsErr.IsTemporary && !dnsErr.IsTimeout
	}
	var addrErr *net.AddrError
	return errors.As(err, &addrErr) && addrErr.Err == "no suitable address found"
}

// lookupDNSNetwork queries a single address family ("ip4" or "ip6") via
// net.Resolver.LookupIP (#19445). Returns (ips, true) on success or
// authoritative not-found/NODATA, and (nil, false) on any transient/resolver
// error so one family's SERVFAIL cannot be masked by the other family's NODATA
// or success.
func lookupDNSNetwork(r *net.Resolver, fqdn, network string) ([]string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsPerNameTimeout)
	defer cancel()
	if r == nil {
		r = net.DefaultResolver
	}
	addrs, err := r.LookupIP(ctx, network, fqdn)
	if err != nil {
		if isDNSAuthoritativeNotFound(err) {
			return nil, true
		}
		return nil, false
	}
	out := make([]string, 0, len(addrs))
	for _, ip := range addrs {
		if ip != nil {
			out = append(out, ip.String())
		}
	}
	return out, true
}

// SetLookupAddressDNSNameForTest substitutes the dns-name resolver and
// returns a restore func. It exists for tests in OTHER packages (the
// daemon's periodic-refresh regression, #15933) that drive the resolver
// through RefreshDNSAddressBooks without network access.
func SetLookupAddressDNSNameForTest(fn func(fqdn string) ([]string, error)) func() {
	orig := lookupAddressDNSName
	lookupAddressDNSName = fn
	return func() { lookupAddressDNSName = orig }
}

// dnsIPsToPrefixes converts resolved IPs to /32 or /128 CIDRs, applying the
// family filter, deduplicated and sorted for determinism.
func dnsIPsToPrefixes(ips []string, family string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, s := range ips {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		is4 := ip.To4() != nil
		if family == "ipv4-only" && !is4 {
			continue
		}
		if family == "ipv6-only" && is4 {
			continue
		}
		var p string
		if is4 {
			p = ip.To4().String() + "/32"
		} else {
			p = ip.String() + "/128"
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// isUntaintedDNSOnly reports whether a is a pure, untainted dns-name entry
// (no static prefix, no expanded range/wildcard prefixes, and no taint such
// as mixed/unimplemented forms, duplicate prefixes, trailing tokens, or
// oversized range). Shared by strict validation, DNSEntryLookupFailed /
// DNSEntryResolutionUnavailable, and userspace DNS quarantine so a tainted
// mixed address (e.g. prefix + dns-name, #9524) is never misclassified as a
// transient DNS-unavailable entry (#18842).
func (a *Address) isUntaintedDNSOnly() bool {
	return a != nil && a.DNSName != "" &&
		a.Value == "" && len(a.ExpandedPrefixes) == 0 &&
		a.RangeSpec == "" && a.WildcardSpec == "" &&
		len(a.UnimplementedForms) == 0 &&
		len(a.DuplicatePrefixes) == 0 &&
		len(a.TrailingTokens) == 0 && a.OversizedRange == ""
}

// HasSuccessfulEmptyDNS reports an untainted dns-name entry (unscoped or
// family-scoped) whose authoritative resolution succeeded with no usable
// prefixes — including NXDOMAIN, NODATA, and opposite-family filtering
// (#19252, #19445).
func (a *Address) HasSuccessfulEmptyDNS() bool {
	return a.isUntaintedDNSOnly() &&
		!a.DNSLookupFailed && !a.DNSUnresolved && len(a.DNSAddresses) == 0
}

// HasSuccessfulFamilyEmptyDNS reports an untainted, family-scoped DNS entry
// whose successful resolution currently has no usable prefixes (#17721, #19252).
func (a *Address) HasSuccessfulFamilyEmptyDNS() bool {
	return a.HasSuccessfulEmptyDNS() &&
		(a.DNSFamily == "ipv4-only" || a.DNSFamily == "ipv6-only")
}

// SideIsPureSuccessfulEmptyDNS reports whether addrs resolves in O(V+E) time
// solely to one or more untainted, authoritative successful-empty dns-name
// entries (HasSuccessfulEmptyDNS — NXDOMAIN, NODATA, or opposite-family
// filtering), with NO concrete prefixes (from UsableValues, wildcards,
// literals, or feed overlays), NO declared dynamic bindings, NO unavailable
// DNS entries (DNSLookupFailed / DNSUnresolved), and NO tainted, colliding,
// empty-set, unknown-member, or undefined members (#19252, #19445).
func (ab *AddressBook) SideIsPureSuccessfulEmptyDNS(
	addrs []string,
	feedOverlay map[string][]string,
	bindings map[string]*AddressBinding,
) bool {
	return ab.sideIsPureSuccessfulEmptyDNS(addrs, feedOverlay, bindings, false)
}

// SideIsPureSuccessfulFamilyEmptyDNS reports whether addrs resolves in O(V+E)
// time solely to one or more untainted, successful family-empty dns-name
// entries (HasSuccessfulFamilyEmptyDNS), with NO concrete prefixes (from
// UsableValues, wildcards, literals, or feed overlays), NO declared dynamic
// bindings, NO unavailable DNS entries (DNSLookupFailed / DNSUnresolved), and
// NO tainted, colliding, empty-set, unknown-member, or undefined members
// (#19252). A single persistent visited set is shared across all tokens so
// diamond address-set DAGs stay O(V+E) instead of exponential (#15003).
func (ab *AddressBook) SideIsPureSuccessfulFamilyEmptyDNS(
	addrs []string,
	feedOverlay map[string][]string,
	bindings map[string]*AddressBinding,
) bool {
	return ab.sideIsPureSuccessfulEmptyDNS(addrs, feedOverlay, bindings, true)
}

func (ab *AddressBook) sideIsPureSuccessfulEmptyDNS(
	addrs []string,
	feedOverlay map[string][]string,
	bindings map[string]*AddressBinding,
	familyOnly bool,
) bool {
	if ab == nil || len(addrs) == 0 {
		return false
	}
	visited := make(map[string]bool)
	hasEmpty := false
	invalid := false
	var walk func(name string)
	walk = func(name string) {
		if invalid {
			return
		}
		if name == "" || IsPolicyAddressWildcardKeyword(name) {
			invalid = true
			return
		}
		if visited[name] {
			return
		}
		visited[name] = true
		if _, collision := ab.CollidingNames[name]; collision {
			invalid = true
			return
		}
		feedName := name
		if _, authored, ok := ZoneLocalUnqualify(name); ok {
			feedName = authored
		}
		if _, feedBound := feedOverlay[feedName]; feedBound || bindings[feedName] != nil {
			invalid = true
			return
		}
		if addr, ok := ab.Addresses[name]; ok {
			matchesEmpty := addr != nil && len(addr.UsableValues()) == 0
			if familyOnly {
				matchesEmpty = matchesEmpty && addr.HasSuccessfulFamilyEmptyDNS()
			} else {
				matchesEmpty = matchesEmpty && addr.HasSuccessfulEmptyDNS()
			}
			if !matchesEmpty {
				invalid = true
				return
			}
			hasEmpty = true
			return
		}
		set, ok := ab.AddressSets[name]
		if !ok || set == nil || len(set.UnknownMembers) > 0 || (len(set.Addresses) == 0 && len(set.AddressSets) == 0) {
			invalid = true
			return
		}
		for _, member := range set.Addresses {
			walk(member)
			if invalid {
				return
			}
		}
		for _, nested := range set.AddressSets {
			walk(nested)
			if invalid {
				return
			}
		}
	}
	for _, tok := range addrs {
		walk(tok)
		if invalid {
			return false
		}
	}
	return hasEmpty && !invalid
}

// resolveDNSAddressEntry populates one entry FROM THE CACHE ONLY
// (#16601): no network I/O, safe under any lock. Cache hit (key present,
// even with a failed-flag) stamps the cached prefixes (expiring stale failed
// entries past DNSMaxStaleAge, #19445) and the cached DNSLookupFailed state
// (#16595 stale-while-error is preserved while within DNSMaxStaleAge) and
// clears DNSUnresolved. Cache miss leaves no usable prefixes and marks only
// DNSUnresolved (#17782): "not yet resolved" must not read as a successful
// resolution to zero addresses. RefreshDNSAddressBooks clears the unresolved
// marker after the live attempt, preserving resolver failure separately.
func resolveDNSAddressEntry(a *Address) {
	if a == nil || a.DNSName == "" {
		return
	}
	if prefixes, present, failed := dnsCacheGetState(a.DNSName, a.DNSFamily); present {
		a.DNSAddresses = prefixes
		a.DNSLookupFailed = failed
		a.DNSUnresolved = false
		return
	}
	a.DNSAddresses = nil
	a.DNSLookupFailed = false
	a.DNSUnresolved = true
}

type dnsEntryRef struct {
	addr   *Address
	fqdn   string
	family string
}

type dnsWireQuery struct {
	fqdn    string
	network string // "", "ip4", or "ip6"
}

func assembleDNSJobResult(fqdn, family string, useStub bool, wireIPs map[dnsWireQuery][]string, wireOK map[dnsWireQuery]bool) ([]string, bool) {
	if useStub {
		wq := dnsWireQuery{fqdn: fqdn}
		if !wireOK[wq] {
			return nil, false
		}
		return dnsIPsToPrefixes(wireIPs[wq], family), true
	}
	switch family {
	case "ipv4-only":
		wq := dnsWireQuery{fqdn: fqdn, network: "ip4"}
		if !wireOK[wq] {
			return nil, false
		}
		return dnsIPsToPrefixes(wireIPs[wq], "ipv4-only"), true
	case "ipv6-only":
		wq := dnsWireQuery{fqdn: fqdn, network: "ip6"}
		if !wireOK[wq] {
			return nil, false
		}
		return dnsIPsToPrefixes(wireIPs[wq], "ipv6-only"), true
	default:
		wq4 := dnsWireQuery{fqdn: fqdn, network: "ip4"}
		wq6 := dnsWireQuery{fqdn: fqdn, network: "ip6"}
		if !wireOK[wq4] || !wireOK[wq6] {
			return nil, false
		}
		combined := make([]string, 0, len(wireIPs[wq4])+len(wireIPs[wq6]))
		combined = append(combined, wireIPs[wq4]...)
		combined = append(combined, wireIPs[wq6]...)
		return dnsIPsToPrefixes(combined, ""), true
	}
}

// resolveDNSEntriesParallel resolves distinct (fqdn,family) pairs with
// a bounded worker pool and aggregate deadline, writes results into
// the cache, then populates entries from the cache (#16601/#16595/#19445).
// Production lookups query per family ("ip4"/"ip6") deduplicated by
// (fqdn,network) so sibling entries sharing an FQDN issue one wire query per
// family and a transient SERVFAIL on one family cannot be masked by NODATA or
// success on the other. Authoritative not-found clears prior prefixes and
// clears DNSLookupFailed (fail-closed match-none); transient lookup errors
// retain last-good prefixes in the cache up to DNSMaxStaleAge and mark the key
// failed (stale-while-error).
func resolveDNSEntriesParallel(entries []dnsEntryRef) {
	if len(entries) == 0 {
		return
	}
	stub := lookupAddressDNSName
	resolver := dnsAddressResolver
	aggTimeout := dnsResolveAggregateTimeout
	useStub := stub != nil

	// Capture first non-empty prior prefixes per distinct (fqdn,family) so a
	// first-ever failure on a cache-cold entry keeps its own seed prefixes
	// within DNSMaxStaleAge (#16595, #19445).
	type job struct{ fqdn, family string }
	seenJobs := make(map[string]struct{})
	jobFallback := make(map[string][]string)
	var jobs []job
	seenWire := make(map[dnsWireQuery]struct{})
	var wireJobs []dnsWireQuery
	addWire := func(fqdn, network string) {
		wq := dnsWireQuery{fqdn: fqdn, network: network}
		if _, dup := seenWire[wq]; dup {
			return
		}
		seenWire[wq] = struct{}{}
		wireJobs = append(wireJobs, wq)
	}
	for _, e := range entries {
		k := dnsCacheKey(e.fqdn, e.family)
		if len(jobFallback[k]) == 0 && len(e.addr.DNSAddresses) > 0 {
			jobFallback[k] = append([]string(nil), e.addr.DNSAddresses...)
		}
		if _, dup := seenJobs[k]; dup {
			continue
		}
		seenJobs[k] = struct{}{}
		jobs = append(jobs, job{e.fqdn, e.family})
		if useStub {
			addWire(e.fqdn, "")
			continue
		}
		switch e.family {
		case "ipv4-only":
			addWire(e.fqdn, "ip4")
		case "ipv6-only":
			addWire(e.fqdn, "ip6")
		default:
			addWire(e.fqdn, "ip4")
			addWire(e.fqdn, "ip6")
		}
	}
	wireIPs := make(map[dnsWireQuery][]string, len(wireJobs))
	wireOK := make(map[dnsWireQuery]bool, len(wireJobs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, dnsResolveWorkers)
	deadline := time.Now().Add(aggTimeout)
	for _, wq := range wireJobs {
		wg.Add(1)
		go func(wq dnsWireQuery) {
			defer wg.Done()
			if time.Now().After(deadline) {
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			default:
				sem <- struct{}{}
				defer func() { <-sem }()
			}
			if time.Now().After(deadline) {
				return
			}
			var ips []string
			var ok bool
			if useStub {
				res, err := stub(wq.fqdn)
				ok = err == nil || isDNSAuthoritativeNotFound(err)
				if err == nil {
					ips = res
				}
			} else {
				ips, ok = lookupDNSNetwork(resolver, wq.fqdn, wq.network)
			}
			mu.Lock()
			wireIPs[wq] = ips
			wireOK[wq] = ok
			mu.Unlock()
		}(wq)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(aggTimeout):
	}
	now := dnsCurrentTime()
	// Snapshot worker results once under mu so Loop 1 (cache write) and Loop 2
	// (entry population) observe identical outcomes even if a late worker
	// finishes after aggTimeout (#19445).
	mu.Lock()
	snapIPs := make(map[dnsWireQuery][]string, len(wireIPs))
	for wq, ips := range wireIPs {
		snapIPs[wq] = append([]string(nil), ips...)
	}
	snapOK := make(map[dnsWireQuery]bool, len(wireOK))
	for wq, ok := range wireOK {
		snapOK[wq] = ok
	}
	mu.Unlock()

	finalPrefixes := make(map[string][]string, len(jobs))
	finalOK := make(map[string]bool, len(jobs))
	for _, j := range jobs {
		k := dnsCacheKey(j.fqdn, j.family)
		prefixes, ok := assembleDNSJobResult(j.fqdn, j.family, useStub, snapIPs, snapOK)
		finalOK[k] = ok
		if ok {
			dnsCachePutOK(j.fqdn, j.family, prefixes, true)
			finalPrefixes[k] = append([]string(nil), prefixes...)
		} else {
			finalPrefixes[k] = dnsCacheRecordFailure(j.fqdn, j.family, jobFallback[k], now)
		}
	}
	for _, e := range entries {
		k := dnsCacheKey(e.fqdn, e.family)
		e.addr.DNSAddresses = append([]string(nil), finalPrefixes[k]...)
		e.addr.DNSLookupFailed = !finalOK[k]
		e.addr.DNSUnresolved = false
	}
}

// DNSEntryLookupFailed reports whether a (possibly nested) address-book
// name's closure contains a dns-name entry whose latest resolution FAILED
// (#16595). It excludes names not yet looked up because the compile cache
// was cold.
func (ab *AddressBook) DNSEntryLookupFailed(name string) bool {
	return ab.dnsEntryResolutionState(name, false)
}

// DNSEntryResolutionUnavailable reports whether a (possibly nested)
// address-book name's closure contains a dns-name entry whose answer is
// unavailable because lookup failed or has not run yet (#17782).
func (ab *AddressBook) DNSEntryResolutionUnavailable(name string) bool {
	return ab.dnsEntryResolutionState(name, true)
}

// DNSResolutionUnavailableOnly reports whether name's address-book closure
// fails to resolve SOLELY because at least one untainted dns-name member has
// unavailable resolution (lookup failed or cold-cache unresolved), with no
// tainted, colliding, undefined, empty-set, or unknown-member failure anywhere
// in the closure (#18842). A valid authoritative successful-empty DNS sibling
// (NXDOMAIN, NODATA, or ipv4-only/ipv6-only with zero matching records,
// #19252/#19445) is runtime match-none rather than a static failure, so it
// neither triggers this predicate on its own nor masks a genuinely unavailable
// DNS sibling inside the same address-set.
func (ab *AddressBook) DNSResolutionUnavailableOnly(name string) bool {
	if ab == nil {
		return false
	}
	err, dnsUnavailableOnly := policyMatchAddressBookResolutionWithOptions(ab, name, true)
	return err != nil && dnsUnavailableOnly
}

func (ab *AddressBook) dnsEntryResolutionState(name string, includeUnresolved bool) bool {
	if ab == nil {
		return false
	}
	seen := map[string]bool{}
	var walk func(ref string) bool
	walk = func(ref string) bool {
		if seen[ref] {
			return false
		}
		seen[ref] = true
		if _, collided := ab.CollidingNames[ref]; collided {
			return false
		}
		if a, ok := ab.Addresses[ref]; ok && a != nil {
			return a.isUntaintedDNSOnly() && (a.DNSLookupFailed || (includeUnresolved && a.DNSUnresolved))
		}
		if set, ok := ab.AddressSets[ref]; ok && set != nil {
			for _, m := range set.Addresses {
				if walk(m) {
					return true
				}
			}
			for _, m := range set.AddressSets {
				if walk(m) {
					return true
				}
			}
		}
		return false
	}
	return walk(name)
}

// RefreshDNSAddressBooks re-resolves every dns-name entry with a
// bounded worker pool and aggregate deadline (#16601). NETWORK I/O:
// call only outside configstore s.mu and daemon applySem. MUTATES cfg
// in place; cfg MUST NOT be a published active config (#15933).
func RefreshDNSAddressBooks(cfg *Config) {
	if cfg == nil {
		return
	}
	var entries []dnsEntryRef
	collect := func(b *AddressBook) {
		if b == nil {
			return
		}
		for _, a := range b.Addresses {
			if a != nil && a.DNSName != "" {
				entries = append(entries, dnsEntryRef{a, a.DNSName, a.DNSFamily})
			}
		}
	}
	collect(cfg.Security.AddressBook)
	for _, nb := range cfg.Security.NamedAddressBooks {
		if nb != nil {
			collect(&nb.AddressBook)
		}
	}
	for _, z := range cfg.Security.Zones {
		if z != nil {
			collect(z.AddressBook)
		}
	}
	resolveDNSEntriesParallel(entries)
}

// ResolveDNSForConfig names the lock contract for daemon callers
// (#16601): resolve before acquiring applySem.
func ResolveDNSForConfig(cfg *Config) { RefreshDNSAddressBooks(cfg) }

// HasDNSNames reports whether cfg carries any dns-name entry.
func HasDNSNames(cfg *Config) bool {
	if cfg == nil {
		return false
	}
	has := false
	scan := func(b *AddressBook) {
		if b == nil || has {
			return
		}
		for _, a := range b.Addresses {
			if a != nil && a.DNSName != "" {
				has = true
				return
			}
		}
	}
	scan(cfg.Security.AddressBook)
	for _, nb := range cfg.Security.NamedAddressBooks {
		if nb != nil {
			scan(&nb.AddressBook)
		}
	}
	for _, z := range cfg.Security.Zones {
		if z != nil {
			scan(z.AddressBook)
		}
	}
	return has
}

// PopulateDNSFromCache fills DNSAddresses/DNSLookupFailed/DNSUnresolved
// from the answer cache only (no network) (#16601/#17782).
func PopulateDNSFromCache(cfg *Config) {
	if cfg == nil {
		return
	}
	pop := func(b *AddressBook) {
		if b == nil {
			return
		}
		for _, a := range b.Addresses {
			resolveDNSAddressEntry(a)
		}
	}
	pop(cfg.Security.AddressBook)
	for _, nb := range cfg.Security.NamedAddressBooks {
		if nb != nil {
			pop(&nb.AddressBook)
		}
	}
	for _, z := range cfg.Security.Zones {
		if z != nil {
			pop(z.AddressBook)
		}
	}
}

// RefreshDNSForPreflight returns a private copy of cfg with every
// dns-name entry re-resolved against current DNS (#16612). It never
// mutates cfg: the copy is made via CloneForDNSRefresh, so callers may
// evaluate a frozen compiled config (e.g. a commit-confirmed rollback
// target compiled once at Store.Load) without disturbing the published
// object the store still holds.
func RefreshDNSForPreflight(cfg *Config) *Config {
	if cfg == nil {
		return nil
	}
	clone := cfg.CloneForDNSRefresh()
	if clone == nil {
		return nil
	}
	RefreshDNSAddressBooks(clone)
	return clone
}

// CloneForDNSRefresh returns a private deep copy of cfg for DNS resolution
// and apply. Every exported pointer, map, and slice in the config graph is
// cloned, not just the DNS-resolution state. In particular, a later
// apply-path mutation to a non-DNS object cannot write through to the
// published generation (#17734). Compiler-private metadata is copied with
// its containing value; it is immutable after compilation.
//
// The copy preserves pointer sharing inside the config graph. Its cost is
// O(config size), which is required for the returned config to be safe for
// independent apply-time mutation.
func (cfg *Config) CloneForDNSRefresh() *Config {
	if cfg == nil {
		return nil
	}
	cloned := cloneConfigValue(reflect.ValueOf(cfg), make(map[configCloneVisit]reflect.Value))
	return cloned.Interface().(*Config)
}

// DNSAnswerState is one dns-name entry's runtime DNS state: its current
// prefixes (in order), whether the latest resolution attempt failed
// (DNSLookupFailed), and whether the entry has not been resolved yet
// (DNSUnresolved). Every consumer that compares runtime DNS state MUST see
// both flags: a successful empty answer, a failed lookup retaining an empty
// (or stale) answer, and a cold-cache unresolved entry have different
// enforcement semantics (#16595, #17723, #17782, #19252).
type DNSAnswerState struct {
	Prefixes        []string
	DNSLookupFailed bool
	DNSUnresolved   bool
}

// DNSAnswersSnapshot returns identity->DNS state for every dns-name entry,
// using the same scoped identities as the daemon refresher (#16606): the
// global book, each named book, and each zone-local book (including the
// folded zone-local/<zone>/<name> copies in the global book, which carry
// the same scoped identity as their zone-local source). It is the shared
// enumeration every consumer that needs to see runtime DNS state must
// use — the refresher baseline and the userspace hybrid guard — so the
// two cannot drift on scope or ordering. Prefix slices are copied.
// Ordering within an entry is preserved (resolver order); callers that
// compare snapshots must treat order as significant, matching the
// refresher's change detection. Both DNSLookupFailed (#17723) and
// DNSUnresolved (#19252) are part of the compared state: dropping either
// would make a flag-only transition (successful empty <-> SERVFAIL, or
// cold-cache unresolved -> successful family-empty, with unchanged empty
// prefixes) compare equal and never publish.
func DNSAnswersSnapshot(cfg *Config) map[string]DNSAnswerState {
	out := map[string]DNSAnswerState{}
	if cfg == nil {
		return out
	}
	scan := func(scope string, b *AddressBook) {
		if b == nil {
			return
		}
		for name, a := range b.Addresses {
			if a != nil && a.DNSName != "" {
				out[dnsIdentityKey(scope, name)] = DNSAnswerState{
					Prefixes:        append([]string(nil), a.DNSAddresses...),
					DNSLookupFailed: a.DNSLookupFailed,
					DNSUnresolved:   a.DNSUnresolved,
				}
			}
		}
	}
	scan("global/", cfg.Security.AddressBook)
	for bookName, nb := range cfg.Security.NamedAddressBooks {
		if nb != nil {
			scan("address-book/"+bookName+"/", &nb.AddressBook)
		}
	}
	for zoneName, z := range cfg.Security.Zones {
		if z != nil {
			scan(ZoneLocalQualify(zoneName, ""), z.AddressBook)
		}
	}
	return out
}

// DNSAnswersDigest returns a content digest of cfg's runtime DNS state:
// every dns-name entry's scoped identity, its current prefixes (in order),
// and its failed/unresolved flags (#16687/#17782). Derived caches that build
// from a config's DNS answers (policymatch's query snapshot) key on this
// digest in addition to the config pointer, so an in-place answer change on
// the same published pointer cannot leave a stale verdict resident. A config
// with no dns-name entries digests to the empty-config digest.
func DNSAnswersDigest(cfg *Config) [sha256.Size]byte {
	h := sha256.New()
	var length [8]byte
	writeCount := func(count int) {
		binary.BigEndian.PutUint64(length[:], uint64(count))
		_, _ = h.Write(length[:])
	}
	write := func(value string) {
		writeCount(len(value))
		_, _ = h.Write([]byte(value))
	}
	if cfg == nil {
		var digest [sha256.Size]byte
		copy(digest[:], h.Sum(nil))
		return digest
	}
	type dnsEntry struct {
		key        string
		prefixes   []string
		failed     bool
		unresolved bool
	}
	var entries []dnsEntry
	scan := func(scope string, b *AddressBook) {
		if b == nil {
			return
		}
		for name, a := range b.Addresses {
			if a != nil && a.DNSName != "" {
				entries = append(entries, dnsEntry{
					key:        dnsIdentityKey(scope, name),
					prefixes:   append([]string(nil), a.DNSAddresses...),
					failed:     a.DNSLookupFailed,
					unresolved: a.DNSUnresolved,
				})
			}
		}
	}
	scan("global/", cfg.Security.AddressBook)
	for bookName, nb := range cfg.Security.NamedAddressBooks {
		if nb != nil {
			scan("address-book/"+bookName+"/", &nb.AddressBook)
		}
	}
	for zoneName, z := range cfg.Security.Zones {
		if z != nil {
			scan(ZoneLocalQualify(zoneName, ""), z.AddressBook)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].key < entries[j].key })
	writeCount(len(entries))
	for _, e := range entries {
		write(e.key)
		writeCount(len(e.prefixes))
		for _, p := range e.prefixes {
			write(p)
		}
		if e.failed {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
		if e.unresolved {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

// dnsIdentityKey builds a collision-free snapshot key for one dns-name
// entry. The scope is length-prefixed so no operator-authored name (which
// may legally contain '/', e.g. "address-book/eng-book/svc") can alias
// another scope — change detection must merge views on identity, not on
// name shadowing (#15933 C4, #15962 fold).
func dnsIdentityKey(scope, name string) string {
	return fmt.Sprintf("%d:%s%s", len(scope), scope, name)
}

// expandWildcardAddress converts `ip/wildcard-mask` (Junos polarity:
// set mask bits are compared, 0 bits are ignored; e.g.
// 10.1.2.3/255.255.255.0 enforces 10.1.2.0/24) to the single enforced
// prefix. Non-contiguous masks have no CIDR equivalent and are rejected
// so the caller records the form as unimplemented.
func expandWildcardAddress(spec string) (string, error) {
	ipStr, maskStr, ok := strings.Cut(spec, "/")
	if !ok {
		return "", fmt.Errorf("wildcard-address %q: missing wildcard mask", spec)
	}
	if strings.Contains(maskStr, "/") {
		return "", fmt.Errorf("wildcard-address %q: invalid address or mask", spec)
	}
	ip := net.ParseIP(ipStr)
	maskIP := net.ParseIP(maskStr)
	if ip == nil || maskIP == nil {
		return "", fmt.Errorf("wildcard-address %q: invalid address or mask", spec)
	}
	ip4, mask4 := ip.To4(), maskIP.To4()
	var ipB, maskB []byte
	switch {
	case ip4 != nil && mask4 != nil:
		ipB, maskB = ip4, mask4
	case ip4 != nil || mask4 != nil:
		return "", fmt.Errorf("wildcard-address %q: family mismatch", spec)
	default:
		ipB, maskB = ip.To16(), maskIP.To16()
		if ipB == nil || maskB == nil {
			return "", fmt.Errorf("wildcard-address %q: family mismatch", spec)
		}
	}
	network := make([]byte, len(ipB))
	for i := range maskB {
		network[i] = ipB[i] & maskB[i]
	}
	ones, maskBits := net.IPMask(maskB).Size()
	if maskBits == 0 {
		return "", fmt.Errorf("wildcard-address %q: non-contiguous wildcard mask has no CIDR equivalent", spec)
	}
	cidr := fmt.Sprintf("%s/%d", net.IP(network).String(), ones)
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		return "", fmt.Errorf("wildcard-address %q: %w", spec, err)
	}
	return cidr, nil
}

func popcountByte(b byte) int {
	n := 0
	for b != 0 {
		n += int(b & 1)
		b >>= 1
	}
	return n
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func isAllOnes(b []byte) bool {
	for _, v := range b {
		if v != 0xff {
			return false
		}
	}
	return true
}

// applyRangeAddress records a range-address expansion on addr: the
// minimal CIDR cover of [low, high] (#16563), at most 62 IPv4 / 254
// IPv6 prefixes for any range, so no host-count cap applies here —
// the NAT-pool per-host cap stays on expandAddressRange's NAT and
// proxy-arp callers only. Malformed ranges (bad endpoint, non-host
// mask, mixed family, reversed) are recorded in OversizedRange
// rather than failing compilation, so the tolerant path stays
// bootable (#8814 shape); strict commit rejects the record.
func applyRangeAddress(addr *Address, low, high string) {
	noteAddressFormConflict(addr, "range-address")
	if low == "" || high == "" {
		addr.UnimplementedForms = appendUniqueForm9524(addr.UnimplementedForms, "range-address")
		return
	}
	addr.RangeSpec = low + " to " + high
	expanded, err := expandAddressRangeToCIDRCover(low, high)
	if err != nil {
		addr.OversizedRange = fmt.Sprintf("%s to %s: %v", low, high, err)
		return
	}
	addr.ExpandedPrefixes = expanded
}

// applyWildcardAddress records a wildcard-address expansion on addr.
func applyWildcardAddress(addr *Address, spec string) {
	noteAddressFormConflict(addr, "wildcard-address")
	if spec != "" {
		addr.WildcardSpec = spec
	}
	prefix, err := expandWildcardAddress(spec)
	if err != nil {
		addr.UnimplementedForms = appendUniqueForm9524(addr.UnimplementedForms, "wildcard-address")
		return
	}
	addr.ExpandedPrefixes = []string{prefix}
}

// applyDNSName records a dns-name form on addr and resolves it once.
func applyDNSName(addr *Address, fqdn, family string) {
	noteAddressFormConflict(addr, "dns-name")
	if fqdn == "" {
		addr.UnimplementedForms = appendUniqueForm9524(addr.UnimplementedForms, "dns-name")
		return
	}
	addr.DNSName = fqdn
	addr.DNSFamily = family
	resolveDNSAddressEntry(addr)
}

// noteAddressFormConflict records that a value form was authored on an
// entry already carrying a value (prefix, expansion, or dns-name). Junos
// takes exactly one form, so the combination is unimplemented as authored
// and must fail closed (#9524/#15673).
func noteAddressFormConflict(addr *Address, form string) {
	if addr.Value != "" || len(addr.ExpandedPrefixes) > 0 || addr.DNSName != "" || addr.OversizedRange != "" {
		addr.UnimplementedForms = appendUniqueForm9524(addr.UnimplementedForms, form)
	}
}

// rangeKeys extracts (low, high) from a hierarchical range-address child's
// keys/children: `range-address <low> { to { <high>; } }` arrives as a node
// Keys=[range-address low] with child [to] -> child [high], or packed
// Keys=[range-address low to high].
func rangeKeys(sub *Node) (low, high string) {
	if len(sub.Keys) >= 2 {
		low = sub.Keys[1]
	}
	if len(sub.Keys) >= 4 && sub.Keys[2] == "to" {
		high = sub.Keys[3]
		return low, high
	}
	for _, c := range sub.Children {
		if c.Name() == "to" {
			if len(c.Keys) >= 2 {
				high = c.Keys[1]
			}
			for _, cc := range c.Children {
				if len(cc.Keys) >= 1 {
					high = cc.Keys[0]
				}
			}
		} else if len(c.Keys) >= 1 && high == "" {
			high = c.Keys[0]
		}
	}
	return low, high
}

// dnsKeys extracts (fqdn, family) from a dns-name node: flat
// Keys=[... dns-name fqdn [ipv4-only|ipv6-only]] tail, hierarchical child
// Keys=[dns-name fqdn] with optional [ipv4-only]/[ipv6-only] children or
// packed keys.
func dnsKeys(keys []string, children []*Node) (fqdn, family string) {
	if len(keys) >= 1 {
		fqdn = keys[0]
	}
	for _, k := range keys[1:] {
		if k == "ipv4-only" || k == "ipv6-only" {
			family = k
		}
	}
	for _, c := range children {
		n := c.Name()
		if n == "ipv4-only" || n == "ipv6-only" {
			family = n
		}
		if len(c.Keys) >= 1 && (c.Keys[0] == "ipv4-only" || c.Keys[0] == "ipv6-only") {
			family = c.Keys[0]
		}
	}
	return fqdn, family
}
