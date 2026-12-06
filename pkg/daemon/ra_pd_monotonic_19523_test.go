package daemon

// #19523: buildRAConfigs must propagate monotonic expiry readings from
// DelegatedPrefix.Obtained onto config.RAPrefix (for live, large finite RFC
// 8415, infinite-valid+finite-preferred, and deprecated PDs), raDesiredHash
// must stay stable across ticks while reacting to monotonic-only renewal
// changes (e.g., renewal after a backward wall step), sortRAPrefixes must
// order deterministically on monotonic fields, and deprecated-prefix
// deduplication must compare monotonic deadlines when set.

import (
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
)

func TestBuildRAConfigs_19523_CarriesMonotonicExpiry(t *testing.T) {
	obtained := time.Now().Add(-10 * time.Second)
	d, _ := seedPD15057(t, obtained, 3600*time.Second, 7200*time.Second)

	p := onlyPrefix15057(t, d.buildRAConfigs(&config.Config{}))
	if !p.ValidExpiresAtMonoSet || !p.PreferredExpiresAtMonoSet {
		t.Fatalf("monotonic expiry flags = valid:%v pref:%v, want true/true",
			p.ValidExpiresAtMonoSet, p.PreferredExpiresAtMonoSet)
	}
	wantValidMono, ok := config.MonotonicDeadlineNanos(obtained, 7200*time.Second)
	if !ok || p.ValidExpiresAtMono != wantValidMono {
		t.Fatalf("ValidExpiresAtMono = %d, want %d (ok=%v)", p.ValidExpiresAtMono, wantValidMono, ok)
	}
	wantPrefMono, ok := config.MonotonicDeadlineNanos(obtained, 3600*time.Second)
	if !ok || p.PreferredExpiresAtMono != wantPrefMono {
		t.Fatalf("PreferredExpiresAtMono = %d, want %d (ok=%v)", p.PreferredExpiresAtMono, wantPrefMono, ok)
	}

	// Stability: calling buildRAConfigs repeatedly produces bit-identical
	// monotonic deadlines (zero measurement jitter, preserving #15057).
	p2 := onlyPrefix15057(t, d.buildRAConfigs(&config.Config{}))
	if p2.ValidExpiresAtMono != p.ValidExpiresAtMono || p2.PreferredExpiresAtMono != p.PreferredExpiresAtMono {
		t.Fatalf("monotonic expiry jittered across calls: %d/%d -> %d/%d",
			p.ValidExpiresAtMono, p.PreferredExpiresAtMono,
			p2.ValidExpiresAtMono, p2.PreferredExpiresAtMono)
	}
}

// TestBuildRAConfigs_19523_LargeFiniteLifetimeSurvivesMaxWall proves that a
// finite RFC 8415 lifetime near 0xFFFFFFFE seconds (~136.2y, exceeding Go's
// year-2157 maxWall ceiling on Obtained.Add) still carries ValidExpiresAtMono.
func TestBuildRAConfigs_19523_LargeFiniteLifetimeSurvivesMaxWall(t *testing.T) {
	obtained := time.Now()
	const maxFinite = time.Duration(0xFFFFFFFE) * time.Second
	d, _ := seedPD15057(t, obtained, 3600*time.Second, maxFinite)

	p := onlyPrefix15057(t, d.buildRAConfigs(&config.Config{}))
	if !p.ValidExpiresAtMonoSet {
		t.Fatal("0xFFFFFFFE s finite PD lost ValidExpiresAtMonoSet across Go maxWall ceiling")
	}
	wantMono, ok := config.MonotonicDeadlineNanos(obtained, maxFinite)
	if !ok || p.ValidExpiresAtMono != wantMono {
		t.Fatalf("ValidExpiresAtMono = %d, want %d (ok=%v)", p.ValidExpiresAtMono, wantMono, ok)
	}
}

// TestBuildRAConfigs_19523_InfiniteValidWithFinitePreferred proves that an
// infinite valid lifetime (0xFFFFFFFF) paired with a finite preferred lifetime
// leaves valid expiry unset while still stamping PreferredExpiresAtMono.
func TestBuildRAConfigs_19523_InfiniteValidWithFinitePreferred(t *testing.T) {
	obtained := time.Now()
	const infValid = time.Duration(math.MaxUint32) * time.Second
	d, _ := seedPD15057(t, obtained, 3600*time.Second, infValid)

	p := onlyPrefix15057(t, d.buildRAConfigs(&config.Config{}))
	if p.ValidExpiresAt != 0 || p.ValidExpiresAtMonoSet {
		t.Fatalf("infinite valid should leave valid expiry unset, got wall=%d monoSet=%v",
			p.ValidExpiresAt, p.ValidExpiresAtMonoSet)
	}
	if !p.PreferredExpiresAtMonoSet {
		t.Fatal("finite preferred under infinite valid missing PreferredExpiresAtMonoSet")
	}
	wantPrefMono, ok := config.MonotonicDeadlineNanos(obtained, 3600*time.Second)
	if !ok || p.PreferredExpiresAtMono != wantPrefMono {
		t.Fatalf("PreferredExpiresAtMono = %d, want %d", p.PreferredExpiresAtMono, wantPrefMono)
	}
}

func TestBuildRAConfigs_19523_DeprecatedPDCarriesMonotonicExpiryAndDedup(t *testing.T) {
	t0 := time.Now()
	origDaemon := timeNowForRA
	timeNowForRA = func() time.Time { return t0 }
	restoreDHCP := dhcp.SetClockForTesting(func() time.Time { return t0 })
	t.Cleanup(func() {
		timeNowForRA = origDaemon
		restoreDHCP()
	})

	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("wan0", &dhcp.DHCPv6Options{
		IATypes: []string{"ia-na", "ia-pd"}, RAIface: "trust0", PDSubLen: 64,
	})
	lease := &dhcp.Lease{
		Interface: "wan0", Family: dhcp.AFInet6,
		Address: netip.MustParsePrefix("2001:db8::5/128"), LeaseTime: 24 * time.Hour, Obtained: t0,
	}
	pd1 := dhcp.DelegatedPrefix{
		Interface: "wan0", Prefix: netip.MustParsePrefix("2606:4700:1000::/56"),
		PreferredLifetime: 14400 * time.Second, ValidLifetime: 86400 * time.Second, Obtained: t0,
	}
	if err := mgr.CommitLeaseWithPDsForTesting("wan0", lease, nil, []dhcp.DelegatedPrefix{pd1}, nil); err != nil {
		t.Fatalf("initial commit: %v", err)
	}
	if err := mgr.CommitLeaseWithPDsForTesting("wan0", lease, lease, nil, []dhcp.DelegatedPrefix{pd1}); err != nil {
		t.Fatalf("withdraw commit: %v", err)
	}

	d := &Daemon{dhcp: mgr}
	p := onlyPrefix15057(t, d.buildRAConfigs(&config.Config{}))
	if !p.ValidExpiresAtMonoSet {
		t.Fatal("deprecated PD missing ValidExpiresAtMonoSet")
	}
	if p.PreferredExpiresAtMonoSet || p.PreferredExpiresAt != 0 || !p.PreferredLifeSet || p.PreferredLife != 0 {
		t.Fatalf("deprecated PD preferred fields = set:%v life:%d exp:%d monoSet:%v, want true/0/0/false",
			p.PreferredLifeSet, p.PreferredLife, p.PreferredExpiresAt, p.PreferredExpiresAtMonoSet)
	}
	wantMono, ok := config.MonotonicDeadlineNanos(t0, 7200*time.Second)
	if !ok || p.ValidExpiresAtMono != wantMono {
		t.Fatalf("deprecated PD ValidExpiresAtMono = %d, want %d", p.ValidExpiresAtMono, wantMono)
	}

	// Dedup helper must compare monotonic deadlines even if wall UnixNano was
	// inverted by a wall-clock step between two WAN departures.
	earlierMono := &config.RAPrefix{
		ValidExpiresAt: 9_000_000, ValidExpiresAtMono: 1000, ValidExpiresAtMonoSet: true,
	}
	laterMono := &config.RAPrefix{
		ValidExpiresAt: 1_000_000, ValidExpiresAtMono: 2000, ValidExpiresAtMonoSet: true,
	}
	if !prefixValidExpiresEarlier(earlierMono, laterMono) {
		t.Fatal("prefixValidExpiresEarlier must prefer earlier monotonic deadline even when wall UnixNano is larger")
	}
	if prefixValidExpiresEarlier(laterMono, earlierMono) {
		t.Fatal("prefixValidExpiresEarlier returned true for later monotonic deadline")
	}
}

func TestBuildRAConfigs_19523_ZeroObtainedAndWallOnlyLeaveMonoUnset(t *testing.T) {
	t.Run("wall-only Obtained leaves mono unset", func(t *testing.T) {
		wallOnly := time.Now().Round(0)
		d, _ := seedPD15057(t, wallOnly, 3600*time.Second, 7200*time.Second)
		p := onlyPrefix15057(t, d.buildRAConfigs(&config.Config{}))
		if p.ValidExpiresAtMonoSet || p.PreferredExpiresAtMonoSet {
			t.Fatalf("wall-only Obtained should leave mono unset, got valid:%v pref:%v",
				p.ValidExpiresAtMonoSet, p.PreferredExpiresAtMonoSet)
		}
		if p.ValidExpiresAt != wallOnly.Add(7200*time.Second).UnixNano() {
			t.Fatalf("wall-only ValidExpiresAt = %d, want %d", p.ValidExpiresAt, wallOnly.Add(7200*time.Second).UnixNano())
		}
	})

	t.Run("zero Obtained leaves mono unset", func(t *testing.T) {
		mgr := dhcp.NewManagerForTesting(nil)
		mgr.SeedDelegatedPrefixesForRATesting("ge-0/0/3", "trust0", []dhcp.DelegatedPrefix{{
			Interface:         "ge-0/0/3",
			Prefix:            netip.MustParsePrefix("2001:db8:1000::/48"),
			PreferredLifetime: 3600 * time.Second,
			ValidLifetime:     7200 * time.Second,
		}})
		d := &Daemon{dhcp: mgr}
		p := onlyPrefix15057(t, d.buildRAConfigs(&config.Config{}))
		if p.ValidExpiresAtMonoSet || p.PreferredExpiresAtMonoSet || p.ValidExpiresAt != 0 || p.PreferredExpiresAt != 0 {
			t.Fatalf("zero Obtained should leave all expiries unset, got wall=%d/%d monoSet=%v/%v",
				p.ValidExpiresAt, p.PreferredExpiresAt, p.ValidExpiresAtMonoSet, p.PreferredExpiresAtMonoSet)
		}
	})
}

// TestRADesiredHash_19523_ReactsToMonotonicOnlyRenewal proves that when a PD
// renewal advances ValidExpiresAtMono/PreferredExpiresAtMono even though a
// backward wall-clock step made wall ValidExpiresAt/PreferredExpiresAt collide
// with the previous expiry, raDesiredHash STILL changes so reconcile triggers
// ra.Apply.
func TestRADesiredHash_19523_ReactsToMonotonicOnlyRenewal(t *testing.T) {
	mk := func(validMono, prefMono int64, validSet, prefSet bool) []*config.RAInterfaceConfig {
		return []*config.RAInterfaceConfig{{
			Interface: "trust0",
			Prefixes: []*config.RAPrefix{{
				Prefix: "2606:4700:1000::/64", OnLink: true, Autonomous: true,
				Delegated: true, ValidLifetime: 7200, PreferredLife: 3600, PreferredLifeSet: true,
				ValidExpiresAt: 1_700_007_200_000_000_000, PreferredExpiresAt: 1_700_003_600_000_000_000,
				ValidExpiresAtMono: validMono, PreferredExpiresAtMono: prefMono,
				ValidExpiresAtMonoSet: validSet, PreferredExpiresAtMonoSet: prefSet,
			}},
		}}
	}

	h1 := raDesiredHash(mk(1000, 500, true, true))
	h1Again := raDesiredHash(mk(1000, 500, true, true))
	if h1 != h1Again {
		t.Fatalf("raDesiredHash not deterministic: %q vs %q", h1, h1Again)
	}
	hRenewValid := raDesiredHash(mk(4600, 500, true, true))
	if h1 == hRenewValid {
		t.Fatal("raDesiredHash did not change when ValidExpiresAtMono advanced with identical wall UnixNano")
	}
	hRenewPref := raDesiredHash(mk(1000, 4100, true, true))
	if h1 == hRenewPref {
		t.Fatal("raDesiredHash did not change when PreferredExpiresAtMono advanced with identical wall UnixNano")
	}
	hUnset := raDesiredHash(mk(0, 0, false, false))
	hUnsetStale := raDesiredHash(mk(9999, 8888, false, false))
	if hUnset != hUnsetStale {
		t.Fatal("raDesiredHash must ignore stale monotonic int64 values when *MonoSet is false")
	}
	hZeroSet := raDesiredHash(mk(0, 0, true, false))
	if hUnset == hZeroSet {
		t.Fatal("raDesiredHash conflated unset monotonic expiry with valid mono=0")
	}
}

func TestSortAndCloneRAPrefix_19523_PreservesMonotonicFields(t *testing.T) {
	a := &config.RAPrefix{
		Prefix: "2606:4700:1000::/64", ValidExpiresAt: 100, PreferredExpiresAt: 50,
		ValidExpiresAtMono: 2000, PreferredExpiresAtMono: 1000,
		ValidExpiresAtMonoSet: true, PreferredExpiresAtMonoSet: true,
	}
	b := &config.RAPrefix{
		Prefix: "2606:4700:1000::/64", ValidExpiresAt: 100, PreferredExpiresAt: 50,
		ValidExpiresAtMono: 1000, PreferredExpiresAtMono: 500,
		ValidExpiresAtMonoSet: true, PreferredExpiresAtMonoSet: true,
	}
	pfxs := []*config.RAPrefix{a, b}
	sortRAPrefixes(pfxs)
	if pfxs[0].ValidExpiresAtMono != 1000 || pfxs[1].ValidExpiresAtMono != 2000 {
		t.Fatalf("sortRAPrefixes did not order by ValidExpiresAtMono: got %d, %d",
			pfxs[0].ValidExpiresAtMono, pfxs[1].ValidExpiresAtMono)
	}

	// Synthetic prefixes with *MonoSet=false must ignore stale *Mono values
	// (preserving input order under sort.SliceStable).
	u1 := &config.RAPrefix{Prefix: "2606:4700:1000::/64", ValidExpiresAt: 100, ValidExpiresAtMono: 9999, ValidExpiresAtMonoSet: false}
	u2 := &config.RAPrefix{Prefix: "2606:4700:1000::/64", ValidExpiresAt: 100, ValidExpiresAtMono: 1, ValidExpiresAtMonoSet: false}
	unsetSlice := []*config.RAPrefix{u1, u2}
	sortRAPrefixes(unsetSlice)
	if unsetSlice[0] != u1 || unsetSlice[1] != u2 {
		t.Fatal("sortRAPrefixes compared ValidExpiresAtMono while ValidExpiresAtMonoSet was false")
	}

	cloned := cloneRAInterfaceConfig(&config.RAInterfaceConfig{
		Interface: "trust0",
		Prefixes:  []*config.RAPrefix{a},
	})
	if len(cloned.Prefixes) != 1 || *cloned.Prefixes[0] != *a {
		t.Fatalf("cloneRAInterfaceConfig dropped monotonic fields: got %+v, want %+v", cloned.Prefixes[0], a)
	}
}
