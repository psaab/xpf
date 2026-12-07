package nat

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19446: an IPv4-host deterministic source-NAT pool referenced by a `security
// nat nat64` rule-set silently falls back to round-robin PAT in the dataplane
// (deterministicNAT64V6Fields rejects IPv4 hosts; Rust build_deterministic_v6
// returns None). Under #5794 forensic readback parity, LookupForward and
// LookupReverse must refuse such a pool with ErrCodeNotDeterministic (and omit
// it from pool-less searches) instead of fabricating IPv4 subscriber
// attributions for live round-robin NAT64 flows.

func v4NAT64OnlyView19446(prefix string) AppliedView {
	view := v4View(7)
	view.Config.Security.NAT.NAT64 = []*config.NAT64RuleSet{{
		Name:       "v6-to-v4",
		Prefix:     prefix,
		SourcePool: "cgn-pool",
	}}
	return view
}

func v4SNATOnlyView19446() AppliedView {
	view := v4View(7)
	view.Config.Security.NAT.Source = []*config.NATRuleSet{{
		Name: "rs-v4",
		Rules: []*config.NATRule{{
			Name: "r1",
			Then: config.NATThen{PoolName: "cgn-pool"},
		}},
	}}
	return view
}

// FAIL-ON-REVERT: on master, poolParams ignored NAT64 references in case ModeV4
// so both LookupForward and LookupReverse returned authoritative IPv4
// subscriber attributions for a NAT64-only round-robin pool.
func TestDeterministicIPv4PoolNAT64OnlyRefusesLookup19446(t *testing.T) {
	t.Run("nat64-only installable prefix", func(t *testing.T) {
		view := v4NAT64OnlyView19446("64:ff9b::/96")

		if fwd, err := LookupForward(view, "cgn-pool", "100.64.0.5"); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: forward on NAT64-only IPv4 det pool must be not-deterministic, got fwd=%+v err=%v", fwd, err)
		}
		if rev, err := LookupReverse(view, "cgn-pool", "203.0.113.1", 3584); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: reverse on NAT64-only IPv4 det pool must be not-deterministic, got rev=%+v err=%v", rev, err)
		}
		// Pool-less lookups must skip the disqualified pool rather than
		// fabricating a match.
		if fwd, err := LookupForward(view, "", "100.64.0.5"); err == nil || err.Code != ErrCodeOutOfRange {
			t.Fatalf("#19446: pool-less forward must not match NAT64-only IPv4 det pool, got fwd=%+v err=%v", fwd, err)
		}
		if rev, err := LookupReverse(view, "", "203.0.113.1", 3584); err == nil || err.Code != ErrCodeNotFound {
			t.Fatalf("#19446: pool-less reverse must not match NAT64-only IPv4 det pool, got rev=%+v err=%v", rev, err)
		}
	})

	t.Run("nat64-only malformed prefix", func(t *testing.T) {
		view := v4NAT64OnlyView19446("")
		if fwd, err := LookupForward(view, "cgn-pool", "100.64.0.5"); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: forward on NAT64-only (empty prefix) IPv4 det pool must be not-deterministic, got fwd=%+v err=%v", fwd, err)
		}
		if rev, err := LookupReverse(view, "cgn-pool", "203.0.113.1", 3584); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: reverse on NAT64-only (empty prefix) IPv4 det pool must be not-deterministic, got rev=%+v err=%v", rev, err)
		}
		// Unscoped lookups must also omit the disqualified pool.
		if fwd, err := LookupForward(view, "", "100.64.0.5"); err == nil || err.Code != ErrCodeOutOfRange {
			t.Fatalf("#19446: unscoped forward on malformed NAT64-only IPv4 pool must be out-of-range, got fwd=%+v err=%v", fwd, err)
		}
		if rev, err := LookupReverse(view, "", "203.0.113.1", 3584); err == nil || err.Code != ErrCodeNotFound {
			t.Fatalf("#19446: unscoped reverse on malformed NAT64-only IPv4 pool must be not-found, got rev=%+v err=%v", rev, err)
		}
	})

	t.Run("dual-referenced SNAT + installable NAT64 IPv4 host", func(t *testing.T) {
		view := v4SNATOnlyView19446()
		view.Config.Security.NAT.NAT64 = []*config.NAT64RuleSet{{
			Name:       "v6-to-v4",
			Prefix:     "64:ff9b::/96",
			SourcePool: "cgn-pool",
		}}
		if fwd, err := LookupForward(view, "cgn-pool", "100.64.0.5"); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: dual-ref IPv4 det pool forward must fail closed, got fwd=%+v err=%v", fwd, err)
		}
		if rev, err := LookupReverse(view, "cgn-pool", "203.0.113.1", 3584); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: dual-ref IPv4 det pool reverse must fail closed, got rev=%+v err=%v", rev, err)
		}
	})

	t.Run("dual-referenced SNAT + earlier malformed + later installable NAT64 IPv4 host", func(t *testing.T) {
		view := v4SNATOnlyView19446()
		view.Config.Security.NAT.NAT64 = []*config.NAT64RuleSet{
			{Name: "rs-bad", Prefix: "64:ff9b::/64", SourcePool: "cgn-pool"},
			{Name: "rs-ok", Prefix: "64:ff9b::/96", SourcePool: "cgn-pool"},
		}
		if fwd, err := LookupForward(view, "cgn-pool", "100.64.0.5"); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: later installable NAT64 rule must still disqualify ModeV4 forward, got fwd=%+v err=%v", fwd, err)
		}
		if rev, err := LookupReverse(view, "cgn-pool", "203.0.113.1", 3584); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: later installable NAT64 rule must still disqualify ModeV4 reverse, got rev=%+v err=%v", rev, err)
		}
	})

	t.Run("dual-referenced SNAT + installable NAT64 IPv6 host", func(t *testing.T) {
		view := v6View(3)
		view.Config.Security.NAT.Source = []*config.NATRuleSet{{
			Name: "rs-v4",
			Rules: []*config.NATRule{{
				Name: "r1",
				Then: config.NATThen{PoolName: "napt64-pool"},
			}},
		}}
		if fwd, err := LookupForward(view, "napt64-pool", "2001:db8:0:5::"); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: dual-ref IPv6 det pool forward must fail closed, got fwd=%+v err=%v", fwd, err)
		}
		if rev, err := LookupReverse(view, "napt64-pool", "198.51.100.1", 3584); err == nil || err.Code != ErrCodeNotDeterministic {
			t.Fatalf("#19446: dual-ref IPv6 det pool reverse must fail closed, got rev=%+v err=%v", rev, err)
		}
		// Unscoped lookups must also omit the disqualified dual-ref IPv6 pool.
		if fwd, err := LookupForward(view, "", "2001:db8:0:5::"); err == nil || err.Code != ErrCodeOutOfRange {
			t.Fatalf("#19446: unscoped forward on dual-ref IPv6 pool must be out-of-range, got fwd=%+v err=%v", fwd, err)
		}
		if rev, err := LookupReverse(view, "", "198.51.100.1", 3584); err == nil || err.Code != ErrCodeNotFound {
			t.Fatalf("#19446: unscoped reverse on dual-ref IPv6 pool must be not-found, got rev=%+v err=%v", rev, err)
		}
	})
}

// FAIL-ON-REVERT: inactive SNAT rules (Off, Interface, LenientMatchDropped, or
// SourceNATRuleExcludedReason != "") must NOT count as active SNAT references
// in either ModeV4 (cannot rescue a malformed-NAT64-only IPv4 pool) or ModeV6
// (cannot falsely disqualify a valid NAT64-enforced IPv6 pool).
func TestDeterministicLookupIgnoresInactiveSNATRules19446(t *testing.T) {
	inactiveRules := []struct {
		name string
		mk   func(pool string) *config.NATRule
	}{
		{"then-off", func(pool string) *config.NATRule {
			return &config.NATRule{Name: "r1", Then: config.NATThen{Off: true, PoolName: pool}}
		}},
		{"then-interface", func(pool string) *config.NATRule {
			return &config.NATRule{Name: "r1", Then: config.NATThen{Interface: true, PoolName: pool}}
		}},
		{"lenient-match-dropped", func(pool string) *config.NATRule {
			return &config.NATRule{Name: "r1", LenientMatchDropped: true, Then: config.NATThen{PoolName: pool}}
		}},
		{"excluded-unknown-match", func(pool string) *config.NATRule {
			return &config.NATRule{Name: "r1", UnknownMatchLeaves: []string{"bogus"}, Then: config.NATThen{PoolName: pool}}
		}},
	}
	for _, tc := range inactiveRules {
		t.Run("v4-malformed-nat64-not-rescued-by-"+tc.name, func(t *testing.T) {
			view := v4NAT64OnlyView19446("64:ff9b::/64")
			view.Config.Security.NAT.Source = []*config.NATRuleSet{{
				Name:  "rs-v4",
				Rules: []*config.NATRule{tc.mk("cgn-pool")},
			}}
			if fwd, err := LookupForward(view, "cgn-pool", "100.64.0.5"); err == nil || err.Code != ErrCodeNotDeterministic {
				t.Fatalf("#19446: inactive %s SNAT rule must not rescue NAT64-only IPv4 pool forward, got fwd=%+v err=%v", tc.name, fwd, err)
			}
			if rev, err := LookupReverse(view, "cgn-pool", "203.0.113.1", 3584); err == nil || err.Code != ErrCodeNotDeterministic {
				t.Fatalf("#19446: inactive %s SNAT rule must not rescue NAT64-only IPv4 pool reverse, got rev=%+v err=%v", tc.name, rev, err)
			}
		})

		t.Run("v6-nat64-not-disqualified-by-"+tc.name, func(t *testing.T) {
			view := v6View(3)
			view.Config.Security.NAT.Source = []*config.NATRuleSet{{
				Name:  "rs-v4",
				Rules: []*config.NATRule{tc.mk("napt64-pool")},
			}}
			if fwd, err := LookupForward(view, "napt64-pool", "2001:db8:0:5::"); err != nil || fwd.Mode != ModeV6 {
				t.Fatalf("#19446: inactive %s SNAT rule must not disqualify valid NAT64 IPv6 pool forward, got fwd=%+v err=%v", tc.name, fwd, err)
			}
			if rev, err := LookupReverse(view, "napt64-pool", "198.51.100.1", 3584); err != nil || rev.Mode != ModeV6 {
				t.Fatalf("#19446: inactive %s SNAT rule must not disqualify valid NAT64 IPv6 pool reverse, got rev=%+v err=%v", tc.name, rev, err)
			}
		})
	}
}

// CONTROLS: SNAT-referenced IPv4-host deterministic pools (including alongside
// an uninstallable/skipped malformed NAT64 rule-set) and NAT64-referenced
// IPv6-host deterministic pools remain fully enforced and exact. Pool-less
// forward and reverse searches skip a disqualified NAT64-only IPv4 pool rather
// than reporting false ambiguity with a sibling SNAT-enforced pool.
func TestDeterministicIPv4SNATAndV6NAT64Controls19446(t *testing.T) {
	v4 := v4SNATOnlyView19446()
	fwd, err := LookupForward(v4, "cgn-pool", "100.64.0.5")
	if err != nil || fwd.ExternalIP != "203.0.113.1" || fwd.PortLow != 3584 || fwd.PortHigh != 4095 {
		t.Fatalf("#19446 control: SNAT IPv4 forward mismatch: fwd=%+v err=%v", fwd, err)
	}
	rev, err := LookupReverse(v4, "cgn-pool", "203.0.113.1", 3584)
	if err != nil || rev.InternalHost != "100.64.0.5" {
		t.Fatalf("#19446 control: SNAT IPv4 reverse mismatch: rev=%+v err=%v", rev, err)
	}

	// Active SNAT + skipped malformed NAT64 rule-set on lenient load keeps
	// ModeV4 active in the dataplane and in pkg/nat.
	v4WithBadNAT64 := v4SNATOnlyView19446()
	v4WithBadNAT64.Config.Security.NAT.NAT64 = []*config.NAT64RuleSet{{
		Name:       "rs-bad",
		Prefix:     "64:ff9b::/64",
		SourcePool: "cgn-pool",
	}}
	if fwdBad, err := LookupForward(v4WithBadNAT64, "cgn-pool", "100.64.0.5"); err != nil || fwdBad.ExternalIP != "203.0.113.1" {
		t.Fatalf("#19446 control: ModeV4 with active SNAT + skipped malformed NAT64 must stay enforced, got fwd=%+v err=%v", fwdBad, err)
	}

	v6 := v6View(3)
	fwd6, err := LookupForward(v6, "napt64-pool", "2001:db8:0:5::")
	if err != nil || fwd6.Mode != ModeV6 || fwd6.ExternalIP != "198.51.100.1" {
		t.Fatalf("#19446 control: NAT64 IPv6 forward mismatch: fwd=%+v err=%v", fwd6, err)
	}
	rev6, err := LookupReverse(v6, "napt64-pool", "198.51.100.1", 3584)
	if err != nil || rev6.Mode != ModeV6 || rev6.InternalHost != "2001:db8:0:5::" {
		t.Fatalf("#19446 control: NAT64 IPv6 reverse mismatch: rev=%+v err=%v", rev6, err)
	}

	// Sibling pool-less disambiguation (both forward and reverse): adding a
	// NAT64-only IPv4 pool with the same range must NOT pollute pool-less
	// lookups for the real SNAT pool.
	v4.Config.Security.NAT.SourcePools["nat64-bad"] = &config.NATPool{
		Name:      "nat64-bad",
		Addresses: []string{"203.0.113.1"},
		PortLow:   1024,
		PortHigh:  65535,
		Deterministic: &config.DeterministicNATConfig{
			BlockSize:   512,
			HostAddress: "100.64.0.0/22",
		},
	}
	v4.Config.Security.NAT.NAT64 = []*config.NAT64RuleSet{{
		Name:       "rs64",
		Prefix:     "64:ff9b::/96",
		SourcePool: "nat64-bad",
	}}
	fwdUnscoped, err := LookupForward(v4, "", "100.64.0.5")
	if err != nil || fwdUnscoped.Pool != "cgn-pool" || fwdUnscoped.ExternalIP != "203.0.113.1" {
		t.Fatalf("#19446 control: pool-less forward must resolve cleanly to cgn-pool, got fwd=%+v err=%v", fwdUnscoped, err)
	}
	revUnscoped, err := LookupReverse(v4, "", "203.0.113.1", 3584)
	if err != nil || revUnscoped.Pool != "cgn-pool" || revUnscoped.InternalHost != "100.64.0.5" {
		t.Fatalf("#19446 control: pool-less reverse must resolve cleanly to cgn-pool, got rev=%+v err=%v", revUnscoped, err)
	}
}
