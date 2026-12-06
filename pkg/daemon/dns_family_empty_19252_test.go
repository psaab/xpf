package daemon

import (
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func dnsFamilyEmptyPolicyCfg19252(fqdn string) string {
	return fmt.Sprintf(`
security {
    zones {
        security-zone trust {
            interfaces { reth1; }
        }
        security-zone untrust {
            interfaces { reth0.80; }
        }
    }
    address-book {
        global {
            address svc-v6 { dns-name %s { ipv6-only; } }
            address good 10.0.0.5/32;
        }
    }
    policies {
        from-zone trust to-zone untrust {
            policy allow-svc {
                match {
                    source-address any;
                    destination-address svc-v6;
                    application any;
                }
                then { permit; }
            }
            policy allow-good {
                match {
                    source-address any;
                    destination-address good;
                    application any;
                }
                then { permit; }
            }
        }
    }
}
`, fqdn)
}

// TestRefreshDNSOnceFamilyEmptyTransitionPublishes19252 pins the #19252
// end-to-end daemon refresh lifecycle: when an ipv6-only dns-name transitions
// from AAAA+A to A-only, refreshDNSOnce builds an accepted policy snapshot
// (empty PolicyContentRejectionReasons), publishes the refreshed generation so
// the withdrawn IPv6 address stops matching, and stays idle on unchanged ticks.
func TestRefreshDNSOnceFamilyEmptyTransitionPublishes19252(t *testing.T) {
	const fqdn = "svc-refresh-19252.example"
	var mu sync.RWMutex
	answers := []string{"192.0.2.10", "2001:db8:cafe::10"}
	restore := config.SetLookupAddressDNSNameForTest(func(name string) ([]string, error) {
		mu.RLock()
		defer mu.RUnlock()
		if name == fqdn {
			return append([]string(nil), answers...), nil
		}
		return nil, nil
	})
	t.Cleanup(restore)

	s := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := s.SyncApply(dnsFamilyEmptyPolicyCfg19252(fqdn), nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	if cfg := s.ActiveConfig(); cfg != nil {
		probe := cfg.CloneForDNSRefresh()
		config.RefreshDNSAddressBooks(probe)
		config.PopulateDNSFromCache(cfg)
	}
	base := s.ActiveConfig()
	if base == nil {
		t.Fatal("no active config after SyncApply")
	}
	if got := base.Security.AddressBook.Addresses["svc-v6"].UsableValues(); !reflect.DeepEqual(got, []string{"2001:db8:cafe::10/128"}) {
		t.Fatalf("initial svc-v6 UsableValues = %v, want [2001:db8:cafe::10/128]", got)
	}
	if reasons := dpuserspace.PolicyContentRejectionReasons(base, nil); len(reasons) != 0 {
		t.Fatalf("initial PolicyContentRejectionReasons = %v, want empty", reasons)
	}

	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    s,
		opts:     Options{NoDataplane: true},
	}
	var applied []*config.Config
	d.applyBodyForTest = func(cfg *config.Config) {
		if reasons := dpuserspace.PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
			t.Errorf("refreshed policy snapshot rejected during apply: %v", reasons)
		}
		applied = append(applied, cfg)
	}

	// Transition from AAAA+A to A-only (successful lookup, zero IPv6 records).
	mu.Lock()
	answers = []string{"192.0.2.10"}
	mu.Unlock()

	d.refreshDNSOnce()

	if len(applied) != 1 {
		t.Fatalf("refreshDNSOnce applies = %d, want 1", len(applied))
	}
	active := s.ActiveConfig()
	if active == base {
		t.Fatal("store kept stale active generation after family-empty DNS transition")
	}
	svc := active.Security.AddressBook.Addresses["svc-v6"]
	if svc == nil || !svc.HasSuccessfulFamilyEmptyDNS() || len(svc.UsableValues()) != 0 {
		t.Fatalf("published active svc-v6 = %+v, want successful family-empty with no usable prefixes", svc)
	}
	if reasons := dpuserspace.PolicyContentRejectionReasons(active, nil); len(reasons) != 0 {
		t.Fatalf("published active PolicyContentRejectionReasons = %v, want empty", reasons)
	}

	// Next tick with unchanged A-only answer must not churn.
	d.refreshDNSOnce()
	if len(applied) != 1 {
		t.Fatalf("unchanged A-only tick republished: applies = %d, want 1", len(applied))
	}
}

// TestColdBootFamilyEmptyDNSPublishesClearedUnresolved19252 pins the Seat-2
// BLOCKER fix: on a cold-cache boot where SyncApply compiles svc-v6 with
// DNSUnresolved=true and resolveDNSBeforeApply resolves an A-only answer
// (DNSUnresolved=false, DNSLookupFailed=false, Prefixes=nil), the real
// recordAppliedDNSBaseline path MUST see DNSUnresolved change via
// dnsAnswersEqual and publish the resolved clone into store.ActiveConfig().
// Without DNSUnresolved in DNSAnswerState, store.ActiveConfig() stayed stuck
// at DNSUnresolved=true and a subsequent HA failover / scheduler republish
// would re-emit #17722 quarantine (DENY ALL).
func TestColdBootFamilyEmptyDNSPublishesClearedUnresolved19252(t *testing.T) {
	const fqdn = "svc-cold-boot-19252.example"
	restore := config.SetLookupAddressDNSNameForTest(func(name string) ([]string, error) {
		if name == fqdn {
			return []string{"192.0.2.20"}, nil // A-only for ipv6-only
		}
		return nil, nil
	})
	t.Cleanup(restore)

	s := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := s.SyncApply(dnsFamilyEmptyPolicyCfg19252(fqdn), nil); err != nil {
		t.Fatalf("SyncApply cold config: %v", err)
	}
	coldBase := s.ActiveConfig()
	if coldBase == nil {
		t.Fatal("no active config after cold SyncApply")
	}
	coldEntry := coldBase.Security.AddressBook.Addresses["svc-v6"]
	if coldEntry == nil || !coldEntry.DNSUnresolved || coldEntry.DNSLookupFailed || len(coldEntry.DNSAddresses) != 0 {
		t.Fatalf("precondition: cold compile must produce DNSUnresolved=true, got %+v", coldEntry)
	}

	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    s,
		opts:     Options{NoDataplane: true},
	}
	resolved := d.resolveDNSBeforeApply(coldBase)
	if resolved == coldBase {
		t.Fatal("resolveDNSBeforeApply reused published cold pointer")
	}
	resolvedEntry := resolved.Security.AddressBook.Addresses["svc-v6"]
	if resolvedEntry == nil || resolvedEntry.DNSUnresolved || resolvedEntry.DNSLookupFailed || !resolvedEntry.HasSuccessfulFamilyEmptyDNS() {
		t.Fatalf("resolved entry = %+v, want successful family-empty (DNSUnresolved=false)", resolvedEntry)
	}
	if reasons := dpuserspace.PolicyContentRejectionReasons(resolved, nil); len(reasons) != 0 {
		t.Fatalf("cold-boot family-empty snapshot rejected: %v", reasons)
	}

	// Drive the real ordinary-apply deferred recordAppliedDNSBaseline hook.
	applied := ordinaryDNSApply17744(t, d, resolved)
	if applied != resolved {
		t.Fatalf("ordinary apply used %p, want resolved clone %p", applied, resolved)
	}
	active := s.ActiveConfig()
	if active != resolved {
		t.Fatalf("store.ActiveConfig() stayed on cold DNSUnresolved=true base (%p) instead of publishing resolved clone (%p)", active, resolved)
	}
	if activeEntry := active.Security.AddressBook.Addresses["svc-v6"]; activeEntry == nil || activeEntry.DNSUnresolved || !activeEntry.HasSuccessfulFamilyEmptyDNS() {
		t.Fatalf("published active svc-v6 = %+v, want DNSUnresolved=false family-empty", activeEntry)
	}

	// Subsequent unchanged refresh tick must stay idle (no churn).
	var refreshCalls int
	d.applyBodyForTest = func(*config.Config) { refreshCalls++ }
	d.refreshDNSOnce()
	if refreshCalls != 0 {
		t.Fatalf("unchanged refresh tick republished %d times, want 0", refreshCalls)
	}
	if s.ActiveConfig() != active {
		t.Fatal("unchanged refresh tick churned active config")
	}
}

// TestRefreshDNSOnceUnresolvedToFamilyEmptyPublishes19252 verifies that
// refreshDNSOnce also detects a direct DNSUnresolved=true -> false (empty
// prefixes) transition, publishes once into store.ActiveConfig(), and stays
// idle on the following unchanged tick.
func TestRefreshDNSOnceUnresolvedToFamilyEmptyPublishes19252(t *testing.T) {
	const fqdn = "svc-unres-refresh-19252.example"
	restore := config.SetLookupAddressDNSNameForTest(func(name string) ([]string, error) {
		if name == fqdn {
			return []string{"192.0.2.30"}, nil // A-only for ipv6-only
		}
		return nil, nil
	})
	t.Cleanup(restore)

	s := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := s.SyncApply(dnsFamilyEmptyPolicyCfg19252(fqdn), nil); err != nil {
		t.Fatalf("SyncApply cold config: %v", err)
	}
	coldBase := s.ActiveConfig()
	if coldBase == nil || !coldBase.Security.AddressBook.Addresses["svc-v6"].DNSUnresolved {
		t.Fatalf("precondition: expected cold DNSUnresolved=true, got %+v", coldBase)
	}

	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    s,
		opts:     Options{NoDataplane: true},
	}
	var applied []*config.Config
	d.applyBodyForTest = func(cfg *config.Config) {
		if reasons := dpuserspace.PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
			t.Errorf("refreshed snapshot rejected: %v", reasons)
		}
		applied = append(applied, cfg)
	}

	d.refreshDNSOnce()
	if len(applied) != 1 {
		t.Fatalf("refreshDNSOnce on DNSUnresolved->family-empty applies = %d, want 1", len(applied))
	}
	active := s.ActiveConfig()
	if active == coldBase {
		t.Fatal("refreshDNSOnce did not publish cleared DNSUnresolved state")
	}
	if entry := active.Security.AddressBook.Addresses["svc-v6"]; entry == nil || entry.DNSUnresolved || !entry.HasSuccessfulFamilyEmptyDNS() {
		t.Fatalf("published entry = %+v, want DNSUnresolved=false family-empty", entry)
	}

	// Next tick with unchanged A-only answer stays idle.
	d.refreshDNSOnce()
	if len(applied) != 1 {
		t.Fatalf("unchanged tick after unresolved->family-empty republished: applies = %d, want 1", len(applied))
	}
}
