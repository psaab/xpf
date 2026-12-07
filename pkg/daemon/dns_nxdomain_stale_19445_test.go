package daemon

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func dnsPolicyCfg19445(fqdn string) string {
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
            address partner { dns-name %s; }
            address good 10.0.0.5/32;
        }
    }
    policies {
        from-zone trust to-zone untrust {
            policy allow-partner {
                match {
                    source-address any;
                    destination-address partner;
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

// TestRefreshDNSOnceNXDOMAINAndStaleExpiryRepublish19445 pins the #19445
// daemon refresh lifecycle and edge-triggered operator warnings:
//   - transient SERVFAIL publishes DNSLookupFailed=true with retained prefixes,
//     logs a human-readable warning ("global/partner", not raw length-prefixed
//     identity key), and neither churns nor repeats the warning while unchanged;
//   - advancing past config.DNSMaxStaleAge expires retained prefixes, logs the
//     expiry warning once, and triggers a re-apply publishing fail-closed empty;
//   - authoritative *net.DNSError{IsNotFound: true} (NXDOMAIN/NODATA) clears
//     prior prefixes immediately, logs the authoritative-clear warning once, and
//     triggers a re-apply with zero PolicyContentRejectionReasons.
func TestRefreshDNSOnceNXDOMAINAndStaleExpiryRepublish19445(t *testing.T) {
	const fqdn = "partner-daemon-19445.example.invalid"
	t.Cleanup(config.SeedDNSAnswerCacheForTest(fqdn, "", nil))

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&syncBuffer19445{mu: &logMu, buf: &logBuf}, nil)))
	t.Cleanup(func() { slog.SetDefault(origLogger) })
	takeLogs := func() string {
		logMu.Lock()
		defer logMu.Unlock()
		out := logBuf.String()
		logBuf.Reset()
		return out
	}

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	restoreClock := config.SetDNSClockForTest(func() time.Time {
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

	var mu sync.RWMutex
	mode := "live1"
	setMode := func(m string) {
		mu.Lock()
		mode = m
		mu.Unlock()
	}
	restoreLookup := config.SetLookupAddressDNSNameForTest(func(name string) ([]string, error) {
		mu.RLock()
		m := mode
		mu.RUnlock()
		if name != fqdn {
			return nil, nil
		}
		switch m {
		case "live1":
			return []string{"203.0.113.10"}, nil
		case "live2":
			return []string{"203.0.113.20"}, nil
		case "servfail":
			return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
		case "nxdomain":
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		default:
			return nil, nil
		}
	})
	t.Cleanup(restoreLookup)

	s := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := s.SyncApply(dnsPolicyCfg19445(fqdn), nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	if cfg := s.ActiveConfig(); cfg != nil {
		probe := cfg.CloneForDNSRefresh()
		config.RefreshDNSAddressBooks(probe)
		config.PopulateDNSFromCache(cfg)
	}
	base := s.ActiveConfig()
	if got := base.Security.AddressBook.Addresses["partner"].UsableValues(); !reflect.DeepEqual(got, []string{"203.0.113.10/32"}) {
		t.Fatalf("initial partner UsableValues = %v, want [203.0.113.10/32]", got)
	}
	_ = takeLogs()

	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    s,
		opts:     Options{NoDataplane: true},
	}
	var applied []*config.Config
	d.applyBodyForTest = func(cfg *config.Config) {
		if reasons := dpuserspace.PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
			t.Errorf("refreshed snapshot rejected during apply: %v", reasons)
		}
		applied = append(applied, cfg)
	}

	// 1. Transient SERVFAIL within DNSMaxStaleAge retains prefix, emits one
	// human-readable stale-retained warning, and stays silent + idle on the
	// unchanged subsequent tick.
	setMode("servfail")
	advance(5 * time.Minute)
	d.refreshDNSOnce()
	if len(applied) != 1 {
		t.Fatalf("SERVFAIL transition applies = %d, want 1", len(applied))
	}
	entry := s.ActiveConfig().Security.AddressBook.Addresses["partner"]
	if !entry.DNSLookupFailed || !reflect.DeepEqual(entry.UsableValues(), []string{"203.0.113.10/32"}) {
		t.Fatalf("stale SERVFAIL published entry = %+v, want retained + failed", entry)
	}
	logs := takeLogs()
	if !strings.Contains(logs, "retaining stale last-good addresses") || !strings.Contains(logs, "global/partner") {
		t.Fatalf("missing human-readable stale-retained warning, got: %s", logs)
	}
	if strings.Contains(logs, "7:global/partner") {
		t.Fatalf("log leaked raw length-prefixed identity key: %s", logs)
	}

	advance(5 * time.Minute)
	d.refreshDNSOnce()
	if len(applied) != 1 {
		t.Fatalf("unchanged stale tick churned: applies = %d, want 1", len(applied))
	}
	if repeatLogs := takeLogs(); strings.Contains(repeatLogs, "retaining stale last-good addresses") {
		t.Fatalf("unchanged stale tick spammed warning: %s", repeatLogs)
	}

	// 2. Advancing past DNSMaxStaleAge expires retained prefixes, logs once,
	// triggers a re-apply publishing fail-closed empty state, and stays silent
	// + idle on the next unchanged expired tick.
	advance(config.DNSMaxStaleAge)
	d.refreshDNSOnce()
	if len(applied) != 2 {
		t.Fatalf("stale-expiry tick applies = %d, want 2", len(applied))
	}
	entry = s.ActiveConfig().Security.AddressBook.Addresses["partner"]
	if !entry.DNSLookupFailed || len(entry.UsableValues()) != 0 {
		t.Fatalf("expired SERVFAIL published entry = %+v, want empty + failed", entry)
	}
	logs = takeLogs()
	if !strings.Contains(logs, "stale last-good addresses expired") || !strings.Contains(logs, "global/partner") {
		t.Fatalf("missing stale-expired warning, got: %s", logs)
	}
	advance(5 * time.Minute)
	d.refreshDNSOnce()
	if len(applied) != 2 {
		t.Fatalf("unchanged expired tick churned: applies = %d, want 2", len(applied))
	}
	if repeatLogs := takeLogs(); strings.Contains(repeatLogs, "stale last-good addresses expired") {
		t.Fatalf("unchanged expired tick spammed warning: %s", repeatLogs)
	}

	// 3. Recovery to live2, then authoritative NXDOMAIN immediately clears
	// prefixes, logs authoritative clear warning once, triggers re-apply, and
	// stays silent + idle on the next unchanged NXDOMAIN tick.
	setMode("live2")
	d.refreshDNSOnce()
	if len(applied) != 3 {
		t.Fatalf("recovery applies = %d, want 3", len(applied))
	}
	entry = s.ActiveConfig().Security.AddressBook.Addresses["partner"]
	if entry.DNSLookupFailed || !reflect.DeepEqual(entry.UsableValues(), []string{"203.0.113.20/32"}) {
		t.Fatalf("recovery published entry = %+v, want [203.0.113.20/32]", entry)
	}
	_ = takeLogs()

	setMode("nxdomain")
	d.refreshDNSOnce()
	if len(applied) != 4 {
		t.Fatalf("NXDOMAIN transition applies = %d, want 4", len(applied))
	}
	entry = s.ActiveConfig().Security.AddressBook.Addresses["partner"]
	if entry.DNSLookupFailed || entry.DNSUnresolved || len(entry.UsableValues()) != 0 || !entry.HasSuccessfulEmptyDNS() {
		t.Fatalf("NXDOMAIN published entry = %+v, want authoritative empty", entry)
	}
	logs = takeLogs()
	if !strings.Contains(logs, "resolved authoritatively empty (NXDOMAIN/NODATA)") || !strings.Contains(logs, "global/partner") {
		t.Fatalf("missing authoritative-empty clear warning, got: %s", logs)
	}
	d.refreshDNSOnce()
	if len(applied) != 4 {
		t.Fatalf("unchanged NXDOMAIN tick churned: applies = %d, want 4", len(applied))
	}
	if repeatLogs := takeLogs(); strings.Contains(repeatLogs, "resolved authoritatively empty") {
		t.Fatalf("unchanged NXDOMAIN tick spammed warning: %s", repeatLogs)
	}
}

type syncBuffer19445 struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (b *syncBuffer19445) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
