package daemon

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ddns"
	"github.com/psaab/xpf/pkg/factoryreset"
)

type failingDeleteUpdater19369 struct {
	deletes int
	err     error
}

func (f *failingDeleteUpdater19369) UpsertLease(context.Context, ddns.LeaseDNSRecord) error {
	return nil
}

func (f *failingDeleteUpdater19369) DeleteLease(context.Context, ddns.LeaseDNSRecord) error {
	f.deletes++
	return f.err
}

func writeSurfaceAOwnedFile19369(t *testing.T, path, fqdn, addr, policyID, fp string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"version": 1,
		"records": []map[string]any{
			{
				"family":              4,
				"identity":            "router",
				"fqdn":                fqdn,
				"addr_text":           addr,
				"forward_type":        "A",
				"ttl":                 300,
				"backend_fingerprint": fp,
				"scope": map[string]any{
					"Family":    4,
					"Interface": "ge-0/0/0",
					"Unit":      0,
					"PolicyID":  policyID,
					"FQDN":      fqdn,
				},
			},
		},
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newDaemonStoreWithConfig19369(t *testing.T, confText string) *configstore.Store {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "xpf.conf")
	store, err := configstore.New(cfgPath)
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if confText != "" {
		if _, err := store.SyncApply(confText, nil); err != nil {
			t.Fatalf("SyncApply: %v", err)
		}
	}
	return store
}

// #19369 acceptance test: default factoryReset MUST fail closed when Surface A
// ownership cannot be wire-withdrawn (removed provider / re-pointed provider /
// failing DeleteLease / generic backend / degraded store) while naming the
// explicit in-band override, and factoryreset.WithAbandonPublishedRecords(ctx)
// MUST unblock factory reset locally without wire calls or credential leaks.
func TestFactoryResetDDNSAbandonLocalOnlyExit_19369(t *testing.T) {
	cases := []struct {
		name       string
		setup      func(t *testing.T, d *Daemon, surfaceAPath string) (checkWireZero func(t *testing.T))
		wantLogSub string
		secretTok  string
	}{
		{
			name: "removed provider permanent orphan",
			setup: func(t *testing.T, d *Daemon, surfaceAPath string) func(t *testing.T) {
				// Active config has NO dynamic-dns provider named "old-cf".
				d.store = newDaemonStoreWithConfig19369(t, `system { host-name fw-orphan; }`)
				writeSurfaceAOwnedFile19369(t, surfaceAPath, "wan.orphan.test", "198.51.100.11", "old-cf", "fp-old-cf")
				d.surfaceA.mgr = ddns.NewSurfaceAManagerForTesting(surfaceAPath, nil, time.Now)
				return nil
			},
			wantLogSub: "wan.orphan.test",
		},
		{
			name: "re-pointed provider endpoint changed",
			setup: func(t *testing.T, d *Daemon, surfaceAPath string) func(t *testing.T) {
				var oldReqs, newReqs atomic.Int32
				oldSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					oldReqs.Add(1)
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("good 198.51.100.21\n"))
				}))
				t.Cleanup(oldSrv.Close)
				newSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					newReqs.Add(1)
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("good 198.51.100.21\n"))
				}))
				t.Cleanup(newSrv.Close)
				roots := x509.NewCertPool()
				roots.AddCert(oldSrv.Certificate())
				roots.AddCert(newSrv.Certificate())

				// Publish against oldSrv under PolicyID "dyn1".
				oldStore := newDaemonStoreWithConfig19369(t, fmt.Sprintf(`
system {
    host-name fw-repoint;
    services {
        dynamic-dns {
            provider dyn1 {
                backend dyndns2;
                server "%s/nic/update";
                username "ops";
                password "SUPER-SECRET-REPOINT-OLD-19369";
            }
        }
    }
}`, oldSrv.URL))
				oldProv := oldStore.ActiveConfig().System.Services.DynamicDNS.Providers["dyn1"]
				seedMgr := ddns.NewSurfaceAManagerForTesting(surfaceAPath, nil, time.Now)
				seedMgr.SetCheckIPRootCAsForTesting(roots)
				scopes := []ddns.SurfaceAScope{{
					Key:      ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "ge-0/0/0", PolicyID: "dyn1", FQDN: "wan.repoint.test"},
					Provider: oldProv,
					FQDN:     "wan.repoint.test",
					TTL:      300,
				}}
				obs := func(context.Context, ddns.SurfaceAScope) (ddns.AddressObservation, bool) {
					return ddns.AddressObservation{Addr: netip.MustParseAddr("198.51.100.21")}, true
				}
				if err := seedMgr.Reconcile(context.Background(), scopes, obs, nil, map[string]*config.DDNSProvider{"dyn1": oldProv}); err != nil {
					t.Fatalf("seed Surface A publish before repoint: %v", err)
				}

				// Re-point the SAME PolicyID "dyn1" to newSrv (different fingerprint).
				d.store = newDaemonStoreWithConfig19369(t, fmt.Sprintf(`
system {
    host-name fw-repoint;
    services {
        dynamic-dns {
            provider dyn1 {
                backend dyndns2;
                server "%s/nic/update";
                username "ops";
                password "SUPER-SECRET-REPOINT-NEW-19369";
            }
        }
    }
}`, newSrv.URL))
				mgr := ddns.NewSurfaceAManagerForTesting(surfaceAPath, nil, time.Now)
				mgr.SetCheckIPRootCAsForTesting(roots)
				d.surfaceA.mgr = mgr
				return func(t *testing.T) {
					if got := newReqs.Load(); got != 0 {
						t.Fatalf("re-pointed provider endpoint must receive 0 wire requests, got %d", got)
					}
					if got := oldReqs.Load(); got != 1 {
						t.Fatalf("old endpoint expected only initial publish (1), got %d", got)
					}
				}
			},
			wantLogSub: "wan.repoint.test",
			secretTok:  "SUPER-SECRET-REPOINT-NEW-19369",
		},
		{
			name: "failing DeleteLease revoked credentials",
			setup: func(t *testing.T, d *Daemon, surfaceAPath string) func(t *testing.T) {
				var deleteReqs atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Get("offline") == "YES" {
						deleteReqs.Add(1)
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte("badauth\n"))
						return
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("good 198.51.100.22\n"))
				}))
				t.Cleanup(srv.Close)
				roots := x509.NewCertPool()
				roots.AddCert(srv.Certificate())

				d.store = newDaemonStoreWithConfig19369(t, fmt.Sprintf(`
system {
    host-name fw-revoked;
    services {
        dynamic-dns {
            provider dyn1 {
                backend dyndns2;
                server "%s/nic/update";
                username "ops";
                password "SUPER-SECRET-DYNDNS-PW-19369";
            }
        }
    }
}`, srv.URL))
				prov := d.store.ActiveConfig().System.Services.DynamicDNS.Providers["dyn1"]
				if prov == nil {
					t.Fatal("missing dyn1 provider in active config")
				}
				mgr := ddns.NewSurfaceAManagerForTesting(surfaceAPath, nil, time.Now)
				mgr.SetCheckIPRootCAsForTesting(roots)
				scopes := []ddns.SurfaceAScope{{
					Key:      ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "ge-0/0/0", PolicyID: "dyn1", FQDN: "wan.revoked.test"},
					Provider: prov,
					FQDN:     "wan.revoked.test",
					TTL:      300,
				}}
				obs := func(context.Context, ddns.SurfaceAScope) (ddns.AddressObservation, bool) {
					return ddns.AddressObservation{Addr: netip.MustParseAddr("198.51.100.22")}, true
				}
				if err := mgr.Reconcile(context.Background(), scopes, obs, nil, map[string]*config.DDNSProvider{"dyn1": prov}); err != nil {
					t.Fatalf("seed Surface A publish: %v", err)
				}
				d.surfaceA.mgr = mgr
				return func(t *testing.T) {
					if got := deleteReqs.Load(); got != 1 {
						t.Fatalf("expected exactly 1 wire delete (from default fail-closed attempt) and 0 from abandon, got %d", got)
					}
				}
			},
			wantLogSub: "wan.revoked.test",
			secretTok:  "SUPER-SECRET-DYNDNS-PW-19369",
		},
		{
			name: "unreachable closed provider",
			setup: func(t *testing.T, d *Daemon, surfaceAPath string) func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("good 198.51.100.23\n"))
				}))
				roots := x509.NewCertPool()
				roots.AddCert(srv.Certificate())

				d.store = newDaemonStoreWithConfig19369(t, fmt.Sprintf(`
system {
    host-name fw-offline;
    services {
        dynamic-dns {
            provider dyn1 {
                backend dyndns2;
                server "%s/nic/update";
                username "ops";
                password "SUPER-SECRET-OFFLINE-PW-19369";
            }
        }
    }
}`, srv.URL))
				prov := d.store.ActiveConfig().System.Services.DynamicDNS.Providers["dyn1"]
				mgr := ddns.NewSurfaceAManagerForTesting(surfaceAPath, nil, time.Now)
				mgr.SetCheckIPRootCAsForTesting(roots)
				scopes := []ddns.SurfaceAScope{{
					Key:      ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "ge-0/0/0", PolicyID: "dyn1", FQDN: "wan.offline.test"},
					Provider: prov,
					FQDN:     "wan.offline.test",
					TTL:      300,
				}}
				obs := func(context.Context, ddns.SurfaceAScope) (ddns.AddressObservation, bool) {
					return ddns.AddressObservation{Addr: netip.MustParseAddr("198.51.100.23")}, true
				}
				if err := mgr.Reconcile(context.Background(), scopes, obs, nil, map[string]*config.DDNSProvider{"dyn1": prov}); err != nil {
					t.Fatalf("seed Surface A publish before closing server: %v", err)
				}
				// Close server so provider is genuinely unreachable (connection refused).
				srv.Close()
				d.surfaceA.mgr = mgr
				return nil
			},
			wantLogSub: "wan.offline.test",
			secretTok:  "SUPER-SECRET-OFFLINE-PW-19369",
		},
		{
			name: "generic backend unsupported delete with credentials",
			setup: func(t *testing.T, d *Daemon, surfaceAPath string) func(t *testing.T) {
				d.store = newDaemonStoreWithConfig19369(t, `
system {
    host-name fw-generic;
    services {
        dynamic-dns {
            provider gen1 {
                backend generic;
                url-template "https://ddns.example.test/update?host=%h&ip=%i&pw=%p";
                password "SUPER-SECRET-GENERIC-PW-19369";
            }
        }
    }
}`)
				prov := d.store.ActiveConfig().System.Services.DynamicDNS.Providers["gen1"]
				if prov == nil {
					t.Fatal("missing gen1 provider in active config")
				}
				// Seed ownership with exact matching BackendFingerprint using a
				// stubbed publish pass, then re-open with production backend resolver
				// (backend==nil) so default WithdrawForReset hits the real generic
				// backend's errGenericDeleteUnsupported.
				seedMgr := ddns.NewSurfaceAManagerForTesting(surfaceAPath, &failingDeleteUpdater19369{}, time.Now)
				scopes := []ddns.SurfaceAScope{{
					Key:      ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "ge-0/0/0", PolicyID: "gen1", FQDN: "wan.generic.test"},
					Provider: prov,
					FQDN:     "wan.generic.test",
					TTL:      300,
				}}
				obs := func(context.Context, ddns.SurfaceAScope) (ddns.AddressObservation, bool) {
					return ddns.AddressObservation{Addr: netip.MustParseAddr("198.51.100.25")}, true
				}
				if err := seedMgr.Reconcile(context.Background(), scopes, obs, nil, map[string]*config.DDNSProvider{"gen1": prov}); err != nil {
					t.Fatalf("seed generic Surface A publish: %v", err)
				}
				d.surfaceA.mgr = ddns.NewSurfaceAManagerForTesting(surfaceAPath, nil, time.Now)
				return nil
			},
			wantLogSub: "wan.generic.test",
			secretTok:  "SUPER-SECRET-GENERIC-PW-19369",
		},
		{
			name: "degraded and quarantined ownership store",
			setup: func(t *testing.T, d *Daemon, surfaceAPath string) func(t *testing.T) {
				d.store = newDaemonStoreWithConfig19369(t, `system { host-name fw-degraded; }`)
				if err := os.MkdirAll(filepath.Dir(surfaceAPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(surfaceAPath, []byte(`{corrupt-json-19369`), 0o600); err != nil {
					t.Fatal(err)
				}
				// Loading corrupt JSON quarantines it and writes .degraded.
				d.surfaceA.mgr = ddns.NewSurfaceAManagerForTesting(surfaceAPath, nil, time.Now)
				return nil
			},
			wantLogSub: "abandoning degraded",
			secretTok:  "corrupt-json-19369",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateFactoryResetOwnershipPaths(t)
			isolateFactoryResetIdentityPaths(t)
			isolateHandoffFlag(t)

			d := &Daemon{applySem: semaphore.NewWeighted(1)}
			checkWire := tc.setup(t, d, resetDDNSSurfaceAPath)

			// 1. Default factoryReset MUST fail closed BEFORE calling wipe and name the remedy.
			wiped := false
			err := d.factoryReset(context.Background(), func() error {
				wiped = true
				return fakePendingWipe(t)()
			})
			if err == nil {
				t.Fatal("default factoryReset must fail closed when DDNS ownership cannot be withdrawn")
			}
			if wiped {
				t.Fatal("default factoryReset must abort BEFORE calling wipe()")
			}
			if !strings.Contains(err.Error(), ddns.ZeroizeAbandonCommand) {
				t.Fatalf("default refusal must name %q, got: %v", ddns.ZeroizeAbandonCommand, err)
			}
			if d.isResetting() {
				t.Fatal("failed default factoryReset must exit reset generation so retry is possible")
			}

			// 2. Explicit local-only override MUST succeed, run wipe, erase DDNS state/residue,
			//    issue ZERO additional wire deletes, emit audit log, and never leak credentials.
			var logBuf bytes.Buffer
			oldLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(oldLogger) })

			abandonCtx := factoryreset.WithAbandonPublishedRecords(context.Background())
			if err := d.factoryReset(abandonCtx, func() error {
				wiped = true
				return fakePendingWipe(t)()
			}); err != nil {
				t.Fatalf("factoryReset(WithAbandonPublishedRecords): %v", err)
			}
			if !wiped {
				t.Fatal("factoryReset(WithAbandonPublishedRecords) did not run wipe()")
			}
			if !d.isResetting() {
				t.Fatal("successful abandon factoryReset must stay in terminal reset generation")
			}
			if _, err := os.Lstat(resetDDNSSurfaceAPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("Surface A state file survived abandon factoryReset: %v", err)
			}
			if residue, err := ddns.ListStateResidue(resetDDNSSurfaceAPath); err != nil || len(residue) != 0 {
				t.Fatalf("DDNS residue survived abandon factoryReset: residue=%v err=%v", residue, err)
			}
			if len(d.surfaceA.mgr.WireRRClaims()) != 0 {
				t.Fatalf("abandon factoryReset must clear in-memory WireRRClaims, got %d", len(d.surfaceA.mgr.WireRRClaims()))
			}
			if checkWire != nil {
				checkWire(t)
			}
			logged := logBuf.String()
			if tc.wantLogSub != "" && !strings.Contains(logged, tc.wantLogSub) {
				t.Fatalf("abandon factoryReset log missing expected audit marker %q:\n%s", tc.wantLogSub, logged)
			}
			if tc.secretTok != "" && strings.Contains(logged, tc.secretTok) {
				t.Fatalf("abandon factoryReset leaked secret/raw token %q in logs:\n%s", tc.secretTok, logged)
			}
		})
	}
}

func TestFactoryResetAbandonPreservesDDNSStateWhenWipeFails_19369(t *testing.T) {
	isolateFactoryResetOwnershipPaths(t)
	isolateFactoryResetIdentityPaths(t)
	isolateHandoffFlag(t)

	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    newDaemonStoreWithConfig19369(t, `system { host-name fw-wipe-fail; }`),
	}
	writeSurfaceAOwnedFile19369(t, resetDDNSSurfaceAPath, "wan.keep.test", "198.51.100.33", "gone", "fp-gone")
	d.surfaceA.mgr = ddns.NewSurfaceAManagerForTesting(resetDDNSSurfaceAPath, nil, time.Now)
	if got := len(d.surfaceA.mgr.WireRRClaims()); got != 1 {
		t.Fatalf("precondition: expected 1 in-memory Surface A WireRRClaim before failed wipe, got %d", got)
	}

	wipeErr := errors.New("busy provisioned login account")
	err := d.factoryReset(factoryreset.WithAbandonPublishedRecords(context.Background()), func() error {
		return wipeErr
	})
	if !errors.Is(err, wipeErr) {
		t.Fatalf("expected wipeErr, got %v", err)
	}
	if _, statErr := os.Lstat(resetDDNSSurfaceAPath); statErr != nil {
		t.Fatalf("DDNS ownership state must survive when wipe() aborts early: %v", statErr)
	}
	if got := len(d.surfaceA.mgr.WireRRClaims()); got != 1 {
		t.Fatalf("in-memory Surface A WireRRClaims must survive when wipe() aborts early, got %d", got)
	}
	if d.isResetting() {
		t.Fatal("failed reset must exit reset generation")
	}
}
