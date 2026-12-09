package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

type defaultQuotaDropCLIDP19317 struct {
	*dataplane.Manager
	counters map[uint32]uint64
}

func (d *defaultQuotaDropCLIDP19317) IsLoaded() bool { return true }

func (d *defaultQuotaDropCLIDP19317) ReadGlobalCounter(idx uint32) (uint64, error) {
	return d.counters[idx], nil
}

// #19317: CLI screen and zone detail views must truthfully surface the
// effective default per-source session quota (4096/worker) for unscreened
// zones and 0-threshold profiles rather than hiding it or printing "disabled".
func TestCLIShowScreenSurfacesDefaultSourceSessionQuota19317(t *testing.T) {
	t.Run("unscreened-config-surfaces-default-quota", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.LoadOverride(`
security {
    zones {
        security-zone trust;
        security-zone untrust;
    }
}
`); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		c := &CLI{store: store}
		out := captureStdout(t, func() {
			if err := c.showScreen(); err != nil {
				t.Fatalf("showScreen: %v", err)
			}
		})
		if !strings.Contains(out, "4096") {
			t.Fatalf("show security screen on unscreened config must surface effective 4096 default quota; got:\n%s", out)
		}

		zonesOut := captureStdout(t, func() {
			if err := c.showZonesDisplay(c.store.ActiveConfig(), true, ""); err != nil {
				t.Fatalf("showZonesDisplay: %v", err)
			}
		})
		if !strings.Contains(zonesOut, "4096") {
			t.Fatalf("show security zones detail on unscreened zone must surface effective 4096 default quota; got:\n%s", zonesOut)
		}
	})

	t.Run("zero-threshold-profile-detail-does-not-claim-disabled", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.LoadOverride(`
security {
    zones {
        security-zone untrust {
            screen base;
        }
    }
    screen {
        ids-option base {
            tcp { land; }
        }
    }
}
`); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		c := &CLI{store: store}
		detailOut := captureStdout(t, func() {
			if err := c.showScreenIdsOptionDetail("base"); err != nil {
				t.Fatalf("showScreenIdsOptionDetail: %v", err)
			}
		})
		for _, line := range strings.Split(detailOut, "\n") {
			if strings.Contains(line, "Session limit source") {
				if strings.Contains(line, "disabled") {
					t.Fatalf("0-threshold profile detail must not report source session limit as disabled; line: %q", line)
				}
				if !strings.Contains(line, "4096") {
					t.Fatalf("0-threshold profile detail must report effective 4096 default; line: %q", line)
				}
				return
			}
		}
		t.Fatalf("Session limit source row missing from detail output:\n%s", detailOut)
	})

	t.Run("global-unlimited-updates-cli-views", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.LoadOverride(`
security {
    flow {
        default-source-session-limit unlimited;
    }
    zones {
        security-zone trust;
        security-zone untrust {
            screen base;
        }
    }
    screen {
        ids-option base {
            tcp { land; }
        }
    }
}
`); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		c := &CLI{store: store}
		out := captureStdout(t, func() {
			if err := c.showScreen(); err != nil {
				t.Fatalf("showScreen: %v", err)
			}
		})
		if !strings.Contains(out, "unlimited") {
			t.Fatalf("show security screen under global unlimited must report unlimited; got:\n%s", out)
		}
		detailOut := captureStdout(t, func() {
			if err := c.showScreenIdsOptionDetail("base"); err != nil {
				t.Fatalf("showScreenIdsOptionDetail: %v", err)
			}
		})
		for _, line := range strings.Split(detailOut, "\n") {
			if strings.Contains(line, "Session limit source") {
				if !strings.Contains(line, "unlimited") {
					t.Fatalf("detail view under global unlimited must report unlimited; line: %q", line)
				}
				return
			}
		}
		t.Fatalf("Session limit source row missing:\n%s", detailOut)
	})

	t.Run("unscreened-box-shows-default-quota-drop-counter", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.LoadOverride(`
security {
    zones {
        security-zone trust;
    }
}
`); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		dp := &defaultQuotaDropCLIDP19317{
			Manager: dataplane.New(),
			counters: map[uint32]uint64{
				dataplane.GlobalCtrScreenDrops:               12,
				dataplane.GlobalCtrScreenDefaultSessionLimit: 12,
			},
		}
		c := &CLI{store: store, dp: dp}
		out := captureStdout(t, func() {
			if err := c.showScreen(); err != nil {
				t.Fatalf("showScreen: %v", err)
			}
		})
		if !strings.Contains(out, "default source session quota:") || !strings.Contains(out, "12") {
			t.Fatalf("unscreened showScreen must surface default source session quota drops; got:\n%s", out)
		}
		if strings.Contains(out, "session limit:") {
			t.Fatalf("default quota drops must not render under configured 'session limit:'; got:\n%s", out)
		}
	})

	t.Run("per-profile-unlimited-and-unresolved-zones-detail-and-ids-option", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.LoadOverride(`
security {
    zones {
        security-zone cgnat-only { screen uonly; }
        security-zone cgnat-land { screen uland; }
        security-zone unscreened;
    }
    screen {
        ids-option uonly {
            limit-session { source-ip-based unlimited; }
        }
        ids-option uland {
            tcp { land; }
            limit-session { source-ip-based unlimited; }
        }
    }
}
`); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		// Inject a tolerant-load unresolved screen profile reference.
		cfg := store.ActiveConfig()
		cfg.Security.Zones["dangling"] = &config.ZoneConfig{Name: "dangling", ScreenProfile: "missing-prof"}
		c := &CLI{store: store}

		// Non-detail ids-option must show unlimited for per-profile unlimited.
		idsOut := captureStdout(t, func() {
			if err := c.showScreenIdsOption("uonly"); err != nil {
				t.Fatalf("showScreenIdsOption(uonly): %v", err)
			}
		})
		if !strings.Contains(idsOut, "Session limit source (limit-session-source)") || !strings.Contains(idsOut, "unlimited") {
			t.Fatalf("non-detail ids-option missing unlimited:\n%s", idsOut)
		}

		// show security zones detail must surface unlimited for both uonly and uland,
		// and 4096 default for both unscreened and dangling unresolved ref.
		for _, tc := range []struct {
			zone string
			want string
		}{
			{"cgnat-only", "limit-session-source(unlimited)"},
			{"cgnat-land", "limit-session-source(unlimited)"},
			{"unscreened", "4096/worker"},
			{"dangling", "4096/worker"},
		} {
			zOut := captureStdout(t, func() {
				if err := c.showZonesDisplay(cfg, true, tc.zone); err != nil {
					t.Fatalf("showZonesDisplay(%s): %v", tc.zone, err)
				}
			})
			if !strings.Contains(zOut, tc.want) {
				t.Fatalf("CLI show security zones detail (%s) missing %q:\n%s", tc.zone, tc.want, zOut)
			}
		}
	})

	t.Run("global-override-16384-surfaces-on-cli", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.LoadOverride(`
security {
    flow { default-source-session-limit 16384; }
    zones { security-zone untrust { screen base; } }
    screen { ids-option base { tcp { land; } } }
}
`); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		c := &CLI{store: store}
		out := captureStdout(t, func() { _ = c.showScreen() })
		if !strings.Contains(out, "16384") {
			t.Fatalf("showScreen missing global override 16384:\n%s", out)
		}
		detail := captureStdout(t, func() { _ = c.showScreenIdsOptionDetail("base") })
		if !strings.Contains(detail, "16384/worker") {
			t.Fatalf("showScreenIdsOptionDetail missing 16384/worker:\n%s", detail)
		}
	})
}
