package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

type defaultQuotaDropGRPCDP19317 struct {
	*dataplane.Manager
	counters map[uint32]uint64
}

func (d *defaultQuotaDropGRPCDP19317) IsLoaded() bool { return true }

func (d *defaultQuotaDropGRPCDP19317) ReadGlobalCounter(idx uint32) (uint64, error) {
	return d.counters[idx], nil
}

// #19317: gRPC GetScreen and text screen/zone renderers must surface the
// effective default per-source session quota (4096/worker) for unscreened
// zones and 0-threshold profiles rather than hiding it or claiming "disabled".
func TestGRPCScreenSurfacesDefaultSourceSessionQuota19317(t *testing.T) {
	t.Run("unscreened-config", func(t *testing.T) {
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
		s := &Server{store: store}
		resp, err := s.GetScreen(context.Background(), &pb.GetScreenRequest{})
		if err != nil {
			t.Fatalf("GetScreen: %v", err)
		}
		foundDefault := false
		for _, si := range resp.Screens {
			if si.Thresholds["limit-session-source"] == 4096 {
				foundDefault = true
			}
		}
		if !foundDefault {
			t.Fatalf("GetScreen on unscreened config must surface effective 4096 default source session limit; got %+v", resp.Screens)
		}

		var buf strings.Builder
		s.showScreen(store.ActiveConfig(), &buf)
		if !strings.Contains(buf.String(), "4096") {
			t.Fatalf("gRPC showScreen on unscreened config must surface 4096 default; got:\n%s", buf.String())
		}
	})

	t.Run("zero-threshold-profile", func(t *testing.T) {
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
		s := &Server{store: store}
		resp, err := s.GetScreen(context.Background(), &pb.GetScreenRequest{})
		if err != nil {
			t.Fatalf("GetScreen: %v", err)
		}
		var base *pb.ScreenInfo
		for _, si := range resp.Screens {
			if si.Name == "base" {
				base = si
				break
			}
		}
		if base == nil {
			t.Fatalf("base profile missing from GetScreen: %+v", resp.Screens)
		}
		if got := base.Thresholds["limit-session-source"]; got != 4096 {
			t.Fatalf("base.Thresholds[limit-session-source] = %d, want 4096", got)
		}

		var buf strings.Builder
		if _, err := s.showScreenIDSOptionDetail(&pb.ShowTextRequest{Topic: "screen-ids-option-detail:base"}, store.ActiveConfig(), &buf); err != nil {
			t.Fatalf("showScreenIDSOptionDetail: %v", err)
		}
		for _, line := range strings.Split(buf.String(), "\n") {
			if strings.Contains(line, "Session limit source") {
				if strings.Contains(line, "disabled") {
					t.Fatalf("gRPC detail view must not report source limit as disabled; line: %q", line)
				}
				if !strings.Contains(line, "4096") {
					t.Fatalf("gRPC detail view must report 4096 default; line: %q", line)
				}
				return
			}
		}
		t.Fatalf("Session limit source row missing:\n%s", buf.String())
	})

	t.Run("global-unlimited-omits-default-quota-from-getscreen-and-reports-unlimited", func(t *testing.T) {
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
    }
}
`); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		s := &Server{store: store}
		resp, err := s.GetScreen(context.Background(), &pb.GetScreenRequest{})
		if err != nil {
			t.Fatalf("GetScreen: %v", err)
		}
		if len(resp.Screens) != 0 {
			t.Fatalf("GetScreen under global unlimited on unscreened config = %+v, want empty", resp.Screens)
		}
		var buf strings.Builder
		s.showScreen(store.ActiveConfig(), &buf)
		if !strings.Contains(buf.String(), "unlimited") {
			t.Fatalf("gRPC showScreen under global unlimited must report unlimited; got:\n%s", buf.String())
		}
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
		dp := &defaultQuotaDropGRPCDP19317{
			Manager: dataplane.New(),
			counters: map[uint32]uint64{
				dataplane.GlobalCtrScreenDrops:               9,
				dataplane.GlobalCtrScreenDefaultSessionLimit: 9,
			},
		}
		s := &Server{store: store, dp: dp}
		var buf strings.Builder
		s.showScreen(store.ActiveConfig(), &buf)
		out := buf.String()
		if !strings.Contains(out, "default source session quota:") || !strings.Contains(out, "9") {
			t.Fatalf("gRPC unscreened showScreen missing default-quota drop counter; got:\n%s", out)
		}
		if strings.Contains(out, "session limit:") {
			t.Fatalf("gRPC unscreened showScreen must not misattribute drops to configured 'session limit:'; got:\n%s", out)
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
		cfg := store.ActiveConfig()
		cfg.Security.Zones["dangling"] = &config.ZoneConfig{Name: "dangling", ScreenProfile: "missing-prof"}
		s := &Server{store: store}

		// Non-detail ids-option must show unlimited.
		var idsBuf strings.Builder
		if _, err := s.showScreenIDSOption(&pb.ShowTextRequest{Topic: "screen-ids-option:uonly"}, cfg, &idsBuf); err != nil {
			t.Fatalf("showScreenIDSOption: %v", err)
		}
		if !strings.Contains(idsBuf.String(), "Session limit source (limit-session-source)") || !strings.Contains(idsBuf.String(), "unlimited") {
			t.Fatalf("gRPC non-detail ids-option missing unlimited:\n%s", idsBuf.String())
		}

		for _, tc := range []struct {
			zone string
			want string
		}{
			{"cgnat-only", "limit-session-source(unlimited)"},
			{"cgnat-land", "limit-session-source(unlimited)"},
			{"unscreened", "4096/worker"},
			{"dangling", "4096/worker"},
		} {
			var zBuf strings.Builder
			s.showZonesDetail(cfg, tc.zone, &zBuf)
			if !strings.Contains(zBuf.String(), tc.want) {
				t.Fatalf("gRPC showZonesDetail(%s) missing %q:\n%s", tc.zone, tc.want, zBuf.String())
			}
		}
	})

	t.Run("global-override-16384-surfaces-on-grpc", func(t *testing.T) {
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
		s := &Server{store: store}
		resp, err := s.GetScreen(context.Background(), &pb.GetScreenRequest{})
		if err != nil {
			t.Fatalf("GetScreen: %v", err)
		}
		seenBase, seenDefault := false, false
		for _, si := range resp.Screens {
			if si.Name == "base" && si.Thresholds["limit-session-source"] == 16384 {
				seenBase = true
			}
			if si.Name == config.ScreenDefaultSourceQuotaName && si.Thresholds["limit-session-source"] == 16384 {
				seenDefault = true
			}
		}
		if !seenBase || !seenDefault {
			t.Fatalf("GetScreen global override 16384 missing (base=%v, default=%v): %+v", seenBase, seenDefault, resp.Screens)
		}
		var buf strings.Builder
		if _, err := s.showScreenIDSOptionDetail(&pb.ShowTextRequest{Topic: "screen-ids-option-detail:base"}, store.ActiveConfig(), &buf); err != nil {
			t.Fatalf("showScreenIDSOptionDetail: %v", err)
		}
		if !strings.Contains(buf.String(), "16384/worker") {
			t.Fatalf("gRPC detail view missing 16384/worker:\n%s", buf.String())
		}
	})
}
