package userspace

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/nicjournal"
)

type ctxGROOps20688 struct {
	mu       sync.Mutex
	features map[string]map[string]nicjournal.FeatureState
	restores []string
	onSetCtx func(ctx context.Context, ifname string, feats []string, enable bool) error
}

func (f *ctxGROOps20688) GetFeatures(ifname string) (map[string]nicjournal.FeatureState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]nicjournal.FeatureState, len(f.features[ifname]))
	for k, v := range f.features[ifname] {
		out[k] = v
	}
	return out, nil
}

func (f *ctxGROOps20688) SetFeatures(ifname string, feats []string, enable bool) error {
	return f.SetFeaturesContext(context.Background(), ifname, feats, enable)
}

func (f *ctxGROOps20688) SetFeaturesContext(ctx context.Context, ifname string, feats []string, enable bool) error {
	if f.onSetCtx != nil {
		if err := f.onSetCtx(ctx, ifname, feats, enable); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if enable {
		f.restores = append(f.restores, ifname)
	}
	if m, ok := f.features[ifname]; ok {
		for _, feat := range feats {
			st := m[feat]
			st.Active = enable
			m[feat] = st
		}
	}
	return nil
}

func mkSysNetLower20688(t *testing.T, sysRoot, upper, lower string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(sysRoot, upper), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sysRoot, lower), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", lower), filepath.Join(sysRoot, upper, "lower_"+lower)); err != nil {
		t.Fatal(err)
	}
}

// TestNICJournalControllerShutdownBoundsLowerGRORelease20688 pins #20688:
// RestoreAllOnShutdownContext must thread ctx into groGuard.ReleaseContext so
// a blocked lower-device restore returns promptly when the shutdown deadline
// expires, starts no subsequent lower restore, and retains unfinished journal
// entries for crash recovery, while an uncancelled shutdown restores all lowers.
func TestNICJournalControllerShutdownBoundsLowerGRORelease20688(t *testing.T) {
	t.Run("cancelled shutdown stops after blocked first lower and preserves journal", func(t *testing.T) {
		sysRoot := t.TempDir()
		mkSysNetLower20688(t, sysRoot, "bond0", "lower0")
		mkSysNetLower20688(t, sysRoot, "bond0", "lower1")

		jPath := filepath.Join(t.TempDir(), "nic-journal.json")
		nicOps := &fakeNicOps19808{
			ifindex:  map[string]int{"bond0": 10, "lower0": 11, "lower1": 12},
			procTime: map[int]uint64{os.Getpid(): 77777},
		}

		firstRestoreStarted := make(chan struct{}, 1)
		var attempted []string
		var attemptedMu sync.Mutex
		groOps := &ctxGROOps20688{
			features: map[string]map[string]nicjournal.FeatureState{
				"lower0": {"rx-gro": {Active: true, Changeable: true}},
				"lower1": {"rx-gro": {Active: true, Changeable: true}},
			},
		}
		groOps.onSetCtx = func(ctx context.Context, ifname string, _ []string, enable bool) error {
			if !enable {
				return nil
			}
			attemptedMu.Lock()
			attempted = append(attempted, ifname)
			attemptedMu.Unlock()
			if ifname == "lower0" {
				select {
				case firstRestoreStarted <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}

		ctrl, err := NewNICJournalController(NICJournalOptions{
			JournalPath: jPath,
			SysNetRoot:  sysRoot,
			NicOps:      nicOps,
			GROOps:      groOps,
		})
		if err != nil {
			t.Fatalf("NewNICJournalController: %v", err)
		}

		if _, err := ctrl.BeforeAttach("bond0", "generic", nicjournal.NicSnapshot{
			Ifname:  "bond0",
			Ifindex: 10,
		}); err != nil {
			t.Fatalf("BeforeAttach: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan []nicjournal.RestoreReport, 1)
		go func() {
			done <- ctrl.RestoreAllOnShutdownContext(ctx)
		}()

		select {
		case <-firstRestoreStarted:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("timed out waiting for lower0 restore to start")
		}
		cancel()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("RestoreAllOnShutdownContext did not return promptly after ctx cancellation")
		}

		attemptedMu.Lock()
		gotAttempted := append([]string(nil), attempted...)
		attemptedMu.Unlock()
		if len(gotAttempted) != 1 || gotAttempted[0] != "lower0" {
			t.Fatalf("restore attempts = %v, want [lower0] only (no second lower started after cancel)", gotAttempted)
		}

		// Residual journal entries for both lowers must remain recoverable on disk.
		reopened, err := nicjournal.NewJournal(jPath, nicOps)
		if err != nil {
			t.Fatalf("reopen journal: %v", err)
		}
		snap := reopened.Snapshot()
		if _, ok := snap["lower0"]; !ok {
			t.Fatal("lower0 journal entry missing after cancelled shutdown")
		}
		if _, ok := snap["lower1"]; !ok {
			t.Fatal("lower1 journal entry missing after cancelled shutdown")
		}
	})

	t.Run("uncancelled shutdown restores all lowers", func(t *testing.T) {
		sysRoot := t.TempDir()
		mkSysNetLower20688(t, sysRoot, "bond0", "lower0")
		mkSysNetLower20688(t, sysRoot, "bond0", "lower1")

		jPath := filepath.Join(t.TempDir(), "nic-journal.json")
		nicOps := &fakeNicOps19808{
			ifindex:  map[string]int{"bond0": 10, "lower0": 11, "lower1": 12},
			procTime: map[int]uint64{os.Getpid(): 77777},
		}
		groOps := &ctxGROOps20688{
			features: map[string]map[string]nicjournal.FeatureState{
				"lower0": {"rx-gro": {Active: true, Changeable: true}},
				"lower1": {"rx-gro": {Active: true, Changeable: true}},
			},
		}

		ctrl, err := NewNICJournalController(NICJournalOptions{
			JournalPath: jPath,
			SysNetRoot:  sysRoot,
			NicOps:      nicOps,
			GROOps:      groOps,
		})
		if err != nil {
			t.Fatalf("NewNICJournalController: %v", err)
		}
		if _, err := ctrl.BeforeAttach("bond0", "generic", nicjournal.NicSnapshot{
			Ifname:  "bond0",
			Ifindex: 10,
		}); err != nil {
			t.Fatalf("BeforeAttach: %v", err)
		}

		ctrl.RestoreAllOnShutdownContext(context.Background())

		groOps.mu.Lock()
		restored := append([]string(nil), groOps.restores...)
		groOps.mu.Unlock()
		if len(restored) != 2 || restored[0] != "lower0" || restored[1] != "lower1" {
			t.Fatalf("restored lowers = %v, want [lower0 lower1]", restored)
		}
	})
}
