package frr

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// TestPostRenameDirFsyncFailureAdvancesFencesAndKeepsMetadataCoherent19916 pins #19916:
// when renameat publishes new frr.conf bytes and the following dirfd fsync
// fails with *fsatomic.PostRenameSyncError, both WriteGeneration and
// (for unconditional ApplyFull/Clear) UnconditionalWriteGeneration MUST advance,
// overlay metadata MUST reflect the published generation, degraded recovery
// MUST be retained, and the sync error MUST still be returned. Conversely,
// pre-rename failures advance neither counter and conditional writes leave
// UnconditionalWriteGeneration unchanged.
func TestPostRenameDirFsyncFailureAdvancesFencesAndKeepsMetadataCoherent19916(t *testing.T) {
	t.Run("unconditional ApplyFull and Clear post-rename fsync failure advances both fences and keeps retry coherent", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "frr.conf")
		rec := &RecordingExecutor{}
		m := NewForTest(conf, rec)

		if err := m.ApplyFull(&FullConfig{
			StaticRoutes: []*config.StaticRoute{{
				Destination: "10.1.0.0/24",
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.1"}},
			}},
		}); err != nil {
			t.Fatalf("initial ApplyFull: %v", err)
		}
		if m.WriteGeneration() != 1 || m.UnconditionalWriteGeneration() != 1 {
			t.Fatalf("initial gens = %d/%d, want 1/1", m.WriteGeneration(), m.UnconditionalWriteGeneration())
		}

		origHook := frrConfDirFsyncHook19916
		t.Cleanup(func() { frrConfDirFsyncHook19916 = origHook })
		fsyncErr := errors.New("simulated EIO on dirfd fsync")
		frrConfDirFsyncHook19916 = func(_, _ string) error { return fsyncErr }

		// Unconditional ApplyFull with new route + QNH overlay metadata:
		err := m.commitManagedSection("ip route 10.2.0.0/24 192.0.2.2\n", map[string]string{"ospfd": "route-map xpf-qnh-test permit 10\n set metric 200\n"})
		var postSync *fsatomic.PostRenameSyncError
		if !errors.As(err, &postSync) {
			t.Fatalf("post-rename fsync err = %v, want *fsatomic.PostRenameSyncError", err)
		}
		if !errors.Is(err, fsyncErr) {
			t.Fatalf("err = %v, want wrapped %v", err, fsyncErr)
		}
		raw, rerr := os.ReadFile(conf)
		if rerr != nil || !strings.Contains(string(raw), "10.2.0.0/24") {
			t.Fatalf("new bytes must be visible on disk; raw=%q err=%v", raw, rerr)
		}
		if m.WriteGeneration() != 2 || m.UnconditionalWriteGeneration() != 2 {
			t.Fatalf("unconditional post-rename fsync must advance both fences: got %d/%d, want 2/2",
				m.WriteGeneration(), m.UnconditionalWriteGeneration())
		}
		if !m.ReloadDegraded() {
			t.Fatal("post-rename fsync failure must mark manager degraded so retry converges FRR to published bytes")
		}
		m.reloadMu.Lock()
		gotOverlay := m.qnhMetricOverlays["ospfd"]
		m.reloadMu.Unlock()
		if !strings.Contains(gotOverlay, "set metric 200") {
			t.Fatalf("overlay bookkeeping must reflect published generation, got %q", gotOverlay)
		}

		// Unconditional Clear with post-rename dirfsync failure advances both fences too.
		err = m.Clear()
		if !errors.As(err, &postSync) {
			t.Fatalf("Clear post-rename fsync err = %v, want *fsatomic.PostRenameSyncError", err)
		}
		if m.WriteGeneration() != 3 || m.UnconditionalWriteGeneration() != 3 {
			t.Fatalf("Clear post-rename fsync must advance both fences: got %d/%d, want 3/3",
				m.WriteGeneration(), m.UnconditionalWriteGeneration())
		}
		raw, rerr = os.ReadFile(conf)
		if rerr != nil || strings.Contains(string(raw), markerBegin) {
			t.Fatalf("Clear bytes must be visible on disk; raw=%q err=%v", raw, rerr)
		}
	})

	t.Run("conditional ApplyFullIfCurrent post-rename fsync advances WriteGeneration only", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "frr.conf")
		m := NewForTest(conf, &RecordingExecutor{})

		origHook := frrConfDirFsyncHook19916
		t.Cleanup(func() { frrConfDirFsyncHook19916 = origHook })
		frrConfDirFsyncHook19916 = func(_, _ string) error { return errors.New("dirfsync EIO") }

		err := m.ApplyFullIfCurrent(&FullConfig{ClusterMode: true}, func() bool { return true })
		var postSync *fsatomic.PostRenameSyncError
		if !errors.As(err, &postSync) {
			t.Fatalf("conditional post-rename fsync err = %v, want *fsatomic.PostRenameSyncError", err)
		}
		if m.WriteGeneration() != 1 || m.UnconditionalWriteGeneration() != 0 {
			t.Fatalf("conditional post-rename fsync gens = %d/%d, want 1/0",
				m.WriteGeneration(), m.UnconditionalWriteGeneration())
		}
	})

	t.Run("pre-rename failure advances neither fence", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "frr.conf")
		m := NewForTest(conf, &RecordingExecutor{})

		if err := m.ApplyFull(&FullConfig{ClusterMode: true}); err != nil {
			t.Fatalf("initial ApplyFull: %v", err)
		}
		// Replace frr.conf with a symlink so writeManagedSectionWithPrior fails BEFORE rename.
		if err := os.Remove(conf); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "target"), conf); err != nil {
			t.Fatal(err)
		}

		err := m.ApplyFull(&FullConfig{
			StaticRoutes: []*config.StaticRoute{{
				Destination: "10.9.0.0/24",
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.9"}},
			}},
		})
		if err == nil {
			t.Fatal("pre-rename symlink refusal must return error")
		}
		var postSync *fsatomic.PostRenameSyncError
		if errors.As(err, &postSync) {
			t.Fatalf("pre-rename refusal must not wrap PostRenameSyncError: %v", err)
		}
		if m.WriteGeneration() != 1 || m.UnconditionalWriteGeneration() != 1 {
			t.Fatalf("pre-rename failure must advance neither fence: got %d/%d, want 1/1",
				m.WriteGeneration(), m.UnconditionalWriteGeneration())
		}
	})
}
