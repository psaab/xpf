package frr

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestClearAndEmptyApplyRetireQuarantinedRouteMaps19917 pins #19917:
// after a quarantining render populates QuarantinedRouteMaps, both a
// successful Clear and an empty ApplyFull retire the quarantine set (gauge -> 0),
// whereas a superseded clear or pre-publish write failure preserves both the
// managed section and the quarantine set.
func TestClearAndEmptyApplyRetireQuarantinedRouteMaps19917(t *testing.T) {
	t.Run("successful Clear clears QuarantinedRouteMaps", func(t *testing.T) {
		conf := filepath.Join(t.TempDir(), "frr.conf")
		m := NewForTest(conf, &RecordingExecutor{})
		if err := m.ApplyFull(quarantiningConfig18561()); err != nil {
			t.Fatalf("quarantining ApplyFull: %v", err)
		}
		if got := m.QuarantinedRouteMaps(); len(got) == 0 {
			t.Fatal("premise: oversized policy must populate QuarantinedRouteMaps")
		}
		if err := m.Clear(); err != nil {
			t.Fatalf("Clear: %v", err)
		}
		if got := m.QuarantinedRouteMaps(); len(got) != 0 {
			t.Fatalf("QuarantinedRouteMaps after Clear = %v, want empty", got)
		}
	})

	t.Run("empty ApplyFull clears QuarantinedRouteMaps", func(t *testing.T) {
		conf := filepath.Join(t.TempDir(), "frr.conf")
		m := NewForTest(conf, &RecordingExecutor{})
		if err := m.ApplyFull(quarantiningConfig18561()); err != nil {
			t.Fatalf("quarantining ApplyFull: %v", err)
		}
		if got := m.QuarantinedRouteMaps(); len(got) == 0 {
			t.Fatal("premise: oversized policy must populate QuarantinedRouteMaps")
		}
		if err := m.ApplyFull(&FullConfig{}); err != nil {
			t.Fatalf("empty ApplyFull: %v", err)
		}
		if got := m.QuarantinedRouteMaps(); len(got) != 0 {
			t.Fatalf("QuarantinedRouteMaps after empty ApplyFull = %v, want empty", got)
		}
	})

	t.Run("superseded clear retains both managed section and QuarantinedRouteMaps", func(t *testing.T) {
		conf := filepath.Join(t.TempDir(), "frr.conf")
		m := NewForTest(conf, &RecordingExecutor{})
		if err := m.ApplyFull(quarantiningConfig18561()); err != nil {
			t.Fatalf("quarantining ApplyFull: %v", err)
		}
		beforeNames := m.QuarantinedRouteMaps()
		if len(beforeNames) == 0 {
			t.Fatal("premise: oversized policy must populate QuarantinedRouteMaps")
		}
		beforeBytes, err := os.ReadFile(conf)
		if err != nil {
			t.Fatal(err)
		}

		err = m.ApplyFullIfCurrent(&FullConfig{}, func() bool { return false })
		if !errors.Is(err, ErrFRRApplySuperseded) {
			t.Fatalf("superseded clear err = %v, want ErrFRRApplySuperseded", err)
		}
		afterBytes, err := os.ReadFile(conf)
		if err != nil || string(afterBytes) != string(beforeBytes) {
			t.Fatal("superseded clear must not modify frr.conf")
		}
		if got := m.QuarantinedRouteMaps(); len(got) != len(beforeNames) {
			t.Fatalf("superseded clear changed QuarantinedRouteMaps: got %v, want %v", got, beforeNames)
		}
	})

	t.Run("pre-publish failed clear retains QuarantinedRouteMaps", func(t *testing.T) {
		dir := t.TempDir()
		conf := filepath.Join(dir, "frr.conf")
		m := NewForTest(conf, &RecordingExecutor{})
		if err := m.ApplyFull(quarantiningConfig18561()); err != nil {
			t.Fatalf("quarantining ApplyFull: %v", err)
		}
		beforeNames := m.QuarantinedRouteMaps()
		if len(beforeNames) == 0 {
			t.Fatal("premise: oversized policy must populate QuarantinedRouteMaps")
		}
		// Plant a symlink so Clear fails before publishing.
		if err := os.Remove(conf); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "other"), conf); err != nil {
			t.Fatal(err)
		}
		err := m.Clear()
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("Clear on symlink err = %v, want symlink refusal", err)
		}
		if got := m.QuarantinedRouteMaps(); len(got) != len(beforeNames) {
			t.Fatalf("pre-publish failed Clear must retain QuarantinedRouteMaps: got %v, want %v", got, beforeNames)
		}
	})
}
