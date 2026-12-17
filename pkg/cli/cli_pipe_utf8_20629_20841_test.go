package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLocalDispatchWithPipePropagatesStdoutWriteError20629 verifies #20629 on
// the in-process CLI: a destination stdout write error in dispatchWithPipe
// returns a non-nil error while restoring os.Stdout and letting the producer finish.
func TestLocalDispatchWithPipePropagatesStdoutWriteError20629(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	c := &CLI{store: store}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	_ = r.Close()
	_ = w.Close()

	orig := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	if err := c.dispatchWithPipe("show version", "count", ""); err == nil {
		t.Fatal("local dispatchWithPipe(count) succeeded despite closed stdout destination (#20629)")
	}
	if os.Stdout != w {
		t.Fatal("os.Stdout was not restored to caller stdout after dispatchWithPipe")
	}
}

// TestLocalCompleterUTF8RuneDivergence20841 verifies #20841 on the local CLI
// completer: café/cafè from partial "caf" inserts nothing (no U+FFFD), while
// café1/café2 inserts exactly "é".
func TestLocalCompleterUTF8RuneDivergence20841(t *testing.T) {
	setupZones := func(t *testing.T, z1, z2 string) *CLI {
		t.Helper()
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.LoadOverride(`security { zones { security-zone "` + z1 + `" {} security-zone "` + z2 + `" {} } }` + "\n"); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		return &CLI{store: store}
	}

	t.Run("divergent_accented_inserts_nothing", func(t *testing.T) {
		c := setupZones(t, "café", "cafè")
		cc := &cliCompleter{cli: c}
		line := []rune("show security policies from-zone caf")
		sugg, length := cc.Do(line, len(line))
		if sugg != nil || length != 0 {
			t.Fatalf("Do(café/cafè) = (%q, %d), want (nil, 0)", sugg, length)
		}
	})

	t.Run("shared_accented_rune_inserts_exact_rune", func(t *testing.T) {
		c := setupZones(t, "café1", "café2")
		cc := &cliCompleter{cli: c}
		line := []rune("show security policies from-zone caf")
		sugg, length := cc.Do(line, len(line))
		if len(sugg) != 1 || string(sugg[0]) != "é" {
			t.Fatalf("Do(café1/café2) = (%q, %d), want ([é], 3)", sugg, length)
		}
	})
}
