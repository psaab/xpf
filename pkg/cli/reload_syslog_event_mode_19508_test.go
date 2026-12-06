package cli

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

// #19508: when ANY daemon apply callback (commitFn, commitConfirmedFn, or
// applyConfigFn) is wired, reloadSyslog must leave both event-mode local
// writers and stream-mode clients untouched so the CLI wrapper cannot churn or
// wipe daemon-owned writers outside applySem.
func TestReloadSyslogDaemonOwnedPreservesLocalWriterAcrossModesAndCallbacks19508(t *testing.T) {
	callbacks := []struct {
		name string
		wire func(*CLI)
	}{
		{"applyConfigFn", func(c *CLI) { c.applyConfigFn = func(*config.Config) {} }},
		{"commitFn", func(c *CLI) {
			c.commitFn = func(context.Context, string) (*config.Config, error) { return nil, nil }
		}},
		{"commitConfirmedFn", func(c *CLI) {
			c.commitConfirmedFn = func(context.Context, int) (*config.Config, error) { return nil, nil }
		}},
	}

	for _, tc := range callbacks {
		for _, mode := range []string{"event", ""} {
			modeName := mode
			if modeName == "" {
				modeName = "stream"
			}
			t.Run(tc.name+"/"+modeName, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "security.log")
				er := logging.NewEventReader(nil, nil)
				t.Cleanup(func() { er.ReplaceLocalWriters(nil) })

				lw, err := logging.NewLocalLogWriter(logging.LocalLogConfig{Path: path})
				if err != nil {
					t.Fatalf("NewLocalLogWriter: %v", err)
				}
				er.ReplaceLocalWriters([]*logging.LocalLogWriter{lw})

				c := &CLI{eventReader: er}
				tc.wire(c)

				cfg := &config.Config{}
				cfg.Security.Log.Mode = mode
				c.reloadSyslog(cfg)

				if lw.CountsFinal() {
					t.Fatalf("daemon-owned reloadSyslog (%s, mode=%s) closed daemon-installed LocalLogWriter",
						tc.name, modeName)
				}
				if er.LocalWriterCount() != 1 {
					t.Fatalf("LocalWriterCount = %d, want 1", er.LocalWriterCount())
				}
				if stats := er.LocalLogStats(); len(stats) != 1 || stats[0].Path != path {
					t.Fatalf("LocalLogStats = %+v, want single row for daemon path %q", stats, path)
				}
			})
		}
	}
}

// #19508: standalone CLI reloadSyslog (no daemon apply callback) folds retired
// LocalLogWriter counters into EventReader when transitioning away from event
// mode so historical loss counts are never discarded.
func TestReloadSyslogStandaloneEventModePreservesRetiredCounts19508(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security.log")
	er := logging.NewEventReader(nil, nil)

	lw, err := logging.NewLocalLogWriter(logging.LocalLogConfig{Path: path})
	if err != nil {
		t.Fatalf("NewLocalLogWriter: %v", err)
	}
	er.SetLocalWriters([]*logging.LocalLogWriter{lw})
	_ = lw.Close()
	_ = lw.Send(logging.SyslogInfo, "drop-1")
	_ = lw.Send(logging.SyslogInfo, "drop-2")

	c := &CLI{eventReader: er}
	c.reloadSyslog(&config.Config{}) // stream mode clears local writers

	stats := er.LocalLogStats()
	if len(stats) != 1 || stats[0].Path != path || stats[0].DroppedWrites != 2 {
		t.Fatalf("LocalLogStats after standalone stream-mode reload = %+v, want DroppedWrites=2 for %q", stats, path)
	}
}
