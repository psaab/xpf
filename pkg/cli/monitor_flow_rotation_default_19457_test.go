package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

// #19457: console `monitor security flow file <name>` without explicit `size`
// (or `files`) left fileSize==0 and files==0, which permanently disabled
// rotation in traceWriter.writeLine and wrote an unbounded trace file until
// ENOSPC while the persistent traceoptions twin (logging.NewTraceWriter)
// defaulted unset values to 10 MiB x 3. These tests pin the bounded defaults,
// explicit override/rejection behavior, live default-cap rotation, status
// display, and cmdtree help parity.

func TestMonitorFlowState_DefaultsMatchTraceoptions_19457(t *testing.T) {
	s := newMonitorFlowState()
	if s.fileSize != config.FlowTraceDefaultFileSize {
		t.Fatalf("default fileSize = %d, want %d (10 MiB)", s.fileSize, config.FlowTraceDefaultFileSize)
	}
	if s.files != config.FlowTraceDefaultFileCount {
		t.Fatalf("default files = %d, want %d", s.files, config.FlowTraceDefaultFileCount)
	}
}

func TestHandleMonitorSecurityFlowFile_DefaultsAndOverrides_19457(t *testing.T) {
	t.Run("bare filename gets bounded 10 MiB x 3 defaults", func(t *testing.T) {
		c := &CLI{}
		if err := c.handleMonitorSecurityFlowFile([]string{"trace"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if c.monitorFlow.filename != "trace" {
			t.Fatalf("filename = %q, want %q", c.monitorFlow.filename, "trace")
		}
		if c.monitorFlow.fileSize != config.FlowTraceDefaultFileSize {
			t.Fatalf("fileSize = %d, want %d (must not default to 0/unbounded)", c.monitorFlow.fileSize, config.FlowTraceDefaultFileSize)
		}
		if c.monitorFlow.files != config.FlowTraceDefaultFileCount {
			t.Fatalf("files = %d, want %d", c.monitorFlow.files, config.FlowTraceDefaultFileCount)
		}
	})

	t.Run("files without size retains 10 MiB default size", func(t *testing.T) {
		c := &CLI{}
		if err := c.handleMonitorSecurityFlowFile([]string{"trace", "files", "5"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if c.monitorFlow.fileSize != config.FlowTraceDefaultFileSize {
			t.Fatalf("fileSize = %d, want %d (omitted size must not disable rotation)", c.monitorFlow.fileSize, config.FlowTraceDefaultFileSize)
		}
		if c.monitorFlow.files != 5 {
			t.Fatalf("files = %d, want 5", c.monitorFlow.files)
		}
	})

	t.Run("size without files retains 3-file default", func(t *testing.T) {
		c := &CLI{}
		if err := c.handleMonitorSecurityFlowFile([]string{"trace", "size", "65536"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if c.monitorFlow.fileSize != 65536 {
			t.Fatalf("fileSize = %d, want 65536", c.monitorFlow.fileSize)
		}
		if c.monitorFlow.files != config.FlowTraceDefaultFileCount {
			t.Fatalf("files = %d, want %d", c.monitorFlow.files, config.FlowTraceDefaultFileCount)
		}
	})

	t.Run("explicit size and files override and persist across rename", func(t *testing.T) {
		c := &CLI{}
		if err := c.handleMonitorSecurityFlowFile([]string{"trace1", "size", "65536", "files", "5"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if c.monitorFlow.fileSize != 65536 || c.monitorFlow.files != 5 {
			t.Fatalf("got size=%d files=%d, want 65536 / 5", c.monitorFlow.fileSize, c.monitorFlow.files)
		}
		if err := c.handleMonitorSecurityFlowFile([]string{"trace2"}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if c.monitorFlow.filename != "trace2" || c.monitorFlow.fileSize != 65536 || c.monitorFlow.files != 5 {
			t.Fatalf("after rename got file=%q size=%d files=%d, want trace2 / 65536 / 5",
				c.monitorFlow.filename, c.monitorFlow.fileSize, c.monitorFlow.files)
		}
	})

	t.Run("zero negative and out-of-range size/files rejected atomically", func(t *testing.T) {
		badCases := [][]string{
			{"trace", "size", "0"},
			{"trace", "size", "-1"},
			{"trace", "size", "10239"},
			{"trace", "size", "1073741825"},
			{"trace", "size", "notanumber"},
			{"trace", "files", "0"},
			{"trace", "files", "1"},
			{"trace", "files", "-3"},
			{"trace", "files", "1001"},
			{"trace", "files", "notanumber"},
		}
		for _, args := range badCases {
			c := &CLI{}
			out := captureStdout(t, func() {
				if err := c.handleMonitorSecurityFlowFile(args); err != nil {
					t.Errorf("handleMonitorSecurityFlowFile(%v) returned err %v", args, err)
				}
			})
			if !strings.Contains(out, "error:") {
				t.Errorf("handleMonitorSecurityFlowFile(%v) output = %q, want error diagnostic", args, out)
			}
			if c.monitorFlow.filename != "" {
				t.Errorf("handleMonitorSecurityFlowFile(%v) committed filename %q on invalid input", args, c.monitorFlow.filename)
			}
			if c.monitorFlow.fileSize != config.FlowTraceDefaultFileSize || c.monitorFlow.files != config.FlowTraceDefaultFileCount {
				t.Errorf("handleMonitorSecurityFlowFile(%v) mutated defaults to size=%d files=%d",
					args, c.monitorFlow.fileSize, c.monitorFlow.files)
			}
		}
	})
}

func TestNewTraceWriter_DefaultsWhenUnset_19457(t *testing.T) {
	dir := t.TempDir()
	origDir := traceLogDir
	traceLogDir = dir
	defer func() { traceLogDir = origDir }()

	tests := []struct {
		name      string
		inSize    int64
		inFiles   int
		wantSize  int64
		wantFiles int
	}{
		{"zero_zero", 0, 0, config.FlowTraceDefaultFileSize, config.FlowTraceDefaultFileCount},
		{"negative_negative", -100, -5, config.FlowTraceDefaultFileSize, config.FlowTraceDefaultFileCount},
		{"zero_size_explicit_files", 0, 5, config.FlowTraceDefaultFileSize, 5},
		{"explicit_size_zero_files", 65536, 0, 65536, config.FlowTraceDefaultFileCount},
		{"submin_files_floored", 65536, 1, 65536, config.FlowTraceMinFileCount},
		{"above_max_clamped", 2 * config.FlowTraceMaxFileSize, 5000, config.FlowTraceMaxFileSize, config.FlowTraceMaxFileCount},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, _, err := openTraceFile(tc.name)
			if err != nil {
				t.Fatalf("openTraceFile(%q): %v", tc.name, err)
			}
			w := newTraceWriter(tc.name, f, tc.inSize, tc.inFiles)
			defer w.close()
			if w.maxSize != tc.wantSize {
				t.Fatalf("newTraceWriter(%d, %d).maxSize = %d, want %d", tc.inSize, tc.inFiles, w.maxSize, tc.wantSize)
			}
			if w.maxFiles != tc.wantFiles {
				t.Fatalf("newTraceWriter(%d, %d).maxFiles = %d, want %d", tc.inSize, tc.inFiles, w.maxFiles, tc.wantFiles)
			}
		})
	}
}

// TestMonitorFlowStart_DefaultRotationRotatesAndCapsAtThreeFiles_19457 drives
// the live console command path `monitor security flow file <name>` (omitting
// `size` and `files`) + `filter` + `start` against a trace file pre-positioned
// 10 bytes below the 10 MiB default cap, with pre-existing .1 and .2 archives.
// Publishing a single matching event must roll the active file into .1, shift
// the prior .1 into .2, drop the prior .2 (enforcing the 3-file default cap),
// and write the new event into a fresh active file.
//
// RED-on-revert: without bounded defaults, maxSize==0 disables rotation and the
// active file grows past 10 MiB while .1/.2 remain untouched; if only size were
// defaulted while files remained 0 (clamped to 2), prior .1 would be deleted
// instead of shifted to .2.
func TestMonitorFlowStart_DefaultRotationRotatesAndCapsAtThreeFiles_19457(t *testing.T) {
	dir := t.TempDir()
	origDir := traceLogDir
	traceLogDir = dir
	defer func() { traceLogDir = origDir }()

	const name = "trace"
	base := filepath.Join(dir, name)
	const preSeedSize = int64(config.FlowTraceDefaultFileSize) - 10

	// Sparse pre-seed keeps the test fast (<1ms, zero data blocks) while making
	// f.Stat().Size() equal to 10 MiB - 10 so the first event line crosses the
	// real 10 MiB default threshold.
	f, err := os.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create pre-seed trace file: %v", err)
	}
	if err := f.Truncate(preSeedSize); err != nil {
		f.Close()
		t.Fatalf("truncate pre-seed trace file: %v", err)
	}
	f.Close()

	if err := os.WriteFile(base+".1", []byte("gen1-archive\n"), 0o600); err != nil {
		t.Fatalf("seed .1 archive: %v", err)
	}
	if err := os.WriteFile(base+".2", []byte("gen2-oldest\n"), 0o600); err != nil {
		t.Fatalf("seed .2 archive: %v", err)
	}

	eb := logging.NewEventBuffer(64)
	c := &CLI{eventBuf: eb}
	if err := c.handleMonitorSecurityFlowFile([]string{name}); err != nil {
		t.Fatalf("handleMonitorSecurityFlowFile: %v", err)
	}
	if err := c.handleMonitorSecurityFlowFilter([]string{"f1", "protocol", "tcp"}); err != nil {
		t.Fatalf("handleMonitorSecurityFlowFilter: %v", err)
	}
	if err := c.handleMonitorSecurityFlowStart(); err != nil {
		t.Fatalf("handleMonitorSecurityFlowStart: %v", err)
	}
	defer func() { _ = c.handleMonitorSecurityFlowStop() }()

	eb.Add(logging.EventRecord{
		Time:        time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		SrcAddr:     "10.0.1.5:1234",
		DstAddr:     "10.0.2.1:80",
		Protocol:    "TCP",
		InZoneName:  "trust",
		OutZoneName: "untrust",
		Action:      "permit",
		PolicyName:  "allow-web",
	})

	const wantLineFragment = "10.0.1.5:1234->10.0.2.1:80"
	deadline := time.Now().Add(5 * time.Second)
	var activeData []byte
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(base)
		if err == nil && strings.Contains(string(data), wantLineFragment) {
			activeData = data
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(activeData) == 0 {
		t.Fatalf("event line %q never appeared in active trace file %s", wantLineFragment, base)
	}

	// Stop the monitor before inspecting archives and before traceLogDir restores.
	if err := c.handleMonitorSecurityFlowStop(); err != nil {
		t.Fatalf("handleMonitorSecurityFlowStop: %v", err)
	}

	// Active file must be freshly rotated (small), not appended onto the 10 MiB seed.
	if int64(len(activeData)) >= 1024 {
		t.Fatalf("active trace file size = %d bytes (expected fresh rotated file < 1024 bytes; rotation did not fire at 10 MiB default)", len(activeData))
	}

	// .1 must be the rolled 10 MiB - 10 pre-seeded active file.
	fi1, err := os.Stat(base + ".1")
	if err != nil {
		t.Fatalf("stat %s.1: %v", base, err)
	}
	if fi1.Size() != preSeedSize {
		t.Fatalf("%s.1 size = %d, want %d (old active file was not rolled to .1)", base, fi1.Size(), preSeedSize)
	}

	// .2 must hold the shifted prior .1 archive (proving default files == 3, not 2).
	gen2Data, err := os.ReadFile(base + ".2")
	if err != nil {
		t.Fatalf("read %s.2: %v", base, err)
	}
	if string(gen2Data) != "gen1-archive\n" {
		t.Fatalf("%s.2 = %q, want %q (default 3-file retention did not shift .1 -> .2)", base, string(gen2Data), "gen1-archive\n")
	}

	// .3 must NOT exist (3 total generations: active + .1 + .2).
	if _, err := os.Stat(base + ".3"); !os.IsNotExist(err) {
		t.Fatalf("%s.3 exists (err=%v); default 3-file cap not enforced", base, err)
	}
}

// TestMonitorFlowStart_ZeroStructStateStillRotates_19457 pins defense-in-depth:
// even if a caller populates monitorFlowState with zero fileSize/files directly
// (bypassing newMonitorFlowState and handleMonitorSecurityFlowFile),
// handleMonitorSecurityFlowStart + newTraceWriter still enforce the 10 MiB x 3
// default cap and rotate rather than writing unboundedly.
func TestMonitorFlowStart_ZeroStructStateStillRotates_19457(t *testing.T) {
	dir := t.TempDir()
	origDir := traceLogDir
	traceLogDir = dir
	defer func() { traceLogDir = origDir }()

	const name = "zero-state-trace"
	base := filepath.Join(dir, name)
	const preSeedSize = int64(config.FlowTraceDefaultFileSize) - 10

	f, err := os.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create pre-seed file: %v", err)
	}
	if err := f.Truncate(preSeedSize); err != nil {
		f.Close()
		t.Fatalf("truncate pre-seed file: %v", err)
	}
	f.Close()

	eb := logging.NewEventBuffer(64)
	c := &CLI{
		eventBuf: eb,
		monitorFlow: &monitorFlowState{
			filename: name,
			// fileSize: 0, files: 0 deliberately unset
			filters: map[string]*monitorFlowFilter{
				"f1": {Name: "f1", Protocol: "tcp"},
			},
		},
	}
	if err := c.handleMonitorSecurityFlowStart(); err != nil {
		t.Fatalf("handleMonitorSecurityFlowStart: %v", err)
	}
	defer func() { _ = c.handleMonitorSecurityFlowStop() }()

	eb.Add(logging.EventRecord{
		Time:        time.Date(2026, 12, 6, 12, 0, 1, 0, time.UTC),
		SrcAddr:     "10.0.3.5:5555",
		DstAddr:     "10.0.4.1:443",
		Protocol:    "TCP",
		InZoneName:  "trust",
		OutZoneName: "untrust",
		Action:      "permit",
		PolicyName:  "allow-https",
	})

	const wantLineFragment = "10.0.3.5:5555->10.0.4.1:443"
	deadline := time.Now().Add(5 * time.Second)
	var activeData []byte
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(base)
		if err == nil && strings.Contains(string(data), wantLineFragment) {
			activeData = data
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(activeData) == 0 {
		t.Fatalf("event line %q never appeared in %s", wantLineFragment, base)
	}
	if err := c.handleMonitorSecurityFlowStop(); err != nil {
		t.Fatalf("handleMonitorSecurityFlowStop: %v", err)
	}
	if int64(len(activeData)) >= 1024 {
		t.Fatalf("active file size = %d, want rotated small file < 1024 bytes", len(activeData))
	}
	if fi1, err := os.Stat(base + ".1"); err != nil || fi1.Size() != preSeedSize {
		t.Fatalf("expected rolled %s.1 of size %d, got fi=%v err=%v", base, preSeedSize, fi1, err)
	}
}

func TestShowMonitorSecurityFlow_DisplaysRotationCaps_19457(t *testing.T) {
	c := &CLI{}
	if err := c.handleMonitorSecurityFlowFile([]string{"trace"}); err != nil {
		t.Fatalf("handleMonitorSecurityFlowFile default: %v", err)
	}
	outDefault := captureStdout(t, func() {
		if err := c.showMonitorSecurityFlow(); err != nil {
			t.Errorf("showMonitorSecurityFlow default: %v", err)
		}
	})
	wantDefaultSize := fmt.Sprintf("Monitor security flow trace size: %d bytes", config.FlowTraceDefaultFileSize)
	wantDefaultFiles := fmt.Sprintf("Monitor security flow trace files: %d", config.FlowTraceDefaultFileCount)
	if !strings.Contains(outDefault, wantDefaultSize) {
		t.Errorf("show output missing default size %q:\n%s", wantDefaultSize, outDefault)
	}
	if !strings.Contains(outDefault, wantDefaultFiles) {
		t.Errorf("show output missing default files %q:\n%s", wantDefaultFiles, outDefault)
	}

	if err := c.handleMonitorSecurityFlowFile([]string{"trace", "size", "65536", "files", "7"}); err != nil {
		t.Fatalf("handleMonitorSecurityFlowFile explicit: %v", err)
	}
	outExplicit := captureStdout(t, func() {
		if err := c.showMonitorSecurityFlow(); err != nil {
			t.Errorf("showMonitorSecurityFlow explicit: %v", err)
		}
	})
	if !strings.Contains(outExplicit, "Monitor security flow trace size: 65536 bytes") {
		t.Errorf("show output missing explicit size:\n%s", outExplicit)
	}
	if !strings.Contains(outExplicit, "Monitor security flow trace files: 7") {
		t.Errorf("show output missing explicit files:\n%s", outExplicit)
	}

	// Verify cmdtree help advertises the bounded defaults matching traceoptions.
	fileNode := cmdtree.OperationalTree["monitor"].Children["security"].Children["flow"].Children["file"]
	if sizeDesc := fileNode.Children["size"].Desc; !strings.Contains(sizeDesc, "default 10485760") {
		t.Errorf("cmdtree monitor security flow file size Desc = %q, want default 10485760", sizeDesc)
	}
	if filesDesc := fileNode.Children["files"].Desc; !strings.Contains(filesDesc, "default 3") {
		t.Errorf("cmdtree monitor security flow file files Desc = %q, want default 3", filesDesc)
	}
}
