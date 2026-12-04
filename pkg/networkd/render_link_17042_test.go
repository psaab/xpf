package networkd

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestRenderLinkParity17042 pins #17042 (R4-Q43-01): RenderLink is the
// single .link renderer, so its output must be byte-identical to
// generateLink for the equivalent InterfaceConfig — including the full
// property set (MTUBytes/BitsPerSecond/Duplex/Description) the daemon's
// old stripped copies dropped.
func TestRenderLinkParity17042(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec LinkSpec
		ifc  InterfaceConfig
	}{
		{
			name: "original-name full properties",
			spec: LinkSpec{Name: "ge-0-0-1", OriginalName: "enp8s0", MTU: 9000, Speed: "10g", Duplex: "full", Description: "reth member"},
			ifc:  InterfaceConfig{Name: "ge-0-0-1", OriginalName: "enp8s0", MACAddress: "52:54:00:aa:bb:cc", MTU: 9000, Speed: "10g", Duplex: "full", Description: "reth member"},
		},
		{
			name: "mac form",
			spec: LinkSpec{Name: "trust0", MACAddress: "52:54:00:aa:bb:cc"},
			ifc:  InterfaceConfig{Name: "trust0", MACAddress: "52:54:00:aa:bb:cc"},
		},
		{
			name: "auto duplex",
			spec: LinkSpec{Name: "ge-0-0-2", OriginalName: "enp9s0", Duplex: "auto"},
			ifc:  InterfaceConfig{Name: "ge-0-0-2", OriginalName: "enp9s0", MACAddress: "52:54:00:aa:bb:cd", Duplex: "auto"},
		},
		{
			name: "boot minimal",
			spec: LinkSpec{Name: "ge-0-0-3", OriginalName: "enp9s0"},
			ifc:  InterfaceConfig{Name: "ge-0-0-3", OriginalName: "enp9s0", MACAddress: "52:54:00:aa:bb:ce"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RenderLink(tc.spec)
			if err != nil {
				t.Fatalf("RenderLink(%+v): %v", tc.spec, err)
			}
			want := New().generateLink(tc.ifc)
			if got != want {
				t.Fatalf("RenderLink != generateLink:\n got=%q\nwant=%q", got, want)
			}
		})
	}
	// The full-property rendering carries the fields the daemon copies lost.
	got, err := RenderLink(LinkSpec{Name: "ge-0-0-1", OriginalName: "enp8s0", MTU: 9000, Speed: "10g", Duplex: "full"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MTUBytes=9000\n", "BitsPerSecond=10000000000\n", "Duplex=full\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("RenderLink missing %q:\n%s", want, got)
		}
	}
}

// TestRenderLinkRefusals17042 pins the single guard ladder: both slots,
// glob, negation, confinement and the neither-match refusal.
func TestRenderLinkRefusals17042(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec LinkSpec
		want string
	}{
		{"space target", LinkSpec{Name: "ge 0", OriginalName: "enp9s0"}, "#9886"},
		{"glob target", LinkSpec{Name: "ge*", OriginalName: "enp9s0"}, "#10089"},
		{"negated target", LinkSpec{Name: "!ge-0-0-3", OriginalName: "enp9s0"}, "#15079"},
		{"slash target", LinkSpec{Name: "ge/0", OriginalName: "enp9s0"}, "#9494"},
		{"space original", LinkSpec{Name: "ge-0-0-3", OriginalName: "enp 9s0"}, "#9886"},
		{"glob original", LinkSpec{Name: "ge-0-0-3", OriginalName: "enp*"}, "#10089"},
		{"negated original", LinkSpec{Name: "ge-0-0-3", OriginalName: "!enp9s0"}, "#15079"},
		{"neither match", LinkSpec{Name: "ge-0-0-3"}, "#17042"},
		{"unsafe mac", LinkSpec{Name: "ge-0-0-3", MACAddress: "52:54:00:aa:bb:cc junk"}, "#10718"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RenderLink(tc.spec)
			if err == nil || got != "" {
				t.Fatalf("RenderLink(%+v) = (%q, %v), want refusal", tc.spec, got, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q must mention %q", err, tc.want)
			}
		})
	}
}

// TestWriteUnitIfChanged17042 pins the exported read-compare-write: the
// path is built from FilePrefix, unchanged content reports changed=false,
// and a blocked path fails closed (#2987).
//
// #19006: capture slog.Default() for the duration of this test so the
// expected fail-closed WARN from the blocked-directory case below does not
// print a raw `rename .../.10-xpf-ge-0-0-4.link.tmp-... .../10-xpf-ge-0-0-4.link:
// file exists` line to package stderr. Because this file sorts last in
// pkg/networkd, an uncaptured WARN landed directly above `FAIL` whenever an
// unrelated earlier test failed in a non-verbose `go test ./pkg/networkd`
// run, making a passing negative check look like a temp-file rename failure.
func TestWriteUnitIfChanged17042(t *testing.T) {
	var logBuf bytes.Buffer
	prevLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prevLog) })

	dir := t.TempDir()
	changed, err := WriteUnitIfChanged(dir, "ge-0-0-3", ".link", "body\n")
	if err != nil || !changed {
		t.Fatalf("first WriteUnitIfChanged = (%v, %v), want (true, nil)", changed, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, FilePrefix+"ge-0-0-3.link"))
	if err != nil || string(data) != "body\n" {
		t.Fatalf("written file = (%q, %v)", data, err)
	}
	changed, err = WriteUnitIfChanged(dir, "ge-0-0-3", ".link", "body\n")
	if err != nil || changed {
		t.Fatalf("identical WriteUnitIfChanged = (%v, %v), want (false, nil)", changed, err)
	}
	changed, err = WriteUnitIfChanged(dir, "ge-0-0-3", ".link", "other\n")
	if err != nil || !changed {
		t.Fatalf("changed WriteUnitIfChanged = (%v, %v), want (true, nil)", changed, err)
	}
	if _, err := WriteUnitIfChanged(dir, "ge/0", ".link", "x"); err == nil {
		t.Error("slash name must be refused (#9494 confinement)")
	}
	// Blocked path: a directory where the file belongs fails closed.
	// On Unix, Go's os.Rename explicitly returns syscall.EEXIST (os.ErrExist)
	// when the destination is an existing directory (os/file_unix.go), while
	// fsatomic.WriteFileAtomic cleans up its random-suffix temp file (#19006).
	blockedPath := filepath.Join(dir, FilePrefix+"ge-0-0-4.link")
	if err := os.Mkdir(blockedPath, 0o755); err != nil {
		t.Fatal(err)
	}
	changed, err = WriteUnitIfChanged(dir, "ge-0-0-4", ".link", "x")
	if err == nil || changed {
		t.Fatalf("blocked WriteUnitIfChanged = (%v, %v), want (false, error)", changed, err)
	}
	if !errors.Is(err, os.ErrExist) {
		t.Errorf("blocked WriteUnitIfChanged error = %v, want errors.Is(_, os.ErrExist)", err)
	}
	if !strings.Contains(err.Error(), "write .link") {
		t.Errorf("blocked WriteUnitIfChanged error = %q, want \"write .link\" prefix", err.Error())
	}
	if fi, statErr := os.Stat(blockedPath); statErr != nil || !fi.IsDir() {
		t.Errorf("blocking directory was altered: fi=%v err=%v", fi, statErr)
	}
	if temps, globErr := filepath.Glob(filepath.Join(dir, ".*.tmp-*")); globErr != nil || len(temps) != 0 {
		t.Errorf("leaked temp files after blocked rename: temps=%v err=%v", temps, globErr)
	}
	if !strings.Contains(logBuf.String(), "failed to write networkd file") ||
		!strings.Contains(logBuf.String(), FilePrefix+"ge-0-0-4.link") {
		t.Errorf("expected slog WARN for blocked path, got: %q", logBuf.String())
	}
}

// TestWriteUnitIfChangedConcurrentWriters19006 pins #19006: concurrent
// WriteUnitIfChanged calls targeting the same .link file in the same
// directory never collide on temp-file names (fsatomic uses os.CreateTemp
// with a random suffix, not PID) and never fail atomic replacement with
// file exists, leaving zero leaked temp files and a non-torn final body.
func TestWriteUnitIfChangedConcurrentWriters19006(t *testing.T) {
	prevLog := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(prevLog) })

	dir := t.TempDir()
	const (
		workers = 16
		iters   = 25
		bodyA   = "[Match]\nOriginalName=enp8s0\n\n[Link]\nName=ge-0-0-4\nMTUBytes=1500\n"
		bodyB   = "[Match]\nOriginalName=enp8s0\n\n[Link]\nName=ge-0-0-4\nMTUBytes=9000\n"
	)

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for i := 0; i < iters; i++ {
				body := bodyA
				if (id+i)%2 == 1 {
					body = bodyB
				}
				if _, err := WriteUnitIfChanged(dir, "ge-0-0-4", ".link", body); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()

	if len(errs) != 0 {
		t.Fatalf("concurrent WriteUnitIfChanged produced %d error(s), first: %v", len(errs), errs[0])
	}
	data, err := os.ReadFile(filepath.Join(dir, FilePrefix+"ge-0-0-4.link"))
	if err != nil {
		t.Fatalf("read final .link file: %v", err)
	}
	if string(data) != bodyA && string(data) != bodyB {
		t.Fatalf("final .link file has torn/unexpected content: %q", string(data))
	}
	if temps, err := filepath.Glob(filepath.Join(dir, ".*.tmp-*")); err != nil || len(temps) != 0 {
		t.Fatalf("leaked temp files after concurrent writes: temps=%v err=%v", temps, err)
	}
}
