package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/frr"
)

type fakeStreamingBGPVtyshExec20794 struct {
	frr.RecordingExecutor
	streamFn func(ctx context.Context, cmd string) (io.ReadCloser, func() error, error)
}

func (f *fakeStreamingBGPVtyshExec20794) Vtysh(context.Context, string) (string, error) {
	return "", errors.New("buffered Vtysh must not be called by local show protocols bgp routes")
}

func (f *fakeStreamingBGPVtyshExec20794) VtyshStream(ctx context.Context, cmd string) (io.ReadCloser, func() error, error) {
	return f.streamFn(ctx, cmd)
}

type notifyWriter20794 struct {
	buf       bytes.Buffer
	onWrite   func(p []byte) error
	failAfter int
	writes    int
}

func (w *notifyWriter20794) Write(p []byte) (int, error) {
	w.writes++
	if w.failAfter > 0 && w.writes > w.failAfter {
		return 0, errors.New("broken pipe")
	}
	if w.onWrite != nil {
		if err := w.onWrite(p); err != nil {
			return 0, err
		}
	}
	return w.buf.Write(p)
}

func newTwoVRFBGPCLI20794(t *testing.T, exec *fakeStreamingBGPVtyshExec20794) *CLI {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"set protocols bgp local-as 65001",
		"set routing-instances tenant-red instance-type virtual-router",
		"set routing-instances tenant-red protocols bgp local-as 65002",
	} {
		if _, err := store.LoadSet(cmd); err != nil {
			t.Fatalf("LoadSet(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return &CLI{
		store: store,
		frr:   frr.NewForTest(filepath.Join(t.TempDir(), "frr.conf"), exec),
	}
}

func TestShowBGPRoutesStreamsIncrementallyWithAggregateCap20794(t *testing.T) {
	// 1. Streaming proof + aggregate cap across two VRFs:
	// First VRF pauses via io.Pipe until we confirm output already started
	// BEFORE the first VRF closes or the second VRF is queried.
	t.Run("incremental_start_and_aggregate_cap", func(t *testing.T) {
		var secondVRFStarted atomic.Bool
		firstOutputSeen := make(chan struct{})
		firstRowWritten := false

		exec := &fakeStreamingBGPVtyshExec20794{
			streamFn: func(ctx context.Context, cmd string) (io.ReadCloser, func() error, error) {
				if strings.Contains(cmd, "vrf ") {
					secondVRFStarted.Store(true)
					data := strings.Join([]string{
						"   Network          Next Hop            Metric LocPrf Weight Path",
						"*> 10.2.1.0/24      192.0.2.2                0             0 65100 i",
						"*> 10.2.2.0/24      192.0.2.2                0             0 65100 i",
						"*> 10.2.3.0/24      192.0.2.2                0             0 65100 i",
					}, "\n") + "\n"
					return io.NopCloser(strings.NewReader(data)), func() error { return nil }, nil
				}
				pr, pw := io.Pipe()
				go func() {
					_, _ = io.WriteString(pw, "   Network          Next Hop            Metric LocPrf Weight Path\n")
					_, _ = io.WriteString(pw, "*> 10.1.1.0/24      192.0.2.1                0             0 65010 i\n")
					select {
					case <-firstOutputSeen:
					case <-ctx.Done():
						_ = pw.CloseWithError(ctx.Err())
						return
					}
					_, _ = io.WriteString(pw, "*> 10.1.2.0/24      192.0.2.1                0             0 65010 i\n")
					_ = pw.Close()
				}()
				return pr, func() error { return nil }, nil
			},
		}

		c := newTwoVRFBGPCLI20794(t, exec)
		w := &notifyWriter20794{}
		w.onWrite = func(p []byte) error {
			if !firstRowWritten && strings.Contains(string(p), "10.1.1.0/24") {
				firstRowWritten = true
				if secondVRFStarted.Load() {
					t.Errorf("second VRF queried before first VRF emitted its first route")
				}
				close(firstOutputSeen)
			}
			return nil
		}

		if err := c.showBGPRoutesStream(w, 3); err != nil {
			t.Fatalf("showBGPRoutesStream(cap=3): %v", err)
		}
		if !firstRowWritten {
			t.Fatalf("expected incremental output during first VRF stream")
		}
		out := w.buf.String()
		for _, want := range []string{"10.1.1.0/24", "10.1.2.0/24", "10.2.1.0/24", "... truncated: showing 3 BGP routes (limit 3)"} {
			if !strings.Contains(out, want) {
				t.Fatalf("capped output missing %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "10.2.2.0/24") || strings.Contains(out, "10.2.3.0/24") {
			t.Fatalf("aggregate cap=3 leaked extra routes:\n%s", out)
		}
	})

	// 2. Short table control: complete output with zero truncation banner.
	t.Run("short_table_complete", func(t *testing.T) {
		exec := &fakeStreamingBGPVtyshExec20794{
			streamFn: func(_ context.Context, cmd string) (io.ReadCloser, func() error, error) {
				if strings.Contains(cmd, "vrf ") {
					return io.NopCloser(strings.NewReader("*> 10.2.1.0/24 192.0.2.2 0 0 65100 i\n")), func() error { return nil }, nil
				}
				return io.NopCloser(strings.NewReader("*> 10.1.1.0/24 192.0.2.1 0 0 65010 i\n")), func() error { return nil }, nil
			},
		}
		c := newTwoVRFBGPCLI20794(t, exec)
		var buf bytes.Buffer
		if err := c.showBGPRoutesStream(&buf, 10); err != nil {
			t.Fatalf("showBGPRoutesStream(cap=10): %v", err)
		}
		out := buf.String()
		if !strings.Contains(out, "10.1.1.0/24") || !strings.Contains(out, "10.2.1.0/24") {
			t.Fatalf("short table missing routes:\n%s", out)
		}
		if strings.Contains(out, "truncated") {
			t.Fatalf("short table unexpectedly reported truncation:\n%s", out)
		}
	})

	// 3. Early writer termination propagates error and stops remaining VRF queries.
	t.Run("early_write_error_stops_consumption", func(t *testing.T) {
		var secondVRFQueried atomic.Bool
		exec := &fakeStreamingBGPVtyshExec20794{
			streamFn: func(_ context.Context, cmd string) (io.ReadCloser, func() error, error) {
				if strings.Contains(cmd, "vrf ") {
					secondVRFQueried.Store(true)
				}
				return io.NopCloser(strings.NewReader(
					"*> 10.1.1.0/24 192.0.2.1 0 0 65010 i\n*> 10.1.2.0/24 192.0.2.1 0 0 65010 i\n",
				)), func() error { return nil }, nil
			},
		}
		c := newTwoVRFBGPCLI20794(t, exec)
		w := &notifyWriter20794{failAfter: 1} // header succeeds, first row fails
		err := c.showBGPRoutesStream(w, 10)
		if err == nil || !strings.Contains(err.Error(), "broken pipe") {
			t.Fatalf("expected broken pipe write error, got %v", err)
		}
		if secondVRFQueried.Load() {
			t.Fatalf("second VRF was queried after writer terminated early")
		}
	})

	// 4. Partial VRF error preserves healthy routes and prints warning.
	t.Run("partial_vrf_error_warning", func(t *testing.T) {
		exec := &fakeStreamingBGPVtyshExec20794{
			streamFn: func(_ context.Context, cmd string) (io.ReadCloser, func() error, error) {
				if strings.Contains(cmd, "vrf ") {
					return nil, nil, errors.New("vrf unavailable")
				}
				return io.NopCloser(strings.NewReader("*> 10.1.1.0/24 192.0.2.1 0 0 65010 i\n")), func() error { return nil }, nil
			},
		}
		c := newTwoVRFBGPCLI20794(t, exec)
		var buf bytes.Buffer
		if err := c.showBGPRoutesStream(&buf, 10); err != nil {
			t.Fatalf("partial VRF error should warn, not fail: %v", err)
		}
		out := buf.String()
		if !strings.Contains(out, "10.1.1.0/24") || !strings.Contains(out, "warning: partial BGP route display") {
			t.Fatalf("partial error output missing route or warning:\n%s", out)
		}
	})
}
