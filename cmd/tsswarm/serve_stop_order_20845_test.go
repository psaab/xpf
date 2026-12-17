package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/tailscale"
)

type lineNotifyingBuffer20845 struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	written chan string
}

func newLineNotifyingBuffer20845() *lineNotifyingBuffer20845 {
	return &lineNotifyingBuffer20845{written: make(chan string, 16)}
}

func (b *lineNotifyingBuffer20845) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	b.written <- string(p)
	return n, err
}

func (b *lineNotifyingBuffer20845) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRunServeJoinsSinkReadersBeforePrintingTotal20845(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readerPaused := make(chan struct{})
	releaseReader := make(chan struct{})
	var readerExited atomic.Bool
	var stopCalls atomic.Int32
	var counter atomic.Uint64
	var wg sync.WaitGroup

	startSink := func(runCtx context.Context, listenAddr string) (string, *atomic.Uint64, func(), error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer readerExited.Store(true)
			// Simulate a reader that already completed a 4096-byte Read and was
			// descheduled right before counter.Add when serve was cancelled.
			close(readerPaused)
			<-releaseReader
			counter.Add(4096)
		}()
		stop := func() {
			stopCalls.Add(1)
			wg.Wait()
		}
		return "127.0.0.1:9001", &counter, stop, nil
	}

	out := newLineNotifyingBuffer20845()
	doneErr := make(chan error, 1)
	go func() {
		doneErr <- runServe(ctx, ":9001", out, startSink)
	}()

	select {
	case line := <-out.written:
		if !strings.Contains(line, "tsswarm sink listening on 127.0.0.1:9001") {
			t.Fatalf("unexpected listening line: %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runServe did not print listening banner")
	}

	<-readerPaused
	cancel()

	// While the reader is still paused before counter.Add, runServe must wait
	// in stop() and MUST NOT emit the final total line prematurely.
	select {
	case premature := <-out.written:
		t.Fatalf("runServe printed final output before reader exited: %q", premature)
	case <-time.After(50 * time.Millisecond):
	}
	if readerExited.Load() {
		t.Fatal("paused reader unexpectedly exited before release")
	}

	close(releaseReader)

	var finalLine string
	select {
	case finalLine = <-out.written:
	case <-time.After(2 * time.Second):
		t.Fatal("runServe did not print final total after releasing reader")
	}
	if !readerExited.Load() {
		t.Fatal("final total line was printed before reader exited")
	}
	if err := <-doneErr; err != nil {
		t.Fatalf("runServe returned error: %v", err)
	}
	if finalLine != "tsswarm sink total bytes received: 4096\n" {
		t.Fatalf("final total line = %q, want 4096 bytes", finalLine)
	}
	if got := stopCalls.Load(); got != 1 {
		t.Fatalf("stop invoked %d times, want exactly 1 (idempotent)", got)
	}
}

func TestRunServeDeferredStopIdempotentOnWriteError20845(t *testing.T) {
	var stopCalls atomic.Int32
	var counter atomic.Uint64
	wantErr := errors.New("stdout broken pipe")

	err := runServe(context.Background(), ":9001", errWriter{err: wantErr}, func(context.Context, string) (string, *atomic.Uint64, func(), error) {
		return "127.0.0.1:9001", &counter, func() { stopCalls.Add(1) }, nil
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("runServe write error = %v, want %v", err, wantErr)
	}
	if got := stopCalls.Load(); got != 1 {
		t.Fatalf("deferred stop invoked %d times on early exit, want 1", got)
	}
}

func TestRunServeRealSinkClosesIdleConnPromptly20845(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	out := newLineNotifyingBuffer20845()
	doneErr := make(chan error, 1)
	go func() {
		doneErr <- runServe(ctx, "127.0.0.1:0", out, tailscale.RunCountingSink)
	}()

	var listenLine string
	select {
	case listenLine = <-out.written:
	case <-time.After(2 * time.Second):
		t.Fatal("runServe did not emit listening line")
	}
	const prefix = "tsswarm sink listening on "
	if !strings.HasPrefix(listenLine, prefix) {
		t.Fatalf("unexpected listening line %q", listenLine)
	}
	addr := strings.TrimSpace(strings.TrimPrefix(listenLine, prefix))

	// Open an idle connection and a data connection against the real sink.
	idleConn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial idle conn: %v", err)
	}
	defer idleConn.Close()

	dataConn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial data conn: %v", err)
	}
	payload := bytes.Repeat([]byte("a"), 1024)
	if _, err := dataConn.Write(payload); err != nil {
		_ = dataConn.Close()
		t.Fatalf("write payload: %v", err)
	}
	_ = dataConn.Close()

	// Wait briefly for the closed data conn to be read before cancelling.
	idleDone := make(chan error, 1)
	go func() {
		_ = idleConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		_, rerr := idleConn.Read(b[:])
		idleDone <- rerr
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case rerr := <-idleDone:
		if rerr == nil {
			t.Fatal("expected idle connection to close on serve cancellation")
		}
		if !errors.Is(rerr, io.EOF) && !errors.Is(rerr, net.ErrClosed) {
			// Connection reset is also acceptable when peer closes an idle TCP socket.
			var ne net.Error
			if errors.As(rerr, &ne) && ne.Timeout() {
				t.Fatalf("idle connection timed out instead of closing promptly: %v", rerr)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle connection did not close promptly after serve cancellation")
	}

	select {
	case err := <-doneErr:
		if err != nil {
			t.Fatalf("runServe returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runServe did not exit promptly after cancellation")
	}
	if !strings.Contains(out.String(), "tsswarm sink total bytes received: 1024\n") {
		t.Fatalf("unexpected serve output: %q", out.String())
	}
}
