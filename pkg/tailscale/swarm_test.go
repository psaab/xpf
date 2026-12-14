package tailscale

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunSwarmFailsClosedOnEarlyStreamTermination19622(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			idx := accepted.Add(1)
			wg.Add(1)
			go func(c net.Conn, id int32) {
				defer wg.Done()
				defer c.Close()
				buf := make([]byte, 4096)
				if id == 1 {
					// Accept one initial write, then abruptly reset/close mid-window.
					_, _ = c.Read(buf)
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					return
				}
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(conn, idx)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := RunSwarm(ctx, SwarmConfig{
		TargetAddr:    ln.Addr().String(),
		Nodes:         4,
		Prefix:        "earlyclose",
		Duration:      600 * time.Millisecond,
		UpConcurrency: 4,
		PayloadBytes:  1024,
	})
	_ = ln.Close()
	wg.Wait()

	if err == nil {
		t.Fatalf("RunSwarm must fail closed when a stream terminates early, got nil err and result %+v", res)
	}
	if res != nil {
		t.Fatalf("RunSwarm must not publish a fairness report on early stream failure, got %+v", res)
	}
}
