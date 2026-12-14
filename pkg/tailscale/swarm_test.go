package tailscale

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSwarmResultMarshalJSONHandlesNonFiniteSpread19623(t *testing.T) {
	res := &SwarmResult{
		Nodes:       2,
		DurationSec: 0.1,
		SlowestGbps: 0,
		FastestGbps: 1.5,
		Spread:      math.Inf(1),
		PerNode: []SwarmNodeResult{
			{Hostname: "swarm-0", BytesSent: 0, Gbps: 0},
			{Hostname: "swarm-1", BytesSent: 1000, Gbps: 1.5},
		},
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("Marshal(SwarmResult with +Inf spread) failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal encoded JSON failed: %v (raw=%s)", err, string(raw))
	}
	if v, ok := decoded["spread"]; !ok || v != nil {
		t.Fatalf("expected JSON spread=null for +Inf, got present=%v val=%v (raw=%s)", ok, v, string(raw))
	}

	finite := &SwarmResult{Nodes: 1, Spread: 1.25}
	rawFinite, err := json.Marshal(finite)
	if err != nil {
		t.Fatalf("Marshal(finite) failed: %v", err)
	}
	var decodedFinite map[string]any
	if err := json.Unmarshal(rawFinite, &decodedFinite); err != nil {
		t.Fatalf("Unmarshal finite failed: %v", err)
	}
	if got, ok := decodedFinite["spread"].(float64); !ok || got != 1.25 {
		t.Fatalf("expected JSON spread=1.25, got %v", decodedFinite["spread"])
	}
}

func TestRunSwarmRejectsZeroByteParticipant19623(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1ns measurement window expires before streaming writes can complete.
	res, err := RunSwarm(ctx, SwarmConfig{
		Nodes:         2,
		Prefix:        "zerobyte",
		Duration:      time.Nanosecond,
		UpConcurrency: 2,
		PayloadBytes:  1024,
	})
	if err == nil && res != nil && res.SlowestGbps == 0 {
		t.Fatalf("RunSwarm returned zero-rate participant without error: %+v", res)
	}
}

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

func TestRunSwarmDeterministicZeroByteFailsClosed19623(t *testing.T) {
	// A listener that accepts connections and closes immediately before any
	// measurement data can be acknowledged guarantees a deterministic 0-byte
	// participant with zero timing flakiness.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := RunSwarm(ctx, SwarmConfig{
		TargetAddr:    ln.Addr().String(),
		Nodes:         2,
		Prefix:        "stalled-zero",
		Duration:      200 * time.Millisecond,
		UpConcurrency: 2,
		PayloadBytes:  4096,
	})
	if err == nil {
		t.Fatalf("expected deterministic zero-byte/reset failure, got nil err and res=%+v", res)
	}
}
