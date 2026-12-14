package userspace

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestEmitNATLogInterimPagedStreamsAllPagesAndGuardsExpiry19749(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	const totalBlocks = 5000
	var (
		mu               sync.Mutex
		expireAfterFirst bool
		reqs             []ControlRequest
	)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var req ControlRequest
				if err := json.NewDecoder(conn).Decode(&req); err != nil {
					return
				}
				mu.Lock()
				reqs = append(reqs, req)
				exp := expireAfterFirst
				mu.Unlock()

				if req.Type != "nat_log_interim" {
					_ = json.NewEncoder(conn).Encode(ControlResponse{OK: true})
					return
				}
				if exp && req.NATLogInterimCursor > 0 {
					// Simulate snapshot TTL expiry mid-paging.
					_ = json.NewEncoder(conn).Encode(ControlResponse{
						OK:                true,
						NATLogInterimMore: false,
					})
					return
				}
				limit := int(req.NATLogInterimLimit)
				if limit == 0 || limit > natLogInterimPageLimit {
					limit = natLogInterimPageLimit
				}
				start := int(req.NATLogInterimCursor)
				end := start + limit
				if end > totalBlocks {
					end = totalBlocks
				}
				events := make([]NATLogEventWire, 0, end-start)
				for i := start; i < end; i++ {
					events = append(events, NATLogEventWire{
						Kind:         "block-active",
						PoolName:     "cgnat-pba",
						SubscriberIP: fmt.Sprintf("10.0.%d.%d", (i>>8)&0xff, i&0xff),
						ExternalIP:   "198.51.100.1",
						PortLow:      uint16(1024 + i),
						PortHigh:     uint16(1024 + i),
						TimestampNS:  1_765_750_000_000_000_000,
					})
				}
				more := end < totalBlocks
				var next uint32
				if more {
					next = uint32(end)
				}
				_ = json.NewEncoder(conn).Encode(ControlResponse{
					OK:                      true,
					NATLogEvents:            events,
					NATLogEmitted:           totalBlocks,
					NATLogInterimMore:       more,
					NATLogInterimNextCursor: next,
				})
			}()
		}
	}()

	m := New()
	m.cfg.ControlSocket = sockPath
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}

	seenPorts := make(map[uint16]struct{}, totalBlocks)
	pages := 0
	emitted, dropped, err := m.EmitNATLogInterimPaged(func(page []NATLogEventWire) error {
		pages++
		if len(page) > natLogInterimPageLimit {
			t.Fatalf("page %d exceeded limit: %d > %d", pages, len(page), natLogInterimPageLimit)
		}
		for _, ev := range page {
			if _, dup := seenPorts[ev.PortLow]; dup {
				t.Fatalf("duplicate port %d on page %d", ev.PortLow, pages)
			}
			seenPorts[ev.PortLow] = struct{}{}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("EmitNATLogInterimPaged failed: %v", err)
	}
	if pages != 3 {
		t.Fatalf("expected 3 pages (2048 + 2048 + 904), got %d", pages)
	}
	if len(seenPorts) != totalBlocks {
		t.Fatalf("covered %d unique blocks, want %d", len(seenPorts), totalBlocks)
	}
	if emitted != totalBlocks || dropped != 0 {
		t.Fatalf("counters = (%d, %d), want (%d, 0)", emitted, dropped, totalBlocks)
	}

	mu.Lock()
	if len(reqs) != 3 || reqs[0].NATLogInterimCursor != 0 || reqs[1].NATLogInterimCursor != 2048 || reqs[2].NATLogInterimCursor != 4096 {
		mu.Unlock()
		t.Fatalf("unexpected paging cursors: %+v", reqs)
	}
	expireAfterFirst = true
	mu.Unlock()

	if _, _, err := m.EmitNATLogInterimPaged(func([]NATLogEventWire) error { return nil }); err == nil {
		t.Fatal("expected error when mid-paging continuation returns empty due to snapshot expiry")
	}
}
