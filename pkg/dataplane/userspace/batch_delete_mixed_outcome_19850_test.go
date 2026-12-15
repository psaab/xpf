package userspace

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

func startScriptedSessionSocket19850(
	t *testing.T,
	handler func(seq int, conn net.Conn, req ControlRequest),
) (*Manager, *atomic.Int32) {
	t.Helper()
	dir, err := os.MkdirTemp("", "x19850")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "userspace-dp-sessions.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen session socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var count atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			seq := int(count.Add(1))
			go func(seq int, c net.Conn) {
				defer c.Close()
				var req ControlRequest
				if json.NewDecoder(c).Decode(&req) != nil {
					return
				}
				handler(seq, c, req)
			}(seq, conn)
		}
	}()

	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.cfg.ControlSocket = filepath.Join(dir, "control.sock")
	return m, &count
}

func makeScopedV4Keys19850(n int) []dataplane.ScopedSessionKey {
	keys := make([]dataplane.ScopedSessionKey, n)
	for i := range keys {
		keys[i] = dataplane.ScopedSessionKey{
			Key: dataplane.SessionKey{
				SrcIP:    [4]byte{10, 0, byte(i >> 8), byte(i)},
				DstIP:    [4]byte{198, 51, 100, 1},
				SrcPort:  hostToNetwork16(uint16(10000 + i)),
				DstPort:  hostToNetwork16(443),
				Protocol: 6,
			},
			RoutingDomain: 100007,
		}
	}
	return keys
}

func makeScopedV6Keys19850(n int) []dataplane.ScopedSessionKeyV6 {
	keys := make([]dataplane.ScopedSessionKeyV6, n)
	for i := range keys {
		keys[i] = dataplane.ScopedSessionKeyV6{
			Key: dataplane.SessionKeyV6{
				SrcIP:    [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)},
				DstIP:    [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1},
				SrcPort:  hostToNetwork16(uint16(10000 + i)),
				DstPort:  hostToNetwork16(443),
				Protocol: 6,
			},
			RoutingDomain: 100008,
		}
	}
	return keys
}

// #19850: within one 256-request delete chunk, an early application error
// followed by a confirmed delete and then a transport outage must stop chunking
// before chunk 2 while preserving the first diagnostic and exact applied count.
func TestScopedBatchDeleteStopsOnMidChunkOutageAfterAppError19850(t *testing.T) {
	const totalKeys = sessionHelperDeleteChunk + 1 // 257 keys => 2 chunks (256 + 1)
	const refusalMsg = "synced-import-refused:routing-domain-unrecognized"

	t.Run("v4_refusal_success_outage_stops_chunk2", func(t *testing.T) {
		m, count := startScriptedSessionSocket19850(t, func(seq int, c net.Conn, _ ControlRequest) {
			switch seq {
			case 1:
				_ = json.NewEncoder(c).Encode(ControlResponse{OK: false, Error: refusalMsg})
			case 2:
				_ = json.NewEncoder(c).Encode(ControlResponse{OK: true})
			case 3:
				// Drop connection without response => transport failure (errSessionHelperUnreachable).
				return
			default:
				_ = json.NewEncoder(c).Encode(ControlResponse{OK: true})
			}
		})

		keys := makeScopedV4Keys19850(totalKeys)
		var applied []dataplane.ScopedSessionKey
		err := m.deleteHelperSessionsScopedV4Marked(keys, false, false, nil, &applied)
		if err == nil || !strings.Contains(err.Error(), "routing-domain-unrecognized") {
			t.Fatalf("v4 err = %v, want preserved refusal %q", err, refusalMsg)
		}
		if got := count.Load(); got != 3 {
			t.Fatalf("v4 helper saw %d requests, want 3 (must stop before chunk 2 on mid-chunk outage)", got)
		}
		if len(applied) != 1 || applied[0] != keys[1] {
			t.Fatalf("v4 applied = %v, want exactly [%+v]", applied, keys[1])
		}
	})

	t.Run("v6_refusal_success_outage_stops_chunk2", func(t *testing.T) {
		m, count := startScriptedSessionSocket19850(t, func(seq int, c net.Conn, _ ControlRequest) {
			switch seq {
			case 1:
				_ = json.NewEncoder(c).Encode(ControlResponse{OK: false, Error: refusalMsg})
			case 2:
				_ = json.NewEncoder(c).Encode(ControlResponse{OK: true})
			case 3:
				return
			default:
				_ = json.NewEncoder(c).Encode(ControlResponse{OK: true})
			}
		})

		keys := makeScopedV6Keys19850(totalKeys)
		var applied []dataplane.ScopedSessionKeyV6
		err := m.deleteHelperSessionsScopedV6Marked(keys, false, false, nil, &applied)
		if err == nil || !strings.Contains(err.Error(), "routing-domain-unrecognized") {
			t.Fatalf("v6 err = %v, want preserved refusal %q", err, refusalMsg)
		}
		if got := count.Load(); got != 3 {
			t.Fatalf("v6 helper saw %d requests, want 3 (must stop before chunk 2 on mid-chunk outage)", got)
		}
		if len(applied) != 1 || applied[0] != keys[1] {
			t.Fatalf("v6 applied = %v, want exactly [%+v]", applied, keys[1])
		}
	})

	t.Run("v4_and_v6_refusal_alone_continues_to_chunk2", func(t *testing.T) {
		m4, count4 := startScriptedSessionSocket19850(t, func(seq int, c net.Conn, _ ControlRequest) {
			if seq == 1 {
				_ = json.NewEncoder(c).Encode(ControlResponse{OK: false, Error: refusalMsg})
				return
			}
			_ = json.NewEncoder(c).Encode(ControlResponse{OK: true})
		})
		keys4 := makeScopedV4Keys19850(totalKeys)
		var applied4 []dataplane.ScopedSessionKey
		err := m4.deleteHelperSessionsScopedV4Marked(keys4, false, false, nil, &applied4)
		if err == nil || !strings.Contains(err.Error(), "routing-domain-unrecognized") {
			t.Fatalf("v4 refusal-only err = %v, want %q", err, refusalMsg)
		}
		if got := count4.Load(); got != totalKeys {
			t.Fatalf("v4 refusal-only sent %d requests, want %d across both chunks", got, totalKeys)
		}
		if len(applied4) != totalKeys-1 {
			t.Fatalf("v4 refusal-only applied = %d, want %d", len(applied4), totalKeys-1)
		}

		m6, count6 := startScriptedSessionSocket19850(t, func(seq int, c net.Conn, _ ControlRequest) {
			if seq == 1 {
				_ = json.NewEncoder(c).Encode(ControlResponse{OK: false, Error: refusalMsg})
				return
			}
			_ = json.NewEncoder(c).Encode(ControlResponse{OK: true})
		})
		keys6 := makeScopedV6Keys19850(totalKeys)
		var applied6 []dataplane.ScopedSessionKeyV6
		err = m6.deleteHelperSessionsScopedV6Marked(keys6, false, false, nil, &applied6)
		if err == nil || !strings.Contains(err.Error(), "routing-domain-unrecognized") {
			t.Fatalf("v6 refusal-only err = %v, want %q", err, refusalMsg)
		}
		if got := count6.Load(); got != totalKeys {
			t.Fatalf("v6 refusal-only sent %d requests, want %d across both chunks", got, totalKeys)
		}
		if len(applied6) != totalKeys-1 {
			t.Fatalf("v6 refusal-only applied = %d, want %d", len(applied6), totalKeys-1)
		}
	})
}
