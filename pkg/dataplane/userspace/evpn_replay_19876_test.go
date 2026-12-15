package userspace

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

type scriptedEVPNProvider19876 struct {
	mu      sync.Mutex
	entries []routing.EVPNFDBEntry
}

func (p *scriptedEVPNProvider19876) set(entries []routing.EVPNFDBEntry) {
	p.mu.Lock()
	p.entries = append([]routing.EVPNFDBEntry(nil), entries...)
	p.mu.Unlock()
}

func (p *scriptedEVPNProvider19876) ListEVPNFDB(_ context.Context, _ []uint32) ([]routing.EVPNFDBEntry, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]routing.EVPNFDBEntry(nil), p.entries...), nil
}

// #19876: After A succeeds and B fails push (leaving B cached as pending in
// Manager), provider reversal back to A must republish A so Manager's cached
// payload and subsequent replay carry A rather than obsolete B, and repeated
// healthy A polls afterward must become no-ops.
func TestEVPNMirrorReversalAfterFailedPushReplacesPendingManagerPayload19876(t *testing.T) {
	dir, err := os.MkdirTemp("", "x19876")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	ctrlSock := filepath.Join(dir, "control.sock")
	ln, err := net.Listen("unix", ctrlSock)
	if err != nil {
		t.Fatalf("listen control socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var failNext atomic.Bool
	var recMu sync.Mutex
	var received [][]EvpnDomainSyncSnapshot
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var req ControlRequest
				if json.NewDecoder(conn).Decode(&req) != nil {
					return
				}
				if req.Type == "sync_evpn_fdb" {
					if failNext.Load() {
						_ = json.NewEncoder(conn).Encode(ControlResponse{OK: false, Error: "transient helper error"})
						return
					}
					recMu.Lock()
					received = append(received, append([]EvpnDomainSyncSnapshot(nil), req.EvpnDomains...))
					recMu.Unlock()
				}
				_ = json.NewEncoder(conn).Encode(ControlResponse{OK: true})
			}(c)
		}
	}()

	m := New()
	m.cfg.ControlSocket = ctrlSock
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}

	prov := &scriptedEVPNProvider19876{}
	var pushCalls atomic.Int32
	mirror := routing.NewEVPNFDBMirror(prov, time.Hour, func(domains []routing.EVPNDomainState) error {
		pushCalls.Add(1)
		return m.SyncEVPNFDB(domains)
	})
	entryA := []routing.EVPNFDBEntry{{
		VNI:        10100,
		MAC:        "02:00:00:00:00:0a",
		RemoteVTEP: netip.MustParseAddr("10.255.0.2"),
		Bestpath:   true,
	}}
	entryB := []routing.EVPNFDBEntry{{
		VNI:        10100,
		MAC:        "02:00:00:00:00:0b",
		RemoteVTEP: netip.MustParseAddr("10.255.0.3"),
		Bestpath:   true,
	}}
	prov.set(entryA)

	cfg := &config.Config{
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name: "bd100",
				VXLAN: &config.BridgeVXLANConfig{
					VNI:                    10100,
					SourceAddress:          "10.255.0.1",
					IngressNodeReplication: true,
					EVPN:                   true,
				},
			},
		},
	}
	mirror.Apply(context.Background(), cfg)
	t.Cleanup(func() { mirror.Stop() })

	// 1. Wait for initial runLoop SyncOnce(A) to commit snapshot before injecting fault.
	deadline := time.Now().Add(2 * time.Second)
	for len(mirror.Snapshot()) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for initial SyncOnce(A)")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := mirror.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce(A): %v", err)
	}

	// 2. B fails push: Manager caches B with evpnSyncPending=true, mirror keeps A + publishDirty=true.
	failNext.Store(true)
	prov.set(entryB)
	if err := mirror.SyncOnce(context.Background()); err == nil {
		t.Fatalf("expected SyncOnce(B) error when helper rejects push")
	}

	// 3. Provider reverts to A while helper is STILL failing: mirror MUST push A
	//    so Manager's cached pending payload becomes A (never obsolete B!).
	prov.set(entryA)
	if err := mirror.SyncOnce(context.Background()); err == nil {
		t.Fatalf("expected SyncOnce(A) while helper still failing to return error")
	}

	// Simulate helper recovery and pending manager replay -> helper MUST receive A, not B!
	failNext.Store(false)
	m.mu.Lock()
	m.replayCachedEVPNLocked()
	m.mu.Unlock()

	recMu.Lock()
	if len(received) == 0 {
		recMu.Unlock()
		t.Fatalf("expected helper to receive replayed A")
	}
	replayed := received[len(received)-1]
	recMu.Unlock()
	if len(replayed) != 1 || len(replayed[0].RemoteMACs) != 1 || replayed[0].RemoteMACs[0].MAC != "02:00:00:00:00:0a" {
		t.Fatalf("replayed payload = %+v, want A (02:00:00:00:00:0a), not obsolete B", replayed)
	}

	// 4. Mirror's next healthy SyncOnce(A) acknowledges A and clears dirty.
	if err := mirror.SyncOnce(context.Background()); err != nil {
		t.Fatalf("healthy SyncOnce(A): %v", err)
	}
	pushesAfterAck := pushCalls.Load()

	// 5. Repeated healthy polls of A must emit ZERO additional pushes.
	for i := 0; i < 3; i++ {
		if err := mirror.SyncOnce(context.Background()); err != nil {
			t.Fatalf("repeat SyncOnce(A) #%d: %v", i, err)
		}
	}
	if got := pushCalls.Load(); got != pushesAfterAck {
		t.Fatalf("healthy repeated A polls emitted %d extra push(es), want 0", got-pushesAfterAck)
	}
}
