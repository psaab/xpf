package userspace

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func shortUnixTempDir19808(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "xpf-19808-*")
	if err != nil {
		return t.TempDir()
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestPktIOWireAndCNICache19808(t *testing.T) {
	active := []uint16{1, 2}
	req := ControlRequest{
		Type: "sync_pktio",
		PktIOSync: &PktIOSyncRequest{
			Ports: []PktIOPortWire{
				{
					Name:       "cni0",
					Driver:     "memif",
					PortID:     1,
					Ifindex:    12,
					SocketPath: "/run/xpf/memif/cni0.sock",
					VnetHdr:    true,
					GSOEnabled: true,
					MTU:        1500,
				},
			},
			Bonds: []PktIOBondWire{
				{
					BondIfID:      100,
					Name:          "ae0",
					Members:       []uint16{1, 2},
					ActiveMembers: &active,
				},
			},
			GSOEnabled:        true,
			TunnelGROEnabled:  true,
			TunnelGROMaxFlows: 64,
		},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal ControlRequest: %v", err)
	}
	var decoded ControlRequest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal ControlRequest: %v", err)
	}
	if decoded.PktIOSync == nil || len(decoded.PktIOSync.Ports) != 1 || decoded.PktIOSync.Ports[0].Driver != "memif" || !decoded.PktIOSync.GSOEnabled || !decoded.PktIOSync.TunnelGROEnabled {
		t.Fatalf("unexpected decoded PktIOSync: %+v", decoded.PktIOSync)
	}

	// Verify Manager CNI attach/detach caches PktIO ports cleanly when helper is offline.
	mgr := &Manager{}
	if err := mgr.AttachCNIPort("xpfpod1", "veth", ""); err != nil {
		t.Fatalf("AttachCNIPort veth: %v", err)
	}
	if err := mgr.AttachCNIPort("xpfpod2", "memif", "/run/xpf/memif/xpfpod2.sock"); err != nil {
		t.Fatalf("AttachCNIPort memif: %v", err)
	}
	if mgr.lastPktIOSync == nil || len(mgr.lastPktIOSync.Ports) != 2 {
		t.Fatalf("expected 2 cached CNI PktIO ports, got %+v", mgr.lastPktIOSync)
	}
	if mgr.lastPktIOSync.Ports[0].Driver != "af_packet" || mgr.lastPktIOSync.Ports[1].Driver != "memif" {
		t.Fatalf("unexpected CNI port drivers: %+v", mgr.lastPktIOSync.Ports)
	}
	if err := mgr.DetachCNIPort("xpfpod1"); err != nil {
		t.Fatalf("DetachCNIPort: %v", err)
	}
	if len(mgr.lastPktIOSync.Ports) != 1 || mgr.lastPktIOSync.Ports[0].Name != "xpfpod2" {
		t.Fatalf("unexpected remaining CNI ports after detach: %+v", mgr.lastPktIOSync.Ports)
	}
}

func TestPktIOControlSocketRPCAndRollback19808(t *testing.T) {
	// Drives real Unix control-socket RPCs for SyncPktIO, PktIOStatus,
	// AttachCNIPort (including rollback on helper error!), DetachCNIPort,
	// replayCachedPktIOLocked, and InjectLCPRawFrame verbatim bytes (Seat 3 M3).
	sockPath := filepath.Join(shortUnixTempDir19808(t), "helper.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix: %v", err)
	}
	defer ln.Close()

	var (
		mu             sync.Mutex
		reqs           []ControlRequest
		failNextSync   bool
		lastInjectedL2 *PktIOInjectL2Request
	)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				var req ControlRequest
				if err := json.Unmarshal(line, &req); err != nil {
					return
				}
				mu.Lock()
				reqs = append(reqs, req)
				shouldFail := failNextSync && req.Type == "sync_pktio"
				if shouldFail {
					failNextSync = false
				}
				if req.Type == "pktio_inject_l2" && req.PktIOInjectL2 != nil {
					cp := *req.PktIOInjectL2
					lastInjectedL2 = &cp
				}
				mu.Unlock()

				resp := ControlResponse{OK: true}
				switch req.Type {
				case "sync_pktio":
					if shouldFail {
						resp = ControlResponse{OK: false, Error: "simulated helper sync_pktio error"}
					} else {
						resp.PktIOStatus = &PktIOStatusWire{
							CompiledDrivers:  []string{"af_packet", "memif", "vhost_user"},
							GSOEnabled:       req.PktIOSync != nil && req.PktIOSync.GSOEnabled,
							TunnelGROEnabled: req.PktIOSync != nil && req.PktIOSync.TunnelGROEnabled,
						}
					}
				case "pktio_status":
					resp.PktIOStatus = &PktIOStatusWire{
						CompiledDrivers: []string{"af_packet", "memif", "vhost_user"},
						GSOEnabled:      true,
					}
				case "pktio_inject_l2":
					if req.PktIOInjectL2 == nil || len(req.PktIOInjectL2.FrameHex) == 0 {
						resp = ControlResponse{OK: false, Error: "empty frame"}
					}
				}
				out, _ := json.Marshal(resp)
				_, _ = c.Write(append(out, '\n'))
			}(conn)
		}
	}()

	mgr := NewPktIOControlSocketManagerForTest(sockPath)

	// 1. SyncPktIO round-trip.
	st, err := mgr.SyncPktIO(PktIOSyncRequest{GSOEnabled: true, TunnelGROEnabled: true})
	if err != nil {
		t.Fatalf("SyncPktIO: %v", err)
	}
	if st == nil || !st.GSOEnabled || !st.TunnelGROEnabled {
		t.Fatalf("unexpected SyncPktIO status: %+v", st)
	}

	// 2. PktIOStatus round-trip.
	qst, err := mgr.PktIOStatus()
	if err != nil {
		t.Fatalf("PktIOStatus: %v", err)
	}
	if qst == nil || !qst.GSOEnabled {
		t.Fatalf("unexpected PktIOStatus: %+v", qst)
	}

	// 3. AttachCNIPort succeeds, then rollback on simulated helper failure leaves state clean.
	if err := mgr.AttachCNIPort("xpfpod1", "veth", ""); err != nil {
		t.Fatalf("AttachCNIPort xpfpod1: %v", err)
	}
	mu.Lock()
	failNextSync = true
	mu.Unlock()
	if err := mgr.AttachCNIPort("xpfpod2", "memif", "/run/xpf/memif/xpfpod2.sock"); err == nil {
		t.Fatal("expected AttachCNIPort error on helper failure")
	}
	mgr.mu.Lock()
	_, leaked := mgr.cniPorts["xpfpod2"]
	_, leakedID := mgr.cniPortIDs["xpfpod2"]
	cachedCount := len(mgr.lastPktIOSync.Ports)
	mgr.mu.Unlock()
	if leaked || leakedID || cachedCount != 1 {
		t.Fatalf("failed AttachCNIPort did not roll back cleanly: leaked=%v leakedID=%v cachedCount=%d", leaked, leakedID, cachedCount)
	}

	// 4. replayCachedPktIOLocked sends sync_pktio over control socket and clears pending bit.
	mgr.mu.Lock()
	mgr.pktioSyncPending = true
	mgr.replayCachedPktIOLocked()
	pendingAfter := mgr.pktioSyncPending
	mgr.mu.Unlock()
	if pendingAfter {
		t.Fatalf("replayCachedPktIOLocked left pktioSyncPending=true")
	}

	// 5. InjectLCPRawFrame sends exact frame bytes via pktio_inject_l2.
	rawFrame := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0x02, 0x00, 0x00, 0x00, 0x00, 0xaa,
		0x08, 0x06,
		0xca, 0xfe, 0xba, 0xbe,
	}
	if err := mgr.InjectLCPRawFrame(7, rawFrame); err != nil {
		t.Fatalf("InjectLCPRawFrame: %v", err)
	}
	mu.Lock()
	gotInj := lastInjectedL2
	mu.Unlock()
	if gotInj == nil || gotInj.PortID != 7 || gotInj.FrameHex != hex.EncodeToString(rawFrame) {
		t.Fatalf("unexpected pktio_inject_l2 payload: %+v", gotInj)
	}

	// 6. DetachCNIPort removes port cleanly.
	if err := mgr.DetachCNIPort("xpfpod1"); err != nil {
		t.Fatalf("DetachCNIPort: %v", err)
	}
	mgr.mu.Lock()
	rem := len(mgr.cniPorts)
	mgr.mu.Unlock()
	if rem != 0 {
		t.Fatalf("expected 0 CNI ports after DetachCNIPort, got %d", rem)
	}
}
