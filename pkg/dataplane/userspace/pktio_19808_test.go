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

	// Verify Manager CNI attach/detach caches veth PktIO ports cleanly when helper
	// is offline, and rejects unsupported memif mode (#20037).
	mgr := &Manager{}
	if err := mgr.AttachCNIPort("xpfpod1", "veth", ""); err != nil {
		t.Fatalf("AttachCNIPort veth: %v", err)
	}
	if err := mgr.AttachCNIPort("xpfpod2", "memif", "/run/xpf/memif/xpfpod2.sock"); err == nil {
		t.Fatalf("AttachCNIPort memif: expected unsupported-mode error, got nil")
	}
	if err := mgr.AttachCNIPort("xpfpod2", "veth", ""); err != nil {
		t.Fatalf("AttachCNIPort second veth: %v", err)
	}
	if mgr.lastPktIOSync == nil || len(mgr.lastPktIOSync.Ports) != 2 {
		t.Fatalf("expected 2 cached CNI PktIO ports, got %+v", mgr.lastPktIOSync)
	}
	if mgr.lastPktIOSync.Ports[0].Driver != "af_packet" || mgr.lastPktIOSync.Ports[1].Driver != "af_packet" {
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
	mgr.cniLinkExists = func(string) bool { return true }
	if err := mgr.AttachCNIPort("xpfpod1", "veth", ""); err != nil {
		t.Fatalf("AttachCNIPort xpfpod1: %v", err)
	}
	mu.Lock()
	failNextSync = true
	mu.Unlock()
	if err := mgr.AttachCNIPort("xpfpod2", "veth", ""); err == nil {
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

// #20041: two vanished veths after a helper respawn must NEVER wedge pod
// detach or new pod attach on the node. DetachCNIPort must never resurrect a
// detached port, and vanished ports must be pruned so the node converges with
// only the live pod attached.
func TestCNIVanishedVethsDoNotWedgeAttachDetach20041(t *testing.T) {
	sockPath := filepath.Join(shortUnixTempDir19808(t), "helper-20041.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix: %v", err)
	}
	defer ln.Close()

	var (
		mu       sync.Mutex
		liveLink = map[string]bool{"veth-old1": true, "veth-old2": true, "veth-new": true}
		lastSent []string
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
				resp := ControlResponse{OK: true}
				if req.Type == "sync_pktio" && req.PktIOSync != nil {
					mu.Lock()
					names := make([]string, 0, len(req.PktIOSync.Ports))
					for _, p := range req.PktIOSync.Ports {
						names = append(names, p.Name)
						if !liveLink[p.Name] {
							resp = ControlResponse{OK: false, Error: "open pktio port " + p.Name + ": no such device"}
						}
					}
					if resp.OK {
						lastSent = names
					}
					mu.Unlock()
				}
				out, _ := json.Marshal(resp)
				_, _ = c.Write(append(out, '\n'))
			}(conn)
		}
	}()

	mgr := NewPktIOControlSocketManagerForTest(sockPath)
	mgr.cniLinkExists = func(name string) bool {
		mu.Lock()
		defer mu.Unlock()
		return liveLink[name]
	}

	if err := mgr.AttachCNIPort("veth-old1", "veth", ""); err != nil {
		t.Fatalf("attach old1: %v", err)
	}
	if err := mgr.AttachCNIPort("veth-old2", "veth", ""); err != nil {
		t.Fatalf("attach old2: %v", err)
	}

	// Both old veths vanish from the host before helper respawn/replay.
	mu.Lock()
	liveLink["veth-old1"] = false
	liveLink["veth-old2"] = false
	mu.Unlock()

	// Helper respawn replays cached state -> prunes both vanished ports and converges.
	mgr.mu.Lock()
	mgr.pktioSyncPending = true
	mgr.replayCachedPktIOLocked()
	pending := mgr.pktioSyncPending
	mgr.mu.Unlock()
	if pending {
		t.Fatalf("replayCachedPktIOLocked remained pending after pruning vanished ports")
	}

	// Now attach a new live pod -> must succeed with ONLY veth-new attached.
	if err := mgr.AttachCNIPort("veth-new", "veth", ""); err != nil {
		t.Fatalf("attach new pod after vanished veths: %v", err)
	}
	mu.Lock()
	got := append([]string(nil), lastSent...)
	mu.Unlock()
	if len(got) != 1 || got[0] != "veth-new" {
		t.Fatalf("expected only [veth-new] synced, got %v", got)
	}

	// Even if a detach sync fails (e.g. liveLink reports true while helper fails),
	// DetachCNIPort MUST NOT resurrect the detached port into m.cniPorts.
	mgr.cniLinkExists = func(string) bool { return true }
	mu.Lock()
	liveLink["veth-new"] = false
	mu.Unlock()
	// Add a second port that fails helper open, then detach veth-new: veth-new stays deleted.
	mgr.mu.Lock()
	mgr.cniPorts["veth-ghost"] = PktIOPortWire{Name: "veth-ghost", Driver: "af_packet", PortID: 0x8099}
	mgr.cniPortIDs["veth-ghost"] = 0x8099
	mgr.mu.Unlock()
	if err := mgr.DetachCNIPort("veth-new"); err == nil {
		t.Fatalf("expected detach error while veth-ghost fails sync")
	}
	mgr.mu.Lock()
	_, resurrected := mgr.cniPorts["veth-new"]
	mgr.mu.Unlock()
	if resurrected {
		t.Fatalf("DetachCNIPort resurrected veth-new on sync failure (#20041)")
	}
}

// #20041: when AttachCNIPort prunes a vanished pre-existing veth and the retry
// sync ALSO fails (e.g. helper rejects the new port), rollback MUST rebuild
// m.lastPktIOSync from the pruned m.cniPorts rather than restoring pre-prune
// prevSync (which would re-poison replay with the vanished veth).
func TestAttachCNIPortRollbackRebuildsLastSyncWithoutPrunedVeth20041(t *testing.T) {
	sockPath := filepath.Join(shortUnixTempDir19808(t), "helper-20041-rb.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix: %v", err)
	}
	defer ln.Close()

	var (
		mu         sync.Mutex
		failAttach bool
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
				resp := ControlResponse{OK: true}
				mu.Lock()
				if failAttach && req.Type == "sync_pktio" {
					resp = ControlResponse{OK: false, Error: "simulated attach failure"}
				}
				mu.Unlock()
				out, _ := json.Marshal(resp)
				_, _ = c.Write(append(out, '\n'))
			}(conn)
		}
	}()

	live := map[string]bool{"veth-keep": true, "veth-vanished": true, "veth-new": true}
	mgr := NewPktIOControlSocketManagerForTest(sockPath)
	mgr.cniLinkExists = func(name string) bool { return live[name] }

	if err := mgr.AttachCNIPort("veth-keep", "veth", ""); err != nil {
		t.Fatalf("attach keep: %v", err)
	}
	if err := mgr.AttachCNIPort("veth-vanished", "veth", ""); err != nil {
		t.Fatalf("attach vanished: %v", err)
	}

	// veth-vanished disappears on host, and helper rejects all syncs for veth-new.
	live["veth-vanished"] = false
	mu.Lock()
	failAttach = true
	mu.Unlock()

	if err := mgr.AttachCNIPort("veth-new", "veth", ""); err == nil {
		t.Fatalf("expected AttachCNIPort failure")
	}
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if _, ok := mgr.cniPorts["veth-vanished"]; ok {
		t.Fatalf("veth-vanished should stay pruned from m.cniPorts")
	}
	if mgr.lastPktIOSync == nil {
		t.Fatalf("expected non-nil rebuilt m.lastPktIOSync")
	}
	if len(mgr.lastPktIOSync.Ports) != 1 || mgr.lastPktIOSync.Ports[0].Name != "veth-keep" {
		t.Fatalf("m.lastPktIOSync poisoned with pre-prune ports: %+v", mgr.lastPktIOSync.Ports)
	}
}

func TestClonePktIOSyncRequestPreservesBondSubinterfaces_20932(t *testing.T) {
	active := []uint16{10, 11}
	in := PktIOSyncRequest{
		Bonds: []PktIOBondWire{
			{
				BondIfID:      100,
				Name:          "ae0",
				Members:       []uint16{10, 11},
				ActiveMembers: &active,
				Subinterfaces: []PktIOBondSubifWire{
					{SubIfID: 110, VlanID: 100},
					{SubIfID: 120, VlanID: 200},
				},
				LACPMode: "active",
				LACPRate: "fast",
			},
			{
				BondIfID: 101,
				Name:     "ae1",
				Members:  []uint16{12},
			},
		},
	}

	cloned := clonePktIOSyncRequest(in)
	if len(cloned.Bonds) != 2 {
		t.Fatalf("len(cloned.Bonds) = %d, want 2", len(cloned.Bonds))
	}
	if len(cloned.Bonds[0].Subinterfaces) != 2 ||
		cloned.Bonds[0].Subinterfaces[0] != (PktIOBondSubifWire{SubIfID: 110, VlanID: 100}) ||
		cloned.Bonds[0].Subinterfaces[1] != (PktIOBondSubifWire{SubIfID: 120, VlanID: 200}) {
		t.Fatalf("cloned Subinterfaces = %+v", cloned.Bonds[0].Subinterfaces)
	}
	if cloned.Bonds[1].Subinterfaces != nil {
		t.Fatalf("expected nil Subinterfaces when empty, got %#v", cloned.Bonds[1].Subinterfaces)
	}
	// Mutating original slice must not alias cloned request.
	in.Bonds[0].Subinterfaces[0].VlanID = 999
	if cloned.Bonds[0].Subinterfaces[0].VlanID != 100 {
		t.Fatalf("cloned Subinterfaces aliased input slice: %+v", cloned.Bonds[0].Subinterfaces)
	}
}
