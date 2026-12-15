package userspace

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// #19881: Manager.RevalidateLocalBridgeMACs queries the untruncated
// bridge_mac_table view, retains only live non-aged dynamic local-port MACs
// matching candidates, excludes aged/static/remote-VTEP rows, and propagates
// transport/RPC failures so callers fail closed.
func TestManagerRevalidateLocalBridgeMACsFiltersAndPropagatesErrors19881(t *testing.T) {
	dir, err := os.MkdirTemp("", "x19881")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	ctrlSock := filepath.Join(dir, "control.sock")
	ln, err := net.Listen("unix", ctrlSock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var failRPC atomic.Bool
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
				if failRPC.Load() {
					_ = json.NewEncoder(conn).Encode(ControlResponse{OK: false, Error: "interrupted"})
					return
				}
				if req.Type == "bridge_mac_table" {
					_ = json.NewEncoder(conn).Encode(ControlResponse{
						OK: true,
						BridgeMACs: []L2MacEntryStatus{
							{BridgeDomain: "bd100", MAC: "02:ff:00:00:00:01", Ifindex: 10, IsStatic: false, AgeSeconds: 45},
							{BridgeDomain: "bd100", MAC: "02:ff:00:00:00:02", Ifindex: 10, IsStatic: false, AgeSeconds: 300},
							{BridgeDomain: "bd100", MAC: "02:ff:00:00:00:03", Ifindex: 10, IsStatic: true, AgeSeconds: 0},
							{BridgeDomain: "bd100", MAC: "02:ff:00:00:00:04", Ifindex: 0, RemoteVtep: "10.255.0.2", VNI: 10100, AgeSeconds: 5},
						},
					})
					return
				}
				_ = json.NewEncoder(conn).Encode(ControlResponse{OK: true})
			}(c)
		}
	}()

	m := New()
	m.cfg.ControlSocket = ctrlSock
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}

	macLive := [6]byte{0x02, 0xff, 0x00, 0x00, 0x00, 0x01}
	macAged := [6]byte{0x02, 0xff, 0x00, 0x00, 0x00, 0x02}
	macStatic := [6]byte{0x02, 0xff, 0x00, 0x00, 0x00, 0x03}
	macRemote := [6]byte{0x02, 0xff, 0x00, 0x00, 0x00, 0x04}
	macAbsent := [6]byte{0x02, 0xff, 0x00, 0x00, 0x00, 0x05}
	candidates := [][6]byte{macLive, macAged, macStatic, macRemote, macAbsent}

	live, err := m.RevalidateLocalBridgeMACs("bd100", 300, candidates)
	if err != nil {
		t.Fatalf("RevalidateLocalBridgeMACs: %v", err)
	}
	if len(live) != 1 || !live[macLive] {
		t.Fatalf("live = %v, want only macLive (%x)", live, macLive)
	}

	failRPC.Store(true)
	if _, err := m.RevalidateLocalBridgeMACs("bd100", 300, candidates); err == nil {
		t.Fatalf("expected error on interrupted bridge_mac_table RPC")
	}
}
