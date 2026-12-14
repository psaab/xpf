package userspace

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestExportLocalBridgeMACsHelperNotRunning19809(t *testing.T) {
	m := &Manager{}
	if _, _, err := m.ExportLocalBridgeMACs("", 0); !errors.Is(err, ErrUserspaceHelperNotRunning) {
		t.Fatalf("ExportLocalBridgeMACs without helper = %v, want ErrUserspaceHelperNotRunning", err)
	}
}

func TestExportLocalBridgeMACsControlRPCRoundTrip19809(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "ctrl.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var gotReq ControlRequest
	done := make(chan error, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			done <- aerr
			return
		}
		defer conn.Close()
		if derr := json.NewDecoder(conn).Decode(&gotReq); derr != nil {
			done <- derr
			return
		}
		done <- json.NewEncoder(conn).Encode(ControlResponse{
			OK: true,
			EvpnLocalMACs: []EvpnLocalMacExportStatus{
				{
					BridgeDomain:    "bd100",
					VNI:             10100,
					MAC:             "02:aa:bb:cc:dd:01",
					Interface:       "ge-0/0/1.0",
					Ifindex:         12,
					VlanID:          100,
					RedundancyGroup: 1,
					AgeSeconds:      4,
				},
			},
			EvpnLocalMACsTruncated: true,
		})
	}()

	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.cfg.ControlSocket = sockPath
	rows, truncated, err := m.ExportLocalBridgeMACs("bd100", 64)
	if err != nil {
		t.Fatalf("ExportLocalBridgeMACs: %v", err)
	}
	if serr := <-done; serr != nil {
		t.Fatalf("mock server: %v", serr)
	}
	if gotReq.Type != "export_local_fdb" || gotReq.BridgeDomain == nil || *gotReq.BridgeDomain != "bd100" || gotReq.EvpnLocalFDBLimit != 64 {
		t.Fatalf("unexpected request: %+v", gotReq)
	}
	if !truncated || len(rows) != 1 || rows[0].VNI != 10100 || rows[0].MAC != "02:aa:bb:cc:dd:01" || rows[0].RedundancyGroup != 1 {
		t.Fatalf("unexpected response: truncated=%v rows=%+v", truncated, rows)
	}
}
