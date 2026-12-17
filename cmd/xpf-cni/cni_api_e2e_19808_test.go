package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/daemon"
	"github.com/psaab/xpf/pkg/osident"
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

type recordingCNIPlumber19808 struct {
	mu       sync.Mutex
	attached map[string]api.CNIAttachRequest
	detached []string
}

func (p *recordingCNIPlumber19808) AttachCNIPort(_ context.Context, req api.CNIAttachRequest) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.attached == nil {
		p.attached = make(map[string]api.CNIAttachRequest)
	}
	p.attached[req.HostIf] = req
	return nil
}

func (p *recordingCNIPlumber19808) DetachCNIPort(_ context.Context, hostIf string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.detached = append(p.detached, hostIf)
	delete(p.attached, hostIf)
	return nil
}

func TestCNIBackendToAPIServerDaemonEndToEnd19808(t *testing.T) {
	d := &daemon.Daemon{}
	noDPMgr := d.CNIManager()
	plumber := &recordingCNIPlumber19808{}
	capableMgr := daemon.NewCNIManagerWithPlumber(d, plumber)
	var mgrMu sync.Mutex
	var activeMgr api.CNIManager = noDPMgr
	setActiveMgr := func(m api.CNIManager) {
		mgrMu.Lock()
		activeMgr = m
		mgrMu.Unlock()
	}
	myUID := os.Getuid()

	// Use real Linux kernel SO_PEERCRED (PeerLookupFn: nil) WITH api-auth
	// configured to prove cmd/xpf-cni authenticates locally without HTTP keys.
	cfg := api.Config{
		CNIMgrFn: func() api.CNIManager {
			mgrMu.Lock()
			defer mgrMu.Unlock()
			return activeMgr
		},
		Auth: &api.AuthConfig{
			APIKeys: map[string]bool{"$2a$10$dummyverifier": true},
		},
	}
	if myUID != 0 {
		id := osident.ForUID(myUID)
		if !id.Resolved() {
			t.Fatalf("osident.ForUID(%d) unresolved: %v", myUID, id.Reason)
		}
		store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		text := fmt.Sprintf("system {\n    login {\n        user %s {\n            class super-user;\n        }\n    }\n}\n", id.Name)
		if err := store.LoadOverride(text); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		store.ExitConfigure()
		cfg.Store = store
	}
	srv := api.NewServer(cfg)

	sockPath := filepath.Join(shortUnixTempDir19808(t), "api.sock")
	ln, err := api.ListenUnix(sockPath)
	if err != nil {
		t.Fatalf("api.ListenUnix: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- srv.ServeUnixListener(ctx, ln, sockPath)
	}()

	backend := NewLinuxBackend()
	conf := &NetConf{
		CNIVersion: "1.0.0",
		Name:       "xpf-pods",
		Type:       "xpf-cni",
		Mode:       "veth",
		Socket:     sockPath,
		Zone:       "pods",
		VRF:        "default",
		Gateway:    "169.254.1.1",
		MTU:        1500,
	}
	podIP := netip.MustParsePrefix("10.244.2.15/24")
	hostIf := HostIfName(conf.Name, "container-19808-abcdef", "eth0")

	// #20615: a bare config-only daemon (dp == nil, no plumber) must fail
	// closed on veth ADD with empty inventory while permitting idempotent DEL.
	if err := backend.AttachDataplane(conf, hostIf, podIP, PodWireResult{HostIfName: hostIf}); err == nil {
		t.Fatalf("LinuxBackend.AttachDataplane unexpectedly succeeded against no-dataplane daemon (#20615)")
	}
	if got := len(noDPMgr.ListPorts()); got != 0 {
		t.Fatalf("expected 0 ports on no-dataplane daemon after rejected attach, got %d", got)
	}
	if err := backend.DetachDataplane(conf, hostIf); err != nil {
		t.Fatalf("LinuxBackend.DetachDataplane failed on no-dataplane daemon: %v", err)
	}

	// Switch to a daemon CNI manager backed by an active plumber for positive
	// end-to-end ADD / memif-rejection / idempotent DEL coverage.
	setActiveMgr(capableMgr)
	cniMgr := capableMgr

	if err := backend.AttachDataplane(conf, hostIf, podIP, PodWireResult{HostIfName: hostIf}); err != nil {
		t.Fatalf("LinuxBackend.AttachDataplane failed: %v", err)
	}

	ports := cniMgr.ListPorts()
	if len(ports) != 1 {
		t.Fatalf("expected 1 attached CNI port, got %d (%+v)", len(ports), ports)
	}
	if ports[0].HostIf != hostIf || ports[0].PodIP != "10.244.2.15" || ports[0].Gateway != "169.254.1.1" || ports[0].Zone != "pods" {
		t.Fatalf("unexpected attached port metadata: %+v", ports[0])
	}

	// #20037: Memif attachment must be rejected explicitly (no external peer handshake).
	memifConf := *conf
	memifConf.Mode = "memif"
	memifHostIf := HostIfName(conf.Name, "container-19808-memif1", "eth0")
	memifSock := filepath.Join(shortUnixTempDir19808(t), memifHostIf+".sock")
	if err := backend.AttachDataplane(&memifConf, memifHostIf, netip.MustParsePrefix("10.244.2.16/24"), PodWireResult{
		HostIfName: memifHostIf,
		MemifSock:  memifSock,
	}); err == nil {
		t.Fatalf("LinuxBackend.AttachDataplane (memif) unexpectedly succeeded (#20037)")
	}
	if got := len(cniMgr.ListPorts()); got != 1 {
		t.Fatalf("expected 1 attached CNI port after rejected memif attach, got %d", got)
	}

	// Detach veth port and verify idempotent second detach.
	if err := backend.DetachDataplane(conf, hostIf); err != nil {
		t.Fatalf("LinuxBackend.DetachDataplane failed: %v", err)
	}
	if err := backend.DetachDataplane(conf, hostIf); err != nil {
		t.Fatalf("second idempotent DetachDataplane failed: %v", err)
	}
	if got := len(cniMgr.ListPorts()); got != 0 {
		t.Fatalf("expected 0 ports after detaching all, got %d", got)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServeUnixListener exit error: %v", err)
	}
}
