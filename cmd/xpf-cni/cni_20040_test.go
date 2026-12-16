package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/daemon"
	"github.com/psaab/xpf/pkg/osident"
)

func TestCNICheckRepairsMissingDaemonAttachment20040(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "xpf-20040-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "api.sock")
	d := &daemon.Daemon{}
	cniMgr := d.CNIManager()

	cfg := api.Config{
		CNIMgrFn: func() api.CNIManager { return cniMgr },
	}
	if myUID := os.Getuid(); myUID != 0 {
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
	ln, err := api.ListenUnix(sockPath)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.ServeUnixListener(ctx, ln, sockPath)
	}()
	defer func() {
		cancel()
		<-done
	}()

	conf := &NetConf{
		CNIVersion: "1.0.0",
		Name:       "xpf-k8s",
		Type:       "xpf-cni",
		Mode:       "veth",
		Socket:     sockPath,
		Zone:       "k8s-pods",
		VRF:        "default",
		Gateway:    "169.254.1.1",
	}
	podIP := netip.MustParsePrefix("10.244.7.21/32")
	hostIf := "xpfpod20040"
	b := NewLinuxBackend()

	// Daemon starts empty (simulating lost attachment); ensureDaemonAttachment
	// must detect absence via GET /api/v1/cni/ports and repair via POST /api/v1/cni/attach.
	if len(cniMgr.ListPorts()) != 0 {
		t.Fatalf("expected 0 ports initially, got %d", len(cniMgr.ListPorts()))
	}
	if err := b.ensureDaemonAttachment(conf, hostIf, podIP, PodWireResult{}); err != nil {
		t.Fatalf("ensureDaemonAttachment repair failed: %v", err)
	}
	ports := cniMgr.ListPorts()
	if len(ports) != 1 || ports[0].HostIf != hostIf || ports[0].PodIP != "10.244.7.21" {
		t.Fatalf("expected repaired port %s (10.244.7.21), got %+v", hostIf, ports)
	}

	// Second check finds port present and succeeds idempotently.
	if err := b.ensureDaemonAttachment(conf, hostIf, podIP, PodWireResult{}); err != nil {
		t.Fatalf("ensureDaemonAttachment steady-state check failed: %v", err)
	}
}
