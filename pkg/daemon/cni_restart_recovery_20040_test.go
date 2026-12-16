package daemon

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/routing"
)

func TestDaemonCNIPortsAndRoutesSurviveRestartAndPruneVanished20040(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "cni-ports.json")

	// Track kernel FIB routes programmed by the ephemeral RIB across both
	// daemon incarnations (simulating routing.Close() withdrawing on stop and
	// the restarted daemon re-programming on startup).
	var fibMu sync.Mutex
	fibRoutes := make(map[netip.Prefix]string)
	newRIB := func() *routing.EphemeralRIB {
		return routing.NewEphemeralRIB(routing.EphemeralRIBOptions{
			Applier: routing.EphemeralFIBApplierFunc(func(op routing.EphemeralFIBOp) error {
				fibMu.Lock()
				defer fibMu.Unlock()
				switch op.Kind {
				case routing.EphemeralOpInstall:
					if len(op.Route.NextHops) > 0 {
						fibRoutes[op.Route.Prefix] = op.Route.NextHops[0].Interface
					}
				case routing.EphemeralOpWithdraw:
					delete(fibRoutes, op.Route.Prefix)
				}
				return nil
			}),
		})
	}

	// 1. First daemon incarnation attaches two pods: xpfpod1 (will survive)
	// and xpfpod2 (will vanish during downtime).
	var mu1 sync.Mutex
	attached1 := []string{}
	d1 := &Daemon{opts: Options{CNIStatePath: statePath}}
	rib1 := newRIB()
	mgr1 := newDaemonCNIPortManager(d1, &stubCNIPlumber{
		onAttach: func(req api.CNIAttachRequest) error {
			mu1.Lock()
			attached1 = append(attached1, req.HostIf)
			mu1.Unlock()
			return nil
		},
		onDetach: func(string) error { return nil },
	})
	mgr1.rib = rib1
	mgr1.hostLinkExists = func(api.CNIPortInfo) bool { return true }
	d1.cniMgrOnce.Do(func() { d1.cniMgr = mgr1 })

	for _, req := range []api.CNIAttachRequest{
		{HostIf: "xpfpod1", Mode: "veth", PodIP: "10.244.1.10", Gateway: "169.254.1.1", Zone: "k8s-pods"},
		{HostIf: "xpfpod2", Mode: "veth", PodIP: "10.244.1.11", Gateway: "169.254.1.1", Zone: "k8s-pods"},
	} {
		if _, err := mgr1.AttachPort(context.Background(), req); err != nil {
			t.Fatalf("AttachPort(%s): %v", req.HostIf, err)
		}
	}

	// Simulate hitless shutdown followed by routing.Close() withdrawing all
	// ephemeral pod routes from the kernel FIB.
	d1.stopCNIPorts(true)
	if err := rib1.CloseWithError(); err != nil {
		t.Fatalf("rib1.CloseWithError: %v", err)
	}
	fibMu.Lock()
	afterStopRoutes := len(fibRoutes)
	fibMu.Unlock()
	if afterStopRoutes != 0 {
		t.Fatalf("expected routing.Close to withdraw ephemeral pod routes, still have %d", afterStopRoutes)
	}

	// 2. Restarted daemon boots with same statePath; xpfpod1 still exists in
	// kernel while xpfpod2 disappeared while xpfd was down.
	var mu2 sync.Mutex
	restoredPlumb := []string{}
	d2 := &Daemon{opts: Options{CNIStatePath: statePath}}
	rib2 := newRIB()
	defer rib2.Close()
	mgr2 := newDaemonCNIPortManager(d2, &stubCNIPlumber{
		onAttach: func(req api.CNIAttachRequest) error {
			mu2.Lock()
			restoredPlumb = append(restoredPlumb, req.HostIf)
			mu2.Unlock()
			return nil
		},
		onDetach: func(string) error { return nil },
	})
	mgr2.rib = rib2
	mgr2.hostLinkExists = func(info api.CNIPortInfo) bool {
		return info.HostIf == "xpfpod1"
	}
	d2.cniMgrOnce.Do(func() { d2.cniMgr = mgr2 })

	if err := d2.restoreCNIPortsIfConfigured(context.Background()); err != nil {
		t.Fatalf("restoreCNIPortsIfConfigured: %v", err)
	}

	ports := mgr2.ListPorts()
	if len(ports) != 1 || ports[0].HostIf != "xpfpod1" || ports[0].PodIP != "10.244.1.10" {
		t.Fatalf("expected only surviving xpfpod1 restored in ListPorts, got %+v", ports)
	}
	mu2.Lock()
	plumbCount := len(restoredPlumb)
	mu2.Unlock()
	if plumbCount != 1 || restoredPlumb[0] != "xpfpod1" {
		t.Fatalf("expected dataplane plumber re-attach for xpfpod1, got %v", restoredPlumb)
	}
	fibMu.Lock()
	gotIface := fibRoutes[netip.MustParsePrefix("10.244.1.10/32")]
	_, hasVanished := fibRoutes[netip.MustParsePrefix("10.244.1.11/32")]
	fibMu.Unlock()
	if gotIface != "xpfpod1" {
		t.Fatalf("expected surviving pod route 10.244.1.10/32 -> xpfpod1 re-installed, got %q", gotIface)
	}
	if hasVanished {
		t.Fatal("vanished pod route 10.244.1.11/32 must not be re-installed")
	}

	// Non-hitless shutdown clears persisted inventory so next start has 0 ports.
	d2.stopCNIPorts(false)
	d3 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr3 := newDaemonCNIPortManager(d3, &stubCNIPlumber{
		onAttach: func(api.CNIAttachRequest) error { return nil },
		onDetach: func(string) error { return nil },
	})
	mgr3.hostLinkExists = func(api.CNIPortInfo) bool { return true }
	d3.cniMgrOnce.Do(func() { d3.cniMgr = mgr3 })
	if err := d3.restoreCNIPortsIfConfigured(context.Background()); err != nil {
		t.Fatalf("restoreCNIPortsIfConfigured after non-hitless stop: %v", err)
	}
	if len(mgr3.ListPorts()) != 0 {
		t.Fatalf("expected 0 ports after non-hitless stop, got %+v", mgr3.ListPorts())
	}
}

func TestCNIRestorePreservesSurvivingPortOnTransientAttachFailure20040(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "cni-ports.json")
	d1 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr1 := newDaemonCNIPortManager(d1, &stubCNIPlumber{
		onAttach: func(api.CNIAttachRequest) error { return nil },
		onDetach: func(string) error { return nil },
	})
	for _, req := range []api.CNIAttachRequest{
		{HostIf: "xpfpod-ok", Mode: "veth", PodIP: "10.244.2.10", Zone: "k8s-pods"},
		{HostIf: "xpfpod-transient", Mode: "veth", PodIP: "10.244.2.11", Zone: "k8s-pods"},
		{HostIf: "xpfpod-vanished", Mode: "veth", PodIP: "10.244.2.12", Zone: "k8s-pods"},
	} {
		if _, err := mgr1.AttachPort(context.Background(), req); err != nil {
			t.Fatalf("AttachPort(%s): %v", req.HostIf, err)
		}
	}
	if err := mgr1.Close(context.Background(), true); err != nil {
		t.Fatalf("Close(preserve): %v", err)
	}

	// First restore: xpfpod-ok attaches, xpfpod-transient fails transiently (link still exists),
	// xpfpod-vanished disappeared and must be pruned.
	d2 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr2 := newDaemonCNIPortManager(d2, &stubCNIPlumber{
		onAttach: func(req api.CNIAttachRequest) error {
			if req.HostIf == "xpfpod-transient" {
				return context.DeadlineExceeded
			}
			return nil
		},
		onDetach: func(string) error { return nil },
	})
	mgr2.hostLinkExists = func(info api.CNIPortInfo) bool {
		return info.HostIf != "xpfpod-vanished"
	}
	if err := mgr2.RestorePersistedPorts(context.Background()); err == nil {
		t.Fatal("expected RestorePersistedPorts to return transient attach error")
	}

	// Second restore after helper recovers: both surviving pods MUST still be on disk
	// and restore cleanly, while xpfpod-vanished stays pruned.
	d3 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr3 := newDaemonCNIPortManager(d3, &stubCNIPlumber{
		onAttach: func(api.CNIAttachRequest) error { return nil },
		onDetach: func(string) error { return nil },
	})
	mgr3.hostLinkExists = func(info api.CNIPortInfo) bool {
		return info.HostIf != "xpfpod-vanished"
	}
	if err := mgr3.RestorePersistedPorts(context.Background()); err != nil {
		t.Fatalf("second RestorePersistedPorts failed: %v", err)
	}
	ports := mgr3.ListPorts()
	if len(ports) != 2 || ports[0].HostIf != "xpfpod-ok" || ports[1].HostIf != "xpfpod-transient" {
		t.Fatalf("expected both surviving pods preserved and restored on retry, got %+v", ports)
	}
}
