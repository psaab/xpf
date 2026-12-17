package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
)

func readPersistedCNIHostIfs20767(t *testing.T, statePath string) []string {
	t.Helper()
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read %q: %v", statePath, err)
	}
	var file persistedCNIPortsFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("unmarshal %q: %v", statePath, err)
	}
	out := make([]string, 0, len(file.Ports))
	for _, p := range file.Ports {
		out = append(out, p.HostIf)
	}
	return out
}

func TestCNIRestorePendingSurvivorSurvivesUnrelatedAttachDetachAndRetiresOnExplicitDetach20767(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "cni-ports.json")

	// Seed pods A and B, then hitless-close.
	d1 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr1 := newDaemonCNIPortManager(d1, &stubCNIPlumber{
		onAttach: func(api.CNIAttachRequest) error { return nil },
		onDetach: func(string) error { return nil },
	})
	for _, req := range []api.CNIAttachRequest{
		{HostIf: "xpfpod-a", Mode: "veth", PodIP: "10.244.3.10", Zone: "k8s-pods"},
		{HostIf: "xpfpod-b", Mode: "veth", PodIP: "10.244.3.11", Zone: "k8s-pods"},
	} {
		if _, err := mgr1.AttachPort(context.Background(), req); err != nil {
			t.Fatalf("AttachPort(%s): %v", req.HostIf, err)
		}
	}
	if err := mgr1.Close(context.Background(), true); err != nil {
		t.Fatalf("Close(preserve): %v", err)
	}

	// Restart 1: pod A succeeds, pod B transiently fails attach (veth still exists).
	d2 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr2 := newDaemonCNIPortManager(d2, &stubCNIPlumber{
		onAttach: func(req api.CNIAttachRequest) error {
			if req.HostIf == "xpfpod-b" {
				return context.DeadlineExceeded
			}
			return nil
		},
		onDetach: func(string) error { return nil },
	})
	mgr2.hostLinkProbe = func(api.CNIPortInfo) (bool, error) { return true, nil }
	if err := mgr2.RestorePersistedPorts(context.Background()); err == nil {
		t.Fatal("expected partial restore error for transient failure on xpfpod-b")
	}

	// Pending survivor B must NOT appear in live ListPorts.
	live := mgr2.ListPorts()
	if len(live) != 1 || live[0].HostIf != "xpfpod-a" {
		t.Fatalf("expected only xpfpod-a in live ListPorts, got %+v", live)
	}

	// Unrelated attach (pod C) and unrelated detach (pod A) rewrite cni-ports.json;
	// pending survivor B MUST remain persisted across both operations.
	if _, err := mgr2.AttachPort(context.Background(), api.CNIAttachRequest{
		HostIf: "xpfpod-c", Mode: "veth", PodIP: "10.244.3.12", Zone: "k8s-pods",
	}); err != nil {
		t.Fatalf("unrelated AttachPort(xpfpod-c): %v", err)
	}
	if existed, err := mgr2.DetachPort(context.Background(), "xpfpod-a"); err != nil || !existed {
		t.Fatalf("unrelated DetachPort(xpfpod-a) = (%v, %v), want (true, nil)", existed, err)
	}
	if err := mgr2.Close(context.Background(), true); err != nil {
		t.Fatalf("mgr2 Close(preserve): %v", err)
	}

	// Restart 2: dataplane recovered -> both pending B and newly attached C restore.
	d3 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr3 := newDaemonCNIPortManager(d3, &stubCNIPlumber{
		onAttach: func(api.CNIAttachRequest) error { return nil },
		onDetach: func(string) error { return nil },
	})
	mgr3.hostLinkProbe = func(api.CNIPortInfo) (bool, error) { return true, nil }
	if err := mgr3.RestorePersistedPorts(context.Background()); err != nil {
		t.Fatalf("mgr3 RestorePersistedPorts: %v", err)
	}
	ports3 := mgr3.ListPorts()
	if len(ports3) != 2 || ports3[0].HostIf != "xpfpod-b" || ports3[1].HostIf != "xpfpod-c" {
		t.Fatalf("expected xpfpod-b and xpfpod-c restored after unrelated updates, got %+v", ports3)
	}
	if err := mgr3.Close(context.Background(), true); err != nil {
		t.Fatalf("mgr3 Close(preserve): %v", err)
	}

	// Restart 3: fail B again, then EXPLICITLY detach pending B -> must not resurrect on Restart 4.
	d4 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr4 := newDaemonCNIPortManager(d4, &stubCNIPlumber{
		onAttach: func(req api.CNIAttachRequest) error {
			if req.HostIf == "xpfpod-b" {
				return errors.New("transient helper timeout")
			}
			return nil
		},
		onDetach: func(string) error { return nil },
	})
	mgr4.hostLinkProbe = func(api.CNIPortInfo) (bool, error) { return true, nil }
	if err := mgr4.RestorePersistedPorts(context.Background()); err == nil {
		t.Fatal("expected partial restore error on Restart 3")
	}
	if existed, err := mgr4.DetachPort(context.Background(), "xpfpod-b"); err != nil || !existed {
		t.Fatalf("explicit DetachPort of pending xpfpod-b = (%v, %v), want (true, nil)", existed, err)
	}
	if err := mgr4.Close(context.Background(), true); err != nil {
		t.Fatalf("mgr4 Close(preserve): %v", err)
	}

	d5 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr5 := newDaemonCNIPortManager(d5, &stubCNIPlumber{
		onAttach: func(api.CNIAttachRequest) error { return nil },
		onDetach: func(string) error { return nil },
	})
	mgr5.hostLinkProbe = func(api.CNIPortInfo) (bool, error) { return true, nil }
	if err := mgr5.RestorePersistedPorts(context.Background()); err != nil {
		t.Fatalf("mgr5 RestorePersistedPorts: %v", err)
	}
	ports5 := mgr5.ListPorts()
	if len(ports5) != 1 || ports5[0].HostIf != "xpfpod-c" {
		t.Fatalf("explicitly detached pending xpfpod-b must not resurrect, got %+v", ports5)
	}
}

func TestCNIRestoreRetainsInconclusiveLinkProbeAndPrunesConfirmedAbsent20768(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "cni-ports.json")
	d1 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr1 := newDaemonCNIPortManager(d1, &stubCNIPlumber{
		onAttach: func(api.CNIAttachRequest) error { return nil },
		onDetach: func(string) error { return nil },
	})
	for _, req := range []api.CNIAttachRequest{
		{HostIf: "xpfpod-healthy", Mode: "veth", PodIP: "10.244.4.10", Zone: "k8s-pods"},
		{HostIf: "xpfpod-inconclusive", Mode: "veth", PodIP: "10.244.4.11", Zone: "k8s-pods"},
		{HostIf: "xpfpod-absent", Mode: "veth", PodIP: "10.244.4.12", Zone: "k8s-pods"},
	} {
		if _, err := mgr1.AttachPort(context.Background(), req); err != nil {
			t.Fatalf("AttachPort(%s): %v", req.HostIf, err)
		}
	}
	if err := mgr1.Close(context.Background(), true); err != nil {
		t.Fatalf("Close(preserve): %v", err)
	}

	// First restore: healthy -> (true, nil), absent -> (false, nil), inconclusive -> (false, EAGAIN).
	d2 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr2 := newDaemonCNIPortManager(d2, &stubCNIPlumber{
		onAttach: func(api.CNIAttachRequest) error { return nil },
		onDetach: func(string) error { return nil },
	})
	mgr2.hostLinkProbe = func(info api.CNIPortInfo) (bool, error) {
		switch info.HostIf {
		case "xpfpod-healthy":
			return true, nil
		case "xpfpod-absent":
			return false, nil
		case "xpfpod-inconclusive":
			return false, syscall.EAGAIN
		default:
			return false, nil
		}
	}
	if err := mgr2.RestorePersistedPorts(context.Background()); err == nil {
		t.Fatal("expected partial restore error when host link probe is inconclusive")
	}
	ports2 := mgr2.ListPorts()
	if len(ports2) != 1 || ports2[0].HostIf != "xpfpod-healthy" {
		t.Fatalf("expected only healthy pod attached immediately, got %+v", ports2)
	}

	// Second restore after transient netlink error clears: healthy and inconclusive
	// both restore cleanly; confirmed-absent stays pruned.
	d3 := &Daemon{opts: Options{CNIStatePath: statePath}}
	mgr3 := newDaemonCNIPortManager(d3, &stubCNIPlumber{
		onAttach: func(api.CNIAttachRequest) error { return nil },
		onDetach: func(string) error { return nil },
	})
	mgr3.hostLinkProbe = func(info api.CNIPortInfo) (bool, error) {
		return info.HostIf != "xpfpod-absent", nil
	}
	if err := mgr3.RestorePersistedPorts(context.Background()); err != nil {
		t.Fatalf("second RestorePersistedPorts failed: %v", err)
	}
	ports3 := mgr3.ListPorts()
	if len(ports3) != 2 || ports3[0].HostIf != "xpfpod-healthy" || ports3[1].HostIf != "xpfpod-inconclusive" {
		t.Fatalf("expected healthy and previously-inconclusive pods restored, got %+v", ports3)
	}

	// Verify defaultCNIHostLinkProbe maps confirmed missing memif socket to (false, nil).
	exists, err := defaultCNIHostLinkProbe(api.CNIPortInfo{
		Mode:      "memif",
		MemifSock: filepath.Join(t.TempDir(), "does-not-exist.sock"),
	})
	if exists || err != nil {
		t.Fatalf("defaultCNIHostLinkProbe(missing memif) = (%v, %v), want (false, nil)", exists, err)
	}
}

func TestCNIRestoreConcurrentDetachAttachAndCloseDoNotResurrectOrTruncate20767_20768(t *testing.T) {
	seedTwoPorts := func(t *testing.T) string {
		t.Helper()
		statePath := filepath.Join(t.TempDir(), "cni-ports.json")
		d := &Daemon{opts: Options{CNIStatePath: statePath}}
		mgr := newDaemonCNIPortManager(d, &stubCNIPlumber{
			onAttach: func(api.CNIAttachRequest) error { return nil },
			onDetach: func(string) error { return nil },
		})
		for _, req := range []api.CNIAttachRequest{
			{HostIf: "xpfpod-1", Mode: "veth", PodIP: "10.244.5.10", Zone: "k8s-pods"},
			{HostIf: "xpfpod-2", Mode: "veth", PodIP: "10.244.5.11", Zone: "k8s-pods"},
		} {
			if _, err := mgr.AttachPort(context.Background(), req); err != nil {
				t.Fatalf("seed AttachPort(%s): %v", req.HostIf, err)
			}
		}
		if err := mgr.Close(context.Background(), true); err != nil {
			t.Fatalf("seed Close(preserve): %v", err)
		}
		return statePath
	}

	t.Run("concurrent DetachPort of failed/pending port does not resurrect it", func(t *testing.T) {
		statePath := seedTwoPorts(t)
		probe2Entered := make(chan struct{})
		releaseProbe2 := make(chan struct{})

		d := &Daemon{opts: Options{CNIStatePath: statePath}}
		mgr := newDaemonCNIPortManager(d, &stubCNIPlumber{
			onAttach: func(req api.CNIAttachRequest) error {
				if req.HostIf == "xpfpod-1" {
					return errors.New("transient attach failure on xpfpod-1")
				}
				return nil
			},
			onDetach: func(string) error { return nil },
		})
		mgr.hostLinkProbe = func(info api.CNIPortInfo) (bool, error) {
			if info.HostIf == "xpfpod-2" {
				close(probe2Entered)
				<-releaseProbe2
			}
			return true, nil
		}

		restoreDone := make(chan error, 1)
		go func() {
			restoreDone <- mgr.RestorePersistedPorts(context.Background())
		}()

		select {
		case <-probe2Entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for restore to enter probe for xpfpod-2")
		}

		// xpfpod-1 already failed attach and sits in pendingRestore; detach it
		// concurrently while restore is still probing xpfpod-2.
		if existed, err := mgr.DetachPort(context.Background(), "xpfpod-1"); err != nil || !existed {
			close(releaseProbe2)
			t.Fatalf("concurrent DetachPort(xpfpod-1) = (%v, %v), want (true, nil)", existed, err)
		}
		close(releaseProbe2)

		select {
		case <-restoreDone:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for RestorePersistedPorts to finish")
		}

		gotDisk := readPersistedCNIHostIfs20767(t, statePath)
		if len(gotDisk) != 1 || gotDisk[0] != "xpfpod-2" {
			t.Fatalf("concurrently detached xpfpod-1 resurrected on disk: %v", gotDisk)
		}
		live := mgr.ListPorts()
		if len(live) != 1 || live[0].HostIf != "xpfpod-2" {
			t.Fatalf("live ListPorts = %+v, want [xpfpod-2]", live)
		}
	})

	t.Run("concurrent Close(false) during restore does not resurrect cleared cni-ports.json", func(t *testing.T) {
		statePath := seedTwoPorts(t)
		probe1Entered := make(chan struct{})
		releaseProbe1 := make(chan struct{})

		d := &Daemon{opts: Options{CNIStatePath: statePath}}
		mgr := newDaemonCNIPortManager(d, &stubCNIPlumber{
			onAttach: func(api.CNIAttachRequest) error { return nil },
			onDetach: func(string) error { return nil },
		})
		mgr.hostLinkProbe = func(info api.CNIPortInfo) (bool, error) {
			if info.HostIf == "xpfpod-1" {
				close(probe1Entered)
				<-releaseProbe1
			}
			return true, nil
		}

		restoreDone := make(chan error, 1)
		go func() {
			restoreDone <- mgr.RestorePersistedPorts(context.Background())
		}()

		select {
		case <-probe1Entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for restore to enter probe for xpfpod-1")
		}

		// Non-hitless Close clears pendingRestore and writes empty cni-ports.json.
		if err := mgr.Close(context.Background(), false); err != nil {
			close(releaseProbe1)
			t.Fatalf("concurrent Close(false): %v", err)
		}
		close(releaseProbe1)

		select {
		case <-restoreDone:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for RestorePersistedPorts to finish after Close")
		}

		gotDisk := readPersistedCNIHostIfs20767(t, statePath)
		if len(gotDisk) != 0 {
			t.Fatalf("Close(false) cleared cni-ports.json but restore resurrected %v", gotDisk)
		}
		if live := mgr.ListPorts(); len(live) != 0 {
			t.Fatalf("expected 0 live ports after Close(false), got %+v", live)
		}
	})

	t.Run("concurrent AttachPort during restore does not truncate not-yet-restored ports on disk", func(t *testing.T) {
		statePath := seedTwoPorts(t)
		probe1Entered := make(chan struct{})
		releaseProbe1 := make(chan struct{})
		var probeOnce sync.Once

		d := &Daemon{opts: Options{CNIStatePath: statePath}}
		mgr := newDaemonCNIPortManager(d, &stubCNIPlumber{
			onAttach: func(api.CNIAttachRequest) error { return nil },
			onDetach: func(string) error { return nil },
		})
		mgr.hostLinkProbe = func(info api.CNIPortInfo) (bool, error) {
			if info.HostIf == "xpfpod-1" {
				probeOnce.Do(func() {
					close(probe1Entered)
					<-releaseProbe1
				})
			}
			return true, nil
		}

		restoreDone := make(chan error, 1)
		go func() {
			restoreDone <- mgr.RestorePersistedPorts(context.Background())
		}()

		select {
		case <-probe1Entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for restore to enter probe for xpfpod-1")
		}

		// Attach unrelated xpfpod-3 BEFORE xpfpod-1 and xpfpod-2 have finished
		// restoring; cni-ports.json MUST still contain all 3 ports immediately!
		if _, err := mgr.AttachPort(context.Background(), api.CNIAttachRequest{
			HostIf: "xpfpod-3", Mode: "veth", PodIP: "10.244.5.12", Zone: "k8s-pods",
		}); err != nil {
			close(releaseProbe1)
			t.Fatalf("concurrent AttachPort(xpfpod-3): %v", err)
		}
		midDisk := readPersistedCNIHostIfs20767(t, statePath)
		if len(midDisk) != 3 || midDisk[0] != "xpfpod-1" || midDisk[1] != "xpfpod-2" || midDisk[2] != "xpfpod-3" {
			close(releaseProbe1)
			t.Fatalf("concurrent AttachPort truncated not-yet-restored ports on disk: got %v", midDisk)
		}

		close(releaseProbe1)
		select {
		case err := <-restoreDone:
			if err != nil {
				t.Fatalf("RestorePersistedPorts returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for RestorePersistedPorts to finish")
		}

		finalDisk := readPersistedCNIHostIfs20767(t, statePath)
		if len(finalDisk) != 3 || finalDisk[0] != "xpfpod-1" || finalDisk[1] != "xpfpod-2" || finalDisk[2] != "xpfpod-3" {
			t.Fatalf("final persisted ports = %v, want [xpfpod-1 xpfpod-2 xpfpod-3]", finalDisk)
		}
		live := mgr.ListPorts()
		if len(live) != 3 {
			t.Fatalf("final live ports len = %d, want 3: %+v", len(live), live)
		}
	})
}
