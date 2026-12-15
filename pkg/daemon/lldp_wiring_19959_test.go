package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cli"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/lldp"
)

func captureStdout19959(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	fn()
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return out
}

// #19959: Exercise normal daemon wiring (both grpcServerConfig and the console
// SetLLDPNeighborsFn callback wired to d.lldpMgr.Snapshot()) across disabled,
// all-unresolved, running-empty, and populated generations so stopped
// discovery is never conflated with a running-empty neighbor table on either
// command surface.
func TestLLDPDaemonWiringStoppedUnresolvedEmptyPopulated19959(t *testing.T) {
	present := map[string]bool{}
	lldp.SetInterfaceByNameForTesting(func(name string) (*net.Interface, error) {
		if present[name] {
			return &net.Interface{Index: 4, Name: name}, nil
		}
		return nil, errors.New("no such interface: " + name)
	})
	lldp.StubIfSessionForTesting(true, nil)
	t.Cleanup(func() {
		lldp.SetInterfaceByNameForTesting(nil)
		lldp.StubIfSessionForTesting(false, nil)
	})

	store, err := configstore.New(t.TempDir() + "/xpf.conf")
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	mgr := lldp.New()
	t.Cleanup(mgr.Stop)
	d := &Daemon{
		store:     store,
		lldpMgr:   mgr,
		daemonCtx: context.Background(),
	}

	// Real daemon gRPC wiring via (*Daemon).grpcServerConfig.
	gcfg := d.grpcServerConfig(nil, nil)
	if gcfg.LLDPNeighborsFn == nil {
		t.Fatal("grpcServerConfig must wire LLDPNeighborsFn")
	}
	srv := grpcapi.NewServer("", gcfg)

	// Console CLI wired with the exact daemon_run.go callback pattern.
	shell := cli.New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	shell.SetLLDPNeighborsFn(func() lldp.NeighborSnapshot {
		if d.lldpMgr != nil {
			return d.lldpMgr.Snapshot()
		}
		return lldp.NeighborSnapshot{}
	})

	showBoth := func(t *testing.T) (cliOut, grpcOut string) {
		t.Helper()
		resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "lldp-neighbors"})
		if err != nil {
			t.Fatalf("gRPC ShowText(lldp-neighbors) error: %v", err)
		}
		grpcOut = resp.GetOutput()
		var cliErr error
		cliOut = captureStdout19959(t, func() {
			cliErr = shell.ExecForTest("show lldp neighbors")
		})
		if cliErr != nil {
			t.Fatalf("CLI show lldp neighbors error: %v", cliErr)
		}
		return cliOut, grpcOut
	}

	// 1. Disabled / unconfigured.
	d.reconcileLLDP(&config.Config{})
	cliOut, grpcOut := showBoth(t)
	if grpcOut != "LLDP not running\n" || cliOut != "LLDP not running\n" {
		t.Fatalf("disabled: cli=%q grpc=%q, want LLDP not running", cliOut, grpcOut)
	}

	// 2. All-unresolved generation (configured ge-0/0/0 does not exist yet).
	cfg := lldpCfg(false, "ge-0/0/0")
	d.reconcileLLDP(cfg)
	cliOut, grpcOut = showBoth(t)
	if grpcOut != "LLDP not running\n" || cliOut != "LLDP not running\n" {
		t.Fatalf("all-unresolved: cli=%q grpc=%q, want LLDP not running", cliOut, grpcOut)
	}

	// 3. Running-empty generation (ge-0/0/0 appears, live session started, 0 neighbors).
	present["ge-0-0-0"] = true
	d.reconcileLLDP(cfg)
	cliOut, grpcOut = showBoth(t)
	if grpcOut != "No LLDP neighbors discovered\n" || cliOut != "No LLDP neighbors discovered\n" {
		t.Fatalf("running-empty: cli=%q grpc=%q, want No LLDP neighbors discovered", cliOut, grpcOut)
	}

	// 4. Populated generation.
	mgr.LearnNeighborForTesting("ge-0-0-0", &lldp.Neighbor{
		ChassisID:      "00:11:22:33:44:55",
		ChassisSubtype: 4,
		PortID:         "ge-0/0/9",
		PortSubtype:    5,
		SystemName:     "agg-sw1",
		TTL:            120,
		LastSeen:       time.Now(),
		ExpiresAt:      time.Now().Add(120 * time.Second),
	})
	cliOut, grpcOut = showBoth(t)
	if !strings.Contains(grpcOut, `"00:11:22:33:44:55"`) || !strings.Contains(grpcOut, `"agg-sw1"`) {
		t.Fatalf("populated gRPC output missing neighbor:\n%s", grpcOut)
	}
	if !strings.Contains(cliOut, `"00:11:22:33:44:55"`) || !strings.Contains(cliOut, `"agg-sw1"`) {
		t.Fatalf("populated CLI output missing neighbor:\n%s", cliOut)
	}
}
