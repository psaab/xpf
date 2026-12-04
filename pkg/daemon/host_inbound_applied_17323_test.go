package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/cli"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func captureStdout17323(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() {
		os.Stdout = orig
	}()

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	fn()
	_ = w.Close()
	<-done
	_ = r.Close()
	return buf.String()
}

// #17323: end-to-end daemon latch -> all frontend projections agreement test.
//
// Wires a single Daemon.HostInboundApplied callback into console *cli.CLI
// (`show security zones` and `show security zones detail`), grpcapi.Server
// (`GetZones` and `ShowText zones-detail`), and api.Server (`GET
// /api/v1/security/zones`), then steps the daemon through cold-boot
// (`not-established`), failed re-render (`stale` gen 3 with gap fence and
// retained barrier), recovery (`current` gen 4 with cleared failure/fence/
// barrier), and finally a nil-*Daemon callback (omitted everywhere).
func TestHostInboundAppliedDaemonToSurfacesAgreement17323(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	store.SetCompiledForTesting(&config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"untrust": {
					Name:       "untrust",
					Interfaces: []string{"ge-0/0/0.0"},
				},
			},
		},
	})

	d := &Daemon{}
	shell := cli.New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	shell.SetHostInboundAppliedFn(d.HostInboundApplied)

	grpcSrv := grpcapi.NewServer("", grpcapi.Config{
		Store:                store,
		HostInboundAppliedFn: d.HostInboundApplied,
	})

	apiSrv := api.NewServer(api.Config{
		Addr:                 "127.0.0.1:0",
		Store:                store,
		Auth:                 &api.AuthConfig{APIKeys: map[string]bool{"test-key-17323": true}},
		HostInboundAppliedFn: d.HostInboundApplied,
	})
	srvCtx, srvCancel := context.WithCancel(context.Background())
	if err := apiSrv.Start(srvCtx); err != nil {
		srvCancel()
		t.Fatalf("apiSrv.Start: %v", err)
	}
	defer func() {
		srvCancel()
		apiSrv.Wait()
	}()
	httpClient := &http.Client{Timeout: 5 * time.Second}
	restURL := "http://" + apiSrv.EffectiveHTTPAddr() + "/api/v1/security/zones"

	queryREST := func(t *testing.T) api.ZoneInfo {
		t.Helper()
		reqCtx, reqCancel := context.WithTimeout(srvCtx, 5*time.Second)
		defer reqCancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, restURL, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer test-key-17323")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("REST GET: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read REST body: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("REST status = %d, want 200; body=%s", resp.StatusCode, string(body))
		}
		var env struct {
			Success bool           `json:"success"`
			Data    []api.ZoneInfo `json:"data"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Fatalf("decode REST response: %v; body=%s", err, string(body))
		}
		if len(env.Data) != 1 {
			t.Fatalf("REST zones len = %d, want 1", len(env.Data))
		}
		return env.Data[0]
	}

	assertAllSurfaces := func(t *testing.T, wantState string, wantGen uint64, wantFailUnix int64, wantGap, wantBarrier bool, wantBarrierDetail string) {
		t.Helper()
		wantLine := "Host-inbound applied: " + wantState + " (generation "
		// Console non-detail + detail
		for _, cmd := range []string{"show security zones", "show security zones detail"} {
			out := captureStdout17323(t, func() {
				if err := shell.ExecForTest(cmd); err != nil {
					t.Fatalf("console %q: %v", cmd, err)
				}
			})
			if !strings.Contains(out, wantLine) {
				t.Errorf("console %q missing %q:\n%s", cmd, wantLine, out)
			}
			if wantGap != strings.Contains(out, "Host-inbound gap fence: ACTIVE") {
				t.Errorf("console %q gap fence presence mismatch (want=%v):\n%s", cmd, wantGap, out)
			}
			if wantBarrier != strings.Contains(out, "Host-inbound barrier: RETAINED") {
				t.Errorf("console %q barrier presence mismatch (want=%v):\n%s", cmd, wantBarrier, out)
			}
			if wantBarrierDetail != "" && !strings.Contains(out, wantBarrierDetail) {
				t.Errorf("console %q missing barrier detail %q:\n%s", cmd, wantBarrierDetail, out)
			}
		}

		// gRPC GetZones
		reqCtx, reqCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer reqCancel()
		gzResp, err := grpcSrv.GetZones(reqCtx, &pb.GetZonesRequest{})
		if err != nil {
			t.Fatalf("GetZones: %v", err)
		}
		ap := gzResp.GetZones()[0].GetHostInboundApplied()
		if ap == nil {
			t.Fatal("GetZones returned nil host_inbound_applied")
		}
		if ap.GetState() != wantState || ap.GetGeneration() != wantGen ||
			ap.GetLastFailureUnixSec() != wantFailUnix || ap.GetGapFenceActive() != wantGap ||
			ap.GetBarrierRetained() != wantBarrier || ap.GetBarrierPendingDetail() != wantBarrierDetail {
			t.Errorf("GetZones host_inbound_applied = %+v, want state=%q gen=%d fail=%d gap=%v barrier=%v detail=%q",
				ap, wantState, wantGen, wantFailUnix, wantGap, wantBarrier, wantBarrierDetail)
		}

		// gRPC ShowText zones-detail
		stResp, err := grpcSrv.ShowText(reqCtx, &pb.ShowTextRequest{Topic: "zones-detail"})
		if err != nil {
			t.Fatalf("ShowText zones-detail: %v", err)
		}
		stOut := stResp.GetOutput()
		if !strings.Contains(stOut, wantLine) {
			t.Errorf("ShowText zones-detail missing %q:\n%s", wantLine, stOut)
		}
		if wantGap != strings.Contains(stOut, "Host-inbound gap fence: ACTIVE") {
			t.Errorf("ShowText gap fence mismatch (want=%v):\n%s", wantGap, stOut)
		}
		if wantBarrier != strings.Contains(stOut, "Host-inbound barrier: RETAINED") {
			t.Errorf("ShowText barrier mismatch (want=%v):\n%s", wantBarrier, stOut)
		}

		// REST API
		restAp := queryREST(t).HostInboundApplied
		if restAp == nil {
			t.Fatal("REST returned nil host_inbound_applied")
		}
		if restAp.State != wantState || restAp.Generation != wantGen ||
			restAp.LastFailureUnixSec != wantFailUnix || restAp.GapFenceActive != wantGap ||
			restAp.BarrierRetained != wantBarrier || restAp.BarrierPendingDetail != wantBarrierDetail {
			t.Errorf("REST host_inbound_applied = %+v, want state=%q gen=%d fail=%d gap=%v barrier=%v detail=%q",
				restAp, wantState, wantGen, wantFailUnix, wantGap, wantBarrier, wantBarrierDetail)
		}
	}

	// Phase 1: Cold boot (not-established, gen 0).
	t.Run("cold-boot not-established", func(t *testing.T) {
		assertAllSurfaces(t, "not-established", 0, 0, false, false, "")
	})

	// Phase 2: Established gen 3, then failed re-render + gap fence + retained barrier -> stale.
	t.Run("stale gen 3 with gap fence and retained barrier", func(t *testing.T) {
		d.hostInboundEnforced.Store(true)
		d.noteHostInboundApplySucceeded() // gen 1
		d.noteHostInboundApplySucceeded() // gen 2
		d.noteHostInboundApplySucceeded() // gen 3
		d.noteHostInboundApplyFailed(time.Unix(1700000000, 0))
		d.hostInboundGapFenceActive.Store(true)
		d.earlyInputBarrierStateMu.Lock()
		d.earlyInputHandoffPendingSince = time.Unix(1700000000, 0)
		d.earlyInputHandoffPendingDetail = "untrust/ge-0-0-0.0 inet6"
		d.earlyInputBarrierStateMu.Unlock()

		assertAllSurfaces(t, "stale", 3, 1700000000, true, true, "untrust/ge-0-0-0.0 inet6")
	})

	// Phase 3: Recovery -> current gen 4, failure/gap/barrier cleared.
	t.Run("post-recovery current gen 4", func(t *testing.T) {
		d.noteHostInboundApplySucceeded() // gen 4
		d.earlyInputHandoffDone.Store(true)
		assertAllSurfaces(t, "current", 4, 0, false, false, "")
	})

	// Phase 4: Nil daemon claims nothing (omitted everywhere).
	t.Run("nil daemon omits applied state everywhere", func(t *testing.T) {
		var nilDaemon *Daemon
		nilShell := cli.New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
		nilShell.SetHostInboundAppliedFn(nilDaemon.HostInboundApplied)
		for _, cmd := range []string{"show security zones", "show security zones detail"} {
			out := captureStdout17323(t, func() {
				if err := nilShell.ExecForTest(cmd); err != nil {
					t.Fatalf("nil-daemon console %q: %v", cmd, err)
				}
			})
			if strings.Contains(out, "Host-inbound applied:") {
				t.Errorf("nil-daemon console %q unexpectedly rendered applied state:\n%s", cmd, out)
			}
		}

		nilGRPC := grpcapi.NewServer("", grpcapi.Config{
			Store:                store,
			HostInboundAppliedFn: nilDaemon.HostInboundApplied,
		})
		reqCtx, reqCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer reqCancel()
		gz, err := nilGRPC.GetZones(reqCtx, &pb.GetZonesRequest{})
		if err != nil {
			t.Fatalf("nil-daemon GetZones: %v", err)
		}
		if ap := gz.GetZones()[0].GetHostInboundApplied(); ap != nil {
			t.Errorf("nil-daemon GetZones = %+v, want nil", ap)
		}
		st, err := nilGRPC.ShowText(reqCtx, &pb.ShowTextRequest{Topic: "zones-detail"})
		if err != nil {
			t.Fatalf("nil-daemon ShowText: %v", err)
		}
		if strings.Contains(st.GetOutput(), "Host-inbound applied:") {
			t.Errorf("nil-daemon ShowText rendered applied state:\n%s", st.GetOutput())
		}

		nilAPI := api.NewServer(api.Config{
			Addr:                 "127.0.0.1:0",
			Store:                store,
			Auth:                 &api.AuthConfig{APIKeys: map[string]bool{"test-key-17323": true}},
			HostInboundAppliedFn: nilDaemon.HostInboundApplied,
		})
		nilCtx, nilCancel := context.WithCancel(context.Background())
		if err := nilAPI.Start(nilCtx); err != nil {
			nilCancel()
			t.Fatalf("nilAPI.Start: %v", err)
		}
		defer func() {
			nilCancel()
			nilAPI.Wait()
		}()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://"+nilAPI.EffectiveHTTPAddr()+"/api/v1/security/zones", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer test-key-17323")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("nil-daemon REST GET: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read nil-daemon REST body: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("nil-daemon REST status = %d, want 200; body=%s", resp.StatusCode, string(body))
		}
		if strings.Contains(string(body), "host_inbound_applied") {
			t.Errorf("nil-daemon REST rendered host_inbound_applied:\n%s", string(body))
		}
	})
}
