package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #17323: end-to-end daemon latch -> frontend projection agreement test.
//
// Drives a single *Daemon whose host-inbound latch reached generation 3 and
// then suffered a failed render (Established=true, LastApplyFailed=true,
// Generation=3 -> StateLabel()=="stale"), and verifies that wiring
// d.HostInboundApplied directly into grpcapi.Server (both GetZones and
// ShowText zones-detail) and api.Server (REST /api/v1/security/zones) yields
// the identical "stale" + generation 3 projection on every wire surface.
// (Console show security zones [detail] and cmd/cli GetZones rendering are
// pinned in pkg/cli and cmd/cli with the same hostinbound.Applied fixture.)
func TestHostInboundAppliedDaemonToSurfacesAgreement17323(t *testing.T) {
	d := &Daemon{}
	d.hostInboundEnforced.Store(true)
	d.noteHostInboundApplySucceeded() // gen 1
	d.noteHostInboundApplySucceeded() // gen 2
	d.noteHostInboundApplySucceeded() // gen 3
	d.noteHostInboundApplyFailed(time.Unix(1700000000, 0))

	got := d.HostInboundApplied()
	if !got.Known || !got.Established || !got.LastApplyFailed || got.Generation != 3 || got.StateLabel() != "stale" {
		t.Fatalf("daemon latch unexpected: %+v label=%q", got, got.StateLabel())
	}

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

	// 1. gRPC Server: structured GetZones + ShowText zones-detail.
	grpcSrv := grpcapi.NewServer("", grpcapi.Config{
		Store:                store,
		HostInboundAppliedFn: d.HostInboundApplied,
	})
	gzResp, err := grpcSrv.GetZones(context.Background(), &pb.GetZonesRequest{})
	if err != nil {
		t.Fatalf("GetZones: %v", err)
	}
	if len(gzResp.GetZones()) != 1 {
		t.Fatalf("GetZones returned %d zones, want 1", len(gzResp.GetZones()))
	}
	ap := gzResp.GetZones()[0].GetHostInboundApplied()
	if ap == nil {
		t.Fatal("GetZones returned nil host_inbound_applied")
	}
	if ap.GetState() != "stale" || ap.GetGeneration() != 3 || ap.GetLastFailureUnixSec() != 1700000000 {
		t.Errorf("GetZones host_inbound_applied = %+v, want state=stale gen=3 fail=1700000000", ap)
	}

	stResp, err := grpcSrv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "zones-detail"})
	if err != nil {
		t.Fatalf("ShowText zones-detail: %v", err)
	}
	if !strings.Contains(stResp.GetOutput(), "Host-inbound applied: stale (generation 3)") {
		t.Errorf("ShowText zones-detail missing stale line:\n%s", stResp.GetOutput())
	}

	// 2. REST API: GET /api/v1/security/zones over the real loopback HTTP leg.
	apiSrv := api.NewServer(api.Config{
		Addr:                 "127.0.0.1:0",
		Store:                store,
		Auth:                 &api.AuthConfig{APIKeys: map[string]bool{"test-key-17323": true}},
		HostInboundAppliedFn: d.HostInboundApplied,
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := apiSrv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("apiSrv.Start: %v", err)
	}
	defer func() {
		cancel()
		apiSrv.Wait()
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+apiSrv.EffectiveHTTPAddr()+"/api/v1/security/zones", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer test-key-17323")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("REST GET /api/v1/security/zones: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read REST body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("REST /api/v1/security/zones status = %d, want 200; body=%s", resp.StatusCode, string(body))
	}
	var env struct {
		Success bool           `json:"success"`
		Data    []api.ZoneInfo `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode REST response: %v; body=%s", err, string(body))
	}
	if len(env.Data) != 1 || env.Data[0].HostInboundApplied == nil {
		t.Fatalf("REST zones missing host_inbound_applied: %+v", env.Data)
	}
	restAp := env.Data[0].HostInboundApplied
	if restAp.State != "stale" || restAp.Generation != 3 || restAp.LastFailureUnixSec != 1700000000 {
		t.Errorf("REST host_inbound_applied = %+v, want state=stale gen=3 fail=1700000000", restAp)
	}
}
