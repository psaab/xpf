package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/vrrp"
)

func newTrackedVRRPStore19655(t *testing.T) *configstore.Store {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	lines := []string{
		"set interfaces ge-0/0/2 unit 0 family inet address 10.0.56.2/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 virtual-address 10.0.55.1",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 priority 100",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.55.2/24 vrrp-group 10 track interface ge-0/0/2 priority-cost 50",
	}
	if _, err := store.LoadSet(strings.Join(lines, "\n")); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return store
}

func vrrpStatusVia19655(t *testing.T, s *Server) VRRPStatusResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	s.vrrpHandler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/security/vrrp", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/security/vrrp status = %d, want 200", rec.Code)
	}
	var env struct {
		Data VRRPStatusResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode body %q: %v", rec.Body.String(), err)
	}
	return env.Data
}

func TestRESTVRRPReportsEffectivePriorityDuringTrackDemotion19655(t *testing.T) {
	store := newTrackedVRRPStore19655(t)
	cfg := store.ActiveConfig()
	collected := vrrp.CollectInstances(cfg)
	if len(collected) != 1 {
		t.Fatalf("CollectInstances len = %d, want 1", len(collected))
	}
	inst := *collected[0]

	mgr := vrrp.NewManager()
	t.Cleanup(mgr.Stop)
	mgr.SeedInstanceForTesting(inst, vrrp.StateMaster)

	s := NewServer(Config{
		Addr:    "127.0.0.1:0",
		Store:   store,
		VRRPMgr: mgr,
	})

	// 1. Tracked link UP: configured=100, effective=100, track_down=false.
	resp := vrrpStatusVia19655(t, s)
	if len(resp.Instances) != 1 {
		t.Fatalf("instances len = %d, want 1", len(resp.Instances))
	}
	row := resp.Instances[0]
	if row.Priority != 100 || row.EffectivePriority != 100 || row.TrackDown {
		t.Fatalf("track up: got pri=%d eff=%d track_down=%t, want 100/100/false", row.Priority, row.EffectivePriority, row.TrackDown)
	}
	if !strings.Contains(resp.ServiceStatus, "priority=100") {
		t.Fatalf("track up ServiceStatus = %q, want priority=100", resp.ServiceStatus)
	}

	// 2. Tracked link DOWN: configured=100, effective=50, track_down=true.
	if !mgr.SetTrackDownForTesting(inst.Interface, inst.GroupID, inst.Family, true) {
		t.Fatal("SetTrackDownForTesting(true) returned false")
	}
	resp = vrrpStatusVia19655(t, s)
	row = resp.Instances[0]
	if row.Priority != 100 || row.EffectivePriority != 50 || !row.TrackDown {
		t.Fatalf("track down: got pri=%d eff=%d track_down=%t, want 100/50/true", row.Priority, row.EffectivePriority, row.TrackDown)
	}
	if !strings.Contains(resp.ServiceStatus, "priority=50") || !strings.Contains(resp.ServiceStatus, "track down") {
		t.Fatalf("track down ServiceStatus = %q, want priority=50 and track down", resp.ServiceStatus)
	}

	// 3. Tracked link RECOVERED: configured=100, effective=100, track_down=false.
	if !mgr.SetTrackDownForTesting(inst.Interface, inst.GroupID, inst.Family, false) {
		t.Fatal("SetTrackDownForTesting(false) returned false")
	}
	resp = vrrpStatusVia19655(t, s)
	row = resp.Instances[0]
	if row.Priority != 100 || row.EffectivePriority != 100 || row.TrackDown {
		t.Fatalf("track recovered: got pri=%d eff=%d track_down=%t, want 100/100/false", row.Priority, row.EffectivePriority, row.TrackDown)
	}
}
