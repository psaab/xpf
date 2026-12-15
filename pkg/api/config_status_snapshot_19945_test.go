package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// TestConfigStatusHandlerAtomicSnapshot_19945 pins #19945 on REST
// GET /api/v1/config/status: the handler must sample mode, dirty, and
// confirm-pending from one atomic Store snapshot so concurrent enter/edit/exit
// activity can never render {in_config_mode: false, dirty: true}, while
// legitimate pending confirmation after exit remains visible.
func TestConfigStatusHandlerAtomicSnapshot_19945(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "config"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	srv := &Server{store: store}

	readStatus := func() ConfigModeStatus {
		t.Helper()
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/config/status", nil)
		srv.configStatusHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rr.Code)
		}
		var env struct {
			Success bool             `json:"success"`
			Data    ConfigModeStatus `json:"data"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return env.Data
	}

	// Pending confirmation must remain visible after exiting config mode.
	if err := store.EnterConfigureSession("rest-19945"); err != nil {
		t.Fatalf("EnterConfigureSession: %v", err)
	}
	if err := store.SetFromInputAs("rest-19945", "system host-name rest-confirm-19945"); err != nil {
		t.Fatalf("SetFromInputAs: %v", err)
	}
	if _, err := store.CommitConfirmed(10); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	store.ExitConfigureSession("rest-19945")
	if got := readStatus(); got.InConfigMode || got.Dirty || !got.ConfirmPending {
		t.Fatalf("post-exit confirm status = %+v, want {false false true}", got)
	}
	if err := store.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 300; i++ {
			if err := store.EnterConfigureSession("rest-race"); err != nil {
				continue
			}
			_ = store.SetFromInputAs("rest-race", "system host-name rest-race-19945")
			store.ExitConfigureSession("rest-race")
		}
		close(stop)
	}()

	for {
		select {
		case <-stop:
			wg.Wait()
			return
		default:
			got := readStatus()
			if !got.InConfigMode && got.Dirty {
				t.Fatalf("REST /api/v1/config/status returned torn tuple: %+v", got)
			}
		}
	}
}
