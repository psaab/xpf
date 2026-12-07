package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// #19487: REST GET /api/v1/config/history must stamp each rollback slot with
// the time that generation was committed (agreeing with ListCommitHistoryRows)
// rather than the next-newer superseding commit's timestamp.
//
// RED-on-revert: Index 1 returns C3's timestamp (11:00:00) and Index 2 returns
// C2's timestamp (10:00:00).
func TestConfigHistoryHandlerMatchesCommitTimestamps19487(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	t1 := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)
	now := t1
	store.SetCommitClockForTesting(func() time.Time { return now })

	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		ts   time.Time
		host string
		desc string
	}{
		{t1, "rest-c1", "cmt-c1"},
		{t2, "rest-c2", "cmt-c2"},
		{t3, "rest-c3", "cmt-c3"},
	} {
		now = step.ts
		if err := store.SetFromInput("system host-name " + step.host); err != nil {
			t.Fatal(err)
		}
		if _, err := store.CommitWithDescription(step.desc); err != nil {
			t.Fatalf("commit %s: %v", step.desc, err)
		}
	}

	s := &Server{store: store}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/config/history", nil)
	s.configHistoryHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rr.Code, rr.Body.String())
	}

	var resp struct {
		Success bool           `json:"success"`
		Data    []HistoryEntry `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (body=%s)", err, rr.Body.String())
	}
	if !resp.Success || len(resp.Data) != 3 {
		t.Fatalf("resp = %+v, want success=true len=3", resp)
	}
	want := []HistoryEntry{
		{Index: 1, Timestamp: "2026-06-01 10:00:00"},
		{Index: 2, Timestamp: "2026-06-01 09:00:00"},
		{Index: 3, Timestamp: "initial (uncommitted)"},
	}
	for i, w := range want {
		if resp.Data[i] != w {
			t.Errorf("history[%d] = %+v, want %+v", i, resp.Data[i], w)
		}
	}

	rows, err := store.ListCommitHistoryRows(50)
	if err != nil {
		t.Fatalf("ListCommitHistoryRows: %v", err)
	}
	matched := 0
	for _, r := range rows {
		if r.RollbackSlot < 1 {
			continue
		}
		matched++
		got := resp.Data[r.RollbackSlot-1].Timestamp
		wantTS := r.Entry.Timestamp.Format("2006-01-02 15:04:05")
		if got != wantTS {
			t.Errorf("REST history slot %d timestamp = %q, want commit history slot %d timestamp %q",
				r.RollbackSlot, got, r.RollbackSlot, wantTS)
		}
	}
	if matched == 0 {
		t.Fatalf("anti-vacuity: expected >=1 rollback-labelled commit history row, got 0 (rows=%d)", len(rows))
	}
}
