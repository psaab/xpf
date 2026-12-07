package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19487: gRPC ListHistory (rendered by remote CLI `show system rollback`) must
// return each rollback slot's own commit timestamp matching `show system commit
// history`, and render the initial pre-first-commit empty tree explicitly
// instead of Go's zero time.
//
// RED-on-revert: ListHistory returns C3's timestamp (11:00:00) for Index 1 and
// C2's timestamp (10:00:00) for Index 2.
func TestListHistoryMatchesCommitHistoryTimestamps19487(t *testing.T) {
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
		{t1, "grpc-c1", "cmt-c1"},
		{t2, "grpc-c2", "cmt-c2"},
		{t3, "grpc-c3", "cmt-c3"},
	} {
		now = step.ts
		if err := store.SetFromInput("system host-name " + step.host); err != nil {
			t.Fatal(err)
		}
		if _, err := store.CommitWithDescription(step.desc); err != nil {
			t.Fatalf("commit %s: %v", step.desc, err)
		}
	}

	srv := &Server{store: store}
	resp, err := srv.ListHistory(context.Background(), &pb.ListHistoryRequest{})
	if err != nil {
		t.Fatalf("ListHistory: %v", err)
	}
	if len(resp.Entries) != 3 {
		t.Fatalf("len(ListHistory.Entries) = %d, want 3", len(resp.Entries))
	}
	want := []struct {
		index int32
		ts    string
	}{
		{1, "2026-06-01 10:00:00"},
		{2, "2026-06-01 09:00:00"},
		{3, "initial (uncommitted)"},
	}
	for i, w := range want {
		got := resp.Entries[i]
		if got.Index != w.index || got.Timestamp != w.ts {
			t.Errorf("ListHistory[%d] = (index=%d, ts=%q), want (index=%d, ts=%q)",
				i, got.Index, got.Timestamp, w.index, w.ts)
		}
	}

	var buf strings.Builder
	if err := srv.showCommitHistory(&buf); err != nil {
		t.Fatalf("showCommitHistory: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "   1  "+resp.Entries[0].Timestamp) {
		t.Errorf("ListHistory slot 1 timestamp %q disagrees with showCommitHistory:\n%s", resp.Entries[0].Timestamp, out)
	}
	if !strings.Contains(out, "   2  "+resp.Entries[1].Timestamp) {
		t.Errorf("ListHistory slot 2 timestamp %q disagrees with showCommitHistory:\n%s", resp.Entries[1].Timestamp, out)
	}
}
