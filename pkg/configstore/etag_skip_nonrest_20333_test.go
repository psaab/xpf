package configstore

import (
	"errors"
	"path/filepath"
	"testing"
)

// TestNonRESTMutationsSkipCandidateETagCompute20333 verifies that non-REST
// candidate mutation wrappers (used by CLI, gRPC, and event-engine) do not
// render and HMAC the full candidate tree under Store.mu, while REST *IfMatch
// callers continue to enforce preconditions and return the updated candidate
// ETag (#20333).
func TestNonRESTMutationsSkipCandidateETagCompute20333(t *testing.T) {
	dir := t.TempDir()
	s := newTestStoreAt(t, filepath.Join(dir, "xpf.conf"))
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	defer s.ExitConfigure()

	// Seed a rescue file so LoadRescueAsPlantClass can also be tested.
	if err := s.SetFromInput("system host-name base"); err != nil {
		t.Fatalf("seed host-name: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	if err := s.SaveRescueConfig(); err != nil {
		t.Fatalf("SaveRescueConfig: %v", err)
	}

	before := candidateETagComputeCount.Load()

	if err := s.SetFromInput("system host-name box1"); err != nil {
		t.Fatalf("SetFromInput: %v", err)
	}
	if err := s.Annotate([]string{"system", "host-name"}, "note"); err != nil {
		t.Fatalf("Annotate: %v", err)
	}
	if err := s.DeactivateFromInput("system host-name"); err != nil {
		t.Fatalf("DeactivateFromInput: %v", err)
	}
	if err := s.ActivateFromInput("system host-name"); err != nil {
		t.Fatalf("ActivateFromInput: %v", err)
	}
	if err := s.DeleteFromInput("system host-name"); err != nil {
		t.Fatalf("DeleteFromInput: %v", err)
	}
	if err := s.LoadOverride("system { host-name box2; }"); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if err := s.LoadMerge("system { domain-name example.com; }"); err != nil {
		t.Fatalf("LoadMerge: %v", err)
	}
	if _, err := s.LoadSet("set system host-name box3"); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if err := s.LoadRescueAsPlantClass("", ""); err != nil {
		t.Fatalf("LoadRescueAsPlantClass: %v", err)
	}

	if got := candidateETagComputeCount.Load() - before; got != 0 {
		t.Fatalf("non-REST mutations computed candidate ETag %d times under Store.mu, want 0", got)
	}

	// REST *IfMatch callers must still return non-empty ETags (both with nil
	// If-Match and with matching If-Match) and reject stale ETags.
	etag1, err := s.SetFromInputAsPlantClassIfMatch("", "", "system host-name rest1", nil)
	if err != nil || etag1 == "" {
		t.Fatalf("SetFromInputAsPlantClassIfMatch(nil) = (%q, %v), want non-empty ETag", etag1, err)
	}
	if want := s.CandidateETag(); etag1 != want {
		t.Fatalf("returned ETag %q != CandidateETag() %q", etag1, want)
	}

	etag2, err := s.SetFromInputAsPlantClassIfMatch("", "", "system host-name rest2", []string{etag1})
	if err != nil || etag2 == "" || etag2 == etag1 {
		t.Fatalf("SetFromInputAsPlantClassIfMatch(matching) = (%q, %v), want fresh ETag != %q", etag2, err, etag1)
	}

	if _, err := s.SetFromInputAsPlantClassIfMatch("", "", "system host-name rest3", []string{etag1}); err == nil {
		t.Fatal("stale If-Match unexpectedly succeeded")
	} else {
		var pfe *PreconditionFailedError
		if !errors.As(err, &pfe) {
			t.Fatalf("stale If-Match error = %v, want *PreconditionFailedError", err)
		}
	}
}
