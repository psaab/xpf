package configstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestConfigTreeETagKeyedAndRepresentationScoped(t *testing.T) {
	t1, errs := config.NewParser("system { host-name box1; }\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse t1: %v", errs)
	}
	t2, errs := config.NewParser("system { host-name box2; }\n").Parse()
	if len(errs) > 0 {
		t.Fatalf("parse t2: %v", errs)
	}

	e1 := ConfigTreeETag(t1)
	if e1 != ConfigTreeETag(t1) {
		t.Fatal("ConfigTreeETag must be deterministic within process")
	}
	// Must NOT equal unsalted SHA-256 of canonical tree text (prevents offline secret-guessing oracle).
	unsalted := sha256.Sum256([]byte(t1.Format()))
	if e1 == `"`+hex.EncodeToString(unsalted[:])+`"` {
		t.Fatal("ConfigTreeETag must be keyed with process HMAC secret, not unsalted SHA-256")
	}
	if e1 == ConfigTreeETag(t2) {
		t.Fatal("distinct trees must produce distinct ETags")
	}
	if ConfigTreeETagVariant(t1, "show|active|set|") == ConfigTreeETagVariant(t1, "show|active|json|") {
		t.Fatal("distinct representation variants must produce distinct ETags")
	}
	if ConfigTreeETagDiff(t1, t2) == ConfigTreeETagDiff(t2, t1) {
		t.Fatal("diff ETag must distinguish baseline vs target")
	}
}

func TestMatchETagHeaderValuesRFC9110(t *testing.T) {
	const cur = `"deadbeef"`
	cases := []struct {
		name        string
		values      []string
		strongOnly  bool
		wantPresent bool
		wantMatched bool
	}{
		{"absent", nil, true, false, false},
		{"empty-single-fails-closed", []string{""}, true, true, false},
		{"empty-first-second-mismatch", []string{"", `"other"`}, true, true, false},
		{"empty-first-second-match", []string{"", cur}, true, true, true},
		{"wildcard", []string{"*"}, true, true, true},
		{"strong-rejects-weak", []string{"W/" + cur}, true, true, false},
		{"weak-accepts-weak", []string{"W/" + cur}, false, true, true},
		{"comma-inside-quotes-not-split", []string{`"a,b", ` + cur}, true, true, true},
		{"comma-inside-quotes-no-false-match", []string{`"x, \"deadbeef\""`}, true, true, false},
		{"trailing-garbage-rejected", []string{cur + "garbage"}, true, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			present, matched, _ := MatchETagHeaderValues(tc.values, cur, tc.strongOnly)
			if present != tc.wantPresent || matched != tc.wantMatched {
				t.Fatalf("MatchETagHeaderValues(%v, strong=%v) = (present=%v, matched=%v), want (%v, %v)",
					tc.values, tc.strongOnly, present, matched, tc.wantPresent, tc.wantMatched)
			}
		})
	}
}

func TestStoreAtomicIfMatchAndHolderOrdering(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := store.EnterConfigureSession("sess-a"); err != nil {
		t.Fatalf("EnterConfigureSession: %v", err)
	}
	if err := store.LoadOverrideAs("sess-a", "system { host-name atomic-box; }\n"); err != nil {
		t.Fatalf("LoadOverrideAs: %v", err)
	}
	auth, err := store.AuthorizeCommitAs("sess-a", "test")
	if err != nil {
		t.Fatalf("AuthorizeCommitAs: %v", err)
	}
	_, gen, err := store.CompileCandidateGen()
	if err != nil {
		t.Fatalf("CompileCandidateGen: %v", err)
	}
	if _, err := store.CommitWithDescriptionGenAs(auth, "init", gen); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	activeETag := store.ActiveETag()
	candETag := store.CandidateETag()

	// Non-holder with wrong If-Match MUST get ErrConfigLockedByOther (never PreconditionFailedError disclosing ETag).
	if _, err := store.SetFromInputAsPlantClassIfMatch("sess-b", "", "system host-name evil", []string{`"wrong"`}); !errors.Is(err, ErrConfigLockedByOther) {
		t.Fatalf("non-holder expected ErrConfigLockedByOther, got %v", err)
	}
	if _, err := store.AuthorizeCommitAsIfMatch("sess-b", "evil", []string{`"wrong"`}); !errors.Is(err, ErrConfigLockedByOther) {
		t.Fatalf("non-holder commit auth expected ErrConfigLockedByOther, got %v", err)
	}

	// Holder with wrong If-Match gets PreconditionFailedError carrying current ETag.
	_, err = store.SetFromInputAsPlantClassIfMatch("sess-a", "", "system host-name box2", []string{`"wrong"`})
	var pfe *PreconditionFailedError
	if !errors.As(err, &pfe) || pfe.Current != candETag {
		t.Fatalf("holder stale If-Match expected PreconditionFailedError(cur=%q), got %v", candETag, err)
	}

	// Holder with matching If-Match succeeds and returns updated candidate ETag.
	newCandETag, err := store.SetFromInputAsPlantClassIfMatch("sess-a", "", "system host-name box2", []string{candETag})
	if err != nil {
		t.Fatalf("SetFromInputAsPlantClassIfMatch: %v", err)
	}
	if newCandETag == "" || newCandETag == candETag {
		t.Fatalf("expected candidate ETag to advance: %q -> %q", candETag, newCandETag)
	}

	// AuthorizeCommitAsIfMatch pins active If-Match and re-verifies at promotion.
	if _, err := store.AuthorizeCommitAsIfMatch("sess-a", "test", []string{`"wrong"`}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("expected ErrPreconditionFailed on stale commit If-Match, got %v", err)
	}
	auth2, err := store.AuthorizeCommitAsIfMatch("sess-a", "test", []string{activeETag})
	if err != nil {
		t.Fatalf("AuthorizeCommitAsIfMatch: %v", err)
	}
	_, gen2, err := store.CompileCandidateGen()
	if err != nil {
		t.Fatalf("CompileCandidateGen 2: %v", err)
	}
	if _, err := store.CommitWithDescriptionGenAs(auth2, "v2", gen2); err != nil {
		t.Fatalf("Commit v2: %v", err)
	}
	if store.ActiveETag() == activeETag {
		t.Fatal("active ETag did not advance after commit")
	}
}
