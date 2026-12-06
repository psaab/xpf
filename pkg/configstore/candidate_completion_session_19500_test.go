package configstore

import (
	"path/filepath"
	"sync"
	"testing"
)

// #19500: CandidateConfigForCompletionAs must enforce session lock ownership
// atomically under s.mu.RLock without compiling s.candidate or contending on
// completionMu for non-owning callers.
func TestCandidateConfigForCompletionAsSessionIsolation19500(t *testing.T) {
	s := newTestStoreAt(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFromInput("security zones security-zone active-zone-19500"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatal(err)
	}
	s.ExitConfigure()

	for _, tc := range []struct {
		name  string
		enter func() (string, error)
		exit  func(string)
	}{
		{
			name: "shared-session",
			enter: func() (string, error) {
				return "session-a", s.EnterConfigureSession("session-a")
			},
			exit: func(id string) { s.ExitConfigureSession(id) },
		},
		{
			name: "exclusive-session",
			enter: func() (string, error) {
				return "session-excl", s.EnterConfigureExclusive("session-excl")
			},
			exit: func(id string) { s.ExitConfigureSession(id) },
		},
		{
			name: "system-holder",
			enter: func() (string, error) {
				return s.EnterConfigureSystem(EventEnginePrincipal)
			},
			exit: func(id string) { s.ExitConfigureSession(id) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holder, err := tc.enter()
			if err != nil {
				t.Fatalf("enter: %v", err)
			}
			defer tc.exit(holder)

			if err := s.SetFromInputAs(holder, "security zones security-zone staged-"+tc.name); err != nil {
				t.Fatalf("SetFromInputAs: %v", err)
			}

			// Snapshot cache gen before non-holder probes; non-holders must
			// return (nil, false, false) without compiling s.candidate.
			s.mu.RLock()
			wantGen := s.candidateGen
			s.mu.RUnlock()
			s.completionMu.Lock()
			genBefore := s.completionCacheGen
			s.completionMu.Unlock()
			if genBefore == wantGen {
				t.Fatalf("precondition failed: completion cache already at candidateGen %d", wantGen)
			}

			for _, probe := range []struct {
				sid            string
				allowOwnerless bool
			}{
				{"", true},
				{"", false},
				{"other-session", true},
				{"other-session", false},
			} {
				if cfg, suppressed, ok := s.CandidateConfigForCompletionAs(probe.sid, probe.allowOwnerless); ok || cfg != nil || suppressed {
					t.Fatalf("non-holder (%q, allowOwnerless=%v) got (%v, %v, %v), want (nil, false, false)",
						probe.sid, probe.allowOwnerless, cfg, suppressed, ok)
				}
			}

			s.completionMu.Lock()
			genAfterNonHolder := s.completionCacheGen
			s.completionMu.Unlock()
			if genAfterNonHolder != genBefore {
				t.Fatalf("non-holder probes compiled candidate: completionCacheGen changed %d -> %d",
					genBefore, genAfterNonHolder)
			}

			// Positive control: the owning session receives the compiled
			// candidate with catalogueSuppressed=false (already committed).
			cfg, suppressed, ok := s.CandidateConfigForCompletionAs(holder, false)
			if !ok || cfg == nil {
				t.Fatalf("holder %q got (%v, %v, %v), want compiled candidate", holder, cfg, suppressed, ok)
			}
			if suppressed {
				t.Fatalf("holder %q after commit got catalogueSuppressed=true, want false", holder)
			}
			if _, exists := cfg.Security.Zones["staged-"+tc.name]; !exists {
				t.Fatalf("holder %q candidate missing staged zone", holder)
			}

			s.completionMu.Lock()
			genAfterHolder := s.completionCacheGen
			s.completionMu.Unlock()
			if genAfterHolder != wantGen {
				t.Fatalf("holder compile did not populate cache: got %d, want %d", genAfterHolder, wantGen)
			}
		})
	}
}

func TestCandidateConfigForCompletionAsOwnerlessAndReclaimed19500(t *testing.T) {
	s := newTestStoreAt(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := s.EnterConfigureSession("evicted-session"); err != nil {
		t.Fatal(err)
	}
	s.ForceExitConfigure()

	// Ownerless fixture on a never-committed store.
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	defer s.ExitConfigure()
	if err := s.SetFromInput("security zones security-zone ownerless-zone-19500"); err != nil {
		t.Fatal(err)
	}

	// allowOwnerless=false rejects even empty sessionID.
	if cfg, suppressed, ok := s.CandidateConfigForCompletionAs("", false); ok || cfg != nil || suppressed {
		t.Fatalf("allowOwnerless=false got (%v, %v, %v), want (nil, false, false)", cfg, suppressed, ok)
	}
	// Named session with allowOwnerless=false is rejected.
	if cfg, suppressed, ok := s.CandidateConfigForCompletionAs("conn-other", false); ok || cfg != nil || suppressed {
		t.Fatalf("named session allowOwnerless=false got (%v, %v, %v), want (nil, false, false)", cfg, suppressed, ok)
	}
	// Reclaimed session is rejected even if allowOwnerless=true.
	if cfg, suppressed, ok := s.CandidateConfigForCompletionAs("evicted-session", true); ok || cfg != nil || suppressed {
		t.Fatalf("reclaimed session got (%v, %v, %v), want (nil, false, false)", cfg, suppressed, ok)
	}
	// Legacy ownerless fixture with allowOwnerless=true succeeds and reports
	// catalogueSuppressed=true because the store has never committed.
	cfg, suppressed, ok := s.CandidateConfigForCompletionAs("", true)
	if !ok || cfg == nil || !suppressed {
		t.Fatalf("ownerless legacy got (%v, suppressed=%v, ok=%v), want (non-nil, true, true)", cfg, suppressed, ok)
	}
	if _, exists := cfg.Security.Zones["ownerless-zone-19500"]; !exists {
		t.Fatalf("ownerless candidate missing staged zone")
	}
}

func TestCandidateConfigForCompletionAsConcurrentHandoffRace19500(t *testing.T) {
	s := newTestStoreAt(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFromInput("security zones security-zone active-base"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatal(err)
	}
	s.ExitConfigure()

	const iters = 60
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			if err := s.EnterConfigureSession("holder-a"); err == nil {
				_ = s.SetFromInputAs("holder-a", "security zones security-zone secret-a")
				s.ExitConfigureSession("holder-a")
			}
			if err := s.EnterConfigureSession("holder-b"); err == nil {
				_ = s.SetFromInputAs("holder-b", "security zones security-zone secret-b")
				s.ExitConfigureSession("holder-b")
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iters*4; i++ {
			if cfg, _, ok := s.CandidateConfigForCompletionAs("holder-a", false); ok && cfg != nil {
				if _, leaked := cfg.Security.Zones["secret-b"]; leaked {
					t.Errorf("holder-a observed holder-b candidate zone")
					return
				}
			}
			if cfg, _, ok := s.CandidateConfigForCompletionAs("nonholder", false); ok || cfg != nil {
				t.Errorf("nonholder observed candidate config: %v", cfg)
				return
			}
		}
	}()
	wg.Wait()
}
