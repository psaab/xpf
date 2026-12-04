package configstore

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

const packedTailStoreDrop18771 = `interfaces { ge-0/0/0 { unit 0 { family inet6 mtu 1400; } } }`
const packedTailStoreBraced18771 = `interfaces { ge-0/0/0 { unit 0 { family inet6 { mtu 1400; } } } }`
const packedTailStorePeerDrop18771 = `groups { node0 { } node1 { interfaces { ge-0/0/0 { unit 0 { family inet6 mtu 1400; } } } } } apply-groups "${node}";`

func packedTailStoreDiagnostics18771(cfg *config.Config) (out []config.Diagnostic) {
	if cfg == nil {
		return nil
	}
	for _, d := range cfg.Diagnostics {
		if d.Gate == "packedTailGate18771" {
			out = append(out, d)
		}
	}
	return out
}

func packedTailStoreLogs18771(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

func packedTailStage18771(t *testing.T, nodeID int) *Store {
	return packedTailStageText18771(t, nodeID, packedTailStoreDrop18771)
}

func packedTailStageText18771(t *testing.T, nodeID int, text string) *Store {
	t.Helper()
	s := newTestStore(t)
	s.SetNodeID(nodeID)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.ExitConfigure() })
	if err := s.LoadOverride(text); err != nil {
		t.Fatalf("stage packed tail: %v", err)
	}
	return s
}

func TestPackedTailGate18771Cell08PeerDeliveryAndCommitEligibility(t *testing.T) {
	t.Run("check-config-diagnoses-preflight-is-zero-twin", func(t *testing.T) {
		logs := packedTailStoreLogs18771(t)
		// CheckText and CommitCheck report the DROP without refusing; the
		// pre-flight, candidate and completion compiles stay zero-twin.
		cfg, err := CheckText(packedTailStoreDrop18771, -1)
		if err != nil {
			t.Fatal(err)
		}
		if len(packedTailStoreDiagnostics18771(cfg)) != 1 {
			t.Fatalf("CheckText gate diagnostics = %d, want 1", len(packedTailStoreDiagnostics18771(cfg)))
		}
		s := packedTailStage18771(t, -1)
		snapshot, gen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		if len(packedTailStoreDiagnostics18771(snapshot)) != 0 {
			t.Fatal("CompileCandidateGen ran twins")
		}
		checked, err := s.CommitCheck()
		if err != nil {
			t.Fatal(err)
		}
		if len(packedTailStoreDiagnostics18771(checked)) != 1 {
			t.Fatal("CommitCheck did not surface the DROP diagnostic")
		}
		if _, err = s.CompileCandidate(); err != nil {
			t.Fatal(err)
		}
		completion, ok := s.CandidateConfigForCompletion()
		if !ok {
			t.Fatal("completion fixture did not compile; zero-twin assertion would be vacuous")
		}
		if len(packedTailStoreDiagnostics18771(completion)) != 0 {
			t.Fatal("completion ran twins")
		}
		if promoted, err := s.CommitWithDescriptionGen("promote", gen); err == nil ||
			!strings.Contains(err.Error(), "packed-tail statement(s) would be silently dropped") {
			t.Fatalf("packed-tail promotion = (%v, %v), want enforcement refusal", promoted, err)
		}
		if got := strings.Count(logs.String(), "packedTailGate18771"); got != 3 {
			t.Fatalf("standalone sequence produced %d gated views, want 3 (CheckText + CommitCheck + refused promotion)", got)
		}
	})

	t.Run("peer-warnings-are-slog-only-local-clean-commit-succeeds", func(t *testing.T) {
		logs := packedTailStoreLogs18771(t)
		s := newTestStore(t)
		s.SetNodeID(0)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.ExitConfigure() })
		if err := s.LoadOverride(packedTailStorePeerDrop18771); err != nil {
			t.Fatalf("stage peer-view DROP: %v", err)
		}
		snapshot, gen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		if len(packedTailStoreDiagnostics18771(snapshot)) != 0 {
			t.Fatal("cluster snapshot ran twins")
		}
		promoted, err := s.CommitWithDescriptionGen("peer-view drop", gen)
		if err != nil {
			t.Fatalf("local-CLEAN commit was refused for a peer-view DROP: %v", err)
		}
		if got := len(packedTailStoreDiagnostics18771(promoted)); got != 0 {
			t.Fatalf("commit response carries %d findings, want no local or peer findings", got)
		}
		logText := logs.String()
		if got := strings.Count(logText, "packedTailGate18771"); got != 2 {
			t.Fatalf("peer promotion gated views = %d, want 2 peer-only views", got)
		}
		if got := strings.Count(logText, "packedTailGate18771 DROP"); got != 2 {
			t.Fatalf("peer gate findings = %d DROP, want 2 (peer lenient + peer strict): %s", got, logText)
		}
		if !strings.Contains(logText, "node=node1") || strings.Contains(logText, "node=node0") {
			t.Fatalf("peer-only gate logs are not node-labelled/local-only: %s", logText)
		}
	})

	t.Run("genuine-conflict-retry-refuses-only-after-one-eligible-invocation", func(t *testing.T) {
		logs := packedTailStoreLogs18771(t)
		s := packedTailStage18771(t, 0)
		_, gen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetFromInput("system host-name retry18771"); err != nil {
			t.Fatal(err)
		}
		if _, err = s.CommitWithDescriptionGen("stale", gen); !errors.Is(err, ErrCandidateGenerationConflict) {
			t.Fatalf("stale promotion = %v, want generation conflict", err)
		}
		if got := strings.Count(logs.String(), "packedTailGate18771"); got != 0 {
			t.Fatalf("conflicting attempt ran %d eligible views", got)
		}
		_, fresh, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.CommitWithDescriptionGen("retry", fresh); err == nil ||
			!strings.Contains(err.Error(), "packed-tail statement(s) would be silently dropped") {
			t.Fatalf("fresh promotion = %v, want packed-tail refusal", err)
		}
		if got := strings.Count(logs.String(), "packedTailGate18771"); got != 3 {
			t.Fatalf("whole conflict/refusal sequence ran %d gated views, want one three-view HA promotion", got)
		}
	})

	t.Run("commit-confirmed-refuses", func(t *testing.T) {
		logs := packedTailStoreLogs18771(t)
		s := packedTailStage18771(t, -1)
		if _, err := s.CommitConfirmed(1); err == nil ||
			!strings.Contains(err.Error(), "packed-tail statement(s) would be silently dropped") {
			t.Fatalf("commit-confirmed = %v, want packed-tail refusal", err)
		}
		if s.IsConfirmPending() {
			t.Fatal("refused commit-confirmed armed a rollback timer")
		}
		if got := strings.Count(logs.String(), "packedTailGate18771"); got != 1 {
			t.Fatalf("commit-confirmed views = %d, want 1 refused local gate", got)
		}
	})

	t.Run("boot-sync-and-exported-peer-wrapper-are-zero-twin", func(t *testing.T) {
		logs := packedTailStoreLogs18771(t)
		s := newTestStore(t)
		cfg, err := s.SyncApply(packedTailStoreDrop18771, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(packedTailStoreDiagnostics18771(cfg)) != 0 {
			t.Fatal("SyncApply ran the commit-only gate")
		}
		tree, parseErrors := config.NewParser(packedTailStoreDrop18771).Parse()
		if len(parseErrors) > 0 {
			t.Fatal(parseErrors)
		}
		if err := config.ValidatePeerEffectiveStrict(tree, 0); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(logs.String(), "packedTailGate18771"); got != 0 {
			t.Fatalf("tolerant/default peer paths emitted %d gate findings", got)
		}
	})
}

// #18771 enforcement cells (design v3 Q7). Production posture is read
// via config.PackedTailGateEnforce18771(). Refusal cells drive public Store
// promotion entry points unconditionally, so reverting the const turns them
// red rather than skip-green.
func TestPackedTailEnforce18771CommitCheckDiagnosesNoRefuse(t *testing.T) {
	s := packedTailStage18771(t, -1)
	cfg, err := s.CommitCheck()
	if err != nil {
		t.Fatal(err)
	}
	if len(packedTailStoreDiagnostics18771(cfg)) != 1 {
		t.Fatalf("commit check diagnostics = %d, want 1", len(packedTailStoreDiagnostics18771(cfg)))
	}
}

func TestPackedTailEnforce18771StrictRefusalMatrix(t *testing.T) {
	t.Run("description-gen-refusal-is-atomic-and-braced-retry-succeeds", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.ExitConfigure() })
		if err := s.LoadOverride("system { host-name baseline18771; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("commit clean baseline: %v", err)
		}
		if err := s.LoadOverride(packedTailStoreDrop18771); err != nil {
			t.Fatal(err)
		}
		candidateBefore, candidateGen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		candidateText := s.ShowCandidateSet()
		activeBefore, activeText, activeGen := s.ActiveConfigAndText()
		_, err = s.CommitWithDescriptionGen("must refuse", candidateGen)
		if err == nil || !strings.Contains(err.Error(), "packed-tail statement(s) would be silently dropped") {
			t.Fatalf("CommitWithDescriptionGen = %v, want packed-tail refusal", err)
		}
		for _, part := range []string{"site ", "inet6/mtu at 1:", "standalone"} {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("refusal omits %q: %v", part, err)
			}
		}
		activeAfter, afterText, afterGen := s.ActiveConfigAndText()
		if activeAfter == nil || activeBefore == nil ||
			config.ConfigFingerprint(activeAfter) != config.ConfigFingerprint(activeBefore) ||
			afterText != activeText || afterGen != activeGen {
			t.Fatal("refused commit changed active config, persisted text, or active generation")
		}
		candidateAfter, afterCandidateGen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatalf("compile retained candidate after refusal: %v", err)
		}
		if afterCandidateGen != candidateGen || s.CandidateGeneration() != candidateGen ||
			s.ShowCandidateSet() != candidateText ||
			config.ConfigFingerprint(candidateAfter) != config.ConfigFingerprint(candidateBefore) {
			t.Fatal("refused commit changed or discarded its candidate/generation")
		}

		if err := s.LoadOverride(packedTailStoreBraced18771); err != nil {
			t.Fatal(err)
		}
		_, retryGen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatalf("compile braced retry: %v", err)
		}
		retried, err := s.CommitWithDescriptionGen("braced retry", retryGen)
		if err != nil {
			t.Fatalf("braced retry refused: %v", err)
		}
		if len(packedTailStoreDiagnostics18771(retried)) != 0 {
			t.Fatalf("braced retry carried gate diagnostics: %v", packedTailStoreDiagnostics18771(retried))
		}
		_, activeText, _ = s.ActiveConfigAndText()
		if !strings.Contains(activeText, "family inet6 {") {
			t.Fatal("braced retry did not become active")
		}
	})

	t.Run("commit-confirmed-refusal-is-atomic", func(t *testing.T) {
		s := newTestStore(t)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.ExitConfigure() })
		if err := s.LoadOverride("system { host-name baseline18771; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("commit clean baseline: %v", err)
		}
		if err := s.LoadOverride(packedTailStoreDrop18771); err != nil {
			t.Fatal(err)
		}
		candidateGen := s.CandidateGeneration()
		activeBefore, activeText, activeGen := s.ActiveConfigAndText()
		if _, err := s.CommitConfirmed(1); err == nil ||
			!strings.Contains(err.Error(), "packed-tail statement(s) would be silently dropped") {
			t.Fatalf("CommitConfirmed = %v, want packed-tail refusal", err)
		}
		activeAfter, afterText, afterGen := s.ActiveConfigAndText()
		if activeAfter == nil || activeBefore == nil ||
			config.ConfigFingerprint(activeAfter) != config.ConfigFingerprint(activeBefore) ||
			afterText != activeText || afterGen != activeGen ||
			s.CandidateGeneration() != candidateGen || s.IsConfirmPending() {
			t.Fatal("refused CommitConfirmed changed active/candidate state or armed a rollback")
		}
	})
}

func TestPackedTailEnforce18771NeverRefusesSkippedOrPartial(t *testing.T) {
	t.Run("33-site-cap", func(t *testing.T) {
		var text strings.Builder
		for i := range 33 {
			fmt.Fprintf(&text, "interfaces { ge-0/0/%d { unit 0 { family inet6 mtu 1400; } } }\n", i)
		}
		s := packedTailStageText18771(t, -1, text.String())
		_, gen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := s.CommitWithDescriptionGen("over cap", gen)
		if err != nil {
			t.Fatalf("33-site SKIPPED-CAP commit refused: %v", err)
		}
		verdicts := packedTailStoreVerdicts18771(cfg)
		if len(verdicts) != 1 || verdicts[0] != "SKIPPED-CAP" {
			t.Fatalf("33-site commit findings = %v, want only SKIPPED-CAP", verdicts)
		}
	})

	t.Run("group-fanout-provenance-skip", func(t *testing.T) {
		const fanout = `groups { g { interfaces { <*> { unit 0 { family inet6 mtu 1400; } } } } }
apply-groups g;
interfaces { ge-0/0/0 { description first; } ge-0/0/1 { description second; } }
`
		s := packedTailStageText18771(t, -1, fanout)
		_, gen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := s.CommitWithDescriptionGen("fanout", gen)
		if err != nil {
			t.Fatalf("SKIPPED-PROVENANCE commit refused: %v", err)
		}
		verdicts := packedTailStoreVerdicts18771(cfg)
		if len(verdicts) != 2 || verdicts[0] != "SKIPPED-PROVENANCE" || verdicts[1] != "SKIPPED-PROVENANCE" {
			t.Fatalf("fanout commit findings = %v, want two SKIPPED-PROVENANCE findings", verdicts)
		}
	})

	t.Run("indeterminate-is-warning-only", func(t *testing.T) {
		// Fixture is the config package's lenient-measured PARTIAL text;
		// under strict Store compiles it degrades to INDETERMINATE (its
		// braced twin is refused), which is what this cell pins.
		const partial = `interfaces { ge-0/0/1 { unit 0 { family inet { address 192.0.2.2/24 vrrp-group 1 authentication-type simple; } } } }`
		s := packedTailStageText18771(t, -1, partial)
		_, gen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := s.CommitWithDescriptionGen("partial", gen)
		if err != nil {
			t.Fatalf("INDETERMINATE commit refused: %v", err)
		}
		verdicts := packedTailStoreVerdicts18771(cfg)
		if len(verdicts) != 1 || verdicts[0] != "INDETERMINATE" {
			t.Fatalf("indeterminate commit findings = %v, want INDETERMINATE", verdicts)
		}
	})
}

func TestPackedTailEnforce18771SecretAndRollbackSurfaces(t *testing.T) {
	t.Run("refusal-does-not-leak-secret-or-tail", func(t *testing.T) {
		const secret = "DISTINCTIVE-18771-SECRET"
		text := `system { services { web-management { api-auth { expires 2099-01-01; user admin { password "` + secret + `"; } api-key machine-generated-key-alpha; } } } }
` + packedTailStoreDrop18771
		logs := packedTailStoreLogs18771(t)
		s := packedTailStageText18771(t, -1, text)
		_, gen, err := s.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.CommitWithDescriptionGen("secret fixture", gen)
		if err == nil || !strings.Contains(err.Error(), "packed-tail statement(s) would be silently dropped") {
			t.Fatalf("secret fixture commit = %v, want packed-tail refusal", err)
		}
		for surface, content := range map[string]string{"error": err.Error(), "logs": logs.String()} {
			if strings.Contains(content, secret) || strings.Contains(content, strconv.Quote(secret)) {
				t.Errorf("%s leaked the distinctive secret: %s", surface, content)
			}
			// The refusal/findings may name the schema pair
			// (inet6/mtu) but must never echo the raw packed
			// statement or its value tokens beyond that pair.
			if strings.Contains(content, "family inet6 mtu 1400") || strings.Contains(content, "mtu 1400") || strings.Contains(content, "1400") {
				t.Errorf("%s leaked the raw packed tail: %s", surface, content)
			}
		}

		// Post-head value-token suppression on a genuine value-bearing
		// DROP site: `virtual-address 10.0.1.1` is itself the adjudicated
		// DROP (measured census pair address/vrrp-group/virtual-address),
		// so the refusing finding carries the value token in its raw
		// statement. The refusal and the logs must name only the
		// site/pair/position — never the value token.
		tailLogs := packedTailStoreLogs18771(t)
		tailText := `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.1.2/24 vrrp-group 1 virtual-address 10.0.1.1; } } } }`
		tail := packedTailStageText18771(t, -1, tailText)
		_, tgen, err := tail.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		_, err = tail.CommitWithDescriptionGen("tail fixture", tgen)
		if err == nil || !strings.Contains(err.Error(), "packed-tail statement(s) would be silently dropped") {
			t.Fatalf("tail fixture commit = %v, want packed-tail refusal", err)
		}
		for surface, content := range map[string]string{"error": err.Error(), "logs": tailLogs.String()} {
			for _, leaked := range []string{"10.0.1.1", "virtual-address 10.0.1.1", "vrrp-group 1 virtual-address", "mtu 1400"} {
				if strings.Contains(content, leaked) {
					t.Errorf("%s leaked the post-head tail value %q: %s", surface, leaked, content)
				}
			}
		}
		// Mixed shape, for the record: the vrrp `priority 100` site
		// degrades to INDETERMINATE beside an `mtu 1400` DROP (probed
		// verdicts [INDETERMINATE, DROP]); the bare token `100` appears
		// nowhere in the error or logs.
		mixedLogs := packedTailStoreLogs18771(t)
		mixed := packedTailStageText18771(t, -1, `interfaces { ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24 vrrp-group 1 priority 100; } } } }
interfaces { ge-0/0/1 { unit 0 { family inet6 mtu 1400; } } }`)
		_, mgen, err := mixed.CompileCandidateGen()
		if err != nil {
			t.Fatal(err)
		}
		_, merr := mixed.CommitWithDescriptionGen("mixed fixture", mgen)
		if merr == nil || !strings.Contains(merr.Error(), "packed-tail statement(s) would be silently dropped") {
			t.Fatalf("mixed fixture commit = %v, want packed-tail refusal", merr)
		}
		for _, content := range []string{merr.Error(), mixedLogs.String()} {
			if strings.Contains(content, "priority 100") || strings.Contains(content, "100") {
				t.Errorf("mixed fixture leaked the post-head token: %s", content)
			}
		}
	})

	t.Run("confirmed-timeout-restores-packed-config", func(t *testing.T) {
		s := packedTailBootstrapStore18771(t, packedTailStoreDrop18771)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := s.LoadOverride("system { host-name confirmed-clean18771; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitConfirmed(1); err != nil {
			t.Fatalf("clean CommitConfirmed: %v", err)
		}
		gen := s.ConfirmGenForTesting()
		s.InvokeRollbackTimerForTesting(gen)
		if cfg := s.ActiveConfig(); cfg == nil || !hasPackedTailVerdict18771(cfg, "DROP") {
			t.Fatalf("timeout rollback did not restore bootstrapped DROP config: %v", cfg)
		}
	})

	t.Run("rollback-n-pre-upgrade-config-refuses-on-commit", func(t *testing.T) {
		s := packedTailBootstrapStore18771(t, packedTailStoreDrop18771)
		if err := s.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := s.LoadOverride("system { host-name post-upgrade18771; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("commit clean post-upgrade config: %v", err)
		}
		if err := s.Rollback(1); err != nil {
			t.Fatalf("rollback 1: %v", err)
		}
		if !strings.Contains(s.ShowCandidateSet(), "mtu 1400") {
			t.Fatal("rollback 1 did not stage the pre-upgrade packed configuration")
		}
		gen := s.CandidateGeneration()
		if _, err := s.CommitWithDescriptionGen("restore old packed config", gen); err == nil ||
			!strings.Contains(err.Error(), "packed-tail statement(s) would be silently dropped") {
			t.Fatalf("commit after rollback 1 = %v, want packed-tail refusal", err)
		}
		if s.CandidateGeneration() != gen || !strings.Contains(s.ShowCandidateSet(), "mtu 1400") {
			t.Fatal("refused rollback commit did not retain the staged packed candidate")
		}
	})
}

func packedTailBootstrapStore18771(t *testing.T, text string) *Store {
	t.Helper()
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadOverride(text); err != nil {
		t.Fatal(err)
	}
	bootstrap := InternalCommitterAs(BootstrapPrincipal)
	_, gen, err := s.CompileCandidateGenAs(bootstrap)
	if err != nil {
		t.Fatalf("bootstrap pre-flight: %v", err)
	}
	if _, err := s.CommitWithDescriptionGenAs(bootstrap, "", gen); err != nil {
		t.Fatalf("bootstrap promotion: %v", err)
	}
	s.ExitConfigure()
	return s
}

func packedTailStoreVerdicts18771(cfg *config.Config) (out []string) {
	for _, d := range packedTailStoreDiagnostics18771(cfg) {
		fields := strings.Fields(d.Prose)
		if len(fields) > 1 {
			out = append(out, fields[1])
		}
	}
	return out
}

func hasPackedTailVerdict18771(cfg *config.Config, want string) bool {
	for _, got := range packedTailStoreVerdicts18771(cfg) {
		if got == want {
			return true
		}
	}
	return false
}

func TestPackedTailEnforce18771PartialCommitSucceeds(t *testing.T) {
	// The vrrp authentication-type fixture is diagnostic-only PARTIAL
	// only under lenient opts: under strict opts its braced twin is
	// refused outright (VRRP authentication-type is not enforced on
	// the RFC 5798 dataplane), so on the strict Store path it degrades
	// to INDETERMINATE. The strict-compilable PARTIAL witness is the
	// derived-census `services ssh rate-limit` site below (re-anchored from
	// `family iso address` after #18771 Slice C admitted `iso address`): it
	// classifies PARTIAL under strict compiles, and this cell pins that exact
	// label through a real Store promotion.
	partialText := packedTailStorePartialText18771()
	s := packedTailStageText18771(t, -1, partialText)
	_, gen, err := s.CompileCandidateGen()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := s.CommitWithDescriptionGen("partial", gen)
	if err != nil {
		t.Fatalf("PARTIAL commit refused: %v", err)
	}
	verdicts := packedTailStoreVerdicts18771(cfg)
	if len(verdicts) != 1 || verdicts[0] != "INDETERMINATE" {
		t.Fatalf("degraded partial-path commit findings = %v, want INDETERMINATE (never DROP)", verdicts)
	}

	// Strict-compilable PARTIAL through a real Store promotion: the
	// derived-census `services ssh rate-limit` witness classifies PARTIAL under
	// strict compiles, so the Store verdict is exactly PARTIAL and the
	// commit succeeds. PARTIAL never yields a drop record
	// (TestPackedTailGateDropsFilter18771 pins the filter).
	witness := packedTailStageText18771(t, -1,
		`system { services ssh rate-limit 1; }`)
	_, wgen, err := witness.CompileCandidateGen()
	if err != nil {
		t.Fatal(err)
	}
	wcfg, err := witness.CommitWithDescriptionGen("partial witness", wgen)
	if err != nil {
		t.Fatalf("strict PARTIAL commit refused: %v", err)
	}
	if verdicts := packedTailStoreVerdicts18771(wcfg); len(verdicts) != 1 || verdicts[0] != "PARTIAL" {
		t.Fatalf("strict PARTIAL commit findings = %v, want exactly PARTIAL", verdicts)
	}
}

func packedTailStorePartialText18771() string {
	return `interfaces { ge-0/0/1 { unit 0 { family inet { address 192.0.2.2/24 vrrp-group 1 authentication-type simple; } } } }`
}

// TestPackedTailSliceC18771APIAuthStoreHashesSecrets verifies through a real
// Store commit promotion that packed multi-statement `web-management api-auth`
// tails (#18771 Slice C) hash every password/secret/api-key before persistence
// (#10825/#10826) without corrupting trailing `class` tokens.
func TestPackedTailSliceC18771APIAuthStoreHashesSecrets(t *testing.T) {
	const (
		pw       = "SuperSecretPassword12345"
		secKey   = "SuperSecretAPIKey1234567890"
		apiKey   = "MY-LIVE-API-KEY-123456"
		keyOne   = "key-one-1234567890"
		keyTwo   = "key-two-1234567890"
		alphaKey = "machine-generated-key-alpha-1"
		betaKey  = "machine-generated-key-beta-2"
		horsePw  = "correct-horse-battery"
	)
	for _, tc := range []struct {
		name      string
		text      string
		secrets   []string
		wantClass string
		wantHTTPS bool
		wantUser  string
	}{
		{
			name:      "class_user_password",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth class operator user alice password ` + pw + `; } } }`,
			secrets:   []string{pw},
			wantClass: "operator",
		},
		{
			name:      "class_key_secret",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth class operator key k1 secret ` + secKey + `; } } }`,
			secrets:   []string{secKey},
			wantClass: "operator",
		},
		{
			name:      "class_api_key",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth class operator api-key ` + secKey + `; } } }`,
			secrets:   []string{secKey},
			wantClass: "operator",
		},
		{
			name:      "user_class_password",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth user alice class operator password ` + pw + `; } } }`,
			secrets:   []string{pw},
			wantClass: "",
		},
		{
			name:      "bracketed_api_key",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key [ ` + apiKey + ` ]; } } }`,
			secrets:   []string{apiKey},
			wantClass: "",
		},
		{
			name:      "monolithic_bracket_then_key",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key [ ` + keyOne + ` ] ` + keyTwo + `; } } }`,
			secrets:   []string{keyOne, keyTwo},
			wantClass: "",
		},
		{
			name:      "monolithic_two_level_bracket_then_key",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } } web-management api-auth api-key [ ` + keyOne + ` ] ` + keyTwo + `; } }`,
			secrets:   []string{keyOne, keyTwo},
			wantClass: "",
		},
		{
			name:      "monolithic_apply_groups_except_then_key",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + keyOne + ` apply-groups-except ` + keyTwo + `; } } }`,
			secrets:   []string{keyOne, keyTwo},
			wantClass: "",
		},
		{
			name:      "monolithic_quoted_keyword_then_key",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + keyOne + ` "metrics-require-auth" ` + keyTwo + `; } } }`,
			secrets:   []string{keyOne, keyTwo},
			wantClass: "",
		},
		{
			name:      "monolithic_groups_bracket_then_key",
			text:      `groups { g1 { system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key [ ` + keyOne + ` ] ` + keyTwo + `; } } } } } apply-groups g1;`,
			secrets:   []string{keyOne, keyTwo},
			wantClass: "",
		},
		{
			name:      "non_api_key_headed_bracketed_keys_then_expires",
			text:      `system { services { web-management { api-auth class operator api-key [ ` + keyOne + ` ` + keyTwo + ` ] expires 2099-01-01; } } }`,
			secrets:   []string{keyOne, keyTwo},
			wantClass: "operator",
		},
		{
			name:      "1A_braced_body_class_expires",
			text:      `system { services { web-management { https { system-generated-certificate; } api-auth api-key "` + alphaKey + `" { class read-only; expires 2099-01-01; } } } }`,
			secrets:   []string{alphaKey},
			wantClass: "read-only",
		},
		{
			name:      "1B_packed_class_with_braced_expires",
			text:      `system { services { web-management { api-auth api-key "` + alphaKey + `" class read-only { expires 2099-01-01; } } } }`,
			secrets:   []string{alphaKey},
			wantClass: "read-only",
		},
		{
			name:      "1B_packed_user_with_braced_password",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key "` + alphaKey + `" user admin { password "` + horsePw + `"; } } } }`,
			secrets:   []string{alphaKey, horsePw},
			wantClass: "",
		},
		{
			name:      "1B_two_level_web_mgmt_packed_class_with_braced_expires",
			text:      `system { services { web-management api-auth api-key "` + alphaKey + `" class read-only { expires 2099-01-01; } } }`,
			secrets:   []string{alphaKey},
			wantClass: "read-only",
		},
		{
			name:      "2_packed_class_braced_child_api_key_unbracketed",
			text:      `system { services { web-management { api-auth class read-only { expires 2099-01-01; api-key "` + alphaKey + `" "` + betaKey + `"; } } } }`,
			secrets:   []string{alphaKey, betaKey},
			wantClass: "read-only",
		},
		{
			name:      "2_packed_class_braced_child_api_key_bracket_then_key",
			text:      `system { services { web-management { api-auth class read-only { expires 2099-01-01; api-key [ "` + alphaKey + `" ] "` + betaKey + `"; } } } }`,
			secrets:   []string{alphaKey, betaKey},
			wantClass: "read-only",
		},
		{
			name:      "F1_stranding_declined_class_operator",
			text:      `system { services { web-management { api-auth api-key ` + alphaKey + ` class operator expires 2099-01-01; expires 2099-01-01; } } }`,
			secrets:   []string{alphaKey},
			wantClass: "operator",
		},
		{
			name:      "F1_stranding_declined_user_password",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + alphaKey + ` user admin password "` + horsePw + `"; expires 2099-01-01; } } }`,
			secrets:   []string{alphaKey, horsePw},
			wantClass: "",
		},
		{
			name:      "F2_root_packed_stops_at_https",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key ` + alphaKey + ` https system-generated-certificate;`,
			secrets:   []string{alphaKey},
			wantClass: "",
		},
		{
			name:      "F2_root_packed_bracketed_stops_before_https",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key [ ` + alphaKey + ` ` + betaKey + ` ] https system-generated-certificate;`,
			secrets:   []string{alphaKey, betaKey},
			wantClass: "",
		},
		{
			name:      "F2_root_packed_stops_at_ssh",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key ` + alphaKey + ` ssh root-login allow;`,
			secrets:   []string{alphaKey},
			wantClass: "",
		},
		{
			name:      "R6_1A_inactive_before_monolithic_api_key",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + alphaKey + ` ` + betaKey + `; inactive: expires 2099-01-01; } } }`,
			secrets:   []string{alphaKey, betaKey},
			wantClass: "",
		},
		{
			name:      "R6_1B_inactive_before_active_stranding_sibling",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + alphaKey + ` class operator; inactive: http; expires 2099-01-01; } } }`,
			secrets:   []string{alphaKey},
			wantClass: "operator",
		},
		{
			name:      "R6_2A_root_packed_api_auth_https_api_auth_user",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management api-auth api-key ` + alphaKey + ` https system-generated-certificate api-auth user admin password "` + horsePw + `";`,
			secrets:   []string{alphaKey, horsePw},
			wantClass: "",
			wantHTTPS: true,
			wantUser:  "admin",
		},
		{
			name:      "R6_2B_root_packed_https_then_api_auth_user",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } } } } system services web-management https system-generated-certificate api-auth user admin password "` + horsePw + `";`,
			secrets:   []string{horsePw},
			wantClass: "",
			wantHTTPS: true,
			wantUser:  "admin",
		},
		{
			name:      "R6_2B_services_packed_https_then_api_auth_user",
			text:      `system { services { web-management { api-auth { expires 2099-01-01; } } } services web-management https system-generated-certificate api-auth user admin password "` + horsePw + `"; }`,
			secrets:   []string{horsePw},
			wantClass: "",
			wantHTTPS: true,
			wantUser:  "admin",
		},
		{
			name:      "R6_group_named_web_management",
			text:      `groups { web-management { system { services { web-management { api-auth { expires 2099-01-01; } api-auth api-key ` + alphaKey + ` class operator; expires 2099-01-01; } } } } } apply-groups web-management;`,
			secrets:   []string{alphaKey},
			wantClass: "operator",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := packedTailStageText18771(t, -1, tc.text)
			_, gen, err := s.CompileCandidateGen()
			if err != nil {
				t.Fatalf("CompileCandidateGen: %v", err)
			}
			cfg, err := s.CommitWithDescriptionGen("slice-c-api-auth", gen)
			if err != nil {
				t.Fatalf("CommitWithDescriptionGen: %v", err)
			}
			if tc.wantClass != "" && cfg.System.Services.WebManagement.APIAuth.DefaultClass != tc.wantClass {
				t.Fatalf("DefaultClass = %q, want %q", cfg.System.Services.WebManagement.APIAuth.DefaultClass, tc.wantClass)
			}
			if tc.wantHTTPS && !cfg.System.Services.WebManagement.SystemGeneratedCert {
				t.Fatalf("expected SystemGeneratedCert=true")
			}
			if tc.wantUser != "" {
				found := false
				for _, u := range cfg.System.Services.WebManagement.APIAuth.Users {
					if u.Username == tc.wantUser {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected compiled APIAuth user %q", tc.wantUser)
				}
			}
			active := s.ShowActive()
			for _, secret := range tc.secrets {
				if strings.Contains(active, secret) {
					t.Fatalf("cleartext secret %q persisted in active config:\n%s", secret, active)
				}
			}
			if strings.Contains(active, "$xpf-invalid$") {
				t.Fatalf("unexpected $xpf-invalid$ marker in active config:\n%s", active)
			}
			if !strings.Contains(active, "$xpf-bcrypt$") {
				t.Fatalf("expected $xpf-bcrypt$ verifier in active config:\n%s", active)
			}
		})
	}
	for _, bad := range []string{
		`system { services { web-management { api-auth api-key [ ` + apiKey + ` ] class operator; } } }`,
		`system { services { web-management { api-auth api-key ` + apiKey + ` class super-user; } } }`,
		`system { services { web-management { api-auth class read-only api-key ` + keyOne + ` bogus-typo; } } }`,
		`system { services { web-management { api-auth class read-only api-key ` + keyOne + ` metric-require-auth; } } }`,
	} {
		s := packedTailStageText18771(t, -1, bad)
		if _, _, err := s.CompileCandidateGen(); err == nil {
			t.Fatalf("CompileCandidateGen accepted invalid packed api-key tail: %s", bad)
		}
	}
}
