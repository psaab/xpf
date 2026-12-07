package docsref

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// testGoLegs16467 are the five legs test-go must run, in order: the
// scoped -race gate (folded in via TEST_RACE_DP_RECIPE by #19410 so a
// race-leg failure cannot abort Make before the main Go suite runs,
// `make -n test-go` stays a true dry-run without $(MAKE), and sticky
// exit-3 timeouts survive), the tree-wide vet, the full ./... test leg,
// the -count=1 tree-census leg, and the build-tag census.
// The census is LAST (#16467): it compiles build-tagged files the default
// legs exclude, and it must not be able to keep the test legs from running.
var testGoLegs16467 = []struct {
	name  string
	match func(line string) bool
}{
	{"test-race-dp", func(l string) bool { return l == "( $(TEST_RACE_DP_RECIPE) ) || keep $$?; \\" }},
	{"vet", func(l string) bool { return l == "$(GO) vet ./... || keep $$?; \\" }},
	{"test ./...", func(l string) bool {
		// #18778: an explicit -timeout, so a package cut off at go test's
		// 10m default cannot read as an ordinary failure.
		return l == `bash ./scripts/go-test-json.sh "$(GOTESTJSON)" "$(GO)" -timeout $(GOTEST_TIMEOUT) ./... || keep $$?; \`
	}},
	{"uncached census packages", func(l string) bool {
		return strings.Contains(l, "-count=1") && strings.Contains(l, "./pkg/docsref/") &&
			strings.Contains(l, "-timeout $(GOTEST_TIMEOUT)") &&
			strings.HasSuffix(l, "|| keep $$?; \\")
	}},
	{"build-tag census", func(l string) bool {
		return l == "sh scripts/go-buildtag-census.sh || keep $$?; \\"
	}},
}

// validateTestGoAggregate16467 pins the #16467/#19410 shape of test-go: a
// prerequisite-free target (test-race-dp MUST run as a status-captured leg
// inside the recipe, never as a Make prerequisite that aborts before the
// Go suite starts) whose recipe is ONE continued shell invocation: a status
// initializer, the sticky-VOID keep() helper, the GOTESTJSON truncate,
// every leg with contiguous `|| keep $$?` capture in the declared order,
// and a trailing `exit $$status`. Any leg on its own recipe line, or as a
// prerequisite, or without capture, or out of order, restores the defect:
// make stops before the remaining legs run.
func validateTestGoAggregate16467(mk string) error {
	lines := strings.Split(mk, "\n")
	target := -1
	for i, line := range lines {
		if strings.HasPrefix(line, "test-go:") {
			target = i
			break
		}
	}
	if target < 0 {
		return fmt.Errorf("no line-anchored test-go: target found")
	}
	if strings.TrimSpace(lines[target]) != "test-go:" {
		return fmt.Errorf("test-go target must not have prerequisites (fold test-race-dp into the status-captured recipe, #19410): %q", lines[target])
	}

	var recipe []string
	started := false
	for _, line := range lines[target+1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(line, "\t") {
			if started {
				break
			}
			return fmt.Errorf("non-recipe line inside test-go target: %q", line)
		}
		started = true
		recipe = append(recipe, trimmed)
	}
	if len(recipe) == 0 {
		return fmt.Errorf("test-go target has no recipe")
	}
	// One continued invocation: every recipe line but the last must end
	// in a continuation, or each line gets its own shell and `status`
	// does not survive to the trailing exit. No line may contain $(MAKE)
	// or ${MAKE}, or GNU Make treats the entire continued recipe as `+`
	// and executes go vet / go test even under `make -n` (#19410).
	for i, line := range recipe {
		if strings.Contains(line, "$(MAKE)") || strings.Contains(line, "${MAKE}") {
			return fmt.Errorf("test-go recipe line %d invokes $(MAKE)/${MAKE} — GNU Make would execute the entire continued recipe under `make -n` and normalize exit-3 timeouts to exit 2 (#19410): %q", i, line)
		}
	}
	for i, line := range recipe[:len(recipe)-1] {
		if !strings.HasSuffix(line, "\\") {
			return fmt.Errorf("test-go recipe line %d is not continued — each leg would run in its own shell and abort at the first failure: %q", i, line)
		}
	}
	if recipe[0] != "@status=0; \\" {
		return fmt.Errorf("test-go recipe does not open with the status initializer: %q", recipe[0])
	}
	truncate := -1
	for i, line := range recipe {
		if line == `[ -z "$(GOTESTJSON)" ] || : > "$(GOTESTJSON)"; \` {
			truncate = i
			break
		}
	}
	if truncate < 0 {
		return fmt.Errorf("test-go recipe lost the one-time GOTESTJSON truncate")
	}
	// #18778: VOID (exit 3) is sticky. Every leg reports through keep(),
	// which never overwrites a status of 3, so a timed-out leg followed by
	// another failing leg still ends the recipe "Error 3".
	keepIdx := -1
	for i, line := range recipe {
		if line == `keep() { [ "$$status" -eq 3 ] || status=$$1; }; \` {
			keepIdx = i
			break
		}
	}
	if keepIdx < 0 {
		return fmt.Errorf("test-go recipe lost the sticky-VOID keep() helper (#18778)")
	}
	prev := keepIdx
	for _, leg := range testGoLegs16467 {
		idx := -1
		for i, line := range recipe {
			if leg.match(line) {
				if idx >= 0 {
					return fmt.Errorf("duplicate %s leg in test-go", leg.name)
				}
				idx = i
			}
		}
		if idx < 0 {
			return fmt.Errorf("test-go is missing its %s leg with contiguous status capture", leg.name)
		}
		if idx <= prev {
			return fmt.Errorf("%s leg runs out of order: legs must run test-race-dp, vet, test ./..., uncached census packages, build-tag census", leg.name)
		}
		if leg.name != "test-race-dp" && leg.name != "vet" && idx <= truncate {
			return fmt.Errorf("%s leg runs before the GOTESTJSON truncate", leg.name)
		}
		prev = idx
	}
	if recipe[len(recipe)-1] != "exit $$status" {
		return fmt.Errorf("test-go recipe does not end with the trailing exit $$status: %q", recipe[len(recipe)-1])
	}
	return nil
}

// TestMakefileTestGoRunsAllLegs16467 binds the #16467 fix to the wiring
// that makes it live: at the pre-fix shape each test-go leg was its own
// recipe line, so a red build-tag census aborted the recipe before
// `go test ./...` ran — a deliberately broken tagged file removed the
// whole Go suite's signal.
//
// FAIL-ON-REVERT: move the census back above the test legs, drop a
// leg's `|| keep $$?` capture, or give a leg its own recipe line.
func TestMakefileTestGoRunsAllLegs16467(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	if err := validateTestGoAggregate16467(string(b)); err != nil {
		t.Fatalf("Makefile test-go aggregate contract (#16467): %v", err)
	}

	// The pre-#19410 prerequisite shape: test-race-dp as a Make prerequisite
	// aborts before ANY line of test-go's recipe executes (leaving GOTESTJSON
	// empty and skipping go vet + go test ./... entirely).
	racePrereq := "test-go: test-race-dp\n" +
		"\t@status=0; \\\n" +
		"\tkeep() { [ \"$$status\" -eq 3 ] || status=$$1; }; \\\n" +
		"\t$(GO) vet ./... || keep $$?; \\\n" +
		"\t[ -z \"$(GOTESTJSON)\" ] || : > \"$(GOTESTJSON)\"; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) ./... || keep $$?; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) -count=1 ./pkg/docsref/ || keep $$?; \\\n" +
		"\tsh scripts/go-buildtag-census.sh || keep $$?; \\\n" +
		"\texit $$status\n"
	if err := validateTestGoAggregate16467(racePrereq); err == nil ||
		!strings.Contains(err.Error(), "prerequisites") {
		t.Fatalf("pre-#19410 test-race-dp prerequisite shape did not trip the prerequisite check: %v", err)
	}

	// Sub-make $(MAKE) inside test-go's continued recipe makes GNU Make
	// execute the entire recipe under `make -n` and normalizes exit-3
	// timeouts to exit 2 (#19410).
	recursiveMake := "test-go:\n" +
		"\t@status=0; \\\n" +
		"\tkeep() { [ \"$$status\" -eq 3 ] || status=$$1; }; \\\n" +
		"\t$(MAKE) test-race-dp || keep $$?; \\\n" +
		"\t$(GO) vet ./... || keep $$?; \\\n" +
		"\t[ -z \"$(GOTESTJSON)\" ] || : > \"$(GOTESTJSON)\"; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) ./... || keep $$?; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) -count=1 ./pkg/docsref/ || keep $$?; \\\n" +
		"\tsh scripts/go-buildtag-census.sh || keep $$?; \\\n" +
		"\texit $$status\n"
	if err := validateTestGoAggregate16467(recursiveMake); err == nil ||
		!strings.Contains(err.Error(), "$(MAKE)") {
		t.Fatalf("$(MAKE) inside test-go did not trip the dry-run/sticky-VOID check: %v", err)
	}

	// test-race-dp leg without contiguous capture swallows its failure.
	droppedRaceCapture := "test-go:\n" +
		"\t@status=0; \\\n" +
		"\tkeep() { [ \"$$status\" -eq 3 ] || status=$$1; }; \\\n" +
		"\t( $(TEST_RACE_DP_RECIPE) ); \\\n" +
		"\t$(GO) vet ./... || keep $$?; \\\n" +
		"\t[ -z \"$(GOTESTJSON)\" ] || : > \"$(GOTESTJSON)\"; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) ./... || keep $$?; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) -count=1 ./pkg/docsref/ || keep $$?; \\\n" +
		"\tsh scripts/go-buildtag-census.sh || keep $$?; \\\n" +
		"\texit $$status\n"
	if err := validateTestGoAggregate16467(droppedRaceCapture); err == nil ||
		!strings.Contains(err.Error(), "test-race-dp") {
		t.Fatalf("dropped test-race-dp capture did not trip the leg check: %v", err)
	}

	// The pre-fix shape: census as its own recipe line before the test
	// legs. Make would stop there and never invoke go test ./...
	preFix := "test-go:\n" +
		"\t$(GO) vet ./...\n" +
		"\tsh scripts/go-buildtag-census.sh\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" ./...\n"
	if err := validateTestGoAggregate16467(preFix); err == nil {
		t.Fatal("pre-fix per-line shape passed the test-go aggregate contract")
	}

	// Census after the test legs but as its own recipe line: a red
	// census-first ordering is gone, yet the one-shell status capture
	// is still missing, so a red vet would abort before the tests.
	ownLine := "test-go:\n" +
		"\t@status=0; \\\n" +
		"\tkeep() { [ \"$$status\" -eq 3 ] || status=$$1; }; \\\n" +
		"\t( $(TEST_RACE_DP_RECIPE) ) || keep $$?; \\\n" +
		"\t$(GO) vet ./... || keep $$?; \\\n" +
		"\t[ -z \"$(GOTESTJSON)\" ] || : > \"$(GOTESTJSON)\"; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) ./... || keep $$?; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) -count=1 ./pkg/docsref/ || keep $$?; \\\n" +
		"\texit $$status\n" +
		"\tsh scripts/go-buildtag-census.sh\n"
	if err := validateTestGoAggregate16467(ownLine); err == nil {
		t.Fatal("census on its own trailing recipe line passed the test-go aggregate contract")
	}

	// A leg without contiguous capture swallows its failure.
	droppedCapture := "test-go:\n" +
		"\t@status=0; \\\n" +
		"\tkeep() { [ \"$$status\" -eq 3 ] || status=$$1; }; \\\n" +
		"\t( $(TEST_RACE_DP_RECIPE) ) || keep $$?; \\\n" +
		"\t$(GO) vet ./...; \\\n" +
		"\t[ -z \"$(GOTESTJSON)\" ] || : > \"$(GOTESTJSON)\"; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) ./... || keep $$?; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) -count=1 ./pkg/docsref/ || keep $$?; \\\n" +
		"\tsh scripts/go-buildtag-census.sh || keep $$?; \\\n" +
		"\texit $$status\n"
	if err := validateTestGoAggregate16467(droppedCapture); err == nil ||
		!strings.Contains(err.Error(), "vet") {
		t.Fatalf("dropped vet capture did not trip the leg check: %v", err)
	}

	// Census before the test legs, all captured: ordering alone must
	// trip, because that is the exact #16467 suppression.
	censusFirst := "test-go:\n" +
		"\t@status=0; \\\n" +
		"\tkeep() { [ \"$$status\" -eq 3 ] || status=$$1; }; \\\n" +
		"\t( $(TEST_RACE_DP_RECIPE) ) || keep $$?; \\\n" +
		"\t$(GO) vet ./... || keep $$?; \\\n" +
		"\t[ -z \"$(GOTESTJSON)\" ] || : > \"$(GOTESTJSON)\"; \\\n" +
		"\tsh scripts/go-buildtag-census.sh || keep $$?; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) ./... || keep $$?; \\\n" +
		"\tbash ./scripts/go-test-json.sh \"$(GOTESTJSON)\" \"$(GO)\" -timeout $(GOTEST_TIMEOUT) -count=1 ./pkg/docsref/ || keep $$?; \\\n" +
		"\texit $$status\n"
	if err := validateTestGoAggregate16467(censusFirst); err == nil ||
		!strings.Contains(err.Error(), "out of order") {
		t.Fatalf("census-first order did not trip the order check: %v", err)
	}

	// A missing target is a zero-denominator control.
	if err := validateTestGoAggregate16467("test:\n\t@true\n"); err == nil {
		t.Fatal("Makefile without a test-go target passed the aggregate contract")
	}
}

// TestMakefileTestGoDryRunAndStickyVoid19410 executes GNU Make against the
// real Makefile to pin two #19410 runtime invariants:
//  1. `make -n test-go` is a true dry-run: it must NOT execute go vet, run
//     go test, or create/truncate GOTESTJSON (which $(MAKE) inside a
//     continued recipe silently triggers via GNU Make's implicit `+`).
//  2. When TEST_RACE_DP_RECIPE exits 3 (VOID timeout), test-go continues
//     running go vet, populates GOTESTJSON, runs later legs, and preserves
//     sticky exit 3 ("Error 3") even when a later leg exits 1.
func TestMakefileTestGoDryRunAndStickyVoid19410(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Fatalf("make binary required to verify Makefile test-go runtime contract: %v", err)
	}
	root := repoRoot(t)
	mkBytes, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}

	t.Run("DryRunDoesNotExecuteOrTruncateGOTESTJSON", func(t *testing.T) {
		td := t.TempDir()
		dryJSON := filepath.Join(td, "dry.json")
		marker := filepath.Join(td, "go-invoked")
		fakeGo := filepath.Join(td, "fake-go")
		if err := os.WriteFile(fakeGo, []byte("#!/bin/sh\necho invoked > "+marker+"\nexit 99\n"), 0o755); err != nil {
			t.Fatalf("write fake-go: %v", err)
		}
		cmd := exec.Command("make", "-n", "-f", filepath.Join(root, "Makefile"),
			"GO="+fakeGo,
			"GOTESTJSON="+dryJSON,
			"TMPDIR="+filepath.Join(td, "tmp"),
			"GOCACHE="+filepath.Join(td, "gocache"),
			"GOTMPDIR="+filepath.Join(td, "gotmp"),
			"CARGO_TARGET_DIR="+filepath.Join(td, "cargo"),
			"test-go",
		)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("make -n test-go failed: %v\n%s", err, out)
		}
		if _, err := os.Stat(dryJSON); !os.IsNotExist(err) {
			t.Fatalf("make -n test-go created/truncated GOTESTJSON %s (recipe executed during dry-run!)", dryJSON)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("make -n test-go executed GO binary during dry-run!")
		}
	})

	t.Run("StickyExit3FromRaceLegSurvivesLaterLegs", func(t *testing.T) {
		td := t.TempDir()
		if err := os.WriteFile(filepath.Join(td, "Makefile"), mkBytes, 0o644); err != nil {
			t.Fatalf("copy Makefile: %v", err)
		}
		scriptsDir := filepath.Join(td, "scripts")
		if err := os.MkdirAll(scriptsDir, 0o755); err != nil {
			t.Fatalf("mkdir scripts: %v", err)
		}
		if err := os.Symlink(filepath.Join(root, "scripts", "image"), filepath.Join(scriptsDir, "image")); err != nil {
			t.Fatalf("symlink scripts/image: %v", err)
		}
		writeExec := func(path, body string) {
			t.Helper()
			if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
				t.Fatalf("write %s: %v", path, err)
			}
		}
		fakeGo := filepath.Join(td, "fake-go")
		writeExec(fakeGo, "#!/bin/sh\necho FAKE_GO_VET_19410\nexit 0\n")
		writeExec(filepath.Join(scriptsDir, "go-test-json.sh"),
			"#!/bin/sh\n[ -n \"$1\" ] && printf '{\"Action\":\"pass\",\"Package\":\"p\",\"Test\":\"T\"}\\n' >> \"$1\"\necho FAKE_GOTESTJSON_19410\nexit 0\n")
		writeExec(filepath.Join(scriptsDir, "go-buildtag-census.sh"),
			"#!/bin/sh\necho FAKE_BUILDTAG_FAIL_19410\nexit 1\n")
		writeExec(filepath.Join(scriptsDir, "go-deadcode-gate.sh"),
			"#!/bin/sh\nexit 77\n")

		probeMk := filepath.Join(td, "probe.mk")
		probeBody := "include Makefile\ndefine TEST_RACE_DP_RECIPE\necho FAKE_RACE_TIMEOUT_19410; exit 3\nendef\n"
		if err := os.WriteFile(probeMk, []byte(probeBody), 0o644); err != nil {
			t.Fatalf("write probe.mk: %v", err)
		}
		jsonOut := filepath.Join(td, "gotest.json")
		cmd := exec.Command("make", "-C", td, "-f", probeMk,
			"GO="+fakeGo,
			"GOTESTJSON="+jsonOut,
			"TMPDIR="+filepath.Join(td, "tmp"),
			"GOCACHE="+filepath.Join(td, "gocache"),
			"GOTMPDIR="+filepath.Join(td, "gotmp"),
			"CARGO_TARGET_DIR="+filepath.Join(td, "cargo"),
			"test-go",
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit when race leg timed out, got 0\n%s", out)
		}
		text := string(out)
		for _, want := range []string{
			"FAKE_RACE_TIMEOUT_19410",
			"FAKE_GO_VET_19410",
			"FAKE_GOTESTJSON_19410",
			"FAKE_BUILDTAG_FAIL_19410",
			"Error 3",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("test-go output missing %q (broken continuation or sticky exit-3 propagation):\n%s", want, text)
			}
		}
		info, statErr := os.Stat(jsonOut)
		if statErr != nil || info.Size() == 0 {
			t.Fatalf("GOTESTJSON %s was not populated after race leg failed (err=%v)", jsonOut, statErr)
		}
	})
}
