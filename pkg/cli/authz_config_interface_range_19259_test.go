package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// #19259: on-box CLI dispatchConfig, Set, Delete, Load, and Commit must
// enforce deny-configuration / allow-configuration on expanded `interfaces
// interface-range` member interfaces.

func cliStore19259(t *testing.T, extraSeed ...string) *configstore.Store {
	t.Helper()
	s, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New store: %v", err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	lines := append([]string{
		"system login class limited permissions [ configure view ]",
		`system login class limited deny-configuration "interfaces ge-0/0/2"`,
		"interfaces ge-0/0/2 description admin-owned",
	}, extraSeed...)
	for _, line := range lines {
		if err := s.SetFromInput(line); err != nil {
			t.Fatalf("seed %q: %v", line, err)
		}
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	s.ExitConfigure()
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("re-enter configure: %v", err)
	}
	return s
}

func TestCLISetCommitLoadInterfaceRangeDenied19259(t *testing.T) {
	store := cliStore19259(t)
	c := &CLI{store: store, userClass: "limited"}

	// Stage member-range spanning denied ge-0/0/2; adding `disable` must be
	// refused through dispatchConfig (both top-level and under `edit interfaces interface-range R`).
	if err := c.dispatchConfig("set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3"); err != nil {
		t.Fatalf("seed range member-range via dispatchConfig: %v", err)
	}
	beforeCand := store.ShowCandidate()
	if err := c.dispatchConfig("set interfaces interface-range R disable"); err == nil {
		t.Fatal("CLI dispatchConfig allowed interface-range disable covering denied ge-0/0/2 (#19259)")
	} else if !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("expected permission denied error, got: %v", err)
	}
	if store.ShowCandidate() != beforeCand {
		t.Fatal("refused dispatchConfig mutated candidate")
	}
	store.SetEditPath([]string{"interfaces", "interface-range", "R"})
	if err := c.dispatchConfig("set disable"); err == nil {
		t.Fatal("CLI edit-cursor dispatchConfig allowed interface-range disable covering denied ge-0/0/2 (#19259)")
	}
	store.SetEditPath(nil)

	// Two-step load against already-staged member-range R must be refused at
	// load time and leave candidate untouched.
	twoStepPath := filepath.Join(t.TempDir(), "step2.conf")
	if err := os.WriteFile(twoStepPath, []byte("set interfaces interface-range R disable\n"), 0o600); err != nil {
		t.Fatalf("write step2: %v", err)
	}
	if err := c.handleLoad([]string{"merge", twoStepPath}); err == nil {
		t.Fatal("CLI two-step handleLoad merge allowed adding disable to staged range covering ge-0/0/2 (#19259)")
	} else if !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("two-step handleLoad wrong error: %v", err)
	}
	if store.ShowCandidate() != beforeCand {
		t.Fatal("refused two-step handleLoad mutated candidate")
	}

	// Control: non-overlapping allowed range (ge-0/0/1 only) on the same real
	// store (which carries system login + ge-0/0/2) must be ALLOWED via dispatchConfig.
	if err := c.dispatchConfig("set interfaces interface-range OK member ge-0/0/1"); err != nil {
		t.Fatalf("CLI dispatchConfig refused allowed ge-0/0/1 range member: %v", err)
	}
	if err := c.dispatchConfig("set interfaces interface-range OK disable"); err != nil {
		t.Fatalf("CLI dispatchConfig falsely refused allowed ge-0/0/1 interface-range disable: %v", err)
	}

	// Commit gate refuses candidate with range covering ge-0/0/2.
	if err := store.SetFromInput("interfaces interface-range R disable"); err != nil {
		t.Fatalf("seed R disable: %v", err)
	}
	if err := c.checkExpandedConfigRegex14981(); err == nil {
		t.Fatal("CLI commit gate allowed interface-range covering denied ge-0/0/2 (#19259)")
	}
	if err := c.handleCommit(nil); err == nil {
		t.Fatal("CLI handleCommit allowed interface-range covering denied ge-0/0/2 (#19259)")
	}

	// Load merge carrying a denied interface-range is refused with permission
	// denied and leaves candidate untouched.
	beforeLoad := store.ShowCandidate()
	loadPath := filepath.Join(t.TempDir(), "range.conf")
	body := "interfaces {\n    interface-range L {\n        member-range ge-0/0/1 to ge-0/0/3;\n        disable;\n    }\n}\n"
	if err := os.WriteFile(loadPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write load file: %v", err)
	}
	if err := c.handleLoad([]string{"merge", loadPath}); err == nil {
		t.Fatal("CLI handleLoad merge allowed interface-range covering denied ge-0/0/2 (#19259)")
	} else if !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("handleLoad merge wrong error: %v", err)
	}
	if store.ShowCandidate() != beforeLoad {
		t.Fatal("refused handleLoad merge mutated candidate")
	}
}

func TestCLIDeleteAndOverrideUnmaskInterfaceRange19259(t *testing.T) {
	// Removal direction: active range covers ge-0/0/2; deleting it must be
	// refused via dispatchConfig and at Commit time.
	store := cliStore19259(t,
		"interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"interfaces interface-range R disable",
	)
	c := &CLI{store: store, userClass: "limited"}
	if err := c.dispatchConfig("delete interfaces interface-range"); err == nil {
		t.Fatal("CLI dispatchConfig allowed deleting range covering denied ge-0/0/2 (#19259)")
	}
	if err := store.DeleteFromInput("interfaces interface-range"); err != nil {
		t.Fatalf("seed delete: %v", err)
	}
	if err := c.handleCommit(nil); err == nil {
		t.Fatal("CLI handleCommit allowed removing range covering denied ge-0/0/2 (#19259)")
	}

	// Deleting a member's explicit scalar override unmasking a denied range scalar.
	s2, err := configstore.New(filepath.Join(t.TempDir(), "xpf2.conf"))
	if err != nil {
		t.Fatalf("New store2: %v", err)
	}
	if err := s2.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure2: %v", err)
	}
	for _, line := range []string{
		"system login class limited permissions [ configure view ]",
		`system login class limited deny-configuration "interfaces ge-0/0/2 mtu 9000"`,
		"interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"interfaces interface-range R mtu 9000",
		"interfaces ge-0/0/2 mtu 1500",
	} {
		if err := s2.SetFromInput(line); err != nil {
			t.Fatalf("seed2 %q: %v", line, err)
		}
	}
	if _, err := s2.Commit(); err != nil {
		t.Fatalf("seed2 commit: %v", err)
	}
	s2.ExitConfigure()
	if err := s2.EnterConfigure(); err != nil {
		t.Fatalf("re-enter configure2: %v", err)
	}
	c2 := &CLI{store: s2, userClass: "limited"}
	if err := c2.dispatchConfig("delete interfaces ge-0/0/2 mtu"); err == nil {
		t.Fatal("CLI dispatchConfig allowed deleting ge-0/0/2 mtu override unmasking denied range mtu 9000 (#19259)")
	}
	if err := s2.DeleteFromInput("interfaces ge-0/0/2 mtu"); err != nil {
		t.Fatalf("seed2 delete: %v", err)
	}
	if err := c2.handleCommit(nil); err == nil {
		t.Fatal("CLI handleCommit allowed deleting ge-0/0/2 mtu override unmasking denied range mtu 9000 (#19259)")
	}
}

func TestCLIGroupInheritedAndAllowConfigAndActiveRangeControl19259(t *testing.T) {
	// Group-inherited interface-range refused via dispatchConfig and Commit.
	store := cliStore19259(t)
	for _, line := range []string{
		"groups G interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"groups G interfaces interface-range R disable",
	} {
		if err := store.SetFromInput(line); err != nil {
			t.Fatalf("seed group %q: %v", line, err)
		}
	}
	c := &CLI{store: store, userClass: "limited"}
	if err := c.dispatchConfig("set apply-groups G"); err == nil {
		t.Fatal("CLI dispatchConfig set apply-groups for group-inherited interface-range covering denied ge-0/0/2 was ALLOWED (#19259)")
	}
	if err := store.SetFromInput("apply-groups G"); err != nil {
		t.Fatalf("seed apply-groups: %v", err)
	}
	if err := c.handleCommit(nil); err == nil {
		t.Fatal("CLI handleCommit allowed group-inherited interface-range covering denied ge-0/0/2 (#19259)")
	}

	// Pre-existing active ADMIN range covering ge-0/0/2: unrelated edits on
	// ge-0/0/1 and system host-name must be ALLOWED at Set and Commit time.
	sAdmin := cliStore19259(t,
		"interfaces interface-range ADMIN member-range ge-0/0/1 to ge-0/0/3",
		"interfaces interface-range ADMIN disable",
	)
	cAdmin := &CLI{store: sAdmin, userClass: "limited"}
	if err := cAdmin.dispatchConfig("set interfaces ge-0/0/1 description ok"); err != nil {
		t.Fatalf("CLI dispatchConfig refused allowed ge-0/0/1 edit alongside active ADMIN range: %v", err)
	}
	if err := cAdmin.dispatchConfig("set system host-name ok"); err != nil {
		t.Fatalf("CLI dispatchConfig refused allowed system host-name alongside active ADMIN range: %v", err)
	}
	if err := cAdmin.checkExpandedConfigRegex14981(); err != nil {
		t.Fatalf("CLI commit gate refused unrelated edits alongside active ADMIN range: %v", err)
	}

	// allow-configuration cell on CLI.
	sAllow, err := configstore.New(filepath.Join(t.TempDir(), "xpf-allow.conf"))
	if err != nil {
		t.Fatalf("New sAllow: %v", err)
	}
	if err := sAllow.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, line := range []string{
		"system login class limited permissions [ configure view ]",
		`system login class limited allow-configuration "(interfaces interface-range|interfaces ge-0/0/1)"`,
	} {
		if err := sAllow.SetFromInput(line); err != nil {
			t.Fatalf("seed allow %q: %v", line, err)
		}
	}
	if _, err := sAllow.Commit(); err != nil {
		t.Fatalf("seed allow commit: %v", err)
	}
	sAllow.ExitConfigure()
	if err := sAllow.EnterConfigure(); err != nil {
		t.Fatalf("re-enter allow: %v", err)
	}
	cAllow := &CLI{store: sAllow, userClass: "limited"}
	if err := cAllow.dispatchConfig("set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3"); err != nil {
		t.Fatalf("allow member-range setup: %v", err)
	}
	if err := cAllow.dispatchConfig("set interfaces interface-range R disable"); err == nil {
		t.Fatal("CLI allow-configuration allowed range expanding to out-of-scope ge-0/0/2..3 (#19259)")
	}
}
