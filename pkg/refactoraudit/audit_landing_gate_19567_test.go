package refactoraudit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// envWithout strips all entries for key from env so a fixture subtest is
// hermetic even when the outer `go test` run sets XPF_AUDIT_BASE_REF.
func envWithout(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}

// TestTouchedProbeNonVacuousWithBaseRefOverride19567 pins #19567's push-CI and
// pre-landing contract for scripts/refactoring-audit-touched.sh:
//   - when HEAD == origin/master with no override, the probe is empty;
//   - setting XPF_AUDIT_BASE_REF=HEAD~1 audits the push commit non-vacuously;
//   - setting XPF_AUDIT_BASE_REF to empty, a flag-like token, or a missing
//     commit fails closed (non-zero exit, empty stdout, diagnostic stderr)
//     instead of falling back to origin/master and passing vacuously.
func TestTouchedProbeNonVacuousWithBaseRefOverride19567(t *testing.T) {
	r := newFixtureRepo(t)
	r.env = envWithout(r.env, "XPF_AUDIT_BASE_REF")

	r.writeFile("pkg/push/mod.go", 1490)
	r.commit("base below watch floor")

	r.writeFile("pkg/push/mod.go", 1520)
	r.commit("push crosses watch floor")

	// Simulate a push-to-master checkout where origin/master == HEAD.
	head := strings.TrimSpace(r.git("rev-parse", "HEAD"))
	r.git("update-ref", "refs/remotes/origin/master", head)

	t.Run("default origin/master on master push is vacuous", func(t *testing.T) {
		stdout, stderr, err := r.script(nil, "scripts/refactoring-audit-touched.sh")
		if err != nil {
			t.Fatalf("unexpected error on HEAD==origin/master: %v\n%s", err, stderr)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Fatalf("expected empty touched set when HEAD==origin/master, got %q", stdout)
		}
	})

	t.Run("XPF_AUDIT_BASE_REF=HEAD~1 audits push non-vacuously", func(t *testing.T) {
		stdout, stderr, err := r.script([]string{"XPF_AUDIT_BASE_REF=HEAD~1"},
			"scripts/refactoring-audit-touched.sh")
		if err != nil {
			t.Fatalf("probe failed with XPF_AUDIT_BASE_REF=HEAD~1: %v\n%s", err, stderr)
		}
		touched := parseTouched(t, "push-CI touched probe", stdout)
		crossings := thresholdCrossings(touched)
		if len(crossings) != 1 {
			t.Fatalf("want 1 crossing for push commit, got %+v (touched=%+v)", crossings, touched)
		}
		c := crossings[0]
		if c.path != "pkg/push/mod.go" || c.baseLOC != 1490 || c.headLOC != 1520 || c.tier != tierWatch {
			t.Fatalf("unexpected crossing: got %+v, want pkg/push/mod.go 1490->1520 %s", c, tierWatch)
		}
	})

	t.Run("explicit empty XPF_AUDIT_BASE_REF fails closed", func(t *testing.T) {
		stdout, stderr, err := r.script([]string{"XPF_AUDIT_BASE_REF="},
			"scripts/refactoring-audit-touched.sh")
		if err == nil {
			t.Fatalf("empty XPF_AUDIT_BASE_REF must fail closed rather than falling back to origin/master; stdout=%q", stdout)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Errorf("failing probe must emit no rows, got %q", stdout)
		}
		if !strings.Contains(stderr, "empty") {
			t.Errorf("stderr must explain empty base ref; got %q", stderr)
		}
	})

	t.Run("flag-like XPF_AUDIT_BASE_REF fails closed", func(t *testing.T) {
		stdout, stderr, err := r.script([]string{"XPF_AUDIT_BASE_REF=--all"},
			"scripts/refactoring-audit-touched.sh")
		if err == nil {
			t.Fatalf("flag-like XPF_AUDIT_BASE_REF must fail closed; stdout=%q", stdout)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Errorf("failing probe must emit no rows, got %q", stdout)
		}
		if !strings.Contains(stderr, "--all") {
			t.Errorf("stderr must name rejected ref; got %q", stderr)
		}
	})

	t.Run("invalid XPF_AUDIT_BASE_REF fails closed", func(t *testing.T) {
		const bogus = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
		stdout, stderr, err := r.script([]string{"XPF_AUDIT_BASE_REF=" + bogus},
			"scripts/refactoring-audit-touched.sh")
		if err == nil {
			t.Fatalf("invalid XPF_AUDIT_BASE_REF must fail closed; stdout=%q", stdout)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Errorf("failing probe must emit no rows, got %q", stdout)
		}
		if !strings.Contains(stderr, bogus) {
			t.Errorf("stderr must name invalid ref %q; got %q", bogus, stderr)
		}
	})
}

// TestLandingChecklistRequiresGitLegAndTouchedAudit19567 pins the canonical
// Step 4 pre-landing checklist wiring so direct-commit landings cannot bypass
// TestTouchedFileCrossedModularityThreshold or the rest of make test-git-leg.
func TestLandingChecklistRequiresGitLegAndTouchedAudit19567(t *testing.T) {
	root := repoRoot(t)

	skillBytes, err := os.ReadFile(filepath.Join(root, ".claude", "skills", "campaign", "SKILL.md"))
	if err != nil {
		t.Fatalf("read SKILL.md: %v", err)
	}
	skill := string(skillBytes)
	start := strings.Index(skill, "0. **Landing checklist (hard stop)**")
	if start < 0 {
		t.Fatal("SKILL.md missing Step 4 item 0 landing checklist header")
	}
	endRel := strings.Index(skill[start:], "Missing or uncovered item")
	if endRel < 0 {
		t.Fatal("SKILL.md missing end marker for Step 4 item 0 landing checklist")
	}
	checklist := skill[start : start+endRel]
	for _, want := range []string{
		"XPF_AUDIT_BASE_REF=origin/master bash scripts/refactoring-audit-touched.sh",
		"make test-git-leg",
	} {
		if !strings.Contains(checklist, want) {
			t.Errorf("SKILL.md Step 4 item 0 landing checklist missing %q", want)
		}
	}

	planBytes, err := os.ReadFile(filepath.Join(root, "docs", "close-all-issues-plan.md"))
	if err != nil {
		t.Fatalf("read docs/close-all-issues-plan.md: %v", err)
	}
	plan := string(planBytes)
	sec7Start := strings.Index(plan, "## 7. Landing discipline")
	if sec7Start < 0 {
		t.Fatal("docs/close-all-issues-plan.md missing Section 7 header")
	}
	sec8Rel := strings.Index(plan[sec7Start:], "## 8.")
	if sec8Rel < 0 {
		t.Fatal("docs/close-all-issues-plan.md missing Section 8 header")
	}
	sec7 := plan[sec7Start : sec7Start+sec8Rel]
	for _, want := range []string{
		".claude/skills/campaign/SKILL.md",
		"make test-git-leg",
		"scripts/refactoring-audit-touched.sh",
	} {
		if !strings.Contains(sec7, want) {
			t.Errorf("docs/close-all-issues-plan.md Section 7 missing %q", want)
		}
	}
}

// TestRequireGitCheckoutDocsMatchContract19567 pins that docs/refactoring-audit.md
// and pkg/refactoraudit/audit_touched_test.go accurately document
// testguard.RequireGitCheckout's skip-unless-XPF_REQUIRE_GIT=1 contract rather
// than claiming missing git unconditionally fails loudly.
func TestRequireGitCheckoutDocsMatchContract19567(t *testing.T) {
	root := repoRoot(t)

	docBytes, err := os.ReadFile(filepath.Join(root, "docs", "refactoring-audit.md"))
	if err != nil {
		t.Fatalf("read docs/refactoring-audit.md: %v", err)
	}
	doc := string(docBytes)
	if strings.Contains(doc, "**When the changed set cannot be determined** — no git,") {
		t.Error("docs/refactoring-audit.md still contains stale claim that missing git unconditionally fails loudly")
	}
	for _, want := range []string{
		"RequireGitCheckout",
		"XPF_REQUIRE_GIT=1",
		"make test-git-leg",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/refactoring-audit.md missing %q in RequireGitCheckout contract", want)
		}
	}

	testBytes, err := os.ReadFile(filepath.Join(root, "pkg", "refactoraudit", "audit_touched_test.go"))
	if err != nil {
		t.Fatalf("read audit_touched_test.go: %v", err)
	}
	src := string(testBytes)
	if strings.Contains(src, "shallow clone, no git at all) it exits non-zero") {
		t.Error("pkg/refactoraudit/audit_touched_test.go still contains stale comment claiming missing git unconditionally t.Fatals")
	}
	for _, want := range []string{
		"XPF_REQUIRE_GIT=1",
		"make test-git-leg",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("pkg/refactoraudit/audit_touched_test.go comment missing %q", want)
		}
	}
}

// TestPost20261105CrossingsAcknowledgedOrSplit19567 verifies that every
// post-2026-11-05 unacknowledged modularity crossing audited in #19567 either
// carries a live matching-tier entry in docs/refactoring-audit-accepted.txt or
// has since been split/shrunk below its floor.
func TestPost20261105CrossingsAcknowledgedOrSplit19567(t *testing.T) {
	root := repoRoot(t)
	accepted := readAccepted(t, root)
	if violations := acceptedEntryViolations(root, accepted); len(violations) != 0 {
		t.Fatalf("accepted entries violate live floor contract:\n  %s", strings.Join(violations, "\n  "))
	}

	paths := []string{
		"pkg/cluster/manager.go",
		"pkg/cluster/monitor.go",
		"pkg/config/compiler_ipsec_psk_identity_collision_17772.go",
		"pkg/dataplane/userspace/manager.go",
		"pkg/dataplane/userspace/manager_ha.go",
		"pkg/dataplane/userspace/protocol_status.go",
		"pkg/dhcp/dhcp.go",
		"pkg/dhcpserver/dhcpserver.go",
		"pkg/ipsec/manager.go",
		"userspace-dp/src/afxdp/bpf_map/steering_owners.rs",
		"userspace-dp/src/afxdp/coordinator/reconcile/bringup.rs",
		"userspace-dp/src/afxdp/coordinator/reconcile/snapshot.rs",
		"userspace-dp/src/afxdp/cos/queue_service/tests/selector.rs",
		"userspace-dp/src/afxdp/flow_cache.rs",
		"userspace-dp/src/afxdp/forwarding_build/fib.rs",
		"userspace-dp/src/afxdp/icmp_embed/mod.rs",
		"userspace-dp/src/afxdp/poll_descriptor/flow_cache_hit.rs",
		"userspace-dp/src/afxdp/session_delta.rs",
		"userspace-dp/src/afxdp/session_glue/promote.rs",
		"userspace-dp/src/afxdp/sharded_neighbor.rs",
		"userspace-dp/src/protocol/control.rs",
		"userspace-dp/src/session/expire.rs",
		"userspace-dp/src/session/install.rs",
		"userspace-dp/src/session/pptp_control.rs",
	}

	for _, rel := range paths {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		loc := acceptedEntryLOC(b)
		var need crossing
		switch {
		case loc >= refactorFloor:
			need = crossing{path: rel, headLOC: loc, floor: refactorFloor, tier: tierRefactor}
		case loc >= auditFloor:
			need = crossing{path: rel, headLOC: loc, floor: auditFloor, tier: tierWatch}
		default:
			continue
		}
		if !isAccepted(need, accepted) {
			t.Errorf("%s (%d LOC) is at or above %s floor (%d) with no matching entry in docs/refactoring-audit-accepted.txt",
				rel, loc, need.tier, need.floor)
		}
	}
}
