package config

import (
	"strings"
	"testing"
)

// #19599: PlanConfigImpact and PlanConfigImpactAtPath must never mutate caller
// trees (including stripping annotations on all-active inputs whose group
// expansion fails) and must surface unresolved group expansion in Warnings.
func TestPlanConfigImpactPreservesAnnotationsAndReportsUnresolvedGroups_19599(t *testing.T) {
	baseText := `
system {
    host-name fw1;
}
`
	candText := `
apply-groups missing-grp;
/* base-host-note */
system {
    host-name fw1;
}
interfaces {
    /* wan-note */
    ge-0/0/0 {
        mtu 1500;
    }
}
`
	base := mustParseTree(t, baseText)
	cand := mustParseTree(t, candText)

	baseBefore := base.Format()
	candBefore := cand.Format()
	if !strings.Contains(candBefore, "/* wan-note */") {
		t.Fatalf("fixture missing expected annotation in Format():\n%s", candBefore)
	}

	plan := PlanConfigImpact(base, cand)
	if got := base.Format(); got != baseBefore {
		t.Fatalf("#19599: PlanConfigImpact mutated base tree:\ngot:\n%s\nwant:\n%s", got, baseBefore)
	}
	if got := cand.Format(); got != candBefore {
		t.Fatalf("#19599: PlanConfigImpact mutated candidate tree (erased annotations):\ngot:\n%s\nwant:\n%s", got, candBefore)
	}
	if len(plan.Warnings) == 0 {
		t.Fatalf("#19599: expected unresolved group-expansion warning, got none")
	}
	if !strings.Contains(plan.Warnings[0], "missing-grp") {
		t.Errorf("warning = %q, want mention of missing-grp", plan.Warnings[0])
	}
	if rendered := RenderImpactPlan(plan); !strings.Contains(rendered, "Warning:") || !strings.Contains(rendered, "missing-grp") {
		t.Errorf("RenderImpactPlan did not render warning:\n%s", rendered)
	}

	// Scoped path planning must likewise keep inputs immutable and report warnings.
	scoped := PlanConfigImpactAtPath(base, cand, []string{"interfaces"})
	if got := cand.Format(); got != candBefore {
		t.Fatalf("#19599: PlanConfigImpactAtPath mutated candidate tree:\ngot:\n%s\nwant:\n%s", got, candBefore)
	}
	if len(scoped.Warnings) == 0 {
		t.Fatalf("#19599: expected unresolved group-expansion warning on scoped plan")
	}

	// Annotation-only change on an unexpandable tree: zero effective changes,
	// warning still surfaced in RenderImpactPlan.
	cand2 := mustParseTree(t, strings.ReplaceAll(candText, "wan-note", "wan-note-v2"))
	cand2Before := cand2.Format()
	annotOnly := PlanConfigImpact(cand, cand2)
	if got := cand2.Format(); got != cand2Before {
		t.Fatalf("#19599: annotation-only plan mutated cand2")
	}
	if annotOnly.MaxImpact != ImpactNone || len(annotOnly.Changes) != 0 {
		t.Errorf("annotation-only plan = (%s, %d changes), want (none, 0)", annotOnly.MaxImpact, len(annotOnly.Changes))
	}
	if len(annotOnly.Warnings) == 0 {
		t.Errorf("expected unresolved-expansion warning on annotation-only plan")
	}
	if rendered := RenderImpactPlan(annotOnly); !strings.Contains(rendered, "Warning:") {
		t.Errorf("RenderImpactPlan for 0-change plan omitted warning:\n%s", rendered)
	}
}
