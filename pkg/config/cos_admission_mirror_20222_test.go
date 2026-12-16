package config

import (
	"strings"
	"testing"
)

// TestCoSAdmissionMirrorMatchesRust19310_20222 verifies that both
// classOfServiceClassifierQueueWarnings and classOfServiceUnitHasRuntime
// mirror forwarding_build/cos.rs::build_cos_iface_config (#19310):
//   - without a scheduler-map, classifiers admit against best-effort's
//     unique global queue ID (not hardcoded queue 0), and rewrites admit
//     against the class name "best-effort";
//   - a renamed non-best-effort class occupying queue 0 does NOT admit
//     either classifiers or rewrites;
//   - when another class collides on best-effort's queue ID, classifier
//     admission stays closed while rewrite admission by class name still holds.
func TestCoSAdmissionMirrorMatchesRust19310_20222(t *testing.T) {
	t.Run("nonzero_best_effort_classifier_and_rewrite_admitted_no_false_warn", func(t *testing.T) {
		cmds := []string{
			"set class-of-service forwarding-classes queue 3 best-effort",
			"set class-of-service forwarding-classes queue 0 voice",
			"set class-of-service classifiers dscp cls-be forwarding-class best-effort loss-priority low code-points 0",
			"set class-of-service rewrite-rules dscp rw-be forwarding-class best-effort loss-priority low code-point 0",
			"set class-of-service interfaces ge-0/0/1 unit 0 classifiers dscp cls-be",
			"set class-of-service interfaces ge-0/0/1 unit 0 rewrite-rules dscp rw-be",
		}
		cfg, err := CompileConfig(flatTreeFromSets(t, cmds...))
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		unit := cfg.ClassOfService.Interfaces["ge-0/0/1"].Units[0]
		if !classOfServiceUnitHasRuntime(cfg.ClassOfService, unit) {
			t.Fatal("expected classOfServiceUnitHasRuntime=true for nonzero best-effort classifier+rewrite")
		}
		warns := classOfServiceClassifierQueueWarnings(cfg.ClassOfService, "ge-0/0/1", unit)
		if len(warns) != 0 {
			t.Fatalf("unexpected false inert warnings for nonzero best-effort: %v", warns)
		}
	})

	t.Run("nonzero_best_effort_rewrite_only_no_false_warn", func(t *testing.T) {
		cmds := []string{
			"set class-of-service forwarding-classes queue 3 best-effort",
			"set class-of-service rewrite-rules dscp rw-be forwarding-class best-effort loss-priority low code-point 8",
			"set class-of-service interfaces ge-0/0/1 unit 0 rewrite-rules dscp rw-be",
		}
		cfg, err := CompileConfig(flatTreeFromSets(t, cmds...))
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		unit := cfg.ClassOfService.Interfaces["ge-0/0/1"].Units[0]
		if !classOfServiceUnitHasRuntime(cfg.ClassOfService, unit) {
			t.Fatal("expected classOfServiceUnitHasRuntime=true for best-effort rewrite on queue 3")
		}
		if warns := classOfServiceClassifierQueueWarnings(cfg.ClassOfService, "ge-0/0/1", unit); len(warns) != 0 {
			t.Fatalf("unexpected false never-rewrites warning for nonzero best-effort: %v", warns)
		}
	})

	t.Run("renamed_queue0_class_classifier_and_rewrite_are_inert_and_warn", func(t *testing.T) {
		cmds := []string{
			"set class-of-service forwarding-classes queue 0 voice",
			"set class-of-service forwarding-classes queue 3 best-effort",
			"set class-of-service classifiers dscp cls-voice forwarding-class voice loss-priority low code-points 46",
			"set class-of-service rewrite-rules dscp rw-voice forwarding-class voice loss-priority low code-point 46",
			"set class-of-service interfaces ge-0/0/1 unit 0 classifiers dscp cls-voice",
			"set class-of-service interfaces ge-0/0/1 unit 0 rewrite-rules dscp rw-voice",
		}
		cfg, err := CompileConfig(flatTreeFromSets(t, cmds...))
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		unit := cfg.ClassOfService.Interfaces["ge-0/0/1"].Units[0]
		if classOfServiceUnitHasRuntime(cfg.ClassOfService, unit) {
			t.Fatal("expected classOfServiceUnitHasRuntime=false when non-best-effort class occupies queue 0")
		}
		warns := classOfServiceClassifierQueueWarnings(cfg.ClassOfService, "ge-0/0/1", unit)
		joined := strings.Join(warns, "\n")
		if !strings.Contains(joined, "builds no CoS runtime") {
			t.Fatalf("missing inert classifier warning for renamed queue-0 class; got %v", warns)
		}
		if !strings.Contains(joined, "never rewrites egress traffic") {
			t.Fatalf("missing inert rewrite warning for renamed queue-0 class; got %v", warns)
		}
	})

	t.Run("colliding_best_effort_queue_blocks_classifier_not_rewrite", func(t *testing.T) {
		cos := &ClassOfServiceConfig{
			ForwardingClasses: map[string]*CoSForwardingClass{
				"best-effort": {Name: "best-effort", Queue: 3},
				"alias-q3":    {Name: "alias-q3", Queue: 3},
			},
			DSCPClassifiers: map[string]*CoSDSCPClassifier{
				"cls-be": {
					Name: "cls-be",
					Entries: []*CoSDSCPClassifierEntry{
						{ForwardingClass: "best-effort", LossPriority: LossPriorityLow, DSCPValues: []uint8{0}},
					},
				},
			},
			DSCPRewriteRules: map[string]*CoSDSCPRewriteRule{
				"rw-be": {
					Name: "rw-be",
					Entries: []*CoSDSCPRewriteRuleEntry{
						{ForwardingClass: "best-effort", LossPriority: LossPriorityLow, DSCPValue: 0},
					},
				},
			},
		}
		clsOnly := &CoSInterfaceUnit{Unit: 0, DSCPClassifier: "cls-be"}
		if classOfServiceUnitHasRuntime(cos, clsOnly) {
			t.Fatal("colliding best-effort queue ID must not admit classifier-only unit")
		}
		if warns := classOfServiceClassifierQueueWarnings(cos, "ge-0/0/1", clsOnly); len(warns) == 0 || !strings.Contains(warns[0], "builds no CoS runtime") {
			t.Fatalf("expected inert classifier warning on colliding best-effort queue ID, got %v", warns)
		}
		rwOnly := &CoSInterfaceUnit{Unit: 0, DSCPRewriteRule: "rw-be"}
		if !classOfServiceUnitHasRuntime(cos, rwOnly) {
			t.Fatal("rewrite targeting class name best-effort must still admit unit")
		}
		if warns := classOfServiceClassifierQueueWarnings(cos, "ge-0/0/1", rwOnly); len(warns) != 0 {
			t.Fatalf("unexpected warning for best-effort rewrite rule: %v", warns)
		}
	})
}
