package grpcapi

import (
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19421: console and remote gRPC ShowText gates must agree on keyword
// children of optional dynamic nodes (`show interfaces queue <if>`,
// `show interfaces extensive|detail|statistics`, `show security zones detail`,
// `show security nat source|destination rule detail`, `show class-of-service
// classifier|rewrite-rule name <n>`).
func TestOptionalDynamicKeywordParity19421(t *testing.T) {
	cells := []crossCell16472{
		// Deny parity: anchored deny on `show interfaces queue` denies
		// `show interfaces queue ge-0/0/0` on BOTH console and gRPC.
		{"queue filter deny parity", "", `^show interfaces queue$`, "interfaces-queue", "ge-0/0/0", "show interfaces queue ge-0/0/0", true},
		{"queue packed deny parity", "", `^show interfaces queue$`, "interfaces-queue:ge-0/0/0", "", "show interfaces queue ge-0/0/0", true},
		{"queue bare deny parity", "", `^show interfaces queue$`, "interfaces-queue", "", "show interfaces queue", true},
		{"queue unrelated deny control", "", `^show version$`, "interfaces-queue", "ge-0/0/0", "show interfaces queue ge-0/0/0", false},

		// Allow-widening closed on BOTH console and gRPC.
		{"allow bare interfaces rejects extensive", `^show interfaces$`, "", "interfaces-extensive", "", "show interfaces extensive", true},
		{"allow bare interfaces rejects detail", `^show interfaces$`, "", "interfaces-detail", "", "show interfaces detail", true},
		{"allow bare interfaces rejects statistics", `^show interfaces$`, "", "interfaces-statistics", "", "show interfaces statistics", true},
		{"allow bare interfaces rejects queue bare", `^show interfaces$`, "", "interfaces-queue", "", "show interfaces queue", true},
		{"allow bare interfaces rejects queue filter", `^show interfaces$`, "", "interfaces-queue", "ge-0/0/0", "show interfaces queue ge-0/0/0", true},
		{"allow bare zones rejects zones detail", `^show security zones$`, "", "zones-detail", "", "show security zones detail", true},
		{"allow bare nat source rule rejects detail", `^show security nat source rule$`, "", "nat-source-rule-detail", "", "show security nat source rule detail", true},
		{"allow bare nat dest rule rejects detail", `^show security nat destination rule$`, "", "nat-dest-rule-detail", "", "show security nat destination rule detail", true},

		// Explicit subcommand allows still admit on BOTH surfaces.
		{"allow extensive admits extensive", `^show interfaces extensive$`, "", "interfaces-extensive", "", "show interfaces extensive", false},
		{"allow queue admits queue filter", `^show interfaces queue$`, "", "interfaces-queue", "ge-0/0/0", "show interfaces queue ge-0/0/0", false},
		{"allow zones detail admits zones detail", `^show security zones detail$`, "", "zones-detail", "", "show security zones detail", false},

		// Compound allow + deny: unrelated allow does NOT rescue on either surface.
		{"compound allow+deny rejects extensive", `^show version$`, `^show interfaces$`, "interfaces-extensive", "", "show interfaces extensive", true},
		{"compound allow+deny rejects queue filter", `^show version$`, `^show interfaces$`, "interfaces-queue", "ge-0/0/0", "show interfaces queue ge-0/0/0", true},

		// CoS classifier / rewrite-rule keyword child parity (deny, allow-widening,
		// deny-only bare parent, and deny-parent + allow-subcommand).
		{"classifier name deny parity", "", `^show class-of-service classifier name$`, "cos-classifier:name=my-cls", "", "show class-of-service classifier name my-cls", true},
		{"classifier allow bare rejects name", `^show class-of-service classifier$`, "", "cos-classifier:name=my-cls", "", "show class-of-service classifier name my-cls", true},
		{"classifier allow bare rejects type", `^show class-of-service classifier$`, "", "cos-classifier:type=dscp", "", "show class-of-service classifier type dscp", true},
		{"classifier deny bare allows name", "", `^show class-of-service classifier$`, "cos-classifier:name=my-cls", "", "show class-of-service classifier name my-cls", false},
		{"classifier deny bare allows type", "", `^show class-of-service classifier$`, "cos-classifier:type=dscp", "", "show class-of-service classifier type dscp", false},
		{"classifier deny bare plus allow name admits name", `^show class-of-service classifier name$`, `^show class-of-service classifier$`, "cos-classifier:name=my-cls", "", "show class-of-service classifier name my-cls", false},
		{"rewrite-rule name deny parity", "", `^show class-of-service rewrite-rule name$`, "cos-rewrite-rule:name=my-rw", "", "show class-of-service rewrite-rule name my-rw", true},
		{"rewrite-rule allow bare rejects name", `^show class-of-service rewrite-rule$`, "", "cos-rewrite-rule:name=my-rw", "", "show class-of-service rewrite-rule name my-rw", true},
		{"rewrite-rule allow bare rejects type", `^show class-of-service rewrite-rule$`, "", "cos-rewrite-rule:type=dscp", "", "show class-of-service rewrite-rule type dscp", true},
		{"rewrite-rule deny bare allows name", "", `^show class-of-service rewrite-rule$`, "cos-rewrite-rule:name=my-rw", "", "show class-of-service rewrite-rule name my-rw", false},
		{"rewrite-rule deny bare allows type", "", `^show class-of-service rewrite-rule$`, "cos-rewrite-rule:type=dscp", "", "show class-of-service rewrite-rule type dscp", false},
		{"rewrite-rule deny bare plus allow name admits name", `^show class-of-service rewrite-rule name$`, `^show class-of-service rewrite-rule$`, "cos-rewrite-rule:name=my-rw", "", "show class-of-service rewrite-rule name my-rw", false},
	}

	for _, tc := range cells {
		t.Run(tc.name, func(t *testing.T) {
			if got := consoleVerdict16472(t, tc.allow, tc.deny, tc.console); got != tc.wantDenied {
				t.Fatalf("console verdict for %q under allow=%q deny=%q = denied %v, want %v",
					tc.console, tc.allow, tc.deny, got, tc.wantDenied)
			}
			cfg := cfg16067(t, tc.deny, tc.allow)
			err := gateDecide7172(t, cfg, "ShowText", &pb.ShowTextRequest{Topic: tc.topic, Filter: tc.filter})
			if denied := err != nil; denied != tc.wantDenied {
				t.Errorf("gRPC ShowText topic=%q filter=%q (console %q) under allow=%q deny=%q: denied=%v, want %v (err=%v)",
					tc.topic, tc.filter, tc.console, tc.allow, tc.deny, denied, tc.wantDenied, err)
			}
		})
	}
}
