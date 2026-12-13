package argforms

import (
	"slices"
	"testing"

	"github.com/psaab/xpf/pkg/cmdtree"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19421: ChargeForms and ShowTextForms must not collapse keyword children
// of optional dynamic nodes back to their bare parent, which previously
// widened `allow-commands "^show interfaces$"` / `"^show security zones$"` /
// `"^show security nat source rule$"` to their keyword subcommands on all
// remote surfaces.
func TestOptionalDynamicKeywordChildForms19421(t *testing.T) {
	for _, tc := range []struct {
		charge string
		want   []string
		forbid string
	}{
		{"show interfaces extensive", []string{"show interfaces extensive"}, "show interfaces"},
		{"show interfaces detail", []string{"show interfaces detail"}, "show interfaces"},
		{"show interfaces terse", []string{"show interfaces terse"}, "show interfaces"},
		{"show interfaces statistics", []string{"show interfaces statistics"}, "show interfaces"},
		{"show interfaces queue", []string{"show interfaces queue"}, "show interfaces"},
		{"show security zones detail", []string{"show security zones detail"}, "show security zones"},
		{"show security nat source rule detail", []string{"show security nat source rule detail"}, "show security nat source rule"},
		{"show security nat destination rule detail", []string{"show security nat destination rule detail"}, "show security nat destination rule"},
	} {
		got := ChargeForms(tc.charge)
		if !slices.Equal(got, tc.want) {
			t.Errorf("ChargeForms(%q) = %q, want %q", tc.charge, got, tc.want)
		}
		if slices.Contains(got, tc.forbid) {
			t.Errorf("ChargeForms(%q) unexpectedly contains bare parent %q: %q", tc.charge, tc.forbid, got)
		}
	}

	// ShowTextForms for interfaces-queue with an interface filter must keep
	// `show interfaces queue` and must NOT inject bare `show interfaces`.
	qForms, ok := ShowTextForms("show interfaces queue", &pb.ShowTextRequest{
		Topic:  "interfaces-queue",
		Filter: "ge-0/0/0",
	})
	if !ok {
		t.Fatal("ShowTextForms(interfaces-queue, ge-0/0/0) returned ok=false")
	}
	wantQueue := []string{"show interfaces queue ge-0/0/0", "show interfaces queue"}
	if !slices.Equal(qForms, wantQueue) {
		t.Errorf("ShowTextForms(interfaces-queue, ge-0/0/0) = %q, want %q", qForms, wantQueue)
	}

	// ShowTextForms for cos-classifier / cos-rewrite-rule with name/type
	// keyword children must derive forms solely from CanonicalForms and must
	// NOT inject the bare optional-dynamic parent charge.
	for _, tc := range []struct {
		charge string
		topic  string
		want   []string
		forbid string
	}{
		{
			charge: "show class-of-service classifier",
			topic:  "cos-classifier:name=my-cls",
			want:   []string{"show class-of-service classifier name my-cls", "show class-of-service classifier name"},
			forbid: "show class-of-service classifier",
		},
		{
			charge: "show class-of-service classifier",
			topic:  "cos-classifier:type=dscp",
			want:   []string{"show class-of-service classifier type dscp"},
			forbid: "show class-of-service classifier",
		},
		{
			charge: "show class-of-service rewrite-rule",
			topic:  "cos-rewrite-rule:name=my-rw",
			want:   []string{"show class-of-service rewrite-rule name my-rw", "show class-of-service rewrite-rule name"},
			forbid: "show class-of-service rewrite-rule",
		},
		{
			charge: "show class-of-service rewrite-rule",
			topic:  "cos-rewrite-rule:type=dscp",
			want:   []string{"show class-of-service rewrite-rule type dscp"},
			forbid: "show class-of-service rewrite-rule",
		},
	} {
		got, ok := ShowTextForms(tc.charge, &pb.ShowTextRequest{Topic: tc.topic})
		if !ok {
			t.Fatalf("ShowTextForms(%q, %q) returned ok=false", tc.charge, tc.topic)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("ShowTextForms(%q, %q) = %q, want %q", tc.charge, tc.topic, got, tc.want)
		}
		if slices.Contains(got, tc.forbid) {
			t.Errorf("ShowTextForms(%q, %q) unexpectedly contains bare parent %q: %q", tc.charge, tc.topic, tc.forbid, got)
		}
	}
}

func TestForwardingShowTextFormsAndCanonicalize19579(t *testing.T) {
	for _, tc := range []struct {
		base  string
		topic string
		want  []string
	}{
		{
			base:  "show forwarding-groups",
			topic: "forwarding-groups:wan",
			want:  []string{"show forwarding-groups wan", "show forwarding-groups"},
		},
		{
			base:  "show forwarding-policy",
			topic: "forwarding-policy:lan-out",
			want:  []string{"show forwarding-policy lan-out", "show forwarding-policy"},
		},
	} {
		got, ok := ShowTextFormsFor(tc.base, tc.topic, "")
		if !ok {
			t.Fatalf("ShowTextFormsFor(%q, %q, \"\") returned ok=false", tc.base, tc.topic)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("ShowTextFormsFor(%q, %q, \"\") = %q, want %q", tc.base, tc.topic, got, tc.want)
		}
		gotReq, ok := ShowTextForms(tc.base, &pb.ShowTextRequest{Topic: tc.topic})
		if !ok || !slices.Equal(gotReq, tc.want) {
			t.Errorf("ShowTextForms(%q, %q) = (%q, %v), want (%q, true)", tc.base, tc.topic, gotReq, ok, tc.want)
		}
	}

	// Canonicalize must accept 0 or 1 selector token and reject 2+ trailing tokens.
	for _, okWords := range [][]string{
		{"show", "forwarding-groups"},
		{"show", "forwarding-groups", "wan"},
		{"show", "forwarding-policy"},
		{"show", "forwarding-policy", "lan-out"},
	} {
		if _, res := cmdtree.Canonicalize(cmdtree.OperationalTree, okWords); res != cmdtree.CanonicalOK {
			t.Errorf("Canonicalize(%q) = %v, want CanonicalOK", okWords, res)
		}
	}
	for _, badWords := range [][]string{
		{"show", "forwarding-groups", "wan", "extra"},
		{"show", "forwarding-policy", "lan-out", "extra"},
	} {
		if _, res := cmdtree.Canonicalize(cmdtree.OperationalTree, badWords); res == cmdtree.CanonicalOK {
			t.Errorf("Canonicalize(%q) = CanonicalOK, want rejection for 2+ trailing tokens", badWords)
		}
	}
}
