package argforms

import (
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19638: MatchForms and TestPolicyForms must carry dynamic-application and
// application-category into canonical RBAC command forms and reject alias
// duplicates cleanly.
func TestMatchAndTestPolicyFormsDynamicApp19638(t *testing.T) {
	forms, ok := MatchForms(&pb.MatchPoliciesRequest{
		FromZone:            "trust",
		ToZone:              "untrust",
		DynamicApplication:  "junos:TLS",
		ApplicationCategory: "web",
	}, "show security match-policies")
	if !ok || len(forms) == 0 {
		t.Fatalf("MatchForms failed: ok=%v forms=%v", ok, forms)
	}
	joined := strings.Join(forms, "\n")
	if !strings.Contains(joined, "dynamic-application junos:TLS") || !strings.Contains(joined, "application-category web") {
		t.Fatalf("MatchForms omitted L7 selectors:\n%s", joined)
	}

	// Single short or long aliases in test-policy: topic must succeed.
	for _, topic := range []string{
		"test-policy:from=trust,to=untrust,dynapp=junos:TLS,appcat=web",
		"test-policy:from=trust,to=untrust,dynamic-application=junos:TLS,application-category=web",
	} {
		tforms, tok := TestPolicyForms(topic, "test policy")
		if !tok {
			t.Fatalf("TestPolicyForms(%q) failed", topic)
		}
		tj := strings.Join(tforms, "\n")
		if !strings.Contains(tj, "dynamic-application junos:TLS") || !strings.Contains(tj, "application-category web") {
			t.Fatalf("TestPolicyForms(%q) omitted L7 selectors:\n%s", topic, tj)
		}
	}

	// Alias duplicates MUST be rejected fail-closed.
	for _, dup := range []string{
		"test-policy:from=trust,to=untrust,dynapp=junos:TLS,dynamic-application=junos:QUIC",
		"test-policy:from=trust,to=untrust,appcat=web,application-category=mail",
	} {
		if _, ok := TestPolicyForms(dup, "test policy"); ok {
			t.Fatalf("TestPolicyForms(%q) must reject alias duplicate", dup)
		}
	}
}
