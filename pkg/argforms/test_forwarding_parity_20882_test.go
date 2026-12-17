package argforms

import (
	"testing"

	"github.com/psaab/xpf/pkg/cmdtree"
)

// TestTestForwardingTopicAndFormsGrammarParity20882 verifies #20882:
// execution topic parsing (cmdtree.ParseTestForwardingTopic) and authorization
// form reconstruction (argforms.TestForwardingForms) must share one selector
// decoder and agree on structural validity for full tuples, trailing commas,
// internal empty components, duplicates, and reserved characters, preserving
// original value spellings and order on success.
func TestTestForwardingTopicAndFormsGrammarParity20882(t *testing.T) {
	cases := []struct {
		name      string
		rest      string
		wantValid bool
		wantForm  string
	}{
		{
			name:      "full_valid_tuple_preserves_spelling_and_order",
			rest:      "interface=ge-0/0/0.0,source-ip=10.0.0.1,destination-ip=203.0.113.5,protocol=TCP,destination-port=443",
			wantValid: true,
			wantForm:  "test forwarding interface ge-0/0/0.0 source-ip 10.0.0.1 destination-ip 203.0.113.5 protocol TCP destination-port 443",
		},
		{
			name:      "trailing_comma_rejected_uniformly",
			rest:      "interface=ge-0/0/0.0,source-ip=10.0.0.1,destination-ip=203.0.113.5,",
			wantValid: false,
		},
		{
			name:      "leading_comma_rejected_uniformly",
			rest:      ",interface=ge-0/0/0.0,source-ip=10.0.0.1,destination-ip=203.0.113.5",
			wantValid: false,
		},
		{
			name:      "internal_empty_component_rejected_uniformly",
			rest:      "interface=ge-0/0/0.0,,source-ip=10.0.0.1,destination-ip=203.0.113.5",
			wantValid: false,
		},
		{
			name:      "duplicate_key_rejected_uniformly",
			rest:      "interface=ge-0/0/0.0,source-ip=10.0.0.1,source-ip=10.0.0.2,destination-ip=203.0.113.5",
			wantValid: false,
		},
		{
			name:      "reserved_equals_in_value_rejected_uniformly",
			rest:      "interface=ge-0/0/0.0=bad,source-ip=10.0.0.1,destination-ip=203.0.113.5",
			wantValid: false,
		},
		{
			name:      "reserved_space_in_value_rejected_uniformly",
			rest:      "interface=ge-0/0/0.0 bad,source-ip=10.0.0.1,destination-ip=203.0.113.5",
			wantValid: false,
		},
		{
			name:      "missing_required_selector_rejected_uniformly",
			rest:      "interface=ge-0/0/0.0,source-ip=10.0.0.1",
			wantValid: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, topicErr := cmdtree.ParseTestForwardingTopic(tc.rest)
			forms, formsOK := TestForwardingForms("test-forwarding:"+tc.rest, "test forwarding")

			topicOK := topicErr == nil
			if topicOK != tc.wantValid {
				t.Errorf("ParseTestForwardingTopic(%q) ok=%v (err=%v), want %v", tc.rest, topicOK, topicErr, tc.wantValid)
			}
			if formsOK != tc.wantValid {
				t.Errorf("TestForwardingForms(%q) ok=%v (forms=%v), want %v", tc.rest, formsOK, forms, tc.wantValid)
			}
			if topicOK != formsOK {
				t.Errorf("structural validity diverged for %q: topicOK=%v formsOK=%v (#20882)", tc.rest, topicOK, formsOK)
			}
			if tc.wantForm != "" {
				found := false
				for _, f := range forms {
					if f == tc.wantForm {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("forms %v missing expected spelling %q", forms, tc.wantForm)
				}
			}
		})
	}
}
