package cmdtree

import (
	"reflect"
	"testing"
)

func TestZeroizeAbandonPublishedRecordsTreeAndCompletion_19369(t *testing.T) {
	cases := []struct {
		name   string
		tokens []string
		want   CanonicalizeResult
		canon  []string
	}{
		{
			name:   "bare zeroize remains valid",
			tokens: []string{"request", "system", "zeroize"},
			want:   CanonicalOK,
			canon:  []string{"request", "system", "zeroize"},
		},
		{
			name:   "full abandon-published-records",
			tokens: []string{"request", "system", "zeroize", "abandon-published-records"},
			want:   CanonicalOK,
			canon:  []string{"request", "system", "zeroize", "abandon-published-records"},
		},
		{
			name:   "abbreviated abandon-published-records",
			tokens: []string{"request", "sys", "zeroize", "ab"},
			want:   CanonicalOK,
			canon:  []string{"request", "system", "zeroize", "abandon-published-records"},
		},
		{
			name:   "unknown trailing arg rejected",
			tokens: []string{"request", "system", "zeroize", "media"},
			want:   CanonicalUnknown,
		},
		{
			name:   "extra token after abandon-published-records rejected",
			tokens: []string{"request", "system", "zeroize", "abandon-published-records", "extra"},
			want:   CanonicalUnknown,
		},
		{
			name:   "duplicate abandon-published-records rejected",
			tokens: []string{"request", "system", "zeroize", "abandon-published-records", "abandon-published-records"},
			want:   CanonicalUnknown,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, res := Canonicalize(OperationalTree, tc.tokens)
			if res != tc.want {
				t.Fatalf("Canonicalize(%v) = (%v, %v), want %v", tc.tokens, got, res, tc.want)
			}
			if tc.want == CanonicalOK && !reflect.DeepEqual(got, tc.canon) {
				t.Fatalf("Canonicalize(%v) = %v, want %v", tc.tokens, got, tc.canon)
			}
		})
	}

	// #19369: zeroize carries Options:true so CanonicalForms yields the base
	// "request system zeroize" form alongside the full command; an anchored
	// deny-commands "^request system zeroize$" therefore still blocks the
	// abandon-published-records option.
	baseForm, fullForm, _, _ := CanonicalForms([]string{"request", "system", "zeroize", "abandon-published-records"})
	if baseForm != "request system zeroize" || fullForm != "request system zeroize" {
		t.Fatalf("CanonicalForms(request system zeroize abandon-published-records) = (base=%q, full=%q), want base=full=%q",
			baseForm, fullForm, "request system zeroize")
	}

	cands := CompleteFromTreeWithDesc(OperationalTree, []string{"request", "system", "zeroize"}, "", nil)
	found := false
	for _, c := range cands {
		if c.Name == "abandon-published-records" && c.Desc != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("completion after 'request system zeroize' missing abandon-published-records: %+v", cands)
	}
}
