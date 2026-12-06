package config

import (
	"reflect"
	"testing"
)

// #19502: ResolveConsumedSetPathPrefixForAuthz must expand every uniquely
// resolvable schema keyword prefix while preserving any trailing ambiguous or
// unknown suffix verbatim, so *-configuration and `show configuration`
// completion gates never see raw leading abbreviations (e.g. `sec po`) when a
// later token is ambiguous.
func TestResolveConsumedSetPathPrefixForAuthz19502(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "empty",
			in:   nil,
			want: nil,
		},
		{
			name: "ambiguous-trailing-po-still-expands-sec",
			in:   []string{"sec", "po"},
			want: []string{"security", "po"},
		},
		{
			name: "ambiguous-po-with-extra-tail-still-expands-sec",
			in:   []string{"sec", "po", "extra"},
			want: []string{"security", "po", "extra"},
		},
		{
			name: "full-unique-policy-path",
			in:   []string{"sec", "polici", "from-zone", "trust", "to-zone", "untrust", "pol"},
			want: []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"},
		},
		{
			name: "unknown-trailing-token-preserves-expanded-head",
			in:   []string{"sec", "polici", "from-zone", "trust", "to-zone", "untrust", "zzpartial"},
			want: []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust", "zzpartial"},
		},
		{
			name: "edit-security-prepended-relative-polici",
			in:   []string{"security", "polici", "from-zone", "trust", "to-zone", "untrust"},
			want: []string{"security", "policies", "from-zone", "trust", "to-zone", "untrust"},
		},
		{
			name: "compound-key-ambiguous-family-subtoken",
			in:   []string{"int", "ge-0/0/0", "un", "0", "fam", "i"},
			want: []string{"interfaces", "ge-0/0/0", "unit", "0", "family", "i"},
		},
		{
			name: "unknown-root-token-stays-raw",
			in:   []string{"zzunknown", "foo"},
			want: []string{"zzunknown", "foo"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := append([]string(nil), tc.in...)
			got := ResolveConsumedSetPathPrefixForAuthz(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ResolveConsumedSetPathPrefixForAuthz(%q)\n  got  %q\n  want %q", tc.in, got, tc.want)
			}
			if !reflect.DeepEqual(tc.in, orig) {
				t.Errorf("ResolveConsumedSetPathPrefixForAuthz mutated input slice: got %q, orig %q", tc.in, orig)
			}
		})
	}
}
