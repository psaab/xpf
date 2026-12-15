package cliterm

import "testing"

func TestPolicyQueryAndZoneFilterGrammar19923(t *testing.T) {
	// Valid full-command queries including keyword-valued zone names.
	for _, tc := range []struct {
		args       []string
		from, to   string
		view       string
		globalOnly bool
		filterText string
	}{
		{
			args:       []string{"from-zone", "trust", "to-zone", "untrust", "detail"},
			from:       "trust",
			to:         "untrust",
			view:       "detail",
			filterText: "from-zone trust to-zone untrust",
		},
		{
			args:       []string{"detail", "from-zone", "detail", "to-zone", "global"},
			from:       "detail",
			to:         "global",
			view:       "detail",
			filterText: "from-zone detail to-zone global",
		},
		{
			args:       []string{"hit-count", "hit-count", "from-zone", "trust"},
			from:       "trust",
			view:       "hit-count",
			filterText: "from-zone trust",
		},
		{
			args:       []string{"global"},
			globalOnly: true,
		},
	} {
		q, err := ParsePolicyShowQuery(tc.args)
		if err != nil {
			t.Fatalf("ParsePolicyShowQuery(%v) unexpected err: %v", tc.args, err)
		}
		if q.FromZone != tc.from || q.ToZone != tc.to || q.View != tc.view || q.GlobalOnly != tc.globalOnly || q.FilterText != tc.filterText {
			t.Fatalf("ParsePolicyShowQuery(%v) = %+v, want from=%q to=%q view=%q global=%v filter=%q",
				tc.args, q, tc.from, tc.to, tc.view, tc.globalOnly, tc.filterText)
		}
	}

	// Rejected full-command queries.
	for _, bad := range [][]string{
		{"from-zone"},
		{"to-zone"},
		{"from-zone", "to-zone"},
		{"to-zone", "from-zone"},
		{"from-zone", "trust", "to-zone"},
		{"brief", "detail"},
		{"detail", "global"},
		{"from-zonee", "trust"},
	} {
		if _, err := ParsePolicyShowQuery(bad); err == nil {
			t.Errorf("ParsePolicyShowQuery(%v) = nil, want error", bad)
		}
	}

	// Selectors-only filter entry point (direct ShowText RPC).
	from, to, err := ParsePolicyZoneFilter("from-zone detail to-zone untrust")
	if err != nil || from != "detail" || to != "untrust" {
		t.Fatalf("ParsePolicyZoneFilter valid keyword-valued name = (%q,%q,%v)", from, to, err)
	}
	for _, bad := range []string{
		"from-zone",
		"to-zone",
		"from-zone to-zone",
		"to-zone from-zone",
		"from-zone trust to-zone",
		"detail",
		"from-zonee trust",
	} {
		if f, tz, err := ParsePolicyZoneFilter(bad); err == nil {
			t.Errorf("ParsePolicyZoneFilter(%q) = (%q,%q,nil), want error", bad, f, tz)
		}
	}
}
