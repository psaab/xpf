package config

import (
	"regexp"
	"strings"
	"testing"
)

// #19332: Junos standard BGP community wildcards (65000:*, *:100, *:*)
// must be translated to whole-token POSIX EREs over FRR's space-joined
// community_str(), not compiled verbatim as POSIX ERE repetition where
// `65000:*` matches "65000" followed by zero or more colons (over-matching
// "174:65000" / "165000:100") and `*:100` / `*:*` fail regcomp on leading `*`.

func TestTranslateCommunityWildcard19332Table(t *testing.T) {
	cases := []struct {
		junos    string
		wantCore string
		wantRE   string
	}{
		{"65000:*", "65000:[0-9]+", "(^|[ ])65000:[0-9]+([ ]|$)"},
		{"0:*", "0:[0-9]+", "(^|[ ])0:[0-9]+([ ]|$)"},
		{"65535:*", "65535:[0-9]+", "(^|[ ])65535:[0-9]+([ ]|$)"},
		{"0065000:*", "65000:[0-9]+", "(^|[ ])65000:[0-9]+([ ]|$)"},
		{"*:100", "[0-9]+:100", "(^|[ ])[0-9]+:100([ ]|$)"},
		{"*:0", "[0-9]+:0", "(^|[ ])[0-9]+:0([ ]|$)"},
		{"*:65535", "[0-9]+:65535", "(^|[ ])[0-9]+:65535([ ]|$)"},
		{"*:00100", "[0-9]+:100", "(^|[ ])[0-9]+:100([ ]|$)"},
		{"*:*", "[0-9]+:[0-9]+", "(^|[ ])[0-9]+:[0-9]+([ ]|$)"},
	}
	for _, tc := range cases {
		gotCore, start, end, err := TranslateCommunityMemberCore(tc.junos)
		if err != nil {
			t.Errorf("TranslateCommunityMemberCore(%q): %v", tc.junos, err)
			continue
		}
		if gotCore != tc.wantCore || !start || !end {
			t.Errorf("TranslateCommunityMemberCore(%q) = (%q, %v, %v), want (%q, true, true)",
				tc.junos, gotCore, start, end, tc.wantCore)
		}
		gotRE, err := TranslateCommunityMemberRegex(tc.junos)
		if err != nil {
			t.Errorf("TranslateCommunityMemberRegex(%q): %v", tc.junos, err)
			continue
		}
		if gotRE != tc.wantRE {
			t.Errorf("TranslateCommunityMemberRegex(%q) = %q, want %q", tc.junos, gotRE, tc.wantRE)
		}
		if strings.Contains(gotRE, "| ") {
			t.Errorf("translation %q of %q carries \"| \" (vty pipe hook)", gotRE, tc.junos)
		}
		if _, err := regexp.CompilePOSIX(gotRE); err != nil {
			t.Errorf("translation %q of %q fails POSIX compile: %v", gotRE, tc.junos, err)
		}
	}
}

func TestTranslateCommunityWildcard19332MatchSemantics(t *testing.T) {
	type matchCase struct {
		joined string
		want   bool
	}
	suites := []struct {
		member string
		cases  []matchCase
	}{
		{
			member: "65000:*",
			cases: []matchCase{
				{"65000:7", true},
				{"65000:0", true},
				{"65000:100", true},
				{"65000:65535", true},
				{"100:1 65000:100", true},
				{"65000:100 65001:200", true},
				{"100:1 65000:100 65001:200", true},
				// Fail-on-revert: unanchored POSIX `65000:*` matched all of these.
				{"174:65000", false},
				{"666:65000", false},
				{"100:1 174:65000", false},
				{"165000:100", false},
				{"650001:1", false},
				{"650000:1", false},
				{"65000:", false},
				{"65000", false},
				{"65000:100:200", false},
				{"no-export", false},
				{"", false},
			},
		},
		{
			member: "*:100",
			cases: []matchCase{
				{"65000:100", true},
				{"0:100", true},
				{"65535:100", true},
				{"100:1 65000:100", true},
				{"65000:100 65001:200", true},
				{"100:65000", false},
				{"65000:1000", false},
				{"65000:2100", false},
				{":100", false},
				{"100", false},
				{"target:65000:100", false},
				{"no-export", false},
				{"", false},
			},
		},
		{
			member: "*:*",
			cases: []matchCase{
				{"65000:100", true},
				{"0:0", true},
				{"65535:65535", true},
				{"100:1 65000:200", true},
				{"", false},
				{"65000:", false},
				{":100", false},
				{"65000", false},
				{"65000:1:2", false},
				{"target:65000:1", false},
			},
		},
	}

	for _, suite := range suites {
		t.Run(suite.member, func(t *testing.T) {
			pattern, err := TranslateCommunityMemberRegex(suite.member)
			if err != nil {
				t.Fatalf("TranslateCommunityMemberRegex(%q): %v", suite.member, err)
			}
			re, err := regexp.CompilePOSIX(pattern)
			if err != nil {
				t.Fatalf("CompilePOSIX(%q): %v", pattern, err)
			}
			for _, tc := range suite.cases {
				if got := re.MatchString(tc.joined); got != tc.want {
					t.Errorf("member %q (pattern %q) vs %q = %v, want %v",
						suite.member, pattern, tc.joined, got, tc.want)
				}
			}
		})
	}
}

func TestValidCommunityWildcard19332Gate(t *testing.T) {
	valid := []string{
		"65000:*", "*:100", "*:*",
		"0:*", "*:0", "65535:*", "*:65535",
		"0065000:*", "*:00100",
	}
	for _, m := range valid {
		if !CommunityMemberIsRegex(m) {
			t.Errorf("CommunityMemberIsRegex(%q) = false, want true (must render expanded)", m)
		}
		if err := ValidCommunityMember(m); err != nil {
			t.Errorf("ValidCommunityMember(%q) = %v, want nil", m, err)
		}
		if err := ValidCommunityMemberRegex(m); err != nil {
			t.Errorf("ValidCommunityMemberRegex(%q) = %v, want nil", m, err)
		}
		if err := ValidCommunityMemberPipe16776(m); err != nil {
			t.Errorf("ValidCommunityMemberPipe16776(%q) = %v, want nil", m, err)
		}
		// Wildcards are NOT standard literals for `then community add/set`.
		if _, ok := ResolveCommunityValue(&PolicyOptionsConfig{
			Communities: map[string]*CommunityDef{"W": {Name: "W", Members: []string{m}}},
		}, "W"); ok {
			t.Errorf("ResolveCommunityValue accepted wildcard community %q as a set/add literal", m)
		}
	}

	invalid := []string{
		"65536:*",
		"*:65536",
		"999999999999999999999:*",
		"*:999999999999999999999",
		"*65000",
		"*",
		"*:",
		":*",
		"**:",
		":**",
		"65000:**",
		"**:100",
		"**:**",
		"*:**",
		"65000:*:100",
		"65000:*:*",
		"target:65000:*",
		"origin:*:100",
		"large:65000:*:100",
		"-1:*",
		"^65000:*$",
		"(65000|65001):*",
		"65000:* ",
		" *:100",
		"* :100",
	}
	for _, m := range invalid {
		if err := ValidCommunityMember(m); err == nil {
			t.Errorf("ValidCommunityMember(%q) = nil, want rejection", m)
		}
		if err := ValidCommunityMemberRegex(m); err == nil {
			t.Errorf("ValidCommunityMemberRegex(%q) = nil, want rejection", m)
		}
		if got, err := TranslateCommunityMemberRegex(m); err == nil {
			t.Errorf("TranslateCommunityMemberRegex(%q) = %q, want rejection", m, got)
		}
		if got, err := RenderableCommunityMember(m); err == nil {
			t.Errorf("RenderableCommunityMember(%q) = %q, want rejection", m, got)
		}
		if err := ValidCommunityMemberPipe16776(m); err == nil {
			t.Errorf("ValidCommunityMemberPipe16776(%q) = nil, want rejection", m)
		}
	}
}

func TestCommunityWildcard19332PreservesGenuineStarRegexes(t *testing.T) {
	cases := []struct {
		junos string
		want  string
	}{
		{"^65000:.*$", "(^|[ ])65000:[^ ]*([ ]|$)"},
		{"^65000:[0-9]*$", "(^|[ ])65000:[0-9]*([ ]|$)"},
		{"65000:[1-9][0-9]*", "65000:[1-9][0-9]*"},
		{"65000:.*", "65000:[^ ]*"},
		{".*:100", "[^ ]*:100"},
		{"65000:[:*]", "65000:[:*]"},
	}
	for _, tc := range cases {
		if err := ValidCommunityMember(tc.junos); err != nil {
			t.Errorf("ValidCommunityMember(%q) = %v, want nil (genuine POSIX regex)", tc.junos, err)
		}
		got, err := TranslateCommunityMemberRegex(tc.junos)
		if err != nil {
			t.Errorf("TranslateCommunityMemberRegex(%q) = %v, want %q", tc.junos, err, tc.want)
			continue
		}
		if got != tc.want {
			t.Errorf("TranslateCommunityMemberRegex(%q) = %q, want %q", tc.junos, got, tc.want)
		}
		if _, err := regexp.CompilePOSIX(got); err != nil {
			t.Errorf("CompilePOSIX(%q) for %q: %v", got, tc.junos, err)
		}
	}
}

func TestCompileConfigCommunityWildcard19332(t *testing.T) {
	t.Run("strict accepts standard Junos wildcards", func(t *testing.T) {
		cmds := []string{
			"set policy-options community WILD-ASN members 65000:*",
			"set policy-options community WILD-VAL members *:100",
			"set policy-options community WILD-ANY members *:*",
			`set policy-options community WILD-QUOTED members "*:200"`,
			"set policy-options community WILD-BOTH members [ 65000:* *:100 ]",
			"set policy-options policy-statement P term t1 from community WILD-ASN",
			"set policy-options policy-statement P term t1 then community delete WILD-VAL",
			"set policy-options policy-statement P term t1 then accept",
			"set policy-options policy-statement P term t2 from community WILD-ANY",
			"set policy-options policy-statement P term t2 then reject",
		}
		cfg, err := CompileConfig(parseSetCommands(t, cmds...))
		if err != nil {
			t.Fatalf("CompileConfig rejected valid Junos community wildcards: %v", err)
		}
		if got := cfg.PolicyOptions.Communities["WILD-VAL"].Members; len(got) != 1 || got[0] != "*:100" {
			t.Errorf("WILD-VAL members = %q, want [*:100]", got)
		}
		if got := cfg.PolicyOptions.Communities["WILD-ANY"].Members; len(got) != 1 || got[0] != "*:*" {
			t.Errorf("WILD-ANY members = %q, want [*:*]", got)
		}
	})

	t.Run("hierarchical syntax accepts wildcards", func(t *testing.T) {
		tree, errs := NewParser(`policy-options {
			community WILD-ASN { members 65000:*; }
			community WILD-VAL { members *:100; }
			community WILD-ANY { members *:*; }
		}`).Parse()
		if len(errs) > 0 {
			t.Fatalf("Parse: %v", errs)
		}
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("CompileConfig(hierarchical): %v", err)
		}
	})

	t.Run("out-of-range wildcard rejected strict and warned lenient", func(t *testing.T) {
		for _, bad := range []string{"65536:*", "*:65536"} {
			cmds := []string{"set policy-options community BAD members " + bad}
			if _, err := CompileConfig(parseSetCommands(t, cmds...)); err == nil {
				t.Errorf("CompileConfig accepted out-of-range wildcard %q", bad)
			}
			cfg, err := CompileConfigLenient(parseSetCommands(t, cmds...))
			if err != nil {
				t.Fatalf("CompileConfigLenient(%q): %v", bad, err)
			}
			if len(cfg.Warnings) == 0 {
				t.Errorf("CompileConfigLenient(%q) emitted no warning", bad)
			}
		}
	})
}
