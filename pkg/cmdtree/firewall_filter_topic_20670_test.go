package cmdtree

import "testing"

func TestFirewallFilterTopicRoundTripAndLegacy20670(t *testing.T) {
	prefixes := []string{"firewall-filter:", "firewall-effective-filter:"}
	cases := []struct {
		name      string
		filter    string
		family    string
		wantTopic string // suffix after prefix
	}{
		{"ordinary_no_family", "f1", "", "f1"},
		{"ordinary_inet", "f1", "inet", "f1:inet"},
		{"ordinary_inet6", "f1", "inet6", "f1:inet6"},
		{"ordinary_bridge", "l2-edge", "bridge", "l2-edge:bridge"},
		{"colon_east_no_family", "branch:east", "", "branch%3Aeast"},
		{"colon_east_inet", "branch:east", "inet", "branch%3Aeast:inet"},
		{"colon_east_inet6", "branch:east", "inet6", "branch%3Aeast:inet6"},
		{"colon_inet_no_family", "branch:inet", "", "branch%3Ainet"},
		{"colon_inet_with_inet", "branch:inet", "inet", "branch%3Ainet:inet"},
		{"colon_inet_with_inet6", "branch:inet", "inet6", "branch%3Ainet:inet6"},
		{"colon_bridge_with_bridge", "l2:bridge", "bridge", "l2%3Abridge:bridge"},
		{"shorter_branch_inet", "branch", "inet", "branch:inet"},
		{"multi_colon", "a:b:c", "inet", "a%3Ab%3Ac:inet"},
		{"leading_colon", ":lead", "", "%3Alead"},
		{"leading_colon_family", ":lead", "inet", "%3Alead:inet"},
		{"percent_literal", "f%3A1", "", "f%253A1"},
		{"percent_and_colon", "f%25:east", "inet6", "f%2525%3Aeast:inet6"},
	}

	for _, prefix := range prefixes {
		for _, tc := range cases {
			t.Run(prefix+tc.name, func(t *testing.T) {
				topic := FirewallFilterTopic(prefix, tc.filter, tc.family)
				if want := prefix + tc.wantTopic; topic != want {
					t.Fatalf("FirewallFilterTopic(%q, %q, %q) = %q, want %q", prefix, tc.filter, tc.family, topic, want)
				}
				gotName, gotFamily, ok := ParseFirewallFilterTopic(topic, prefix)
				if !ok || gotName != tc.filter || gotFamily != tc.family {
					t.Fatalf("ParseFirewallFilterTopic(%q, %q) = (%q, %q, %v), want (%q, %q, true)",
						topic, prefix, gotName, gotFamily, ok, tc.filter, tc.family)
				}
			})
		}
	}

	// Verify collision-freedom: ("branch:inet", "") and ("branch", "inet") must
	// produce distinct wire topics and decode back to distinct tuples.
	t1 := FirewallFilterTopic("firewall-filter:", "branch:inet", "")
	t2 := FirewallFilterTopic("firewall-filter:", "branch", "inet")
	if t1 == t2 {
		t.Fatalf("wire topic collision between branch:inet and (branch, inet): %q", t1)
	}

	// Unambiguous legacy topics without escaping still decode cleanly.
	for _, legacy := range []struct {
		topic      string
		prefix     string
		wantName   string
		wantFamily string
	}{
		{"firewall-filter:edge", "firewall-filter:", "edge", ""},
		{"firewall-filter:edge:inet", "firewall-filter:", "edge", "inet"},
		{"firewall-filter:l2-edge:bridge", "firewall-filter:", "l2-edge", "bridge"},
		{"firewall-effective-filter:edge:inet6", "firewall-effective-filter:", "edge", "inet6"},
	} {
		n, f, ok := ParseFirewallFilterTopic(legacy.topic, legacy.prefix)
		if !ok || n != legacy.wantName || f != legacy.wantFamily {
			t.Errorf("ParseFirewallFilterTopic(%q) = (%q, %q, %v), want (%q, %q, true)",
				legacy.topic, n, f, ok, legacy.wantName, legacy.wantFamily)
		}
	}

	// Malformed, non-canonical, and whitespace-smuggling topics MUST fail closed.
	malformed := []struct {
		name   string
		prefix string
		topic  string
	}{
		{"prefix_mismatch", "firewall-filter:", "firewall-effective-filter:f1"},
		{"empty_rest", "firewall-filter:", "firewall-filter:"},
		{"leading_colon_empty_name", "firewall-filter:", "firewall-filter::inet"},
		{"trailing_colon_empty_family", "firewall-filter:", "firewall-filter:f1:"},
		{"extra_unescaped_colon", "firewall-filter:", "firewall-filter:a:b:inet"},
		{"invalid_hex_escape", "firewall-filter:", "firewall-filter:raw%zz"},
		{"truncated_percent", "firewall-filter:", "firewall-filter:raw%"},
		{"truncated_percent_one_digit", "firewall-filter:", "firewall-filter:raw%3"},
		{"whitespace_smuggle_percent20", "firewall-filter:", "firewall-filter:pub%20family%20inet"},
		{"non_canonical_hex_letter", "firewall-filter:", "firewall-filter:f%41"},
		{"non_canonical_lowercase_3a", "firewall-filter:", "firewall-filter:branch%3aeast"},
		{"control_byte_percent00", "firewall-filter:", "firewall-filter:f%00x"},
		{"literal_space", "firewall-filter:", "firewall-filter:pub family inet"},
		{"literal_tab", "firewall-filter:", "firewall-filter:pub\tinet"},
		{"literal_del", "firewall-filter:", "firewall-filter:pub\x7fx"},
		{"bad_family_escape", "firewall-filter:", "firewall-filter:f1:in%20et"},
		{"effective_extra_colon", "firewall-effective-filter:", "firewall-effective-filter:a:b:inet"},
	}
	for _, tc := range malformed {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			n, f, ok := ParseFirewallFilterTopic(tc.topic, tc.prefix)
			if ok {
				t.Fatalf("ParseFirewallFilterTopic(%q, %q) unexpectedly succeeded: (%q, %q)", tc.topic, tc.prefix, n, f)
			}
		})
	}
}
