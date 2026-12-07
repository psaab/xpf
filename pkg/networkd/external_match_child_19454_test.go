package networkd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExternalMatchSetMatchesChildByName19454(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"20-child-name.network":          "[Match]\nName=ge-0-0-1.999\n",
		"25-child-name-mac.network":      "[Match]\nName=ge-0-0-1.998\nMACAddress=52:54:00:19:45:30\n",
		"26-child-type-vlan.network":     "[Match]\nName=ge-0-0-1.997\nType=vlan\n",
		"27-child-type-ether.network":    "[Match]\nName=ge-0-0-1.996\nType=ether\n",
		"28-child-type-notvlan.network":  "[Match]\nName=ge-0-0-1.995\nType=!vlan\n",
		"29-child-driver-8021q.network":  "[Match]\nName=ge-0-0-1.994\nDriver=8021q\n",
		"29b-bare-type-vlan.network":     "[Match]\nType=vlan\n",
		"29c-bare-driver.network":        "[Match]\nDriver=8021q\n",
		"30-parent-mac-only.network":     "[Match]\nMACAddress=52:54:00:19:45:30\n",
		"35-broad-prefix.network":        "[Match]\nName=ge-0-0-2*\n",
		"40-child-glob-veto.network":     "[Match]\nName=ge-0-0-3.* !ge-0-0-3.100\n",
		"41-multi-pattern-list.network":  "[Match]\nName=ge-0-0-4 ge-0-0-4.999\n",
		"42-wildcard-vid.network":        "[Match]\nName=*.888\n",
		"43-negated-parent-only.network": "[Match]\nName=!ge-0-0-5\n",
		"44-star-neg-parent.network":     "[Match]\nName=* !ge-0-0-6\n",
		"45-prefix-neg-parent.network":   "[Match]\nName=ge-0-0-* !ge-0-0-7\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	set := FindExternallyManaged(dir)

	cases := []struct {
		name       string
		child      string
		parent     string
		mac        string
		wantResult bool
	}{
		{
			name:       "explicit_child_name_even_with_parent_mac_rule",
			child:      "ge-0-0-1.999",
			parent:     "ge-0-0-1",
			mac:        "52:54:00:19:45:30",
			wantResult: true,
		},
		{
			name:       "explicit_child_name_and_matching_mac",
			child:      "ge-0-0-1.998",
			parent:     "ge-0-0-1",
			mac:        "52:54:00:19:45:30",
			wantResult: true,
		},
		{
			name:       "explicit_child_name_and_wrong_mac",
			child:      "ge-0-0-1.998",
			parent:     "ge-0-0-1",
			mac:        "52:54:00:19:45:99",
			wantResult: false,
		},
		{
			name:       "explicit_child_name_with_type_vlan",
			child:      "ge-0-0-1.997",
			parent:     "ge-0-0-1",
			mac:        "52:54:00:19:45:30",
			wantResult: true,
		},
		{
			name:       "explicit_child_name_with_type_ether_rejected",
			child:      "ge-0-0-1.996",
			parent:     "ge-0-0-1",
			mac:        "52:54:00:19:45:30",
			wantResult: false,
		},
		{
			name:       "explicit_child_name_with_negated_type_vlan_rejected",
			child:      "ge-0-0-1.995",
			parent:     "ge-0-0-1",
			mac:        "52:54:00:19:45:30",
			wantResult: false,
		},
		{
			name:       "explicit_child_name_with_unknown_driver_conservatively_matches",
			child:      "ge-0-0-1.994",
			parent:     "ge-0-0-1",
			mac:        "52:54:00:19:45:30",
			wantResult: true,
		},
		{
			name:       "parent_mac_only_rule_does_not_shield_stale_child",
			child:      "ge-0-0-1.77",
			parent:     "ge-0-0-1",
			mac:        "52:54:00:19:45:30",
			wantResult: false,
		},
		{
			name:       "broad_rule_matching_parent_and_child_does_not_shield",
			child:      "ge-0-0-2.100",
			parent:     "ge-0-0-2",
			mac:        "52:54:00:19:45:40",
			wantResult: false,
		},
		{
			name:       "child_glob_matches_non_vetoed_child",
			child:      "ge-0-0-3.50",
			parent:     "ge-0-0-3",
			mac:        "52:54:00:19:45:50",
			wantResult: true,
		},
		{
			name:       "child_glob_honors_negated_child_veto",
			child:      "ge-0-0-3.100",
			parent:     "ge-0-0-3",
			mac:        "52:54:00:19:45:50",
			wantResult: false,
		},
		{
			name:       "multi_pattern_list_with_parent_and_child_matches_named_child",
			child:      "ge-0-0-4.999",
			parent:     "ge-0-0-4",
			mac:        "52:54:00:19:45:60",
			wantResult: true,
		},
		{
			name:       "multi_pattern_list_does_not_match_other_child",
			child:      "ge-0-0-4.77",
			parent:     "ge-0-0-4",
			mac:        "52:54:00:19:45:60",
			wantResult: false,
		},
		{
			name:       "wildcard_vid_matches_child_not_parent",
			child:      "ge-0-0-8.888",
			parent:     "ge-0-0-8",
			mac:        "52:54:00:19:45:70",
			wantResult: true,
		},
		{
			name:       "negated_parent_only_catchall_rejected",
			child:      "ge-0-0-5.100",
			parent:     "ge-0-0-5",
			mac:        "52:54:00:19:45:71",
			wantResult: false,
		},
		{
			name:       "star_with_negated_parent_catchall_rejected",
			child:      "ge-0-0-6.100",
			parent:     "ge-0-0-6",
			mac:        "52:54:00:19:45:72",
			wantResult: false,
		},
		{
			name:       "prefix_with_negated_parent_catchall_rejected",
			child:      "ge-0-0-7.100",
			parent:     "ge-0-0-7",
			mac:        "52:54:00:19:45:73",
			wantResult: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := set.MatchesChildByName(tc.child, tc.parent, tc.mac); got != tc.wantResult {
				t.Fatalf("MatchesChildByName(%q, %q, %q) = %t, want %t",
					tc.child, tc.parent, tc.mac, got, tc.wantResult)
			}
		})
	}

	// Verify Type= preserves existing Matches (strict: false) vs
	// MatchesForApply (conservative: true) semantics.
	typeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(typeDir, "20-typed.network"),
		[]byte("[Match]\nName=eth9\nType=ether\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	typedSet := FindExternallyManaged(typeDir)
	if typedSet.Matches("eth9", "") {
		t.Fatal("Matches must stay false when Type= is present (unknown link kind)")
	}
	if !typedSet.MatchesForApply("eth9", "") {
		t.Fatal("MatchesForApply must stay true when Name= matches beside Type=")
	}
}
