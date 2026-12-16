package api

import "testing"

// TestForwardingStateChargesBothGroupsAndPolicy_20428 verifies that
// GET /api/v1/state/forwarding enforces command regexes against both
// `show forwarding-groups` and `show forwarding-policy`, since the composite
// response returns StateSnapshot.Policies alongside Groups (#20428).
func TestForwardingStateChargesBothGroupsAndPolicy_20428(t *testing.T) {
	// Denying show forwarding-policy must refuse GET /api/v1/state/forwarding.
	denyPolicy := cfg14146(t, "^show forwarding-policy$", "")
	if err := call9952(t, denyPolicy, "limited", "GET", "/api/v1/state/forwarding", ""); err == nil {
		t.Fatal("GET /api/v1/state/forwarding ALLOWED under deny-commands ^show forwarding-policy$ (#20428)")
	}

	// Denying show forwarding-groups must also refuse GET /api/v1/state/forwarding.
	denyGroups := cfg14146(t, "^show forwarding-groups$", "")
	if err := call9952(t, denyGroups, "limited", "GET", "/api/v1/state/forwarding", ""); err == nil {
		t.Fatal("GET /api/v1/state/forwarding ALLOWED under deny-commands ^show forwarding-groups$ (#20428)")
	}

	// Allowing only groups (not policy) or only policy (not groups) must refuse.
	allowGroupsOnly := cfg14146(t, "", "^show forwarding-groups$")
	if err := call9952(t, allowGroupsOnly, "limited", "GET", "/api/v1/state/forwarding", ""); err == nil {
		t.Fatal("GET /api/v1/state/forwarding ALLOWED under groups-only allowlist (#20428)")
	}
	allowPolicyOnly := cfg14146(t, "", "^show forwarding-policy$")
	if err := call9952(t, allowPolicyOnly, "limited", "GET", "/api/v1/state/forwarding", ""); err == nil {
		t.Fatal("GET /api/v1/state/forwarding ALLOWED under policy-only allowlist (#20428)")
	}

	// Allowing both succeeds, as does an unrestricted class.
	allowBoth := cfg14146(t, "", "^show forwarding-(groups|policy)$")
	if err := call9952(t, allowBoth, "limited", "GET", "/api/v1/state/forwarding", ""); err != nil {
		t.Fatalf("GET /api/v1/state/forwarding refused when both commands allowed: %v", err)
	}
	if err := call9952(t, cmdCfg9952(t), "wideopen", "GET", "/api/v1/state/forwarding", ""); err != nil {
		t.Fatalf("GET /api/v1/state/forwarding refused for unrestricted class: %v", err)
	}
}
