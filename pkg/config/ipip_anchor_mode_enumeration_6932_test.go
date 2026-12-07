package config

import (
	"sort"
	"strings"
	"testing"
)

// #6932: `ipipAnchorOnlyText`'s unit branch names `tunnel mode wireguard` as the
// specific cause. That is correct today, but until now nothing MECHANICAL held
// it: the only guard was a comment saying the wording needs revisiting if
// another mode gains a short-circuit.
//
// WHAT THE RISK ACTUALLY IS, measured rather than restated. The issue frames it
// as a future mode producing the WireGuard WORDING. That cannot happen: the call
// site passes `iface.Tunnel != nil && iface.Tunnel.Mode == "wireguard"`, a
// literal comparison, so any other short-circuiting mode yields false and takes
// the `case isUnit:` arm — which says the cause "is not one this check
// recognises". The failure mode is therefore an HONEST-BUT-USELESS advisory, not
// a confidently wrong one.
//
// That is still worth guarding, and these two tests split the property:
// this one pins WHICH modes suppress, and the one below pins what the
// unrecognised-cause arm actually renders.
//
// NOTE on the mode space: #6932 reasoned over "exactly three values — gre, ipip,
// wireguard". #6924 has since declared the set as TunnelModeNames =
// {gre, ip6gre, wireguard} — ipip is deliberately NOT in it, and ip6gre is. This
// enumeration is keyed on suppression behaviour rather than on that list, so it
// does not need updating when the list changes; but do not read the rows below
// as a copy of the declared set.

// unitIpipSuppressedUnder reports whether an interface-level stanza in the named
// mode suppresses a COMPLETE unit-level `ipip` endpoint.
//
// The discriminator is compile success, and it is exact rather than incidental.
// A unit `ipip` endpoint that IS emitted reaches the #4785 rejection ("IPIP
// (ip-in-ip) is NOT implemented"), so the compile fails. One that is SUPPRESSED
// never reaches it, so the compile succeeds and the anchor advisory fires
// instead. So "compiled" and "suppressed" are the same fact here.
func unitIpipSuppressedUnder(t *testing.T, ifaceStanza []string, ifName string) bool {
	t.Helper()
	lines := append(append([]string{}, ifaceStanza...),
		// unit 1 carries NO tunnel stanza, so it is the LOWEST unit and resolves
		// to the interface's shared device. Without it the interface-level
		// endpoint keys to unit 3 and resolves to unit 3's OWN device, so unit 3
		// is not orphaned and nothing is suppressed — the shape #6861 F1b proved
		// is not dead. Present in every row so the rows differ only in mode.
		"set interfaces "+ifName+" unit 1 family inet address 10.9.9.1/30",
		"set interfaces "+ifName+" unit 3 tunnel mode ipip",
		"set interfaces "+ifName+" unit 3 tunnel source 10.0.0.5",
		"set interfaces "+ifName+" unit 3 tunnel destination 10.0.0.6",
	)
	cfg, err := CompileConfig(parseSetCommands(t, lines...))
	if err != nil {
		// Emitted, and rejected by #4785. Assert that is WHY, so a compile
		// failing for an unrelated reason cannot masquerade as "not suppressed".
		if !strings.Contains(err.Error(), "is NOT implemented in the userspace dataplane") {
			t.Fatalf("%s: compile failed for a reason unrelated to ipip emission, so this "+
				"row measures nothing: %v", ifName, err)
		}
		return false
	}
	for _, w := range ipipAnchorOnlyWarnings(cfg) {
		if strings.Contains(w, "unit 3") {
			return true
		}
	}
	t.Fatalf("%s: compiled without emitting the unit ipip endpoint AND without an anchor "+
		"advisory naming it — the endpoint vanished with no diagnosis at all", ifName)
	return false
}

// TestNoModeSuppressesACompleteUnitIpip_6932 is the mechanical guard for the
// unit-level suppression invariant (#6932, updated by #19424).
//
// Since #19424, interface-level WireGuard no longer suppresses mode-overriding
// units — every mode-overriding unit emits its own endpoint on its own uN
// device, so NO interface-level mode suppresses a complete unit-level `ipip`
// endpoint. If any mode ever gains a short-circuit that suppresses complete
// unit endpoints, this test fails NAMING that mode so the advisory wording is
// revisited alongside it.
func TestNoModeSuppressesACompleteUnitIpip_6932(t *testing.T) {
	modes := map[string][]string{
		"wireguard": ipipWgIfaceStanza(),
		"gre": {
			"set interfaces gr-0/0/0 tunnel mode gre",
			"set interfaces gr-0/0/0 tunnel source 10.0.0.1",
			"set interfaces gr-0/0/0 tunnel destination 10.0.0.2",
		},
		"ip6gre": {
			"set interfaces gr-0/0/2 tunnel mode ip6gre",
			"set interfaces gr-0/0/2 tunnel source 2001:db8::1",
			"set interfaces gr-0/0/2 tunnel destination 2001:db8::2",
		},
		// A mode outside the declared set (reachable on lenient/programmatic paths).
		"unvalidated": {
			"set interfaces gr-0/0/1 tunnel mode banana",
			"set interfaces gr-0/0/1 tunnel source 10.0.0.1",
			"set interfaces gr-0/0/1 tunnel destination 10.0.0.2",
		},
	}
	ifNames := map[string]string{
		"wireguard":   "wg0",
		"gre":         "gr-0/0/0",
		"ip6gre":      "gr-0/0/2",
		"unvalidated": "gr-0/0/1",
	}

	var suppressing []string
	for mode, stanza := range modes {
		if unitIpipSuppressedUnder(t, stanza, ifNames[mode]) {
			suppressing = append(suppressing, mode)
		}
	}
	sort.Strings(suppressing)

	if len(suppressing) != 0 {
		t.Fatalf("the set of interface-level modes that suppress a complete unit-level "+
			"ipip endpoint is {%s}, want empty (#19424).\n"+
			"If a mode gains a short-circuit that drops mode-overriding units, revisit "+
			"ipipAnchorOnlyText alongside it.", strings.Join(suppressing, ","))
	}
}

// TestIpipAnchorUnrecognisedCauseArmIsHonest_6932 pins what the fallback arm
// renders. That arm is unreachable through config today — which is exactly why
// it needs a direct test: an unreachable arm with no coverage is free to rot
// into saying something wrong, and it only becomes reachable at the moment a new
// short-circuit lands, which is the worst time to discover its wording is stale.
//
// It must NOT inherit WireGuard's explanation — that is the wrong-cause defect
// #6861 was folded to fix, one layer in.
func TestIpipAnchorUnrecognisedCauseArmIsHonest_6932(t *testing.T) {
	// Both endpoint halves set, so ipipMissingEndpointHalves returns "" and the
	// COMPLETE fallback renders rather than the missing-half wording.
	tun := &TunnelConfig{Name: "x", Mode: "ipip", Source: "10.0.0.5", Destination: "10.0.0.6"}
	got := ipipAnchorOnlyText(`interfaces "gr-0/0/0" unit 3`, tun, true)

	if strings.Contains(got, "wireguard") {
		t.Fatalf("the unrecognised-cause arm names WireGuard, which is the wrong cause by "+
			"construction — this arm is reached precisely when the suppressor is NOT "+
			"WireGuard: %q", got)
	}
	if !strings.Contains(got, "not one this check recognises") {
		t.Fatalf("the unrecognised-cause arm must say the cause is unknown rather than "+
			"guessing: %q", got)
	}
	if !strings.Contains(got, "Do not delete either before") {
		t.Fatalf("the unrecognised-cause arm must not recommend deleting a stanza before "+
			"the operator knows which one suppresses the other: %q", got)
	}
}
