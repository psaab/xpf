package networkd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExternalMatchRetainsValidUnknownAndTypeOnlyRules20516 verifies that
// foreign .network files whose [Match] contains only valid systemd keys outside
// Name=/MACAddress= (Driver=, Path=, PermanentMACAddress=, Type=, Kind=,
// Property=, Host=) are retained so MatchesForApply prevents Apply from writing
// an overriding 10-xpf always-down unit, while empty resets and invalid
// PermanentMACAddress= remain ignored (#20516, #14593).
func TestExternalMatchRetainsValidUnknownAndTypeOnlyRules20516(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "Driver only", body: "[Match]\nDriver=dummy\n\n[Network]\nDHCP=yes\n"},
		{name: "Path only", body: "[Match]\nPath=pci-0000:01:00.0\n\n[Network]\nDHCP=yes\n"},
		{name: "PermanentMACAddress only", body: "[Match]\nPermanentMACAddress=52:54:00:aa:bb:cc\n\n[Network]\nDHCP=yes\n"},
		{name: "Type only", body: "[Match]\nType=ether\n\n[Network]\nDHCP=yes\n"},
		{name: "Kind only", body: "[Match]\nKind=veth\n\n[Network]\nDHCP=yes\n"},
		{name: "Property only", body: "[Match]\nProperty=ID_NET_NAME_PATH=*\n\n[Network]\nDHCP=yes\n"},
		{name: "Host only", body: "[Match]\nHost=router1\n\n[Network]\nDHCP=yes\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubNetworkctl9886(t)
			dir := t.TempDir()
			writeExternalNetwork12135(t, dir, "20-operator.network", tc.body)

			matches := FindExternallyManaged(dir)
			if matches.Matches("eth0", "52:54:00:aa:bb:cc") {
				t.Errorf("Matches must stay false when rule cannot be proved from Name=/MACAddress=")
			}
			if !matches.MatchesForApply("eth0", "52:54:00:aa:bb:cc") {
				t.Errorf("MatchesForApply must return true for valid external rule %q", tc.body)
			}
			if err := NewInDir(dir).Apply([]InterfaceConfig{{
				Name:       "eth0",
				MACAddress: "52:54:00:aa:bb:cc",
				Unmanaged:  true,
			}}); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, filePrefix+"eth0.network")); !os.IsNotExist(err) {
				t.Fatalf("Apply wrote always-down unit overriding valid external rule %q; stat err=%v", tc.body, err)
			}
		})
	}

	// Empty-value resets and invalid PermanentMACAddress still drop cleanly (#14593).
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "Driver reset to empty", body: "[Match]\nDriver=dummy\nDriver=\n\n[Network]\nDHCP=yes\n"},
		{name: "Type reset to empty", body: "[Match]\nType=ether\nType=\n\n[Network]\nDHCP=yes\n"},
		{name: "invalid PermanentMACAddress", body: "[Match]\nPermanentMACAddress=not-a-mac\n\n[Network]\nDHCP=yes\n"},
		{name: "bogus unrecognized Match key", body: "[Match]\nBogusKey=foo\n\n[Network]\nDHCP=yes\n"},
		{name: "typo Match key Nmae", body: "[Match]\nNmae=eth0\n\n[Network]\nDHCP=yes\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubNetworkctl9886(t)
			dir := t.TempDir()
			writeExternalNetwork12135(t, dir, "20-empty.network", tc.body)

			matches := FindExternallyManaged(dir)
			if matches.Matches("eth0", "52:54:00:aa:bb:cc") || matches.MatchesForApply("eth0", "52:54:00:aa:bb:cc") {
				t.Fatalf("empty/invalid rule %q must remain ignored", tc.body)
			}
			if err := NewInDir(dir).Apply([]InterfaceConfig{{
				Name:       "eth0",
				MACAddress: "52:54:00:aa:bb:cc",
				Unmanaged:  true,
			}}); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			xpf, err := os.ReadFile(filepath.Join(dir, filePrefix+"eth0.network"))
			if err != nil || !strings.Contains(string(xpf), "ActivationPolicy=always-down") {
				t.Fatalf("expected always-down unit for empty/invalid rule %q, got %q err=%v", tc.body, xpf, err)
			}
		})
	}

	// Conjunction with Name= still filters non-matching interfaces.
	t.Run("Name conjunction excludes non-matching NIC", func(t *testing.T) {
		dir := t.TempDir()
		writeExternalNetwork12135(t, dir, "20-conj.network", "[Match]\nName=eth0\nDriver=igb\n")
		matches := FindExternallyManaged(dir)
		if !matches.MatchesForApply("eth0", "") {
			t.Fatalf("expected MatchesForApply(eth0) = true")
		}
		if matches.MatchesForApply("eth1", "") {
			t.Fatalf("expected MatchesForApply(eth1) = false when Name=eth0 does not match")
		}
	})

	// Resetting a recognized unknown key (Driver=igb followed by Driver=) must
	// clear rule.unsupported so exact Matches() on remaining Name=eth0 is restored.
	t.Run("Driver reset restores exact Name match", func(t *testing.T) {
		dir := t.TempDir()
		writeExternalNetwork12135(t, dir, "20-reset.network", "[Match]\nName=eth0\nDriver=igb\nDriver=\n")
		matches := FindExternallyManaged(dir)
		if !matches.Matches("eth0", "") {
			t.Fatalf("expected Matches(eth0) = true after Driver= cleared Driver=igb")
		}
		if matches.Matches("eth1", "") || matches.MatchesForApply("eth1", "") {
			t.Fatalf("expected eth1 non-match after Driver= reset")
		}
	})

	// PermanentMACAddress= evaluates against the factory permanent MAC rather
	// than the running MAC (#20693): matching permanent MAC returns true even
	// when running MAC differs, a confirmed different permanent MAC returns
	// false, and an unavailable permanent MAC falls back conservatively to true
	// for MatchesForApply* while remaining false for strict Matches*.
	t.Run("PermanentMACAddress evaluates distinct permanent MAC", func(t *testing.T) {
		dir := t.TempDir()
		writeExternalNetwork12135(t, dir, "20-permmac.network", "[Match]\nPermanentMACAddress=52:54:00:aa:bb:cc\n")
		matches := FindExternallyManaged(dir)
		if matches.Matches("eth0", "52:54:00:aa:bb:cc") {
			t.Fatalf("Matches without permanent MAC must remain false for PermanentMACAddress=")
		}
		if !matches.MatchesWithPermMAC("eth0", "52:54:00:11:22:33", "52:54:00:aa:bb:cc") {
			t.Fatalf("MatchesWithPermMAC must match factory permanent MAC even when running MAC differs")
		}
		if matches.MatchesWithPermMAC("eth1", "52:54:00:aa:bb:cc", "52:54:00:11:22:33") {
			t.Fatalf("MatchesWithPermMAC must NOT match confirmed different permanent MAC")
		}
		if !matches.MatchesForApplyWithPermMAC("eth0", "52:54:00:11:22:33", "52:54:00:aa:bb:cc") {
			t.Fatalf("MatchesForApplyWithPermMAC must match identical permanent MAC when running MAC differs")
		}
		if matches.MatchesForApplyWithPermMAC("eth1", "52:54:00:aa:bb:cc", "52:54:00:11:22:33") {
			t.Fatalf("MatchesForApplyWithPermMAC must NOT match confirmed different permanent MAC")
		}
		if !matches.MatchesForApplyWithPermMAC("eth1", "52:54:00:11:22:33", "") {
			t.Fatalf("MatchesForApplyWithPermMAC must fall back conservatively when permanent MAC is unavailable")
		}
		if !matches.MatchesForApply("eth1", "52:54:00:11:22:33") {
			t.Fatalf("MatchesForApply without permanent MAC must fall back conservatively")
		}
	})
}
