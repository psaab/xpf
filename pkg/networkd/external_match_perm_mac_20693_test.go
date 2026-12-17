package networkd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExternalMatchPermanentMACDistinctFromRunningMAC20693 pins #20693:
// MACAddress= evaluates against the running MAC R while PermanentMACAddress=
// evaluates against the factory permanent MAC P, and unavailable P stays
// conservative for MatchesForApply* / Apply rather than falling back to R.
func TestExternalMatchPermanentMACDistinctFromRunningMAC20693(t *testing.T) {
	const (
		runningMAC = "52:54:00:11:22:33"
		permMAC    = "52:54:00:aa:bb:cc"
		otherPerm  = "52:54:00:dd:ee:ff"
	)

	t.Run("PermanentMACAddress only protects R!=P without always-down override", func(t *testing.T) {
		stubNetworkctl9886(t)
		dir := t.TempDir()
		writeExternalNetwork12135(t, dir, "20-factory.network",
			"[Match]\nPermanentMACAddress="+permMAC+"\n\n[Network]\nDHCP=yes\n")

		matches := FindExternallyManaged(dir)
		if !matches.MatchesWithPermMAC("eth0", runningMAC, permMAC) {
			t.Fatal("MatchesWithPermMAC must prove match for PermanentMACAddress=P when R!=P")
		}
		if matches.MatchesWithPermMAC("eth0", runningMAC, otherPerm) {
			t.Fatal("MatchesWithPermMAC must reject confirmed different permanent MAC")
		}
		if matches.MatchesWithPermMAC("eth0", runningMAC, "") {
			t.Fatal("MatchesWithPermMAC must remain false when permanent MAC is unavailable")
		}
		if !matches.MatchesForApplyWithPermMAC("eth0", runningMAC, permMAC) {
			t.Fatal("MatchesForApplyWithPermMAC must match P when R!=P")
		}
		if matches.MatchesForApplyWithPermMAC("eth0", runningMAC, otherPerm) {
			t.Fatal("MatchesForApplyWithPermMAC must NOT match confirmed different P")
		}
		if !matches.MatchesForApplyWithPermMAC("eth0", runningMAC, "") {
			t.Fatal("MatchesForApplyWithPermMAC must stay conservative when P is unavailable even if R!=P")
		}

		// Apply with R!=P and matching PermanentMACAddress must NOT write always-down.
		if err := NewInDir(dir).Apply([]InterfaceConfig{{
			Name:                "eth0",
			MACAddress:          runningMAC,
			PermanentMACAddress: permMAC,
			Unmanaged:           true,
		}}); err != nil {
			t.Fatalf("Apply(matching permMAC): %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, filePrefix+"eth0.network")); !os.IsNotExist(err) {
			t.Fatalf("Apply wrote always-down unit overriding PermanentMACAddress=P when R!=P; stat err=%v", err)
		}

		// Apply with unavailable PermanentMACAddress stays conservative (no always-down).
		if err := NewInDir(dir).Apply([]InterfaceConfig{{
			Name:       "eth0",
			MACAddress: runningMAC,
			Unmanaged:  true,
		}}); err != nil {
			t.Fatalf("Apply(empty permMAC): %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, filePrefix+"eth0.network")); !os.IsNotExist(err) {
			t.Fatalf("Apply wrote always-down unit when permanent MAC was unavailable; stat err=%v", err)
		}

		// Confirmed different permanent MAC stays unmatched and receives always-down.
		if err := NewInDir(dir).Apply([]InterfaceConfig{{
			Name:                "eth1",
			MACAddress:          permMAC, // even if running MAC equals P, factory P is different
			PermanentMACAddress: otherPerm,
			Unmanaged:           true,
		}}); err != nil {
			t.Fatalf("Apply(other permMAC): %v", err)
		}
		data, err := os.ReadFile(filepath.Join(dir, filePrefix+"eth1.network"))
		if err != nil || !strings.Contains(string(data), "ActivationPolicy=always-down") {
			t.Fatalf("expected always-down unit for confirmed different permMAC, got %q err=%v", data, err)
		}
	})

	t.Run("MACAddress + PermanentMACAddress conjunction evaluates each identity separately", func(t *testing.T) {
		stubNetworkctl9886(t)
		dir := t.TempDir()
		writeExternalNetwork12135(t, dir, "20-both.network",
			"[Match]\nMACAddress="+runningMAC+"\nPermanentMACAddress="+permMAC+"\n\n[Network]\nDHCP=yes\n")

		matches := FindExternallyManaged(dir)
		if !matches.MatchesWithPermMAC("eth0", runningMAC, permMAC) {
			t.Fatal("MatchesWithPermMAC must match (R, P)")
		}
		if matches.MatchesWithPermMAC("eth0", permMAC, permMAC) {
			t.Fatal("MatchesWithPermMAC must reject mismatched running MAC")
		}
		if matches.MatchesWithPermMAC("eth0", runningMAC, otherPerm) {
			t.Fatal("MatchesWithPermMAC must reject mismatched permanent MAC")
		}
		if !matches.MatchesForApplyWithPermMAC("eth0", runningMAC, "") {
			t.Fatal("MatchesForApplyWithPermMAC must stay conservative when R matches and P is unavailable")
		}
		if matches.MatchesForApplyWithPermMAC("eth0", permMAC, "") {
			t.Fatal("MatchesForApplyWithPermMAC must reject mismatched R even when P is unavailable")
		}

		if err := NewInDir(dir).Apply([]InterfaceConfig{{
			Name:                "eth0",
			MACAddress:          runningMAC,
			PermanentMACAddress: permMAC,
			Unmanaged:           true,
		}}); err != nil {
			t.Fatalf("Apply(R+P): %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, filePrefix+"eth0.network")); !os.IsNotExist(err) {
			t.Fatalf("Apply wrote always-down unit overriding R+P external match; stat err=%v", err)
		}
	})
}
