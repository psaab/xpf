package networkd

import (
	"os"
	"path/filepath"
	"testing"
)

// TestFindExternallyManagedContinuedMatchLines19909 pins #19909:
// systemd backslash line continuations (with or without intervening comments,
// negations, resets, and MACAddress/Type continuations) must yield the exact
// same ownership and stale-VLAN child-protection verdicts as their single-line
// equivalents, without creating bogus trailing-backslash patterns.
func TestFindExternallyManagedContinuedMatchLines19909(t *testing.T) {
	writeUnit := func(t *testing.T, body string) ExternalMatchSet {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "20-external.network"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		set, err := FindExternallyManagedErr(dir)
		if err != nil || set.Incomplete() {
			t.Fatalf("FindExternallyManagedErr unexpected incomplete=%v err=%v", set.Incomplete(), err)
		}
		return set
	}

	t.Run("continued Name list matches single-line equivalent including child-specific VLAN protection", func(t *testing.T) {
		single := writeUnit(t, "[Match]\nName=ge-0-0-1 ge-0-0-1.100 ge-0-0-1.200\n\n[Network]\nDHCP=yes\n")
		continued := writeUnit(t, "[Match]\nName=ge-0-0-1 ge-0-0-1.100 \\\n# comment inside continuation\n; semicolon comment\n    ge-0-0-1.200\n\n[Network]\nDHCP=yes\n")

		for _, iface := range []string{"ge-0-0-1", "ge-0-0-1.100", "ge-0-0-1.200", "ge-0-0-1.300", `\`} {
			if got, want := continued.Matches(iface, ""), single.Matches(iface, ""); got != want {
				t.Fatalf("Matches(%q) continued=%v single=%v", iface, got, want)
			}
			if got, want := continued.MatchesForApply(iface, ""), single.MatchesForApply(iface, ""); got != want {
				t.Fatalf("MatchesForApply(%q) continued=%v single=%v", iface, got, want)
			}
		}
		for _, child := range []string{"ge-0-0-1.100", "ge-0-0-1.200", "ge-0-0-1.300"} {
			got := continued.MatchesChildByName(child, "ge-0-0-1", "")
			want := single.MatchesChildByName(child, "ge-0-0-1", "")
			if got != want {
				t.Fatalf("MatchesChildByName(%q) continued=%v single=%v", child, got, want)
			}
		}
		if !continued.MatchesChildByName("ge-0-0-1.200", "ge-0-0-1", "") {
			t.Fatal("second continued child ge-0-0-1.200 must receive child-specific protection")
		}
		if continued.Matches(`\`, "") {
			t.Fatal("trailing continuation backslash must not produce a literal backslash match pattern")
		}
	})

	t.Run("continued negation, reset, Type, and MACAddress match single-line equivalents", func(t *testing.T) {
		singleNeg := writeUnit(t, "[Match]\nName=!eth0 eth1\n")
		contNeg := writeUnit(t, "[Match]\nName=!eth0 \\\n  eth1\n")
		for _, iface := range []string{"eth0", "eth1", "eth2"} {
			if got, want := contNeg.Matches(iface, ""), singleNeg.Matches(iface, ""); got != want {
				t.Fatalf("negated Matches(%q) continued=%v single=%v", iface, got, want)
			}
		}

		resetCont := writeUnit(t, "[Match]\nName=old0\nName=\nName=\\\n  ge-0-0-1.300\nType=bridge \\\n  vlan\nMACAddress=52:54:00:aa:bb:cc \\\n  52:54:00:dd:ee:ff\n")
		if resetCont.MatchesForApply("old0", "52:54:00:dd:ee:ff") {
			t.Fatal("reset Name= must clear old0")
		}
		if !resetCont.MatchesChildByName("ge-0-0-1.300", "ge-0-0-1", "52:54:00:dd:ee:ff") {
			t.Fatal("continued Name, Type=vlan, and MACAddress must protect ge-0-0-1.300")
		}
		if resetCont.MatchesChildByName("ge-0-0-1.300", "ge-0-0-1", "52:54:00:00:00:01") {
			t.Fatal("non-matching MAC must not match continued MACAddress rule")
		}
	})

	t.Run("dangling backslash at EOF does not add bogus pattern", func(t *testing.T) {
		eofCont := writeUnit(t, "[Match]\nName=ge-0-0-1.400 \\\n# trailing comment at eof")
		if !eofCont.Matches("ge-0-0-1.400", "") {
			t.Fatal("ge-0-0-1.400 must match")
		}
		if eofCont.Matches(`\`, "") {
			t.Fatal("dangling continuation backslash at EOF must not create a literal backslash pattern")
		}
	})

	t.Run("CRLF line endings join continued match lines cleanly", func(t *testing.T) {
		crlf := writeUnit(t, "[Match]\r\nName=ge-0-0-1 ge-0-0-1.100 \\\r\n# crlf comment\r\n  ge-0-0-1.200\r\n\r\n[Network]\r\nDHCP=yes\r\n")
		if !crlf.Matches("ge-0-0-1.100", "") || !crlf.Matches("ge-0-0-1.200", "") {
			t.Fatal("CRLF-continued Name= must match both ge-0-0-1.100 and ge-0-0-1.200")
		}
		if !crlf.MatchesChildByName("ge-0-0-1.200", "ge-0-0-1", "") {
			t.Fatal("CRLF-continued child ge-0-0-1.200 must receive child-specific protection")
		}
		if crlf.Matches(`\`, "") {
			t.Fatal("CRLF continuation must not leave a literal backslash pattern")
		}
	})

	t.Run("trailing whitespace after backslash is not a continuation", func(t *testing.T) {
		// Per systemd conf-parser.c, trailing whitespace after '\' ends the
		// physical line without continuation, so the next line is not joined.
		noCont := writeUnit(t, "[Match]\nName=ge-0-0-1.100 \\ \nge-0-0-1.200\n")
		if !noCont.Matches("ge-0-0-1.100", "") {
			t.Fatal("ge-0-0-1.100 on first line must still match")
		}
		if noCont.Matches("ge-0-0-1.200", "") || noCont.MatchesChildByName("ge-0-0-1.200", "ge-0-0-1", "") {
			t.Fatal("line following backslash+space must not be joined as a continuation")
		}
	})
}
