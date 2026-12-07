package config

// #19483: `system time-zone` previously ran only a lexical path-segment regex
// (`ValidateTimeZone`). Typos (`America/Los_Angles`), nonexistent zones
// (`America/Not_A_City`), Junos fixed-offset forms (`GMT+2`, `GMT0`), zoneinfo
// subdirectories (`America`), Go's `Local` sentinel, Debian's `localtime`
// symlink, tzcode internals (`posixrules`, `Factory`, `posix/*`, `right/*`),
// and non-TZif metadata (`leapseconds`) committed cleanly with zero warning,
// leaving /etc/localtime unchanged (or symlinked to a directory) and keeping
// every scheduled policy failed closed indefinitely.
//
// FAIL-ON-REVERT: reverting ValidateTimeZoneInRoot or the runTailGates /
// ValidateConfig / ToleratedTypedLeafWarnings hooks flips the strict-reject,
// Junos-refusal, custom-root, bounce-back, full-TZif-parse, alarm-dedupe, and
// tolerant scheduler-warning cells below.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustReadHostUTCTZif19483(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(defaultZoneinfoRoot, "UTC"))
	if err != nil {
		t.Fatalf("read host UTC TZif fixture: %v", err)
	}
	return data
}

func TestValidateTimeZoneIANA_19483(t *testing.T) {
	valid := []string{
		"UTC",
		"Etc/UTC",
		"GMT",
		"America/New_York",
		"America/Los_Angeles",
		"Etc/GMT+2",
		"Etc/GMT-5",
		"Etc/GMT0",
		"America/Argentina/Buenos_Aires",
		"America/Port-au-Prince",
	}
	for _, tz := range valid {
		if err := ValidateTimeZone(tz); err != nil {
			t.Errorf("ValidateTimeZone(%q) = %v, want nil", tz, err)
		}
	}

	invalid := []struct {
		tz      string
		wantSub string
	}{
		{"", "missing value"},
		{"America/Not_A_City", "not a resolvable IANA time zone"},
		{"America/Los_Angles", "not a resolvable IANA time zone"},
		{"Mars/Olympus_Mons", "not a resolvable IANA time zone"},
		{"America", "directory"},
		{"Etc", "directory"},
		{"Europe", "directory"},
		{"America/Argentina", "directory"},
		{"Local", "process-local sentinel"},
		{"localtime", "/etc/localtime"},
		{"posixrules", "tzcode"},
		{"Factory", "tzcode"},
		{"posix/UTC", "tzcode internal namespace"},
		{"right/UTC", "tzcode internal namespace"},
		{"right/America/New_York", "tzcode internal namespace"},
		{"./UTC", "segment"},
		{"America/./New_York", "segment"},
		{"America//New_York", "segment"},
		{strings.Repeat("A", maxTimeZoneLen+1), "exceeds"},
		{"../../etc/shadow", "segment"},
		{"/etc/localtime", "segment"},
		{"..", "segment"},
		{"GMT+99", "not a resolvable IANA time zone"},
	}
	for _, tc := range invalid {
		err := ValidateTimeZone(tc.tz)
		if err == nil {
			t.Errorf("ValidateTimeZone(%q) = nil, want error containing %q", tc.tz, tc.wantSub)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("ValidateTimeZone(%q) = %q, want substring %q", tc.tz, err.Error(), tc.wantSub)
		}
		if tc.tz == "GMT+99" && strings.Contains(err.Error(), "Etc/GMT+99") {
			t.Errorf("ValidateTimeZone(%q) must not suggest nonexistent Etc/GMT+99: %v", tc.tz, err)
		}
	}

	// Host leapseconds metadata file: always rejected; assert TZif diagnostic
	// specifically when the host ships /usr/share/zoneinfo/leapseconds.
	if err := ValidateTimeZone("leapseconds"); err == nil {
		t.Errorf("ValidateTimeZone(\"leapseconds\") = nil, want error")
	} else if _, statErr := os.Stat(filepath.Join(defaultZoneinfoRoot, "leapseconds")); statErr == nil &&
		!strings.Contains(err.Error(), "TZif") {
		t.Errorf("ValidateTimeZone(\"leapseconds\") = %q, want substring \"TZif\"", err.Error())
	}

	// Explicit refusal for Junos fixed-offset forms (GMT+N / GMT-N / GMT0)
	// pointing operators to Etc/GMT±N and warning about POSIX sign inversion.
	junosOffsets := []struct {
		raw  string
		want string
	}{
		{"GMT+2", "Etc/GMT+2"},
		{"GMT-5", "Etc/GMT-5"},
		{"GMT0", "Etc/GMT0"},
	}
	for _, tc := range junosOffsets {
		err := ValidateTimeZone(tc.raw)
		if err == nil {
			t.Errorf("ValidateTimeZone(%q) = nil, want explicit Junos offset refusal", tc.raw)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, tc.want) || !strings.Contains(msg, "sign inversion") {
			t.Errorf("ValidateTimeZone(%q) = %q, want suggestion %q and sign-inversion note",
				tc.raw, msg, tc.want)
		}
	}
}

func TestValidateTimeZoneCustomZoneinfoRoot_19483(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "zoneinfo")
	outsideDir := filepath.Join(tmp, "outside")
	outsideFile := filepath.Join(outsideDir, "outside_tz")
	if err := os.MkdirAll(filepath.Join(root, "Region"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "Etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}

	validTZif := mustReadHostUTCTZif19483(t)
	truncatedTZif := []byte("TZif2\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	if err := os.WriteFile(filepath.Join(root, "Region", "Good"), validTZif, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Etc", "GMT"), validTZif, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("GMT", filepath.Join(root, "Etc", "GMT0")); err != nil {
		t.Fatal(err)
	}
	// Simulate a tzdata-legacy host where BOTH top-level GMT0 and Etc/GMT0 exist:
	// GMT0 must still be refused deterministically, while bare GMT stays valid.
	if err := os.Symlink("Etc/GMT", filepath.Join(root, "GMT")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("Etc/GMT0", filepath.Join(root, "GMT0")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "NonTZif"), []byte("not-a-zone-file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "TruncatedTZif"), truncatedTZif, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideFile, validTZif, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("Region/Good", filepath.Join(root, "GoodLink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside/outside_tz", filepath.Join(root, "RelEscape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(root, "AbsEscape")); err != nil {
		t.Fatal(err)
	}
	// Bounce-back attack: root/Bounce -> ../outside/backlink -> ../zoneinfo/Region/Good
	if err := os.Symlink("../zoneinfo/Region/Good", filepath.Join(outsideDir, "backlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside/backlink", filepath.Join(root, "Bounce")); err != nil {
		t.Fatal(err)
	}
	// Intermediate directory symlink escaping root.
	if err := os.Symlink("../outside", filepath.Join(root, "EscDir")); err != nil {
		t.Fatal(err)
	}
	// Symlink loop inside root.
	if err := os.Symlink("LoopB", filepath.Join(root, "LoopA")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("LoopA", filepath.Join(root, "LoopB")); err != nil {
		t.Fatal(err)
	}

	for _, good := range []string{"Region/Good", "GoodLink", "GMT", "Etc/GMT", "Etc/GMT0"} {
		if err := ValidateTimeZoneInRoot(root, good); err != nil {
			t.Errorf("ValidateTimeZoneInRoot(root, %q) = %v, want nil", good, err)
		}
	}

	badCases := []struct {
		tz      string
		wantSub string
	}{
		{"Region", "directory"},
		{"NonTZif", "TZif"},
		{"TruncatedTZif", "TZif"},
		{"RelEscape", "escapes"},
		{"AbsEscape", "escapes"},
		{"Bounce", "escapes"},
		{"EscDir/outside_tz", "escapes"},
		{"LoopA", "symlink hops"},
		{"Region/Missing", "no such file"},
		{"GMT0", "Etc/GMT0"},
	}
	for _, tc := range badCases {
		err := ValidateTimeZoneInRoot(root, tc.tz)
		if err == nil {
			t.Errorf("ValidateTimeZoneInRoot(root, %q) = nil, want error containing %q", tc.tz, tc.wantSub)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("ValidateTimeZoneInRoot(root, %q) = %q, want substring %q", tc.tz, err.Error(), tc.wantSub)
		}
		if tc.tz == "GMT0" && !strings.Contains(err.Error(), "sign inversion") {
			t.Errorf("ValidateTimeZoneInRoot(root, GMT0) = %q, want sign-inversion note", err.Error())
		}
	}
}

func TestSchemaAndCompileTimeZone_19483(t *testing.T) {
	if !lenientCompileOpts().lenientSystemTimeZone {
		t.Fatal("lenientSystemTimeZone must be true in lenientCompileOpts() (#1960 no-brick)")
	}

	// Valid zones pass SchemaValidate and strict CompileConfig across all spellings.
	for _, snippet := range []string{
		"system { time-zone UTC; }",
		"system { time-zone GMT; }",
		"system { time-zone America/New_York; }",
		"system { time-zone Etc/GMT+2; }",
		"system time-zone America/Los_Angeles;",
	} {
		tree := parseHierText(t, snippet)
		if err := SchemaValidate(tree); err != nil {
			t.Errorf("SchemaValidate(%q) = %v, want nil", snippet, err)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Errorf("CompileConfig(%q) = %v, want nil", snippet, err)
		}
		if cfg != nil {
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "time-zone") {
					t.Errorf("valid timezone %q emitted unexpected warning: %q", snippet, w)
				}
			}
		}
	}

	// Invalid zones fail SchemaValidate and strict CompileConfig across braced,
	// compact, and flat-set spellings.
	for _, bad := range []string{
		"America/Not_A_City",
		"America/Los_Angles",
		"GMT+2",
		"America",
		"Local",
		"localtime",
		"posixrules",
		"Factory",
		"right/UTC",
	} {
		for _, tc := range []struct {
			name string
			tree *ConfigTree
		}{
			{"braced", parseHierText(t, "system { time-zone "+bad+"; }")},
			{"compact", parseHierText(t, "system time-zone "+bad+";")},
			{"set", parseSetCommands(t, "set system time-zone "+bad)},
		} {
			if err := SchemaValidate(tc.tree); err == nil {
				t.Errorf("SchemaValidate(%s %q) = nil, want error", tc.name, bad)
			}
			if _, err := CompileConfig(tc.tree); err == nil {
				t.Errorf("CompileConfig(%s %q) = nil, want error", tc.name, bad)
			}
		}
	}

	// Strict CompileConfig with schedulers names scheduler fail-closed impact.
	withSched := parseHierText(t, `
system {
    time-zone America/Los_Angles;
}
schedulers {
    scheduler workhours {
        daily {
            start-time 09:00:00;
            stop-time 17:00:00;
        }
    }
}
`)
	if _, err := CompileConfig(withSched); err == nil {
		t.Fatal("CompileConfig accepted nonexistent timezone with schedulers")
	} else if !strings.Contains(err.Error(), "fail closed") || !strings.Contains(err.Error(), "scheduler") {
		t.Errorf("strict CompileConfig error with schedulers must name scheduler fail-closed impact: %v", err)
	}

	// Tolerant CompileConfigLenient (#1960) does not brick and warns once,
	// naming scheduler fail-closed impact when cfg.Schedulers is non-empty.
	lenientWithSched, err := CompileConfigLenient(withSched)
	if err != nil {
		t.Fatalf("CompileConfigLenient must not brick (#1960): %v", err)
	}
	if lenientWithSched.System.TimeZone != "America/Los_Angles" {
		t.Fatalf("CompileConfigLenient altered TimeZone = %q, want America/Los_Angles", lenientWithSched.System.TimeZone)
	}
	tzWarnings := 0
	for _, w := range lenientWithSched.Warnings {
		if strings.Contains(w, "system time-zone") {
			tzWarnings++
			if !strings.Contains(w, "fail closed") || !strings.Contains(w, "scheduler") {
				t.Errorf("lenient warning with schedulers missing fail-closed impact: %q", w)
			}
		}
	}
	if tzWarnings != 1 {
		t.Errorf("expected exactly 1 system time-zone warning on CompileConfigLenient, got %d: %v",
			tzWarnings, lenientWithSched.Warnings)
	}

	// Tolerant CompileConfigLenient without schedulers still warns without
	// claiming schedulers are configured.
	noSched := parseHierText(t, `system { time-zone GMT+2; }`)
	lenientNoSched, err := CompileConfigLenient(noSched)
	if err != nil {
		t.Fatalf("CompileConfigLenient(GMT+2) must not brick (#1960): %v", err)
	}
	foundNoSched := false
	for _, w := range lenientNoSched.Warnings {
		if strings.Contains(w, "system time-zone") {
			foundNoSched = true
			if !strings.Contains(w, "Etc/GMT+2") {
				t.Errorf("GMT+2 lenient warning should name Etc/GMT+2: %q", w)
			}
			if strings.Contains(w, "configured scheduler") {
				t.Errorf("lenient warning without schedulers should not mention configured schedulers: %q", w)
			}
		}
	}
	if !foundNoSched {
		t.Fatalf("CompileConfigLenient(GMT+2) emitted no time-zone warning: %v", lenientNoSched.Warnings)
	}

	// Direct ValidateConfig surfaces the warning with scheduler impact too.
	directWarnings := ValidateConfig(lenientWithSched)
	foundDirect := false
	for _, w := range directWarnings {
		if strings.Contains(w, "system time-zone") && strings.Contains(w, "fail closed") {
			foundDirect = true
			break
		}
	}
	if !foundDirect {
		t.Fatalf("ValidateConfig did not report invalid timezone scheduler fail-closed warning: %v", directWarnings)
	}

	// Alarm-surface deduplication: when cfg carries both a bad TimeZone (covered
	// by ValidateConfig) and a persisted `[typed-leaf-tolerated] system time-zone:`
	// warning alongside an unrelated tolerated typed-leaf warning, concatenating
	// ValidateConfig + ToleratedTypedLeafWarnings (as show system/security alarms
	// do) must emit exactly ONE time-zone alarm while retaining the unrelated one.
	alarmCfg := &Config{
		System: SystemConfig{TimeZone: "America/Los_Angles"},
		Schedulers: map[string]*SchedulerConfig{
			"workhours": {Name: "workhours", AllDay: true},
		},
		Warnings: []string{
			ToleratedTypedLeafWarningPrefix + ` system time-zone: invalid time-zone "America/Los_Angles" (strict commit would reject this; issue #10515)`,
			ToleratedTypedLeafWarningPrefix + ` system name-server: invalid IP "bogus" (strict commit would reject this; issue #10515)`,
		},
	}
	combined := append(ValidateConfig(alarmCfg), ToleratedTypedLeafWarnings(alarmCfg)...)
	tzAlarmCount, nsAlarmCount := 0, 0
	for _, w := range combined {
		if strings.Contains(w, "time-zone") {
			tzAlarmCount++
		}
		if strings.Contains(w, "name-server") {
			nsAlarmCount++
		}
	}
	if tzAlarmCount != 1 {
		t.Errorf("show alarms combined time-zone count = %d, want 1 (no duplicate): %v", tzAlarmCount, combined)
	}
	if nsAlarmCount != 1 {
		t.Errorf("show alarms combined sibling typed-leaf count = %d, want 1: %v", nsAlarmCount, combined)
	}
}
