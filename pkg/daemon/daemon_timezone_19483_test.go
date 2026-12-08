package daemon

// #19483: daemon-side defense-in-depth for `system time-zone`:
//   1. applyTimezonePaths shares the canonical config.ValidateTimeZoneInRoot
//      gate, rejecting directories ("America", "Etc"), nonexistent zones,
//      Junos "GMT+2"/"GMT0", Go's "Local", Debian's "localtime", tzcode
//      internals ("posixrules", "Factory", "posix/*", "right/*"), grammar
//      variants ("./UTC", "America/./New_York", "America//New_York", >64B),
//      non-TZif/truncated files, and escaping/bounce-back symlinks without
//      mutating /etc/localtime or /etc/timezone.
//   2. replaceSymlinkAtomic replaces both an existing symlink and an existing
//      regular file atomically with zero leaked temp files, and #1916 Case 3
//      repairs a stale /etc/timezone without breaking a valid /etc/localtime.
//   3. policySchedulerLocation fails closed (returns nil) for every invalid or
//      non-IANA zone including "Local", "localtime", and tzcode internals.

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func mustReadHostUTCTZifDaemon19483(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(zoneinfoRoot, "UTC"))
	if err != nil {
		t.Fatalf("read host UTC TZif fixture: %v", err)
	}
	return data
}

func assertNoLeakedTemps19483(t *testing.T, dir string, expected ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	want := make(map[string]bool, len(expected))
	for _, name := range expected {
		want[name] = true
	}
	for _, e := range entries {
		if !want[e.Name()] {
			t.Errorf("unexpected leftover entry in %s: %q", dir, e.Name())
		}
	}
}

func TestApplyTimezoneRejectsDirectoryAndInvalidZones_19483(t *testing.T) {
	tmp := t.TempDir()
	localtimePath := filepath.Join(tmp, "localtime")
	timezonePath := filepath.Join(tmp, "timezone")
	initialTarget := filepath.Join(zoneinfoRoot, "UTC")
	if err := os.Symlink(initialTarget, localtimePath); err != nil {
		t.Fatalf("seed localtime symlink: %v", err)
	}
	if err := os.WriteFile(timezonePath, []byte("UTC\n"), 0o644); err != nil {
		t.Fatalf("seed timezone file: %v", err)
	}

	// None of these invalid/directory/reserved/grammar-variant values may mutate
	// localtime or timezone.
	for _, bad := range []string{
		"America",
		"Etc",
		"America/Argentina",
		"America/Los_Angles",
		"America/Not_A_City",
		"GMT+2",
		"GMT0",
		"Local",
		"localtime",
		"posixrules",
		"Factory",
		"posix/UTC",
		"right/UTC",
		"leapseconds",
		"./UTC",
		"America/./New_York",
		"America//New_York",
		strings.Repeat("A", 65),
		"../../etc/shadow",
		"/etc/localtime",
	} {
		applyTimezonePaths(bad, zoneinfoRoot, localtimePath, timezonePath)
		gotLink, err := os.Readlink(localtimePath)
		if err != nil {
			t.Fatalf("after %q: Readlink(%s): %v", bad, localtimePath, err)
		}
		if gotLink != initialTarget {
			t.Fatalf("after %q: localtime symlink mutated to %q, want unchanged %q", bad, gotLink, initialTarget)
		}
		gotTZ, err := os.ReadFile(timezonePath)
		if err != nil {
			t.Fatalf("after %q: ReadFile(%s): %v", bad, timezonePath, err)
		}
		if string(gotTZ) != "UTC\n" {
			t.Fatalf("after %q: timezone file mutated to %q, want unchanged \"UTC\\n\"", bad, string(gotTZ))
		}
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")

	// Positive controls: atomic symlink replacement over an existing symlink.
	for _, valid := range []string{"America/New_York", "Etc/GMT+2", "UTC"} {
		applyTimezonePaths(valid, zoneinfoRoot, localtimePath, timezonePath)
		wantTarget := filepath.Join(zoneinfoRoot, valid)
		gotLink, err := os.Readlink(localtimePath)
		if err != nil {
			t.Fatalf("after valid %q: Readlink: %v", valid, err)
		}
		if gotLink != wantTarget {
			t.Fatalf("after valid %q: localtime symlink = %q, want %q", valid, gotLink, wantTarget)
		}
		gotTZ, err := os.ReadFile(timezonePath)
		if err != nil {
			t.Fatalf("after valid %q: ReadFile: %v", valid, err)
		}
		if string(gotTZ) != valid+"\n" {
			t.Fatalf("after valid %q: timezone file = %q, want %q", valid, string(gotTZ), valid+"\n")
		}
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")

	// #1916 Case 3: when /etc/localtime already points to the target but
	// /etc/timezone is stale, applyTimezonePaths repairs /etc/timezone without
	// breaking /etc/localtime.
	if err := os.WriteFile(timezonePath, []byte("America/Los_Angeles\n"), 0o644); err != nil {
		t.Fatalf("write stale timezone: %v", err)
	}
	applyTimezonePaths("UTC", zoneinfoRoot, localtimePath, timezonePath)
	if gotLink, err := os.Readlink(localtimePath); err != nil || gotLink != initialTarget {
		t.Fatalf("Case 3 localtime = (%q, %v), want (%q, nil)", gotLink, err, initialTarget)
	}
	if gotTZ, err := os.ReadFile(timezonePath); err != nil || string(gotTZ) != "UTC\n" {
		t.Fatalf("Case 3 timezone = (%q, %v), want (\"UTC\\n\", nil)", string(gotTZ), err)
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")

	// Atomic replacement over an existing REGULAR file at localtimePath (not a
	// symlink) succeeds with zero leaked temp files.
	if err := os.Remove(localtimePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localtimePath, mustReadHostUTCTZifDaemon19483(t), 0o644); err != nil {
		t.Fatal(err)
	}
	applyTimezonePaths("America/New_York", zoneinfoRoot, localtimePath, timezonePath)
	wantNY := filepath.Join(zoneinfoRoot, "America/New_York")
	if gotLink, err := os.Readlink(localtimePath); err != nil || gotLink != wantNY {
		t.Fatalf("replace regular file localtime = (%q, %v), want (%q, nil)", gotLink, err, wantNY)
	}
	if gotTZ, err := os.ReadFile(timezonePath); err != nil || string(gotTZ) != "America/New_York\n" {
		t.Fatalf("replace regular file timezone = (%q, %v), want \"America/New_York\\n\"", string(gotTZ), err)
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")
}

func TestApplyTimezoneCustomRootRejectsEscapingAndBounceBack_19483(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "zoneinfo")
	outsideDir := filepath.Join(tmp, "outside")
	outsideFile := filepath.Join(outsideDir, "outside_tz")
	if err := os.MkdirAll(filepath.Join(root, "Area"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "Etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}

	tzif := mustReadHostUTCTZifDaemon19483(t)
	truncated := []byte("TZif2\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	if err := os.WriteFile(filepath.Join(root, "Area", "Good"), tzif, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Etc", "GMT0"), tzif, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("Etc/GMT0", filepath.Join(root, "GMT0")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("Area/Good", filepath.Join(root, "GoodLink")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "PlainText"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "TruncatedTZif"), truncated, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideFile, tzif, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(root, "AbsEscape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside/outside_tz", filepath.Join(root, "RelEscape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../zoneinfo/Area/Good", filepath.Join(outsideDir, "backlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside/backlink", filepath.Join(root, "Bounce")); err != nil {
		t.Fatal(err)
	}

	etcDir := filepath.Join(tmp, "etc")
	if err := os.MkdirAll(etcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	localtimePath := filepath.Join(etcDir, "localtime")
	timezonePath := filepath.Join(etcDir, "timezone")
	seed := filepath.Join(root, "Area", "Good")
	if err := os.Symlink(seed, localtimePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(timezonePath, []byte("Area/Good\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"Area", "PlainText", "TruncatedTZif", "AbsEscape", "RelEscape", "Bounce", "GMT0"} {
		applyTimezonePaths(bad, root, localtimePath, timezonePath)
		gotLink, err := os.Readlink(localtimePath)
		if err != nil {
			t.Fatalf("after %q: Readlink: %v", bad, err)
		}
		if gotLink != seed {
			t.Fatalf("after %q: localtime mutated to %q, want %q", bad, gotLink, seed)
		}
		gotTZ, err := os.ReadFile(timezonePath)
		if err != nil {
			t.Fatalf("after %q: ReadFile: %v", bad, err)
		}
		if string(gotTZ) != "Area/Good\n" {
			t.Fatalf("after %q: timezone mutated to %q, want \"Area/Good\\n\"", bad, string(gotTZ))
		}
	}

	// Positive control: valid in-root relative symlink updates cleanly.
	applyTimezonePaths("GoodLink", root, localtimePath, timezonePath)
	wantLink := filepath.Join(root, "GoodLink")
	if gotLink, err := os.Readlink(localtimePath); err != nil || gotLink != wantLink {
		t.Fatalf("after GoodLink: localtime = (%q, %v), want (%q, nil)", gotLink, err, wantLink)
	}
	if gotTZ, err := os.ReadFile(timezonePath); err != nil || string(gotTZ) != "GoodLink\n" {
		t.Fatalf("after GoodLink: timezone = (%q, %v), want \"GoodLink\\n\"", string(gotTZ), err)
	}
	assertNoLeakedTemps19483(t, etcDir, "localtime", "timezone")
}

func TestPolicySchedulerLocationRejectsNonIANA_19483(t *testing.T) {
	now := time.Date(2026, 2, 12, 12, 0, 0, 0, time.UTC)
	defs := map[string]*config.SchedulerConfig{
		"workhours": {Name: "workhours", AllDay: true},
	}

	for _, bad := range []string{
		"Local",
		"localtime",
		"posixrules",
		"Factory",
		"posix/UTC",
		"right/UTC",
		"America",
		"GMT+2",
		"GMT0",
		"./UTC",
		"America/./New_York",
		"America//New_York",
		"America/Not_A_City",
		"leapseconds",
	} {
		cfg := &config.Config{
			System:     config.SystemConfig{TimeZone: bad},
			Schedulers: defs,
		}
		if loc := policySchedulerLocation(cfg, now); loc != nil {
			t.Errorf("policySchedulerLocation(%q) = %v, want nil (fail closed)", bad, loc)
		}
		staged, failClosed := (&Daemon{}).policySchedulerActiveStateAndFailClosedForApplyLocked(cfg, now)
		if !failClosed || staged["workhours"] {
			t.Errorf("apply seed for %q: staged=%v failClosed=%t, want inactive + failClosed", bad, staged, failClosed)
		}
	}

	for _, valid := range []string{"UTC", "GMT", "America/New_York", "Etc/GMT+2"} {
		cfg := &config.Config{
			System:     config.SystemConfig{TimeZone: valid},
			Schedulers: defs,
		}
		if loc := policySchedulerLocation(cfg, now); loc == nil {
			t.Errorf("policySchedulerLocation(%q) = nil, want non-nil location", valid)
		}
		staged, failClosed := (&Daemon{}).policySchedulerActiveStateAndFailClosedForApplyLocked(cfg, now)
		if failClosed || !staged["workhours"] {
			t.Errorf("apply seed for %q: staged=%v failClosed=%t, want active + !failClosed", valid, staged, failClosed)
		}
	}
}

func pathInode19336(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("Lstat(%s): unexpected Sys type %T", path, info.Sys())
	}
	return st.Ino
}

func TestApplyTimezoneUnsetResetsToUTCIdempotently_19336(t *testing.T) {
	tmp := t.TempDir()
	ltPath := filepath.Join(tmp, "localtime")
	tzPath := filepath.Join(tmp, "timezone")
	wantNY := filepath.Join(zoneinfoRoot, "America/New_York")
	wantUTC := filepath.Join(zoneinfoRoot, "UTC")

	// 1. Set America/New_York first.
	applyTimezonePaths("America/New_York", zoneinfoRoot, ltPath, tzPath)
	if gotLink, err := os.Readlink(ltPath); err != nil || gotLink != wantNY {
		t.Fatalf("after set NY: localtime = (%q, %v), want (%q, nil)", gotLink, err, wantNY)
	}
	if gotTZ, err := os.ReadFile(tzPath); err != nil || string(gotTZ) != "America/New_York\n" {
		t.Fatalf("after set NY: timezone = (%q, %v), want \"America/New_York\\n\"", string(gotTZ), err)
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")

	// 2. Whitespace-only is invalid (not unset) and must not mutate files.
	applyTimezonePaths(" ", zoneinfoRoot, ltPath, tzPath)
	if gotLink, err := os.Readlink(ltPath); err != nil || gotLink != wantNY {
		t.Fatalf("after whitespace: localtime mutated to (%q, %v), want (%q, nil)", gotLink, err, wantNY)
	}
	if gotTZ, err := os.ReadFile(tzPath); err != nil || string(gotTZ) != "America/New_York\n" {
		t.Fatalf("after whitespace: timezone mutated to (%q, %v), want \"America/New_York\\n\"", string(gotTZ), err)
	}

	// 3. Delete system time-zone ("") -> atomically resets to UTC.
	applyTimezonePaths("", zoneinfoRoot, ltPath, tzPath)
	if gotLink, err := os.Readlink(ltPath); err != nil || gotLink != wantUTC {
		t.Fatalf("after unset: localtime = (%q, %v), want (%q, nil)", gotLink, err, wantUTC)
	}
	if gotTZ, err := os.ReadFile(tzPath); err != nil || string(gotTZ) != "UTC\n" {
		t.Fatalf("after unset: timezone = (%q, %v), want \"UTC\\n\"", string(gotTZ), err)
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")

	// 4. Idempotency: repeated unset apply must not rewrite either file.
	linkInoBefore := pathInode19336(t, ltPath)
	tzInoBefore := pathInode19336(t, tzPath)
	applyTimezonePaths("", zoneinfoRoot, ltPath, tzPath)
	if got := pathInode19336(t, ltPath); got != linkInoBefore {
		t.Fatalf("idempotent unset rewrote localtime symlink (inode %d -> %d)", linkInoBefore, got)
	}
	if got := pathInode19336(t, tzPath); got != tzInoBefore {
		t.Fatalf("idempotent unset rewrote timezone file (inode %d -> %d)", tzInoBefore, got)
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")

	// 5. #1916 Case 3 repair on unset: stale /etc/timezone repaired without
	// rewriting an already-UTC /etc/localtime symlink.
	if err := os.WriteFile(tzPath, []byte("America/New_York\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkInoBefore = pathInode19336(t, ltPath)
	applyTimezonePaths("", zoneinfoRoot, ltPath, tzPath)
	if got := pathInode19336(t, ltPath); got != linkInoBefore {
		t.Fatalf("Case 3 unset repair unnecessarily rewrote localtime (inode %d -> %d)", linkInoBefore, got)
	}
	if gotTZ, err := os.ReadFile(tzPath); err != nil || string(gotTZ) != "UTC\n" {
		t.Fatalf("Case 3 unset repair timezone = (%q, %v), want \"UTC\\n\"", string(gotTZ), err)
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")

	// 6. Unset atomically replaces a regular file at /etc/localtime.
	if err := os.Remove(ltPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ltPath, mustReadHostUTCTZifDaemon19483(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tzPath, []byte("America/New_York\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	applyTimezonePaths("", zoneinfoRoot, ltPath, tzPath)
	if gotLink, err := os.Readlink(ltPath); err != nil || gotLink != wantUTC {
		t.Fatalf("unset over regular file localtime = (%q, %v), want (%q, nil)", gotLink, err, wantUTC)
	}
	if gotTZ, err := os.ReadFile(tzPath); err != nil || string(gotTZ) != "UTC\n" {
		t.Fatalf("unset over regular file timezone = (%q, %v), want \"UTC\\n\"", string(gotTZ), err)
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")

	// 7. #5011/#19483 symlink safety preserved on unset: if custom root's UTC
	// symlink escapes root, unset must refuse to mutate localtime or timezone.
	customTmp := t.TempDir()
	customRoot := filepath.Join(customTmp, "zoneinfo")
	outsideDir := filepath.Join(customTmp, "outside")
	etcDir := filepath.Join(customTmp, "etc")
	for _, d := range []string{customRoot, outsideDir, etcDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outsideFile := filepath.Join(outsideDir, "escaped_utc")
	if err := os.WriteFile(outsideFile, mustReadHostUTCTZifDaemon19483(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(customRoot, "UTC")); err != nil {
		t.Fatal(err)
	}
	customLocaltime := filepath.Join(etcDir, "localtime")
	customTimezone := filepath.Join(etcDir, "timezone")
	if err := os.Symlink(wantNY, customLocaltime); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customTimezone, []byte("America/New_York\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	applyTimezonePaths("", customRoot, customLocaltime, customTimezone)
	if gotLink, err := os.Readlink(customLocaltime); err != nil || gotLink != wantNY {
		t.Fatalf("escaping UTC fallback mutated localtime to (%q, %v), want (%q, nil)", gotLink, err, wantNY)
	}
	if gotTZ, err := os.ReadFile(customTimezone); err != nil || string(gotTZ) != "America/New_York\n" {
		t.Fatalf("escaping UTC fallback mutated timezone to (%q, %v), want \"America/New_York\\n\"", string(gotTZ), err)
	}
	assertNoLeakedTemps19483(t, etcDir, "localtime", "timezone")

	// 8. Debian/Ubuntu Etc/UTC -> unset ("") converges once to UTC and is then
	// idempotent without rewriting either file.
	etcUTCTarget := filepath.Join(zoneinfoRoot, "Etc", "UTC")
	if err := os.Remove(ltPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(etcUTCTarget, ltPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tzPath, []byte("Etc/UTC\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	applyTimezonePaths("", zoneinfoRoot, ltPath, tzPath)
	if gotLink, err := os.Readlink(ltPath); err != nil || gotLink != wantUTC {
		t.Fatalf("Etc/UTC -> unset localtime = (%q, %v), want (%q, nil)", gotLink, err, wantUTC)
	}
	if gotTZ, err := os.ReadFile(tzPath); err != nil || string(gotTZ) != "UTC\n" {
		t.Fatalf("Etc/UTC -> unset timezone = (%q, %v), want \"UTC\\n\"", string(gotTZ), err)
	}
	linkInoBefore = pathInode19336(t, ltPath)
	tzInoBefore = pathInode19336(t, tzPath)
	applyTimezonePaths("", zoneinfoRoot, ltPath, tzPath)
	if got := pathInode19336(t, ltPath); got != linkInoBefore {
		t.Fatalf("repeat unset after Etc/UTC rewrote localtime (inode %d -> %d)", linkInoBefore, got)
	}
	if got := pathInode19336(t, tzPath); got != tzInoBefore {
		t.Fatalf("repeat unset after Etc/UTC rewrote timezone (inode %d -> %d)", tzInoBefore, got)
	}
	assertNoLeakedTemps19483(t, tmp, "localtime", "timezone")

	// 9. Production defaults recorded before TestMain redirect (#19084/#19336),
	// and Daemon.applyTimezone(nil) is a safe no-op that touches nothing.
	if got := productionStateDefaults19084["localtimePath"]; got != "/etc/localtime" {
		t.Fatalf("productionStateDefaults19084[localtimePath] = %q, want /etc/localtime", got)
	}
	if got := productionStateDefaults19084["timezoneFilePath"]; got != "/etc/timezone" {
		t.Fatalf("productionStateDefaults19084[timezoneFilePath] = %q, want /etc/timezone", got)
	}
	origLT, origTZ := localtimePath, timezoneFilePath
	t.Cleanup(func() { localtimePath, timezoneFilePath = origLT, origTZ })
	nilDir := t.TempDir()
	localtimePath = filepath.Join(nilDir, "localtime")
	timezoneFilePath = filepath.Join(nilDir, "timezone")
	(&Daemon{}).applyTimezone(nil)
	assertNoLeakedTemps19483(t, nilDir)

	(&Daemon{}).applyTimezone(&config.Config{})
	if gotLink, err := os.Readlink(localtimePath); err != nil || gotLink != wantUTC {
		t.Fatalf("applyTimezone(unset) redirected localtime = (%q, %v), want (%q, nil)", gotLink, err, wantUTC)
	}
	if gotTZ, err := os.ReadFile(timezoneFilePath); err != nil || string(gotTZ) != "UTC\n" {
		t.Fatalf("applyTimezone(unset) redirected timezone = (%q, %v), want \"UTC\\n\"", string(gotTZ), err)
	}
	assertNoLeakedTemps19483(t, nilDir, "localtime", "timezone")
}
