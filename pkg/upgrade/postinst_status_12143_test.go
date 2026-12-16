package upgrade

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeBinaryUpgradeStatus12143(t *testing.T, path string) {
	t.Helper()
	data := "format=1\n" +
		"staged_version=v2\n" +
		"running_version=v1\n" +
		"reason=cut-failed\n" +
		"recovery=xpfd upgrade\n" +
		"recorded_at=2026-10-08T12:00:00Z\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatalf("write binary-upgrade status: %v", err)
	}
}

func TestBinaryUpgradeStatusRendersStagedRunningSkew12143(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade-deferred")
	writeBinaryUpgradeStatus12143(t, path)

	status := ReadBinaryUpgradeStatus(path)
	if status.ReadErr != nil {
		t.Fatalf("ReadBinaryUpgradeStatus: %v", status.ReadErr)
	}
	if !status.Recorded || status.StagedVersion != "v2" || status.RunningVersion != "v1" {
		t.Fatalf("status = %+v, want recorded staged v2 / running v1", status)
	}
	if status.Reason != "cut-failed" || status.Recovery != "xpfd upgrade" {
		t.Fatalf("status reason/recovery = %q / %q", status.Reason, status.Recovery)
	}
	if want := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC); !status.RecordedAt.Equal(want) {
		t.Errorf("RecordedAt = %s, want %s", status.RecordedAt, want)
	}

	var rendered bytes.Buffer
	RenderBinaryUpgradeStatus(&rendered, status)
	for _, want := range []string{
		"Pending:        yes — staged v2, running v1",
		"Failure:        cut-failed",
		"Recovery:       xpfd upgrade",
	} {
		if !strings.Contains(rendered.String(), want) {
			t.Errorf("status output missing %q:\n%s", want, rendered.String())
		}
	}
}

func TestBinaryUpgradeStatusDistinguishesMissingFromUnreadable12143(t *testing.T) {
	missing := ReadBinaryUpgradeStatus(filepath.Join(t.TempDir(), "absent"))
	if missing.ReadErr != nil || missing.Recorded {
		t.Fatalf("missing status = %+v, want ordinary no-pending state", missing)
	}

	path := filepath.Join(t.TempDir(), "upgrade-deferred")
	if err := os.WriteFile(path, []byte("format=1\nreason=cut-failed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	malformed := ReadBinaryUpgradeStatus(path)
	if malformed.ReadErr == nil || malformed.Recorded {
		t.Fatalf("malformed status = %+v, want a visible read error, not no-pending", malformed)
	}
	var rendered bytes.Buffer
	RenderBinaryUpgradeStatus(&rendered, malformed)
	if !strings.Contains(rendered.String(), "WARNING: could not read durable postinst status") {
		t.Errorf("unreadable status was not surfaced:\n%s", rendered.String())
	}
}

func TestBinaryUpgradeStatusUnreadableFallbackNeverLooksClean12143(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "upgrade-deferred")
	fallback := filepath.Join(dir, "upgrade-deferred-unreadable")
	if err := os.WriteFile(fallback, []byte("status=unreadable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, durableExists := range []bool{false, true} {
		if durableExists {
			writeBinaryUpgradeStatus12143(t, path)
		} else if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		status := readBinaryUpgradeStatus(path, fallback)
		if status.ReadErr == nil || status.Recorded {
			t.Fatalf("durableExists=%v: status = %+v, want unreadable/unknown", durableExists, status)
		}
	}
}

func TestBinaryUpgradeStatusAcceptsPostinstTimestampFallback12143(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade-deferred")
	data := "format=1\n" +
		"staged_version=v2\n" +
		"running_version=v1\n" +
		"reason=cut-failed\n" +
		"recovery=xpfd upgrade\n" +
		"recorded_at=1970-01-01T00:00:00Z\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	status := ReadBinaryUpgradeStatus(path)
	if status.ReadErr != nil || !status.Recorded {
		t.Fatalf("fallback timestamp record = %+v, want accepted status", status)
	}
	if want := time.Unix(0, 0).UTC(); !status.RecordedAt.Equal(want) {
		t.Errorf("RecordedAt = %s, want %s", status.RecordedAt, want)
	}
}

// #20393: the fail-closed unreadable-status marker must NOT live inside dpkg's
// private infodb (/var/lib/dpkg/info), where dpkg reaps <pkg>.<type> files on
// the next unpack or remove, and the Go constant must stay in parity with both
// debian/xpf.postinst and debian/xpf.postrm.
func TestBinaryUpgradeStatusUnreadablePathOutsideDpkgInfodb20393(t *testing.T) {
	if strings.HasPrefix(filepath.Clean(DefaultBinaryUpgradeStatusUnreadablePath), "/var/lib/dpkg/info") {
		t.Fatalf("DefaultBinaryUpgradeStatusUnreadablePath = %q must not live inside /var/lib/dpkg/info", DefaultBinaryUpgradeStatusUnreadablePath)
	}
	if filepath.Dir(DefaultBinaryUpgradeStatusUnreadablePath) == filepath.Dir(DefaultBinaryUpgradeStatusPath) {
		t.Fatalf("DefaultBinaryUpgradeStatusUnreadablePath (%q) should stay outside primary status dir (%q) so it remains writable when the primary status dir is unwritable",
			DefaultBinaryUpgradeStatusUnreadablePath, filepath.Dir(DefaultBinaryUpgradeStatusPath))
	}
	wantLine := `XPF_UPGRADE_STATUS_UNREADABLE="${DPKG_ROOT:-}` + DefaultBinaryUpgradeStatusUnreadablePath + `"`
	for _, script := range []string{"../../debian/xpf.postinst", "../../debian/xpf.postrm"} {
		data, err := os.ReadFile(script)
		if err != nil {
			t.Fatalf("read %s: %v", script, err)
		}
		found := false
		for _, line := range strings.Split(string(data), "\n") {
			if line == wantLine {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s missing exact marker assignment %s", script, wantLine)
		}
	}
}

// #20566: ReadBinaryUpgradeStatus must honor the test seam (never consulting
// the host marker path during tests), and ClearBinaryUpgradeStatusIfCurrent
// must preserve the fail-closed unreadable marker rather than deleting it.
func TestBinaryUpgradeStatusReadUsesSeamAndClearPreservesUnreadableMarker20566(t *testing.T) {
	dir := t.TempDir()
	statusPath := filepath.Join(dir, "upgrade-deferred")
	markerPath := filepath.Join(dir, "upgrade-deferred-unreadable")

	prevMarker := binaryUpgradeStatusUnreadablePath
	binaryUpgradeStatusUnreadablePath = markerPath
	t.Cleanup(func() { binaryUpgradeStatusUnreadablePath = prevMarker })

	writeBinaryUpgradeStatus12143(t, statusPath)
	if err := os.WriteFile(markerPath, []byte("status=unreadable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ReadBinaryUpgradeStatus(statusPath); got.ReadErr == nil || got.Recorded {
		t.Fatalf("ReadBinaryUpgradeStatus with scratch marker = %+v, want fail-closed ReadErr", got)
	}

	fs := newFakeSystem(t, "v2")
	r, _ := testEnv(t, fs)
	cleared, err := r.ClearBinaryUpgradeStatusIfCurrent(statusPath, CommittedCut{version: "v2"})
	if err == nil || cleared || !strings.Contains(err.Error(), markerPath) {
		t.Fatalf("ClearBinaryUpgradeStatusIfCurrent = (cleared=%t, err=%v), want (false, marker error naming %s)", cleared, err, markerPath)
	}
	if _, statErr := os.Stat(markerPath); statErr != nil {
		t.Fatalf("fail-closed unreadable marker was deleted: %v", statErr)
	}
}
