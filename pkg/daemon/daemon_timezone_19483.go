package daemon

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// zoneinfoTargetUnder builds the /etc/localtime symlink target under root
// after enforcing the single canonical config.ValidateTimeZoneInRoot gate
// (#5011, #19483). Commit validation, daemon apply, and policy scheduler
// location resolution therefore agree on the exact same grammar, reserved
// exclusions, symlink containment, regular-file check, and TZif parse.
func zoneinfoTargetUnder(root, tz string) (string, error) {
	if err := config.ValidateTimeZoneInRoot(root, tz); err != nil {
		return "", err
	}
	return filepath.Join(root, tz), nil
}

// replaceSymlinkAtomic atomically points linkPath at target by creating a
// unique temporary symlink in linkPath's parent directory, renaming it over
// linkPath (replacing either an existing symlink or regular file without an
// ENOENT window and preserving the prior link on failure), and fsyncing the
// parent directory (#19483, #9057).
func replaceSymlinkAtomic(target, linkPath string) error {
	dir := filepath.Dir(linkPath)
	prefix := fsatomic.TempPrefix(linkPath)
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generate temp symlink name: %w", err)
	}
	tmpLink := filepath.Join(dir, fmt.Sprintf("%s%x", prefix, rnd))
	if err := os.Symlink(target, tmpLink); err != nil {
		return fmt.Errorf("create temp symlink: %w", err)
	}
	if err := os.Rename(tmpLink, linkPath); err != nil {
		_ = os.Remove(tmpLink)
		return fmt.Errorf("rename symlink into place: %w", err)
	}
	if err := fsatomic.SyncDir(dir); err != nil {
		return fmt.Errorf("fsync symlink dir: %w", err)
	}
	return nil
}

// defaultSystemTimeZone is the deterministic fallback applied to both host
// timezone files and the policy scheduler when `system time-zone` is unset
// (#19336).
const defaultSystemTimeZone = "UTC"

// applyTimezonePaths applies tz against root, localtimePath, and
// timezoneFilePath with the #1916 crash-safe split, #5011/#19483 canonical
// zoneinfo gate, and atomic /etc/localtime symlink replacement. An empty tz
// resets the host timezone to defaultSystemTimeZone ("UTC") so deleting
// `system time-zone` does not leave /etc/localtime stuck on a prior zone
// (#19336).
func applyTimezonePaths(tz, root, localtimePath, timezoneFilePath string) {
	if tz == "" {
		tz = defaultSystemTimeZone
	}

	target, err := zoneinfoTargetUnder(root, tz)
	if err != nil {
		slog.Warn("invalid timezone", "timezone", tz, "err", err)
		return
	}

	// #1916 Step 2b r4 case-split: only touch /etc/localtime when the symlink
	// target differs, and always repair /etc/timezone when its content differs.
	current, _ := os.Readlink(localtimePath)
	tzContent := tz + "\n"
	tzCurrent, _ := os.ReadFile(timezoneFilePath)
	tzMatches := string(tzCurrent) == tzContent

	// Case 1: both pieces already correct -> nothing to do.
	if current == target && tzMatches {
		return
	}

	// Case 2: atomically swap /etc/localtime only when its target differs.
	if current != target {
		if err := replaceSymlinkAtomic(target, localtimePath); err != nil {
			slog.Warn("failed to set timezone", "timezone", tz, "err", err)
			return
		}
	}

	// Case 3: always write /etc/timezone atomically whenever its content
	// differs, including when the symlink was already correct.
	if !tzMatches {
		if err := fsatomic.WriteFileAtomic(timezoneFilePath, []byte(tzContent), 0644); err != nil {
			slog.Warn("failed to write /etc/timezone", "timezone", tz, "err", err)
			return
		}
	}
	slog.Info("timezone set", "timezone", tz)
}
