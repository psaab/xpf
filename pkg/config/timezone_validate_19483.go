package config

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// defaultZoneinfoRoot is the host IANA tzdata directory tree used by both
// Linux /etc/localtime symlinks (pkg/daemon/daemon_timezone_19483.go) and Go's
// time.LoadLocation on Debian.
const defaultZoneinfoRoot = "/usr/share/zoneinfo"

// maxZoneinfoSymlinkHops bounds iterative symlink traversal within a zoneinfo
// root (matching Linux SYMLOOP_MAX / MAXSYMLINKS) so symlink loops fail cleanly.
const maxZoneinfoSymlinkHops = 40

// maxTZifBytes bounds a zoneinfo file read (real compiled TZif files are a few
// kilobytes; 1 MiB prevents memory amplification on a tampered file).
const maxTZifBytes = 1 << 20

// junosGMTOffsetRE matches bare Junos fixed-offset spellings such as `GMT+2`,
// `GMT-5`, or `GMT0` (it deliberately does NOT match bare `GMT`). Modern
// Debian tzdata places fixed offsets under `Etc/GMT+2`, `Etc/GMT-5`,
// `Etc/GMT0`, and POSIX/Etc signs are inverted relative to ISO-8601
// (`Etc/GMT+2` is UTC-2). Checking this BEFORE the filesystem lookup ensures
// bare Junos offsets are refused deterministically even on hosts with
// `tzdata-legacy` installed rather than silently behaving differently across
// hosts (#19483).
var junosGMTOffsetRE = regexp.MustCompile(`^GMT([+-][0-9]+|0)$`)

// tzifMagic is the 4-byte RFC 8536 TZif file header shared by every compiled
// IANA zoneinfo file.
const tzifMagic = "TZif"

func pathWithinRoot(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// resolveZoneinfoPathInRoot walks raw component-by-component under root,
// resolving every symlink hop iteratively (bounded by maxZoneinfoSymlinkHops)
// and verifying that EVERY intermediate path and EVERY symlink target stays
// strictly inside root. That prevents multi-hop or bounce-back symlinks (such
// as `Bounce -> ../outside/link -> ../zoneinfo/Region/Good`) from leaving the
// zoneinfo tree even temporarily.
func resolveZoneinfoPathInRoot(root, raw string) (string, error) {
	cleanRoot := filepath.Clean(root)
	resolvedRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		return "", fmt.Errorf("zoneinfo root %s unavailable: %w", root, err)
	}

	parts := strings.Split(raw, "/")
	curr := resolvedRoot
	hops := 0
	for len(parts) > 0 {
		seg := parts[0]
		parts = parts[1:]
		if seg == "" || seg == "." {
			continue
		}
		next := filepath.Join(curr, seg)
		if !pathWithinRoot(resolvedRoot, next) {
			return "", fmt.Errorf("path escapes zoneinfo root %s", root)
		}
		fi, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxZoneinfoSymlinkHops {
				return "", fmt.Errorf("too many symlink hops (> %d)", maxZoneinfoSymlinkHops)
			}
			link, err := os.Readlink(next)
			if err != nil {
				return "", err
			}
			var target string
			if filepath.IsAbs(link) {
				target = filepath.Clean(link)
				if !pathWithinRoot(resolvedRoot, target) {
					if cleanRoot != resolvedRoot && pathWithinRoot(cleanRoot, target) {
						relFromClean, relErr := filepath.Rel(cleanRoot, target)
						if relErr != nil {
							return "", fmt.Errorf("symlink target %q escapes zoneinfo root %s", link, root)
						}
						target = filepath.Join(resolvedRoot, relFromClean)
					} else {
						return "", fmt.Errorf("symlink target %q escapes zoneinfo root %s", link, root)
					}
				}
			} else {
				target = filepath.Clean(filepath.Join(filepath.Dir(next), link))
				if !pathWithinRoot(resolvedRoot, target) {
					return "", fmt.Errorf("symlink target %q escapes zoneinfo root %s", link, root)
				}
			}
			rel, err := filepath.Rel(resolvedRoot, target)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return "", fmt.Errorf("symlink target %q escapes zoneinfo root %s", link, root)
			}
			// Re-queue target segments ahead of any remaining segments so every
			// component of the resolved link target is also Lstat-checked.
			linkParts := strings.Split(filepath.ToSlash(rel), "/")
			parts = append(linkParts, parts...)
			curr = resolvedRoot
			continue
		}
		curr = next
	}
	if !pathWithinRoot(resolvedRoot, curr) {
		return "", fmt.Errorf("resolved path escapes zoneinfo root %s", root)
	}
	return curr, nil
}

// validateZoneinfoFileInRoot resolves raw within root, opens the final target
// once with O_NOFOLLOW|O_NONBLOCK, checks f.Stat() for a regular non-directory
// file, reads bounded bytes, verifies the TZif magic and full
// time.LoadLocationFromTZData parse, and (on defaultZoneinfoRoot) confirms
// time.LoadLocation(raw) parity.
func validateZoneinfoFileInRoot(root, raw string) error {
	resolvedTarget, err := resolveZoneinfoPathInRoot(root, raw)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(resolvedTarget, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("names a zoneinfo directory, not a time-zone file")
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("is not a regular zoneinfo file")
	}

	data, err := io.ReadAll(io.LimitReader(f, maxTZifBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxTZifBytes {
		return fmt.Errorf("zoneinfo file exceeds %d bytes", maxTZifBytes)
	}
	if len(data) < len(tzifMagic) || string(data[:len(tzifMagic)]) != tzifMagic {
		return fmt.Errorf("not a valid TZif zoneinfo file")
	}
	if _, err := time.LoadLocationFromTZData(raw, data); err != nil {
		return fmt.Errorf("invalid TZif data: %w", err)
	}
	if root == defaultZoneinfoRoot {
		if _, err := time.LoadLocation(raw); err != nil {
			return fmt.Errorf("time.LoadLocation failed: %w", err)
		}
	}
	return nil
}

// ValidateTimeZoneInRoot is the single canonical validator for `system
// time-zone` against a zoneinfo directory tree `root`, shared by commit-time
// schema/compiler checks (`ValidateTimeZone`), daemon host application
// (`applyTimezonePaths`), and policy scheduler location loading (#5011,
// #19483).
func ValidateTimeZoneInRoot(root, raw string) error {
	if raw == "" {
		return fmt.Errorf("missing value (expected a time zone, e.g. UTC or America/Los_Angeles)")
	}
	if len(raw) > maxTimeZoneLen {
		return fmt.Errorf("time-zone %q exceeds %d octets", raw, maxTimeZoneLen)
	}
	segments := strings.Split(raw, "/")
	for _, seg := range segments {
		if !zoneNameSegmentRE.MatchString(seg) {
			return fmt.Errorf("invalid time-zone %q: segment %q must be a zoneinfo name "+
				"component (a letter or digit followed by letters, digits, or _ + - ; no "+
				"'.', '..', '/', whitespace, or control characters)", raw, seg)
		}
	}

	// Reject reserved Go/OS/tzcode non-IANA names before touching the tree.
	switch raw {
	case "Local":
		return fmt.Errorf("invalid time-zone %q: %q is Go's process-local sentinel, not an "+
			"IANA zoneinfo name (use an explicit IANA zone such as UTC or America/Los_Angeles)", raw, raw)
	case "localtime":
		return fmt.Errorf("invalid time-zone %q: %q aliases host /etc/localtime rather than an "+
			"IANA zoneinfo file (use an explicit IANA zone such as UTC or America/Los_Angeles)", raw, raw)
	case "posixrules":
		return fmt.Errorf("invalid time-zone %q: %q is an internal tzcode rule file, not an "+
			"IANA time zone", raw, raw)
	case "Factory":
		return fmt.Errorf("invalid time-zone %q: %q is the tzcode placeholder sentinel, not an "+
			"operational IANA time zone", raw, raw)
	}
	if segments[0] == "posix" || segments[0] == "right" {
		return fmt.Errorf("invalid time-zone %q: tzcode internal namespace %q is not an "+
			"operational IANA time zone (omit the %q prefix)", raw, segments[0], segments[0]+"/")
	}

	// Explicitly refuse bare Junos fixed-offset forms (GMT+N, GMT-N, GMT0)
	// BEFORE checking root so the refusal is deterministic even when a host
	// has tzdata-legacy installed. Bare "GMT" does not match and remains valid.
	if junosGMTOffsetRE.MatchString(raw) {
		candidate := "Etc/" + raw
		if validateZoneinfoFileInRoot(root, candidate) == nil {
			return fmt.Errorf("invalid time-zone %q: Junos fixed-offset forms are not mapped "+
				"automatically; use the IANA zoneinfo name %q instead (note POSIX/Etc sign "+
				"inversion: Etc/GMT+N is UTC-N and Etc/GMT-N is UTC+N)", raw, candidate)
		}
		return fmt.Errorf("invalid time-zone %q: not a resolvable IANA time zone", raw)
	}

	if err := validateZoneinfoFileInRoot(root, raw); err != nil {
		return fmt.Errorf("invalid time-zone %q: not a resolvable IANA time zone (%v)", raw, err)
	}
	return nil
}

// systemTimeZoneDiagnostic returns a diagnostic when cfg.System.TimeZone is
// non-empty and fails ValidateTimeZone, or "" when empty or valid. When
// cfg.Schedulers is non-empty, it explicitly names the runtime fail-closed
// impact on scheduled policies (#19483, #13919).
func systemTimeZoneDiagnostic(cfg *Config) string {
	if cfg == nil || cfg.System.TimeZone == "" {
		return ""
	}
	err := ValidateTimeZone(cfg.System.TimeZone)
	if err == nil {
		return ""
	}
	if len(cfg.Schedulers) > 0 {
		return fmt.Sprintf(
			"system time-zone %q: %v; host timezone will not be updated and all %d "+
				"configured scheduler(s) will fail closed (scheduled permit policies "+
				"inactive, scheduled deny/reject policies eligible) until corrected",
			cfg.System.TimeZone, err, len(cfg.Schedulers))
	}
	return fmt.Sprintf(
		"system time-zone %q: %v; host timezone will not be updated until corrected",
		cfg.System.TimeZone, err)
}
