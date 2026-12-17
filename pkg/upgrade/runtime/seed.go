// Package runtime owns the FIRST-INSTALL seeding of the versioned runtime
// layout (#1964 mechanism A). On the very first `.deb` install there is no
// versioned rollback target, so the first or legacy-migration upgrade had
// PreviousVersion=="" and the cut hard-refused (or, worse, stopped a daemon
// it could not roll back). Seeding a real, immutable rollback target at
// install time closes that gap.
//
// Layout contract (plan §4): versions/<ver>/ and the `current` symlink are
// runtime state OWNED BY MAINTAINER SCRIPTS, never in dpkg's file list, so
// dpkg never clobbers a versioned rollback target. dpkg only ever writes
// /usr/local/share/xpf/staged/. After seeding, /usr/local/sbin/* resolve
// THROUGH versions/current.
//
// Seed runs from the .deb postinst on FIRST install ($2 empty), AFTER unpack
// (so the new binaries are on disk and runnable) but BEFORE #DEBHELPER#
// starts the unit — there is NO cut/verify/stop at install. The legacy
// upgrade-migration of a pre-fix host is a DIFFERENT mechanism (B), and is
// self-contained shell in debian/xpf.preinst because preinst runs BEFORE
// unpack, when the new xpfd binary is not yet on disk.
//
// Crash-safety: Seed is idempotent. A copy uses a .partial dir + atomic
// rename; the `current` symlink and each sbin link are repointed atomically
// (temp symlink + rename). A crash at any point re-runs Seed (postinst is
// re-run by apt) and converges to the same fully-seeded state without
// snapshotting a different version.
package runtime

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/upgrade"
	"github.com/psaab/xpf/pkg/upgrade/lock"
	"github.com/psaab/xpf/pkg/upgrade/manifest"
	"github.com/psaab/xpf/pkg/upgrade/stagedgen"
)

// Default layout, shared with pkg/upgrade. Overridable in Config for tests.
// Default layout paths are the SINGLE source of truth in pkg/upgrade; the
// runtime package references them (Copilot) so a future layout change updates
// both the cut machine and the first-install seed together.
const (
	defaultStagedDir    = upgrade.DefaultStagedDir
	defaultVersionsDir  = upgrade.DefaultVersionsDir
	defaultStagedGenDir = upgrade.DefaultStagedGenDir
	defaultSbinDir      = upgrade.DefaultSbinDir
	defaultJournalPath  = upgrade.DefaultJournalPath
	defaultBinaryFloor  = upgrade.DefaultBinaryFloorPath
	defaultLockPath     = lock.DefaultPath

	currentLink = "current"
)

// managedBins are the binaries copied into the version dir and linked from
// /usr/local/sbin. Derived from the single source of truth in
// pkg/upgrade/manifest (#1982): the cut machine (pkg/upgrade), this
// first-install seed, the maintainer scripts, and debian/rules all draw the
// managed-binary set from one place, and the manifest drift canary fails the
// suite if any shell site diverges. manifest.Names returns a fresh slice each
// call, so this package-level copy cannot mutate the SSOT.
var managedBins = manifest.Names()

// Config configures a Seed. Zero values fall back to the production layout.
type Config struct {
	StagedDir   string
	VersionsDir string
	// StagedGenDir is the staged-generation root (#1981 Option B). Seed
	// publishes an initial generation here so a first manual `xpfd upgrade`
	// has a pinned source.
	StagedGenDir string
	SbinDir      string
	// JournalPath is the upgrade journal path whose pinned SourceGeneration
	// is protected from staged-gen GC (#20478, mirroring publish-generation).
	JournalPath string
	// BinaryFloorPath is the binary anti-rollback floor checked before any
	// versioned-runtime or staged-gen mutation (#20478).
	BinaryFloorPath string
	// LockPath is the host-wide advisory upgrade lock path taken around the
	// entire seed/publish/GC sequence (#20478, stagedgen.Publish contract).
	LockPath string

	// Logf is an optional progress sink (defaults to no-op).
	Logf func(format string, args ...any)

	// version, when non-empty, overrides the version read from
	// `staged/xpfd version` (tests). Production leaves it empty.
	version string
	// packageVersion, when non-empty, overrides the installed Debian package
	// version used to identify the immutable staged generation (tests).
	packageVersion string
}

func (c *Config) withDefaults() {
	if c.StagedDir == "" {
		c.StagedDir = defaultStagedDir
	}
	if c.VersionsDir == "" {
		c.VersionsDir = defaultVersionsDir
	}
	if c.StagedGenDir == "" {
		c.StagedGenDir = defaultStagedGenDir
	}
	if c.SbinDir == "" {
		c.SbinDir = defaultSbinDir
	}
	if c.JournalPath == "" {
		c.JournalPath = defaultJournalPath
	}
	if c.BinaryFloorPath == "" {
		c.BinaryFloorPath = defaultBinaryFloor
	}
	if c.LockPath == "" {
		c.LockPath = defaultLockPath
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

// Seed performs the first-install seeding (mechanism A). It is safe to call
// when the layout is already (partially or fully) seeded: it never
// snapshots a different version, never clobbers an existing version dir, and
// always (idempotently) ensures `current` and the sbin links resolve
// through versions/<ver>.
//
// Steps (each idempotent and crash-safe):
//  1. read the staged version (validated as a safe single path segment).
//  2. copy staged/* -> versions/<ver>/ via a .partial dir + atomic rename;
//     an existing directory is adopted only when every managed file is
//     complete and byte-identical to staged/.
//  3. repoint versions/current -> <ver> (atomic).
//  4. repoint /usr/local/sbin/<bin> -> versions/current/<bin> (atomic).
func Seed(cfg Config) (err error) {
	cfg.withDefaults()
	logf := cfg.Logf

	ver := cfg.version
	if ver == "" {
		ver, err = stagedVersion(cfg.StagedDir)
		if err != nil {
			return fmt.Errorf("seed: read staged version: %w", err)
		}
	}
	if verr := upgrade.ValidateVersionSegment(ver); verr != nil {
		return fmt.Errorf("seed: staged version is not a safe path segment: %w", verr)
	}

	packageVersion := cfg.packageVersion
	if packageVersion == "" {
		output, err := exec.Command("dpkg-query", "-W", "-f=${Version}", "xpf").Output()
		if err != nil {
			return fmt.Errorf("seed: read installed Debian package version: %w", err)
		}
		packageVersion = strings.TrimSpace(string(output))
	}
	if err := upgrade.ValidateDebianPackageVersion(packageVersion); err != nil {
		return fmt.Errorf("seed: installed Debian package version is not orderable: %w", err)
	}

	// #20478: honor stagedgen.Publish's caller contract and serialize recovery
	// re-runs against concurrent cuts. Acquire the host-wide upgrade lock and
	// enforce the binary anti-rollback floor BEFORE any filesystem mutation.
	h, lerr := lock.AcquireAt(cfg.LockPath, "seed-runtime", ver)
	if lerr != nil {
		return fmt.Errorf("seed: acquire upgrade lock: %w", lerr)
	}
	defer func() { _ = h.Release() }()

	if err := upgrade.CheckBinaryFloorAt(cfg.BinaryFloorPath, packageVersion); err != nil {
		return fmt.Errorf("seed: %w", err)
	}

	if err := fsatomic.MkdirAllDurable(cfg.VersionsDir, 0o755); err != nil {
		return fmt.Errorf("seed: create versions dir: %w", err)
	}

	verDir := filepath.Join(cfg.VersionsDir, ver)
	if fi, statErr := os.Lstat(verDir); statErr == nil {
		// A pre-existing version dir may be a foreign or interrupted copy,
		// not a completed seed. Adopt it only when its lockstep binaries are
		// startable and every managed byte matches the fully-unpacked staged
		// payload. On failure the postinst keeps direct-staged links, rather
		// than switching current to a mixed or stale runtime.
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("seed: %s exists but is not a real directory "+
				"(corrupt runtime layout); refusing to seed through it", verDir)
		}
		if err := verifyVersionDirMatchesStaged(verDir, cfg.StagedDir); err != nil {
			return fmt.Errorf("seed: refusing to adopt existing version dir %s: %w", verDir, err)
		}
		logf("seed: version dir %s is complete and matches staged; resuming", verDir)
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("seed: stat version dir: %w", statErr)
	} else {
		if err := copyStagedToVersion(cfg.StagedDir, cfg.VersionsDir, verDir); err != nil {
			return err
		}
	}

	// 3. current -> <ver> (relative within VersionsDir). Always run: a crash
	//    after the copy but before the symlink must still complete on retry.
	if err := atomicRelSymlink(filepath.Join(cfg.VersionsDir, currentLink), ver); err != nil {
		return fmt.Errorf("seed: repoint current -> %s: %w", ver, err)
	}

	// 4. sbin/<bin> -> versions/current/<bin> (absolute). Always run for the
	//    same crash-safety reason. Pointing through `current` (not the
	//    concrete version dir) matches the cut-over flip layout so a later
	//    upgrade's flip is a no-op-shaped repoint of the same link.
	//
	//    #15240: foreign content the postinst moved aside or left
	//    untouched must survive the seed too. A symlink already pointing
	//    at our staged path or through versions/current is ours and is
	//    repointed idempotently; any other pre-existing entry (a foreign
	//    symlink, or a non-symlink that reappeared after the postinst
	//    cleared the name) belongs to the operator and is left exactly
	//    as found — repointing it would silently destroy admin-owned
	//    wiring under /usr/local/sbin, the same loss A57-04 reports
	//    through the shell loop. Absent names are created normally.
	if err := fsatomic.MkdirAllDurable(cfg.SbinDir, 0o755); err != nil {
		return fmt.Errorf("seed: create sbin dir: %w", err)
	}
	for _, b := range managedBins {
		link := filepath.Join(cfg.SbinDir, b)
		target := filepath.Join(cfg.VersionsDir, currentLink, b)
		if fi, lerr := os.Lstat(link); lerr == nil {
			stagedLink := filepath.Join(cfg.StagedDir, b)
			ours := false
			if fi.Mode()&os.ModeSymlink != 0 {
				if cur, rerr := os.Readlink(link); rerr == nil &&
					(cur == stagedLink || cur == target) {
					ours = true
				}
			}
			if !ours {
				logf("seed: preserving existing sbin %s (not an xpf-managed target); not replacing it", link)
				continue
			}
		} else if !os.IsNotExist(lerr) {
			return fmt.Errorf("seed: stat sbin %s: %w", b, lerr)
		}
		if err := atomicAbsSymlink(link, target); err != nil {
			return fmt.Errorf("seed: repoint sbin %s: %w", b, err)
		}
	}
	logf("seed: seeded versioned runtime %s (current + sbin resolve through versions/)", ver)

	// 5. Publish the FIRST staged generation (#1981 Option B) so a first manual
	//    `xpfd upgrade` has a pinned source even though first-install runs no
	//    cut. dpkg has finished unpacking staged/ before the postinst configure
	//    step runs, so this publishes a complete, single-generation source.
	//    Idempotent: a re-run publishes a fresh (distinct) generation and the
	//    GC keeps current + 1 prior. Best-effort idempotence aside, a publish
	//    FAILURE here is fatal to seeding (the caller falls back to legacy
	//    direct-staged links): a later cut then refuses safely with no source
	//    rather than reading torn staged/.
	sgCfg := stagedgen.Config{
		StagedDir:      cfg.StagedDir,
		Dir:            cfg.StagedGenDir,
		PackageVersion: packageVersion,
		Logf:           cfg.Logf,
	}
	if _, perr := sgCfg.Publish(); perr != nil {
		return fmt.Errorf("seed: publish initial staged generation: %w", perr)
	}
	// #20478: GC the staged-generation root with the SAME fail-closed journal
	// protection as `xpfd publish-generation` (#4876). docs/in-place-upgrade.md
	// directs operators to re-run `xpfd seed-runtime` for recovery on upgraded
	// hosts; passing GC(nil) could reap a crashed cut's pinned SourceGeneration
	// and brick resume. When the journal is unreadable/malformed, skip GC
	// fail-closed rather than guessing an empty protection set.
	pinned, jerr := upgrade.ReadJournalSourceGeneration(cfg.JournalPath)
	if jerr != nil {
		logf("seed: WARN read journal for GC protection: %v; skipping GC to avoid reaping a pinned generation", jerr)
	} else {
		protected := map[string]bool{}
		if pinned != "" {
			protected[pinned] = true
		}
		if gcErr := sgCfg.GC(protected); gcErr != nil {
			logf("seed: WARN staged-gen gc failed: %v", gcErr)
		}
	}
	logf("seed: published the initial staged generation")
	return nil
}

// copyStagedToVersion copies staged/* into a hidden .<ver>.partial dir under
// versionsDir (matching pkg/upgrade's reserved hidden namespace so seeding 1.0
// cannot collide with or erase an intact version named 1.0.partial, #20684),
// verifies the copied tree against the same lockstep/managed manifest rules
// enforced on adoption (#20677), fsyncs, and atomically renames to verDir.
func copyStagedToVersion(stagedDir, versionsDir, verDir string) error {
	partial := filepath.Join(versionsDir, "."+filepath.Base(verDir)+".partial")
	_ = os.RemoveAll(partial)
	if err := fsatomic.CopyTreeDurable(stagedDir, partial, fsatomic.CopyTreeOptions{}); err != nil {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("seed: copy staged -> partial: %w", err)
	}
	if err := verifyVersionDirMatchesStaged(partial, stagedDir); err != nil {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("seed: staged payload incomplete or invalid: %w", err)
	}
	if err := fsatomic.SyncDir(partial); err != nil {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("seed: fsync partial: %w", err)
	}
	if err := os.Rename(partial, verDir); err != nil {
		_ = os.RemoveAll(partial)
		return fmt.Errorf("seed: atomic rename partial -> version dir: %w", err)
	}
	if err := fsatomic.SyncDir(versionsDir); err != nil {
		return fmt.Errorf("seed: fsync versions dir after rename: %w", err)
	}
	return nil
}

// verifyVersionDirMatchesStaged adopts an existing seed directory only when
// its lockstep executables are present and every managed file is byte-identical
// to the staged source. This handles a completed copy after a crash, while
// refusing foreign, partial, or same-version-different-content directories.
func verifyVersionDirMatchesStaged(verDir, stagedDir string) error {
	for _, name := range manifest.LockstepNames() {
		path := filepath.Join(verDir, name)
		fi, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("lockstep binary %s is missing: %w", name, err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			return fmt.Errorf("lockstep binary %s is not a regular executable", name)
		}
	}
	for _, name := range managedBins {
		stagedPath := filepath.Join(stagedDir, name)
		versionPath := filepath.Join(verDir, name)
		stagedDigest, err := regularFileSHA256(stagedPath)
		if err != nil {
			return fmt.Errorf("inspect staged binary %s: %w", name, err)
		}
		versionDigest, err := regularFileSHA256(versionPath)
		if err != nil {
			return fmt.Errorf("inspect versioned binary %s: %w", name, err)
		}
		if stagedDigest != versionDigest {
			return fmt.Errorf("managed binary %s differs from staged source", name)
		}
	}
	return nil
}

func regularFileSHA256(path string) ([sha256.Size]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if !fi.Mode().IsRegular() {
		return [sha256.Size]byte{}, fmt.Errorf("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [sha256.Size]byte{}, err
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum, nil
}

// stagedVersion runs `<staged>/xpfd version` and returns the version token.
// Output shape: "xpfd <version> (commit <c>, built <t>)".
//
// It hard-fails an unrecognized output format instead of returning the raw
// trimmed output (#1967 C1 parity with realSystem.BinaryVersion): a corrupt
// binary or a benign `version`-format drift must NOT seed versions/<token>
// by a wrong-shaped string. The caller (Seed) additionally validates the
// returned token via upgrade.ValidateVersionSegment, so the two readers keep
// the same package-wide invariant.
func stagedVersion(stagedDir string) (string, error) {
	bin := filepath.Join(stagedDir, "xpfd")
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		return "", fmt.Errorf("%s version: %w", bin, err)
	}
	fields := strings.Fields(string(out))
	if len(fields) >= 2 && fields[0] == "xpfd" {
		return fields[1], nil
	}
	return "", fmt.Errorf("%s version: unrecognized output format "+
		"(want \"xpfd <version> ...\"): %q", bin, strings.TrimSpace(string(out)))
}

// atomicRelSymlink atomically points link at a RELATIVE target (basename in
// the same dir, e.g. current -> <ver>) via temp+rename, then fsyncs the dir.
func atomicRelSymlink(link, relTarget string) error {
	return atomicSymlink(link, relTarget)
}

// atomicAbsSymlink atomically points link at an ABSOLUTE target.
func atomicAbsSymlink(link, absTarget string) error {
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return err
	}
	return atomicSymlink(link, absTarget)
}

func atomicSymlink(link, target string) error {
	dir := filepath.Dir(link)
	tmp := filepath.Join(dir, "."+filepath.Base(link)+".tmp")
	// RemoveAll, not Remove (Copilot): a stale DIRECTORY at the temp path
	// (manual intervention / a previous failed run) makes os.Remove fail and
	// the subsequent Symlink fail EEXIST, breaking the idempotent/crash-safe
	// seed and forcing an unnecessary legacy fallback. Matches the maintainer
	// scripts' `rm -rf "$link.tmp"`.
	_ = os.RemoveAll(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return fmt.Errorf("create temp symlink: %w", err)
	}
	if err := os.Rename(tmp, link); err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("rename symlink into place: %w", err)
	}
	if err := fsatomic.SyncDir(dir); err != nil {
		return fmt.Errorf("fsync symlink dir: %w", err)
	}
	return nil
}
