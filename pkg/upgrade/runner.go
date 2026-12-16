package upgrade

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/upgrade/lock"
	"github.com/psaab/xpf/pkg/upgrade/manifest"
	"github.com/psaab/xpf/pkg/upgrade/stagedgen"
)

// lockHandle is the host-wide advisory lock surface used by the upgrade
// runner. acquireUpgradeLock is indirected through a package var so tests
// can substitute a fake that records acquire/release ordering and can be
// forced busy (#1965). Production calls lock.Acquire.
type lockHandle interface{ Release() error }

var acquireUpgradeLock = func(subcommand, target string) (lockHandle, error) {
	return lock.Acquire(subcommand, target)
}

// Default filesystem layout (plan §6.1). Overridable in Config for tests.
const (
	DefaultStagedDir    = "/usr/local/share/xpf/staged"
	DefaultVersionsDir  = "/var/lib/xpf/versions"
	DefaultStagedGenDir = stagedgen.DefaultDir
	DefaultSbinDir      = "/usr/local/sbin"
	DefaultConfigDBDir  = "/etc/xpf/.configdb"
	DefaultJournalPath  = "/var/lib/xpf/upgrade.state"
	DefaultUnit         = "xpfd"

	// DefaultNodeIDFile is the install-time-stable cluster-identity marker.
	// Its PRESENCE (independent of content) marks a node as HA-managed — the
	// same signal the daemon keys its HA boot class on (pkg/daemon
	// hasNodeIDFile). A clustered node MUST be upgraded via the coordinated
	// rolling driver (RunRolling); the uncoordinated standalone
	// STOP->FLIP->START cut is refused pre-STOP when this file is present
	// (#5284). pkg/daemon imports pkg/upgrade, so pkg/upgrade cannot import
	// pkg/daemon's nodeIDFile constant without a cycle — the path literal is
	// duplicated here on purpose (both point at /etc/xpf/node-id).
	DefaultNodeIDFile = "/etc/xpf/node-id"

	// currentLink is the bookkeeping pointer inside VersionsDir.
	currentLink = "current"

	// retainVersions is N in the N=3 retention policy. The running version
	// and its immediate predecessor are NEVER GC'd regardless of N.
	retainVersions = 3

	// partialPrefix marks an in-progress version copy. A stray
	// .<ver>.partial dir is always safe to delete on re-run.
	partialPrefix = "."
	partialSuffix = ".partial"
)

// managedBins are the binaries copied into each version dir and linked
// from /usr/local/sbin. xpfd and xpf-userspace-dp are the matched set cut
// in lockstep; cli and xpf-day0-config are operator tools. The list is
// derived from the single source of truth in pkg/upgrade/manifest (#1982) so
// the cut machine, the first-install seed, the maintainer scripts, and
// debian/rules can never silently drift (the manifest drift canary enforces
// the shell sites). manifest.Names returns a fresh slice, so package-level
// mutation here cannot leak back into the SSOT.
var managedBins = manifest.Names()

// System abstracts the OS / systemd / clock surface so the state machine
// is unit-testable without a live host. The production implementation is
// realSystem (system_linux.go).
type System interface {
	// StopUnit stops the given systemd unit and waits for it to be
	// inactive.
	StopUnit(unit string) error
	// StartUnit starts the given systemd unit.
	StartUnit(unit string) error
	// UnitActive reports whether the given systemd unit is currently active.
	// Used by pre-STOP guards (Options.RequireUnitActive, #19531) so an
	// automated postinst cut never starts an administratively stopped/disabled
	// daemon.
	UnitActive(unit string) (bool, error)
	// DaemonReload runs `systemctl daemon-reload`.
	DaemonReload() error
	// WriteUnitDropin writes (atomically) a drop-in for unit that pins
	// ExecStart/ExecStartPre to the concrete versioned xpfd path, then the
	// caller must DaemonReload. content is the full drop-in file body.
	WriteUnitDropin(unit, name, content string) error
	// UnitExecStart returns systemd's loaded ExecStart for unit. STOPPED-resume
	// pairs it with RunningUnitExe: this identifies a 6a-only flip where current
	// names the target but the old ExecStart is still loaded, and a successful
	// 6c reload that left an already-running old process untouched. It returns
	// systemd's rendered property value, not the drop-in file on disk.
	UnitExecStart(unit string) (string, error)
	// RunningUnitExe returns the executable resolved for the unit's MainPID,
	// or an empty string when the unit has no MainPID. A successful reload
	// changes loaded ExecStart but does not replace an already-running old
	// daemon, so STOPPED recovery checks both signals.
	RunningUnitExe(unit string) (string, error)
	// FreeBytes reports available bytes on the filesystem backing path.
	FreeBytes(path string) (uint64, error)
	// VerifyDataplane runs `<bin> verify-dataplane` and reports whether it
	// PASSED. `verify-dataplane` loads the embedded shim against anonymous
	// maps, reads live pins for ABI compatibility, and writes nothing. A
	// REJECT (exit 3) returns (false, nil); any other failure returns an error.
	VerifyDataplane(bin string) (bool, error)
	// BinaryVersion runs `<bin> version` and returns the version token.
	BinaryVersion(bin string) (string, error)
	// EnvelopeReaderVersion runs the target binary's pure
	// `--capability-check` probe and returns the envelope format major it can
	// read. It MUST NOT start a daemon or mutate runtime state.
	EnvelopeReaderVersion(bin string) (int, error)
	// SupportsVerifyDataplaneBoot runs the target binary's pure
	// `--capability-check` probe (#19418) and reports whether it advertises
	// `verify-dataplane-boot=1`. A valid probe response without that key
	// (pre-#19418 binaries) returns (false, nil); an exec error or malformed
	// probe output returns a non-nil error.
	SupportsVerifyDataplaneBoot(bin string) (bool, error)
	// ReleaseUnsupportedBootBarriers removes any standing boot-barrier nftables
	// table (`xpf_input_barrier`, `xpf_transit_barrier`) that targetBin
	// positively reports as `xpfd: unknown command "<verb>"` (#19403), so a
	// rollback to a pre-barrier daemon never leaves an unremovable DROP table
	// standing in the kernel.
	ReleaseUnsupportedBootBarriers(targetBin string) error
	// ProtocolVersions runs the target binary's pure `protocol-versions`
	// probe (#14991) and parses its HA / session-sync protocol constants.
	// It MUST NOT start a daemon or mutate runtime state. A malformed or
	// incomplete probe fails closed (error), never a partial verdict.
	ProtocolVersions(bin string) (*ImageVersions, error)
	// HelperHealthy reports whether the running daemon's helper is healthy
	// and reports the expected version within the deadline.
	HelperHealthy(expectVersion string, deadline time.Duration) error
	// Now returns the current time.
	Now() time.Time
}

// Config configures a Runner.
type Config struct {
	StagedDir   string
	VersionsDir string
	// StagedGenDir is the staged-generation root (#1981 Option B). The cut
	// copies from staged-gen/<SourceGeneration> here, NEVER from live
	// StagedDir, closing the dpkg-unpack torn-read window.
	StagedGenDir string
	SbinDir      string
	ConfigDBDir  string
	JournalPath  string
	// BinaryFloorPath is the durable anti-rollback high-water mark for the
	// binary channel. Defaults to /var/lib/xpf/binary-floor.
	BinaryFloorPath string
	Unit            string
	// RejoinDeadline bounds the HA rolling rejoin wait, including inbound
	// session-sync bulk prime. Zero uses DefaultRejoinDeadline.
	RejoinDeadline time.Duration
	// NodeIDPath is the cluster-identity marker file (#5284). Its PRESENCE
	// gates the uncoordinated standalone cut: a clustered node must be
	// upgraded via RunRolling, so Runner.Run refuses the standalone
	// STOP->FLIP->START flow (pre-STOP) when this file exists and the caller
	// is not the rolling driver. Overridable for tests; defaults to
	// DefaultNodeIDFile.
	NodeIDPath string

	// DiskMarginBytes is the headroom required on /var beyond the staged
	// size + DB snapshot size in PREFLIGHT.
	DiskMarginBytes uint64

	// StartHealthDeadline bounds the post-start helper-health wait before
	// auto-rollback (standalone) fires.
	StartHealthDeadline time.Duration

	// Sys is the OS/systemd surface. Required.
	Sys System

	// Logf is an optional structured progress sink (defaults to no-op).
	Logf func(format string, args ...any)
}

// DefaultStartHealthDeadline is the default post-start helper-health deadline
// before auto-rollback (#20563).
const DefaultStartHealthDeadline = 30 * time.Second

// MinStartHealthDeadline is the smallest --health-deadline the CLI accepts
// (#20563). A smaller bound cannot cover systemd unit activation plus helper
// startup and control-socket arming, so it would auto-roll back a healthy cut
// and fail rollback health on the same deadline, stranding a ROLLINGBACK
// journal.
const MinStartHealthDeadline = 5 * time.Second

// checkStartHealthDeadline refuses a negative StartHealthDeadline before any
// lock acquisition, journal mutation, or STOP. The CLI also enforces
// MinStartHealthDeadline at parse time; this guards programmatic callers
// without breaking short positive test deadlines.
func (c Config) checkStartHealthDeadline(what string) error {
	if c.StartHealthDeadline < 0 {
		return fmt.Errorf("%s: start health deadline %s is negative; refusing before any cut", what, c.StartHealthDeadline)
	}
	return nil
}

func (c *Config) withDefaults() {
	if c.StagedDir == "" {
		c.StagedDir = DefaultStagedDir
	}
	if c.VersionsDir == "" {
		c.VersionsDir = DefaultVersionsDir
	}
	if c.StagedGenDir == "" {
		c.StagedGenDir = DefaultStagedGenDir
	}
	if c.SbinDir == "" {
		c.SbinDir = DefaultSbinDir
	}
	if c.ConfigDBDir == "" {
		c.ConfigDBDir = DefaultConfigDBDir
	}
	if c.JournalPath == "" {
		c.JournalPath = DefaultJournalPath
	}
	if c.BinaryFloorPath == "" {
		c.BinaryFloorPath = DefaultBinaryFloorPath
	}
	if c.Unit == "" {
		c.Unit = DefaultUnit
	}
	if c.RejoinDeadline == 0 {
		c.RejoinDeadline = DefaultRejoinDeadline
	}
	if c.NodeIDPath == "" {
		c.NodeIDPath = DefaultNodeIDFile
	}
	if c.DiskMarginBytes == 0 {
		c.DiskMarginBytes = 64 << 20 // 64 MiB headroom
	}
	if c.StartHealthDeadline == 0 {
		c.StartHealthDeadline = DefaultStartHealthDeadline
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

// CommittedCut is evidence from one Runner invocation that a version reached
// COMMIT after passing the target-version health check. Its private generation
// binds supersession evidence to the current durable cut/rollback history;
// callers can pass it to the deferred-status gate but cannot manufacture it.
type CommittedCut struct {
	version         string
	healthConfirmed bool
	generation      uint64
	generationValid bool
}

// Runner drives the cut-over state machine.
type Runner struct {
	cfg                   Config
	committedCut          CommittedCut
	statusGeneration      uint64
	statusGenerationValid bool
}

// LastCommittedCut returns the evidence from the most recent Run invocation.
// Run resets it before starting; rollback and failed runs never set it.
func (r *Runner) LastCommittedCut() CommittedCut {
	if r == nil {
		return CommittedCut{}
	}
	return r.committedCut
}

func (r *Runner) resetCommittedCut() {
	r.committedCut = CommittedCut{}
}

func (r *Runner) recordCommittedCut(version string) {
	r.committedCut = CommittedCut{
		version:         version,
		healthConfirmed: true,
		generation:      r.statusGeneration,
		generationValid: r.statusGenerationValid,
	}
}

// NewRunner builds a Runner. Sys must be set.
func NewRunner(cfg Config) (*Runner, error) {
	cfg.withDefaults()
	if cfg.Sys == nil {
		return nil, fmt.Errorf("upgrade: Config.Sys is required")
	}
	return &Runner{cfg: cfg}, nil
}

func (r *Runner) logf(format string, args ...any) { r.cfg.Logf(format, args...) }

// statNodeID is the os.Stat seam used to classify the cluster-identity marker.
// A package var so a test can inject a NON-ENOENT lookup failure (EACCES/EIO/
// ESTALE/LSM/mount fault) and prove both standalone-cut safety gates fail
// CLOSED (#5573) without depending on running as non-root — root bypasses DAC,
// so a mode-000 directory would not reproduce the marker-unreadable case under
// the CI's root test uid.
var statNodeID = os.Stat

// ClusterNodeIDPresent classifies the install-time-stable cluster-identity
// marker at path into the HA-membership tri-state that BOTH standalone-cut
// safety gates consume (#5284, #5573):
//
//	(true,  nil)  marker present   -> node is HA-managed (clustered)
//	(false, nil)  marker ENOENT    -> genuinely standalone (safe to cut)
//	(false, err)  any other error  -> INDETERMINATE membership; the caller MUST
//	                                  fail CLOSED.
//
// PRESENCE — not content — is the HA signal (mirrors pkg/daemon hasNodeIDFile;
// pkg/upgrade cannot import pkg/daemon without an import cycle, so the stat is
// duplicated). An empty path falls back to DefaultNodeIDFile so the CLI
// belt-and-suspenders check and the Run gate agree even when the caller left
// Config.NodeIDPath unset.
//
// #5573 fail-closed contract: ONLY os.IsNotExist (ENOENT) collapses to
// "standalone, proceed". EVERY other os.Stat failure (EACCES/EIO/ESTALE/LSM
// denial/mount fault) is PROPAGATED, not swallowed as absent. The pre-fix
// predicate returned `err == nil` for every error, so an unreadable marker on
// a real HA node was misread as "standalone" and let an uncoordinated
// STOP->FLIP->START cut proceed without proving the peer owns every RG — which
// the gate's own threat statement says can blackhole traffic. Treating an
// indeterminate lookup as absent is the fail-OPEN bug; propagating it lets the
// caller refuse.
func ClusterNodeIDPresent(path string) (bool, error) {
	if path == "" {
		path = DefaultNodeIDFile
	}
	if _, err := statNodeID(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("cannot determine cluster membership: stat %s: %w", path, err)
	}
	return true, nil
}

// ClusterMembership classifies whether this node is a chassis-cluster member
// for the standalone-cut and standalone-rollback safety gates (#5284, #5573,
// #19402).
type ClusterMembership struct {
	Clustered bool
	Reason    string
}

// classifyActiveTree compiles an already-loaded active ConfigTree using the
// same tolerant normalization and lenient compile path Store.Load uses when
// /etc/xpf/node-id is absent (nodeID < 0, including the #15031 node0 fallback),
// without mutating disk or emitting HA peer-sync warnings.
func classifyActiveTree(tree *config.ConfigTree, source string) (ClusterMembership, error) {
	configstore.RewriteRetiredDataplaneTypeReadOnly(tree)
	config.SanitizeTreeControlChars(tree)
	config.NormalizeTreeAnnotations(tree)
	compiled, err := config.CompileConfigLenient(tree)
	if err != nil {
		return ClusterMembership{}, fmt.Errorf(
			"cannot determine cluster membership: compile active config DB %s: %w", source, err)
	}
	if compiled != nil && compiled.Chassis.Cluster != nil {
		return ClusterMembership{
			Clustered: true,
			Reason:    fmt.Sprintf("committed config DB %s configures chassis cluster", source),
		}, nil
	}
	return ClusterMembership{}, nil
}

// CheckClusterMembership classifies cluster membership from BOTH signals the
// daemon runtime honours (#5284, #5573, #19402):
//
//  1. The install-time cluster-identity marker at nodeIDPath
//     (ClusterNodeIDPresent):
//     - present        -> (Clustered: true, nil)
//     - non-ENOENT err -> fail CLOSED (err != nil)
//     - ENOENT         -> fall through to signal 2.
//  2. The committed active config DB at configDBDir (read-only via
//     configstore.ReadActiveReadOnly + tolerant CompileConfigLenient, matching
//     Store.Load when nodeID < 0 — including the #15031 node0 fallback for
//     shared `${node}` configs and explicit `chassis cluster node` leaves):
//     - dbDir or active.json absent (ENOENT) with no surviving #10297 history
//     artifacts -> (Clustered: false, nil)
//     - active.json absent while #10297 history/recovery artifacts survive in
//     configDBDir -> fail CLOSED (err != nil)
//     - compiles with Chassis.Cluster != nil -> (Clustered: true, nil)
//     - compiles with Chassis.Cluster == nil -> (Clustered: false, nil)
//     - unreadable/symlinked/non-dir/corrupt/undecryptable/too-new/uncompilable
//     DB -> fail CLOSED (err != nil).
//
// Empty nodeIDPath or configDBDir fall back to DefaultNodeIDFile /
// DefaultConfigDBDir so CLI, Runner, and postinst callers agree.
func CheckClusterMembership(nodeIDPath, configDBDir string) (ClusterMembership, error) {
	if nodeIDPath == "" {
		nodeIDPath = DefaultNodeIDFile
	}
	if configDBDir == "" {
		configDBDir = DefaultConfigDBDir
	}
	present, err := ClusterNodeIDPresent(nodeIDPath)
	if err != nil {
		return ClusterMembership{}, err
	}
	if present {
		return ClusterMembership{
			Clustered: true,
			Reason:    fmt.Sprintf("%s present", nodeIDPath),
		}, nil
	}
	tree, err := configstore.ReadActiveReadOnly(configDBDir)
	if err != nil {
		return ClusterMembership{}, fmt.Errorf(
			"cannot determine cluster membership: read active config DB %s: %w", configDBDir, err)
	}
	if tree == nil {
		hasHist, herr := configstore.HasHistoryArtifactsReadOnly(configDBDir)
		if herr != nil {
			return ClusterMembership{}, fmt.Errorf(
				"cannot determine cluster membership: inspect config DB %s history markers: %w", configDBDir, herr)
		}
		if hasHist {
			return ClusterMembership{}, fmt.Errorf(
				"cannot determine cluster membership: active.json is absent in %s while history/recovery markers survive (#10297)",
				configDBDir)
		}
		return ClusterMembership{}, nil
	}
	return classifyActiveTree(tree, configDBDir)
}

// isConfinedDBSnapshotPath reports whether snapPath is a direct `.dbsnap`
// child of r.cfg.VersionsDir whose version token is a safe single segment.
func (r *Runner) isConfinedDBSnapshotPath(snapPath string) bool {
	if snapPath == "" {
		return false
	}
	cleanSnap := filepath.Clean(snapPath)
	cleanVersions := filepath.Clean(r.cfg.VersionsDir)
	if filepath.Dir(cleanSnap) != cleanVersions {
		return false
	}
	base := filepath.Base(cleanSnap)
	if !strings.HasPrefix(base, ".") || !strings.HasSuffix(base, ".dbsnap") {
		return false
	}
	ver := strings.TrimSuffix(strings.TrimPrefix(base, "."), ".dbsnap")
	return ValidateVersionSegment(ver) == nil
}

// classifyRequiredSnapshot classifies cluster membership from a confined
// pre-STOP DB snapshot directory. Unlike CheckClusterMembership, an absent
// snapshot dir or absent active.json inside snapPath FAILS CLOSED (never
// treated as standalone), so a missing/empty snapshot can never override a
// fail-closed live DB error or mid-swap DB disappearance.
func (r *Runner) classifyRequiredSnapshot(snapPath string) (ClusterMembership, error) {
	if !r.isConfinedDBSnapshotPath(snapPath) {
		return ClusterMembership{}, fmt.Errorf(
			"cannot determine cluster membership: pre-STOP snapshot path %q is outside %s",
			snapPath, r.cfg.VersionsDir)
	}
	tree, err := configstore.ReadActiveReadOnly(snapPath)
	if err != nil {
		return ClusterMembership{}, fmt.Errorf(
			"cannot determine cluster membership: read pre-STOP snapshot %s: %w", snapPath, err)
	}
	if tree == nil {
		return ClusterMembership{}, fmt.Errorf(
			"cannot determine cluster membership: pre-STOP snapshot %s has no active.json", snapPath)
	}
	return classifyActiveTree(tree, snapPath)
}

// hasDBRestoreSwapResidue reports whether mid-swap rollback residue
// (.configdb.old or .configdb.restore.partial from flip.go) exists beside
// r.cfg.ConfigDBDir, or if stat fails with a non-ENOENT error (fail closed).
func (r *Runner) hasDBRestoreSwapResidue() (bool, error) {
	for _, p := range []string{r.cfg.ConfigDBDir + ".old", r.cfg.ConfigDBDir + ".restore.partial"} {
		if _, err := os.Lstat(p); err == nil {
			return true, nil
		} else if !os.IsNotExist(err) {
			return false, fmt.Errorf("stat DB restore swap residue %s: %w", p, err)
		}
	}
	return false, nil
}

// CheckClusterMembership classifies THIS runner's node using its configured
// node-id marker, active config DB, and (for post-STOP crash-recovery resumes)
// confined pre-STOP DB snapshot (#5284, #5573, #19402). Exported so CLI
// fast-fail gates share the exact journal-aware contract enforced by
// Runner.Run and Runner.RollbackTo.
func (r *Runner) CheckClusterMembership() (ClusterMembership, error) {
	return r.checkClusterMembership()
}

// checkClusterMembership classifies THIS runner's node using both its
// configured node-id marker and its active config DB (#19402).
//
// Post-STOP crash-recovery rules (when /etc/xpf/node-id is genuinely ENOENT):
//   - If live active.json cannot be read (e.g. a newer target ran post-STOP
//     and migrated the envelope before crashing), AND the live ConfigDBDir is
//     NOT invalid/symlinked (ErrConfigDBDirInvalid is never bypassed), consult
//     the confined pre-STOP snapshot in j.DBSnapshotPath for StateStopped /
//     StateFlipped / StateRollingBack. The snapshot MUST contain a present,
//     readable active.json (ENOENT fails closed).
//   - If live ConfigDBDir or live active.json is ENOENT (for example a crash
//     mid-DB-swap in flip.go between renaming ConfigDBDir -> .old and moving
//     .restore.partial -> ConfigDBDir) while a post-STOP journal or swap
//     residue exists, consult j.DBSnapshotPath with the same strict present-DB
//     requirement so a clustered node mid-swap can never collapse to standalone.
func (r *Runner) checkClusterMembership() (ClusterMembership, error) {
	present, nerr := ClusterNodeIDPresent(r.cfg.NodeIDPath)
	if nerr != nil {
		return ClusterMembership{}, nerr
	}
	if present {
		return ClusterMembership{
			Clustered: true,
			Reason:    fmt.Sprintf("%s present", r.cfg.NodeIDPath),
		}, nil
	}

	tree, err := configstore.ReadActiveReadOnly(r.cfg.ConfigDBDir)
	if err != nil {
		liveErr := fmt.Errorf("cannot determine cluster membership: read active config DB %s: %w",
			r.cfg.ConfigDBDir, err)
		// Never bypass a symlinked/non-dir live ConfigDBDir via snapshot fallback.
		if errors.Is(err, configstore.ErrConfigDBDirInvalid) {
			return ClusterMembership{}, liveErr
		}
		j, jerr := r.loadJournal()
		if jerr == nil && j != nil && j.DBSnapshotPath != "" &&
			(j.State == StateStopped || j.State == StateFlipped || j.State == StateRollingBack) {
			if snapM, serr := r.classifyRequiredSnapshot(j.DBSnapshotPath); serr == nil {
				return snapM, nil
			}
		}
		return ClusterMembership{}, liveErr
	}

	if tree == nil {
		// Live ConfigDBDir or active.json is absent. Before accepting standalone,
		// guard against (1) an interrupted post-STOP DB swap where ConfigDBDir
		// was moved aside to .old and (2) #10297 surviving history artifacts.
		residue, rerr := r.hasDBRestoreSwapResidue()
		if rerr != nil {
			return ClusterMembership{}, fmt.Errorf("cannot determine cluster membership: %w", rerr)
		}
		j, jerr := r.loadJournal()
		if jerr != nil {
			if residue {
				return ClusterMembership{}, fmt.Errorf(
					"cannot determine cluster membership: live active.json absent with DB swap residue and unreadable journal: %w", jerr)
			}
		} else if j != nil && (j.State == StateStopped || j.State == StateFlipped || j.State == StateRollingBack) {
			if j.DBSnapshotPath != "" || residue {
				return r.classifyRequiredSnapshot(j.DBSnapshotPath)
			}
		}
		if residue {
			return ClusterMembership{}, fmt.Errorf(
				"cannot determine cluster membership: active.json is absent in %s while DB restore swap residue (.old/.restore.partial) exists",
				r.cfg.ConfigDBDir)
		}
		hasHist, herr := configstore.HasHistoryArtifactsReadOnly(r.cfg.ConfigDBDir)
		if herr != nil {
			return ClusterMembership{}, fmt.Errorf(
				"cannot determine cluster membership: inspect config DB %s history markers: %w", r.cfg.ConfigDBDir, herr)
		}
		if hasHist {
			return ClusterMembership{}, fmt.Errorf(
				"cannot determine cluster membership: active.json is absent in %s while history/recovery markers survive (#10297)",
				r.cfg.ConfigDBDir)
		}
		return ClusterMembership{}, nil
	}

	return classifyActiveTree(tree, r.cfg.ConfigDBDir)
}

// versionDir returns the runtime dir for ver.
func (r *Runner) versionDir(ver string) string {
	return filepath.Join(r.cfg.VersionsDir, ver)
}

// stagedGenConfig builds the staged-generation surface (#1981 Option B) wired
// to this runner's StagedDir + StagedGenDir + log sink.
func (r *Runner) stagedGenConfig() stagedgen.Config {
	return stagedgen.Config{
		StagedDir: r.cfg.StagedDir,
		Dir:       r.cfg.StagedGenDir,
		Logf:      r.cfg.Logf,
	}
}

// srcGenPath returns the path of the source-generation stamp inside
// versions/<ver>/ (#1981 B-P3b OPT1). It lives INSIDE the version dir so GC
// removes it with the dir (not a sibling dotfile).
func (r *Runner) srcGenPath(ver string) string {
	return filepath.Join(r.versionDir(ver), stagedgen.SrcGenFile)
}

// readSrcGen returns the source generation stamped into versions/<ver>/, or ""
// if the stamp is absent (a pre-#1981 version dir, or one mid-copy). A read
// error other than not-exist is reported.
func (r *Runner) readSrcGen(ver string) (string, error) {
	data, err := os.ReadFile(r.srcGenPath(ver))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// partialDir returns the in-progress copy dir for ver.
func (r *Runner) partialDir(ver string) string {
	return filepath.Join(r.cfg.VersionsDir, partialPrefix+ver+partialSuffix)
}

// currentPath returns the path of the `current` bookkeeping symlink.
func (r *Runner) currentPath() string {
	return filepath.Join(r.cfg.VersionsDir, currentLink)
}

// readlinkCurrent is the os.Readlink seam for the `current` symlink. A
// package var so a test can inject a NON-ENOENT lookup failure (EIO/EINVAL)
// and prove version-dir deletion fails closed instead of treating the live
// version as unknown-and-therefore-deletable (#14166). Production is
// os.Readlink.
var readlinkCurrent = os.Readlink

// readCurrentVersion resolves the version the `current` symlink points at,
// or "" if it does not exist (very first cut).
func (r *Runner) readCurrentVersion() (string, error) {
	target, err := readlinkCurrent(r.currentPath())
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read current symlink: %w", err)
	}
	// current -> <ver> (relative within VersionsDir).
	return filepath.Base(target), nil
}

// statVersionDir stats a candidate rollback version dir. It is a package var
// so a test can inject a NON-ENOENT stat error (EACCES/EIO/ELOOP) and prove an
// indeterminate I/O error on the rollback target fails closed — refuse, never
// silently treated as absent-and-therefore-sanctionable (#6374). Production is
// os.Stat.
var statVersionDir = os.Stat

// validateRestorableVersion reports whether ver names a restorable rollback
// target by validating its on-disk METADATA: a safe single path segment whose
// versions/<ver> directory exists and holds the complete managed lockstep set,
// each entry a regular file carrying the executable bit. It is the shared
// predicate behind "is `current` a real rollback target"
// (restorableCurrentTarget) and the pre-STOP / pre-DB-rollback revalidation of
// a persisted PreviousVersion (#6374). A pathful, missing-dir, non-directory,
// lockstep-incomplete, wrong-type/non-executable-bit, OR I/O-unreadable target
// is NOT restorable: a rollback flip to it would fail and strand the control
// plane offline, so it must never gate a STOP or a destructive DB restore. The
// completeness set is the manifest lockstep SSOT (manifest.LockstepNames),
// matching versionDirComplete's pre-start check.
//
// This raises the bar past "the path stats OK" (#6374): the flip drop-in execs
// the LITERAL path versions/<ver>/xpfd (flip.go:writeUnitDropin), so a lockstep
// entry that is a directory / FIFO / socket / symlink / non-executable-bit file
// cannot be exec'd by systemd after StopUnit — it would strand the daemon
// exactly like a missing binary. Each managed lockstep entry must therefore be
// a REGULAR file with the executable bit. os.Lstat (not os.Stat) rejects a
// symlink outright: a managed runtime is a real copied file, and a symlink at
// this path is corruption/tampering.
//
// CONTENT gate (#6409): metadata (regular file + executable bit) does not
// prove the file's CONTENT is kernel-executable. A regular exec-bit file whose
// content is arbitrary text (chmod'd 0755), an empty/truncated file, or a file
// with a corrupt header passes the type/bit checks yet execve would fail,
// stranding the daemon after STOP exactly like a missing binary. Each lockstep
// entry is therefore parsed as an ELF image (elfHeaderParseable): the lockstep
// set is exclusively native compiled binaries (xpfd, xpf-userspace-dp), never a
// script, so an ELF header gate carries no false-reject risk for a legitimate
// non-ELF runtime — that concern applies only to the non-lockstep managed set,
// which this predicate does not gate.
//
// LIMIT (#6409): the ELF header parse is a HEURISTIC, not a guarantee. It
// rejects the common corruption modes (non-ELF text/script, empty/truncated,
// corrupt header), but a structurally valid ELF whose MACHINE is wrong for the
// running architecture or whose BODY is corrupt still parses here and would
// only fail execve at restart. Proving "systemd can exec this" without exec'ing
// it is undecidable statically, so that residual (a valid-header, wrong-arch or
// corrupt-body image) remains systemd's arbiter, surfaced by the existing
// start-failure / auto-rollback path — not a silent bad cutover.
func (r *Runner) validateRestorableVersion(ver string) error {
	if err := ValidateVersionSegment(ver); err != nil {
		return err
	}
	dir := r.versionDir(ver)
	fi, err := statVersionDir(dir)
	if err != nil {
		return fmt.Errorf("version dir %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("version path %s is not a directory", dir)
	}
	for _, b := range manifest.LockstepNames() {
		p := filepath.Join(dir, b)
		bi, serr := os.Lstat(p)
		if serr != nil {
			return fmt.Errorf("version dir %s is missing the managed lockstep "+
				"binary %s: %w", dir, b, serr)
		}
		// A regular, executable file is the only startable form — the flip
		// drop-in execs this literal path. Reject a symlink / directory /
		// FIFO / socket (Lstat's Mode is not IsRegular) and a non-executable
		// regular file.
		if !bi.Mode().IsRegular() {
			return fmt.Errorf("version dir %s lockstep binary %s is not a regular "+
				"file (mode %s); the flip drop-in execs it by literal path so it is "+
				"not a startable rollback target", dir, b, bi.Mode())
		}
		if bi.Mode().Perm()&0o111 == 0 {
			return fmt.Errorf("version dir %s lockstep binary %s is not executable "+
				"(mode %s); systemd could not exec it after STOP", dir, b, bi.Mode())
		}
		// Best-effort CONTENT gate (#6409): the exec bit and regular-file type
		// do not prove the content is a loadable image. Reject a regular
		// exec-bit file whose content is not a parseable ELF image (arbitrary
		// text chmod'd 0755, an empty/truncated file, a corrupt header) — it is
		// not a safe rollback runtime to keep before STOP. This is a heuristic,
		// not an execve oracle: see the CONTENT gate / LIMIT note above — a
		// valid-header wrong-arch or corrupt-body image still parses here and
		// remains systemd's arbiter at restart, and a rejection here proves this
		// policy gate failed, not that execve would definitively fail.
		if cerr := elfHeaderParseable(p); cerr != nil {
			return fmt.Errorf("version dir %s lockstep binary %s failed the "+
				"ELF-image content gate (%v); its content is not a loadable ELF "+
				"image, so it is unsafe to keep as a restorable rollback target",
				dir, b, cerr)
		}
	}
	return nil
}

// elfHeaderParseable is the best-effort content-executability probe behind
// validateRestorableVersion's #6409 CONTENT gate. It reports nil only when path
// opens as an ELF image (valid ELF identifier + a parseable header). It is
// deliberately a header parse, not an exec dry-run: proving a file is
// kernel-executable without exec'ing it is undecidable statically, so this
// rejects the common corruption modes (non-ELF text/script, empty/truncated,
// corrupt header) and leaves the wrong-architecture / corrupt-body residual to
// systemd at restart. debug/elf.Open reads only the header structures and is
// closed immediately; it never maps or executes the file.
func elfHeaderParseable(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// restorableCurrentTarget resolves the `current` bookkeeping symlink into a
// restorable rollback target, distinguishing a GENUINELY ABSENT `current` from
// a PRESENT-but-unrestorable one (#6374). It returns (ver, present):
//
//   - ver != ""              a fully restorable target (bare in-tree segment,
//     existing dir, complete lockstep set).
//   - ver == "", present==false   `current` genuinely does not exist
//     (os.IsNotExist) — a legitimate first install.
//   - ver == "", present==true    `current` IS there but cannot be resolved
//     as a restorable target: not a symlink (EINVAL), a
//     pathful/escaping target, a dangling / non-directory
//     / lockstep-incomplete dir, or an indeterminate I/O
//     error (EACCES/EIO/ELOOP). Something exists, so a
//     broken rollback target IS present.
//
// The distinction is load-bearing for the first-cut sanction: the caller may
// let AllowNoRollbackFirstCut / FirstCutSanctioned bypass the refuse-before-STOP
// guard ONLY when !present (a real absent-current first install). A
// present-but-unrestorable `current` had a rollback target that is now broken —
// stopping the daemon would strand it offline, the exact #6374 hazard — so it
// must REFUSE regardless of any sanction. Unlike readCurrentVersion (raw
// basename, backing the conservative "never delete a dir that might be live"
// guards), every non-absent unreadable case here fails closed (present=true),
// never silently collapsed to a sanctionable "no current".
func (r *Runner) restorableCurrentTarget() (ver string, present bool) {
	raw, err := os.Readlink(r.currentPath())
	if err != nil {
		if os.IsNotExist(err) {
			return "", false // genuinely absent: a legitimate first install.
		}
		// `current` exists but is not a resolvable symlink:
		//   - EINVAL: it is not a symlink (a regular file / dir left by a
		//     corrupt or interrupted repair).
		//   - any other error (EACCES/EIO/ELOOP): indeterminate I/O.
		// In every case SOMETHING is present, so the first-cut sanction (which
		// is only for a genuinely-absent `current`) must NOT bypass the refuse.
		// Fail closed with present=true (#6374).
		r.logf("upgrade: `current` is present but not a resolvable symlink (%v); "+
			"no restorable rollback target and NOT a sanctionable first cut (#6374)", err)
		return "", true
	}
	// The bookkeeping symlink is a BARE in-tree segment (current -> <ver>). A
	// pathful target (current -> ../x, /abs/x, a/b) escaped VersionsDir or
	// drifted; filepath.Base would silently strip it, so reject it here rather
	// than key a rollback off a segment the link never actually named. Mirrors
	// stagedgen.ResolveCurrent's current-gen bare-segment guard.
	if raw != filepath.Base(raw) {
		r.logf("upgrade: `current` -> %q is not a bare in-tree version segment; "+
			"present but no restorable rollback target (#6374)", raw)
		return "", true
	}
	ver = raw
	if verr := r.validateRestorableVersion(ver); verr != nil {
		r.logf("upgrade: `current` -> %q is present but not a restorable rollback "+
			"target: %v; recording no rollback target (#6374)", ver, verr)
		return "", true
	}
	return ver, true
}

// loadJournal reads the persisted journal, or returns a zero Journal if
// none exists.
func (r *Runner) loadJournal() (*Journal, error) {
	data, err := os.ReadFile(r.cfg.JournalPath)
	if err != nil {
		if os.IsNotExist(err) {
			return &Journal{State: StateInit}, nil
		}
		return nil, fmt.Errorf("read upgrade journal: %w", err)
	}
	j := &Journal{}
	if err := json.Unmarshal(data, j); err != nil {
		return nil, fmt.Errorf("parse upgrade journal: %w", err)
	}
	return j, nil
}

// writeUpgradeJournal is the durable writer seam used to exercise persistence
// failures on STOPPED resumes. Production always uses fsatomic's durable
// replace.
var writeUpgradeJournal = func(path string, data []byte, mode os.FileMode) error {
	return fsatomic.WriteFileDurable(path, data, mode)
}

// saveJournal persists j durably (temp+fsync+rename+dir fsync). Every
// state transition routes through here so a crash leaves a consistent,
// resumable record.
func (r *Runner) saveJournal(j *Journal) error {
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal upgrade journal: %w", err)
	}
	if err := fsatomic.MkdirAllDurable(filepath.Dir(r.cfg.JournalPath), 0755); err != nil {
		return fmt.Errorf("create journal dir: %w", err)
	}
	if err := writeUpgradeJournal(r.cfg.JournalPath, data, 0644); err != nil {
		return fmt.Errorf("persist upgrade journal: %w", err)
	}
	return nil
}

// ReadJournalSourceGeneration returns the SourceGeneration recorded in the
// upgrade journal at path, or "" if the journal is absent or has no pinned
// generation. It is used by `xpfd publish-generation` to PROTECT a
// crashed/resumable cut's pinned generation from the publish GC (the journal
// is durable; the host-wide lock that would otherwise serialize the cut is NOT
// held across a crash).
//
// An ABSENT journal returns ("", nil): there is no crashed cut to protect, so
// the caller may GC freely. A journal that is PRESENT but cannot be read (I/O,
// permission) OR cannot be parsed (malformed/truncated) returns a non-nil
// error: the protection set is UNKNOWN, and the destructive publish GC MUST
// fail closed (skip GC) rather than proceed with an empty protection set and
// reap the pinned source generation of a crash-after-STOP cut, which would
// leave the upgrade unrecoverable / daemon-down (#4876). A well-formed journal
// returns its SourceGeneration (possibly ""). The returned genid is only ever
// used as a GC-protection key, never as a path, so the caller need not
// validate it.
func ReadJournalSourceGeneration(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read upgrade journal: %w", err)
	}
	j := &Journal{}
	if uerr := json.Unmarshal(data, j); uerr != nil {
		// A present-but-malformed journal must NOT be silently treated as "no
		// protection" (#4876): a crashed/resumable cut may have pinned a source
		// generation this corrupted/truncated journal can no longer name.
		// Surface it as an error so the destructive publish-generation GC fails
		// closed (skips GC) instead of reaping a pinned generation and bricking
		// the resume.
		return "", fmt.Errorf("parse upgrade journal %s: %w", path, uerr)
	}
	return j.SourceGeneration, nil
}

// clearJournal removes the journal on terminal success.
func (r *Runner) clearJournal() error {
	if err := os.Remove(r.cfg.JournalPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove upgrade journal: %w", err)
	}
	return nil
}

// transition records the completed state.
func (r *Runner) transition(j *Journal, s State) error {
	j.State = s
	r.logf("upgrade: -> %s (target=%s prev=%s)", s, j.TargetVersion, j.PreviousVersion)
	return r.saveJournal(j)
}

// dirSize sums the apparent size of all regular files under dir.
func dirSize(dir string) (uint64, error) {
	var total uint64
	err := filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			total += uint64(info.Size())
		}
		return nil
	})
	return total, err
}

// copyTree recursively copies src into dst, preserving file modes,
// fsyncing each file. dst must not exist. Returns a sha256 over the
// sorted (relpath, content) stream for an integrity check.
func copyTree(src, dst string) (string, error) {
	h := sha256.New()
	if err := fsatomic.CopyTreeDurable(src, dst, fsatomic.CopyTreeOptions{Hash: h, SyncDir: copyTreeSyncDir}); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// copyTreeSyncDir is the directory-fsync primitive copyTree passes to
// fsatomic.CopyTreeDurable. It is a package var so tests can substitute a
// recorder and prove copyTree actually fsyncs each copied directory (and in
// deepest-first order, and that an error propagates) — the durability
// regression otherwise fails no test (#17176; the fsync loop itself now
// lives, and is pinned, in pkg/fsatomic).
var copyTreeSyncDir = fsatomic.SyncDir

// removeAllPartials sweeps any leftover .partial dirs (safe on re-run).
//
// After removing any partial it fsyncs VersionsDir (#1967 C4): os.RemoveAll
// unlinks the directory entries but the parent-directory metadata change is
// not durable until the parent dir fd is fsynced. Without this a crash
// between the sweep and the later parent fsync (in copyStaged / preflight's
// snapshot path) could RESURRECT a stale `.partial` entry on remount — a
// torn copy a subsequent run would have to re-sweep. The fsync is gated on
// an actual removal so the common no-partials case costs nothing.
func (r *Runner) removeAllPartials() {
	entries, err := os.ReadDir(r.cfg.VersionsDir)
	if err != nil {
		return
	}
	removedAny := false
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, partialPrefix) && strings.HasSuffix(n, partialSuffix) {
			_ = os.RemoveAll(filepath.Join(r.cfg.VersionsDir, n))
			removedAny = true
		}
	}
	if removedAny {
		// Make the unlinks durable so they cannot be resurrected by a crash
		// before the next parent fsync (#1967 C4).
		if err := partialSweepSyncDir(r.cfg.VersionsDir); err != nil {
			r.logf("upgrade: WARN fsync versions dir after partial sweep: %v", err)
		}
	}
}

// partialSweepSyncDir is the directory-fsync primitive removeAllPartials uses
// to make a partial-dir unlink durable (#1967 C4). It is a package var so a
// test can substitute a recorder and prove the fsync actually fires after a
// partial is swept (and targets VersionsDir) — without the seam, deleting the
// fsync would not fail any test.
var partialSweepSyncDir = fsatomic.SyncDir
