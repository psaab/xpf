// Package configstore provides atomic config persistence using JSON files.
package configstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// DB handles durable persistence of configuration trees to disk.
// Writes go through fsatomic.WriteFileDurable (#1894): temp + fsync +
// rename + dir fsync, so a persisted tree survives power loss.
type DB struct {
	dir string

	// writerVersion is the xpf build version stamped into the config
	// compatibility-envelope header on write (#1917 increment B, plan
	// §6.4 / D1). Empty => "unknown". Set via SetWriterVersion from the
	// daemon's ldflags version before the first write.
	writerVersion string

	// confirmRecoveryClockSkewCheck is supplied by the daemon before Load.
	// It samples the loaded active config while confirm.json recovery holds the
	// Store lock; implementations must not call back into Store.
	confirmRecoveryClockSkewCheck func(*config.Config) bool

	// writeConfirmCover is the guarded tree's encryption profile for the
	// arm writes of commitConfirmedLocked (#14172). It is TRANSIENT: set
	// from the candidate about to be promoted before the provisional/
	// final writes and cleared on return. Later writers (tombstone,
	// retry, rebind, migration, FIRST sentinel) run with it "" and
	// recover the armed profile from the on-disk record's envelope
	// instead (#14719) — see confirmEncryptionPRF. DB-scoped rather
	// than a WriteConfirm parameter: the public signature is the
	// persistence boundary used across the package and by test fixtures,
	// and a parameter would have to be threaded through every
	// tombstone, migration and retry write.
	writeConfirmCover confirmEncryptionCover
}

var (
	// confirmWallNow and confirmBootID are the wall-clock and OS-incarnation
	// sources persisted with a commit-confirmed arm. Tests replace them to
	// model downtime clock steps without changing the host clock.
	confirmWallNow = time.Now
	confirmBootID  = func() string {
		data, err := ReadBoundedFile("/proc/sys/kernel/random/boot_id", 64)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(data))
	}
)

// SetWriterVersion sets the build version stamped into the config-DB
// compatibility envelope on write (#1917). Call once at startup before
// any WriteActive; the daemon's single init path is the only caller.
func (db *DB) SetWriterVersion(v string) {
	db.writerVersion = v
}

// NewDB creates a DB rooted at the given directory.
// The directory is created if it doesn't exist.
func NewDB(dir string) (*DB, error) {
	// Durable creation (#1894 code-r1): on first boot the .configdb
	// entry itself must survive power loss, or a commit that reported
	// success can vanish with the whole directory. WriteFileDurable
	// only fsyncs .configdb (the file's parent), not /etc/xpf.
	//
	// Owner-only 0700 (#4056): this directory holds master.key plus the
	// active/candidate/rollback config DB — every file that may carry a
	// cleartext IKE PSK / auth key when master-password is not set. It is
	// a dedicated, xpf-owned subdirectory, so 0700 leaks nothing an
	// operator needs. The FILES themselves are 0600 (writeTreeMarked); the
	// dir mode is defense-in-depth so a non-owner cannot even enumerate
	// the slot names.
	//
	// Normalize the spelling ONCE, before the gate, and use it
	// consistently below (#9897 review). A trailing separator ("link/",
	// "link/.") makes Lstat traverse the link to the TARGET dir (so the
	// gate below sees a directory, not a link) and makes the O_NOFOLLOW
	// open succeed on the target as well — the gate would be dead for any
	// caller that forwards an unnormalized spelling (cmd/xpfd upgrade.go
	// forwards its --configdb-dir flag verbatim). Clean strips those
	// spellings to the link itself. Empty is left alone so it keeps
	// failing at MkdirAll exactly as today (Clean("") is ".", which must
	// never be created/chmod'd as a db dir).
	clean := dir
	if clean != "" {
		clean = filepath.Clean(clean)
	}
	dir = clean
	//
	// Refuse a symlinked db dir (#9897 F-037): without this gate MkdirAll
	// succeeds through the link and the Chmod below changes the TARGET's
	// mode to 0700. Only the FINAL component is gated — a symlinked
	// PARENT (the legitimate layout, e.g. /etc/xpf -> /mnt/persist) still
	// works, and an absent dir still falls through to creation. An Lstat
	// error other than success is likewise ignored here so EACCES keeps
	// surfacing from MkdirAll, today's error site, not from this gate.
	if fi, lerr := os.Lstat(dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, refuseSymlinkedDBDir(dir)
	}
	if err := establishDBDirDurable(dir); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	// MkdirAllDurable does not chmod an already-existing directory, so an
	// upgrade from a pre-#4056 build inherits the old 0755. Enforce 0700
	// here — the daemon owns the dir, so this is idempotent and cheap.
	//
	// The chmod runs through an O_NOFOLLOW handle (#9897): a link swapped
	// in between the Lstat gate and this chmod would otherwise have the
	// TARGET's mode changed as root (e.g. /etc to 0700). fchmod on the
	// pinned descriptor cannot follow anything; ELOOP (or any open
	// failure on a path that is a link) is the same refusal as the gate.
	// O_NONBLOCK joins the open so a FIFO swapped into the same window is
	// refused by the IsDir check instead of hanging the boot (a plain
	// O_RDONLY open of a FIFO blocks for a writer; NONBLOCK is a no-op
	// for directories — the #6753 precedent the journal helper shares).
	f, oerr := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if oerr != nil {
		if _, rerr := os.Readlink(dir); rerr == nil {
			return nil, refuseSymlinkedDBDir(dir)
		}
		return nil, fmt.Errorf("restrict db dir perms: %w", oerr)
	}
	fi, serr := f.Stat()
	if serr != nil {
		f.Close()
		return nil, fmt.Errorf("restrict db dir perms: %w", serr)
	}
	if !fi.IsDir() {
		f.Close()
		return nil, fmt.Errorf("config db dir %s is not a directory (mode %s) — "+
			"refusing to use it as the config DB", dir, fi.Mode())
	}
	if cerr := f.Chmod(0700); cerr != nil {
		f.Close()
		return nil, fmt.Errorf("restrict db dir perms: %w", cerr)
	}
	f.Close()
	// Sweep temp files leaked by a crash mid-write (#1894, #17293). A daemon
	// killed between fsatomic temp creation and rename leaves one behind; they
	// are dead weight and would accumulate forever in a long-lived .configdb.
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if fsatomic.IsTempName(e.Name()) {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	return &DB{dir: dir}, nil
}

// establishDBDirDurable ensures dir exists with parent-entry durability
// (#19944). When active.json already exists, the DB is already established so
// fsatomic.MkdirAllDurable preserves the zero-fsync fast path (while draining
// any in-process pending sync debt). On cold startup — including a retry after
// a prior mkdir-succeeded / parent-fsync-failed exit and process restart — it
// anchors fsatomic.MkdirAllDurableFrom at the deepest existing parent
// directory so every required directory entry up through that ancestor is
// synced even when dir is already visible on disk.
func establishDBDirDurable(dir string) error {
	if dir == "" {
		return fsatomic.MkdirAllDurable(dir, 0700)
	}
	if _, err := os.Stat(ActiveDBPath(dir)); err == nil {
		return fsatomic.MkdirAllDurable(dir, 0700)
	}
	anchor, ok := existingDirAncestor(filepath.Dir(dir))
	if !ok {
		return fsatomic.MkdirAllDurable(dir, 0700)
	}
	return fsatomic.MkdirAllDurableFrom(anchor, dir, 0700)
}

func existingDirAncestor(start string) (string, bool) {
	p := filepath.Clean(start)
	for {
		fi, err := os.Stat(p)
		if err == nil {
			return p, fi.IsDir()
		}
		if !os.IsNotExist(err) {
			return "", false
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", false
		}
		p = parent
	}
}

// refuseSymlinkedDBDir reports that dir's final component is a symlink (#9897
// F-037). The error names the link and its target plus the supported layout:
// a stale or planted link here fails the boot closed (Store.New has no
// file-only fallback, #1893), and the operator fixes it by symlinking the
// PARENT directory instead of .configdb itself.
//
// Accepted residual: the temp sweep above still ReadDirs+Removes through the
// path, so a namespace mutation AFTER this function's checks — the db dir (or
// an ancestor) renamed/swapped to a link mid-call — could direct the removal
// of fsatomic temp names (fsatomic.IsTempName) at another directory. The window is this call's
// syscalls including the durable-creation fsyncs, not an instant; what it
// takes is write permission on the db dir's PARENT (or higher) DURING the
// call, and the blast radius is temp-shaped names only (never chmod or read).
// Concurrent namespace mutation during the call is therefore EXCLUDED and
// documented here rather than timed away: the deterministic plant (the
// modeled attack) is closed above, and full closure would need
// descriptor-relative traversal (openat/unlinkat by dirfd; openat2 is the
// direct form but not mandatory), excluded as disproportionate for a
// boot-path temp sweep — the same exclusion every path-based guard in the
// repo (notably #9013's Lstat-then-act) already makes.
func refuseSymlinkedDBDir(dir string) error {
	target, rerr := os.Readlink(dir)
	if rerr != nil {
		target = "<unreadable link target>"
	}
	return fmt.Errorf("config db dir %s is a symlink to %s — refusing to create "+
		"the config DB through it (a stale link fails the boot closed; symlink the "+
		"PARENT directory instead of .configdb itself)", dir, target)
}

// activePath returns the path to the active config file.
func (db *DB) activePath() string {
	return ActiveDBPath(db.dir)
}

// ReadActive loads the active configuration from disk.
// Returns nil (no error) if the file doesn't exist.
func (db *DB) ReadActive() (*config.ConfigTree, error) {
	tree, _, err := db.readTreeMeta(db.activePath())
	return tree, err
}

// ErrConfigDBDirInvalid reports that a config DB directory path is empty,
// symlinked, or not a directory (#19402). Callers such as post-STOP upgrade
// crash recovery must fail closed on it and never bypass it via fallback paths.
var ErrConfigDBDirInvalid = errors.New("config db dir invalid")

// ReadActiveReadOnly loads the active configuration from dbDir WITHOUT
// creating, chmodding, or sweeping dbDir (#19402). Safe for read-only
// upgrade and packaging preflight gates on fresh, unowned, or read-only hosts.
//
// Return contract:
//   - dbDir or active.json absent (os.ErrNotExist): (nil, nil)
//   - active.json present and valid: (tree, nil)
//   - dbDir empty/symlinked/non-directory (wrapping ErrConfigDBDirInvalid),
//     or any stat/read/envelope/decrypt/parse failure: (nil, err) so callers
//     can fail closed.
func ReadActiveReadOnly(dbDir string) (*config.ConfigTree, error) {
	if dbDir == "" {
		return nil, fmt.Errorf("%w: config db dir path is empty", ErrConfigDBDirInvalid)
	}
	clean := filepath.Clean(dbDir)
	fi, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat config db dir %s: %w", clean, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %w", ErrConfigDBDirInvalid, refuseSymlinkedDBDir(clean))
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%w: config db dir %s is not a directory (mode %s)",
			ErrConfigDBDirInvalid, clean, fi.Mode())
	}
	db := &DB{dir: clean}
	tree, _, err := db.readTreeMeta(db.activePath())
	if err != nil {
		return nil, err
	}
	return tree, nil
}

// HasHistoryArtifactsReadOnly reports, READ-ONLY, whether dbDir or its parent
// config directory contains any canonical #10297 recovery/history marker
// (`.configdb` artifacts in historyArtifactNames OR sibling numbered text
// rollback slots `xpf.conf.1`..`xpf.conf.50`, #20332) without creating,
// chmodding, or sweeping dbDir (#19402). Returns (false, nil) when no markers
// exist; returns a non-nil error if dbDir is symlinked, not a directory, or
// unreadable (or a rollback slot cannot be stated) so callers fail closed.
func HasHistoryArtifactsReadOnly(dbDir string) (bool, error) {
	if dbDir == "" {
		return false, fmt.Errorf("%w: config db dir path is empty", ErrConfigDBDirInvalid)
	}
	clean := filepath.Clean(dbDir)
	fi, err := os.Lstat(clean)
	if err != nil {
		if !os.IsNotExist(err) {
			return false, fmt.Errorf("stat config db dir %s: %w", clean, err)
		}
	} else {
		if fi.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("%w: %w", ErrConfigDBDirInvalid, refuseSymlinkedDBDir(clean))
		}
		if !fi.IsDir() {
			return false, fmt.Errorf("%w: config db dir %s is not a directory (mode %s)",
				ErrConfigDBDirInvalid, clean, fi.Mode())
		}
		entries, rerr := os.ReadDir(clean)
		if rerr != nil {
			return false, fmt.Errorf("read config db dir %s: %w", clean, rerr)
		}
		for _, entry := range entries {
			if isHistoryArtifactName(entry.Name()) {
				return true, nil
			}
		}
	}
	// #20332: inspect canonical numbered text rollback slots (`xpf.conf.N`) in
	// the parent config directory alongside `.configdb`, matching the boot
	// predicates (Store.absentActiveHasRecoveryMarkers / TransitGateOwnedOnDisk).
	parent := filepath.Dir(clean)
	if parent != "" && parent != clean {
		hasSlot, serr := hasNumberedRollbackSlotsReadOnly(parent, defaultConfigFileBase, defaultRollbackHistoryMax)
		if serr != nil {
			return false, serr
		}
		if hasSlot {
			return true, nil
		}
	}
	return false, nil
}

// ReadActiveMeta loads the active configuration AND the #1922 step-0
// committed marker. committed is TRUE when the file is absent (no marker to
// honor — Load treats absent as start-fresh anyway), TRUE for a legacy
// (no-envelope) DB, and TRUE for any enveloped DB that omits or sets
// committed=1; it is FALSE only for an enveloped DB this build wrote with
// the explicit never-committed marker (committed=0).
func (db *DB) ReadActiveMeta() (tree *config.ConfigTree, committed bool, err error) {
	return db.readTreeMeta(db.activePath())
}

// WriteActive persists the active configuration to disk atomically. The
// on-disk envelope is stamped committed=1 (a real successful commit/sync).
func (db *DB) WriteActive(tree *config.ConfigTree) error {
	return db.writeTreeMarked(db.activePath(), tree, true)
}

// WriteActiveMarker persists tree as the active config with an explicit
// #1922 step-0 committed marker. committed=false writes the never-committed
// marker used by the Item 1b first-commit rollback (enterBootstrapMode):
// the empty tree on disk must NOT later classify as operator-committed-empty.
func (db *DB) WriteActiveMarker(tree *config.ConfigTree, committed bool) error {
	return db.writeTreeMarked(db.activePath(), tree, committed)
}

// DeleteActive durably removes active.json (#19261). Absent is not an error;
// removal routes through fsatomic.RemoveDurable so the parent directory is
// fsynced (matching DeleteConfirm, #4864/#17283). Used when a commit-confirmed
// rollback restores a #10297 absent-active fail-closed state so a restart does
// not load a materialized committed-empty active.json into bootClassNormal.
func (db *DB) DeleteActive() error {
	if _, err := fsatomic.RemoveDurable(db.activePath()); err != nil {
		return fmt.Errorf("delete active config: %w", err)
	}
	return nil
}

// confirmRecord is the persisted pending commit-confirmed state (#4577). It
// survives a daemon crash/reboot INSIDE the confirm window so the
// auto-rollback safety hatch is not silently lost: the in-memory
// time.AfterFunc rollback timer does not outlive the process, so without this
// record a crash before the operator confirms would make an UNCONFIRMED config
// permanent (the classic management-stranding trap). Store.Load re-arms the
// timer when the deadline is still in the future, or rolls back to PrevTree
// when it already passed during downtime.
type confirmRecord struct {
	// Deadline is the absolute wall-clock time the confirm window expires.
	Deadline time.Time `json:"deadline"`
	// ArmedAt and ArmedBootID identify the wall-clock/OS incarnation at arm
	// time. Recovery treats a current wall clock earlier than ArmedAt as
	// conclusive backward-step evidence and bounds the re-armed timer by the
	// original duration. They cannot substitute for a monotonic deadline,
	// which does not survive reboot.
	ArmedAt     time.Time `json:"armed_at,omitempty"`
	ArmedBootID string    `json:"armed_boot_id,omitempty"`
	// still-unconfirmed commit-confirmed. For a NESTED confirmed commit it
	// stays the ORIGINAL last-confirmed config (mirrors confirmPrevTree).
	PrevTree *config.ConfigTree `json:"prev_tree"`
	// FirstCommit records that PrevTree is the empty bootstrap tree (the
	// commit-confirmed was the first commit on a fresh store, confirmPrevCfg
	// was nil at arm time). The rollback must then re-enter never-committed
	// state (committed=0 marker), matching the in-memory PromoteRollback
	// #1922 Item 1b path — not persist an operator-committed-empty config.
	FirstCommit bool `json:"first_commit"`
	// PrevAbsent records that the commit-confirmed window was armed out of a
	// #10297 absent-active fail-closed state (active.json was absent while
	// rollback/.configdb markers survived, #19261). PrevTree holds only an
	// empty placeholder tree, NOT an operator-committed empty config; rollback
	// must durably remove active.json and keep compiled=nil /
	// ErrConfigAbsentWithHistory rather than writing a committed-empty DB.
	PrevAbsent bool `json:"prev_absent,omitempty"`
	// GuardedHash binds this record to the still-UNCONFIRMED config it guards —
	// the sha256 of the active tree's Format() text at arm time (#5835). On boot
	// recovery, if the loaded active config's hash differs, a later commit /
	// confirm has advanced the active config but this record's durable removal
	// had failed: the record is STALE and must NOT resurrect a rollback of an
	// unrelated, already-confirmed generation. An empty GuardedHash marks a
	// legacy record (written before #5835); recovery then skips the binding
	// check and behaves exactly as #4577, preserving the cross-upgrade
	// auto-rollback hatch (confirmRecord evolves via additive JSON fields).
	GuardedHash string `json:"guarded_hash,omitempty"`
	// PreviousHash is the active tree hash that preceded this arm. During a
	// commit-confirmed re-arm the new record must be durable before active.json
	// changes, so recovery accepts this alias until the candidate becomes
	// durable and the record can be finalized.
	PreviousHash string `json:"previous_hash,omitempty"`
	// PreviousDeadline is the expiry that belongs to PreviousHash. It lets
	// recovery preserve the old window at a record boundary while Deadline
	// remains the new candidate's provisional expiry.
	PreviousDeadline time.Time `json:"previous_deadline,omitempty"`
	// Resolved marks this record as a RESOLUTION TOMBSTONE (#8565): the window
	// it describes was already resolved — confirmed, superseded, or rolled back
	// — and only the DURABLE DELETION of this file was still owed. Recovery must
	// therefore neither re-arm its timer nor revert to its PrevTree; it must
	// finish the deletion.
	//
	// Without it, "window pending" and "window RESOLVED but the deletion failed"
	// are the same bytes on disk. #5835's GuardedHash check separates them only
	// when the resolution CHANGED the active config; a confirmation does not
	// change it at all (`ConfirmCommit` / `ConfirmPendingOnDemotion` replace no
	// tree), so the hash still matches and recovery reverts a config the
	// operator explicitly confirmed.
	//
	// Written durably BEFORE the delete it precedes, and only at the point the
	// removal is actually reached — which #5473 already defers until the
	// resolving write is durable — so a tombstone never marks a window whose
	// resolution did not take effect. A tombstone write that itself fails
	// degrades to exactly the pre-#8565 behaviour, never worse.
	//
	// Unlike ordinary config fields, every confirm field changes recovery
	// safety. The versioned outer envelope makes this record unreadable to a
	// pre-envelope reader, while ReadConfirm refuses unknown fields rather than
	// allowing an older reader to ignore a new safety marker.
	Resolved bool `json:"resolved,omitempty"`
}

const (
	confirmEnvelopeMagic   = "#xpf-confirm-envelope"
	confirmEnvelopeVersion = 1
)

// stripConfirmEnvelope validates the safety-record format gate. Unenveloped
// JSON remains readable for upgrades from existing builds; writes always carry
// the magic header, which makes pre-gate readers fail closed instead of
// silently ignoring fields they do not understand.
func stripConfirmEnvelope(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte(confirmEnvelopeMagic)) {
		return data, nil
	}
	nl := bytes.IndexByte(data, '\n')
	if nl < 0 {
		return nil, fmt.Errorf("confirm envelope: header line has no terminating newline")
	}
	fields := strings.Fields(string(data[:nl]))
	wantVersion := fmt.Sprintf("v=%d", confirmEnvelopeVersion)
	if len(fields) != 2 || fields[0] != confirmEnvelopeMagic {
		return nil, fmt.Errorf("confirm envelope: malformed header")
	}
	if fields[1] != wantVersion {
		return nil, fmt.Errorf("confirm envelope version %q is unsupported; this build supports %s",
			fields[1], wantVersion)
	}
	return data[nl+1:], nil
}

// confirmPath returns the path to the pending commit-confirmed state file.
func (db *DB) confirmPath() string {
	return filepath.Join(db.dir, "confirm.json")
}

// WriteConfirm persists the pending commit-confirmed state durably (#4577):
// temp + fsync + rename + dir fsync, so the deadline+rollback-target survive
// power loss. The embedded PrevTree may carry secret leaves (IKE PSK, auth
// keys), so it is encrypted with the same master-password machinery as
// active.json (keyed off the prev tree's master-password leaf) and written
// owner-only 0600. The safety record has its own versioned outer envelope;
// unknown fields are refused because an older reader could otherwise ignore a
// resolution marker and resurrect a rollback.
func (db *DB) WriteConfirm(rec *confirmRecord) error {
	data, err := db.encodeConfirm(rec)
	if err != nil {
		return err
	}
	// #9014: through the rbWriteFileDurable seam, not fsatomic directly, so a
	// test can fail the ARM write. Until this issue there was no way to
	// exercise the failure path at all, which is part of why it was the one
	// confirm-durability leg with no health state — nothing could reach it.
	if err := rbWriteFileDurable(db.confirmPath(), data, 0600); err != nil {
		return fmt.Errorf("persist confirm state: %w", err)
	}
	return nil
}

// ReadConfirm loads the pending commit-confirmed state, or (nil, nil) if none
// is persisted (#4577). A GENUINELY ABSENT record is not an error — the
// no-confirm-pending path returns (nil, nil).
//
// A record that is PRESENT but structurally or semantically DEGENERATE is
// rejected with an error rather than returned as a valid pending confirm
// (#5637, codex-review-181 M29). This mirrors the #5474 readTreeMeta hardening:
// json.Unmarshal of a top-level `null` (or `{}`) into *confirmRecord SUCCEEDS
// and yields a ZERO-VALUE record — Deadline is the zero time and PrevTree is
// nil. recoverPendingConfirmLocked would then read time.Now().After(zeroTime)
// as TRUE (an "expired" window) and synthesize a rollback to an EMPTY prev
// tree, silently WIPING the just-loaded active config to policy-absent
// (fail-open) on boot; or, inside a live window, re-arm a timer off a bogus
// deadline. requireJSONObject alone is insufficient — `{}` is a valid object
// yet carries no usable deadline/target — so both the raw-shape gate AND a
// decoded field check are required.
//
// recoverPendingConfirmLocked already treats a read error as fail-closed (log
// + skip restore, keep the loaded active config, never panic), so a degenerate
// record can no longer drive a bogus empty rollback.
func (db *DB) ReadConfirm() (*confirmRecord, error) {
	// #8597 (muse-004 K70): BOUNDED. This module's own answer to an unbounded
	// authoritative read is ReadBoundedFile (#6753/#4909) — which also refuses a
	// non-regular file — and the most privileged reads on the boot path were the
	// ones still using os.ReadFile.
	data, err := rbReadBoundedFile(db.confirmPath(), MaxConfigSize)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read confirm state: %w", err)
	}
	data, err = stripConfirmEnvelope(data)
	if err != nil {
		return nil, fmt.Errorf("read confirm state: %w", err)
	}
	data, decrypted, err := db.maybeDecryptTreeJSON(data, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt confirm state: %w", err)
	}
	// Unexpected-plaintext warning (#14172, #4579 A4-06 parity). When the
	// rollback target declares a master-password every write path seals the
	// body (encodeConfirm now also seals under the guarded tree's cover —
	// see below), so a record that reads back plaintext while its PrevTree
	// declares a master-password was written without the AES-GCM envelope:
	// a pre-#14172 build, a restore from an unencrypted backup, or
	// tampering. Reaching this state needs write access to the 0600/0700
	// .configdb (root/owner), so it is not a privilege-escalation vector;
	// the warn makes the silent at-rest exposure visible instead of
	// loading the cleartext secrets without a trace. The guarded-tree half
	// of the judgement lives in recoverPendingConfirmLocked, which knows
	// the loaded active tree; ReadConfirm itself only sees PrevTree.
	// Legacy plaintext records stay READABLE — rejecting them would strand
	// every pending window written before the cover existed — and instead
	// warn here and rely on GuardedHash/PreviousHash/Resolved/deadline
	// checks in recovery to contain a tampered record (a record whose
	// hashes no longer bind the active config is stale-dropped, never
	// rolled back). The warning is boot/recovery-paced, never per-packet.
	// Reject a null/array/scalar top-level body BEFORE decoding: a literal
	// `null` decodes into a zero-value confirmRecord with NO error (#5637). The
	// encrypted write path always inner-marshals a struct to an object, so this
	// only rejects genuinely malformed plaintext/decrypted state, never a
	// legitimately-written record.
	if err := requireJSONObject(data); err != nil {
		return nil, fmt.Errorf("parse confirm state: %w", err)
	}
	rec := &confirmRecord{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(rec); err != nil {
		return nil, fmt.Errorf("parse confirm state: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("multiple JSON values")
		}
		return nil, fmt.Errorf("parse confirm state: %w", err)
	}
	// A structurally-valid object can still be semantically degenerate — `{}`
	// decodes with a zero Deadline and a nil PrevTree. A pending confirm without
	// a non-zero deadline is meaningless (the zero time is always "already
	// expired", so recovery would immediately roll back), and one without a
	// rollback target would revert to an empty tree. A legitimately-written
	// record has a non-zero deadline (normally time.Now().Add(window), but
	// #12167 recovery writes a past sentinel) and a non-nil PrevTree
	// (confirmPrevTree = s.active.Clone(), non-nil even for a first commit —
	// FirstCommit distinguishes the empty bootstrap case), so rejecting these
	// degenerate shapes never touches a valid record.
	if rec.Deadline.IsZero() {
		return nil, fmt.Errorf("parse confirm state: pending commit-confirmed record has no deadline")
	}
	if rec.PrevTree == nil {
		return nil, fmt.Errorf("parse confirm state: pending commit-confirmed record has no rollback target")
	}
	if !decrypted && confirmNeedsEncryption(rec, nil) {
		slog.Warn("pending commit-confirmed record declares a master-password but was read as "+
			"UNENCRYPTED plaintext (expected an AES-GCM envelope) — the record "+
			"may have been written before the guarded-tree cover, downgraded, restored from an "+
			"unencrypted backup, or tampered with; its secrets are exposed at rest",
			"path", db.confirmPath(), "issue", "#14172")
	}
	return rec, nil
}

// DeleteConfirm removes the pending commit-confirmed state file (#4577).
// Absent is not an error.
//
// The removal is a DURABLE transition (#4864): after a successful unlink the
// parent directory is fsynced so the directory-entry removal survives a
// crash/power-loss. WriteConfirm persists confirm.json through
// fsatomic.WriteFileDurable (temp + fsync + rename + dir fsync); without a
// matching dir fsync here a *successful* unlink is not durable, so a crash in
// the window before the dirent flushes can replay the stale confirm.json on
// reboot — and recoverPendingConfirmLocked would then revert an
// already-confirmed config (re-diverging a confirmed HA standby). Routes
// through fsatomic.RemoveDurable (#17283), which unconditionally fsyncs the
// parent directory even when confirm.json is already absent (#5835) so an
// absent-file retry after a post-unlink sync failure still reaches durability.
func (db *DB) DeleteConfirm() error {
	if _, err := fsatomic.RemoveDurable(db.confirmPath()); err != nil {
		return fmt.Errorf("delete confirm state: %w", err)
	}
	return nil
}

// readTreeMeta reads and parses a config tree from a JSON file, returning
// the #1922 step-0 committed marker alongside it. Returns (nil, true, nil)
// if the file doesn't exist (absent => start-fresh; committed is irrelevant
// but defaults true so an absent-DB caller never sees a spurious
// never-committed signal). A legacy (no-envelope) DB also reads committed.
func (db *DB) readTreeMeta(path string) (*config.ConfigTree, bool, error) {
	// #8597 (muse-004 K70): BOUNDED — see ReadConfirm above. This is the SSOT
	// the daemon must load to take over, so it was the least bounded read of
	// the most important file.
	data, err := ReadBoundedFile(path, MaxConfigSize)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, true, nil
		}
		return nil, true, fmt.Errorf("read %s: %w", path, err)
	}
	// Config compatibility envelope (#1917 increment B). The envelope is
	// the OUTERMOST framing — a magic header line prepended to the
	// (possibly-encrypted) body. Strip+validate it BEFORE decryption so a
	// too-new DB fails closed here, never silently empty-loads. A body
	// with no envelope is a pre-floor (legacy) DB and is read unchanged
	// (committed defaults true — migration rule C3).
	committed := true
	// #7176 (C179-053): the AAD for the body is the stored header line, but
	// ONLY for envelopes stamped at or above envelopeAADFormatVersion. Below
	// that the body was sealed with nil AAD and must be opened the same way.
	//
	// The gate reads the STORED v=, not this build's constant, and that is what
	// makes a forced downgrade fail closed: rewriting a v2 header to v=1 selects
	// the nil-AAD path against a ciphertext sealed with AAD, so the tag check
	// fails. Editing anything else in a v2 header — the committed= marker
	// included — changes the AAD and fails the same way.
	var aad []byte
	if hasEnvelope(data) {
		body, hdr, eerr := stripEnvelope(data)
		if eerr != nil {
			return nil, true, fmt.Errorf("read %s: %w", path, eerr)
		}
		if hdr.FormatVersion >= envelopeAADFormatVersion {
			aad = envelopeHeaderLineBytes(data)
		}
		// #9898 F-035: verify the unencrypted header/body binding when the
		// writer stamped one. Absent on every pre-fix envelope (read on —
		// migration, no flag day); present on every post-fix unencrypted
		// write, where a naive committed=/body edit without a recomputed
		// digest fails closed here instead of silently changing the boot
		// class. Verified over the STORED body (pre-decrypt), so a field on
		// an encrypted body — which the writer never produces — is checked
		// against the ciphertext uniformly rather than specially.
		if verr := verifyBodySHA256(envelopeHeaderLineBytes(data), body); verr != nil {
			return nil, true, fmt.Errorf("read %s: %w", path, verr)
		}
		data = body
		committed = hdr.Committed
	}

	data, decrypted, err := db.maybeDecryptTreeJSON(data, aad)
	if err != nil {
		return nil, true, fmt.Errorf("decrypt %s: %w", path, err)
	}

	// Reject a body whose top-level JSON is not an OBJECT (#5474 fail-open).
	// Go's json.Unmarshal([]byte("null"), &ConfigTree{}) returns NO error and
	// leaves the tree at its zero value — a semantically EMPTY config. A
	// legacy/plaintext (or enveloped-but-unencrypted) active body of literal
	// `null` would therefore decode to an empty tree and Store.Load would
	// compile+boot it normally, so the firewall comes up with policy ABSENT
	// (fail-open) instead of failing closed. Syntactically-invalid bodies and
	// top-level arrays/scalars already error against the struct target, but
	// `null` is syntactically valid and decodes to zero policy — this is the
	// specific gap. Authoritative persisted state must REJECT malformed/partial
	// top-level JSON, so require a JSON object here.
	//
	// data is the FINAL plaintext ConfigTree body: the #1917 envelope has been
	// stripped and any AES-GCM ciphertext decrypted, so this frames the check
	// exactly where a plaintext ConfigTree JSON is about to be decoded. The
	// encrypted-envelope path is unaffected (its inner body always marshals
	// from a struct to an object), the valid empty config `{}` still passes,
	// and well-formed populated objects decode byte-for-byte as before.
	// Store.Load tags the returned error with ErrConfigDBUnreadable, so a null/
	// array/scalar DB becomes a fatal fail-closed boot, not a blind bootstrap.
	if err := requireJSONObject(data); err != nil {
		return nil, true, fmt.Errorf("parse %s: %w", path, err)
	}
	// #9898 F-001: the top-level key set must be exactly the ConfigTree
	// shape. requireJSONObject only checks the leading byte and the typed
	// decode below drops unknown keys, so any JSON object — {"bogus":{}} —
	// used to boot as a (possibly empty) policy with no signal. Reject
	// anything but the one known key, case-folded exactly the way
	// encoding/json folds it, so "children" reads and "evil" refuses.
	// Deliberately TOP-LEVEL ONLY: nested Node fields evolve additively
	// and recursive strictness would brick boots on benign schema drift;
	// a future new ROOT field needs its own explicit compat decision here.
	// Duplicate keys keep Go's last-wins replacement, same as the typed
	// decode. The valid empty config {} carries no keys and passes.
	if err := requireKnownTopLevelKeys(data); err != nil {
		return nil, true, fmt.Errorf("parse %s: %w", path, err)
	}

	tree := &config.ConfigTree{}
	if err := json.Unmarshal(data, tree); err != nil {
		return nil, true, fmt.Errorf("parse %s: %w", path, err)
	}

	// Unexpected-plaintext warning (#4579 A4-06). When master-password is
	// set, every write path encrypts the body (maybeEncryptTreeJSON keyed
	// off the tree's master-password leaf), so a config that DECLARES a
	// master-password should never be read back as plaintext. If it is,
	// the file was written without the AES-GCM envelope — a downgrade to
	// an older build, a restore from an unencrypted backup, or tampering.
	// Reaching this state needs write access to the 0600/0700 .configdb
	// (root/owner), so it is not a privilege-escalation vector; the warn
	// makes the silent at-rest exposure visible instead of loading the
	// cleartext secrets without a trace. Boot-time / commit-paced read, so
	// a one-time slog.Warn is safe (never in a per-packet/-session loop).
	if !decrypted && masterPasswordPRF(tree) != "" {
		slog.Warn("configuration declares a master-password but was read as "+
			"UNENCRYPTED plaintext (expected an AES-GCM envelope) — the config "+
			"may have been downgraded, restored from an unencrypted backup, or "+
			"tampered with; secrets are exposed at rest",
			"path", path, "issue", "#4579")
	}
	return tree, committed, nil
}

// requireJSONObject rejects a persisted config body whose top-level JSON is
// not an OBJECT ("{...}"). It closes the #5474 fail-open gap: a top-level
// `null` decodes into *ConfigTree without error (zero value = empty config),
// and a top-level array or scalar, while already rejected by the struct
// target's own decode, is caught here first with an intention-revealing error.
// The valid empty config `{}` passes. The check inspects only the leading
// non-whitespace byte (JSON insignificant whitespace is space/tab/CR/LF); the
// subsequent json.Unmarshal still fully validates object well-formedness.
func requireJSONObject(data []byte) error {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 {
		return fmt.Errorf("config body is empty, not a JSON object")
	}
	if trimmed[0] != '{' {
		// Surface a short prefix so a `null`/array/scalar body is identifiable
		// in the fail-closed boot log without dumping a large or secret-bearing
		// body.
		snippet := trimmed
		if len(snippet) > 16 {
			snippet = snippet[:16]
		}
		return fmt.Errorf("config body is not a JSON object (top-level starts with %q); "+
			"a null/array/scalar body decodes to an EMPTY config and would boot with "+
			"policy absent (fail-open) — refusing", string(snippet))
	}
	return nil
}

// requireKnownTopLevelKeys rejects a persisted config body whose top-level
// JSON object carries any key outside the ConfigTree shape (#9898 F-001).
// The typed decode drops unknown keys silently, so without this gate a body
// like {"bogus":{}} decodes to a zero (empty-policy) tree and boots with
// policy absent — the same fail-open direction #5474 closed for `null`.
// Only the single known key is accepted, case-folded the way encoding/json
// folds field matches; nested objects keep the typed decode's lenient
// behavior. A body that is not a decodable object (e.g. "{truncated") is
// left for the typed decode below, which owns that error site.
func requireKnownTopLevelKeys(data []byte) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil
	}
	for k := range obj {
		if !strings.EqualFold(k, "Children") {
			return fmt.Errorf("config body has unknown top-level key %q (want only \"Children\"); "+
				"unknown keys decode to an EMPTY config and would boot with policy absent "+
				"(fail-open) — refusing", k)
		}
	}
	return nil
}

// writeTree persists a config tree to a JSON file durably (#1894,
// DurableState class): temp + fsync + rename + dir fsync, so a commit
// that reported success cannot be silently lost to a power cut — the
// guarantee the #1799 persist-before-promote contract is built on.
func (db *DB) writeTreeMarked(path string, tree *config.ConfigTree, committed bool) error {
	data, err := json.MarshalIndent(tree, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	// #7176 (C179-053): the header must exist BEFORE the seal, because it IS
	// the AAD. The reader's v= gate rejects every v2 envelope on a pre-v2
	// build, encrypted or plaintext. The min-reader floor is more specific:
	// encrypted v2 bodies use header AAD and therefore require a v2-capable
	// reader, while an unencrypted body has no ciphertext whose authentication
	// would be lost by reading it at a lower format floor.
	//
	// The alternative — leaving min-reader at 1 always — is also fail-closed,
	// but an old build would report an opaque "decrypt config tree" failure
	// instead of the envelope layer's explicit "too new" message. A confusing
	// error during a rollback is the worst time for one.
	encrypted := masterPasswordPRF(tree) != ""
	minReader := EnvelopeMinReaderVersion
	if encrypted {
		minReader = envelopeAADFormatVersion
	}
	header := buildEnvelopeHeaderLine(db.writerVersion, committed, minReader)

	var aad []byte
	if encrypted {
		aad = header
	}
	data, err = db.maybeEncryptTreeJSON(data, tree, aad)
	if err != nil {
		return fmt.Errorf("encrypt config: %w", err)
	}

	// #9898 F-035: stamp the header/body binding on UNENCRYPTED bodies, so
	// a naive committed= flip or corruption fails closed on read (see
	// verifyBodySHA256). Encrypted bodies are excluded: their header is
	// already bound by the keyed AAD, and a zero-slot-then-fill here would
	// authenticate bytes that are never stored (the seal covers the final
	// header), breaking every decrypt. Computed over the final body bytes,
	// exactly what the reader verifies.
	if !encrypted {
		header = fillBodySHA256(slottedBodySHA256Header(header), data)
	}

	// Wrap the (possibly-encrypted) body in the config compatibility
	// envelope (#1917 increment B). The magic header line makes a pre-floor
	// reader fail closed (its json.Unmarshal rejects a leading '#'), so a
	// future format bump can never silently empty-load on an old reader.
	// committed stamps the #1922 step-0 marker.
	out := make([]byte, 0, len(header)+len(data))
	out = append(out, header...)
	data = append(out, data...)

	// #9617: refuse bytes the reader will refuse. Load, rollback and candidate
	// reads all go through ReadBoundedFile(path, MaxConfigSize), and a JSON
	// tree can be many times its config text (18x for a run of small groups
	// stanzas), so a config that passes every INPUT bound (the parse budget,
	// checkConfigSize) can still serialize past the ceiling. Checked on the
	// envelope-wrapped, possibly-encrypted bytes, which are exactly what the
	// reader counts, and BEFORE the write: the file on disk stays the previous
	// readable generation, and a commit fails pre-promotion with its candidate
	// intact instead of succeeding into a DB the next Load refuses.
	if err := checkPersistSize(path, len(data)); err != nil {
		return err
	}

	// Owner-only 0600 (#4056): active.json and confirm.json carry configuration
	// state, including secret leaves (IKE PSK, WireGuard/auth keys, SNMP
	// community). When master-password is set the body is AES-GCM encrypted,
	// but when it is not the secrets are cleartext — either way the DB must not
	// be world-readable. The daemon runs as the owner, so 0600 does not affect
	// read-back.
	if err := fsatomic.WriteFileDurable(path, data, 0600); err != nil {
		return fmt.Errorf("persist %s: %w", path, err)
	}
	return nil
}

// encodeConfirm produces the exact bytes WriteConfirm persists: the indented
// record, encrypted under the rollback target's master-password when it has
// one, else under the guarded tree's cover profile when commitConfirmedLocked
// set one (#14172: adding a master-password in the guarded commit must not
// leave the confirm record — rollback target and safety fields alike — in
// cleartext while active.json from the same commit is encrypted). It refuses
// a record ReadConfirm would refuse (#9617), so the commit-confirmed path can
// size-check the record BEFORE it promotes anything
// (commitConfirmedLocked) using the same function the write uses.
// widestConfirmDeadline is a deadline whose JSON is as long as any deadline's
// can be, for sizing a confirm record before its real deadline exists (#9617).
// time.Time marshals as RFC3339Nano: every date and clock field is fixed
// width, the fraction drops its trailing zeros (so nine significant digits is
// the longest), and the zone is "Z" at a zero UTC offset but "+hh:mm" at any
// other. The zone therefore depends on the instant, not only the location: a
// Europe/London deadline is "Z" in winter and "+01:00" in summer. This value
// is the widest form for every clock and zone.
var widestConfirmDeadline = time.Date(2000, 1, 1, 0, 0, 0, 999999999, time.FixedZone("", 60*60))

func (db *DB) encodeConfirm(rec *confirmRecord) ([]byte, error) {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal confirm state: %w", err)
	}
	if prf := db.confirmEncryptionPRF(rec.PrevTree, db.writeConfirmCover); prf != "" {
		data, err = db.encryptTreeJSON(data, prf, nil)
		if err != nil {
			return nil, fmt.Errorf("encrypt confirm state: %w", err)
		}
	}
	header := []byte(fmt.Sprintf("%s v=%d\n", confirmEnvelopeMagic, confirmEnvelopeVersion))
	enveloped := make([]byte, 0, len(header)+len(data))
	enveloped = append(enveloped, header...)
	enveloped = append(enveloped, data...)
	if err := checkPersistSize(db.confirmPath(), len(enveloped)); err != nil {
		return nil, err
	}
	return enveloped, nil
}

// ErrPersistExceedsReadCeiling reports that an artifact the store is about to
// persist is larger than the ceiling its own reader enforces (#9617).
//
// Every active tree and confirm record this package writes is read back through
// ReadBoundedFile(path, MaxConfigSize) at Load/recovery. Before #9617 no writer
// checked the bytes it was about to persist against that ceiling, so an
// accepted commit could write an active DB the next Load refuses
// (ErrConfigDBUnreadable: the daemon does not come back), and a successful
// commit confirmed could write a confirm.json the next boot refuses (the
// rollback window is silently lost). A writer's domain must be a subset of its
// reader's; this is the writer half of that invariant.
var ErrPersistExceedsReadCeiling = errors.New("refusing to persist an artifact its reader would refuse")

// checkPersistSize applies the reader's exact boundary: ReadBounded refuses
// len > max and accepts len == max, so this refuses n > MaxConfigSize and
// nothing else. TestPersistSizeGateMatchesReaderBoundary_9617 pins the pair.
func checkPersistSize(path string, n int) error {
	if n > MaxConfigSize {
		return fmt.Errorf("%w: %s would be %d bytes, over the %d byte ceiling enforced when it is read back, so the next load would reject it",
			ErrPersistExceedsReadCeiling, filepath.Base(path), n, MaxConfigSize)
	}
	return nil
}
