// Package journal implements the configstore commit audit trail as a
// compact, rotated, tail-readable JSONL log (#1896).
//
// History: the v1 journal (pkg/configstore/journal.go, deleted in
// #1896) appended the FULL compiled *config.Config per commit and every
// history view re-read and re-unmarshaled the entire file — O(lifetime
// commits x config size) per `show system commit`, no rotation, and the
// compiled payload (including secrets) sat in a 0644 file forever while
// being read by nobody: both renderers print only Timestamp, Action and
// Detail, and full config trees already live in the rollback slots with
// explicit retention.
//
// v2 entries are compact metadata only and the file is written
// owner-only 0600 (#4579 A4-02): although the metadata is not itself a
// secret store, Detail carries the operator's free-text commit comment
// verbatim, so the journal matches the 0600 posture of the rest of the
// config surface (#4056) instead of sitting world-readable. Reads are
// reverse tail scans bounded by the requested limit; the file rotates
// by size with a keep-N segment policy; appends are fsynced
// (operator-paced — the
// commit path already pays several fsyncs for active.json and rollback
// slot 1, see #1894). Legacy fat v1 lines decode tolerantly (unknown
// JSON fields are ignored). First use — the first Log or Tail —
// runs a one-time permission-repair pass (#5188) and a one-time
// legacy-payload scrub (#15143): every OWNED segment
// (the current file plus its rotation siblings .1../.N) is lstat'd and,
// if a pre-0600 build left it more permissive than owner-only, chmod'd
// to 0600, and rotation re-asserts 0600 on the renamed segment. The
// scrub rewrites any segment still carrying v1 before/after payloads
// (the full compiled config, including cleartext REST api-auth
// credentials that the #10826 salted-hash migration missed here)
// without those payloads, atomically at 0600, preserving the
// timestamp/action/detail metadata history renders; a segment that
// cannot be rewritten safely is removed rather than left
// secret-bearing. This closes the residual #4579 A4-02 left: O_APPEND
// ignores the perm arg on
// an EXISTING inode, so an upgraded 0644 current file — and any rotated
// secret-bearing legacy .N segment — otherwise stayed world-readable
// with no migration pass at all. The repair only ever tightens (a
// stricter-than-0600 file is left alone), refuses to follow a symlink
// (lstat, never chmod/scrub through it to an arbitrary target), and surfaces
// failures as warnings rather than swallowing them. Boot never reads
// journal history — the only boot-time touch is Store.Load invoking
// ScrubLegacyPayloads as the #15143 journal arm of the #10826
// migration, so an upgraded box is scrubbed even before its first
// history view or commit.
package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// Entry is a single audit record (schema v2). Legacy v1 entries carried
// full compiled-config "before"/"after" payloads; those fields are gone
// — tolerant decode drops them — and the rollback files (the canonical
// full-config history, saveRollbackFiles in pkg/configstore) carry the
// trees instead.
//
// Principal is the redacted actor/source string for the action. It is
// additive within schema v2: older rows have no field and are read as
// UnknownPrincipal, so existing history remains readable without rewriting
// the append-only journal.
type Entry struct {
	// Schema is 2 for entries written by this package and 0 for
	// legacy v1 lines. Forensic marker only — decode is tolerant in
	// both directions.
	Schema    int       `json:"v,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	// Action: "commit", "commit_confirmed", "commit_confirm" (#16721:
	// a pending commit-confirmed window was confirmed), "auto_rollback",
	// "config_sync", "persist_error", "persist_recovered",
	// "system_action" (destructive maintenance verb, #4108 F8).
	Action string `json:"action"`
	// Detail is the human-readable description (commit comment or
	// error text).
	Detail string `json:"detail,omitempty"`
	// ConfigHash is the sha256 (hex) of the post-action active
	// config tree's Format() text — the same text saveRollbackFiles
	// writes to rollback slots, so `sha256sum <conf>.N` correlates a
	// retained rollback file to its journal entry. Best-effort
	// correlation while the slot is retained (slots shift every
	// commit and only ~50 are kept), NOT a referential-integrity
	// guarantee. Empty for entries that carry no config
	// (persist_error / persist_recovered).
	ConfigHash string `json:"config_hash,omitempty"`
	// Principal is the redacted actor/source. A missing field in a legacy
	// row is migrated in memory to UnknownPrincipal by parseLine.
	Principal string `json:"principal,omitempty"`
}

// UnknownPrincipal is the explicit attribution used when a caller cannot
// know who or what initiated an action. It is never replaced with a guess.
const UnknownPrincipal = "unknown"

// maxPrincipalBytes keeps an untrusted identity label from defeating the
// journal's bounded record/tail guarantees.
const maxPrincipalBytes = 256

// normalizePrincipal applies the journal's redaction rules. Principal values
// are labels, not credentials: controls are replaced so a journal consumer
// cannot be forged with newlines, and long labels are UTF-8 safely truncated
// with an explicit marker. Empty/whitespace-only values become the explicit
// unknown sentinel.
func normalizePrincipal(principal string) string {
	principal = strings.TrimSpace(principal)
	if principal == "" {
		return UnknownPrincipal
	}

	var clean strings.Builder
	clean.Grow(len(principal))
	for _, r := range principal {
		if r < 0x20 || r == 0x7f {
			r = '?'
		}
		clean.WriteRune(r)
	}
	principal = clean.String()
	if len(principal) <= maxPrincipalBytes {
		return principal
	}

	marker := fmt.Sprintf("…[truncated %d bytes]", len(principal)-maxPrincipalBytes)
	keep := maxPrincipalBytes - len(marker)
	if keep < 0 {
		keep = 0
	}
	cut := principal[:keep]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + marker
}

// SchemaV2 marks entries written by this package.
const SchemaV2 = 2

const (
	// DefaultMaxSegmentBytes rotates the current segment once it
	// reaches 1 MiB (~4-7k compact entries).
	DefaultMaxSegmentBytes = 1 << 20
	// DefaultMaxSegments keeps 2 rotated segments next to the
	// current one: bounded worst-case disk ≈ 3 MiB + one fat legacy
	// segment until it ages out.
	DefaultMaxSegments = 2

	// readChunk is the reverse-scan chunk size. Larger lines (legacy
	// fat v1 entries) are assembled across chunks.
	readChunk = 64 << 10

	// maxTailLineBytes caps reverse-scan line assembly (AGY plan-r1
	// F4): a corrupt newline-free segment would otherwise buffer the
	// whole file. 16 MiB is far above any real legacy fat entry; a
	// fragment past the cap is discarded and the scanner resyncs at
	// the previous newline, dropping only the poisoned line.
	maxTailLineBytes = 16 << 20

	// maxJournalEntryBytes caps one marshaled Journal.Log entry (#9898
	// F-110). The only bound used to be the caller belt in
	// Store.journalLog (4 KiB Detail truncate), so a direct Log caller
	// with a pathological Detail got a nil error while the bounded
	// reverse-tail scanner above later discarded the poisoned line — a
	// silently lost audit record with success reported. The bound sits in
	// Log itself: refuse before appendLocked, appending and rotating
	// nothing. 64 KiB holds the belted path (~4.3 KiB typical for a maxed
	// Detail plus framing: ~15x headroom; ~24.8 KiB worst case when every
	// Detail byte JSON-escapes 6x: ~2.6x) and stays 256x below the
	// scanner line cap.
	maxJournalEntryBytes = 64 << 10

	// maxReadAllSegmentBytes caps one segment read on the Tail(0)
	// full-scan path (#9898 F-114). readAllLocked used to io.ReadAll every
	// segment unboundedly; a garbage/huge segment ballooned memory before
	// any check. 16 MiB holds rotated segments (~1 MiB at the defaults)
	// with 16x headroom; a legacy fat v1 segment (which predates rotation
	// and can exceed anything) fails closed with a loud error instead of
	// materializing unboundedly or returning partial-as-complete history.
	// The guarantee is per segment: aggregate raw input is bounded by
	// (maxSegments+1) x this cap. Valid entries still allocate per entry
	// (inherent to "read everything"); what the cap plus the incremental
	// iteration below remove is AMPLIFICATION — notably bytes.Split's
	// per-line descriptors, which cost ~384 MiB for 16 MiB of blank lines.
	maxReadAllSegmentBytes = 16 << 20
)

// Journal is an append-only, size-rotated JSONL audit log. All methods
// are goroutine-safe via an internal mutex: ListCommitHistory readers
// do NOT hold the configstore Store.mu, and without internal locking a
// reader that opens the current segment while Log rotates it to ".1"
// would read the same inode under both names and duplicate entries.
//
// Lock discipline (#4829): j.mu guards the SEGMENT STATE (rotation, the
// current-file inode, the buffered append), NOT the per-write fsync.
// Log holds j.mu only for rotation + open + the buffered f.Write, then
// RELEASES it before the synchronous f.Sync/SyncDir. A concurrent Tail
// takes the same j.mu, so it is still serialized against rotation (no
// duplicate inode) and against the write itself (no torn read), but it
// no longer blocks for the writer's fsync duration.
type Journal struct {
	mu              sync.Mutex
	path            string
	maxSegmentBytes int64
	maxSegments     int
	// migrated guards the one-time permission-repair pass (#5188) so it
	// runs once on first use, under j.mu, and is a no-op thereafter. It is
	// set only when EVERY segment repair succeeds (#9898 F-113): a failure
	// leaves it false so the next use retries, instead of sticking true
	// after one warn and never looking again.
	migrated bool
	// scrubbed guards the one-time legacy-payload scrub (#15143) with
	// the same discipline as migrated: set only when every owned
	// segment was examined and any legacy segment was rewritten (or
	// purged) successfully, so a failure retries on the next use
	// instead of leaving cleartext in place after one warning.
	scrubbed bool
	// legacyDegraded mirrors permsDegraded for the #15143 scrub: the
	// last scrub attempt failed and a legacy segment may still carry
	// cleartext api-auth credentials. Guarded by j.mu; read via
	// LegacyScrubDegraded. Cleared only by a fully-successful scrub.
	legacyDegraded bool
	// scrubNormalized is set by the scrub when it rewrote a segment
	// during the current first-use pass, and consumed (cleared) by
	// the Tail that triggered the pass so freshly-scrubbed entries
	// keep their legacy Schema=0 identity in that view (#15143).
	// Guarded by j.mu.
	scrubNormalized bool
	// permsDegraded reports that the last permission-repair attempt FAILED
	// (or a rotation re-assert failed since) and world-readable history
	// may still be exposed (#9898 F-113). Guarded by j.mu; read via
	// PermRepairDegraded. Cleared only by a fully-successful repair pass.
	permsDegraded bool
	// syncFile fsyncs a fully-written segment for durability. It is a
	// field only so tests can inject a slow/blocking fsync and prove Tail
	// does not stall behind it (#4829); production always uses
	// (*os.File).Sync. Called with j.mu RELEASED.
	syncFile func(*os.File) error
	// syncDir fsyncs the directory after a create or rotation, so the
	// NAMESPACE change is durable. A seam for the same reason syncFile is one:
	// #9057's defect was that this call was SKIPPED when syncFile failed, and
	// an outcome-only assertion cannot see a directory fsync that did not
	// happen — fsync leaves no artifact. Defaults to fsatomic.SyncDir.
	syncDir func(string) error
	// openFile is the append open seam. It lets tests inject a failure after a
	// rotation and prove that the rotated namespace still gets fsynced.
	openFile func(string, int, os.FileMode) (*os.File, error)
	// readTailByte reads the final byte of a non-empty segment for the torn-tail
	// guard (#19601). Nil in production (defaults to f.ReadAt at size-1); seam
	// lets tests inject a transient tail-read failure after a partial line.
	readTailByte func(*os.File, int64) (byte, error)
	// inflight counts appends whose bytes are written but whose fsync has
	// not completed yet, keyed by the INODE they were written to (#7174
	// C06). Guarded by j.mu. Key 0 is the sentinel for "inode could not be
	// determined" — no real inode is 0, and rotation treats an outstanding
	// sentinel as unproven and defers, because it cannot show the segment it
	// is about to destroy is not the one being fsynced.
	//
	// This exists because the durability step runs with j.mu RELEASED
	// (#4829), so a writer can be parked between its f.Write and its f.Sync
	// while another writer rotates. Renames are harmless — they preserve the
	// inode, so the parked writer's bytes just move to ".1" — but the
	// rotation also DESTROYS the oldest segment, and once that inode is
	// unlinked the parked writer's fsync still succeeds and Log still returns
	// SUCCESS for an audit record that no longer exists anywhere.
	inflight map[uint64]int

	// dirSyncMu, nsGen, and nsSyncedGen track pending segment-namespace
	// durability barriers across concurrent and subsequent writers (#19600).
	// nsGen bumps under j.mu on create/rotate; nsSyncedGen advances only after
	// a syncDir started at or after that generation succeeds. Lock order is
	// strictly dirSyncMu -> j.mu so Tail never stalls behind syncDir.
	dirSyncMu   sync.Mutex
	nsGen       int64
	nsSyncedGen int64

	// fenced is set true by Fence at the start of a factory reset
	// (#15281 D08-03). Once set, Log is a silent no-op instead of
	// recreating the journal file the zeroize erased (or is erasing)
	// with the prior tenant's principal. Guarded by j.mu; cleared only
	// by Unfence on the fail-closed recoverable-wipe path.
	fenced bool
}

// Option configures a Journal.
type Option func(*Journal)

// WithMaxSegmentBytes overrides the rotation threshold (tests).
func WithMaxSegmentBytes(n int64) Option {
	return func(j *Journal) { j.maxSegmentBytes = n }
}

// WithMaxSegments overrides how many rotated segments are kept (tests).
func WithMaxSegments(n int) Option {
	return func(j *Journal) { j.maxSegments = n }
}

// New creates a journal at the given file path. Out-of-range options
// are clamped to the defaults: maxSegments < 1 would make rotation
// resolve segmentPath(0) — the CURRENT file — and delete the live
// journal (AGY code-r1 F2), and maxSegmentBytes < 1 would rotate on
// every append.
func New(path string, opts ...Option) *Journal {
	j := &Journal{
		path:            path,
		maxSegmentBytes: DefaultMaxSegmentBytes,
		maxSegments:     DefaultMaxSegments,
		syncFile:        (*os.File).Sync,
		syncDir:         fsatomic.SyncDir,
		openFile:        os.OpenFile,
		inflight:        make(map[uint64]int),
	}
	for _, o := range opts {
		o(j)
	}
	if j.maxSegments < 1 {
		j.maxSegments = DefaultMaxSegments
	}
	if j.maxSegmentBytes < 1 {
		j.maxSegmentBytes = DefaultMaxSegmentBytes
	}
	return j
}

// segmentPath returns the path of rotated segment n (1 = newest
// rotated). n == 0 is the current segment.
func (j *Journal) segmentPath(n int) string {
	if n == 0 {
		return j.path
	}
	return fmt.Sprintf("%s.%d", j.path, n)
}

// journalLstat and journalChmod are the permission-repair syscalls, as
// package seams so tests can inject repair failures deterministically
// (#9898 F-113). Production code must never mutate them.
var (
	journalLstat = os.Lstat
	journalChmod = os.Chmod
)

// migratePermsLocked runs once on first use (Log or Tail) and repairs
// the permissions of every OWNED journal segment — the current file and
// its rotation siblings — to owner-only 0600 (#5188). #4579 A4-02 made
// NEW journals 0600, but O_APPEND ignores the perm arg on an existing
// inode, so an upgraded 0644 current file, and any rotated
// secret-bearing legacy .N segment, stayed world-readable with no
// migration pass. Only these journal-owned paths are touched, never an
// unrelated file. Caller holds j.mu.
//
// #9898 F-113: a failed pass is retried on the next use (migrated is set
// only when every repair succeeds) and latched into permsDegraded until
// one succeeds — a failed repair used to be one warning and then silence,
// with the exposure never revisited. Every retry re-warns, so a stuck
// failure stays loud in the logs while the flag carries it for scrapers.
func (j *Journal) migratePermsLocked() {
	// #15143: the legacy scrub runs even when the permission pass has
	// already completed — migrateLegacyLocked has its own one-time
	// guard (j.scrubbed) and retries on failure. Keying the scrub off
	// the migrated early return would strand it after a PermRepair-
	// only retry sequence where perms succeeded first.
	if !j.migrated {
		ok := true
		for seg := 0; seg <= j.maxSegments; seg++ {
			if err := chmodOwnerOnly(j.segmentPath(seg)); err != nil {
				ok = false
			}
		}
		if ok {
			j.migrated = true
			j.permsDegraded = false
		} else {
			j.permsDegraded = true
		}
	}
	j.migrateLegacyLocked()
}

// PermRepairDegraded reports whether journal permission repair is in a
// failed state: the last repair attempt failed (or a rotation re-assert
// failed since) and pre-existing world-readable history may still be
// exposed (#9898 F-113). Appends continue while degraded — journaling must
// never fail a commit — and every use retries the repair.
func (j *Journal) PermRepairDegraded() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.permsDegraded
}

// LegacyScrubDegraded reports whether the #15143 legacy-payload scrub
// is in a failed state: the last scrub attempt failed and a legacy
// segment may still carry cleartext api-auth credentials. Appends and
// reads continue while degraded — journaling must never fail a commit
// — and every use retries the scrub.
func (j *Journal) LegacyScrubDegraded() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.legacyDegraded
}

// ScrubLegacyPayloads runs the #15143 scrub explicitly (first use of
// Log/Tail also runs it via migratePermsLocked). Store.Load calls it
// during the #10826 api-auth migration so the journal arm lands with
// the same migration that hash-rewrites active/rollback/rescue/archive
// copies — boot does not otherwise read the journal, so without this
// hook a Load that migrates credentials would leave the journal copy
// behind until the first history view or commit. Safe to call
// concurrently; failures latch LegacyScrubDegraded and retry on the
// next use instead of failing the caller (journaling must never fail
// a commit or a Load).
func (j *Journal) ScrubLegacyPayloads() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.migrateLegacyLocked()
}

// migrateLegacyLocked runs once on first use (Log or Tail), under
// j.mu, alongside the permission repair: every owned segment that
// still carries a legacy v1 before/after payload is rewritten once
// without those payloads (#15143). Pre-#1896 lines embed the full
// compiled config — including the cleartext REST api-auth password
// and API keys — and the #10826 salted-hash migration rewrote
// active/rollback/rescue/archive copies but had no journal arm, so
// the cleartext survived in .config.journal[.N] at 0600 until
// rotation aged it out. Dropping before/after preserves exactly the
// metadata the renderers print (timestamp/action/detail, plus any
// config_hash/principal a line carries); full trees already live in
// the rollback slots. A segment that cannot be read or rewritten
// safely is removed rather than left secret-bearing (its metadata
// is lost, loudly, instead of its credentials staying on disk).
// Failures latch legacyDegraded and retry on the next use, mirroring
// the #9898 F-113 permission-repair discipline. Caller holds j.mu.
func (j *Journal) migrateLegacyLocked() {
	if j.scrubbed {
		return
	}
	// Every OWNED segment (current + .1..maxSegments) plus any higher
	// .N still on disk from a build that kept more segments: Tail only
	// reads the owned set, but an orphaned .N with legacy payloads
	// would otherwise stay secret-bearing forever after a
	// maxSegments reduction.
	maxSeg := j.maxSegments
	for {
		if _, err := os.Lstat(j.segmentPath(maxSeg + 1)); err != nil {
			break
		}
		maxSeg++
	}
	ok := true
	for seg := 0; seg <= maxSeg; seg++ {
		if err := j.scrubSegmentLocked(j.segmentPath(seg)); err != nil {
			slog.Warn("journal: legacy-payload scrub failed; segment may still carry cleartext credentials, will retry on next use",
				"path", j.segmentPath(seg), "err", err, "issue", "#15143")
			ok = false
		}
	}
	if ok {
		j.scrubbed = true
		j.legacyDegraded = false
	} else {
		j.legacyDegraded = true
	}
}

// scrubSegmentLocked rewrites one segment without legacy payloads.
// It is a no-op (nil) for absent, symlinked, non-regular, v2-only,
// and unparseable-without-payload segments — the read/append paths
// already refuse symlinks and non-regular files loudly, and content
// with no before/after keys carries no compiled-config payload to
// drop. When any line carries a top-level before/after key the whole
// segment is rebuilt from its parseable entries (re-marshaled as
// compact entries, which drops before/after and any other unknown
// field) and installed atomically at 0600 via temp+rename in the
// same directory, followed by a directory fsync. A legacy segment
// past the full-scan cap, unreadable, or whose rewrite would leave
// it empty of parseable entries is removed instead: fail closed
// against the credential, never leave it in place. Caller holds j.mu.
func (j *Journal) scrubSegmentLocked(path string) error {
	fi, err := journalLstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		// Present but unstat-able: cannot prove it is not a legacy
		// secret-bearing segment. Remove it rather than retry forever
		// over bytes we cannot inspect.
		if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
			return fmt.Errorf("stat legacy journal segment: %v; remove failed: %w", err, rmErr)
		}
		return nil
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil // refused loudly by the read/append paths; never follow
	}
	if fi.Size() > maxReadAllSegmentBytes {
		// Oversized alone is not a legacy payload: the #9898 full-scan
		// cap must still refuse this segment loudly on Tail(0), so an
		// oversized v2/corrupt segment is left for that refusal. Only
		// an oversized segment that actually carries before/after is
		// unscrubbable-and-secret-bearing, and only that one is removed.
		carries, cerr := segmentCarriesLegacyPayload(path)
		if cerr != nil {
			return cerr
		}
		if !carries {
			return nil
		}
		slog.Warn("journal: removing oversized legacy journal segment that cannot be scrubbed safely",
			"path", path, "size", fi.Size(), "issue", "#15143")
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove oversized legacy journal segment: %w", err)
		}
		return nil
	}
	f, err := openSegmentNoFollow(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open journal segment for legacy scrub: %w", err)
	}
	data, rerr := io.ReadAll(io.LimitReader(f, maxReadAllSegmentBytes+1))
	f.Close()
	if rerr != nil {
		return fmt.Errorf("read journal segment for legacy scrub: %w", rerr)
	}
	if len(data) > maxReadAllSegmentBytes {
		slog.Warn("journal: removing oversized legacy journal segment that cannot be scrubbed safely",
			"path", path, "size", len(data), "issue", "#15143")
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove oversized legacy journal segment: %w", err)
		}
		return nil
	}
	if !hasLegacyPayload(data) {
		return nil
	}
	var out bytes.Buffer
	kept := 0
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		e := parseLine(line)
		if e == nil {
			continue
		}
		enc, merr := json.Marshal(e)
		if merr != nil {
			continue
		}
		out.Write(enc)
		out.WriteByte('\n')
		kept++
	}
	if kept == 0 {
		slog.Warn("journal: removing legacy journal segment with payloads but no parseable entries",
			"path", path, "issue", "#15143")
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove unparseable legacy journal segment: %w", err)
		}
		return nil
	}
	if err := fsatomic.WriteFileDurable(path, out.Bytes(), 0600); err != nil {
		return fmt.Errorf("rewrite scrubbed journal segment: %w", err)
	}
	j.scrubNormalized = true
	return nil
}

// hasLegacyPayload reports whether any line in data carries a
// top-level "before" or "after" key — the v1 compiled-config payload
// fields. The check is textual (not a per-line unmarshal) so a fat
// legacy line is detected without materializing the config it embeds;
// the keys appear at the start of the payload fields in every v1
// line the old writer produced, and a false positive only costs a
// rewrite that drops unknown fields anyway.
func hasLegacyPayload(data []byte) bool {
	return bytes.Contains(data, []byte(`"before":`)) ||
		bytes.Contains(data, []byte(`"after":`)) ||
		bytes.Contains(data, []byte(`"before" :`)) ||
		bytes.Contains(data, []byte(`"after" :`))
}

// segmentCarriesLegacyPayload probes a segment's head for a legacy
// payload marker without reading it whole (the caller already knows
// it exceeds the scrub read cap). The first v1 line's before/after
// keys sit within its first bytes; a payload buried past the window
// in an oversized segment is the accepted residual — rotation ages
// it out and the full-scan cap still refuses the segment loudly in
// the meantime. Errors are returned so the scrub retries rather
// than guessing.
func segmentCarriesLegacyPayload(path string) (bool, error) {
	f, err := openSegmentNoFollow(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("open oversized journal segment for legacy probe: %w", err)
	}
	defer f.Close()
	head := make([]byte, 64<<10)
	n, _ := f.ReadAt(head, 0)
	return hasLegacyPayload(head[:n]), nil
}

// chmodOwnerOnly tightens path to 0600 when it is a regular file whose
// mode grants any access beyond owner read/write. It only ever tightens:
// a file that is already 0600 or stricter is left untouched, so a
// deliberately locked-down journal is never loosened. A symlink is
// refused — the path is lstat'd and the link is never followed to chmod
// an arbitrary target — and a missing path is a no-op. Failures are
// surfaced as warnings (#5188 "surface failures"), not swallowed, AND
// returned (#9898 F-113) so the caller can retry and latch degraded state.
// Skips (absent, symlink, non-regular, already-tight) return nil: refusing
// to chmod through a link is correct behavior, not a repair failure.
//
// Residual: the Lstat-then-Chmod-by-path sequence has a TOCTOU (a swap
// between the two acts on the wrong file). Retry closes the
// failure-retention gap, not that race; the blast radius stays one chmod
// to 0600 (tighten-only), and closing it needs descriptor-relative chmod,
// out of scope here.
func chmodOwnerOnly(path string) error {
	fi, err := journalLstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Warn("journal: lstat segment for permission repair failed",
				"path", path, "err", err)
			return err
		}
		return nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		slog.Warn("journal: refusing to chmod through a symlinked journal segment",
			"path", path)
		return nil
	}
	if !fi.Mode().IsRegular() {
		return nil // not an owned journal segment (device/socket/dir/etc.)
	}
	if fi.Mode().Perm()&^0o600 == 0 {
		return nil // already owner-only (or stricter): only tighten, never loosen
	}
	if err := journalChmod(path, 0o600); err != nil {
		slog.Warn("journal: chmod journal segment to 0600 failed",
			"path", path, "err", err)
		return err
	}
	return nil
}

// Fence latches the journal shut for a factory reset (#15281 D08-03).
// Once fenced, Log is a silent no-op: it must not recreate the
// .config.journal the zeroize erased (or is erasing) with the prior
// tenant's principal. The check runs under j.mu inside Log (via
// appendLocked), so an append already past the check has its bytes in
// the page cache before the fence can latch — the wipe, which runs
// after the daemon's QuiesceJournal returns, then erases those bytes,
// and no append starting after the fence can recreate the file.
func (j *Journal) Fence() {
	j.mu.Lock()
	j.fenced = true
	j.mu.Unlock()
}

// Unfence clears the fence set by Fence. It is called ONLY on the
// fail-closed recoverable-wipe path: a factory reset whose wipe failed
// leaves the daemon running, and without re-enabling journaling a failed
// zeroize would permanently silence the audit trail. On a SUCCESSFUL
// wipe the daemon is stopped, so the fence is deliberately left latched.
func (j *Journal) Unfence() {
	j.mu.Lock()
	j.fenced = false
	j.mu.Unlock()
}

// Fenced reports whether the journal is currently fenced shut.
func (j *Journal) Fenced() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.fenced
}

// Log appends an entry, rotating first when the current segment is
// over the size threshold. The append is fsynced (the journal is the
// only audit record now that config payloads live in rollback storage,
// and appends are operator-paced); segment creation and rotation get a
// directory fsync so the namespace change survives power loss too.
//
// Lock discipline (#4829): j.mu is held ONLY for the segment-state
// mutation — rotation, open, the torn-tail check, and the buffered
// f.Write — inside appendLocked. The durability step (f.Sync and, on
// create/rotate, SyncDir) runs with j.mu RELEASED, because fsync
// provides durability, NOT visibility: the record's bytes are already in
// the page cache once f.Write returns. A concurrent Tail takes the same
// j.mu, so it observes the segment namespace either before appendLocked
// acquires the lock or after it releases the lock — never mid-rotation
// (no duplicate inode) and never mid-write (no torn read) — yet it no
// longer stalls for the writer's fsync (hundreds of ms on a busy disk).
// Durability is unchanged: Log returns success only after f.Sync (and,
// when the namespace changed, SyncDir) succeed.
//
// Concurrent Log callers serialize on the fast in-lock write via
// appendLocked, then fsync in parallel with j.mu released; O_APPEND makes
// each write land atomically at EOF, and every writer fsyncs its own fd,
// so durability holds regardless of interleaving.
func (j *Journal) Log(entry *Entry) error {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}
	if entry.Schema == 0 {
		entry.Schema = SchemaV2
	}
	entry.Principal = normalizePrincipal(entry.Principal)

	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal journal entry: %w", err)
	}

	// #9898 F-110: refuse an entry no tail scan could return, BEFORE
	// appendLocked — a refusal must neither append nor rotate. Log returns
	// the error and Store.journalLog warns loudly, so the record is lost
	// visibly instead of silently.
	if len(data) > maxJournalEntryBytes {
		return fmt.Errorf("journal entry too large: %d bytes exceeds the %d-byte record bound; "+
			"shorten Detail (the commit-description cap is 4 KiB) — refusing", len(data), maxJournalEntryBytes)
	}

	f, ino, needDirGen, err := j.appendLocked(data)
	if err != nil {
		if errors.Is(err, errJournalFenced) {
			return nil
		}
		if needDirGen > 0 {
			if dirErr := j.ensureDirSynced(needDirGen); dirErr != nil {
				return errors.Join(err, fmt.Errorf("sync journal dir after failed append: %w", dirErr))
			}
		}
		return err
	}
	defer f.Close()
	// #7174 C06: the append is registered as in flight from the moment
	// appendLocked's f.Write returns until this fsync completes, so a
	// concurrent rotation cannot destroy the inode underneath it. Deferred so
	// every return path below clears it — a leaked registration would defer
	// rotation for the life of the process.
	defer j.releaseInflight(ino)

	// Durability with j.mu RELEASED (see the method doc). Do NOT move
	// these back under the lock: that reintroduces #4829, where a Tail
	// reader blocks for the writer's entire fsync duration.
	sync := j.syncFile
	if sync == nil {
		sync = (*os.File).Sync
	}
	// #9057 / #19600: run the namespace barrier even when file sync failed,
	// and require every append depending on an unsynced create/rotate
	// generation to witness a successful SyncDir before returning nil.
	syncErr := sync(f)
	if needDirGen > 0 {
		if err := j.ensureDirSynced(needDirGen); err != nil {
			if syncErr != nil {
				return fmt.Errorf("sync journal: %w (and the journal directory fsync "+
					"also failed: %v)", syncErr, err)
			}
			return fmt.Errorf("sync journal dir: %w", err)
		}
	}
	if syncErr != nil {
		return fmt.Errorf("sync journal: %w", syncErr)
	}
	return nil
}

// errJournalFenced marks an append refused because a factory reset has
// fenced the journal shut (#15281 D08-03). Log swallows it silently:
// journaling is best-effort, and after a completed reset the daemon is
// stopping, so there is no operator left to warn — and warning would
// only re-log the prior tenant's action the fence exists to suppress.
var errJournalFenced = errors.New("journal fenced by factory reset")

// appendLocked runs the lock-held part of Log: the one-time permission
// repair, rotation when the current segment is over threshold, opening
// the current segment, the torn-tail self-heal, and the buffered write of
// the newline-framed record. It returns the still-open file (the caller
// fsyncs it with j.mu released) plus whether the segment was created or
// rotated (both need a directory fsync). j.mu is held for the whole body,
// so the buffered f.Write completes and is visible in the page cache
// before the lock is released — any concurrent Tail that then acquires
// j.mu sees a complete record, never a torn one.

func (j *Journal) appendLocked(data []byte) (f *os.File, ino uint64, needDirGen int64, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.fenced {
		return nil, 0, 0, errJournalFenced
	}

	j.migratePermsLocked()

	rotated, err := j.maybeRotateLocked()
	if rotated {
		j.nsGen++
	}
	if err != nil {
		if rotated {
			return nil, 0, j.nsGen, err
		}
		return nil, 0, 0, err
	}

	created := false
	if _, statErr := os.Stat(j.path); os.IsNotExist(statErr) {
		created = true
		j.nsGen++
	}
	mutatedDir := created || rotated
	errDirGen := func() int64 {
		if mutatedDir {
			return j.nsGen
		}
		return 0
	}

	// O_RDWR (not O_WRONLY): the torn-tail check below reads the
	// last byte through the same fd.
	//
	// Owner-only 0600 (#4579 A4-02): v2 entries are metadata only
	// (Timestamp/Action/ConfigHash plus a free-text Detail), so the
	// journal is not a secret store the way active.json is. But Detail
	// carries the operator-supplied commit comment verbatim, and an
	// operator can put anything there — including, by mistake, a
	// credential ("rotated the vpn psk to hunter2"). The rest of the
	// .configdb-adjacent config surface is already 0600 (#4056); the
	// journal is written next to it and should match rather than sit
	// world-readable as a defense-in-depth gap. The daemon owns the file,
	// so 0600 does not affect append or tail read-back. NOTE: this perm
	// arg only applies when O_CREATE actually creates the file; on an
	// EXISTING inode O_APPEND ignores it, so migratePermsLocked() above
	// is what tightens an upgraded 0644 journal (#5188).
	// #7176 (C179-061): O_NOFOLLOW plus a post-open regular-file check.
	//
	// This package already refuses to CHMOD through a symlinked segment
	// (chmodOwnerOnly above: Lstat, reject ModeSymlink, require IsRegular) — it
	// just did not refuse to APPEND through one. The audit journal is the record
	// an operator reads to reconstruct what happened, so writing it into
	// someone else's file is worse than the permission gap that convention was
	// written for.
	//
	// Both checks are needed and neither subsumes the other:
	//
	//   - O_NOFOLLOW refuses when the FINAL path component is a symlink, and the
	//     kernel decides it at open time, so there is no TOCTOU window the way
	//     an Lstat-then-open would have.
	//   - O_NOFOLLOW happily opens a FIFO, device or socket planted directly at
	//     the path — those are not symlinks. A FIFO is the worst of them: with
	//     O_RDWR the open succeeds, writes land in the pipe buffer, and the
	//     daemon BLOCKS once it fills. So fstat the descriptor and require a
	//     regular file.
	//
	// The check is f.Stat() on the open descriptor, not os.Stat(j.path): a
	// path-based stat would be checking a different object from the one just
	// opened.
	//
	// Cost to a legitimate deployment: an operator who symlinks the journal FILE
	// itself now gets a clear error instead of silent indirection. Symlinking
	// the journal DIRECTORY still works — O_NOFOLLOW only constrains the final
	// component.
	openFile := j.openFile
	if openFile == nil {
		openFile = os.OpenFile
	}
	f, err = openFile(j.path, os.O_APPEND|os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, 0, errDirGen(), fmt.Errorf("open journal: %w", err)
	}
	fi, statErr := f.Stat()
	if statErr != nil {
		f.Close()
		return nil, 0, errDirGen(), fmt.Errorf("stat journal after open: %w", statErr)
	}
	if !fi.Mode().IsRegular() {
		mode := fi.Mode()
		f.Close()
		return nil, 0, errDirGen(), fmt.Errorf(
			"journal path %s is not a regular file (mode %s) — refusing to append the "+
				"audit journal into it", j.path, mode)
	}
	// #7174 C06: the inode this record is about to land in. maybeRotateLocked
	// will not destroy it while the fsync is outstanding.
	ino = inodeOf(fi)

	// Torn-tail self-heal (#19601): a crash between a previous write and its
	// fsync can leave a partial final line. Starting this record on a fresh
	// line confines the damage to that one record (which parseLine skips).
	// If the non-empty segment's final byte cannot be observed transiently,
	// conservatively prepend '\n' so the new record can never fuse onto a
	// partial trailing line (blank lines are skipped by parseLine).
	buf := make([]byte, 0, len(data)+2)
	if fi.Size() > 0 {
		lastByte, readErr := j.readFinalByte(f, fi.Size())
		if readErr != nil || lastByte != '\n' {
			buf = append(buf, '\n')
		}
	}
	buf = append(buf, data...)
	buf = append(buf, '\n')

	if _, writeErr := f.Write(buf); writeErr != nil {
		f.Close()
		return nil, 0, errDirGen(), fmt.Errorf("write journal entry: %w", writeErr)
	}
	// #7174 C06: registered under j.mu, released by Log after the fsync. The
	// registration has to happen HERE, before the lock is dropped, or a
	// rotation could slip between the write and the registration.
	j.inflight[ino]++
	if j.nsSyncedGen < j.nsGen {
		needDirGen = j.nsGen
	}
	return f, ino, needDirGen, nil
}

// inodeOf reports fi's inode number, or 0 when it cannot be determined. 0 is a
// sentinel, not a real inode: rotation treats an outstanding 0 as an append it
// cannot place and defers rather than destroying a segment it cannot prove is
// unrelated (#7174 C06).
func inodeOf(fi os.FileInfo) uint64 {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return st.Ino
}

// releaseInflight clears one in-flight append registration for ino (#7174 C06).
func (j *Journal) releaseInflight(ino uint64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if n := j.inflight[ino]; n > 1 {
		j.inflight[ino] = n - 1
	} else {
		delete(j.inflight, ino)
	}
}

// maybeRotateLocked rotates the current segment when it is at or over
// the size threshold: the oldest kept segment is removed, every rotated
// segment shifts up one slot, and the current file becomes ".1". A
// crash mid-shift can leave a gap in the segment sequence (lost oldest
// retention); Tail tolerates gaps. Caller holds j.mu.
//
// #7174 C06: rotation DEFERS while an append to the segment it would destroy
// is still in flight. Exactly one inode dies per rotation — the oldest kept
// segment, removed below (the shifting renames only replace paths whose inode
// that Remove already unlinked) — and the renames themselves are harmless
// because a rename preserves the inode, so a parked writer's bytes simply move
// with it into ".1".
//
// The window exists because the durability step runs with j.mu RELEASED
// (#4829): a writer is registered in j.inflight from its f.Write until its
// f.Sync returns, and in that gap another writer can rotate. It takes
// maxSegments+1 rotations for a parked writer's inode to reach the oldest slot
// — three full segments of appends at the defaults — which is why this is an
// audit-integrity edge case rather than a routine loss. It is worth closing
// anyway because of HOW it fails: the parked writer's fsync on an unlinked
// inode SUCCEEDS, so Log returns success, the caller
// (Store.journalLog) has nothing to log a warning about, and the audit record
// is simply not there. Nothing anywhere reports a loss.
//
// Deferring is safe against starvation: the condition names ONE OLD inode, and
// new appends land on the current segment (a different inode), so nothing that
// arrives later can extend the deferral. The next append after that writer's
// fsync rotates. The cost of deferring is a current segment that overshoots
// maxSegmentBytes by one record.
func (j *Journal) maybeRotateLocked() (bool, error) {
	// Lstat, not Stat (#9897 F-108): a symlink planted at the current path
	// must be refused BEFORE the size check and the rename below. Stat
	// would size the TARGET (driving rotation off someone else's file) and
	// the Rename would then move the LINK itself into .1, laundering the
	// plant into a segment every later read follows. Only an (ok, isLink)
	// Lstat acts here; anything else falls through to the Stat, today's
	// error site. Accepted residual: a link swapped in between this gate
	// and the rename could still be laundered — but the readers now refuse
	// links (openSegmentNoFollow), so a laundered link is inert: Tail
	// errors loudly naming it instead of rendering spoofed history.
	if fi, lerr := os.Lstat(j.path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		target, rerr := os.Readlink(j.path)
		if rerr != nil {
			target = "<unreadable link target>"
		}
		return false, fmt.Errorf("journal path %s is a symlink to %s — refusing to "+
			"rotate through it (a stale link fails closed; remove it and the next "+
			"append recreates a regular current segment)", j.path, target)
	}
	fi, err := os.Stat(j.path)
	if err != nil || fi.Size() < j.maxSegmentBytes {
		return false, nil // missing/unreadable current segment: nothing to rotate
	}
	if j.oldestSegmentHasInflightAppendLocked() {
		return false, nil
	}
	changed := false
	if err := os.Remove(j.segmentPath(j.maxSegments)); err != nil {
		if !os.IsNotExist(err) {
			return false, fmt.Errorf("rotate journal: remove oldest segment: %w", err)
		}
	} else {
		changed = true
	}
	for i := j.maxSegments - 1; i >= 1; i-- {
		if err := os.Rename(j.segmentPath(i), j.segmentPath(i+1)); err != nil {
			if !os.IsNotExist(err) {
				return changed, fmt.Errorf("rotate journal: shift segment %d: %w", i, err)
			}
		} else {
			changed = true
		}
	}
	if err := os.Rename(j.path, j.segmentPath(1)); err != nil {
		return changed, fmt.Errorf("rotate journal: rotate current: %w", err)
	}
	changed = true
	// The renamed segment inherits the current file's mode. New v2 files
	// are 0600, but an un-migrated legacy 0644 current would carry
	// world-read into the rotated (secret-bearing) segment; re-assert
	// owner-only here so rotation never widens exposure (#5188). A failed
	// re-assert latches degraded AND re-arms the migration (#9898 F-113):
	// it can strike after an earlier successful pass, and the next use
	// must retry the full repair including this segment.
	if err := chmodOwnerOnly(j.segmentPath(1)); err != nil {
		j.permsDegraded = true
		j.migrated = false
	}
	return changed, nil
}

// oldestSegmentHasInflightAppendLocked reports whether the segment the next
// rotation would DESTROY still has an append whose fsync has not completed
// (#7174 C06). Caller holds j.mu.
//
// Lstat, not Stat: a symlink planted at a segment path must be identified as
// the symlink's own inode. Following it would compare against the TARGET's
// inode, which is never one of ours, so a planted link would silently defeat
// the guard — and the rest of this package already refuses to follow a
// symlinked segment (chmodOwnerOnly, and appendLocked's O_NOFOLLOW).
func (j *Journal) oldestSegmentHasInflightAppendLocked() bool {
	// The 0 sentinel means some in-flight append's inode could not be
	// determined. Nothing can be proven about it, so defer.
	if j.inflight[0] > 0 {
		slog.Warn("journal: deferring rotation, an append with an unidentified segment is in flight")
		return true
	}
	oldest := j.segmentPath(j.maxSegments)
	fi, err := os.Lstat(oldest)
	if err != nil {
		return false // nothing there to destroy
	}
	ino := inodeOf(fi)
	if ino == 0 || j.inflight[ino] == 0 {
		return false
	}
	slog.Warn("journal: deferring rotation, an append to the oldest segment is still being fsynced",
		"segment", oldest)
	return true
}

// Tail returns up to limit most-recent entries in oldest-first order
// (matching the v1 ListEntries contract). MEMORY is bounded: segments are
// scanned newest-first with a reverse chunked scan that stops as soon as
// limit entries have been collected, and line assembly is capped — but WORK
// is not O(limit): when entries are sparse (or fewer than limit exist) the
// scan walks whole segments, and the whole scan holds j.mu, so a Tail over
// fat segments stalls concurrent Logs (#9898 honest-labeling; the work
// bound is a pre-existing residual, not changed here). Unparseable lines
// (torn tail, corruption, foreign content) are skipped, the same tolerance
// v1 had. limit <= 0 reads everything (oldest segment first) subject to the
// per-segment byte cap — the legacy full-scan path kept for
// ListCommitHistory(0) callers.
func (j *Journal) Tail(limit int) ([]*Entry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	j.migratePermsLocked()
	// #15143: a scrubbed legacy entry re-marshals with the v2 schema
	// marker, losing its legacy identity. On the limited tail scan,
	// renorm entries with no schema marker back to 0 — this in-memory
	// view now holds the scrubbed (compact) bytes, so an entry the
	// scrub rewrote this call would otherwise read as v2. Entries the
	// scrub already normalized on an earlier use keep v2 on disk and
	// are indistinguishable from native v2 here.
	scrubNormalized := j.scrubNormalized
	j.scrubNormalized = false

	if limit <= 0 {
		out, err := j.readAllLocked()
		if err != nil {
			return nil, err
		}
		renormScrubbedSchema(out, scrubNormalized)
		return out, nil
	}

	// newestFirst[0] is the most recent entry.
	var newestFirst []*Entry
	for seg := 0; seg <= j.maxSegments && len(newestFirst) < limit; seg++ {
		entries, err := tailSegment(j.segmentPath(seg), limit-len(newestFirst))
		if err != nil {
			return nil, err
		}
		newestFirst = append(newestFirst, entries...)
	}

	// Reverse to oldest-first.
	out := make([]*Entry, len(newestFirst))
	for i, e := range newestFirst {
		out[len(out)-1-i] = e
	}
	renormScrubbedSchema(out, scrubNormalized)
	return out, nil
}

// ScanReverse visits parsed entries across all owned journal segments from
// newest to oldest, invoking visit for each entry and stopping early as soon
// as visit returns false (#19486). Missing segments are tolerated as gaps;
// symlinked or non-regular segments fail closed with an error. Like Tail,
// ScanReverse holds j.mu across the scan and runs the one-time
// permission-repair and legacy-payload scrub passes on first use; visit must
// not call back into j.
func (j *Journal) ScanReverse(visit func(*Entry) bool) error {
	if visit == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()

	j.migratePermsLocked()
	scrubNormalized := j.scrubNormalized
	j.scrubNormalized = false

	keepGoing := true
	for seg := 0; seg <= j.maxSegments && keepGoing; seg++ {
		var err error
		keepGoing, err = scanSegmentReverse(j.segmentPath(seg), func(e *Entry) bool {
			renormScrubbedSchemaEntry(e, scrubNormalized)
			return visit(e)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// renormScrubbedSchema restores Schema=0 on entries the #15143 scrub
// normalized during this call. A legacy line carries no schema
// marker; the scrub re-marshals it as a compact Entry, which stamps
// v2 and would misreport a pre-#1896 record as native v2 in this
// first view. Native v2 lines keep their config_hash through the
// scrub, so keying on its absence keeps them distinguishable in
// mixed segments; legacy lines never carry one.
func renormScrubbedSchema(entries []*Entry, scrubNormalized bool) {
	if !scrubNormalized {
		return
	}
	for _, e := range entries {
		renormScrubbedSchemaEntry(e, true)
	}
}

func renormScrubbedSchemaEntry(e *Entry, scrubNormalized bool) {
	if scrubNormalized && e != nil && e.Schema == SchemaV2 && e.ConfigHash == "" {
		e.Schema = 0
	}
}

// readAllLocked is the full-scan path (limit <= 0): every segment, oldest
// first, parsed forward. Caller holds j.mu.
//
// #9898 F-114: each segment read is byte-capped (Stat fast-path plus a
// LimitReader belt for growth between the Stat and the read — appends race
// this scan). An over-cap segment fails closed with nil history plus an
// error, INCLUDING an overflow in a later (newer) segment after older ones
// parsed fine: partial-as-complete history is never returned. Lines are
// iterated incrementally over the capped buffer rather than bytes.Split, so
// a hostile run of blank lines cannot amplify 16 MiB of input into ~384 MiB
// of slice descriptors for zero entries.
func (j *Journal) readAllLocked() ([]*Entry, error) {
	var out []*Entry
	for seg := j.maxSegments; seg >= 0; seg-- {
		segPath := j.segmentPath(seg)
		f, oerr := openSegmentNoFollow(segPath)
		if oerr != nil {
			if os.IsNotExist(oerr) {
				continue // gaps tolerated (crash mid-rotation)
			}
			return nil, oerr
		}
		if fi, serr := f.Stat(); serr == nil && fi.Size() > maxReadAllSegmentBytes {
			f.Close()
			return nil, fmt.Errorf("journal segment %s is %d bytes, past the %d-byte full-scan bound; "+
				"use Tail(limit) for bounded history — refusing", segPath, fi.Size(), maxReadAllSegmentBytes)
		}
		data, rerr := io.ReadAll(io.LimitReader(f, maxReadAllSegmentBytes+1))
		f.Close()
		if rerr != nil {
			return nil, fmt.Errorf("read journal segment: %w", rerr)
		}
		if len(data) > maxReadAllSegmentBytes {
			return nil, fmt.Errorf("journal segment %s exceeds the %d-byte full-scan bound; "+
				"use Tail(limit) for bounded history — refusing", segPath, maxReadAllSegmentBytes)
		}
		for len(data) > 0 {
			var line []byte
			if i := bytes.IndexByte(data, '\n'); i >= 0 {
				line, data = data[:i], data[i+1:]
			} else {
				line, data = data, nil
			}
			if e := parseLine(line); e != nil {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

// tailSegment returns up to limit entries from the END of one segment
// file, newest first. A missing segment yields (nil, nil).
func tailSegment(path string, limit int) ([]*Entry, error) {
	f, err := openSegmentNoFollow(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat journal segment: %w", err)
	}
	return tailScan(f, fi.Size(), limit)
}

// scanSegmentReverse visits entries from the END of one segment file, newest
// first, stopping early if visit returns false. A missing segment yields
// (true, nil).
func scanSegmentReverse(path string, visit func(*Entry) bool) (bool, error) {
	f, err := openSegmentNoFollow(path)
	if err != nil {
		if os.IsNotExist(err) {
			return true, nil
		}
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("stat journal segment: %w", err)
	}
	return scanReverse(f, fi.Size(), visit)
}

// openSegmentNoFollow opens a journal segment for reading without following a
// symlinked final component (#9897 F-038) — the read-side twin of the
// O_NOFOLLOW + IsRegular discipline appendLocked already enforces. Without it
// a planted link makes `show system commit`/history render attacker-chosen
// JSONL as genuine history, while the append path correctly refuses the same
// link.
//
// Three checks, each load-bearing:
//
//   - Lstat pre-check: refuses deterministically, INCLUDING dangling links
//     (whose open fails ENOENT and would otherwise be skipped as a gap), and
//     names the link and its target. Message only, not enforcement.
//   - O_NOFOLLOW open: the kernel refuses a link swapped in after the Lstat,
//     so there is no TOCTOU window the way an Lstat-then-open would have (the
//     appendLocked doctrine). ELOOP — or any open failure on a path that is a
//     link — maps to the same refusal so the link+target invariant holds.
//   - O_NONBLOCK + fstat IsRegular: opening a FIFO O_RDONLY BLOCKS until a
//     writer appears, so a plain open hangs before Stat can refuse it (the
//     #6753 "or blocks" half). NONBLOCK is a no-op for regular files; the
//     fstat then refuses every non-regular descriptor (FIFO, device, socket,
//     directory) before a single byte is read.
//
// Absence passes through unwrapped so both callers keep mapping NotExist to a
// tolerated gap; every other failure returns final. Only the final component
// is constrained — a symlinked PARENT directory still works, matching the
// append path.
func openSegmentNoFollow(path string) (*os.File, error) {
	if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, refuseSymlinkedSegment(path)
	}
	f, _, err := fsatomic.OpenRegularNoFollow(path)
	if err != nil {
		var notReg *fsatomic.NotRegularFileError
		if errors.As(err, &notReg) {
			return nil, fmt.Errorf("journal segment %s is not a regular file (mode %s) — "+
				"refusing to read audit history from it", path, notReg.Mode)
		}
		if _, rerr := os.Readlink(path); rerr == nil {
			return nil, refuseSymlinkedSegment(path)
		}
		if os.IsNotExist(err) {
			return nil, err
		}
		return nil, fmt.Errorf("open journal segment: %w", err)
	}
	return f, nil
}

// refuseSymlinkedSegment reports that a journal segment path is a symlink. The
// refusal is LOUD (a Tail error, which every ListCommitHistory caller
// propagates) rather than a skip: silently omitting a linked segment would
// present partial history as complete, which for an audit trail is its own
// integrity hazard — and a planter with parent-dir write can already delete
// the journal outright, so erroring grants no new denial.
func refuseSymlinkedSegment(path string) error {
	target, rerr := os.Readlink(path)
	if rerr != nil {
		target = "<unreadable link target>"
	}
	return fmt.Errorf("journal segment %s is a symlink to %s — refusing to read "+
		"audit history through it", path, target)
}

// tailScan reads up to limit newline-terminated JSON entries from the
// end of r, newest first, reading backwards in readChunk-sized chunks.
// Lines longer than a chunk (legacy fat v1 entries) are assembled
// across chunks. Split out on (io.ReaderAt, size) so tests can prove
// boundedness with a counting reader.
func tailScan(r io.ReaderAt, size int64, limit int) ([]*Entry, error) {
	if limit <= 0 {
		return nil, nil
	}
	var entries []*Entry
	_, err := scanReverse(r, size, func(e *Entry) bool {
		entries = append(entries, e)
		return len(entries) < limit
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// scanReverse visits newline-terminated JSON entries from the end of r,
// newest first, reading backwards in readChunk-sized chunks and stopping as
// soon as visit returns false. Returns whether scanning should continue into
// older segments.
func scanReverse(r io.ReaderAt, size int64, visit func(*Entry) bool) (bool, error) {
	// pending holds the head fragment of the region processed so far:
	// a (possibly partial) line whose beginning may still be in an
	// earlier chunk, terminated by at most one '\n' at its end.
	var pending []byte
	// skipping means the line currently being assembled blew past
	// maxTailLineBytes (AGY plan-r1 F4); its bytes are discarded until
	// the scanner resyncs at the previous newline.
	skipping := false
	keepGoing := true
	off := size
	for off > 0 && keepGoing {
		n := int64(readChunk)
		if off < n {
			n = off
		}
		off -= n
		chunk := make([]byte, n)
		if _, err := r.ReadAt(chunk, off); err != nil {
			return false, fmt.Errorf("read journal segment: %w", err)
		}
		buf := chunk
		if skipping {
			// Everything from the LAST newline onward belongs to the
			// poisoned over-cap line; drop it and resume normal
			// scanning on the bytes before it.
			ln := bytes.LastIndexByte(chunk, '\n')
			if ln < 0 {
				continue // whole chunk inside the poisoned line
			}
			buf = chunk[:ln+1]
			skipping = false
		} else if len(pending) > 0 {
			// File order: chunk precedes pending. chunk was allocated
			// with cap == len, so append copies — pending's backing
			// array is never aliased into a reused buffer.
			buf = append(chunk, pending...)
			pending = nil
		}
		// Lines fully contained in buf end at each '\n'; the bytes
		// before the first '\n' may continue in the previous chunk.
		nl := bytes.IndexByte(buf, '\n')
		if nl < 0 {
			pending = buf
		} else {
			complete := buf[nl+1:]
			pending = buf[:nl+1] // head fragment incl. its terminating '\n'
			lines := bytes.Split(complete, []byte{'\n'})
			for i := len(lines) - 1; i >= 0 && keepGoing; i-- {
				if e := parseLine(lines[i]); e != nil {
					keepGoing = visit(e)
				}
			}
		}
		// Cap check on EVERY pending update, not only the no-newline
		// path (AGY code-r1 F1): a fragment that retained its
		// terminating '\n' (e.g. an over-cap line that ends in a
		// newline) keeps satisfying IndexByte on later iterations and
		// would otherwise grow without bound.
		if len(pending) > maxTailLineBytes {
			pending = nil
			skipping = true
		}
	}
	// Whatever is left runs from offset 0: the file's first line (or
	// the whole file when it contains no newline at all).
	if len(pending) > 0 && keepGoing {
		if e := parseLine(bytes.TrimSuffix(pending, []byte{'\n'})); e != nil {
			keepGoing = visit(e)
		}
	}
	return keepGoing, nil
}

// parseLine decodes one JSONL line; nil for blank or unparseable lines
// (torn tail, corruption — v1 had the same skip rule). Unknown fields —
// the legacy "before"/"after" config payloads — are ignored by
// encoding/json, which is the whole back-compat story: a fat v1 line
// decodes to its Timestamp/Action/Detail, exactly what the renderers
// print.
func parseLine(line []byte) *Entry {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil
	}
	e := &Entry{}
	if err := json.Unmarshal(line, e); err != nil {
		return nil
	}
	// An object that decodes but carries no action/timestamp is not a
	// journal entry (e.g. a stray "{}" from corruption) — drop it the
	// way v1's renderers would have shown garbage. Keep anything with
	// an action, even zero-timestamp, to stay tolerant of hand edits.
	if e.Action == "" && e.Timestamp.IsZero() {
		return nil
	}
	// #10301 migration: old v1/v2 rows omitted Principal. Backfill in
	// memory rather than rewriting an append-only history file.
	e.Principal = normalizePrincipal(e.Principal)
	return e
}
