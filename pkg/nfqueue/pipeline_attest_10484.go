package nfqueue

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

// D11ManifestCap bounds independent attestation evidence retained by one daemon.
const D11ManifestCap = 32

// D11ArmState is the one-shot lifecycle of an attestation run.
type D11ArmState uint8

const (
	D11Inactive D11ArmState = iota
	D11Arming
	D11Armed
	D11Draining
	D11Disarmed
)

func (s D11ArmState) String() string {
	switch s {
	case D11Arming:
		return "ARMING"
	case D11Armed:
		return "ARMED"
	case D11Draining:
		return "DRAINING"
	case D11Disarmed:
		return "DISARMED"
	default:
		return "INACTIVE"
	}
}

var (
	errD11ArmDisabled = errors.New("nfqueue: D11 attestation arm environment is disabled")
	errD11ArmActive   = errors.New("nfqueue: D11 attestation run is already active")
	errD11ArmShape    = errors.New("nfqueue: invalid D11 attestation arm shape")
)

// D11AttestationArmer owns the node-local one-shot selector. The announce
// callback is the daemon's authority publication hook; it runs before ARMED is
// made visible to the pipeline. Nonces are daemon-lifetime anti-replay:
// every attempted run ID is retained in a bounded set and reuse is refused
// even across disarm (A->B->A is rejected, not just A->A).
// D11AttemptedRunCap bounds that history; when full the armer fails closed
// and refuses new nonces rather than evicting history to allow reuse.
const D11AttemptedRunCap = 64
const D11ArchiveCap = 8

type D11AttestationArmer struct {
	mu              sync.Mutex
	nodeID          string
	state           D11ArmState
	runID           string
	attemptedRunIDs map[string]struct{}
	permitEpoch     uint64
	selector        [16]byte
	ledger          *D11AttestationLedger
	announce        func(runID string, permitEpoch uint64) error
	allow           func() bool
	archives        map[string]D11LedgerSnapshot
	archiveOrder    []string
}

func NewD11AttestationArmer(nodeID string, ledger *D11AttestationLedger, announce func(string, uint64) error) *D11AttestationArmer {
	return &D11AttestationArmer{
		nodeID: nodeID, ledger: ledger, announce: announce,
		attemptedRunIDs: make(map[string]struct{}),
		archives:        make(map[string]D11LedgerSnapshot),
	}
}

func (a *D11AttestationArmer) archiveFinalizedLedgerLocked() bool {
	if a == nil || a.ledger == nil {
		return true
	}
	snapshot := a.ledger.Snapshot()
	if !snapshot.Finalized || snapshot.RunID == "" {
		return false
	}
	if _, exists := a.archives[snapshot.RunID]; exists {
		return true
	}
	if len(a.archiveOrder) >= D11ArchiveCap {
		return false
	}
	a.archives[snapshot.RunID] = snapshot
	a.archiveOrder = append(a.archiveOrder, snapshot.RunID)
	return true
}

// ArchivedSnapshot returns the retained final artifact for a prior D11 run.
// The returned snapshot owns independent slices from the live ledger.
func (a *D11AttestationArmer) ArchivedSnapshot(runID string) (D11LedgerSnapshot, bool) {
	if a == nil {
		return D11LedgerSnapshot{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	snapshot, ok := a.archives[runID]
	return snapshot, ok
}

// SetEnvironmentGate allows the daemon to cache the process-start arm bit;
// nil uses XPF_ATTEST_10484_ARM directly and is intentionally fail-closed.
func (a *D11AttestationArmer) SetEnvironmentGate(allow func() bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.allow = allow
	a.mu.Unlock()
}

func decodeD11Selector(runID, selectorHex string) ([16]byte, error) {
	var selector [16]byte
	if !strings.HasPrefix(runID, "attest-") || len(runID) != len("attest-")+32 {
		return selector, errD11ArmShape
	}
	nonce := strings.TrimPrefix(runID, "attest-")
	for _, c := range nonce {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return selector, errD11ArmShape
		}
	}
	if len(selectorHex) != 32 {
		return selector, errD11ArmShape
	}
	for _, c := range selectorHex {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return selector, errD11ArmShape
		}
	}
	decoded, err := hex.DecodeString(selectorHex)
	if err != nil || len(decoded) != len(selector) {
		return selector, errD11ArmShape
	}
	copy(selector[:], decoded)
	return selector, nil
}

// Arm validates and publishes the exact run/epoch/selector tuple. A second
// arm while active is refused; after DISARMED only a distinct new nonce may
// arm, and only after the prior ledger is archived and finalized. Failed
// announces never touch the ledger, preserving the prior artifact.
func (a *D11AttestationArmer) Arm(runID string, permitEpoch uint64, selectorHex string) error {
	if a == nil {
		return errD11ArmShape
	}
	a.mu.Lock()
	if a.announce == nil {
		a.mu.Unlock()
		return errors.New("nfqueue: D11 authority wiring unavailable")
	}
	allow := a.allow
	_, attempted := a.attemptedRunIDs[runID]
	if (a.state != D11Inactive && a.state != D11Disarmed) || permitEpoch == 0 || attempted {
		a.mu.Unlock()
		return errD11ArmActive
	}
	if a.state == D11Disarmed && (a.ledger == nil || !a.ledger.Snapshot().Finalized) {
		a.mu.Unlock()
		return errD11ArmActive
	}
	if len(a.attemptedRunIDs) >= D11AttemptedRunCap ||
		(a.state == D11Disarmed && len(a.archives) >= D11ArchiveCap) {
		a.mu.Unlock()
		return errD11ArmActive
	}
	a.mu.Unlock()
	if allow == nil {
		allow = func() bool { return os.Getenv("XPF_ATTEST_10484_ARM") == "1" }
	}
	if !allow() {
		return errD11ArmDisabled
	}
	selector, err := decodeD11Selector(runID, selectorHex)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if (a.state != D11Inactive && a.state != D11Disarmed) || a.announce == nil {
		a.mu.Unlock()
		return errD11ArmActive
	}
	if _, dup := a.attemptedRunIDs[runID]; dup {
		a.mu.Unlock()
		return errD11ArmActive
	}
	if a.state == D11Disarmed && (a.ledger == nil || !a.ledger.Snapshot().Finalized) {
		a.mu.Unlock()
		return errD11ArmActive
	}
	if len(a.attemptedRunIDs) >= D11AttemptedRunCap ||
		(a.state == D11Disarmed && len(a.archives) >= D11ArchiveCap) {
		a.mu.Unlock()
		return errD11ArmActive
	}
	if a.attemptedRunIDs == nil {
		a.attemptedRunIDs = make(map[string]struct{})
	}
	if a.archives == nil {
		a.archives = make(map[string]D11LedgerSnapshot)
	}
	if a.state == D11Disarmed && !a.archiveFinalizedLedgerLocked() {
		a.mu.Unlock()
		return errD11ArmActive
	}
	a.attemptedRunIDs[runID] = struct{}{}
	a.state = D11Arming
	a.mu.Unlock()

	err = a.announce(runID, permitEpoch)
	a.mu.Lock()
	if err != nil {
		if a.state == D11Arming {
			a.state = D11Inactive
		}
		a.mu.Unlock()
		return fmt.Errorf("nfqueue: D11 announce: %w", err)
	}
	if a.state != D11Arming {
		a.mu.Unlock()
		return errors.New("nfqueue: D11 arm interrupted")
	}
	if a.ledger != nil {
		a.ledger.Begin(a.nodeID, runID, permitEpoch)
	}
	a.runID, a.permitEpoch, a.selector = runID, permitEpoch, selector
	a.state = D11Armed
	a.mu.Unlock()
	return nil
}

func (a *D11AttestationArmer) State() D11ArmState {
	if a == nil {
		return D11Inactive
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state
}

func (a *D11AttestationArmer) Status() D11AttestationArmStatus {
	if a == nil {
		return D11AttestationArmStatus{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return D11AttestationArmStatus{NodeID: a.nodeID, RunID: a.runID, PermitEpoch: a.permitEpoch, State: a.state.String(), MarkerHex: hex.EncodeToString(a.selector[:])}
}

func (a *D11AttestationArmer) Matches(payload []byte) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	armed := a.state == D11Armed
	selector := a.selector
	a.mu.Unlock()
	if !armed {
		return false
	}
	return d11MarkerMatches(payload, selector)
}

// MatchesDraining reports whether payload carries the D11 selector while
// the run is draining. The selector itself is not cleared until Disarm,
// so marker detection must ignore the armed gate in this state: a frame
// selected for attestation may never be reclassified as ordinary traffic
// once draining begins. Payloads are inspected with the same marker rule
// as Matches, so non-marker traffic is never claimed by this check.
func (a *D11AttestationArmer) MatchesDraining(payload []byte) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	draining := a.state == D11Draining
	selector := a.selector
	a.mu.Unlock()
	if !draining {
		return false
	}
	return d11MarkerMatches(payload, selector)
}

func (a *D11AttestationArmer) BeginDrain() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state != D11Armed {
		return false
	}
	a.state = D11Draining
	return true
}

func (a *D11AttestationArmer) Disarm() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state != D11Draining {
		return false
	}
	a.state = D11Disarmed
	return true
}

func d11MarkerMatches(payload []byte, selector [16]byte) bool {
	if len(payload) < 20 || (payload[0]>>4) != 4 {
		return false
	}
	ihl := int(payload[0]&0x0f) * 4
	if ihl < 20 || len(payload) < ihl+8+32 || payload[9] != 1 {
		return false
	}
	icmp := payload[ihl:]
	if icmp[0] != 8 || icmp[1] != 0 {
		return false
	}
	return string(icmp[8+16:8+32]) == string(selector[:])
}

// D11LedgerKey is the composite identity used for all cross-surface joins.
type D11LedgerKey struct {
	NodeID      string
	RequestID   uint64
	PermitEpoch uint64
	QueueEpoch  uint64
	QueueNumber uint16
}

// D11LedgerRecord is a stable, bounded diagnostic row. Digest bytes are copied
// rather than recomputed from a caller-provided attribution manifest.
type D11LedgerRecord struct {
	Key             D11LedgerKey
	Origin          CaptureOrigin
	FrameDigest     [32]byte
	AdmissionCode   string
	Completion      CompletionOutcome
	ResolveCount    uint64
	TerminalState   string
	LateAttempts    uint64
	Duplicate       bool
	EarlyCompletion *ReinjectCompletion
	ContractRefusal bool
}

type D11SelectionFailure struct {
	Origin      CaptureOrigin
	FrameDigest [32]byte
	Reason      string
}

type D11AttestationArmStatus struct {
	NodeID      string
	RunID       string
	PermitEpoch uint64
	State       string
	MarkerHex   string
}

type D11LedgerSnapshot struct {
	NodeID      string
	RunID       string
	PermitEpoch uint64
	SnapshotSeq uint64
	Finalized   bool
	Truncated   bool
	// VoidReason is non-empty when the run was finalized without a complete
	// attestation, such as an authority publication failure.
	VoidReason string
	Records    []D11LedgerRecord
	Failures   []D11SelectionFailure
}

type D11AttestationLedger struct {
	mu          sync.Mutex
	failures    []D11SelectionFailure
	nodeID      string
	runID       string
	permitEpoch uint64
	snapshotSeq uint64
	finalized   bool
	truncated   bool
	voidReason  string
	records     map[D11LedgerKey]*D11LedgerRecord
	byRequest   map[uint64]D11LedgerKey
}

func NewD11AttestationLedger() *D11AttestationLedger {
	return &D11AttestationLedger{records: make(map[D11LedgerKey]*D11LedgerRecord), byRequest: make(map[uint64]D11LedgerKey)}
}

func (l *D11AttestationLedger) Begin(nodeID, runID string, permitEpoch uint64) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nodeID, l.runID, l.permitEpoch = nodeID, runID, permitEpoch
	l.snapshotSeq++
	l.finalized, l.truncated, l.voidReason = false, false, ""
	l.records = make(map[D11LedgerKey]*D11LedgerRecord)
	l.byRequest = make(map[uint64]D11LedgerKey)
	l.failures = nil
}

func (l *D11AttestationLedger) RecordFailure(frame CaptureFrame, reason string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.runID == "" || l.finalized {
		return
	}
	if len(l.records)+len(l.failures) >= D11ManifestCap {
		l.truncated = true
		l.snapshotSeq++
		return
	}
	var digest [32]byte
	if frame.Packet != nil {
		digest = d11GoFrameDigest(frame.Packet.Payload(), ReinjectLease{}, frame.origin, l.runID)
	}
	l.failures = append(l.failures, D11SelectionFailure{
		Origin: frame.origin, FrameDigest: digest, Reason: reason,
	})
	l.snapshotSeq++
}

func (l *D11AttestationLedger) Reserve(frame CaptureFrame, lease ReinjectLease) (D11LedgerKey, error) {
	if l == nil || frame.Packet == nil {
		return D11LedgerKey{}, errors.New("nfqueue: nil D11 ledger or frame")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.runID == "" || l.nodeID == "" || l.finalized {
		return D11LedgerKey{}, errors.New("nfqueue: D11 ledger is not armed")
	}
	if lease.PermitEpoch == 0 || lease.PermitEpoch != l.permitEpoch {
		return D11LedgerKey{}, errors.New("nfqueue: D11 lease authority epoch mismatch")
	}
	if l.records == nil {
		l.records = make(map[D11LedgerKey]*D11LedgerRecord)
		l.byRequest = make(map[uint64]D11LedgerKey)
	}
	if len(l.records)+len(l.failures) >= D11ManifestCap {
		l.truncated = true
		l.snapshotSeq++
		return D11LedgerKey{}, errors.New("nfqueue: D11 manifest cap exceeded")
	}
	if _, exists := l.byRequest[lease.RequestID]; exists {
		return D11LedgerKey{}, errors.New("nfqueue: duplicate D11 request id")
	}
	key := D11LedgerKey{NodeID: l.nodeID, RequestID: lease.RequestID, PermitEpoch: lease.PermitEpoch, QueueEpoch: lease.QueueEpoch, QueueNumber: lease.QueueNumber}
	if _, exists := l.records[key]; exists {
		return D11LedgerKey{}, errors.New("nfqueue: duplicate D11 ledger key")
	}
	record := &D11LedgerRecord{Key: key, Origin: frame.origin, FrameDigest: d11GoFrameDigest(frame.Packet.Payload(), lease, frame.origin, l.runID), AdmissionCode: "ADMISSION_PENDING", TerminalState: "ADMISSION_PENDING"}
	l.records[key] = record
	l.byRequest[lease.RequestID] = key
	l.snapshotSeq++
	return key, nil
}

func (l *D11AttestationLedger) UpdateAdmission(key D11LedgerKey, code string, contractRefusal bool) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	record := l.records[key]
	if record == nil {
		return false
	}
	record.AdmissionCode, record.ContractRefusal = code, contractRefusal
	if code != "ADMIT_OK" {
		if contractRefusal {
			record.TerminalState = "FAIL"
		} else {
			record.TerminalState = "VOID"
		}
	}
	l.snapshotSeq++
	return true
}

func (l *D11AttestationLedger) RecordEarlyCompletion(key D11LedgerKey, completion ReinjectCompletion) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	record := l.records[key]
	if record == nil {
		return false
	}
	if record.EarlyCompletion == nil {
		copyCompletion := completion
		record.EarlyCompletion = &copyCompletion
		l.snapshotSeq++
	}
	return true
}

func (l *D11AttestationLedger) RecordCompletion(key D11LedgerKey, completion ReinjectCompletion, terminal string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	record := l.records[key]
	if record == nil {
		return false
	}
	record.Completion = completion.Outcome
	record.ResolveCount++
	if !record.Duplicate {
		record.TerminalState = terminal
	}
	l.snapshotSeq++
	return true
}

func (l *D11AttestationLedger) MarkDuplicate(key D11LedgerKey) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	record := l.records[key]
	if record == nil {
		return false
	}
	record.Duplicate = true
	record.TerminalState = "FAIL"
	l.snapshotSeq++
	return true
}

func (l *D11AttestationLedger) MarkLate(requestID uint64) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	key, ok := l.byRequest[requestID]
	if !ok || l.records[key] == nil {
		if l.runID == "" || l.finalized {
			return false
		}
		if len(l.records)+len(l.failures) >= D11ManifestCap {
			l.truncated = true
			l.snapshotSeq++
			return false
		}
		l.failures = append(l.failures, D11SelectionFailure{
			Reason: fmt.Sprintf("unmatched late completion request_id=%d", requestID),
		})
		l.snapshotSeq++
		return false
	}
	l.records[key].LateAttempts++
	l.snapshotSeq++
	return true
}

func (l *D11AttestationLedger) MarkVoid(reason string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.finalized = true
	l.voidReason = reason
	l.snapshotSeq++
}

func (l *D11AttestationLedger) Finalize() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.finalized = true
	l.snapshotSeq++
	l.mu.Unlock()
}

// FinalizeIfTerminal closes the retained run only when every selected record
// has a clean terminal disposition. Duplicate or late completion evidence is
// deliberately non-finalizable so rollback cannot report a clean artifact.
// It deliberately leaves the rows queryable.
func (l *D11AttestationLedger) FinalizeIfTerminal() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.finalized {
		return true
	}
	for _, record := range l.records {
		if record == nil || record.TerminalState == "" ||
			record.TerminalState == "ADMISSION_PENDING" ||
			record.LateAttempts != 0 || record.Duplicate {
			return false
		}
	}
	l.finalized = true
	l.snapshotSeq++
	return true
}

// AllTerminal reports whether every selected row has reached a terminal
// disposition, without declaring the artifact clean. It is used by the close
// owner to disarm even when duplicate or late evidence makes finalization fail.
func (l *D11AttestationLedger) AllTerminal() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, record := range l.records {
		if record == nil || record.TerminalState == "" ||
			record.TerminalState == "ADMISSION_PENDING" {
			return false
		}
	}
	return true
}

func (l *D11AttestationLedger) Snapshot() D11LedgerSnapshot {
	if l == nil {
		return D11LedgerSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := D11LedgerSnapshot{
		NodeID:      l.nodeID,
		RunID:       l.runID,
		PermitEpoch: l.permitEpoch,
		SnapshotSeq: l.snapshotSeq,
		Finalized:   l.finalized,
		Truncated:   l.truncated,
		VoidReason:  l.voidReason,
		Records:     make([]D11LedgerRecord, 0, len(l.records)),
		Failures:    append([]D11SelectionFailure(nil), l.failures...),
	}
	for _, record := range l.records {
		copyRecord := *record
		if record.EarlyCompletion != nil {
			completion := *record.EarlyCompletion
			copyRecord.EarlyCompletion = &completion
		}
		out.Records = append(out.Records, copyRecord)
	}
	sort.Slice(out.Records, func(i, j int) bool {
		a, b := out.Records[i].Key, out.Records[j].Key
		if a.NodeID != b.NodeID {
			return a.NodeID < b.NodeID
		}
		if a.RequestID != b.RequestID {
			return a.RequestID < b.RequestID
		}
		if a.PermitEpoch != b.PermitEpoch {
			return a.PermitEpoch < b.PermitEpoch
		}
		if a.QueueEpoch != b.QueueEpoch {
			return a.QueueEpoch < b.QueueEpoch
		}
		return a.QueueNumber < b.QueueNumber
	})
	sort.Slice(out.Failures, func(i, j int) bool {
		a, b := out.Failures[i], out.Failures[j]
		if a.Origin.Family != b.Origin.Family {
			return a.Origin.Family < b.Origin.Family
		}
		if a.Origin.Hook != b.Origin.Hook {
			return a.Origin.Hook < b.Origin.Hook
		}
		if a.Origin.Owner != b.Origin.Owner {
			return a.Origin.Owner < b.Origin.Owner
		}
		if a.Origin.STN != b.Origin.STN {
			return a.Origin.STN < b.Origin.STN
		}
		if a.Origin.OwnedIfindex != b.Origin.OwnedIfindex {
			return a.Origin.OwnedIfindex < b.Origin.OwnedIfindex
		}
		if a.Origin.MasterIfindex != b.Origin.MasterIfindex {
			return a.Origin.MasterIfindex < b.Origin.MasterIfindex
		}
		if a.FrameDigest != b.FrameDigest {
			return bytes.Compare(a.FrameDigest[:], b.FrameDigest[:]) < 0
		}
		return a.Reason < b.Reason
	})
	return out
}

func d11OriginWire(origin CaptureOrigin) (uint8, uint8) {
	family := uint8(2)
	if origin.Family == CaptureFamilyInet {
		family = 1
	}
	hook := uint8(2)
	if origin.Hook == CaptureHookForward {
		hook = 1
	}
	return family, hook
}

func d11AdmissionReason(code uint8) (string, bool) {
	switch code {
	case reinjectAdmitOK:
		return "ADMIT_OK", false
	case reinjectAdmitStale:
		return "ADMIT_STALE", false
	case reinjectAdmitFull:
		return "ADMIT_FULL", false
	case reinjectAdmitShutdown:
		return "ADMIT_SHUTDOWN", false
	case reinjectAdmitBadLease:
		return "ADMIT_BAD_LEASE", true
	case reinjectAdmitBridge:
		return "ADMIT_BRIDGE", true
	case reinjectAdmitInputHook:
		return "ADMIT_INPUT_HOOK", true
	case reinjectAdmitNonDryRun:
		return "ADMIT_NON_DRY_RUN", true
	case reinjectAdmitNoGeneration:
		return "ADMIT_NO_GENERATION", true
	case reinjectAdmitTunnelRowMissing:
		return "ADMIT_TUNNEL_ROW_MISSING", true
	default:
		return fmt.Sprintf("ADMIT_UNKNOWN_%d", code), true
	}
}

func d11GoFrameDigest(payload []byte, lease ReinjectLease, origin CaptureOrigin, runID string) [32]byte {
	h := sha256.New()
	h.Write([]byte("XPF-D11-FRAME/v1"))
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], 11)
	h.Write(count[:])
	field := func(value []byte) {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		h.Write(length[:])
		h.Write(value)
	}
	field(payload)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], lease.RequestID)
	field(u64[:])
	binary.BigEndian.PutUint64(u64[:], lease.PermitEpoch)
	field(u64[:])
	binary.BigEndian.PutUint64(u64[:], lease.QueueEpoch)
	field(u64[:])
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], lease.QueueNumber)
	field(u16[:])
	family := byte(2)
	if origin.Family == CaptureFamilyInet {
		family = 1
	}
	field([]byte{family})
	hook := byte(2)
	if origin.Hook == CaptureHookForward {
		hook = 1
	}
	field([]byte{hook})
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], origin.OwnedIfindex)
	field(u32[:])
	field([]byte(origin.Owner))
	field([]byte(origin.STN))
	field([]byte(runID))
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func (p *CapturePipeline) dispatchAttestEligible(frames []CaptureFrame) {
	state := D11Inactive
	if p != nil && p.attestation != nil && p.attestation.Armer != nil {
		state = p.attestation.Armer.State()
	}
	p.dispatchAttestEligibleWithState(frames, state, 1)
}

func (p *CapturePipeline) dispatchAttestEligibleWithState(frames []CaptureFrame, state D11ArmState, window int) {
	if p == nil || p.attestation == nil || p.attestation.Armer == nil {
		p.submitEligible(frames)
		return
	}
	// #19392: if eligibleLockedWithWindow claimed >1 frame per flow while D11
	// was inactive/disarmed, never split a multi-frame same-flow slice into
	// attestSubmit (which assumes 1-in-flight per flow); keep the already-
	// claimed ordinary batch together so the next dispatchEligible iteration
	// observes the armed state at window=1.
	if window > 1 {
		p.submitEligible(frames)
		return
	}
	if state == D11Armed {
		// Re-check for a concurrent Armed -> Draining transition; window is
		// already 1 so attestSubmit safely handles 1 frame per flow.
		if cur := p.attestation.Armer.State(); cur == D11Draining {
			state = cur
		}
	}
	if state == D11Draining {
		// Draining is fail-closed for the attestation selector: a
		// marker-carrying frame must go through the deny-only
		// attestSubmit terminal (which refuses every frame once
		// d11RevokedPermitEpoch is latched), never through the
		// ordinary FORWARD arm. CancelForD11Drain latches the fence
		// immediately after BeginDrain in the rollback sequence,
		// and a frame dispatched in the narrow window before that
		// latch is still refused here because state != D11Armed
		// (attestLease requires D11Armed). Non-marker frames keep
		// the ordinary path so unrelated capture stays live during
		// rollback.
		selected := make([]CaptureFrame, 0, len(frames))
		ordinary := make([]CaptureFrame, 0, len(frames))
		for _, frame := range frames {
			if frame.Packet != nil && p.attestation.Armer.MatchesDraining(frame.Packet.Payload()) {
				selected = append(selected, frame)
			} else {
				ordinary = append(ordinary, frame)
			}
		}
		if len(selected) != 0 {
			p.attestSubmit(selected)
		}
		if len(ordinary) != 0 {
			p.submitEligible(ordinary)
		}
		return
	}
	if state != D11Armed {
		p.submitEligible(frames)
		return
	}
	selected := make([]CaptureFrame, 0, len(frames))
	ordinary := make([]CaptureFrame, 0, len(frames))
	for _, frame := range frames {
		if frame.Packet != nil && p.attestation.Armer.Matches(frame.Packet.Payload()) {
			selected = append(selected, frame)
		} else {
			ordinary = append(ordinary, frame)
		}
	}
	if len(selected) != 0 {
		p.attestSubmit(selected)
	}
	if len(ordinary) != 0 {
		p.submitEligible(ordinary)
	}
}

type D11AttestationConfig struct {
	Armer         *D11AttestationArmer
	Ledger        *D11AttestationLedger
	OriginOwner   string
	OriginSTN     string
	OriginIfindex uint32
	// OriginValid resolves ownership against the active generation's queue
	// handles. It is preferred when a runtime contains multiple RG owners.
	OriginValid      func(CaptureOrigin) bool
	AuthorityCurrent func() bool
}

type d11ValidationError struct {
	reason IpsecInnerReason
	err    error
}

func (e *d11ValidationError) Error() string { return e.err.Error() }
func (e *d11ValidationError) Unwrap() error { return e.err }

func d11ValidationFailure(reason IpsecInnerReason, err error) error {
	return &d11ValidationError{reason: reason, err: err}
}

func d11ValidationDenyReason(err error) IpsecInnerReason {
	var validationErr *d11ValidationError
	if errors.As(err, &validationErr) {
		return validationErr.reason
	}
	return ReasonEvaluatorUnavailable
}

func (p *CapturePipeline) validateD11Frame(frame CaptureFrame) (ZoneEvaluation, error) {
	if frame.Packet == nil {
		return ZoneEvaluation{}, d11ValidationFailure(ReasonProvenance, errors.New("nil packet"))
	}
	if p.attestation != nil && p.attestation.AuthorityCurrent != nil && !p.attestation.AuthorityCurrent() {
		return ZoneEvaluation{}, d11ValidationFailure(ReasonStaleGeneration, errors.New("D11 authority override is no longer current"))
	}
	if frame.origin.Family != CaptureFamilyInet || frame.origin.Hook != CaptureHookForward {
		return ZoneEvaluation{}, d11ValidationFailure(ReasonUnsupportedHook, errors.New("unsupported family or hook"))
	}
	if frame.origin.IsVRFEnslaved() {
		return ZoneEvaluation{}, d11ValidationFailure(ReasonOtherDomain, errors.New("VRF-enslaved tunnel routing domain unsupported for main-table adjudication"))
	}
	if p.attestation != nil {
		if p.attestation.OriginValid != nil {
			if !p.attestation.OriginValid(frame.origin) {
				return ZoneEvaluation{}, d11ValidationFailure(ReasonProvenance, errors.New("origin owner mismatch"))
			}
		} else {
			if p.attestation.OriginOwner != "" && frame.origin.Owner != p.attestation.OriginOwner {
				return ZoneEvaluation{}, d11ValidationFailure(ReasonProvenance, errors.New("origin owner mismatch"))
			}
			if p.attestation.OriginSTN != "" && frame.origin.STN != p.attestation.OriginSTN {
				return ZoneEvaluation{}, d11ValidationFailure(ReasonProvenance, errors.New("origin stn mismatch"))
			}
			if p.attestation.OriginIfindex != 0 && frame.origin.OwnedIfindex != p.attestation.OriginIfindex {
				return ZoneEvaluation{}, d11ValidationFailure(ReasonProvenance, errors.New("origin ifindex mismatch"))
			}
		}
	}
	if p.zoneEvaluator == nil || p.zoneSnapshot == nil {
		return ZoneEvaluation{}, d11ValidationFailure(ReasonEvaluatorUnavailable, errors.New("zone evaluator unavailable"))
	}
	if !p.zoneSnapshot.Current() {
		return ZoneEvaluation{}, d11ValidationFailure(ReasonStaleGeneration, errors.New("zone snapshot stale"))
	}
	if reason := validateCapturedGenerations(frame, frame.origin, p.zoneSnapshot); reason != ZoneReasonZoned {
		return ZoneEvaluation{}, d11ValidationFailure(zoneReasonWire(reason),
			fmt.Errorf("captured generation rejected: %s", zoneReasonWire(reason)))
	}
	evaluation := p.zoneEvaluator.Evaluate(frame.origin, p.zoneSnapshot)
	if reason := ValidateZoneEvaluation(evaluation); reason != ZoneReasonZoned {
		return ZoneEvaluation{}, d11ValidationFailure(zoneReasonWire(reason),
			fmt.Errorf("zone evaluation rejected: %s", zoneReasonWire(reason)))
	}
	if evaluation.Decision != ZonePass {
		return ZoneEvaluation{}, d11ValidationFailure(zoneReasonWire(evaluation.Reason),
			fmt.Errorf("zone evaluation denied: %s", zoneReasonWire(evaluation.Reason)))
	}
	return evaluation, nil
}
func (p *CapturePipeline) attestLease(frame CaptureFrame) (ReinjectLease, error) {
	if p == nil || p.attestation == nil || p.attestation.Armer == nil {
		return ReinjectLease{}, errors.New("D11 attestation authority unavailable")
	}
	minter, ok := p.leaseMinter.(AttestLeaseMinter)
	if !ok {
		return ReinjectLease{}, errors.New("D11 attest lease minter unavailable")
	}
	status := p.attestation.Armer.Status()
	if status.State != D11Armed.String() ||
		status.RunID == "" || status.PermitEpoch == 0 {
		return ReinjectLease{}, errors.New("D11 attestation authority is not armed")
	}
	return minter.MintLeaseForAttest(frame, status.RunID, status.PermitEpoch)
}

func (p *CapturePipeline) attestSubmit(frames []CaptureFrame) {
	if p == nil || p.attestation == nil || p.attestation.Ledger == nil || p.submitter == nil {
		for _, frame := range frames {
			if p != nil && p.attestation != nil && p.attestation.Ledger != nil {
				p.attestation.Ledger.RecordFailure(frame, "D11 authority unavailable")
				p.emitD11Deny(frame, ReasonEvaluatorUnavailable)
			}
			if p != nil {
				p.finishFrame(frame, VerdictDrop)
			}
		}
		if p != nil {
			p.mu.Lock()
			p.releaseClaimedFlowsLocked(frames)
			p.mu.Unlock()
		}
		return
	}
	p.submitGate.RLock()
	admitted := make([]AdjudicatedFrame, 0, len(frames))
	pending := make([]*pendingReinject, 0, len(frames))
	p.mu.Lock()
	d11Revoked := p.d11RevokedPermitEpoch != 0
	p.mu.Unlock()
	if d11Revoked {
		for _, frame := range frames {
			p.attestation.Ledger.RecordFailure(frame, "D11 authority is draining")
			p.emitD11Deny(frame, ReasonStaleGeneration)
			p.finishFrame(frame, VerdictDrop)
		}
		p.mu.Lock()
		p.releaseClaimedFlowsLocked(frames)
		p.mu.Unlock()
		p.submitGate.RUnlock()
		p.drainDeadlineCancelQueue()
		return
	}
	for _, frame := range frames {
		evaluation, err := p.validateD11Frame(frame)
		if err != nil {
			reason := d11ValidationDenyReason(err)
			if reason == ReasonOtherDomain {
				p.mu.Lock()
				p.stats.OtherDomainDrops++
				p.mu.Unlock()
			}
			p.attestation.Ledger.RecordFailure(frame, err.Error())
			p.emitD11Deny(frame, reason)
			p.finishFrame(frame, VerdictDrop)
			continue
		}
		lease, err := p.attestLease(frame)
		if err != nil {
			p.attestation.Ledger.RecordFailure(frame, "lease: "+err.Error())
			p.emitD11Deny(frame, ReasonEvaluatorUnavailable)
			p.finishFrame(frame, VerdictDrop)
			continue
		}
		p.mu.Lock()
		flow := p.flows[frame.FlowKey]
		if flow == nil || flow.pending != nil || len(flow.frames) == 0 || flow.frames[0].Packet != frame.Packet {
			p.mu.Unlock()
			p.attestation.Ledger.RecordFailure(frame, "flow is no longer pending")
			p.emitD11Deny(frame, ReasonProvenance)
			p.finishFrame(frame, VerdictDrop)
			continue
		}
		key, err := p.attestation.Ledger.Reserve(frame, lease)
		if err != nil {
			p.mu.Unlock()
			p.attestation.Ledger.RecordFailure(frame, "reserve: "+err.Error())
			p.emitD11Deny(frame, ReasonWorkerQueueFull)
			p.finishFrame(frame, VerdictDrop)
			continue
		}
		item := &pendingReinject{frame: frame, lease: lease, admissionPending: true, ledger: p.attestation.Ledger, ledgerKey: key}
		flow.addInFlight(item)
		p.pending[lease.RequestID] = item
		p.stats.Adjudicated++
		p.mu.Unlock()
		admitted = append(admitted, AdjudicatedFrame{Frame: frame, Origin: frame.origin, Lease: lease, ZoneID: evaluation.ZoneID, IfID: evaluation.IfID})
		pending = append(pending, item)
	}
	p.mu.Lock()
	p.releaseClaimedFlowsLocked(frames)
	p.mu.Unlock()
	if len(admitted) == 0 {
		p.submitGate.RUnlock()
		p.drainDeadlineCancelQueue()
		return
	}
	p.submitAdmitted(admitted, pending, "D11 admission failure")
}

func (p *CapturePipeline) deadlineFailedState(item *pendingReinject) bool {
	if p == nil || item == nil {
		return false
	}
	p.mu.Lock()
	if p.pending[item.lease.RequestID] != item {
		p.mu.Unlock()
		return false
	}
	delete(p.pending, item.lease.RequestID)
	early := item.earlyCompletion
	var removePending *pendingReinject
	if early == nil {
		removePending = item
	} else {
		p.markFlowRetiringLocked(item)
	}
	flowKey, flowInstance := p.reserveFinishFrameLocked(item.frame, removePending)
	item.earlyCompletion = nil
	item.admissionPending = false
	p.stats.Refused++
	if early != nil {
		p.stats.Uncertain++
	}
	p.mu.Unlock()

	if item.ledger != nil {
		item.ledger.UpdateAdmission(item.ledgerKey, "DEADLINE", false)
		if early != nil {
			item.ledger.RecordCompletion(item.ledgerKey, ReinjectCompletion{
				RequestID: early.RequestID, PermitEpoch: early.PermitEpoch,
				QueueNumber: early.QueueNumber, QueueEpoch: early.QueueEpoch,
				Family: early.Family, Hook: early.Hook, OwnedIfindex: early.OwnedIfindex,
				Outcome: CompletionUncertain, Reason: "completion before deadline failure",
			}, "Uncertain")
		}
	}
	p.finishReservedFrame(item.frame, VerdictDrop, flowKey, flowInstance)
	if early != nil {
		p.retirePendingFlow(item)
		return true
	}
	return false
}

func (p *CapturePipeline) admissionFailedState(item *pendingReinject, code string, cause error) bool {
	if p == nil || item == nil {
		return false
	}
	p.mu.Lock()
	if p.pending[item.lease.RequestID] != item {
		p.mu.Unlock()
		return false
	}
	delete(p.pending, item.lease.RequestID)
	early := item.earlyCompletion
	p.markFlowRetiringLocked(item)
	flowKey, flowInstance := p.reserveFinishFrameLocked(item.frame, nil)
	item.earlyCompletion = nil
	item.admissionPending = false
	p.stats.Uncertain++
	p.mu.Unlock()

	if item.ledger != nil {
		item.ledger.UpdateAdmission(item.ledgerKey, code, code == "CONTRACT")
		if early != nil {
			item.ledger.RecordCompletion(item.ledgerKey, ReinjectCompletion{
				RequestID: early.RequestID, PermitEpoch: early.PermitEpoch,
				QueueNumber: early.QueueNumber, QueueEpoch: early.QueueEpoch,
				Family: early.Family, Hook: early.Hook, OwnedIfindex: early.OwnedIfindex,
				Outcome: CompletionUncertain, Reason: "completion before admission",
			}, "Uncertain")
		}
	}
	p.finishReservedFrame(item.frame, VerdictDrop, flowKey, flowInstance)
	p.retirePendingFlow(item)
	return true
}

func (p *CapturePipeline) applyAdmission(item *pendingReinject, admission ReinjectAdmission) *pendingReinject {
	if p == nil || item == nil {
		return nil
	}
	family, hook := d11OriginWire(item.frame.origin)
	if admission.RequestID != item.lease.RequestID ||
		admission.PermitEpoch != item.lease.PermitEpoch ||
		admission.QueueNumber != item.lease.QueueNumber ||
		admission.QueueEpoch != item.lease.QueueEpoch ||
		admission.Family != family ||
		admission.Hook != hook ||
		admission.OwnedIfindex != item.frame.origin.OwnedIfindex {
		if p.admissionFailedState(item, "CONTRACT", errors.New("admission identity mismatch")) {
			return item
		}
		return nil
	}
	if !admission.Admitted {
		p.mu.Lock()
		if p.pending[item.lease.RequestID] != item {
			p.mu.Unlock()
			return nil
		}
		delete(p.pending, item.lease.RequestID)
		early := item.earlyCompletion
		var removePending *pendingReinject
		if early == nil {
			removePending = item
		} else {
			p.markFlowRetiringLocked(item)
		}
		flowKey, flowInstance := p.reserveFinishFrameLocked(item.frame, removePending)
		item.earlyCompletion = nil
		item.admissionPending = false
		p.stats.Refused++
		if early != nil {
			p.stats.Uncertain++
		}
		p.mu.Unlock()
		code, contract := d11AdmissionReason(admission.ReasonCode)
		if item.ledger != nil {
			item.ledger.UpdateAdmission(item.ledgerKey, code, contract)
			if early != nil {
				item.ledger.RecordCompletion(item.ledgerKey, ReinjectCompletion{
					RequestID: early.RequestID, PermitEpoch: early.PermitEpoch,
					QueueNumber: early.QueueNumber, QueueEpoch: early.QueueEpoch,
					Family: early.Family, Hook: early.Hook, OwnedIfindex: early.OwnedIfindex,
					Outcome: CompletionUncertain, Reason: "completion before refusal",
				}, "Uncertain")
			}
		}
		p.finishReservedFrame(item.frame, VerdictDrop, flowKey, flowInstance)
		if early != nil {
			p.retirePendingFlow(item)
		}
		return nil
	}
	p.mu.Lock()
	if p.pending[item.lease.RequestID] != item {
		p.mu.Unlock()
		return nil
	}
	if item.ledger != nil {
		item.ledger.UpdateAdmission(item.ledgerKey, "ADMIT_OK", false)
	}
	item.admissionPending = false
	early := item.earlyCompletion
	item.earlyCompletion = nil
	p.mu.Unlock()
	// #14948: when duplicateEarly was observed, resolveCompletion treats
	// the replayed early completion as ambiguous/uncertain rather than a
	// clean Written/Reinjected outcome (duplicate delivery casts doubt on
	// which terminal result the reinjection owner actually committed).
	if early != nil {
		p.resolveCompletion(*early)
	}
	return nil
}
