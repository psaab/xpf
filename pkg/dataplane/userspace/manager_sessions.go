package userspace

// Session-table mutation entry points for the userspace dataplane: the
// dataplane.DataPlane install/delete/batch/clear verbs, the #5305
// transactional cluster-synced install (BPF pre-image snapshot + rollback on
// mirror failure), the chunked authoritative helper deletes, and the bulk
// event-stream session export. Each writes the BPF mirror and mirrors the
// change to the authoritative Rust helper.

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

const (
	// Helper pages stay below the control-response cap (4096 rows per page
	// in userspace-dp, so a full 262,144-match capture spans 64 pages).
	policyReadPageMatchCap = 65536
	policyReadMatchCap     = 262144
	policyReadByteCap      = 48 * 1024 * 1024
	// #19420: hard page ceiling (4x the 64 pages needed at 4096 rows/page
	// up to policyReadMatchCap) bounding a wedged fresh-token loop.
	policyReadMaxPages   = 256
	policyReadDeadline   = 30 * time.Second
	policyDeleteDeadline = 30 * time.Second
	// Plan §2.4 micro-batch caps: the helper acquires all of one batch's
	// gate keys together, so Go packs forward matches and their captured
	// companions under both ceilings.
	policyDeleteBatchMatches = 64
	policyDeleteBatchKeys    = 128
	// Consecutive helper-determined batch failures before the driver stops
	// issuing batches: sustained systemic failure (contention, overload)
	// fails fast instead of burning the deadline batch by batch. Isolated
	// failures (one corrupt batch among clean ones) continue past.
	policyDeleteSemanticBreaker = 3
)

// Clear-all single-shot bound (#10512 P4/P8, #19320): arms BOTH the
// mirror_clear_chunk transport round-trip deadline (replacing the fixed 3s
// sessionSyncRoundtripDeadline that previously made this 30s bound unreachable)
// and the post-RPC recheck. A var (not const) so tests can shrink it like the
// #5380 deadline vars.
var clearAllDeadline = 30 * time.Second

// ErrPolicyReadAuthority marks a policy-session READ refused because the
// helper's applied snapshot cannot be proven to match the requested authority.
var ErrPolicyReadAuthority = errors.New("policy session READ authority unavailable")

// PolicyReadConfig returns the config whose policy IDs are safe to use for
// helper READs, or nil while an apply outcome is unknown. The snapshot and
// outcome marker are read together under Manager.mu.
func (m *Manager) PolicyReadConfig() *config.Config {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applySnapshotOutcomeUnknown {
		return nil
	}
	return m.appliedSnapshot.Config
}

// PolicyReadNeverPublished reports whether no snapshot has ever been
// acknowledged by the helper in this Manager's lifetime and no apply_snapshot
// outcome is currently unknown. The fields are read together under Manager.mu.
//
// #19111: a never-published helper has no policy snapshot under which it could
// have locally admitted sessions. By contrast, a lost-ACK / timed-out apply
// sets applySnapshotOutcomeUnknown=true (keeping #12515 fail-closed), a
// deferred-workers publish advances publishedSnapshot and hasPublishedSnapshot,
// and a helper crash/restart after an earlier publish preserves
// hasPublishedSnapshot=true.
func (m *Manager) PolicyReadNeverPublished() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.applySnapshotOutcomeUnknown &&
		!m.hasPublishedSnapshot &&
		m.publishedSnapshot == 0 &&
		m.appliedSnapshot.Config == nil &&
		m.appliedSnapshot.Generation == 0
}

// ListSessionsByPolicy performs the #10512 READ phase against the helper-owned
// session authority. It deliberately uses the control socket: this request is
// the commit-time discovery boundary and must not be accepted on the dedicated
// session socket, whose allowlist is limited to sync_session/ping/HA refresh.
// Continuation pages share one absolute 30-second capture deadline. A complete
// response with no continuation is authoritative for the whole table; a
// terminal incomplete page (#15162) returns the gathered aggregate with
// SessionPolicyComplete=false and a nil error so the daemon can revoke the
// partial capture instead of losing it. Only a stranded READ with zero rows,
// a repeated token, complete-with-continuation, policyReadMaxPages, or a
// deadline stays a hard error.
func (m *Manager) ListSessionsByPolicy(req SessionPolicyListRequest) (ControlResponse, error) {
	deadline := time.Now().Add(policyReadDeadline)
	pageReq := req
	seenContinuations := map[string]struct{}{}
	seenErrors := map[string]struct{}{}
	var aggregate ControlResponse
	aggregate.OK = true
	for pageNum := 0; ; pageNum++ {
		if pageNum >= policyReadMaxPages {
			return ControlResponse{}, fmt.Errorf(
				"policy session READ exceeded %d pages", policyReadMaxPages)
		}
		if time.Now().After(deadline) {
			return ControlResponse{}, fmt.Errorf("policy session READ deadline exceeded after %s", policyReadDeadline)
		}
		m.mu.Lock()
		// Keep authority validation and this page's LIST in one critical section:
		// a snapshot publish must not split the check from the helper request.
		mismatch := pageReq.ExpectedConfig != nil &&
			m.appliedSnapshot.Config != pageReq.ExpectedConfig
		missingExpected := pageReq.Mode == "prepublish" && pageReq.ExpectedConfig == nil
		if m.applySnapshotOutcomeUnknown || mismatch || missingExpected {
			m.mu.Unlock()
			return ControlResponse{}, fmt.Errorf(
				"%w: applied snapshot does not match expected config or its outcome is unknown",
				ErrPolicyReadAuthority)
		}
		page, err := m.requestDetailedLocked(ControlRequest{
			Type:              "list_sessions_by_policy",
			SuppressStatus:    true,
			SessionPolicyList: &pageReq,
		})
		m.mu.Unlock()
		if time.Now().After(deadline) {
			return ControlResponse{}, fmt.Errorf("policy session READ deadline exceeded after %s", policyReadDeadline)
		}
		if err != nil {
			return ControlResponse{}, err
		}
		if len(page.SessionPolicyMatches) > policyReadPageMatchCap {
			return ControlResponse{}, fmt.Errorf(
				"policy session READ page exceeds %d matches", policyReadPageMatchCap)
		}
		if len(page.SessionPolicyMatches) != 0 {
			encoded, err := json.Marshal(page.SessionPolicyMatches)
			if err != nil {
				return ControlResponse{}, fmt.Errorf("policy session READ page encode: %w", err)
			}
			if len(encoded) > policyReadByteCap {
				return ControlResponse{}, fmt.Errorf(
					"policy session READ page exceeds %d encoded bytes", policyReadByteCap)
			}
		}
		if len(aggregate.SessionPolicyMatches)+len(page.SessionPolicyMatches) > policyReadMatchCap {
			return ControlResponse{}, fmt.Errorf(
				"policy session READ exceeds %d matches", policyReadMatchCap)
		}
		aggregate.SessionPolicyMatches = append(
			aggregate.SessionPolicyMatches, page.SessionPolicyMatches...)
		for _, workerErr := range page.SessionPolicyPerWorkerErrors {
			if _, dup := seenErrors[workerErr]; dup {
				continue
			}
			seenErrors[workerErr] = struct{}{}
			aggregate.SessionPolicyPerWorkerErrors = append(
				aggregate.SessionPolicyPerWorkerErrors, workerErr)
		}
		if page.SessionPolicyContinuation == "" {
			if !page.SessionPolicyComplete {
				if len(aggregate.SessionPolicyMatches) == 0 {
					return ControlResponse{}, fmt.Errorf(
						"policy session READ incomplete without continuation")
				}
				aggregate.SessionPolicyComplete = false
				return aggregate, nil
			}
			aggregate.SessionPolicyComplete = true
			return aggregate, nil
		}
		if page.SessionPolicyComplete {
			return ControlResponse{}, fmt.Errorf(
				"policy session READ complete with continuation")
		}
		if _, duplicate := seenContinuations[page.SessionPolicyContinuation]; duplicate {
			return ControlResponse{}, fmt.Errorf(
				"policy session READ repeated continuation token")
		}
		seenContinuations[page.SessionPolicyContinuation] = struct{}{}
		pageReq.Continuation = page.SessionPolicyContinuation
	}
}

// PolicyDeleteResult records helper outcomes for one policy READ capture.
// Stale rows are successful conditional no-ops; partial companion outcomes
// remove the forward row but retain a replacement companion. Refused-identity
// outcomes remove nothing while the revoked forward is still live, so the
// result retains their count and RT_FLOW identities even if a later batch
// fails (#10866).
type PolicyDeleteResult struct {
	Applied           int
	Stale             int
	Partial           int
	Refused           int
	RefusedSessionIDs []uint64
	// SettledPrefix counts the confirmed settled inputs starting at index 0.
	// SettledBeyondPrefix lists later settled input indexes in ascending order.
	// It remains nil when no settled input lies beyond the prefix.
	SettledPrefix       int
	SettledBeyondPrefix []int
}

// recordPolicyDeleteSettled preserves the maximal settled input prefix without
// allocating on the ordinary all-settled path. Only a settlement beyond a gap
// grows the sparse index slice.
func recordPolicyDeleteSettled(result *PolicyDeleteResult, index int) {
	if index == result.SettledPrefix {
		result.SettledPrefix++
		return
	}
	result.SettledBeyondPrefix = append(result.SettledBeyondPrefix, index)
}

// DeletePolicySessions performs helper-first, identity-conditional deletes for
// the matches returned by ListSessionsByPolicy. The helper owns both the
// authoritative table and the bare-key mirror repair; this method never uses a
// Go-side mirror delete that could destroy a colliding survivor.
// Plan §2.4 micro-batch caps: at most 64 matches and 128 gate keys (forward plus
// captured companion) per helper round trip, so a full 262144-match capture
// costs at most 4096 round trips — never one per match. Batches share one
// absolute 30-second delete deadline; at the deadline, on a batch transport
// failure, or on an incomplete batch answer, it stops issuing new batches and
// returns partial counts and per-input settlement with an error. Settled rows
// are confirmed applied, stale-forward, or partial-companion outcomes;
// refused, failed, and unprocessed inputs remain unresolved. Callers retain
// only those unresolved identities for recovery after partial failure. A nil
// error means every input is settled. Callers join non-nil errors into the
// commit result (#5578) rather than reporting success.
func (m *Manager) DeletePolicySessions(matches []SessionPolicyMatch) (PolicyDeleteResult, error) {
	var result PolicyDeleteResult
	if len(matches) == 0 {
		return result, nil
	}
	for _, match := range matches {
		if match.ExpectedRTFlowSessionID == 0 {
			return result, fmt.Errorf("policy session delete: identity-missing")
		}
		if match.ExpectedCompanionRTFlowSessionID != 0 && match.ReverseKey == nil {
			return result, fmt.Errorf("policy session delete: companion-identity-missing")
		}
	}
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return result, errSessionHelperUnreachable
	}
	startProcGen := m.procGen
	m.mu.Unlock()
	deadline := time.Now().Add(policyDeleteDeadline)
	var firstErr error
	confirmed := 0
	consecutiveSemantic := 0
	for start := 0; start < len(matches); {
		if time.Now().After(deadline) {
			return result, policyDeleteGapError(
				fmt.Errorf("deadline exceeded after %s", policyDeleteDeadline),
				result, confirmed, len(matches))
		}
		// P5: m.mu covers one batch's prep+send only — response
		// accounting below runs unlocked (locals only), so a 4096-batch
		// invalidation never stalls workers/commits/HA across its 30s.
		m.mu.Lock()
		if m.proc == nil || m.procGen != startProcGen {
			// Helper churned mid-invalidation (crash/restart/upgrade): the
			// capture predates the new incarnation, whose rebuilt tables may
			// carry reminted identities. Never evaluate a stale capture against
			// fresh tables; report the unresolved inputs so the daemon can retain
			// their identities for recovery under a proven authority.
			cur := m.procGen
			m.mu.Unlock()
			return result, policyDeleteGapError(
				fmt.Errorf("helper churned mid-invalidation (procGen %d -> %d)", startProcGen, cur),
				result, confirmed, len(matches))
		}
		end := start + policyDeleteBatchMatches
		if end > len(matches) {
			end = len(matches)
		}
		// Shrink to the 128 gate-key cap: each match costs its forward key
		// plus its captured companion when one is expected.
		for end > start && policyDeleteBatchKeysOf(matches[start:end]) > policyDeleteBatchKeys {
			end--
		}
		batch := matches[start:end]
		req := SessionSyncRequest{
			Operation:     "mirror_delete_policy_batch",
			PolicyMatches: batch,
			// Stable content identity across attempts and epochs: retries
			// and restarts reconcile the SAME logical batch instead of
			// minting a new one per attempt. OperationID stays per attempt
			// (stamped once below and reused by the transport retry).
			MutationID: policyDeleteBatchMutationID(batch),
		}
		// Stamp once so the transport retry below reuses identical
		// identities (the send path only fills empty fields).
		m.stampSessionMutationLocked(&req)
		resp, err := m.syncSessionRequestResponseLocked(req)
		if err != nil && errors.Is(err, errSessionHelperUnreachable) {
			// Fence the retry: the send dropped m.mu, so the helper may have
			// churned (crash/restart) during I/O. Never resend a pre-churn
			// capture against rebuilt tables (reminted identities would
			// all-stale-count a live revocation), and never hand a fresh
			// helper generation a pre-churn request at all.
			if m.proc == nil || m.procGen != startProcGen {
				cur := m.procGen
				m.mu.Unlock()
				return result, policyDeleteGapError(
					fmt.Errorf("helper churned during batch send (procGen %d -> %d)", startProcGen, cur),
					result, confirmed, len(matches))
			}
			// Transport-unknown outcome (lost request/response, slow
			// helper): resend ONCE with identical identities — the helper
			// replays the recorded outcome if it executed, or executes
			// first-time if the request never arrived (exactly-once per
			// attempt pair).
			resp, err = m.syncSessionRequestResponseLocked(req)
		}
		// Released before response accounting (P5).
		m.mu.Unlock()
		if err != nil {
			if errors.Is(err, errSessionHelperUnreachable) {
				// Helper down/hung (both attempts failed transport): #5380
				// fast-fail — stop issuing batches rather than burning the
				// deadline on a dead helper.
				return result, policyDeleteGapError(err, result, confirmed, len(matches))
			}
			// Semantic determination (helper refused/failed this batch):
			// record and CONTINUE — other batches carry different content
			// and may succeed (revocation-maximizing). The breaker below
			// stops sustained systemic failure fast.
			if firstErr == nil {
				firstErr = err
			}
			consecutiveSemantic++
			if consecutiveSemantic >= policyDeleteSemanticBreaker {
				return result, policyDeleteGapError(firstErr, result, confirmed, len(matches))
			}
			start = end
			continue
		}
		if len(resp.PolicyDeleteOutcomes) != len(batch) || !resp.PolicyDeleteComplete {
			// Contract breach (not a determination): the helper answered OK
			// with an unusable batch result. Every batch would breach
			// identically (same helper version) — stop fast.
			return result, policyDeleteGapError(
				fmt.Errorf("incomplete batch answer (%d outcomes for %d matches, complete=%v, errors=%v)",
					len(resp.PolicyDeleteOutcomes), len(batch),
					resp.PolicyDeleteComplete, resp.PolicyDeleteErrors),
				result, confirmed, len(matches))
		}
		for i, outcome := range resp.PolicyDeleteOutcomes {
			switch outcome {
			case "applied":
				result.Applied++
				recordPolicyDeleteSettled(&result, start+i)
			case "stale_forward":
				// Forward gone or replaced: benign conditional no-op.
				result.Stale++
				recordPolicyDeleteSettled(&result, start+i)
			case "refused_identity":
				// Same-incarnation refusal (#10650): the captured forward IS
				// the live entry, but an unnamed companion exists (reply
				// installed between the capture READ and the delete batch),
				// so the helper removed NOTHING. Keep this input unresolved
				// and report its RT_FLOW identity even if a later batch fails.
				result.Refused++
				result.RefusedSessionIDs = append(result.RefusedSessionIDs, batch[i].ExpectedRTFlowSessionID)
			case "partial_companion":
				result.Applied++
				result.Partial++
				recordPolicyDeleteSettled(&result, start+i)
			default:
				// Unknown token (helper newer than Go): contract breach — stop.
				return result, policyDeleteGapError(
					fmt.Errorf("unknown batch outcome %q", outcome),
					result, confirmed, len(matches))
			}
		}
		confirmed += len(batch)
		consecutiveSemantic = 0
		start = end
	}
	if firstErr != nil {
		return result, policyDeleteGapError(firstErr, result, confirmed, len(matches))
	}
	if result.Refused != 0 {
		return result, policyDeleteGapError(
			fmt.Errorf("%d refused identity outcome(s): revoked forward survived (companion mismatch)", result.Refused),
			result, confirmed, len(matches))
	}
	if result.Partial != 0 {
		return result, fmt.Errorf(
			"policy session delete: %d partial companion outcome(s)", result.Partial)
	}
	return result, nil
}

// policyDeleteGapError reports an incomplete policy invalidation. `confirmed`
// counts only fully-accounted batches, so a later success never erases an
// earlier unresolved range. SettledPrefix and SettledBeyondPrefix are the
// per-input source of truth for pruning; failed, refused, and unprocessed
// identities remain available to the caller for recovery. Refused identities
// are also reported independently so a later error cannot hide known live
// survivors (#10866).
func policyDeleteGapError(err error, result PolicyDeleteResult, confirmed, total int) error {
	return fmt.Errorf(
		"policy session delete INCOMPLETE: %v (applied %d, stale %d, partial %d, refused %d session(s) of %d matches, %d without confirmed outcomes; "+
			"unresolved identities remain available for recovery)",
		err, result.Applied, result.Stale, result.Partial, result.Refused, total, total-confirmed)
}

// policyDeleteBatchFallback numbers the unreachable digest fallback below.
var policyDeleteBatchFallback atomic.Uint64

// policyDeleteBatchMutationID derives the batch's stable content identity: the
// ordered matches hashed (FNV-1a over the canonical JSON encoding — field
// order fixed, no maps — so future fields join automatically) and hex-encoded.
// Same batch content in the same order (any attempt, any epoch) yields the
// same mutation ID, so the helper reconciles retries, re-sends, and restarts
// instead of treating every attempt as a new logical batch. The "pb:" prefix
// distinguishes batch digests from tuple mutations and op-derived fallbacks.
func policyDeleteBatchMutationID(batch []SessionPolicyMatch) string {
	encoded, err := json.Marshal(batch)
	if err != nil {
		// Unreachable for this struct shape (no maps/channels/functions);
		// unique-per-call preserves correctness (no false reconcile).
		return "pb:unencodable-" + strconv.FormatUint(policyDeleteBatchFallback.Add(1), 10)
	}
	sum := fnv.New64a()
	sum.Write(encoded)
	return "pb:" + strconv.FormatUint(sum.Sum64(), 16)
}

// policyDeleteBatchKeysOf counts the gate keys one micro-batch would acquire:
// each match's forward key plus its captured companion when one is expected.
func policyDeleteBatchKeysOf(batch []SessionPolicyMatch) int {
	keys := 0
	for _, match := range batch {
		keys++
		if match.ReverseKey != nil {
			keys++
		}
	}
	return keys
}

// ExportAllSessionsViaEventStream tells the Rust helper to push all current
// sessions through the event stream as Open events. The Go daemon receives
// them via handleEventStreamDelta and queues them to the peer automatically.
// This replaces the old BulkSync path that iterated BPF maps from Go.
func (m *Manager) ExportAllSessionsViaEventStream() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil || m.proc.Process == nil {
		return errors.New("userspace dataplane helper not running")
	}
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "export_all_sessions"}, &status); err != nil {
		return err
	}
	return m.applyHelperStatusLocked(&status)
}

func (m *Manager) SetSessionV4(key dataplane.SessionKey, val dataplane.SessionValue) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil || m.proc.Process == nil {
		return errSessionHelperUnreachable
	}
	op := "mirror_upsert"
	if val.IsReverse != 0 {
		op = "mirror_publish_only"
	}
	if err := m.syncSessionV4Locked(op, key, &val); err != nil {
		m.noteSyncedMirrorFailureLocked(err)
		return fmt.Errorf("mirror v4 session to userspace helper: %w", err)
	}
	m.recordSessionMirrorSuccessLocked()
	return nil
}

// mirrorSessionV4 mirrors a locally installed forward session to the Rust
// helper. ONE upsert, not two (#8015).
//
// It used to send the forward AND an explicitly built `is_reverse=1` companion
// (#310, "the Rust worker must have the companion before RG activation"). That
// second request was redundant: `upsert_synced_session`
// (`userspace-dp/src/afxdp/ha/session_import.rs`) calls
// `synthesized_synced_reverse_entry` for EVERY non-reverse import — a total
// function, `Some` on every forward — and publishes both halves through
// `publish_shared_session`, which is why the #5674 aggregate ENTRY cap reserves
// N local rows plus 2N peer forward/reverse rows (3N total). A single forward
// upsert already leaves a complete pair, and it leaves a BETTER one: the helper resolves the
// companion's egress/FIB, fabric/tunnel and owner-RG against live node-local
// state, where this side could only copy the forward's (#5698). Synthesis also
// happens AT IMPORT, which is strictly earlier than this pre-install, so #310's
// invariant is satisfied by the request that remains.
//
// What the second request added was a failure mode. If the helper REFUSED the
// forward (a semantic refusal such as `RejectedCapacity`, not a transport
// failure — those abort the batch) the explicit reverse still went out and
// published alone: a reverse-only entry with no forward, which no later forward
// delete removes because `delete_synced_session_gen` derives the companion from
// the STORED forward and there is none. Sending one request removes that state
// rather than reporting it; the helper additionally REFUSES a standalone
// `is_reverse=1` upsert now, so the shape cannot be reintroduced from any
// sender.
//
// With one request the #5007 single-snapshot build and the #5698 contiguous
// transmit are both vacuous — there is no second half to resolve against a
// different `m.lastSnapshot` or to be interleaved away from — so this takes the
// ordinary per-request path. The mirror stays best-effort: the IPC error is
// dropped because the periodic session sync reconciles a transient miss, and a
// single request can no longer half-apply.
func (m *Manager) mirrorSessionV4(key dataplane.SessionKey, val dataplane.SessionValue) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return
	}
	op := "mirror_upsert"
	if val.IsReverse != 0 {
		op = "mirror_publish_only"
	}
	_ = m.syncSessionV4Locked(op, key, &val)
}

func (m *Manager) SetClusterSyncedSessionV4(key dataplane.SessionKey, val dataplane.SessionValue) error {
	installVal := val
	installVal.ScrubNodeLocal()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil || m.proc.Process == nil {
		return errSessionHelperUnreachable
	}
	op := "mirror_upsert"
	if val.IsReverse != 0 {
		op = "mirror_publish_only"
	}
	if err := m.syncSessionV4Locked(op, key, &installVal); err != nil {
		m.noteSyncedMirrorFailureLocked(err)
		return fmt.Errorf("mirror synced v4 session to userspace helper: %w", err)
	}
	m.recordSessionMirrorSuccessLocked()
	return nil
}

func (m *Manager) SetSessionV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil || m.proc.Process == nil {
		return errSessionHelperUnreachable
	}
	op := "mirror_upsert"
	if val.IsReverse != 0 {
		op = "mirror_publish_only"
	}
	if err := m.syncSessionV6Locked(op, key, &val); err != nil {
		m.noteSyncedMirrorFailureLocked(err)
		return fmt.Errorf("mirror v6 session to userspace helper: %w", err)
	}
	m.recordSessionMirrorSuccessLocked()
	return nil
}

func (m *Manager) SetClusterSyncedSessionV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) error {
	installVal := val
	installVal.ScrubNodeLocal()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil || m.proc.Process == nil {
		return errSessionHelperUnreachable
	}
	op := "mirror_upsert"
	if val.IsReverse != 0 {
		op = "mirror_publish_only"
	}
	if err := m.syncSessionV6Locked(op, key, &installVal); err != nil {
		m.noteSyncedMirrorFailureLocked(err)
		return fmt.Errorf("mirror synced v6 session to userspace helper: %w", err)
	}
	m.recordSessionMirrorSuccessLocked()
	return nil
}

func bpfSessionReadAbsent(err error) bool {
	return dataplane.IsKeyNotFound(err)
}

// mirrorSessionV6 is retained as a narrow test seam for helper-first mirroring.
func (m *Manager) mirrorSessionV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return
	}
	op := "mirror_upsert"
	if val.IsReverse != 0 {
		op = "mirror_publish_only"
	}
	_ = m.syncSessionV6Locked(op, key, &val)
}

func shouldMirrorUserspaceSession(isReverse uint8) bool {
	return isReverse == 0
}

// deleteScopeVal returns the minimal SessionValue that carries ONLY a routing
// domain onto a "delete" sync request, or nil when there is no domain to name.
//
// #9146: a delete built with a nil value carries routing_domain 0, which the
// helper reads as WIRE_ABSENT and resolves by PROBING every routing instance for
// the bare 5-tuple. When two tenants hold that tuple the probe is ambiguous and
// the helper REFUSES the delete (#8636). Naming the domain the session was
// installed under makes the exact delete land, so the probe never runs.
//
// It is deliberately minimal rather than the whole value: a delete needs the key
// and the domain, and forwarding a full value would put zone/NAT/ifindex fields
// on a request that has no use for them.
func deleteScopeVal(routingDomain uint32) *dataplane.SessionValue {
	if routingDomain == 0 {
		return nil
	}
	return &dataplane.SessionValue{RoutingDomain: routingDomain}
}

// deleteScopeValV6 is the IPv6 analogue of deleteScopeVal (#9146/#9364).
//
// #9146 wrote its V6 scope inline in syncDeleteV6Locked; #9364 needs the same
// derivation from a second call site, and two copies of "nil at 0, else a
// domain-only value" is the drift the one-formula rule exists to prevent.
func deleteScopeValV6(routingDomain uint32) *dataplane.SessionValueV6 {
	if routingDomain == 0 {
		return nil
	}
	return &dataplane.SessionValueV6{RoutingDomain: routingDomain}
}

// scopedWireDomain encodes a scoped-delete domain for the HA wire (#10512):
// the scoped verb always STATES its domain (never absent), so domain 0
// rides as Rust's WIRE_DEFAULT_INSTANCE marker (1, DEFAULT stated) rather
// than 0 (ABSENT, derive/probe — which could probe another tenant's row
// on a collision). Nonzero domains ride raw.
func scopedWireDomain(domain uint32) uint32 {
	if domain == 0 {
		return 1
	}
	return domain
}

func (m *Manager) DeleteSession(key dataplane.SessionKey) error {
	// Read the value BEFORE asking the helper to delete so the request names the
	// session's routing domain and can also delete its pre-installed reverse
	// companion (#9146).
	val, valErr := m.bpfShim.GetSessionV4(key)

	// The Rust helper owns forwarding state; the BPF map is only its read model.
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return errSessionHelperUnreachable
	}
	err := m.syncDeleteV4Locked(key, val, valErr == nil)
	m.mu.Unlock()
	if err != nil {
		return surfaceSingularHelperDeleteError("v4", err)
	}
	return nil
}

// DeleteSessionScoped deletes one session carrying its routing domain and
// PurgeTunnelVariants option (#14965). It never probes the surviving mirror
// row for scope: the caller already knows both, and the mirror row may be a
// colliding tenant's row or already gone. Used by the session-store per-key
// batch-retry recovery so that path agrees with the batch leg.
func (m *Manager) DeleteSessionScoped(sk dataplane.ScopedSessionKey) error {
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return errSessionHelperUnreachable
	}
	err := m.syncDeleteScopedKeyV4Locked(sk)
	m.mu.Unlock()
	if err != nil {
		return surfaceSingularHelperDeleteError("v4", err)
	}
	return nil
}

// DeleteSessionScopedV6 is the IPv6 analogue of DeleteSessionScoped (#14965).
func (m *Manager) DeleteSessionScopedV6(sk dataplane.ScopedSessionKeyV6) error {
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return errSessionHelperUnreachable
	}
	err := m.syncDeleteScopedKeyV6Locked(sk)
	m.mu.Unlock()
	if err != nil {
		return surfaceSingularHelperDeleteError("v6", err)
	}
	return nil
}

// syncDeleteScopedKeyV4Locked sends one scoped singular helper delete
// (#14965). m.mu must be held; m.proc must be non-nil (caller-checked).
func (m *Manager) syncDeleteScopedKeyV4Locked(sk dataplane.ScopedSessionKey) error {
	req := m.buildSessionSyncScopedDeleteV4("mirror_delete", sk.Key, sk.RoutingDomain)
	req.PurgeTunnelVariants = sk.PurgeTunnelVariants
	return m.syncSessionRequestLocked(req)
}

// syncDeleteScopedKeyV6Locked is the IPv6 analogue (#14965).
func (m *Manager) syncDeleteScopedKeyV6Locked(sk dataplane.ScopedSessionKeyV6) error {
	req := m.buildSessionSyncScopedDeleteV6("mirror_delete", sk.Key, sk.RoutingDomain)
	req.PurgeTunnelVariants = sk.PurgeTunnelVariants
	return m.syncSessionRequestLocked(req)
}

// syncDeleteV4Locked sends the helper deletes for a removed v4 session: the
// forward key, and the reverse companion SetSessionV4 pre-installed. Both name
// the session's routing domain when one is known.
//
// It is a named function rather than four lines inside DeleteSession so the
// scope derivation can be driven by a cell. DeleteSession itself reads and
// writes real BPF maps, so a cell for it skips wherever CAP_BPF is unavailable —
// and a skipping cell scores a mutation as survived, which is the reading that
// argues for deleting a guard doing its job.
func (m *Manager) syncDeleteV4Locked(key dataplane.SessionKey, val dataplane.SessionValue, haveVal bool) error {
	if m.proc == nil {
		return nil
	}
	var scope *dataplane.SessionValue
	if haveVal {
		scope = deleteScopeVal(val.RoutingDomain)
	}
	req := m.buildSessionSyncScopedDeleteV4("mirror_delete", key, scopedRoutingDomain(scope))
	if err := m.syncSessionRequestLocked(req); err != nil {
		return err
	}
	return nil
}

func (m *Manager) syncDeleteV4LockedMarkedErr(key dataplane.SessionKey, val dataplane.SessionValue, haveVal, peer, forwardOnly bool) (bool, error) {
	if m.proc == nil {
		return false, errSessionHelperUnreachable
	}
	var scope *dataplane.SessionValue
	if haveVal {
		scope = deleteScopeVal(val.RoutingDomain)
	}
	req := m.buildSessionSyncScopedDeleteV4("mirror_delete", key, scopedRoutingDomain(scope))
	req.PeerDelete = peer
	req.ForwardOnly = forwardOnly
	err := m.syncSessionRequestLocked(req)
	if err != nil {
		if peer && peerDeleteRefused(err) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

// syncDeleteV4LockedMarked is syncDeleteV4Locked with the #9714 peer mark set on
// both helper requests (the key and its reverse companion). It reports whether the
// helper REFUSED the marked delete of the key; a refused key keeps its reverse
// companion, so that request is not sent.
func (m *Manager) syncDeleteV4LockedMarked(key dataplane.SessionKey, val dataplane.SessionValue, haveVal, peer, forwardOnly bool) bool {
	refused, _ := m.syncDeleteV4LockedMarkedErr(key, val, haveVal, peer, forwardOnly)
	return refused
}

func (m *Manager) DeleteSessionV6(key dataplane.SessionKeyV6) error {
	// See DeleteSession: retain the mirror until the authoritative helper
	// deletion succeeds, so a transient IPC failure remains retryable.
	val, valErr := m.bpfShim.GetSessionV6(key)
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return errSessionHelperUnreachable
	}
	err := m.syncDeleteV6Locked(key, val, valErr == nil)
	m.mu.Unlock()
	if err != nil {
		return surfaceSingularHelperDeleteError("v6", err)
	}
	return nil
}

// syncDeleteV6Locked is the IPv6 analogue of syncDeleteV4Locked (#9146).
func (m *Manager) syncDeleteV6Locked(key dataplane.SessionKeyV6, val dataplane.SessionValueV6, haveVal bool) error {
	if m.proc == nil {
		return nil
	}
	var scope *dataplane.SessionValueV6
	if haveVal {
		scope = deleteScopeValV6(val.RoutingDomain)
	}
	req := m.buildSessionSyncScopedDeleteV6("mirror_delete", key, scopedRoutingDomainV6(scope))
	if err := m.syncSessionRequestLocked(req); err != nil {
		return err
	}
	return nil
}

func (m *Manager) syncDeleteV6LockedMarkedErr(key dataplane.SessionKeyV6, val dataplane.SessionValueV6, haveVal, peer, forwardOnly bool) (bool, error) {
	if m.proc == nil {
		return false, errSessionHelperUnreachable
	}
	var scope *dataplane.SessionValueV6
	if haveVal {
		scope = deleteScopeValV6(val.RoutingDomain)
	}
	req := m.buildSessionSyncScopedDeleteV6("mirror_delete", key, scopedRoutingDomainV6(scope))
	req.PeerDelete = peer
	req.ForwardOnly = forwardOnly
	err := m.syncSessionRequestLocked(req)
	if err != nil {
		if peer && peerDeleteRefused(err) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

// syncDeleteV6LockedMarked is the IPv6 analogue of syncDeleteV4LockedMarked (#9714).
func (m *Manager) syncDeleteV6LockedMarked(key dataplane.SessionKeyV6, val dataplane.SessionValueV6, haveVal, peer, forwardOnly bool) bool {
	refused, _ := m.syncDeleteV6LockedMarkedErr(key, val, haveVal, peer, forwardOnly)
	return refused
}

// DeletePeerSyncedSession deletes a session on behalf of the PEER (#9714). The
// helper answers FIRST, marked so it can refuse the delete for a live local session
// whose owner RG is locally active; a refused delete keeps the BPF mirror row and
// reports true. The mirror row may already be gone (the store calls this when its
// lookup found nothing), and the helper is asked all the same: before this, the
// failed mirror delete returned before the helper was contacted, so a helper-only
// stale session was never retracted.
func (m *Manager) DeletePeerSyncedSession(key dataplane.SessionKey, forwardOnly bool) (bool, error) {
	val, valErr := m.bpfShim.GetSessionV4(key)
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return false, errSessionHelperUnreachable
	}
	defer m.mu.Unlock()
	refused, err := m.syncDeleteV4LockedMarkedErr(key, val, valErr == nil, true, forwardOnly)
	if err != nil {
		return false, err
	}
	if refused {
		return true, nil
	}
	return false, nil
}

// DeletePeerSyncedSessionScoped deletes the session row carrying the
// expected RT_FLOW identity on behalf of the PEER (#10512). The helper
// answers FIRST with the explicit domain + identity (no local mirror
// probe gates it — a probe could misattribute a colliding tuple); it
// deletes only the matching incarnation and refuses otherwise (keeping
// rows, reporting true). Scope comes from the wire (authoritative).
func (m *Manager) DeletePeerSyncedSessionScoped(key dataplane.SessionKey, domain uint32, expectedID uint64) (bool, error) {
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return false, errSessionHelperUnreachable
	}
	defer m.mu.Unlock()
	refused, err := m.syncDeleteScopedV4Locked(key, domain, expectedID)
	if err != nil {
		return false, err
	}
	if refused {
		return true, nil
	}
	return false, nil
}

// syncDeleteScopedV4Locked issues one identity-conditional peer delete
// (#10512) via the distinct mirror_delete_scoped verb with req.session_id
// = the expected originator identity (NOT the local mirror's id) and
// scope from the wire domain (NOT a local probe, which could name another
// tenant's row). A distinct verb, not a mirror_delete flag: the builder
// already stamps session_id from local values on every request, so
// presence-gating would condition all peer deletes on the wrong id.
// ForwardOnly false: the peer derives its own reverse.
func (m *Manager) syncDeleteScopedV4Locked(key dataplane.SessionKey, domain uint32, expectedID uint64) (bool, error) {
	if m.proc == nil {
		return false, errSessionHelperUnreachable
	}
	req := m.buildSessionSyncScopedDeleteV4("mirror_delete_scoped", key, domain)
	req.PeerDelete = true
	req.RTFlowSessionID = expectedID
	req.RoutingDomain = scopedWireDomain(domain)
	err := m.syncSessionRequestLocked(req)
	if err != nil {
		if peerDeleteRefused(err) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

// DeletePeerSyncedSessionV6 is the IPv6 analogue of DeletePeerSyncedSession (#9714).
func (m *Manager) DeletePeerSyncedSessionV6(key dataplane.SessionKeyV6, forwardOnly bool) (bool, error) {
	val, valErr := m.bpfShim.GetSessionV6(key)
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return false, errSessionHelperUnreachable
	}
	defer m.mu.Unlock()
	refused, err := m.syncDeleteV6LockedMarkedErr(key, val, valErr == nil, true, forwardOnly)
	if err != nil {
		return false, err
	}
	if refused {
		return true, nil
	}
	return false, nil
}

// DeletePeerSyncedSessionScopedV6 is the IPv6 analogue of DeletePeerSyncedSessionScoped (#10512).
func (m *Manager) DeletePeerSyncedSessionScopedV6(key dataplane.SessionKeyV6, domain uint32, expectedID uint64) (bool, error) {
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return false, errSessionHelperUnreachable
	}
	defer m.mu.Unlock()
	refused, err := m.syncDeleteScopedV6Locked(key, domain, expectedID)
	if err != nil {
		return false, err
	}
	if refused {
		return true, nil
	}
	return false, nil
}

// syncDeleteScopedV6Locked is the IPv6 analogue of syncDeleteScopedV4Locked (#10512).
func (m *Manager) syncDeleteScopedV6Locked(key dataplane.SessionKeyV6, domain uint32, expectedID uint64) (bool, error) {
	if m.proc == nil {
		return false, errSessionHelperUnreachable
	}
	req := m.buildSessionSyncScopedDeleteV6("mirror_delete_scoped", key, domain)
	req.PeerDelete = true
	req.RTFlowSessionID = expectedID
	req.RoutingDomain = scopedWireDomain(domain)
	err := m.syncSessionRequestLocked(req)
	if err != nil {
		if peerDeleteRefused(err) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

// sessionHelperDeleteChunk bounds how many per-session helper "delete" IPCs the
// batch/clear session paths transmit under a single control-socket unlock so a
// large clear stays cooperative and cannot monopolize the shared control socket
// (#5096). syncSessionRequestsLocked drops and reacquires m.mu once per chunk,
// giving a concurrent snapshot publish a window between chunks, and takes
// m.sessionMu once per REQUEST so live session installs can interleave INSIDE a
// chunk. A chunk this large deliberately stays interleavable: holding
// m.sessionMu across 256 round trips would starve live session installs for
// minutes (#5380).
const sessionHelperDeleteChunk = 256

// BatchDeleteSessions deletes a batch of IPv4 sessions from the BPF mirror AND
// issues an authoritative "delete" to the Rust helper for every key (#5096).
//
// The LegacyDataPlaneAdapter embeds the bpfShim as its dataplane.DataPlane, so
// without this method Go promotion would dispatch a batch delete to the mirror
func (m *Manager) BatchDeleteSessions(keys []dataplane.SessionKey) (int, error) {
	scoped := make([]dataplane.ScopedSessionKey, 0, len(keys))
	for _, key := range keys {
		scoped = append(scoped, dataplane.ScopedSessionKey{Key: key})
	}
	var applied []dataplane.ScopedSessionKey
	if err := m.deleteHelperSessionsScopedV4Marked(scoped, false, false, nil, &applied); err != nil {
		return len(applied), err
	}
	return len(applied), nil
}

// BatchDeleteSessionsScoped is the #9364 domain-carrying batch delete.
//
// The BPF mirror has no domain axis (#7160), so it takes the bare keys exactly as
// before; the domain matters only on the HELPER wire, where a bare 5-tuple is
// resolved by probing every routing instance and REFUSED when two tenants match
// (#8636). The domain-carrying path is used by commit-time
// policy invalidation; it now also surfaces helper failures so an authoritative
// row left behind by the BPF-first order cannot masquerade as a clean delete
// (#10513, #5578).
func (m *Manager) BatchDeleteSessionsScoped(scoped []dataplane.ScopedSessionKey) (int, error) {
	var applied []dataplane.ScopedSessionKey
	if helperErr := m.deleteHelperSessionsScopedV4Marked(scoped, false, false, nil, &applied); helperErr != nil {
		return len(applied), surfaceScopedHelperDeleteError("v4", helperErr)
	}
	return len(applied), nil
}

// BatchDeleteSessionsScopedV6 is the IPv6 analogue (#9364).
func (m *Manager) BatchDeleteSessionsScopedV6(scoped []dataplane.ScopedSessionKeyV6) (int, error) {
	var applied []dataplane.ScopedSessionKeyV6
	if helperErr := m.deleteHelperSessionsScopedV6Marked(scoped, false, false, nil, &applied); helperErr != nil {
		return len(applied), surfaceScopedHelperDeleteError("v6", helperErr)
	}
	return len(applied), nil
}

// surfaceScopedHelperDeleteError preserves the helper classification at the
// scoped batch boundary without exposing a transport cause such as unix.ENOENT
// to errors.Is. The session-store batch treats ENOENT as an ordinary mirror
// not-found and retries per key; if the helper dial's ENOENT crosses that
// boundary, the retry loop discards the helper error and reports success
// (#10513). Keep the detailed cause in the message while unwrapping only the
// stable helper-unreachable sentinel. Application-level helper refusals retain
// their original error for callers that need the response text.
func surfaceScopedHelperDeleteError(family string, err error) error {
	if errors.Is(err, errSessionHelperUnreachable) {
		return fmt.Errorf("delete %s sessions from userspace helper: %w (%v)",
			family, errSessionHelperUnreachable, err)
	}
	return fmt.Errorf("delete %s sessions from userspace helper: %w", family, err)
}

// surfaceSingularHelperDeleteError is the singular DeleteSession analogue of
// surfaceScopedHelperDeleteError. Transport failures retain the stable helper
// sentinel but do not expose a raw dial ENOENT to the session-store recovery
// classifier (#10528).
func surfaceSingularHelperDeleteError(family string, err error) error {
	if errors.Is(err, errSessionHelperUnreachable) {
		return fmt.Errorf("delete %s session from userspace helper: %w (%v)",
			family, errSessionHelperUnreachable, err)
	}
	return fmt.Errorf("delete %s session from userspace helper: %w", family, err)
}

// peerDeleteRefusedLocalOwned is the helper's in-band answer to a #9714 peer delete
// it refused: SYNCED_DELETE_REFUSED_PREFIX plus the reason
// (userspace-dp/src/server/handlers/sync_session.rs).
const peerDeleteRefusedLocalOwned = "synced-delete-refused:peer-delete-local-owned"

// peerDeleteRefused reports whether err is the helper's refusal of a peer delete.
// requestSessionSyncLocked returns an in-band answer verbatim and wraps every
// transport failure as errSessionHelperUnreachable, so a transport error never
// reads as a refusal.
func peerDeleteRefused(err error) bool {
	return err != nil && err.Error() == peerDeleteRefusedLocalOwned
}

// BatchDeletePeerSyncedSessionsScoped is BatchDeleteSessionsScoped for deletes made
// on behalf of the PEER (#9714). The helper answers FIRST: every request is marked
// PeerDelete, and a key the helper refuses (a live local session whose owner RG is
// locally active) is returned in refused and keeps its BPF mirror row. The other
// keys' mirror rows go one at a time, so a row already gone does not strand the
// rest. The peer-marked helper IPC error remains best-effort because the refused
// and applied sets explicitly protect every mirror row whose outcome is known;
// unlike the unmarked scoped batch, this path has a distinct #9714 contract.
func (m *Manager) BatchDeletePeerSyncedSessionsScoped(scoped []dataplane.ScopedSessionKey, forwardOnly bool) (int, []dataplane.ScopedSessionKey, error) {
	var refused, applied []dataplane.ScopedSessionKey
	err := m.deleteHelperSessionsScopedV4Marked(scoped, true, forwardOnly, &refused, &applied)
	if err != nil {
		return len(applied), refused, err
	}
	return len(applied), refused, nil
}

// BatchDeletePeerSyncedSessionsScopedV6 is the IPv6 analogue (#9714).
func (m *Manager) BatchDeletePeerSyncedSessionsScopedV6(scoped []dataplane.ScopedSessionKeyV6, forwardOnly bool) (int, []dataplane.ScopedSessionKeyV6, error) {
	var refused, applied []dataplane.ScopedSessionKeyV6
	err := m.deleteHelperSessionsScopedV6Marked(scoped, true, forwardOnly, &refused, &applied)
	if err != nil {
		return len(applied), refused, err
	}
	return len(applied), refused, nil
}

// BatchDeletePeerSyncedSessionsExactScoped is the exact peer-delete projection
// used by SessionStore's DeleteBatchKnownExactV4/V6 path (#10598). The helper
// owns deletion or repair of bare-key BPF mirrors, so the helper-applied keys
// are also the exact deleted set. Never delete those bare keys again in Go:
// that can erase a surviving tenant's repaired mirror (#10512).
func (m *Manager) BatchDeletePeerSyncedSessionsExactScoped(scoped []dataplane.ScopedSessionKey, forwardOnly bool) ([]dataplane.ScopedSessionKey, []dataplane.ScopedSessionKey, error) {
	var refused, applied []dataplane.ScopedSessionKey
	err := m.deleteHelperSessionsScopedV4Marked(scoped, true, forwardOnly, &refused, &applied)
	return applied, applied, err
}

// BatchDeletePeerSyncedSessionsExactScopedV6 is the IPv6 analogue.
func (m *Manager) BatchDeletePeerSyncedSessionsExactScopedV6(scoped []dataplane.ScopedSessionKeyV6, forwardOnly bool) ([]dataplane.ScopedSessionKeyV6, []dataplane.ScopedSessionKeyV6, error) {
	var refused, applied []dataplane.ScopedSessionKeyV6
	err := m.deleteHelperSessionsScopedV6Marked(scoped, true, forwardOnly, &refused, &applied)
	return applied, applied, err
}

func bareKeysV4(scoped []dataplane.ScopedSessionKey) []dataplane.SessionKey {
	keys := make([]dataplane.SessionKey, 0, len(scoped))
	for _, sk := range scoped {
		keys = append(keys, sk.Key)
	}
	return keys
}

func bareKeysV6(scoped []dataplane.ScopedSessionKeyV6) []dataplane.SessionKeyV6 {
	keys := make([]dataplane.SessionKeyV6, 0, len(scoped))
	for _, sk := range scoped {
		keys = append(keys, sk.Key)
	}
	return keys
}

// BatchDeleteSessionsV6 is the IPv6 analogue of BatchDeleteSessions (#5096).
func (m *Manager) BatchDeleteSessionsV6(keys []dataplane.SessionKeyV6) (int, error) {
	scoped := make([]dataplane.ScopedSessionKeyV6, 0, len(keys))
	for _, key := range keys {
		scoped = append(scoped, dataplane.ScopedSessionKeyV6{Key: key})
	}
	var applied []dataplane.ScopedSessionKeyV6
	if err := m.deleteHelperSessionsScopedV6Marked(scoped, false, false, nil, &applied); err != nil {
		return len(applied), err
	}
	return len(applied), nil
}

// ClearAllSessions revokes every session authoritatively via ONE helper
// round trip (single-shot mirror_clear_chunk) so an operator
// `clear security flow session all` stops forwarding under revoked
// decisions (#5096). The helper natively enumerates all routing
// domains under its clear fence, deletes helper authority + BPF rows,
// and reports deleted counts; Go holds no key snapshot at all.
//
// Bounds (#16649): the helper PAGES internally in bounded batches
// (262144 keys per round, transient Vec ≈18MB max per round even
// against a hostile table) under one clear fence, looping until the
// table is empty — there is no table-size ceiling, so clear-all
// succeeds at any admitted table size. Per-round memory stays
// bounded; the fence is held across rounds so no publish slips
// between batches. Go sends one request and retains one response
// (counts only) — no paging state, no continuation loop, no fence
// tracking. Memory: Go O(1) keys; helper O(batch) per round.
// Fail-closed atomic (P11, revises #5882): counts are
// helper-confirmed DELETED sessions — (0,0) on ANY failure,
// including pre-response transport errors. Nothing is partially
// reported as cleared: the BPF mirror is the helper's read model
// (its per-key deletes empty it on success), so Go never sweeps BPF
// here — a Go sweep would race the helper's own deletes and
// reintroduce the #5304 full-table enumeration this design deleted.
// The old #5882 "mirror cleared + partial counts alongside error"
// contract belonged to the Go-driven chunked design and does not
// apply: under single-shot there is no Go-cleared portion to report.
// The #5881 security property (helper failure surfaced, never
// reported as success) is preserved — strictly: (0,0) means no
// deletions were CONFIRMED, not that nothing changed helper-side.
// The helper may have swept BPF and deleted earlier paging rounds
// before a later round stalls (#17682 clear-no-progress): partial
// deletion already happened, remaining authority is retained, and
// the correct recovery is a fresh retry, not an assumption of an
// intact mirror.
//
// Terminal: complete-with-empty is the only success. Incomplete,
// complete-with-continuation (contradictory), or any continuation
// (Go never pages; the helper's internal paging is invisible here)
// is a contract-breach error. #5380's multi-dial fast-fail is
// structural now: one dial exists, so a hung helper costs exactly
// one round-trip deadline by construction.
func (m *Manager) ClearAllSessions() (int, int, error) {
	budget := clearAllDeadline
	deadline := time.Now().Add(budget)
	m.mu.Lock()
	if m.proc == nil || m.proc.Process == nil {
		m.mu.Unlock()
		return 0, 0, errSessionHelperUnreachable
	}
	req := SessionSyncRequest{Operation: "mirror_clear_chunk"}
	m.stampSessionMutationLocked(&req)
	sockPath := m.sessionSocketPath()
	processGen := m.haWatchdogProcessGen.Load()
	m.mu.Unlock()

	ctrlReq := ControlRequest{
		Type:           "sync_session",
		SuppressStatus: true,
		SessionSync:    &req,
	}
	// #19320: arm the session-socket round trip with the remaining
	// clearAllDeadline budget under m.clearMu (off m.mu and m.sessionMu) so
	// clears >3s succeed cleanly within 30s and never block UpdateHAWatchdog
	// lease refreshes on m.sessionMu.
	resp, err := m.requestSessionClearResponse(ctrlReq, sockPath, processGen, deadline, budget)
	if err != nil {
		slog.Debug("userspace session sync mirror failed", "operation", req.Operation, "err", err)
		return 0, 0, fmt.Errorf("clear-all: authoritative helper session revocation failed: %w", err)
	}
	// P8: re-check post-RPC before accepting terminal (a terminal
	// arriving past the deadline is still authoritative, so this is
	// latency accounting against a transport that outlived its own
	// bounds — it fails the call, never the revocation).
	if time.Now().After(deadline) {
		return 0, 0, fmt.Errorf("clear-all: response arrived after %s", budget)
	}
	// P10: single-shot never pages — any continuation is a breach,
	// as is incomplete-with-empty (stranded remainder, no way on).
	if resp.SessionMirrorContinuation != "" {
		return 0, 0, fmt.Errorf("clear-all: unexpected continuation %q (single-shot helper never pages)", resp.SessionMirrorContinuation)
	}
	if !resp.SessionMirrorComplete {
		return 0, 0, fmt.Errorf("clear-all: incomplete without continuation")
	}
	return int(resp.SessionMirrorV4Count), int(resp.SessionMirrorV6Count), nil
}

// deleteHelperSessionsV4 tells the Rust helper to delete every key so the batch
// and clear session paths converge the helper's authoritative session table
// with the BPF mirror (#5096). Requests are transmitted in bounded chunks (see
// sessionHelperDeleteChunk) so a large clear does not monopolize the shared
// control socket. A "delete" request built with a nil value carries only the
// 5-tuple, so no snapshot read happens under m.mu.
//
// It returns the FIRST helper IPC error across all chunks (nil if all
// succeeded). A missing helper is errSessionHelperUnreachable, never success.
// Bare batch callers discard the error (#5096); scoped batch callers propagate
// it (#10513); ClearAllSessions propagates it so failed authoritative
// revocation is reported rather than reported as success (#5881).
func (m *Manager) deleteHelperSessionsV4(keys []dataplane.SessionKey) error {
	// #9364: the BARE form, kept for the callers that genuinely have no value —
	// ClearAllSessions, which is exactly the caller #8636's ambiguous-delete
	// refusal was designed for. It maps onto the scoped implementation with
	// domain 0 rather than duplicating the chunking, so the #5380 fast-fail and
	// the #5448 contract cannot drift between the two forms.
	scoped := make([]dataplane.ScopedSessionKey, 0, len(keys))
	for _, k := range keys {
		scoped = append(scoped, dataplane.ScopedSessionKey{Key: k})
	}
	return m.deleteHelperSessionsScopedV4(scoped)
}

// deleteHelperSessionsScopedV4 is the #9364 domain-carrying helper delete.
func (m *Manager) deleteHelperSessionsScopedV4(keys []dataplane.ScopedSessionKey) error {
	return m.deleteHelperSessionsScopedV4Marked(keys, false, false, nil, nil)
}

// deleteHelperSessionsScopedV4Marked is deleteHelperSessionsScopedV4 with the
// #9714 peer mark set on every request it builds.
//
// refused, when non-nil, collects the keys the helper refused as peer deletes.
// applied, when non-nil, collects the keys the helper CONFIRMED it deleted.
//
// The two are not complements, and that is the whole point (#9714 review round 2,
// finding 1). A key can also be transport-failed, or never sent at all once the
// batch aborts on an unreachable helper. Only `applied` licenses the caller to
// destroy anything.
func (m *Manager) deleteHelperSessionsScopedV4Marked(keys []dataplane.ScopedSessionKey, peer, forwardOnly bool, refused, applied *[]dataplane.ScopedSessionKey) error {
	if len(keys) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return errSessionHelperUnreachable
	}
	var firstErr error
	for start := 0; start < len(keys); start += sessionHelperDeleteChunk {
		end := start + sessionHelperDeleteChunk
		if end > len(keys) {
			end = len(keys)
		}
		reqs := make([]SessionSyncRequest, 0, end-start)
		for i := start; i < end; i++ {
			// #9364: name the domain the row was installed under, so the
			// helper does not have to probe for it and cannot refuse the delete
			// as ambiguous. deleteScopeVal returns nil at domain 0, which is the
			// pre-#9364 bare request, bit-identical.
			req := m.buildSessionSyncScopedDeleteV4(
				"mirror_delete_batch", keys[i].Key, keys[i].RoutingDomain)
			req.PurgeTunnelVariants = keys[i].PurgeTunnelVariants
			req.PeerDelete = peer
			req.ForwardOnly = forwardOnly
			reqs = append(reqs, req)
		}
		// #9714: every request's outcome, not only the first error, so a key the
		// helper refused as a peer delete is known by name. A refusal answers the
		// request; it is not a failure of it.
		var err error
		for i, outcome := range m.syncSessionRequestOutcomesLocked(reqs...) {
			switch {
			case outcome == nil:
				// The helper ANSWERED and applied it. This arm used to be
				// empty, so the one fact that licenses destroying Go-side
				// state was computed and then thrown away, leaving every
				// caller to re-derive it as "not refused" — a strictly
				// larger set that also contains transport failures and
				// requests never sent at all.
				if applied != nil {
					*applied = append(*applied, keys[start+i])
				}
			case peer && refused != nil && peerDeleteRefused(outcome):
				*refused = append(*refused, keys[start+i])
			case err == nil:
				err = outcome
			}
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// Helper unreachable/hung: stop chunking. Every remaining chunk
			// would fast-fail identically, so a large clear (10M keys ≈ 40K
			// chunks) does not spend one round-trip deadline PER chunk (#5380).
			if errors.Is(err, errSessionHelperUnreachable) {
				break
			}
		}
	}
	return firstErr
}

// deleteHelperSessionsV6 is the IPv6 analogue of deleteHelperSessionsV4 (#5096).
func (m *Manager) deleteHelperSessionsV6(keys []dataplane.SessionKeyV6) error {
	// #9364: the BARE form — see deleteHelperSessionsV4.
	scoped := make([]dataplane.ScopedSessionKeyV6, 0, len(keys))
	for _, k := range keys {
		scoped = append(scoped, dataplane.ScopedSessionKeyV6{Key: k})
	}
	return m.deleteHelperSessionsScopedV6(scoped)
}

// deleteHelperSessionsScopedV6 is the IPv6 analogue of
// deleteHelperSessionsScopedV4 (#9364).
func (m *Manager) deleteHelperSessionsScopedV6(keys []dataplane.ScopedSessionKeyV6) error {
	return m.deleteHelperSessionsScopedV6Marked(keys, false, false, nil, nil)
}

// deleteHelperSessionsScopedV6Marked is the IPv6 analogue of
// deleteHelperSessionsScopedV4Marked (#9714). Same `refused` / `applied`
// contract, and the same reason it matters: the two are NOT complements, and only
// `applied` licenses the caller to destroy anything.
func (m *Manager) deleteHelperSessionsScopedV6Marked(keys []dataplane.ScopedSessionKeyV6, peer, forwardOnly bool, refused, applied *[]dataplane.ScopedSessionKeyV6) error {
	if len(keys) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return errSessionHelperUnreachable
	}
	var firstErr error
	for start := 0; start < len(keys); start += sessionHelperDeleteChunk {
		end := start + sessionHelperDeleteChunk
		if end > len(keys) {
			end = len(keys)
		}
		reqs := make([]SessionSyncRequest, 0, end-start)
		for i := start; i < end; i++ {
			// #9364: name the domain — see the V4 twin.
			req := m.buildSessionSyncScopedDeleteV6(
				"mirror_delete_batch", keys[i].Key, keys[i].RoutingDomain)
			req.PurgeTunnelVariants = keys[i].PurgeTunnelVariants
			req.PeerDelete = peer
			req.ForwardOnly = forwardOnly
			reqs = append(reqs, req)
		}
		// #9714: every request's outcome, not only the first error, so a key the
		// helper refused as a peer delete is known by name. A refusal answers the
		// request; it is not a failure of it.
		var err error
		for i, outcome := range m.syncSessionRequestOutcomesLocked(reqs...) {
			switch {
			case outcome == nil:
				// The helper ANSWERED and applied it. This arm used to be
				// empty, so the one fact that licenses destroying Go-side
				// state was computed and then thrown away, leaving every
				// caller to re-derive it as "not refused" — a strictly
				// larger set that also contains transport failures and
				// requests never sent at all.
				if applied != nil {
					*applied = append(*applied, keys[start+i])
				}
			case peer && refused != nil && peerDeleteRefused(outcome):
				*refused = append(*refused, keys[start+i])
			case err == nil:
				err = outcome
			}
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// Helper unreachable/hung: stop chunking (see deleteHelperSessionsV4).
			if errors.Is(err, errSessionHelperUnreachable) {
				break
			}
		}
	}
	return firstErr
}

// ErrSessionCountersUnsupported reports that the running helper does not
// implement the #7919 `session_counters` verb.
//
// THIS IS NOT "ZERO". An older helper answers an unknown verb with
// `unknown request type <verb>` (server/handlers/mod.rs), and a caller that
// treated that as an empty result would record "no worker holds this session"
// — which is one of the two states the query exists to distinguish, and would
// manufacture exactly the evidence it is meant to gather. In a rolling upgrade
// the two nodes run different binaries, so this path is reachable in normal
// operation, not just in test.
var ErrSessionCountersUnsupported = errors.New("helper does not support the session_counters verb")

// unknownVerbPrefix is the helper's wording for an unimplemented verb. Matching
// on text is unpleasant and it is the ONLY signal an already-released helper
// gives — that binary cannot be changed retroactively. The current helper's
// exact wording is pinned by a test on the Rust side so a reword breaks the
// build rather than silently turning "unsupported" into a generic error.
const unknownVerbPrefix = "unknown request type"

// QuerySessionCounters asks the helper what EACH worker's own session table
// holds for one 5-tuple (#7919).
//
// READ-ONLY and DIAGNOSTIC-ONLY. It broadcasts a command to every worker and
// waits (bounded, helper-side) for their replies, so it must never be issued on
// a poll: the control socket is shared with the status poll, HA sync, session
// installs and snapshot sync, and a caller above ~1 Hz starves session installs
// during bulk sync.
func (m *Manager) QuerySessionCounters(q SessionCounterQuery) ([]SessionCounterRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:                "session_counters",
		SuppressStatus:      true,
		SessionCounterQuery: &q,
	})
	return sessionCountersFromResponse(resp, err)
}

// sessionCountersFromResponse turns one control exchange into the caller's
// answer. EXTRACTED from QuerySessionCounters rather than left inline because
// the request path has no test seam, and an inline choice cannot be bound by a
// test — the classification below is the whole contract of this verb on the Go
// side, and it must be exercisable without a live helper.
//
// The distinction it enforces: an UNSUPPORTED verb is an error, never an empty
// result. Returning `nil, nil` for an old helper would tell the caller that no
// worker holds the session, which is one of the two states the query exists to
// separate — the failure would look exactly like a finding.
func sessionCountersFromResponse(resp ControlResponse, err error) ([]SessionCounterRow, error) {
	if err != nil {
		if isUnknownVerbError(err) {
			return nil, ErrSessionCountersUnsupported
		}
		return nil, err
	}
	return resp.SessionCounters, nil
}

// isUnknownVerbError reports whether the helper refused the verb because it does
// not implement it, as opposed to failing while executing it. The two must not
// be conflated: the first means "ask a newer helper", the second means the
// answer is genuinely unavailable and retrying will not help.
func isUnknownVerbError(err error) bool {
	return err != nil && strings.Contains(err.Error(), unknownVerbPrefix)
}
