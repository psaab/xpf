package cluster

// Session-sync stream authentication (#4107 F23).
//
// The cross-chassis session-sync stream (sync.go / sync_conn.go /
// sync_protocol.go) is length-framed: every message is a `syncHeader`
// (magic + type + length) followed by `length` payload bytes. Before this
// change the stream carried session state, config, and election/failover
// control messages in cleartext with no authentication — any host that could
// reach the fabric/control-link IP could open the listener, dump session
// tuples, or drive a failover.
//
// The heartbeat's trailing-HMAC approach (heartbeat.go, #4357/PR-A) does NOT
// work on a length-framed stream: a legacy reader would mis-frame an appended
// HMAC as the next message header. So F23 uses an auth-capability HANDSHAKE at
// connection setup that negotiates — BEFORE any session frame flows — whether
// the connection is authenticated, and, once authenticated, seals every
// subsequent frame with a per-connection monotonic sequence + HMAC so an
// on-path attacker can neither forge nor replay a frame.
//
// Design summary:
//   - Handshake (`performSyncHandshake`): only a node with a local control-link
//     PSK enters Noise_NNpsk0. The dialer writes msg1 in `syncMsgAuthHello`;
//     the accepter reads it and writes msg2 in `syncMsgAuthProof`. Noise binds
//     the transcript to the PSK, and a peer that cannot complete the exchange
//     is rejected before any session frame flows. A successful split supplies
//     independent directional frame keys.
//   - Dual-accept, UNKEYED SIDE ONLY: a node with no key never handshakes and
//     is byte-for-byte a legacy peer, so an unkeyed node still accepts anything.
//     A KEYED node does NOT dual-accept — #5078 removed that. It requires a
//     peer that completes the Noise exchange and rejects one that cannot, with
//     no first-contact grace and no migration window; see performSyncHandshake.
//   - No sync-side downgrade-guard: there is nothing left for one to protect.
//     A guard of that shape only matters where an unkeyed peer would otherwise
//     be admitted, and on a keyed node none ever is. The former
//     syncPeerAuthSeen / syncAuthedEver pair was removed once #5078 made the
//     rejection unconditional — it had become unreachable, and a dead guard
//     whose doc still asserts a live property is exactly the hazard #5078
//     removed the pre-admission frame path for. The #4107 HEARTBEAT downgrade
//     guard is SEPARATE state (heartbeatAuthState.peerAuthenticated, reached
//     via Manager.HeartbeatPeerAuthSeen) and is unaffected, as is the #4357
//     fabric guard that consumes it.
//   - Per-frame seal (authConn.sealFrame / verifyFrame): on an authenticated
//     connection every frame gets an 8-byte per-connection sequence + a
//     32-byte HMAC keyed by the directional frame key from Noise Split(). The
//     receiver rejects a bad HMAC (forgery / tamper), a non-increasing
//     sequence (replay), or a sequence gap (frame suppression, #19450). Frames
//     on an unauthenticated connection are
//     pass-through — identical to the legacy wire, so dual-accept never
//     changes the bytes.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"time"
)

const (
	// syncMsgAuthHello and syncMsgAuthProof are the two PRE-INSTALL handshake
	// message types, read by readSyncFrameRaw before the connection is wired
	// up. They sit above the pre-F23 message set (which ran to 26 when F23
	// landed) so a peer that predates F23 hits the (implicit) default receive
	// case and ignores them — the same additive-type discipline as the #2239
	// DHCP-lease messages. Post-install, 27 is REUSED as syncMsgConfigApplyNack
	// (phase-separated, not a live collision — see the NOTE in sync.go); the
	// post-install set runs to 39 (the scoped #10018 persistent-NAT lease
	// message); 38 is retained as the retired unscoped lease message, 28 has
	// no post-install receive arm, and 34 is reserved-unused. See
	// liveSyncMessageTypesExcept and TestLiveSyncMessageCensusIsComplete7163
	// for the current census.
	syncMsgAuthHello = 27 // Noise_NNpsk0 handshake msg1 (raw; see performNoiseHandshake)
	syncMsgAuthProof = 28 // Noise_NNpsk0 handshake msg2 (raw; see performNoiseHandshake)
	// syncMsgAuthConfirm is the #15140 initiator key-confirmation: the
	// third PRE-INSTALL handshake frame. Payload is HMAC-SHA256 under the
	// initiator->responder frame key over syncAuthConfirmTag || channel
	// binding. Value 44 is the first unused number above the post-install
	// census (43); it is phase-separated like 27/28 and has no
	// post-install receive arm.
	syncMsgAuthConfirm = 44
)

const (
	syncAuthMACSize = sha256.Size // 32
	// syncAuthFrameTrailerSize is appended to each frame on an authenticated
	// connection: seq(8) + HMAC-SHA256(32).
	syncAuthFrameTrailerSize = 8 + syncAuthMACSize
	// syncHandshakeTimeout bounds the whole setup handshake. A hung/absent
	// peer drops the connection; fabricConnectLoop retries after ~1s, so a
	// transient handshake failure only delays reconnect — it never bricks
	// (dual-accept keeps a rolling upgrade alive without the handshake).
	//
	// The keyed↔keyed Noise exchange completes in milliseconds when both
	// nodes are up; this bound only covers a hung or absent peer. It is kept
	// short (#4370) because the accepting node runs the handshake per inbound
	// connection — a longer bound lets a stalled connection tie up a handshake
	// goroutine (and, on Stop, keep it inside the 5s shutdown budget). 3s is
	// ample headroom over the sub-millisecond keyed path.
	syncHandshakeTimeout = 3 * time.Second
)

// Domain-separation tags — bound into every HMAC so a value produced for one
// purpose can never be reused as another.
//
// #7163 removed two of them with the constructions they belonged to:
// syncAuthProofTag (the challenge-response proof) and syncAuthFrameKeyTag (the
// canonically-sorted, and therefore undirected, frame-key derivation). Both
// are now supplied by the Noise pattern — see sync_auth_noise_7163.go — and
// leaving the primitives behind would leave a second way to derive an
// unbound key sitting in the tree for the next author to reach for.
var (
	syncAuthFrameMACTag = []byte("xpf-cluster-sync-frame-mac-v1\x00")

	// syncAuthUpgradeConfirmTag separates the #6628 upgrade confirmation MAC
	// from the per-frame seal, which is keyed by the SAME directional key.
	// Without the tag a confirmation and a frame seal would be two HMACs under
	// one key over attacker-influenced input.
	syncAuthUpgradeConfirmTag = []byte("xpf-cluster-sync-upgrade-confirm-v1\x00")

	// syncAuthConfirmTag separates the #15140 connect key-confirmation MAC
	// from the frame seal and the #6628 upgrade confirm, which are keyed
	// by the same directional key.
	syncAuthConfirmTag = []byte("xpf-cluster-sync-connect-confirm-v1\x00")
)

var (
	errSyncFrameAuth              = errors.New("cluster sync: frame HMAC verification failed")
	errSyncFrameReplay            = errors.New("cluster sync: frame sequence replay/regression")
	errSyncFrameSeqGap            = errors.New("cluster sync: frame sequence gap")
	errSyncFrameSeqExhausted      = errors.New("cluster sync: frame sequence space exhausted")
	errUnkeyedAuthorityGraceEnded = errors.New(unkeyedAuthorityExpiredReason)
)

// syncAuthMode is the negotiated auth posture for one sync connection.
type syncAuthMode int

const (
	syncAuthUnauthenticated syncAuthMode = iota // dual-accept: frames are pass-through
	syncAuthAuthenticated                       // PSK handshake succeeded; frames sealed
)

// SyncAuthProvider supplies the shared control-link PSK to the session-sync
// stream authenticator (#4107 F23). *Manager satisfies it. It is OPTIONAL:
// when no provider is wired, or the key is empty, the sync stream runs in
// legacy unauthenticated mode, byte-identical to before.
//
// #5078: this used to also require HeartbeatPeerAuthSeen(), the cross-channel
// downgrade-guard signal. Its only consumer was syncPeerAuthSeen, which the
// unconditional keyed-node rejection made unreachable, so the requirement went
// with it. Manager still EXPORTS HeartbeatPeerAuthSeen — the gRPC fabric
// listener consumes it — it is simply no longer part of this interface's
// contract, and the control-link auth status string renders from local key
// state instead (#10315).
type SyncAuthProvider interface {
	ControlLinkAuthKey() []byte
}

// syncUnkeyedAuthorityProvider optionally exposes the manager's expired
// unkeyed-authority posture. Other SyncAuthProvider implementations retain
// the legacy behaviour unless they explicitly provide the guard.
type syncUnkeyedAuthorityProvider interface {
	UnkeyedAuthorityExpired() bool
}

func (s *SessionSync) unkeyedAuthorityExpired() bool {
	if box := s.authProvider.Load(); box != nil && box.p != nil {
		if p, ok := box.p.(syncUnkeyedAuthorityProvider); ok {
			return p.UnkeyedAuthorityExpired()
		}
	}
	return false
}

func (s *SessionSync) noteUnkeyedAuthorityRefusal(conn net.Conn, stage string) {
	now := MonotonicNanos()
	last := s.unkeyedAuthorityRejectLogMono.Load()
	if last != 0 && now-last < int64(time.Second) {
		return
	}
	if !s.unkeyedAuthorityRejectLogMono.CompareAndSwap(last, now) {
		return
	}
	slog.Warn("cluster sync: refusing unauthenticated control authority after grace expiry (#16016)",
		"stage", stage, "local", connLocalAddrString(conn), "remote", connRemoteAddrString(conn))
}

func (s *SessionSync) checkUnkeyedGraceNotices() {
	if box := s.authProvider.Load(); box != nil && box.p != nil {
		if p, ok := box.p.(interface{ checkUnkeyedGraceNotices() }); ok {
			p.checkUnkeyedGraceNotices()
		}
	}
}

// syncPeerAuthRecorder is an optional capability for auth providers that retain
// the process-lifetime proof that the peer holds the shared key. The Manager
// uses the same sticky signal for the fabric gRPC downgrade guard when a keyed
// fabric-transport cluster has no heartbeat. matchedPSK is the raw PSK under
// which the peer proved its signing choice (#16859); the Manager derives the
// rotation key ID from it and never stores or logs the key itself. Initiators
// pass no key: a completed initiator handshake proves only that the peer
// accepts (possesses) the initiator's signing key, not that the peer signs
// with it (#17891).
type syncPeerAuthRecorder interface {
	noteSyncPeerAuthenticated(matchedPSK ...[]byte)
}

// syncPeerDisconnectRecorder is an optional capability for auth providers that
// track connection-scoped peer signing key observations in fabric-transport
// mode (#19348). Called when all session-sync fabrics disconnect so a prior
// connection's responder-observed key ID cannot survive across reconnect.
type syncPeerDisconnectRecorder interface {
	noteSyncPeerDisconnected()
}

// recordAuthenticatedPeer records a completed authenticated handshake.
// matchedPSK, when present, must be a key the peer proved it SIGNS with: on
// the connect responder the ring key msg1 verified under, and on the #6628
// upgrade responder the ring candidate msg1 verified under. Callers on the
// initiator side pass NO key — their local signing key is merely a key the
// peer proved it ACCEPTS; accepting a PSK does not establish the peer's
// signing choice, because the responder never signs in Noise_NNpsk0 (#17891).
func (s *SessionSync) recordAuthenticatedPeer(matchedPSK ...[]byte) {
	if box := s.authProvider.Load(); box != nil && box.p != nil {
		if recorder, ok := box.p.(syncPeerAuthRecorder); ok {
			recorder.noteSyncPeerAuthenticated(matchedPSK...)
		}
	}
}

// recordDisconnectedPeer notifies the auth provider that all session-sync
// connections are down so connection-scoped fabric key observations retire
// with the disconnected peer incarnation (#19348).
func (s *SessionSync) recordDisconnectedPeer() {
	if box := s.authProvider.Load(); box != nil && box.p != nil {
		if recorder, ok := box.p.(syncPeerDisconnectRecorder); ok {
			recorder.noteSyncPeerDisconnected()
		}
	}
}

type syncAuthProviderBox struct{ p SyncAuthProvider }

// SetAuthProvider wires the shared-PSK source used to authenticate the
// session-sync stream. Call once before Start.
func (s *SessionSync) SetAuthProvider(p SyncAuthProvider) {
	s.authProvider.Store(&syncAuthProviderBox{p: p})
}

// authKey returns the current control-link PSK, or nil when no provider is
// wired / no key is configured. Read live so a key added/changed at commit is
// picked up on the next handshake.
func (s *SessionSync) authKey() []byte {
	if box := s.authProvider.Load(); box != nil && box.p != nil {
		return box.p.ControlLinkAuthKey()
	}
	return nil
}

// syncAcceptedKeysProvider is the optional ring capability. It mirrors the
// syncPeerAuthRecorder probe pattern: a provider that can enumerate the
// accepted set (the Manager) widens verification; a provider that cannot
// (legacy test fakes from before #14703) keeps single-key behaviour.
type syncAcceptedKeysProvider interface {
	ControlLinkAcceptedKeys() [][]byte
}

// syncAuthConfiguredProvider avoids materializing accepted-key slices on the
// per-frame authority gate. Providers without this optional method retain the
// generic accepted-key check.
type syncAuthConfiguredProvider interface {
	ControlLinkAuthConfigured() bool
}

// authAcceptedKeys returns every PSK this node VERIFIES a session-sync peer
// against (#14703): the signing key first, then the additional rotation key
// while a #6630 window is open. Empty when unkeyed. Nothing is ever SIGNED
// with the additional key — the initiator always seals under authKey()
// (its current signing key); only responders / upgrade responders widen.
// Read live so a rotation commit takes effect on the next handshake or
// upgrade Hello without a restart.
func (s *SessionSync) authAcceptedKeys() [][]byte {
	box := s.authProvider.Load()
	if box == nil || box.p == nil {
		return nil
	}
	if ring, ok := box.p.(syncAcceptedKeysProvider); ok {
		if keys := ring.ControlLinkAcceptedKeys(); len(keys) > 0 {
			return keys
		}
		return nil
	}
	if k := box.p.ControlLinkAuthKey(); len(k) > 0 {
		return [][]byte{k}
	}
	return nil
}

func (s *SessionSync) authConfigured() bool {
	box := s.authProvider.Load()
	if box == nil || box.p == nil {
		return false
	}
	if configured, ok := box.p.(syncAuthConfiguredProvider); ok {
		return configured.ControlLinkAuthConfigured()
	}
	if ring, ok := box.p.(syncAcceptedKeysProvider); ok {
		return len(ring.ControlLinkAcceptedKeys()) > 0
	}
	return len(box.p.ControlLinkAuthKey()) > 0
}

// syncNoiseKeysWithPSK pairs the directional keys a completed Noise
// handshake derived with the raw control-link PSK that handshake actually
// authenticated under. wrapSyncConn stamps the latter as authPSK; without
// it a responder that matched the peer under its additional key would
// stamp its own signing key, and the reconciler would re-drive a rotation
// the connection does not owe (or, worse, consider it current).
type syncNoiseKeysWithPSK struct {
	syncNoiseKeys
	matchedPSK []byte
}

// peerProcessIdentity is the sender identity advertised on a capabilities
// frame (#9818). The boot id distinguishes OS boots; the ordered boot epoch
// distinguishes daemon processes that restart without an OS reboot; and the
// Manager-scoped token remains unique when persistence cannot advance the
// epoch. Either field may be absent while a peer is rolling back or cannot
// read its local identity, so the zero value means "unattributed".
type peerProcessIdentity struct {
	boot  bootIncarnation
	epoch uint64
	token uint64
}

func (id peerProcessIdentity) known() bool {
	return id.boot.known() || id.epoch != 0 || id.token != 0
}

func (id peerProcessIdentity) sameProcess(other peerProcessIdentity) bool {
	if id.token != 0 && other.token != 0 {
		return id.token == other.token
	}
	return id.boot == other.boot && id.epoch == other.epoch
}

// authConn wraps a session-sync connection after the setup handshake. When
// readKey/writeKey != nil the connection is AUTHENTICATED in that direction:
// every frame written through writeFull gets a per-connection sequence + HMAC
// trailer (sealFrame/sealFrameWithSeq) and receiveLoop verifies the HMAC,
// replay-checks it, and enforces contiguous sequence integrity (verifyFrame,
// #19450). Nil keys are an UNAUTHENTICATED (dual-accept) pass-through —
// byte-identical to the legacy path — so the same wrapper type covers both
// negotiated postures.
type authConn struct {
	net.Conn
	// readKey and writeKey are the per-connection frame-MAC key, held
	// SEPARATELY per direction (#6628). Nil ⇒ pass-through in that direction.
	//
	// One field for both directions was correct while authentication could
	// only be decided at connection setup: the handshake set it before any
	// frame flowed, so read and write were always in the same state. The
	// in-place upgrade switches a LIVE stream, and a single field flips both
	// directions at the same instant on ONE end — the moment X starts
	// requiring a trailer, Y is still sending unsealed frames, so X consumes
	// syncAuthFrameTrailerSize bytes of the NEXT frame as a "trailer", fails
	// the MAC, and drops the connection. Splitting them lets each direction
	// switch at the frame boundary the peer actually switched at, which TCP's
	// per-direction ordering makes unambiguous. See upgradeAuthInPlace.
	//
	// writeKey is published under SessionSync.writeMu — already the invariant
	// that serialises every write to a connection — so the receive-loop
	// goroutine that installs it cannot race a concurrent seal. readKey is
	// touched only by the single receiveLoop goroutine that owns this
	// connection, like recvSeq/recvSeen below.
	readKey  []byte
	writeKey []byte
	// clockOffset is the peer clock offset the ClockSync on THIS connection
	// established, and clockSynced says one was accepted (#9653). Sessions the
	// connection carries rebase with it (clockOffsetFor), so a ClockSync on one
	// connection cannot rebase the sessions another connection carries.
	clockOffset atomic.Int64
	clockSynced atomic.Bool

	// bootIncarnation is the peer boot id the BulkStart on THIS connection
	// primed under (#5084). Zero until an incarnated prime arrives, and zero
	// forever against a peer that predates the field. Per connection rather
	// than per slot because a config payload must be stamped with the
	// incarnation of the stream that carried it, not with whatever the other
	// fabric last saw.
	//
	// peerIdentity is the process identity the peer advertised on this
	// connection's capabilities frame (#9818). It is deliberately per
	// connection: a new peer process can install one fabric before any reboot
	// classifier has evidence, while the other fabric still carries the
	// retired process. A zero value means the peer announced nothing, so
	// retirement falls back to the pre-#9818 stamp rule.
	peerIdentity peerProcessIdentity
	// peerSnapshotVersion, peerCapabilityFlags and peerSessionSyncWire are
	// the capability set advertised on this connection (#6650/#7147/#7990).
	// Guarded by SessionSync.mu; retained so a boot-id switch on this same
	// priming stream can restore its already-proven capability set — and
	// ONLY its set, never the retired incarnation's global observation.
	peerSnapshotVersion  uint16
	peerCapabilityFlags  uint8
	peerSessionSyncWire  uint16
	peerCapabilityFlags2 uint8
	peerCapabilityFlags3 uint8
	// lastSentConfigGen is the newest config generation written on THIS
	// connection (#18636), raised as a max at each config write. A boot-id
	// switch on this priming stream seeds the fresh incarnation's sent mark
	// from it: the authority's peer-connect push is written to a rebooted
	// peer's new connection BEFORE that connection's BulkStart reports the
	// new boot id (the #18521 ordering), and the new boot did receive it.
	lastSentConfigGen atomic.Uint64
	// peerCapabilitiesSeen records that this connection delivered the
	// capabilities frame, including a legacy/short frame. Retirement defers
	// eviction while this is false because the other fabric's frame may arrive
	// first; the two receive loops have no cross-connection ordering.
	peerCapabilitiesSeen bool
	// peerCapabilitiesExpected marks a production connection after wrapping
	// and before its local capabilities advertisement is sent. Test fixtures
	// that install sockets directly leave it false, retaining legacy behavior.
	peerCapabilitiesExpected bool
	// pendingRetirement marks a stale-stamped connection preserved until its
	// in-flight capabilities frame identifies it as the retired process or a
	// replacement. Guarded by SessionSync.mu.
	pendingRetirement      bool
	pendingRetirementGen   uint64
	retiredIdentity        peerProcessIdentity
	pendingRetirementTimer *time.Timer
	//
	// unincarnatedWarned makes the fail-open notice ONE line per connection
	// instead of one per prime.
	bootIncarnation    bootIncarnation
	unincarnatedWarned bool

	// authPSK is the control-link PSK this connection's authentication was
	// established under — the staleness test the #6628 reconciler uses. Nil on
	// an unauthenticated connection. It is what lets ReconcileConnectionAuth
	// be called on EVERY commit and cost nothing: an unrelated config change
	// finds authPSK equal to the live key and does nothing.
	authPSK []byte

	// upgrade is the #6628 in-place upgrade exchange state, nil until an
	// exchange starts on this connection. Defined and driven entirely by
	// sync_auth_upgrade.go; read and written under SessionSync.writeMu, which
	// the exchange already holds so each key install sits in the same critical
	// section as the frame that is the peer's read boundary.
	upgrade *authUpgradeState

	// strictGraceStart anchors the #10717 default eviction grace: the
	// MONOTONIC instant of the first reconcile at which this node was keyed
	// and this connection was not authenticated (for the pre-key population),
	// or at which its authPSK first left the accepted set (#16857, for the
	// retired-key population). Zero until then, which is why an unkeyed node
	// evicts nothing.
	//
	// Reconciles cannot move the anchor, so later commits cannot extend an
	// unanswered connection's lifetime. A round already in flight when its
	// key leaves the accepted set may complete under that now-retired key;
	// that authenticated completion starts a fresh grace for the follow-up
	// current-key rekey. Failed/incomplete rounds do not move the deadline.
	// Cleared when the connection (re)authenticates under an accepted key, so
	// a later retirement anchors a fresh grace. Monotonic time prevents
	// wall-clock steps from extending the grace.
	//
	// Written and read under SessionSync.writeMu, like authPSK above.
	strictGraceStart int64

	// strictGraceRetired distinguishes a grace for a connection authenticated
	// under a retired key (#16857) from one for a never-authenticated
	// connection (#10717). It selects the eviction log arm; both kinds clear
	// when the connection authenticates under an accepted key. Written and
	// read under SessionSync.writeMu.
	strictGraceRetired bool

	sendSeq atomic.Uint64 // monotonic per-connection send counter (1, 2, 3, ...)
	// writeDesynced latches true once a partial write or sequence exhaustion
	// leaves the outbound framing unusable (#19450). Checked at the top of
	// writeFull so no subsequent writer can emit bytes onto a half-written
	// frame or past an exhausted sequence space — even while the read half is
	// draining under #18521 peerClosed or flushing under #18525 stopFlush.
	writeDesynced atomic.Bool
	// recvSeq/recvSeen track the contiguous receive watermark (first frame
	// must be seq 1, each subsequent frame recvSeq+1), touched only by the
	// single receiveLoop goroutine that owns this connection — no lock needed.
	recvSeq  uint64
	recvSeen bool

	// diag is the #18521 teardown diagnostics: install time, receive-loop
	// counters, the in-flight handler the watchdog reports, and the first
	// teardown reason. See sync_conn_teardown_18521.go.
	diag syncConnDiag
}

// readAuthed reports whether inbound frames on this connection carry a trailer
// that must be verified.
func (a *authConn) readAuthed() bool { return a != nil && len(a.readKey) > 0 }

// writeAuthed reports whether outbound frames on this connection must be
// sealed.
func (a *authConn) writeAuthed() bool { return a != nil && len(a.writeKey) > 0 }

// authed reports whether this connection is authenticated in BOTH directions.
// It is the operator-facing / status sense of the word; the two directional
// predicates above are what the frame paths gate on, because during an
// in-place upgrade (#6628) the two are briefly, legitimately, different.
func (a *authConn) authed() bool { return a.readAuthed() && a.writeAuthed() }

// sealFrame appends the per-connection auth trailer to a fully-encoded frame
// (header||payload). Callers hold s.writeMu — the invariant that serializes
// every write to a connection — so the assigned sequence order equals the
// on-wire order.
func (a *authConn) sealFrame(frame []byte) []byte {
	return a.sealFrameWithSeq(frame, a.sendSeq.Add(1))
}

// sealFrameWithSeq seals frame using an explicit sequence number without
// mutating a.sendSeq. writeFull uses this so a zero-byte write error never
// advances sendSeq on a connection that a caller leaves open (#19450).
func (a *authConn) sealFrameWithSeq(frame []byte, seq uint64) []byte {
	out := make([]byte, len(frame)+syncAuthFrameTrailerSize)
	n := copy(out, frame)
	binary.LittleEndian.PutUint64(out[n:n+8], seq)
	mac := hmac.New(sha256.New, a.writeKey)
	mac.Write(syncAuthFrameMACTag)
	mac.Write(out[:n+8]) // frame || seq
	copy(out[n+8:], mac.Sum(nil))
	return out
}

// verifyFrame authenticates the trailer that follows a frame on an
// authenticated connection and enforces strict contiguous per-connection
// sequence integrity: the first verified frame must carry seq == 1, and every
// subsequent frame must carry recvSeq + 1 (#19450). header+payload are the
// frame as read by receiveLoop; trailer is the syncAuthFrameTrailerSize bytes
// read immediately after. On success it advances the watermark; any error
// leaves the watermark unchanged and causes receiveLoop to drop the connection.
func (a *authConn) verifyFrame(header, payload, trailer []byte) error {
	if len(trailer) != syncAuthFrameTrailerSize {
		return errSyncFrameAuth
	}
	seq := binary.LittleEndian.Uint64(trailer[:8])
	mac := hmac.New(sha256.New, a.readKey)
	mac.Write(syncAuthFrameMACTag)
	mac.Write(header)
	mac.Write(payload)
	mac.Write(trailer[:8])
	if !hmac.Equal(trailer[8:], mac.Sum(nil)) {
		return errSyncFrameAuth
	}
	if !a.recvSeen {
		if seq != 1 {
			return errSyncFrameSeqGap
		}
	} else {
		if seq <= a.recvSeq {
			return errSyncFrameReplay
		}
		if seq-a.recvSeq != 1 {
			return errSyncFrameSeqGap
		}
	}
	a.recvSeq = seq
	a.recvSeen = true
	return nil
}

// #7163 removed syncAuthProof, syncCheckPeerNonce and syncDeriveFrameKey from
// this file. They were the vector-B defect itself, not merely its carriers:
//
//   - syncAuthProof was HMAC(key, tag ‖ challenge) — no role, no node identity,
//     no transcript — so a proof computed on one connection verified on any
//     other, which is the two-connection oracle.
//   - syncDeriveFrameKey sorted its two nonces canonically, so both directions
//     of a connection derived ONE key and a node's own frame verified when
//     echoed back at it.
//   - syncCheckPeerNonce was the #5078 vector-A patch on top of syncAuthProof.
//     With no nonces left to reflect it guards nothing.
//
// They are DELETED rather than left unreferenced. Both admission paths — the
// connect handshake and the #6628 in-place upgrade — now run Noise_NNpsk0, and
// an unused HMAC-over-a-nonce helper sitting in this file is what the next
// author reaches for when they add a third one.

// Session-sync admission is enforced by performSyncHandshake. The connection
// setup runs Noise_NNpsk0, so a keyed node accepts only a peer that proves
// possession of the control-link PSK; there is no separate policy helper whose
// result can drift from the live handshake.
// Keying at provisioning, before either node seats as secondary, avoids the
// question entirely.

// readSyncFrameRaw reads one length-framed sync frame (header+payload) directly
// from a connection during the handshake, before any per-frame sealing is in
// effect. It does not strip an auth trailer.
func readSyncFrameRaw(conn net.Conn) (typ uint8, payload []byte, err error) {
	hdr := make([]byte, syncHeaderSize)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return 0, nil, err
	}
	if [4]byte{hdr[0], hdr[1], hdr[2], hdr[3]} != syncMagic {
		return 0, nil, errors.New("cluster sync: bad magic during handshake")
	}
	typ = hdr[4]
	length := binary.LittleEndian.Uint32(hdr[8:12])
	if length > maxSyncPayload {
		return 0, nil, fmt.Errorf("cluster sync: handshake frame too large: %d", length)
	}
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return 0, nil, err
		}
	}
	return typ, payload, nil
}

// performSyncHandshake runs the connection-setup Noise_NNpsk0 handshake on a
// freshly connected sync connection and returns the negotiated mode, directional
// frame keys (non-nil only when authenticated), and an error when the connection
// must be dropped (a peer that cannot complete the PSK handshake or an I/O
// failure).
// The handshake runs ONLY when a local key is configured. An unkeyed node
// (legacy build, or a new build with no key yet) sends nothing special and is
// indistinguishable from — and fully compatible with — a legacy peer, so
// existing no-key deployments and tests are unaffected (dual-accept).
// The initiator writes its Noise msg1 before reading the responder's msg2; the
// responder reads msg1 before writing msg2. This role order avoids deadlock on
// a fully-synchronous transport (net.Pipe in tests).
//
// #15140: after msg2 the initiator sends a mandatory key confirmation
// (syncMsgAuthConfirm, HMAC under the i2r key over the channel binding)
// and the responder remains PENDING until it verifies. A byte-identical
// replay of a captured msg1 therefore never reaches installConn, never
// records an authenticated peer, and reads nothing beyond msg2. This is
// a flag-day wire change: SessionSyncWireVersion is bumped 2 -> 3 so a
// mixed pair is refused up front rather than failing every handshake.
func (s *SessionSync) performSyncHandshake(conn net.Conn, initiator bool, fabricIdx int) (syncAuthMode, syncNoiseKeysWithPSK, error) {
	accepted := s.authAcceptedKeys()
	if len(accepted) == 0 {
		// No local key => no handshake; legacy behavior (dual-accept).
		return syncAuthUnauthenticated, syncNoiseKeysWithPSK{}, nil
	}

	if err := conn.SetDeadline(time.Now().Add(syncHandshakeTimeout)); err != nil {
		return syncAuthUnauthenticated, syncNoiseKeysWithPSK{}, err
	}
	defer conn.SetDeadline(time.Time{})

	// #7163: the whole custom challenge-response is replaced by Noise_NNpsk0.
	// What used to live here — a nonce exchange, syncAuthProof over the peer's
	// nonce, syncCheckPeerNonce, and syncDeriveFrameKey's canonical sort — is
	// gone rather than reordered, because every one of those pieces existed to
	// approximate a property the pattern now supplies by construction. See
	// sync_auth_noise_7163.go for which binding comes from where.
	//
	// The legacy arms are gone with it, and that is a DELIBERATE
	// INCOMPATIBILITY, not an oversight: this is a flag day. A pre-#7163 peer
	// sends the old HELLO, which is not a valid Noise msg1, so the handshake
	// fails and the connection drops. SessionSyncWireVersion is bumped so
	// the mixed-base gate (GateProtocolCompat, via _gate_mixed_base) refuses the mixed-base swap up front rather than
	// letting an operator discover it as a fabric that will not come up.
	//
	// #14703: the initiator seals under its SIGNING key (authKey) alone —
	// nothing is ever signed with the additional key. The responder tries
	// every key in its accepted ring, in ring order, so a peer that has
	// already rotated to B authenticates at a node still signing A but
	// accepting [A,B] (and vice versa) — the #6630 step-3 asymmetric state.
	// A no-PSK peer still fails under every ring member.
	var result syncNoiseKeysWithPSK
	var err error
	if initiator {
		signing := s.authKey()
		if len(signing) == 0 {
			// Alt-only provider: this node verifies but never signs, so it
			// cannot initiate an authenticated handshake. Fail closed
			// rather than sealing under a key the peer only accepts.
			return syncAuthUnauthenticated, syncNoiseKeysWithPSK{},
				fmt.Errorf("cluster sync: no signing control-link key to initiate the handshake")
		}
		result, err = s.performNoiseHandshake(conn, signing, true, fabricIdx)
	} else {
		// #15140: the responder is PENDING after msg2. A replayed msg1
		// verifies under the ring and elicits msg2 with no PSK, so msg2
		// alone must never record or install. Only a valid initiator
		// key confirmation (which needs the msg1 ephemeral private key)
		// promotes the connection to authenticated.
		var pending syncNoisePending
		pending, err = s.performNoiseResponderHandshake(conn, accepted, fabricIdx)
		if err == nil {
			result, err = s.awaitInitiatorConfirm(conn, pending)
		}
	}
	if err != nil {
		return syncAuthUnauthenticated, syncNoiseKeysWithPSK{}, err
	}
	// The completed handshake — including, on the responder, the #15140
	// key confirmation — proves the peer holds a control-link PSK in
	// the accepted ring and (responder side) actually holds the msg1
	// ephemeral. This also arms the fabric gRPC downgrade guard when
	// the selected transport is fabric and no control-link heartbeat
	// is running.
	// #16859/#17891: feed the matched key so the rotation line can answer
	// in fabric-transport mode (no heartbeat), but only when the handshake
	// identified the PEER's signing key. On the responder,
	// result.matchedPSK is the ring key msg1 verified under — the peer's
	// signing key, because the initiator seals msg1 under its signing key
	// alone (#14703). On the initiator it is this node's OWN signing key,
	// which the responder proved only that it accepts (possesses); the
	// responder never signs in Noise_NNpsk0, so it says nothing about which
	// key the peer signs with. Recording it would invent safe-to-finalize
	// guidance: a peer still signing the retired key can accept under this
	// node's signing key, and retiring the additional key on that basis
	// would reject the peer's subsequent old-key-signed traffic.
	if initiator {
		s.recordAuthenticatedPeer()
	} else {
		s.recordAuthenticatedPeer(result.matchedPSK)
	}
	return syncAuthAuthenticated, result, nil
}

// wrapSyncConn applies the negotiated handshake result to a connection: it
// wraps conn in an authConn, installing directional frame keys when the
// connection authenticated and leaving an unauthenticated connection as a
// pass-through. Admission has already succeeded in performSyncHandshake.
// There is no pending frame to process before installation. A peer frame is
// handled only after the handshake has completed and the connection is wrapped.
func (s *SessionSync) wrapSyncConn(fabricIdx int, conn net.Conn, mode syncAuthMode, keys syncNoiseKeysWithPSK) *authConn {
	ac := &authConn{Conn: conn}
	ac.diag.installedMono.Store(MonotonicNanos())
	if mode == syncAuthAuthenticated {
		// #7163: the two directions get INDEPENDENT keys, straight from the
		// Noise Split(). Before this they were the same bytes, which is what
		// made a node's own frame — `syncMsgFence` above all — verify when
		// echoed back to it on the same connection.
		//
		// Both are set at once because the handshake completed before any
		// frame flowed: there is no live stream to switch and no ordering to
		// respect. Only the #6628 in-place upgrade sets them separately.
		ac.readKey = keys.readKey
		ac.writeKey = keys.writeKey
		// #6628: record the PSK this connection authenticated under, so the
		// in-place-upgrade reconciler leaves it alone. Without this a
		// connect-authenticated connection looks stale to the reconciler
		// (authPSK nil) and every commit starts a pointless upgrade exchange
		// on a perfectly healthy stream — needless traffic, and a mid-stream
		// key switch exercised for no reason.
		//
		// #14703: stamp the MATCHED key, not this node's signing key. On a
		// responder that accepted the peer under its additional key the two
		// differ; stamping the signing key would hide the rotation the
		// connection still owes.
		ac.authPSK = append([]byte(nil), keys.matchedPSK...)
		slog.Info("cluster sync: connection authenticated with control-link PSK",
			"fabric", fabricIdx, "remote", connRemoteAddrString(conn))
	}
	return ac
}
