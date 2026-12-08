package daemon

import (
	"errors"
	"fmt"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
)

// errClusterControlKeyPeerStillSigning is the #19348 sentinel returned when a
// candidate commit drops from the accepted control-link key set the key the
// live cluster peer is currently observed signing with. Callers surface the
// wrapped error verbatim to the operator; tests match it with errors.Is.
var errClusterControlKeyPeerStillSigning = errors.New(
	"candidate removes control-link authentication key the live peer is still signing with")

// clusterControlKeyAcceptCommitPreflight refuses a candidate commit that drops
// from this node's accepted control-link key set ({authentication-key,
// additional-authentication-key}) the key the live cluster peer is currently
// observed signing with (#19348).
//
// THE DEFECT IT CLOSES. The compiler's #16858 transition gate
// (validateClusterAuthKeyTransitionStrict) checks only the SIGNING direction
// (candidate.primary in active.{primary, additional}) and ignores the
// candidate's accepted set. Both premature finalize ({B,+A} -> {B}) and step-3
// without re-staging the old key ({A,+B} -> {B}) therefore pass strict commit
// cleanly while the live peer is still signing with A. On apply,
// Manager.UpdateConfig drops controlAuthKeyAlt immediately; heartbeatReceiver
// admitFrame rejects every peer A-signed heartbeat without refreshing lastSeen,
// driving peer-loss failover into dual-active split-brain even while
// `show chassis cluster statistics` reports "do NOT finalize, the peer has not
// moved yet".
//
// SCOPE & SAFETY.
//   - Wired on operator commit paths (commitAndApply and
//     commitConfirmedAndApply inside commitWithGenBinding), BEFORE store
//     promotion. Never runs on syncAndApply (peer config-sync), bootstrap, or
//     lenient boot load (#1960 no-brick).
//   - Abstains when no cluster runtime exists (running == nil), when the
//     candidate has no cluster stanza (owned by #5840), when the candidate has
//     no control-link keys at all (owned by #6611), when no verified peer
//     signing key has been observed (UNKNOWN), or when the peer is not live
//     (handlePeerTimeout cleared peerAlive — a dead peer must never trap an
//     operator from rotating keys).
//   - Never echoes raw key material: only the derived 8-hex-char key IDs from
//     cluster.ControlLinkKeyID are rendered.
func clusterControlKeyAcceptCommitPreflight(running *cluster.Manager, newCfg *config.Config) error {
	if running == nil || !clusterTopologyConfigured(newCfg) {
		return nil
	}
	peerKeyID, live := running.LivePeerControlKeyID()
	if !live || peerKeyID == "" {
		return nil
	}
	cc := newCfg.Chassis.Cluster
	primaryID := cluster.ControlLinkKeyID([]byte(cc.ControlLinkAuthKey.Reveal()))
	altID := cluster.ControlLinkKeyID([]byte(cc.ControlLinkAuthKeyAlt.Reveal()))
	if primaryID == "" && altID == "" {
		return nil
	}
	if peerKeyID == primaryID || peerKeyID == altID {
		return nil
	}
	waitTarget := "the new signing key"
	if primaryID != "" {
		waitTarget = primaryID
	}
	impact := "immediately reject peer heartbeats and trigger dual-active split-brain"
	if !running.PeerAlive() && running.SyncTransport() == "fabric" {
		impact = "immediately reject peer session-sync authentication and disrupt cluster sync"
	}
	return fmt.Errorf("commit rejected: candidate drops control-link key %s from the "+
		"accepted set (candidate accepts %s), but the live cluster peer is still signing "+
		"with %s — applying this commit would %s. Keep the peer's signing key configured as "+
		"`chassis cluster additional-authentication-key` until "+
		"`show chassis cluster statistics` reports the peer is signing %s, then finalize "+
		"with `delete chassis cluster additional-authentication-key`: %w",
		peerKeyID, formatAcceptedKeyIDs19348(primaryID, altID), peerKeyID, impact, waitTarget,
		errClusterControlKeyPeerStillSigning)
}

// formatAcceptedKeyIDs19348 renders the candidate's derived accepted key IDs
// for the #19348 refusal diagnostic without ever touching raw key material.
func formatAcceptedKeyIDs19348(primaryID, altID string) string {
	switch {
	case primaryID != "" && altID != "":
		return fmt.Sprintf("signing %s, additional %s", primaryID, altID)
	case primaryID != "":
		return fmt.Sprintf("signing %s only", primaryID)
	default:
		return fmt.Sprintf("additional %s only", altID)
	}
}
