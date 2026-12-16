package dataplane

// #9714/#20462: anchor for the single canonical PeerSyncedSessionDeleter
// capability interface that dataPlaneSessionStore runtime-asserts and
// pkg/dataplane/userspace/peer_synced_session_delete_adapter_9714.go pins
// directly against *LegacyDataPlaneAdapter and *Manager.
//
// Because both packages reference this exact exported interface type (with no
// duplicate local restatements), any method addition, removal, or signature
// change on PeerSyncedSessionDeleter immediately fails the userspace build if
// either published type falls behind.
var _ = PeerSyncedSessionDeleter(nil)
