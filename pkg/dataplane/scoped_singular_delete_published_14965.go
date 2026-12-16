package dataplane

// #14965/#20462: anchor for the single canonical SessionScopedDeleter
// capability interface that dataPlaneSessionStore runtime-asserts and
// pkg/dataplane/userspace/scoped_singular_delete_adapter_14965.go pins
// directly against *LegacyDataPlaneAdapter and *Manager.
//
// Because both packages reference this exact exported interface type (with no
// duplicate local restatements), any method addition, removal, or signature
// change on SessionScopedDeleter immediately fails the userspace build if
// either published type falls behind.
var _ = SessionScopedDeleter(nil)
