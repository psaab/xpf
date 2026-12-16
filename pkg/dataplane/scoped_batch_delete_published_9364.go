package dataplane

// #9364/#20462: anchor for the single canonical SessionDomainBatchDeleter
// capability interface that dataPlaneSessionStore runtime-asserts and
// pkg/dataplane/userspace/scoped_batch_delete_adapter_9364.go pins directly
// against *LegacyDataPlaneAdapter and *Manager.
//
// Because both packages reference this exact exported interface type (with no
// duplicate local restatements), any method addition, removal, or signature
// change on SessionDomainBatchDeleter immediately fails the userspace build if
// either published type falls behind.
var _ = SessionDomainBatchDeleter(nil)
