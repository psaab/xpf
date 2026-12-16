package userspace

import (
	"github.com/psaab/xpf/pkg/dataplane"
)

// #9364/#20462: compile-time belt binding both publishable userspace types
// directly to pkg/dataplane.SessionDomainBatchDeleter — the exact interface
// dataPlaneSessionStore runtime-asserts. Any method addition, removal, or
// signature change on dataplane.SessionDomainBatchDeleter breaks compilation
// here unless both *LegacyDataPlaneAdapter and *Manager satisfy it.
var (
	_ dataplane.SessionDomainBatchDeleter = (*LegacyDataPlaneAdapter)(nil)
	_ dataplane.SessionDomainBatchDeleter = (*Manager)(nil)
)
