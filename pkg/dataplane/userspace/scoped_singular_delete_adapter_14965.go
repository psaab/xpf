package userspace

import (
	"github.com/psaab/xpf/pkg/dataplane"
)

// #14965/#20462: compile-time belt binding both publishable userspace types
// directly to pkg/dataplane.SessionScopedDeleter — the exact interface
// dataPlaneSessionStore runtime-asserts. Any method addition, removal, or
// signature change on dataplane.SessionScopedDeleter breaks compilation here
// unless both *LegacyDataPlaneAdapter and *Manager satisfy it.
var (
	_ dataplane.SessionScopedDeleter = (*LegacyDataPlaneAdapter)(nil)
	_ dataplane.SessionScopedDeleter = (*Manager)(nil)
)
