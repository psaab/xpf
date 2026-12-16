package userspace

import (
	"github.com/psaab/xpf/pkg/dataplane"
)

// #9714/#20462: compile-time belt binding both publishable userspace types
// directly to pkg/dataplane.PeerSyncedSessionDeleter — the exact interface
// dataPlaneSessionStore runtime-asserts. Any method addition, removal, or
// signature change on dataplane.PeerSyncedSessionDeleter breaks compilation
// here unless both *LegacyDataPlaneAdapter and *Manager satisfy it.
var (
	_ dataplane.PeerSyncedSessionDeleter = (*LegacyDataPlaneAdapter)(nil)
	_ dataplane.PeerSyncedSessionDeleter = (*Manager)(nil)
)
