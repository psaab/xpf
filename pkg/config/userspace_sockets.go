package config

import (
	"fmt"
	"path/filepath"
	"strings"
)

// MaxUnixSocketPathLen is the longest filesystem path Linux AF_UNIX can bind
// or connect: struct sockaddr_un.sun_path is 108 bytes and must hold a NUL
// terminator in both Go (syscall.SockaddrUnix) and Rust
// (std::os::unix::net SUN_LEN check, bytes.len() < 108).
const MaxUnixSocketPathLen = 107

// DefaultUserspaceControlSocket is the compiled-in default control-socket path
// used when `system dataplane control-socket` is unset. Shared with
// pkg/dataplane/userspace.DefaultControlSocket so commit-time and runtime
// collision checks judge the exact same default directory.
const DefaultUserspaceControlSocket = "/run/xpf/userspace-dp.sock"

// Companion AF_UNIX socket basenames derived beside `control-socket` in
// filepath.Dir(control-socket). Must stay in lockstep with
// userspace-dp/src/server/lifecycle.rs (derive_session_socket_path,
// derive_event_socket_path) and userspace-dp/src/server/reinject_9506.rs
// (derive_reinject_submit_path, derive_reinject_complete_path).
const (
	UserspaceSessionSocketBase          = "userspace-dp-sessions.sock"
	UserspaceEventSocketBase            = "userspace-dp-events.sock"
	UserspaceReinjectCompleteSocketBase = "reinject-complete.sock"
	UserspaceReinjectSubmitSocketBase   = "reinject-submit.sock"
)

// UserspaceDerivedSocket describes one companion AF_UNIX socket derived in
// filepath.Dir(controlSocket).
type UserspaceDerivedSocket struct {
	Kind string
	Base string
	Path string
}

// UserspaceDerivedSocketPaths returns every companion AF_UNIX socket derived
// beside controlSocket in deterministic longest-basename-first order (session
// 26 B, event 24 B, reinject-complete 22 B, reinject-submit 20 B), so sun_path
// diagnostics report the tightest offender first (#19556). Returns nil when
// controlSocket is empty.
func UserspaceDerivedSocketPaths(controlSocket string) []UserspaceDerivedSocket {
	if controlSocket == "" {
		return nil
	}
	dir := filepath.Dir(controlSocket)
	return []UserspaceDerivedSocket{
		{
			Kind: "session socket",
			Base: UserspaceSessionSocketBase,
			Path: filepath.Join(dir, UserspaceSessionSocketBase),
		},
		{
			Kind: "event socket",
			Base: UserspaceEventSocketBase,
			Path: filepath.Join(dir, UserspaceEventSocketBase),
		},
		{
			Kind: "reinject complete socket",
			Base: UserspaceReinjectCompleteSocketBase,
			Path: filepath.Join(dir, UserspaceReinjectCompleteSocketBase),
		},
		{
			Kind: "reinject submit socket",
			Base: UserspaceReinjectSubmitSocketBase,
			Path: filepath.Join(dir, UserspaceReinjectSubmitSocketBase),
		},
	}
}

// UserspaceSessionSocketPath derives the dedicated session-sync socket beside
// controlSocket, or "" when controlSocket is empty.
func UserspaceSessionSocketPath(controlSocket string) string {
	if controlSocket == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(controlSocket), UserspaceSessionSocketBase)
}

// UserspaceEventSocketPath resolves the helper event-stream socket: explicit
// eventSocket when set, otherwise userspace-dp-events.sock beside
// controlSocket (or "" when both are empty).
func UserspaceEventSocketPath(controlSocket, explicitEventSocket string) string {
	if explicitEventSocket != "" {
		return explicitEventSocket
	}
	if controlSocket == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(controlSocket), UserspaceEventSocketBase)
}

// UserspaceReinjectSocketPaths derives the slow-path reinject submit and
// complete sockets beside controlSocket, or ("", "") when controlSocket is
// empty.
func UserspaceReinjectSocketPaths(controlSocket string) (submit, complete string) {
	if controlSocket == "" {
		return "", ""
	}
	dir := filepath.Dir(controlSocket)
	return filepath.Join(dir, UserspaceReinjectSubmitSocketBase),
		filepath.Join(dir, UserspaceReinjectCompleteSocketBase)
}

// ValidateUserspaceSocketPathLength verifies that a single AF_UNIX socket path
// fits within Linux sockaddr_un.sun_path (MaxUnixSocketPathLen = 107 octets).
func ValidateUserspaceSocketPathLength(kind, path string) error {
	if len(path) > MaxUnixSocketPathLen {
		return fmt.Errorf("%s %q is %d octets, over the %d-octet AF_UNIX sun_path limit",
			kind, path, len(path), MaxUnixSocketPathLen)
	}
	return nil
}

// rawDerivedUserspaceSocketPath mirrors the Rust helper's rsplit_once('/')
// derivation (userspace-dp/src/server/lifecycle.rs, reinject_9506.rs). For a
// clean canonical path this is identical to filepath.Join(filepath.Dir(...));
// for an uncleaned lenient-loaded path (e.g. "/dir/./dp.sock"), Rust binds the
// uncleaned string verbatim, so preflight checks its length too.
func rawDerivedUserspaceSocketPath(controlSocket, base string) string {
	if idx := strings.LastIndexByte(controlSocket, '/'); idx >= 0 {
		return controlSocket[:idx] + "/" + base
	}
	return base
}

// ValidateUserspaceDerivedSockets validates controlSocket and every companion
// AF_UNIX socket derived beside it against both the Linux sun_path ceiling
// (107 octets, checking both Go's cleaned path and Rust's raw rsplit_once path)
// and self-aliasing (#19556).
func ValidateUserspaceDerivedSockets(controlSocket string) error {
	if controlSocket == "" {
		return nil
	}
	if err := ValidateUserspaceSocketPathLength("socket path", controlSocket); err != nil {
		return err
	}
	cleanCtrl := filepath.Clean(controlSocket)
	dir := filepath.Dir(controlSocket)
	for _, sib := range UserspaceDerivedSocketPaths(controlSocket) {
		if cleanCtrl == filepath.Clean(sib.Path) {
			return fmt.Errorf("control-socket %q and derived %s %q must name distinct paths",
				controlSocket, sib.Kind, sib.Path)
		}
		if len(sib.Path) > MaxUnixSocketPathLen {
			maxDir := MaxUnixSocketPathLen - 1 - len(sib.Base)
			return fmt.Errorf("control-socket %q places derived %s %q at %d octets, over the %d-octet "+
				"AF_UNIX sun_path limit (parent directory %q must be at most %d octets)",
				controlSocket, sib.Kind, sib.Path, len(sib.Path), MaxUnixSocketPathLen, dir, maxDir)
		}
		if rawSib := rawDerivedUserspaceSocketPath(controlSocket, sib.Base); rawSib != sib.Path && len(rawSib) > MaxUnixSocketPathLen {
			return fmt.Errorf("control-socket %q places derived %s %q at %d octets, over the %d-octet "+
				"AF_UNIX sun_path limit",
				controlSocket, sib.Kind, rawSib, len(rawSib), MaxUnixSocketPathLen)
		}
	}
	return nil
}
