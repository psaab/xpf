package cluster

import "path/filepath"

type stateDirPathEntry struct {
	name string
	ptr  *string
}

// stateDirPathEntries is the single source of truth for every durable
// /var/lib/xpf state file path variable in pkg/cluster. Both
// SetStateDirForTesting and StateDirPathsForTesting walk this list.
func stateDirPathEntries() []stateDirPathEntry {
	return []stateDirPathEntry{
		{name: "bootEpochPath", ptr: &bootEpochPath},
		{name: "peerEpochStatePath", ptr: &peerEpochStatePath},
		{name: "peerKnownDownStatePath", ptr: &peerKnownDownStatePath},
		{name: "fabricAuthGraceStatePath", ptr: &fabricAuthGraceStatePath},
		{name: "unkeyedAuthorityGraceStatePath", ptr: &unkeyedAuthorityGraceStatePath},
	}
}

// SetStateDirForTesting redirects every durable state file this package keeps
// under /var/lib/xpf into dir and returns a restore function (#19084). It is
// for OTHER packages' tests, which cannot reach the unexported path vars: a
// pkg/daemon test that builds a Manager and starts cluster comms persists the
// boot epoch, the peer-epoch record (and its .lock), the fabric-auth grace
// anchor and the unkeyed-authority grace anchor. Run as real root, those
// writes landed in the host's /var/lib/xpf.
//
// Contract (#19102):
//   - Test-only; MUST NOT be called from production code.
//   - Unsynchronised package globals: call ONLY from TestMain or before any
//     Manager, goroutine, or concurrent reader starts, and invoke the returned
//     restore closure ONLY after every reader and Manager has stopped. Never
//     call concurrently with readers or with another SetStateDirForTesting call.
//   - TestStateDirForTestingCoversEveryStatePath19084 fails when a new
//     /var/lib/xpf path (literal, typed, const, or computed) is added to
//     pkg/cluster without being listed in stateDirPathEntries above.
func SetStateDirForTesting(dir string) func() {
	entries := stateDirPathEntries()
	orig := make([]string, len(entries))
	for i, e := range entries {
		orig[i] = *e.ptr
		*e.ptr = filepath.Join(dir, filepath.Base(*e.ptr))
	}
	return func() {
		for i, e := range entries {
			*e.ptr = orig[i]
		}
	}
}

// StateDirPathsForTesting returns a snapshot of every durable state file path
// redirected by SetStateDirForTesting, keyed by its package variable name
// (#19102). Test-only; like SetStateDirForTesting, it reads unsynchronised
// package globals and must not run concurrently with path mutators.
func StateDirPathsForTesting() map[string]string {
	entries := stateDirPathEntries()
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		out[e.name] = *e.ptr
	}
	return out
}
