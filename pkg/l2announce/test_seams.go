// Test-only helpers for pkg/l2announce. They live in the PRODUCTION package so
// external package tests (such as pkg/cluster's #17327 FormatStatistics and
// Prometheus metric tests) can drive the real burst follow-up loops under a
// controlled burstSend seam without opening raw sockets. Not for production
// callers.
package l2announce

import (
	"errors"
	"sync"

	"golang.org/x/sys/unix"
)

// burstSendTestMu serializes package-global burstSend swaps across concurrent
// callers of ExerciseBurstFollowupsForTesting.
var burstSendTestMu sync.Mutex

// ExerciseBurstFollowupsForTesting runs the real GARP or IPv6 NA follow-up
// loop under a swapped burstSend seam that succeeds for the first succeedFirst
// frames and fails thereafter, returning the number of frames attempted and
// the BurstSendErrors() delta observed. Restores burstSend before returning.
func ExerciseBurstFollowupsForTesting(ipv6 bool, count, succeedFirst int) (frames int, errDelta uint64) {
	burstSendTestMu.Lock()
	defer burstSendTestMu.Unlock()

	calls := 0
	orig := burstSend
	before := burstSendErrors.Load()
	burstSend = func(_ int, _ []byte, _ unix.Sockaddr) error {
		calls++
		if calls <= succeedFirst {
			return nil
		}
		return errors.New("injected send failure")
	}
	defer func() { burstSend = orig }()

	if ipv6 {
		runNABurstFollowups(-1, "ge-0-0-2", "2001:559:8585:80::200", []byte{0x01}, unix.SockaddrLinklayer{}, count, func() bool { return true })
	} else {
		runARPBurstFollowups(-1, "ge-0-0-2", "10.0.61.1", []byte{0x01}, []byte{0x02}, unix.SockaddrLinklayer{}, count, func() bool { return true })
	}
	return calls, burstSendErrors.Load() - before
}
