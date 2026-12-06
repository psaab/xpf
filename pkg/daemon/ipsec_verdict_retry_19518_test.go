package daemon

import (
	"errors"
	"testing"

	"github.com/psaab/xpf/pkg/nfqueue"
)

// TestIpsecSupervisorReleasesReservationOnErrVerdictTimeout19518 verifies that
// a retryable nfqueue.ErrVerdictTimeout (local MSG_DONTWAIT EAGAIN before the
// kernel accepted any datagram) clears the supervisor's terminal reservation
// instead of poisoning the key as ipsecTerminalUncertain, while non-timeout
// sink errors still retain ipsecTerminalUncertain and retries after permit
// revocation fail closed to DROP.
func TestIpsecSupervisorReleasesReservationOnErrVerdictTimeout19518(t *testing.T) {
	t.Run("ErrVerdictTimeoutReleasesForRetry", func(t *testing.T) {
		calls := recordCaptureVerdicts9506(t, func(call int) error {
			if call == 1 {
				return nfqueue.ErrVerdictTimeout
			}
			return nil
		})
		supervisor := newIpsecSupervisor()
		handle := allocateCaptureQueue9506(t, supervisor)
		actor := newCaptureActor9506(t, supervisor, nfqueue.PipelineEnforcing)
		pkt := &nfqueue.Packet{}
		frame := nfqueue.CaptureFrame{
			Packet:             pkt,
			QueueNumber:        handle.Number,
			QueueEpoch:         handle.Epoch,
			SnapshotGeneration: 1,
		}

		if err := actor.VerdictFrame(frame, nfqueue.VerdictDrop); !errors.Is(err, nfqueue.ErrVerdictTimeout) {
			t.Fatalf("first VerdictFrame error = %v, want ErrVerdictTimeout", err)
		}
		supervisor.terminalMu.Lock()
		retainedAfterTimeout := len(supervisor.terminal)
		uncertainCapLen := len(supervisor.terminalUncertain)
		supervisor.terminalMu.Unlock()
		if retainedAfterTimeout != 0 || uncertainCapLen != 0 {
			t.Fatalf("after ErrVerdictTimeout: terminal=%d uncertain=%d, want 0/0 (reservation released for retry)",
				retainedAfterTimeout, uncertainCapLen)
		}

		if err := actor.VerdictFrame(frame, nfqueue.VerdictDrop); err != nil {
			t.Fatalf("retry VerdictFrame error = %v, want nil", err)
		}
		if len(*calls) != 2 {
			t.Fatalf("capture terminal calls = %d, want 2 (initial timeout + retry)", len(*calls))
		}
		supervisor.terminalMu.Lock()
		retainedAfterRetry := len(supervisor.terminal)
		supervisor.terminalMu.Unlock()
		if retainedAfterRetry != 0 {
			t.Fatalf("retained terminal records after retry = %d, want 0", retainedAfterRetry)
		}
	})

	t.Run("NonTimeoutErrorRetainsUncertain", func(t *testing.T) {
		supervisor := newIpsecSupervisor()
		handle := allocateCaptureQueue9506(t, supervisor)
		hardErr := errors.New("hard netlink send error")
		_, _, err := supervisor.commitValidatedVerdict(
			ipsecLeaseToken{queueEpoch: handle.Epoch},
			handle.Number,
			ipsecVerdictDrop,
			nil,
			ipsecPacketRef{
				GateID: handle.Number, QueueNumber: handle.Number,
				QueueEpoch: handle.Epoch, SnapshotGeneration: 1, PacketID: 42,
			},
			ipsecVerdictSinkFunc(func(ipsecVerdict, uint32) error { return hardErr }),
		)
		if !errors.Is(err, hardErr) {
			t.Fatalf("commitValidatedVerdict error = %v, want %v", err, hardErr)
		}
		key := ipsecTerminalKey{
			GateID: handle.Number, QueueNumber: handle.Number,
			QueueEpoch: handle.Epoch, PacketID: 42,
		}
		supervisor.terminalMu.Lock()
		state := supervisor.terminal[key]
		uncertainLen := len(supervisor.terminalUncertain)
		supervisor.terminalMu.Unlock()
		if state != ipsecTerminalUncertain || uncertainLen != 1 {
			t.Fatalf("after non-timeout error: state=%v uncertainLen=%d, want ipsecTerminalUncertain and 1",
				state, uncertainLen)
		}
	})

	t.Run("AcceptRetryAfterPermitRevocationDowngradesToDrop", func(t *testing.T) {
		s := newIpsecSupervisor()
		key := testKey(ipsecReadySafe, 3)
		open := testOpenRecord(4, 7, key, 3)
		s.permit.Store(open)
		gate := s.registerEmissionGate(1002, ipsecGateForward)
		token := s.leaseTokenForTest()
		pktRef := ipsecPacketRef{
			GateID: gate.id, QueueNumber: gate.id, QueueEpoch: 1,
			SnapshotGeneration: 3, PacketID: 99,
		}

		// First attempt requests ACCEPT and hits retryable ErrVerdictTimeout.
		var firstVerdict ipsecVerdict
		committed, refused, err := s.commitValidatedVerdict(
			token, gate.id, ipsecVerdictAccept, open, pktRef,
			ipsecVerdictSinkFunc(func(v ipsecVerdict, _ uint32) error {
				firstVerdict = v
				return nfqueue.ErrVerdictTimeout
			}),
		)
		if !errors.Is(err, nfqueue.ErrVerdictTimeout) || committed != ipsecVerdictAccept || refused || firstVerdict != ipsecVerdictAccept {
			t.Fatalf("first attempt=(%v,%v,%v) sink=%v, want (ACCEPT,false,ErrVerdictTimeout)",
				committed, refused, err, firstVerdict)
		}

		// Revoke permit before retrying the same packet.
		s.revokeTransitPermitNonblocking(ipsecTopologyEvent{Seq: 8, Key: testKey(ipsecReadyUnsafe, 3)})

		var retryVerdict ipsecVerdict
		committed, refused, err = s.commitValidatedVerdict(
			token, gate.id, ipsecVerdictAccept, open, pktRef,
			ipsecVerdictSinkFunc(func(v ipsecVerdict, _ uint32) error {
				retryVerdict = v
				return nil
			}),
		)
		if err != nil || committed != ipsecVerdictDrop || !refused || retryVerdict != ipsecVerdictDrop {
			t.Fatalf("post-revoke retry=(%v,%v,%v) sink=%v, want (DROP,true,nil)",
				committed, refused, err, retryVerdict)
		}
	})
}
