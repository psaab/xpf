package daemon

import (
	"context"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"golang.org/x/sys/unix"
)

func makeUDP4Row(iface string, queueID uint32, srcPort, dstPort uint16, bytes uint64) dpuserspace.FlowWorkerStatus {
	row := makeTCP4Row(iface, queueID, srcPort, dstPort, bytes)
	row.SessionKey.Protocol = unix.IPPROTO_UDP
	return row
}

func TestFlowSteeringEOPNOTSUPPReclaimsPreloadedRulesAndScopesPerFlowType20279(t *testing.T) {
	t.Run("interface_wide_eopnotsupp_after_prior_install_reclaims_existing_rules", func(t *testing.T) {
		nic := newFakeFlowSteerNIC()
		nic.setSupported("ge-0-0-1", 2, false)

		now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		// Tick 1 + 2: steer one tcp4 elephant onto queue 1.
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 1 {
			t.Fatalf("expected 1 preloaded rule before EOPNOTSUPP, got %d", got)
		}
		var steeredPort uint16 = 40001
		var unsteeredPort uint16 = 40002
		b.stateMu.Lock()
		for tup := range b.managedRules["ge-0-0-1"] {
			steeredPort = tup.srcPort
			if steeredPort == 40002 {
				unsteeredPort = 40001
			}
		}
		b.stateMu.Unlock()

		// Now the NIC returns EOPNOTSUPP even for tcp4 (interface-wide refusal).
		// Queue 0 has 3 elephants vs 1 on queue 1 -> triggers a tcp4 move.
		// Balancer MUST mark interface unsupported AND delete the previously
		// installed rule rather than stranding it (#20279).
		nic.mu.Lock()
		nic.addErr = unix.EOPNOTSUPP
		nic.mu.Unlock()

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*3),
			makeTCP4Row("ge-0-0-1", 0, unsteeredPort, 5201, stepBytes*3),
			makeTCP4Row("ge-0-0-1", 0, 40003, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 40004, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 3
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*4),
			makeTCP4Row("ge-0-0-1", 0, unsteeredPort, 5201, stepBytes*4),
			makeTCP4Row("ge-0-0-1", 0, 40003, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 40004, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 4
		b.tick(context.Background())

		if got := len(nic.activeRuleIDs("ge-0-0-1")); got != 0 {
			t.Fatalf("preloaded rule stranded after EOPNOTSUPP disable: active=%+v", nic.activeRuleIDs("ge-0-0-1"))
		}
	})

	t.Run("per_flow_type_eopnotsupp_preserves_other_families_and_gc", func(t *testing.T) {
		base := newFakeFlowSteerNIC()
		base.setSupported("ge-0-0-1", 2, false)
		nic := &perFlowTypeRejectNIC{
			fakeFlowSteerNIC: base,
			rejectType:       "udp4",
		}

		now := time.Date(2026, 12, 16, 10, 5, 0, 0, time.UTC)
		const stepBytes = uint64(20_000_000)
		var status dpuserspace.ProcessStatus
		b := newFlowSteeringBalancer(nic, func() (dpuserspace.ProcessStatus, error) {
			return status, nil
		})
		b.nowFn = func() time.Time { return now }
		b.Reconcile(true, 2, []string{"ge-0-0-1"})

		// Install a tcp4 rule first so tcp4 is established as supported.
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes),
		})
		status.HelperStatusObservationSequence = 1
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 0, 40001, 5201, stepBytes*2),
			makeTCP4Row("ge-0-0-1", 0, 40002, 5201, stepBytes*2),
		})
		status.HelperStatusObservationSequence = 2
		b.tick(context.Background())

		if got := len(base.activeRuleIDs("ge-0-0-1")); got != 1 {
			t.Fatalf("expected 1 tcp4 rule, got %d", got)
		}
		var steeredPort uint16 = 40001
		var unsteeredPort uint16 = 40002
		b.stateMu.Lock()
		for tup := range b.managedRules["ge-0-0-1"] {
			steeredPort = tup.srcPort
			if steeredPort == 40002 {
				unsteeredPort = 40001
			}
		}
		b.stateMu.Unlock()

		// Now introduce high-rate udp4 flows on queue 0 (3 elephants on Q0 vs 1 on Q1):
		// highest-rate udp4 move fails with EOPNOTSUPP. Interface MUST remain supported,
		// udp4 must not retry, and ending the tcp4 flow MUST still GC the tcp4 rule cleanly.
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*3),
			makeTCP4Row("ge-0-0-1", 0, unsteeredPort, 5201, stepBytes*3),
			makeUDP4Row("ge-0-0-1", 0, 50001, 5201, stepBytes*4),
			makeUDP4Row("ge-0-0-1", 0, 50002, 5201, stepBytes*4),
		})
		status.HelperStatusObservationSequence = 3
		b.tick(context.Background())

		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*4),
			makeTCP4Row("ge-0-0-1", 0, unsteeredPort, 5201, stepBytes*4),
			makeUDP4Row("ge-0-0-1", 0, 50001, 5201, stepBytes*8),
			makeUDP4Row("ge-0-0-1", 0, 50002, 5201, stepBytes*8),
		})
		status.HelperStatusObservationSequence = 4
		b.tick(context.Background())

		if nic.udpAttempts == 0 {
			t.Fatal("expected udp4 addRule attempt before per-type suppression")
		}
		udpAfterReject := nic.udpAttempts

		// One more tick with active udp4 flows MUST NOT retry udp4.
		now = now.Add(time.Second)
		status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), []dpuserspace.FlowWorkerStatus{
			makeTCP4Row("ge-0-0-1", 1, steeredPort, 5201, stepBytes*5),
			makeTCP4Row("ge-0-0-1", 0, unsteeredPort, 5201, stepBytes*5),
			makeUDP4Row("ge-0-0-1", 0, 50001, 5201, stepBytes*12),
			makeUDP4Row("ge-0-0-1", 0, 50002, 5201, stepBytes*12),
		})
		status.HelperStatusObservationSequence = 5
		b.tick(context.Background())
		if nic.udpAttempts != udpAfterReject {
			t.Fatalf("udp4 retried after per-type EOPNOTSUPP: got %d want %d", nic.udpAttempts, udpAfterReject)
		}

		// End all flows and tick through GC window: tcp4 rule must be GC'd cleanly.
		for seq := uint64(6); seq < 6+flowSteerMissedTicksGC; seq++ {
			now = now.Add(time.Second)
			status = healthyStatus(makeBoundBindings("ge-0-0-1", 2), nil)
			status.HelperStatusObservationSequence = seq
			b.tick(context.Background())
		}
		if got := len(base.activeRuleIDs("ge-0-0-1")); got != 0 {
			t.Fatalf("tcp4 rule was not GC'd after per-type udp4 EOPNOTSUPP: active=%+v",
				base.activeRuleIDs("ge-0-0-1"))
		}
	})
}

type perFlowTypeRejectNIC struct {
	*fakeFlowSteerNIC
	rejectType  string
	udpAttempts int
}

func (p *perFlowTypeRejectNIC) addRule(ctx context.Context, iface string, tuple flowSteerTuple, queue uint32) (uint32, error) {
	if tuple.flowType == p.rejectType {
		p.udpAttempts++
		return 0, unix.EOPNOTSUPP
	}
	return p.fakeFlowSteerNIC.addRule(ctx, iface, tuple, queue)
}
