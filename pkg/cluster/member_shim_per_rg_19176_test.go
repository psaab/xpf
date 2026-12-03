package cluster

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19176: multi-RG member-shim takeover cells.
//
// Previously a single shim-less or unverified RETH data member made rg.Ready
// false for EVERY data RG on that node, preventing it from requesting any RG
// whose peer lost a shim. With #19176 scoping the member-shim readiness reason
// per RG, each node keeps rg.Ready=true for every RG whose own members are
// healthy, while truly node-global blockers still withhold every data RG.

type multiRGShimPair19176 struct {
	t      *testing.T
	a, b   *Manager
	ab, ba *retryPair18715
}

func newMultiRGShimPair19176(t *testing.T, preempt bool, rg1PriA, rg1PriB, rg2PriA, rg2PriB int) *multiRGShimPair19176 {
	t.Helper()
	cfg := &config.ClusterConfig{
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, Preempt: preempt, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, Preempt: preempt, NodePriorities: map[int]int{0: rg1PriA, 1: rg1PriB}},
			{ID: 2, Preempt: preempt, NodePriorities: map[int]int{0: rg2PriA, 1: rg2PriB}},
		},
	}
	a, b := NewManager(0, 1), NewManager(1, 1)
	a.UpdateConfig(cfg)
	b.UpdateConfig(cfg)
	a.takeoverHoldTime, b.takeoverHoldTime = 0, 0
	for _, rgID := range []int{0, 1, 2} {
		a.SetRGReady(rgID, true, nil)
		b.SetRGReady(rgID, true, nil)
		a.SetMonitorWeight(rgID, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
		b.SetMonitorWeight(rgID, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
	}
	t.Cleanup(func() { a.Stop(); b.Stop() })

	p := &multiRGShimPair19176{t: t, a: a, b: b}
	ok := func(int, bool) error { return nil }
	p.ab = newRetryPair18715(t, a, b)
	p.ab.fence = ok
	p.ba = newRetryPair18715(t, b, a)
	p.ba.fence = ok
	b.mu.Lock()
	b.memberShimTakeoverLaunchFn = func(fn func()) { p.ab.pending = append(p.ab.pending, fn) }
	b.mu.Unlock()
	a.mu.Lock()
	a.memberShimTakeoverLaunchFn = func(fn func()) { p.ba.pending = append(p.ba.pending, fn) }
	a.mu.Unlock()

	exchangeElection12164(a, b)
	return p
}

func chargeMemberShimRG19176(m *Manager, rgID int, on bool) {
	m.SetMonitorWeight(rgID, RethMemberShimMonitorIface, on, RethMemberShimMonitorCost)
}

func (p *multiRGShimPair19176) exchange() {
	p.a.handlePeerHeartbeat(p.b.buildHeartbeat())
	p.b.handlePeerHeartbeat(p.a.buildHeartbeat())
}

func (p *multiRGShimPair19176) runPending() {
	for _, q := range []*retryPair18715{p.ab, p.ba} {
		for len(q.pending) > 0 {
			fn := q.pending[0]
			q.pending = q.pending[1:]
			fn()
		}
	}
}

func (p *multiRGShimPair19176) rounds(n int) (dual int) {
	for range n {
		p.exchange()
		p.runPending()
		for _, rgID := range []int{1, 2} {
			if p.a.IsLocalPrimary(rgID) && p.b.IsLocalPrimary(rgID) {
				dual++
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	return dual
}

// Acceptance #2: Peer (node1) has broken RG2 member and healthy RG1 members;
// local node (node0, owner of both RG1 and RG2) breaks its RG1 member.
// RG1 moves to node1, and RG2 stays on node0 with zero dual-primary rounds.
func TestPeerBrokenRG2StillTakesOverBrokenRG119176(t *testing.T) {
	for _, mode := range modes19140() {
		t.Run(mode.name, func(t *testing.T) {
			fastShim19140(t, time.Millisecond, time.Hour, time.Hour)
			p := newMultiRGShimPair19176(t, mode.preempt, 200, 100, 200, 100)
			if !p.a.IsLocalPrimary(1) || !p.a.IsLocalPrimary(2) ||
				p.b.IsLocalPrimary(1) || p.b.IsLocalPrimary(2) {
				t.Fatal("precondition: node0 primary for RG1 and RG2")
			}

			// Peer (node1) has a broken RG2 member (RG2 not-ready + member-shim
			// debt on RG2), while RG1 stays ready (per-RG #19176 scoping).
			p.b.SetRGReady(2, false, []string{"userspace data interface ge-7-0-1 has no XDP shim attached (not-attached)"})
			chargeMemberShimRG19176(p.b, 2, true)

			// Local node (node0)'s RG1 member breaks (RG1 not-ready + debt on RG1;
			// RG2 stays healthy on node0).
			p.a.SetRGReady(1, false, []string{"userspace data interface ge-0-0-0 has no XDP shim attached (not-attached)"})
			chargeMemberShimRG19176(p.a, 1, true)

			dual := p.rounds(15)
			if dual != 0 {
				t.Fatalf("observed %d dual-primary round(s), want 0", dual)
			}
			if p.a.IsLocalPrimary(1) || !p.b.IsLocalPrimary(1) {
				t.Fatalf("RG1: a=%v b=%v, want RG1 moved to peer (node1)", p.a.IsLocalPrimary(1), p.b.IsLocalPrimary(1))
			}
			if !p.a.IsLocalPrimary(2) || p.b.IsLocalPrimary(2) {
				t.Fatalf("RG2: a=%v b=%v, want RG2 to stay on node0", p.a.IsLocalPrimary(2), p.b.IsLocalPrimary(2))
			}
			if p.ab.attempts != 1 || p.ab.commits != 1 || p.ba.attempts != 0 {
				t.Fatalf("transfers b->a=%d/%d a->b=%d, want 1/1 and 0",
					p.ab.attempts, p.ab.commits, p.ba.attempts)
			}

			// Steady-state: no flaps or extra attempts afterward.
			if dual = p.rounds(25); dual != 0 || p.a.IsLocalPrimary(1) || !p.b.IsLocalPrimary(1) ||
				!p.a.IsLocalPrimary(2) || p.b.IsLocalPrimary(2) || p.ab.attempts != 1 || p.ba.attempts != 0 {
				t.Fatalf("post-move drift: dual=%d RG1(a=%v b=%v) RG2(a=%v b=%v) attempts=%d/%d",
					dual, p.a.IsLocalPrimary(1), p.b.IsLocalPrimary(1),
					p.a.IsLocalPrimary(2), p.b.IsLocalPrimary(2), p.ab.attempts, p.ba.attempts)
			}
		})
	}
}

// Active/active swap: node0 owns RG1 (broken) and is healthy for RG2; node1
// owns RG2 (broken) and is healthy for RG1. Each takes over the peer's broken
// RG so both RGs land on the node that can serve them.
func TestActiveActiveSwapOnDifferentBrokenRGs19176(t *testing.T) {
	for _, mode := range modes19140() {
		t.Run(mode.name, func(t *testing.T) {
			fastShim19140(t, time.Millisecond, time.Hour, time.Hour)
			// Active/active: node0 owns RG1 (200 vs 100), node1 owns RG2 (100 vs 200).
			p := newMultiRGShimPair19176(t, mode.preempt, 200, 100, 100, 200)
			if !p.a.IsLocalPrimary(1) || p.b.IsLocalPrimary(1) ||
				p.a.IsLocalPrimary(2) || !p.b.IsLocalPrimary(2) {
				t.Fatal("precondition: node0 primary for RG1, node1 primary for RG2")
			}

			// node0 breaks RG1 (RG2 stays ready on node0).
			p.a.SetRGReady(1, false, []string{"userspace data interface ge-0-0-0 has no XDP shim attached (not-attached)"})
			chargeMemberShimRG19176(p.a, 1, true)
			// node1 breaks RG2 (RG1 stays ready on node1).
			p.b.SetRGReady(2, false, []string{"userspace data interface ge-7-0-1 has no XDP shim attached (not-attached)"})
			chargeMemberShimRG19176(p.b, 2, true)

			dual := p.rounds(20)
			if dual != 0 {
				t.Fatalf("observed %d dual-primary round(s), want 0", dual)
			}
			if p.a.IsLocalPrimary(1) || !p.b.IsLocalPrimary(1) {
				t.Fatalf("RG1: a=%v b=%v, want RG1 swapped to node1", p.a.IsLocalPrimary(1), p.b.IsLocalPrimary(1))
			}
			if !p.a.IsLocalPrimary(2) || p.b.IsLocalPrimary(2) {
				t.Fatalf("RG2: a=%v b=%v, want RG2 swapped to node0", p.a.IsLocalPrimary(2), p.b.IsLocalPrimary(2))
			}
			if p.ab.attempts != 1 || p.ab.commits != 1 || p.ba.attempts != 1 || p.ba.commits != 1 {
				t.Fatalf("transfers b->a=%d/%d a->b=%d/%d, want 1/1 each way",
					p.ab.attempts, p.ab.commits, p.ba.attempts, p.ba.commits)
			}

			// Steady-state: no ping-pong after the swap.
			if dual = p.rounds(25); dual != 0 || p.a.IsLocalPrimary(1) || !p.b.IsLocalPrimary(1) ||
				!p.a.IsLocalPrimary(2) || p.b.IsLocalPrimary(2) || p.ab.attempts != 1 || p.ba.attempts != 1 {
				t.Fatalf("post-swap drift: dual=%d RG1(a=%v b=%v) RG2(a=%v b=%v) attempts=%d/%d",
					dual, p.a.IsLocalPrimary(1), p.b.IsLocalPrimary(1),
					p.a.IsLocalPrimary(2), p.b.IsLocalPrimary(2), p.ab.attempts, p.ba.attempts)
			}
		})
	}
}

// Fail-safe: when BOTH nodes break the same RG (RG1), the incumbent keeps RG1
// with zero takeover attempts, while an unrelated RG2 remains undisturbed.
func TestSameBrokenRGOnBothNodesStaysWithIncumbent19176(t *testing.T) {
	for _, mode := range modes19140() {
		t.Run(mode.name, func(t *testing.T) {
			fastShim19140(t, time.Millisecond, time.Hour, time.Hour)
			p := newMultiRGShimPair19176(t, mode.preempt, 200, 100, 200, 100)

			p.a.SetRGReady(1, false, []string{"userspace data interface ge-0-0-0 has no XDP shim attached (not-attached)"})
			chargeMemberShimRG19176(p.a, 1, true)
			p.b.SetRGReady(1, false, []string{"userspace data interface ge-7-0-0 has no XDP shim attached (not-attached)"})
			chargeMemberShimRG19176(p.b, 1, true)

			dual := p.rounds(25)
			if dual != 0 || !p.a.IsLocalPrimary(1) || p.b.IsLocalPrimary(1) ||
				!p.a.IsLocalPrimary(2) || p.b.IsLocalPrimary(2) ||
				p.ab.attempts != 0 || p.ba.attempts != 0 {
				t.Fatalf("both-broken RG1 moved or attempted: dual=%d RG1(a=%v b=%v) RG2(a=%v b=%v) attempts=%d/%d",
					dual, p.a.IsLocalPrimary(1), p.b.IsLocalPrimary(1),
					p.a.IsLocalPrimary(2), p.b.IsLocalPrimary(2), p.ab.attempts, p.ba.attempts)
			}
		})
	}
}

// Node-global not-ready on the peer (helper down / forwarding unarmed / XSK
// unproven -> SetRGReady false for ALL data RGs) still withholds every data RG.
func TestNodeGlobalNotReadyPeerWithholdsAllDataRGs19176(t *testing.T) {
	reasons := []struct {
		name   string
		reason string
	}{
		{"helper-down", "userspace helper not running"},
		{"forwarding-unarmed", "userspace forwarding not armed"},
		{"xsk-unproven", "userspace XSK liveness not proven"},
	}
	for _, tc := range reasons {
		t.Run(tc.name, func(t *testing.T) {
			fastShim19140(t, time.Millisecond, time.Hour, time.Hour)
			p := newMultiRGShimPair19176(t, false, 200, 100, 200, 100)

			// Peer (node1) has a node-global not-ready reason -> both RG1 and RG2 not-ready.
			p.b.SetRGReady(1, false, []string{tc.reason})
			p.b.SetRGReady(2, false, []string{tc.reason})

			// Owner (node0) breaks RG1 and RG2.
			p.a.SetRGReady(1, false, []string{"userspace data interface ge-0-0-0 has no XDP shim attached (not-attached)"})
			chargeMemberShimRG19176(p.a, 1, true)
			p.a.SetRGReady(2, false, []string{"userspace data interface ge-0-0-1 has no XDP shim attached (not-attached)"})
			chargeMemberShimRG19176(p.a, 2, true)

			dual := p.rounds(25)
			if dual != 0 || !p.a.IsLocalPrimary(1) || !p.a.IsLocalPrimary(2) ||
				p.b.IsLocalPrimary(1) || p.b.IsLocalPrimary(2) ||
				p.ab.attempts != 0 || p.ba.attempts != 0 {
				t.Fatalf("%s: unready peer took or attempted RG: dual=%d RG1(a=%v b=%v) RG2(a=%v b=%v) attempts=%d/%d",
					tc.name, dual, p.a.IsLocalPrimary(1), p.b.IsLocalPrimary(1),
					p.a.IsLocalPrimary(2), p.b.IsLocalPrimary(2), p.ab.attempts, p.ba.attempts)
			}
		})
	}
}
