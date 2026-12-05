package cluster

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// #16734 (R3-A21-01, #15038 residual): #15038 made a probe that cannot be
// sent from a non-primary NOT completed and left the dampening state
// untouched. That is neutral only for a node that never measured. A node
// that measured DOWN while primary, then demoted (weight 0 -> secondary),
// afterwards cannot measure the target at all (no VIP, no installed
// secondary address): every probe is not-completed, so its dampened DOWN
// state and the installed ip debt stayed frozen for the life of the
// process. After the upstream recovered the demoted node stayed at
// weight 0; losing the new primary then left the RG ownerless, and an
// outage long enough to demote both nodes left zero owners at once.
//
// The fix: probeSourceFor reports canMeasure=false for a bound
// target on a non-primary only when netlink confirms no usable secondary
// source exists on the resolved interface. A clean address list without
// the configured address or a typed LinkNotFoundError followed by a clean
// LinkList confirms absence; the latter is required because LinkByName's
// legacy dump fallback can hide ErrDumpInterrupted. Other lookup errors,
// including interrupted partial dumps, preserve neutral handling. On a
// not-completed probe after confirmed absence, pollCycle releases the
// dampened state (releaseIPTargetState) so reconcileRGIPDebts removes the
// debt and the node becomes promotable again. For unbound targets
// (Interface == ""), #19218 extends release to non-primary WriteTo failures
// matching the fail-closed routing/source-absence allowlist (ENETUNREACH,
// EHOSTUNREACH, EINVAL, EADDRNOTAVAIL), respecting dampening hold-down. A
// present secondary address, primaries, cycle-deadline/Stop aborts, and all
// non-allowlisted errors keep the #15038/#5301 neutral treatment so transient
// bind/send failures never clear a real DOWN state.

// boundNoSecondaryRG is the issue's production shape: global-weight /
// global-threshold 255, one bound target of weight 255, and NO
// secondary-ip-address (the common configuration; xpf installs no
// secondary address, so the secondary holds no on-subnet source).
func boundNoSecondaryRG() *config.RedundancyGroup {
	return &config.RedundancyGroup{
		ID:             1,
		Preempt:        true,
		NodePriorities: map[int]int{0: 200, 1: 100},
		IPMonitoring: &config.IPMonitoring{
			GlobalWeight:    255,
			GlobalThreshold: 255,
			Targets: []*config.IPMonitorTarget{
				{Address: "10.0.0.1", Weight: 255, Interface: "reth0.0"},
			},
		},
	}
}

type sourceAddressNlHandle17759 struct {
	*mockNlHandle
	addresses      map[string][]netlink.Addr
	addressListErr error
	linkByNameErr  error
	linkListErr    error
}

func (h *sourceAddressNlHandle17759) LinkByName(name string) (netlink.Link, error) {
	if h.linkByNameErr != nil {
		return nil, h.linkByNameErr
	}
	return h.mockNlHandle.LinkByName(name)
}

func (h *sourceAddressNlHandle17759) LinkList() ([]netlink.Link, error) {
	links := make([]netlink.Link, 0, len(h.mockNlHandle.links))
	for _, link := range h.mockNlHandle.links {
		links = append(links, link)
	}
	return links, h.linkListErr
}

func (h *sourceAddressNlHandle17759) AddrList(link netlink.Link, _ int) ([]netlink.Addr, error) {
	return h.addresses[link.Attrs().Name], h.addressListErr
}
func newSourceAddressNlHandle17759(present bool) *sourceAddressNlHandle17759 {
	links := newMockNlHandle()
	links.setLink("reth0", true)
	h := &sourceAddressNlHandle17759{
		mockNlHandle: links,
		addresses:    make(map[string][]netlink.Addr),
	}
	if present {
		h.addresses["reth0"] = []netlink.Addr{sourceAddress17759()}
	}
	return h
}

func sourceAddress17759() netlink.Addr {
	return netlink.Addr{
		IPNet: &net.IPNet{
			IP:   net.ParseIP("10.0.0.3"),
			Mask: net.CIDRMask(32, 32),
		},
	}
}

func newDemotionNode(t *testing.T, nodeID int, rg *config.RedundancyGroup, probeFn func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool)) (*Manager, *Monitor) {
	t.Helper()
	cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
	m := NewManager(nodeID, 1)
	m.UpdateConfig(cfg)
	drainEvents(m, 1)
	mon := NewMonitor(m, cfg.RedundancyGroups)
	injectFakeNl(mon)
	setNoDampening(mon)
	mon.probeFn = probeFn
	return m, mon
}

// TestIPMonitorDemotedNodeReleasesFrozenDebt16734 is the va21 survivor
// twin in independent form: node0 measures DOWN while primary (weight
// 0, demoted), the upstream recovers but node0 — now secondary with no
// secondary source — cannot measure, and the frozen debt must release
// so that after the peer is lost node0 promotes. Without the fix node0
// stays secondary at weight 0 forever (no owner).
func TestIPMonitorDemotedNodeReleasesFrozenDebt16734(t *testing.T) {
	reachable := true
	measurable := map[int]bool{0: true, 1: true}
	mkProbe := func(node int) func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
		return func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
			if !measurable[node] {
				return false, false // cannot send from this node: not a measurement
			}
			return reachable, true
		}
	}

	n0, mon0 := newDemotionNode(t, 0, boundNoSecondaryRG(), mkProbe(0))
	n1, mon1 := newDemotionNode(t, 1, boundNoSecondaryRG(), mkProbe(1))
	n0.SetGroupStateForTesting(1, StatePrimary)
	n1.SetGroupStateForTesting(1, StateSecondary)

	// Healthy start: node0 primary at full weight, node1 secondary.
	for range 3 {
		mon0.poll()
		mon1.poll()
	}
	if w := n0.GroupStates()[0].Weight; w != 255 {
		t.Fatalf("healthy primary weight = %d, want 255", w)
	}

	// Upstream outage: node0's probes fail while primary. After the
	// fail threshold it must demote itself (weight 0) — the #15038
	// primary control must keep working.
	reachable = false
	for range 5 {
		mon0.poll()
	}
	if w := n0.GroupStates()[0].Weight; w != 0 {
		t.Fatalf("demoted primary weight = %d, want 0 after measured DOWN", w)
	}
	if st := n0.GroupStates()[0]; len(st.MonitorFails) == 0 {
		t.Fatalf("demoted primary MonitorFails empty, want the ip debt installed")
	}
	// Election demotes it; reflect that role change as a cluster would.
	n0.SetGroupStateForTesting(1, StateSecondary)
	measurable[0] = false // secondary holds no VIP and no secondary address

	// Peer takes over as primary and can measure the (still down) target.
	n1.SetGroupStateForTesting(1, StatePrimary)
	measurable[1] = true
	for range 3 {
		mon1.poll()
	}

	// Upstream recovers. node1 (primary) measures reachable and clears
	// any debt. node0 still cannot measure: its frozen DOWN state must
	// be RELEASED, not left untouched.
	reachable = true
	for range 5 {
		mon0.poll()
		mon1.poll()
	}
	if w := n0.GroupStates()[0].Weight; w != 255 {
		t.Fatalf("recovered demoted node weight = %d, want 255: unmeasurable DOWN state must be released (#16734)", w)
	}
	if st := n0.GroupStates()[0]; len(st.MonitorFails) != 0 {
		t.Fatalf("recovered demoted node MonitorFails = %v, want none (#16734)", st.MonitorFails)
	}

	// Peer loss: the survivor must promote (exactly one owner).
	n0.mu.Lock()
	n0.peerAlive = false
	n0.peerEverSeen = true
	n0.setLocalRGStateLocked(n0.groups[1], StateSecondary)
	n0.electSingleNode()
	n0.mu.Unlock()
	if !n0.IsLocalPrimary(1) {
		t.Fatalf("survivor did not promote after peer loss: state=%s weight=%d (#16734)",
			n0.GroupStates()[0].State, n0.GroupStates()[0].Weight)
	}
}

// TestIPMonitorDemotedGlobalThresholdReleases16734 covers the exact
// config in the issue (global-threshold aggregate mode): frozen debt
// releases for configured-but-uninstalled sources, cleanly confirmed
// missing interfaces, and addresses present only on another interface.
// Link/address lookup errors, including interrupted partial dumps, retain
// the existing debt; no configured secondary source retains #16734 behavior.
func TestIPMonitorDemotedGlobalThresholdReleases16734(t *testing.T) {
	run := func(t *testing.T, withSecondary bool, configureNl func(*sourceAddressNlHandle17759), wantWeight int, wantDebt bool) {
		t.Helper()
		rg := boundNoSecondaryRG()
		if withSecondary {
			rg.IPMonitoring.Targets[0].SecondaryIPAddress = "10.0.0.3"
		}
		cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
		m := NewManager(0, 1)
		m.UpdateConfig(cfg)
		drainEvents(m, 1)
		m.SetGroupStateForTesting(1, StatePrimary)
		mon := NewMonitor(m, cfg.RedundancyGroups)
		nlh := newSourceAddressNlHandle17759(false)
		if configureNl != nil {
			configureNl(nlh)
		}
		mon.nlHandle = nlh
		setNoDampening(mon)

		primary := true
		mon.probeFn = func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
			if primary {
				return false, true // primary measures the outage
			}
			return false, false // secondary cannot send: not completed
		}
		for range 5 {
			mon.poll()
		}
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("withSecondary=%v: weight after measured DOWN = %d, want 0", withSecondary, w)
		}
		if fails := m.GroupStates()[0].MonitorFails; len(fails) == 0 {
			t.Fatalf("withSecondary=%v: measured DOWN installed no debt", withSecondary)
		}

		// Demotion: query behavior now controls whether the existing DOWN
		// debt is released or kept neutral.
		m.SetGroupStateForTesting(1, StateSecondary)
		primary = false
		for range 5 {
			mon.poll()
		}
		if w := m.GroupStates()[0].Weight; w != wantWeight {
			t.Fatalf("withSecondary=%v: weight after unmeasurable probe = %d, want %d", withSecondary, w, wantWeight)
		}
		fails := m.GroupStates()[0].MonitorFails
		if wantDebt && len(fails) == 0 {
			t.Fatalf("withSecondary=%v: DOWN debt was not retained after inconclusive lookup", withSecondary)
		}
		if !wantDebt && len(fails) != 0 {
			t.Fatalf("withSecondary=%v: MonitorFails = %v, want none after confirmed absence", withSecondary, fails)
		}
	}

	t.Run("no-secondary-ip", func(t *testing.T) { run(t, false, nil, 255, false) })
	t.Run("with-secondary-ip-uninstalled", func(t *testing.T) { run(t, true, nil, 255, false) })
	t.Run("with-secondary-ip-interface-missing-clean-link-list", func(t *testing.T) {
		run(t, true, func(nlh *sourceAddressNlHandle17759) {
			nlh.linkByNameErr = netlink.LinkNotFoundError{}
			delete(nlh.mockNlHandle.links, "reth0")
		}, 255, false)
	})
	t.Run("with-secondary-ip-on-different-interface", func(t *testing.T) {
		run(t, true, func(nlh *sourceAddressNlHandle17759) {
			nlh.mockNlHandle.setLink("reth1", true)
			nlh.addresses["reth1"] = []netlink.Addr{sourceAddress17759()}
		}, 255, false)
	})
	t.Run("with-secondary-ip-link-query-fails", func(t *testing.T) {
		run(t, true, func(nlh *sourceAddressNlHandle17759) {
			nlh.linkByNameErr = errors.New("temporary link lookup failure")
		}, 0, true)
	})
	t.Run("with-secondary-ip-link-list-fails", func(t *testing.T) {
		run(t, true, func(nlh *sourceAddressNlHandle17759) {
			nlh.linkByNameErr = netlink.LinkNotFoundError{}
			delete(nlh.mockNlHandle.links, "reth0")
			nlh.linkListErr = errors.New("temporary link dump failure")
		}, 0, true)
	})
	t.Run("with-secondary-ip-interrupted-link-dump", func(t *testing.T) {
		run(t, true, func(nlh *sourceAddressNlHandle17759) {
			nlh.linkByNameErr = netlink.LinkNotFoundError{}
			nlh.mockNlHandle.setLink("reth1", true)
			delete(nlh.mockNlHandle.links, "reth0")
			nlh.linkListErr = netlink.ErrDumpInterrupted
		}, 0, true)
	})
	t.Run("with-secondary-ip-address-query-fails", func(t *testing.T) {
		run(t, true, func(nlh *sourceAddressNlHandle17759) {
			nlh.addressListErr = errors.New("temporary address dump failure")
		}, 0, true)
	})
	t.Run("with-secondary-ip-interrupted-partial-address-dump", func(t *testing.T) {
		run(t, true, func(nlh *sourceAddressNlHandle17759) {
			// The partial dump omits configured 10.0.0.3 but returns
			// another address before reporting interruption.
			nlh.addresses["reth0"] = []netlink.Addr{{
				IPNet: &net.IPNet{
					IP:   net.ParseIP("10.0.0.4"),
					Mask: net.CIDRMask(32, 32),
				},
			}}
			nlh.addressListErr = netlink.ErrDumpInterrupted
		}, 0, true)
	})
}

// TestIPMonitorWrongFamilySecondaryReleasesFrozenDebt18413 covers a tolerant
// v4 target whose configured secondary is installed only as IPv6. That source
// cannot bind probeICMP's udp4 socket and is unmeasurable even when netlink's
// address query fails. The matched-family control remains measurable and keeps
// the #16734 neutral treatment when its probe does not complete.
func TestIPMonitorWrongFamilySecondaryReleasesFrozenDebt18413(t *testing.T) {
	for _, tc := range []struct {
		name           string
		source         string
		addressListErr error
		wantMeasure    bool
		wantWeight     int
		wantDebt       bool
	}{
		{
			name:       "installed IPv6 source for IPv4 target is unmeasurable",
			source:     "2001:db8::3",
			wantWeight: 255,
		},
		{
			name:           "wrong-family source is unmeasurable despite netlink error",
			source:         "2001:db8::3",
			addressListErr: errors.New("temporary address dump failure"),
			wantWeight:     255,
		},
		{
			name:        "installed IPv4 source for IPv4 target remains measurable",
			source:      "10.0.0.3",
			wantMeasure: true,
			wantWeight:  0,
			wantDebt:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rg := boundNoSecondaryRG()
			rg.IPMonitoring.Targets[0].SecondaryIPAddress = tc.source
			cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
			m := NewManager(0, 1)
			m.UpdateConfig(cfg)
			drainEvents(m, 1)
			m.SetGroupStateForTesting(1, StatePrimary)
			mon := NewMonitor(m, cfg.RedundancyGroups)
			nlh := newSourceAddressNlHandle17759(false)
			bits := 128
			if net.ParseIP(tc.source).To4() != nil {
				bits = 32
			}
			nlh.addresses["reth0"] = []netlink.Addr{{
				IPNet: &net.IPNet{
					IP:   net.ParseIP(tc.source),
					Mask: net.CIDRMask(bits, bits),
				},
			}}
			nlh.addressListErr = tc.addressListErr
			mon.nlHandle = nlh
			setNoDampening(mon)

			primary := true
			mon.probeFn = func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
				if primary {
					return false, true // primary measures the outage
				}
				return false, false // secondary probe cannot bind/send
			}
			for range 5 {
				mon.poll()
			}
			if w := m.GroupStates()[0].Weight; w != 0 {
				t.Fatalf("weight after measured DOWN = %d, want 0", w)
			}
			if len(m.GroupStates()[0].MonitorFails) == 0 {
				t.Fatal("measured DOWN installed no election debt")
			}

			m.SetGroupStateForTesting(1, StateSecondary)
			primary = false
			_, _, canMeasure := mon.probeSourceFor(rg, rg.IPMonitoring.Targets[0])
			if canMeasure != tc.wantMeasure {
				t.Fatalf("canMeasure = %v, want %v", canMeasure, tc.wantMeasure)
			}
			for range 5 {
				mon.poll()
			}
			if w := m.GroupStates()[0].Weight; w != tc.wantWeight {
				t.Fatalf("weight after uncompleted probe = %d, want %d", w, tc.wantWeight)
			}
			if gotDebt := len(m.GroupStates()[0].MonitorFails) != 0; gotDebt != tc.wantDebt {
				t.Fatalf("DOWN debt present = %v, want %v", gotDebt, tc.wantDebt)
			}
		})
	}
}

// TestIPMonitorMeasurableAbortStaysNeutral16734 is the guard against
// over-clearing: on a node that CAN measure (primary seeing deadline
// aborts, or a secondary holding a secondary address seeing transient
// not-completed probes), a dampened DOWN state must survive — only the
// genuinely unmeasurable shape releases it. Without the canMeasure
// gate, a flapping cycle deadline would clear real debt and fail open.
func TestIPMonitorMeasurableAbortStaysNeutral16734(t *testing.T) {
	// Primary, measurable, then probes stop completing (deadline/Stop).
	rg := vipBoundRG()
	cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
	m := NewManager(0, 1)
	m.UpdateConfig(cfg)
	drainEvents(m, 1)
	m.SetGroupStateForTesting(1, StatePrimary)
	mon := NewMonitor(m, cfg.RedundancyGroups)
	injectFakeNl(mon)
	setNoDampening(mon)
	completed := true
	mon.probeFn = func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
		if !completed {
			return false, false
		}
		return false, true // measured DOWN
	}
	for range 5 {
		mon.poll()
	}
	if w := m.GroupStates()[0].Weight; w != 0 {
		t.Fatalf("primary measured-DOWN weight = %d, want 0", w)
	}
	completed = false
	for range 5 {
		mon.poll()
	}
	if w := m.GroupStates()[0].Weight; w != 0 {
		t.Fatalf("primary abort weight = %d, want 0: measurable aborts must stay neutral (#16734 guard)", w)
	}

	// Secondary WITH a secondary address, measurable, measures DOWN,
	// then probes stop completing: DOWN must also survive.
	m2 := NewManager(1, 1)
	m2.UpdateConfig(cfg)
	drainEvents(m2, 1)
	m2.SetGroupStateForTesting(1, StateSecondary)
	mon2 := NewMonitor(m2, cfg.RedundancyGroups)
	mon2.nlHandle = newSourceAddressNlHandle17759(true)
	setNoDampening(mon2)
	completed2 := true
	mon2.probeFn = func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
		if !completed2 {
			return false, false
		}
		return false, true
	}
	for range 5 {
		mon2.poll()
	}
	if w := m2.GroupStates()[0].Weight; w != 0 {
		t.Fatalf("secondary-with-address measured-DOWN weight = %d, want 0", w)
	}
	completed2 = false
	for range 5 {
		mon2.poll()
	}
	if w := m2.GroupStates()[0].Weight; w != 0 {
		t.Fatalf("secondary-with-address abort weight = %d, want 0: measurable aborts must stay neutral (#16734 guard)", w)
	}

	// An inconclusive address query still makes the secondary measurable.
	// Turning `present || !verified` into `present` would release this
	// DOWN debt when the later probe aborts.
	m3 := NewManager(1, 1)
	m3.UpdateConfig(cfg)
	drainEvents(m3, 1)
	m3.SetGroupStateForTesting(1, StateSecondary)
	mon3 := NewMonitor(m3, cfg.RedundancyGroups)
	nlh3 := newSourceAddressNlHandle17759(false)
	nlh3.addressListErr = errors.New("temporary address dump failure")
	mon3.nlHandle = nlh3
	setNoDampening(mon3)
	completed3 := true
	mon3.probeFn = func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
		if !completed3 {
			return false, false
		}
		return false, true
	}
	for range 5 {
		mon3.poll()
	}
	if w := m3.GroupStates()[0].Weight; w != 0 {
		t.Fatalf("secondary-with-inconclusive-lookup measured-DOWN weight = %d, want 0", w)
	}
	if len(m3.GroupStates()[0].MonitorFails) == 0 {
		t.Fatalf("secondary-with-inconclusive-lookup measured DOWN installed no debt")
	}
	completed3 = false
	for range 5 {
		mon3.poll()
	}
	if w := m3.GroupStates()[0].Weight; w != 0 {
		t.Fatalf("secondary-with-inconclusive-lookup abort weight = %d, want 0: inconclusive lookup must stay neutral (#16734 guard)", w)
	}
	if len(m3.GroupStates()[0].MonitorFails) == 0 {
		t.Fatalf("secondary-with-inconclusive-lookup abort cleared DOWN debt")
	}
}

// TestIPMonitorBothDemotedRecoverOneOwner16734 covers the second
// production consequence: an outage long enough to demote both nodes.
// Node0 demotes first and becomes unmeasurable (releases its debt);
// node1, now primary, measures DOWN and demotes too. When the upstream
// recovers, node1 re-measures reachable and node0 stays released, so
// the RG ends with weight available to elect exactly one owner instead
// of both nodes pinned at weight 0.
func TestIPMonitorBothDemotedRecoverOneOwner16734(t *testing.T) {
	reachable := false
	measurable := map[int]bool{0: true, 1: false}
	mkProbe := func(node int) func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
		return func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
			if !measurable[node] {
				return false, false
			}
			return reachable, true
		}
	}
	n0, mon0 := newDemotionNode(t, 0, boundNoSecondaryRG(), mkProbe(0))
	n1, mon1 := newDemotionNode(t, 1, boundNoSecondaryRG(), mkProbe(1))
	n0.SetGroupStateForTesting(1, StatePrimary)
	n1.SetGroupStateForTesting(1, StateSecondary)

	// Outage: node0 (primary) measures DOWN and demotes.
	for range 5 {
		mon0.poll()
	}
	if w := n0.GroupStates()[0].Weight; w != 0 {
		t.Fatalf("node0 weight after DOWN = %d, want 0", w)
	}
	n0.SetGroupStateForTesting(1, StateSecondary)
	measurable[0] = false
	// node0 releases while unmeasurable.
	for range 3 {
		mon0.poll()
	}
	if w := n0.GroupStates()[0].Weight; w != 255 {
		t.Fatalf("node0 released weight = %d, want 255 (#16734)", w)
	}

	// Node1 takes over, measures the still-down target, demotes too.
	n1.SetGroupStateForTesting(1, StatePrimary)
	measurable[1] = true
	for range 5 {
		mon1.poll()
	}
	if w := n1.GroupStates()[0].Weight; w != 0 {
		t.Fatalf("node1 weight after DOWN = %d, want 0", w)
	}
	n1.SetGroupStateForTesting(1, StateSecondary)
	measurable[1] = false
	for range 3 {
		mon1.poll()
	}
	if w := n1.GroupStates()[0].Weight; w != 255 {
		t.Fatalf("node1 released weight = %d, want 255 (#16734)", w)
	}

	// Recovery: at least one node must be promotable. Promote node0 as
	// the election winner would and assert exactly one owner results.
	reachable = true
	n0.mu.Lock()
	n0.peerAlive = false
	n0.peerEverSeen = true
	n0.setLocalRGStateLocked(n0.groups[1], StateSecondary)
	n0.electSingleNode()
	n0.mu.Unlock()
	// n1 was pinned secondary by the test and never re-elected (no peer
	// heartbeat models the inter-node election here); what #16734
	// requires is that BOTH nodes recovered promotable weight (neither
	// pinned at 0) and the node that runs single-node election after
	// peer loss actually promotes. The inter-node election that picks
	// exactly one owner from two weight-255 secondaries is the existing
	// election's job (preempt/priority), already covered by the
	// #15038 two-manager test.
	if w := n0.GroupStates()[0].Weight; w != 255 {
		t.Fatalf("node0 weight after both-demoted recovery = %d, want 255 (promotable)", w)
	}
	if w := n1.GroupStates()[0].Weight; w != 255 {
		t.Fatalf("node1 weight after both-demoted recovery = %d, want 255 (promotable)", w)
	}
	if !n0.IsLocalPrimary(1) {
		t.Fatalf("node0 did not promote after peer loss: state=%s weight=%d (#16734)",
			n0.GroupStates()[0].State, n0.GroupStates()[0].Weight)
	}
}

// unboundIPMonitorRG returns an RG whose ip-monitoring target omits
// `interface` (target.Interface == ""), matching the #19218 residual config.
func unboundIPMonitorRG(address string, globalThreshold int) *config.RedundancyGroup {
	return &config.RedundancyGroup{
		ID:             1,
		Preempt:        true,
		NodePriorities: map[int]int{0: 200, 1: 100},
		IPMonitoring: &config.IPMonitoring{
			GlobalWeight:    255,
			GlobalThreshold: globalThreshold,
			Targets: []*config.IPMonitorTarget{
				{Address: address, Weight: 255},
			},
		},
	}
}

func wrapSendtoErr19218(network string, errno syscall.Errno) error {
	return &net.OpError{
		Op:  "write",
		Net: network,
		Err: &os.SyscallError{
			Syscall: "sendto",
			Err:     errno,
		},
	}
}

// cancelOnWriteICMPConn19218 cancels ctx inside WriteTo and returns err,
// exercising the ctx.Err() != nil check before non-primary unmeasurable
// classification in probeICMPResult.
type cancelOnWriteICMPConn19218 struct {
	cancel context.CancelFunc
	err    error
}

func (c *cancelOnWriteICMPConn19218) WriteTo(_ []byte, _ net.Addr) (int, error) {
	if c.cancel != nil {
		c.cancel()
	}
	return 0, c.err
}
func (c *cancelOnWriteICMPConn19218) ReadFrom(_ []byte) (int, net.Addr, error) { return 0, nil, c.err }
func (c *cancelOnWriteICMPConn19218) SetReadDeadline(time.Time) error          { return nil }
func (c *cancelOnWriteICMPConn19218) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: 0xbf}
}
func (c *cancelOnWriteICMPConn19218) Close() error { return nil }

// blockingReadICMPConn19218 succeeds on WriteTo and blocks in ReadFrom until
// Close() is invoked (modeling a real socket cancelled by cycle deadline or
// Stop while awaiting an ICMP echo reply).
type blockingReadICMPConn19218 struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newBlockingReadICMPConn19218() *blockingReadICMPConn19218 {
	return &blockingReadICMPConn19218{closed: make(chan struct{})}
}

func (c *blockingReadICMPConn19218) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (c *blockingReadICMPConn19218) ReadFrom(_ []byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}
func (c *blockingReadICMPConn19218) SetReadDeadline(time.Time) error { return nil }
func (c *blockingReadICMPConn19218) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: 0xbf}
}
func (c *blockingReadICMPConn19218) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

// TestIPMonitorUnboundDemotedReleasesFrozenDebt19218 exercises the exact
// #19218 residual via the real probeICMP path for both IPv4 (udp4) and IPv6
// (udp6) unbound targets (Interface == ""): measured DOWN while primary
// demotes the node to weight 0; once secondary without a RETH VIP/connected
// route (WriteTo fails with any allowlisted routing/source-absence errno —
// ENETUNREACH, EHOSTUNREACH, EINVAL on RTN_BLACKHOLE, or EADDRNOTAVAIL), the
// demoted node holds its DOWN debt through the dampening hold-down window
// (oscillation / failback guard) and then releases it so weight returns to
// 255 and peer loss promotes the survivor instead of leaving the RG ownerless.
func TestIPMonitorUnboundDemotedReleasesFrozenDebt19218(t *testing.T) {
	for _, tc := range []struct {
		name            string
		address         string
		wantNetwork     string
		v6              bool
		globalThreshold int
		writeErr        error
	}{
		{
			name:            "v4 global-threshold ENETUNREACH after RETH VIP loss",
			address:         "10.0.0.1",
			wantNetwork:     "udp4",
			globalThreshold: 255,
			writeErr:        wrapSendtoErr19218("udp4", syscall.ENETUNREACH),
		},
		{
			name:            "v4 global-threshold EINVAL on cluster Null0 blackhole",
			address:         "10.0.0.1",
			wantNetwork:     "udp4",
			globalThreshold: 255,
			writeErr:        wrapSendtoErr19218("udp4", syscall.EINVAL),
		},
		{
			name:            "v4 independent-mode wrapped EHOSTUNREACH",
			address:         "10.0.0.1",
			wantNetwork:     "udp4",
			globalThreshold: 0,
			writeErr:        wrapSendtoErr19218("udp4", syscall.EHOSTUNREACH),
		},
		{
			name:            "v4 global-threshold wrapped EADDRNOTAVAIL after VIP loss",
			address:         "10.0.0.1",
			wantNetwork:     "udp4",
			globalThreshold: 255,
			writeErr:        wrapSendtoErr19218("udp4", syscall.EADDRNOTAVAIL),
		},
		{
			name:            "v6 udp6 unbound wrapped ENETUNREACH",
			address:         "2001:db8::1",
			wantNetwork:     "udp6",
			v6:              true,
			globalThreshold: 255,
			writeErr:        wrapSendtoErr19218("udp6", syscall.ENETUNREACH),
		},
		{
			name:            "v6 udp6 unbound wrapped EADDRNOTAVAIL",
			address:         "2001:db8::1",
			wantNetwork:     "udp6",
			v6:              true,
			globalThreshold: 255,
			writeErr:        wrapSendtoErr19218("udp6", syscall.EADDRNOTAVAIL),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rg := unboundIPMonitorRG(tc.address, tc.globalThreshold)
			cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
			m := NewManager(0, 1)
			m.UpdateConfig(cfg)
			drainEvents(m, 1)
			m.SetGroupStateForTesting(1, StatePrimary)

			now := time.Now()
			mon := NewMonitor(m, cfg.RedundancyGroups)
			injectFakeNl(mon)
			mon.FailThreshold = 3
			mon.PassThreshold = 3
			mon.HoldDown = 5 * time.Second
			mon.nowFunc = func() time.Time { return now }

			// Phase 1: primary measures target unreachable via real probeICMP
			// (WriteTo succeeds, ReadFrom times out -> completed failure).
			var dialMu sync.Mutex
			dialMode := "timeout"
			var gotNetwork, gotSrc string
			mon.icmpDialer = func(network, src string) (icmpConn, error) {
				dialMu.Lock()
				mode := dialMode
				gotNetwork = network
				gotSrc = src
				dialMu.Unlock()
				switch mode {
				case "timeout":
					return &mockICMPConn{reachable: false, v6: tc.v6}, nil
				case "writefail":
					return &writeFailICMPConn{err: tc.writeErr}, nil
				default:
					return &mockICMPConn{reachable: true, v6: tc.v6}, nil
				}
			}

			// 3 completed failures while primary -> weight 0.
			for range 3 {
				now = now.Add(time.Second)
				mon.poll()
			}
			if w := m.GroupStates()[0].Weight; w != 0 {
				t.Fatalf("primary weight after 3 completed failures = %d, want 0", w)
			}
			if fails := m.GroupStates()[0].MonitorFails; len(fails) == 0 {
				t.Fatalf("primary MonitorFails empty after measured DOWN")
			}

			// Phase 2: node demotes to secondary and loses RETH VIPs / route.
			m.SetGroupStateForTesting(1, StateSecondary)
			dialMu.Lock()
			dialMode = "writefail"
			dialMu.Unlock()

			// Within the hold-down window (e.g., +1s and +4s after demotion),
			// the oscillation guard must keep the DOWN debt installed so a
			// higher-priority preempt node cannot immediately bounce back on
			// the next 1s tick.
			for _, step := range []time.Duration{1 * time.Second, 3 * time.Second} {
				now = now.Add(step)
				mon.poll()
				if w := m.GroupStates()[0].Weight; w != 0 {
					t.Fatalf("demoted secondary weight during hold-down = %d, want 0 (hold-down guard)", w)
				}
				if fails := m.GroupStates()[0].MonitorFails; len(fails) == 0 {
					t.Fatalf("demoted secondary cleared MonitorFails during hold-down")
				}
			}

			// Phase 3: once hold-down has elapsed (>5s after DOWN transition),
			// the unsendable unbound probe releases the frozen DOWN debt.
			now = now.Add(2 * time.Second) // +6s total > 5s HoldDown
			mon.poll()
			dialMu.Lock()
			netUsed, srcUsed := gotNetwork, gotSrc
			dialMu.Unlock()
			if netUsed != tc.wantNetwork || srcUsed != "" {
				t.Fatalf("secondary dialer saw (network=%q, src=%q), want (%q, \"\")", netUsed, srcUsed, tc.wantNetwork)
			}
			if w := m.GroupStates()[0].Weight; w != 255 {
				t.Fatalf("demoted secondary weight after hold-down = %d, want 255: unsendable unbound target must release frozen DOWN debt (#19218)", w)
			}
			if fails := m.GroupStates()[0].MonitorFails; len(fails) != 0 {
				t.Fatalf("demoted secondary MonitorFails = %v, want none after release (#19218)", fails)
			}

			// Phase 4: peer loss -> survivor promotes cleanly instead of
			// staying ownerless at weight 0.
			m.mu.Lock()
			m.peerAlive = false
			m.peerEverSeen = true
			m.setLocalRGStateLocked(m.groups[1], StateSecondary)
			m.electSingleNode()
			m.mu.Unlock()
			if !m.IsLocalPrimary(1) {
				t.Fatalf("survivor did not promote after peer loss: state=%s weight=%d (#19218)",
					m.GroupStates()[0].State, m.GroupStates()[0].Weight)
			}
		})
	}
}

// TestIPMonitorUnboundSecondaryGuards19218 verifies that #19218 fails closed
// and does not over-clear real DOWN debt on unbound targets or break
// bound-target / primary semantics:
//   - independently routable secondary (WriteTo succeeds, ReadFrom times out)
//     keeps weight 0 until the target genuinely replies;
//   - cycle-deadline abort (ctx.Err() != nil) on a demoted secondary stays
//     neutral and retains weight 0;
//   - cancelled ctx during WriteTo returning ENETUNREACH stays neutral
//     (unmeasurable=false);
//   - dialer error (OS socket failure on 0.0.0.0) stays neutral;
//   - all non-allowlisted WriteTo errors (EPERM, EACCES, EMSGSIZE, ENETDOWN,
//     ENOBUFS, ENOMEM, EAGAIN, EWOULDBLOCK, EINTR, net.ErrClosed, unrecognized
//     synthetic errors) stay neutral;
//   - primary seeing WriteTo failure still treats it as a completed failure;
//   - bound target with an installed secondary-ip-address seeing a WriteTo
//     error keeps the #16734/#17759 neutral contract.
func TestIPMonitorUnboundSecondaryGuards19218(t *testing.T) {
	setupDemotedUnbound := func(t *testing.T) (*Manager, *Monitor, *time.Time) {
		t.Helper()
		rg := unboundIPMonitorRG("10.0.0.1", 255)
		cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
		m := NewManager(0, 1)
		m.UpdateConfig(cfg)
		drainEvents(m, 1)
		m.SetGroupStateForTesting(1, StatePrimary)

		now := time.Now()
		mon := NewMonitor(m, cfg.RedundancyGroups)
		injectFakeNl(mon)
		mon.FailThreshold = 1
		mon.PassThreshold = 1
		mon.HoldDown = 5 * time.Second
		mon.nowFunc = func() time.Time { return now }
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			return &mockICMPConn{reachable: false}, nil
		}

		now = now.Add(time.Second)
		mon.poll()
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("setup: primary weight after DOWN = %d, want 0", w)
		}
		m.SetGroupStateForTesting(1, StateSecondary)
		// Advance past hold-down so any over-clearing would trigger immediately.
		now = now.Add(10 * time.Second)
		return m, mon, &now
	}

	t.Run("independently-routable secondary stays down until target recovers", func(t *testing.T) {
		m, mon, now := setupDemotedUnbound(t)
		reachable := false
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			return &mockICMPConn{reachable: reachable}, nil
		}

		*now = now.Add(time.Second)
		mon.poll()
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("routable secondary weight while target still down = %d, want 0", w)
		}

		reachable = true
		*now = now.Add(time.Second)
		mon.poll()
		if w := m.GroupStates()[0].Weight; w != 255 {
			t.Fatalf("routable secondary weight after target replies = %d, want 255", w)
		}
	})

	t.Run("cycle-deadline abort on unbound secondary stays neutral", func(t *testing.T) {
		m, mon, now := setupDemotedUnbound(t)
		mon.IPMonitorCycleTimeout = 30 * time.Millisecond
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			return newBlockingReadICMPConn19218(), nil
		}

		*now = now.Add(time.Second)
		mon.poll()
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("weight after cycle-deadline abort = %d, want 0 (must stay neutral)", w)
		}
	})

	t.Run("cancelled ctx during WriteTo ENETUNREACH stays neutral", func(t *testing.T) {
		m, mon, now := setupDemotedUnbound(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			return &cancelOnWriteICMPConn19218{
				cancel: cancel,
				err:    wrapSendtoErr19218("udp4", syscall.ENETUNREACH),
			}, nil
		}

		// Direct probeICMPResult assertion: ctx cancellation takes precedence
		// over ENETUNREACH and returns unmeasurable=false.
		task := ipProbeTask{
			target:     &config.IPMonitorTarget{Address: "10.0.0.1", Weight: 255},
			rgID:       1,
			canMeasure: true,
		}
		res := mon.probeICMPResult(ctx, task)
		if res.completed || res.unmeasurable {
			t.Fatalf("probeICMPResult with cancelled ctx = %+v, want {completed:false, unmeasurable:false}", res)
		}

		// Full pollCycle assertion with a fresh context cancelled inside WriteTo.
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			return &cancelOnWriteICMPConn19218{
				cancel: cancel2,
				err:    wrapSendtoErr19218("udp4", syscall.ENETUNREACH),
			}, nil
		}
		*now = now.Add(time.Second)
		mon.pollCycle(ctx2)
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("weight after cancelled WriteTo ENETUNREACH = %d, want 0 (must stay neutral)", w)
		}
	})

	t.Run("dialer error on unbound secondary stays neutral", func(t *testing.T) {
		m, mon, now := setupDemotedUnbound(t)
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			return nil, syscall.EMFILE
		}

		*now = now.Add(time.Second)
		mon.poll()
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("weight after dialer error = %d, want 0 (must stay neutral)", w)
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"EPERM", wrapSendtoErr19218("udp4", syscall.EPERM)},
		{"EACCES", wrapSendtoErr19218("udp4", syscall.EACCES)},
		{"EMSGSIZE", wrapSendtoErr19218("udp4", syscall.EMSGSIZE)},
		{"ENETDOWN", wrapSendtoErr19218("udp4", syscall.ENETDOWN)},
		{"wrapped_ENOBUFS", wrapSendtoErr19218("udp4", syscall.ENOBUFS)},
		{"ENOMEM", syscall.ENOMEM},
		{"EAGAIN", syscall.EAGAIN},
		{"EWOULDBLOCK", syscall.EWOULDBLOCK},
		{"EINTR", syscall.EINTR},
		{"ErrClosed", net.ErrClosed},
		{"unrecognized_synthetic", errors.New("sendto: network is unreachable")},
	} {
		t.Run("non-allowlisted WriteTo "+tc.name+" stays neutral", func(t *testing.T) {
			m, mon, now := setupDemotedUnbound(t)
			mon.icmpDialer = func(network, src string) (icmpConn, error) {
				return &writeFailICMPConn{err: tc.err}, nil
			}

			*now = now.Add(time.Second)
			mon.poll()
			if w := m.GroupStates()[0].Weight; w != 0 {
				t.Fatalf("weight after non-allowlisted WriteTo %s = %d, want 0 (must fail closed and stay neutral)", tc.name, w)
			}
		})
	}

	t.Run("primary WriteTo failure on unbound target still demotes and stays down", func(t *testing.T) {
		// Use a partial weight (100) so the node remains StatePrimary after
		// measuring DOWN (weight 155 > 0), verifying that a node which IS
		// still primary never treats WriteTo failures as unmeasurable.
		rg := &config.RedundancyGroup{
			ID:             1,
			Preempt:        true,
			NodePriorities: map[int]int{0: 200, 1: 100},
			IPMonitoring: &config.IPMonitoring{
				GlobalWeight:    100,
				GlobalThreshold: 100,
				Targets: []*config.IPMonitorTarget{
					{Address: "10.0.0.1", Weight: 100},
				},
			},
		}
		cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
		m := NewManager(0, 1)
		m.UpdateConfig(cfg)
		drainEvents(m, 1)
		m.SetGroupStateForTesting(1, StatePrimary)

		now := time.Now()
		mon := NewMonitor(m, cfg.RedundancyGroups)
		injectFakeNl(mon)
		mon.FailThreshold = 1
		mon.PassThreshold = 1
		mon.HoldDown = 5 * time.Second
		mon.nowFunc = func() time.Time { return now }
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			return &writeFailICMPConn{err: syscall.ENETUNREACH}, nil
		}

		now = now.Add(time.Second)
		mon.poll()
		if !m.IsLocalPrimary(1) {
			t.Fatalf("expected node to remain primary after partial weight deduction")
		}
		if w := m.GroupStates()[0].Weight; w != 155 {
			t.Fatalf("primary weight after WriteTo failure = %d, want 155", w)
		}
		now = now.Add(10 * time.Second)
		mon.poll()
		if w := m.GroupStates()[0].Weight; w != 155 {
			t.Fatalf("primary weight after hold-down with WriteTo failure = %d, want 155 (primary must never release)", w)
		}
	})

	t.Run("bound target with installed secondary keeps #16734 neutral contract on WriteTo error", func(t *testing.T) {
		rg := vipBoundRG()
		cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
		m := NewManager(1, 1)
		m.UpdateConfig(cfg)
		drainEvents(m, 1)
		m.SetGroupStateForTesting(1, StatePrimary)

		now := time.Now()
		mon := NewMonitor(m, cfg.RedundancyGroups)
		mon.nlHandle = newSourceAddressNlHandle17759(true)
		mon.FailThreshold = 1
		mon.PassThreshold = 1
		mon.HoldDown = 5 * time.Second
		mon.nowFunc = func() time.Time { return now }
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			return &mockICMPConn{reachable: false}, nil
		}

		now = now.Add(time.Second)
		mon.poll()
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("primary weight = %d, want 0", w)
		}

		m.SetGroupStateForTesting(1, StateSecondary)
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			return &writeFailICMPConn{err: syscall.ENETUNREACH}, nil
		}
		now = now.Add(10 * time.Second)
		mon.poll()
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("bound secondary with installed source weight = %d, want 0 (must keep #16734/#17759 neutral contract)", w)
		}
	})
}
