package userspace

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/forwarding"
)

func sampleForwardingProgram19652() forwarding.ProgramDataplaneSpec {
	return forwarding.ProgramDataplaneSpec{
		Groups: []forwarding.GroupDataplaneSpec{
			{
				Name:         "isp-egress",
				FallbackDrop: true,
				Gated:        true,
				Members: []forwarding.MemberDataplaneSpec{
					{
						ID:        1,
						Name:      "isp-a",
						NextHop:   "198.51.100.1",
						Interface: "ge-0/0/1.100",
						Weight:    100,
						Live:      true,
						Eligible:  true,
						EligTab:   0,
						EligBit:   1,
					},
					{
						ID:        2,
						Name:      "isp-b",
						Interface: "ge-0/0/2",
						Weight:    50,
						Live:      true,
						Eligible:  true,
						EligTab:   2,
						EligBit:   2,
					},
				},
			},
		},
		Policies: []forwarding.PolicyDataplaneSpec{
			{
				Name:       "lan-steer",
				Interfaces: []string{"ge-0/0/0.10"},
				Terms: []forwarding.TermDataplaneSpec{
					{
						Name:        "web",
						SrcPrefixes: []string{"10.10.0.0/16"},
						DstPrefixes: []string{"0.0.0.0/0"},
						Protocols:   []uint8{6},
						DstPorts:    []forwarding.PortRange{{Min: 443, Max: 443}},
						AppIDs:      []uint32{42},
						GroupIndex:  0,
					},
				},
			},
		},
	}
}

// TestForwardingGroupsReplayAfterHelperRestart19652 pins #19652:
//  1. Committed forwarding-group program and BGP/BMP eligibility tables are
//     cached by generation on Manager.
//  2. When the helper crashes/restarts with no concurrent commit, link event,
//     or BMP publication, acked generations reset and nothing is pushed before
//     apply_snapshot resolves interface names.
//  3. Once syncSnapshotLocked publishes apply_snapshot to the replacement
//     helper, all cached eligibility tables replay first (in ascending table
//     order) followed by forwarding_groups_install with the exact committed
//     program.
func TestForwardingGroupsReplayAfterHelperRestart19652(t *testing.T) {
	var events []string
	var replayedProgram *ForwardingGroupsInstallRequest
	var replayedEligTables []uint8

	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: 4242}}
	m.publishedSnapshot = 1
	m.lastSnapshot = &ConfigSnapshot{Generation: 1}
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		switch req.Type {
		case "ping":
			if status != nil {
				status.PID = 5252
				status.ConfigSnapshotProtocolVersion = ProtocolVersion
			}
			return nil
		case "apply_snapshot":
			events = append(events, req.Type)
			if status != nil {
				status.PID = 5252
				status.ConfigSnapshotProtocolVersion = ProtocolVersion
				status.LastSnapshotGeneration = req.Snapshot.Generation
			}
		case "forwarding_groups_elig":
			events = append(events, req.Type)
			if req.ForwardingGroupsElig != nil {
				replayedEligTables = append(replayedEligTables, req.ForwardingGroupsElig.TableID)
			}
		case "forwarding_groups_install":
			events = append(events, req.Type)
			replayedProgram = req.ForwardingGroupsInstall
		}
		return nil
	}

	pfx0 := netip.MustParsePrefix("203.0.113.0/24")
	pfx2 := netip.MustParsePrefix("198.51.100.0/24")
	if err := m.UpdateForwardingGroupsElig(2, forwarding.EligFresh, []forwarding.EligPrefixEntry{
		{Prefix: pfx2, Mask: 0x2},
	}); err != nil {
		t.Fatalf("initial UpdateForwardingGroupsElig(2): %v", err)
	}
	if err := m.UpdateForwardingGroupsElig(0, forwarding.EligFresh, []forwarding.EligPrefixEntry{
		{Prefix: pfx0, Mask: 0x1},
	}); err != nil {
		t.Fatalf("initial UpdateForwardingGroupsElig(0): %v", err)
	}
	if err := m.InstallForwardingGroups(sampleForwardingProgram19652()); err != nil {
		t.Fatalf("initial InstallForwardingGroups: %v", err)
	}

	des, ack, progPend, eligPend := m.ForwardingGroupsSyncGenerations()
	if des != 1 || ack != 1 || progPend || eligPend != 0 {
		t.Fatalf("after initial install: desired=%d acked=%d progPend=%v eligPend=%d, want 1/1/false/0",
			des, ack, progPend, eligPend)
	}

	// Simulate an automatic helper crash + restart with zero commits or events.
	events = nil
	replayedProgram = nil
	replayedEligTables = nil

	m.mu.Lock()
	m.resetAfterHelperGoneLocked()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: 5252}}
	m.resetForwardingGroupsHelperAckLocked()
	// Attempting replay before apply_snapshot must wait for interface resolution.
	m.replayPendingForwardingGroupsLocked()
	m.mu.Unlock()

	if len(events) != 0 {
		t.Fatalf("expected zero forwarding-group RPCs before apply_snapshot, got %v", events)
	}
	des, ack, progPend, eligPend = m.ForwardingGroupsSyncGenerations()
	if des != 1 || ack != 0 || !progPend || eligPend != 2 {
		t.Fatalf("after restart reset: desired=%d acked=%d progPend=%v eligPend=%d, want 1/0/true/2",
			des, ack, progPend, eligPend)
	}

	// Replacement helper receives apply_snapshot -> must replay elig(0), elig(2),
	// then forwarding_groups_install even if post-publish BPF map sync is absent.
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()

	wantEvents := []string{
		"apply_snapshot",
		"forwarding_groups_elig",
		"forwarding_groups_elig",
		"forwarding_groups_install",
	}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("post-restart RPC order = %v, want %v", events, wantEvents)
	}
	if !reflect.DeepEqual(replayedEligTables, []uint8{0, 2}) {
		t.Fatalf("replayed elig table order = %v, want [0 2]", replayedEligTables)
	}
	if replayedProgram == nil || len(replayedProgram.Groups) != 1 || len(replayedProgram.Policies) != 1 {
		t.Fatalf("replayed program = %+v, want 1 group and 1 policy", replayedProgram)
	}
	if got := replayedProgram.Groups[0].Name; got != "isp-egress" {
		t.Fatalf("replayed group name = %q, want isp-egress", got)
	}
	if !replayedProgram.Groups[0].FallbackDrop || !replayedProgram.Groups[0].Gated {
		t.Fatalf("replayed group flags lost: %+v", replayedProgram.Groups[0])
	}
	if !reflect.DeepEqual(replayedProgram.Policies[0].Interfaces, []string{"ge-0/0/0.10"}) {
		t.Fatalf("replayed policy interfaces = %v, want [ge-0/0/0.10]", replayedProgram.Policies[0].Interfaces)
	}
	if !reflect.DeepEqual(replayedProgram.Policies[0].Terms[0].AppIDs, []uint32{42}) {
		t.Fatalf("replayed term app_ids = %v, want [42]", replayedProgram.Policies[0].Terms[0].AppIDs)
	}

	des, ack, progPend, eligPend = m.ForwardingGroupsSyncGenerations()
	if des != 1 || ack != 1 || progPend || eligPend != 0 {
		t.Fatalf("after post-restart replay: desired=%d acked=%d progPend=%v eligPend=%d, want 1/1/false/0",
			des, ack, progPend, eligPend)
	}

	// Steady-state status tick must be a no-op once converged.
	events = nil
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if len(events) != 0 {
		t.Fatalf("expected zero steady-state RPCs after convergence, got %v", events)
	}
}

// TestForwardingGroupsRetryDebtOnFailedReplay19652 pins #19652 retry debt:
// transient RPC failures during post-restart replay retain pending bits until
// subsequent status ticks succeed, and a failed eligibility replay prevents
// prematurely activating the forwarding program before eligibility is installed.
func TestForwardingGroupsRetryDebtOnFailedReplay19652(t *testing.T) {
	failElig := 1
	failInstall := 1
	var events []string

	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: 4242}}
	m.publishedSnapshot = 1
	m.lastSnapshot = &ConfigSnapshot{Generation: 1}
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		switch req.Type {
		case "ping":
			if status != nil {
				status.PID = 6262
				status.ConfigSnapshotProtocolVersion = ProtocolVersion
			}
			return nil
		case "apply_snapshot":
			events = append(events, req.Type)
			if status != nil {
				status.PID = 6262
				status.ConfigSnapshotProtocolVersion = ProtocolVersion
				status.LastSnapshotGeneration = req.Snapshot.Generation
			}
		case "forwarding_groups_elig":
			events = append(events, req.Type)
			if failElig > 0 {
				failElig--
				return errors.New("transient elig socket timeout")
			}
		case "forwarding_groups_install":
			events = append(events, req.Type)
			if failInstall > 0 {
				failInstall--
				return errors.New("transient install socket timeout")
			}
		}
		return nil
	}

	// Install initially (temporarily disable failures).
	failElig, failInstall = 0, 0
	if err := m.UpdateForwardingGroupsElig(0, forwarding.EligFresh, []forwarding.EligPrefixEntry{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Mask: 1},
	}); err != nil {
		t.Fatalf("initial elig: %v", err)
	}
	if err := m.InstallForwardingGroups(sampleForwardingProgram19652()); err != nil {
		t.Fatalf("initial install: %v", err)
	}

	// Simulate restart with 1 transient elig failure and 1 transient install failure.
	events = nil
	failElig, failInstall = 1, 1
	m.mu.Lock()
	m.resetAfterHelperGoneLocked()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: 6262}}
	m.resetForwardingGroupsHelperAckLocked()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()

	// Tick 1: apply_snapshot succeeded, elig failed -> program must NOT be pushed yet.
	if !reflect.DeepEqual(events, []string{"apply_snapshot", "forwarding_groups_elig"}) {
		t.Fatalf("tick 1 events = %v, want [apply_snapshot forwarding_groups_elig]", events)
	}
	des, ack, progPend, eligPend := m.ForwardingGroupsSyncGenerations()
	if des != 1 || ack != 0 || !progPend || eligPend != 1 {
		t.Fatalf("after tick 1 failure: desired=%d acked=%d progPend=%v eligPend=%d, want 1/0/true/1",
			des, ack, progPend, eligPend)
	}

	// Tick 2: elig succeeds, install fails -> elig converges, program stays pending.
	events = nil
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if !reflect.DeepEqual(events, []string{"forwarding_groups_elig", "forwarding_groups_install"}) {
		t.Fatalf("tick 2 events = %v, want [forwarding_groups_elig forwarding_groups_install]", events)
	}
	des, ack, progPend, eligPend = m.ForwardingGroupsSyncGenerations()
	if des != 1 || ack != 0 || !progPend || eligPend != 0 {
		t.Fatalf("after tick 2 failure: desired=%d acked=%d progPend=%v eligPend=%d, want 1/0/true/0",
			des, ack, progPend, eligPend)
	}

	// Tick 3: only forwarding_groups_install retries and converges.
	events = nil
	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if !reflect.DeepEqual(events, []string{"forwarding_groups_install"}) {
		t.Fatalf("tick 3 events = %v, want [forwarding_groups_install]", events)
	}
	des, ack, progPend, eligPend = m.ForwardingGroupsSyncGenerations()
	if des != 1 || ack != 1 || progPend || eligPend != 0 {
		t.Fatalf("after tick 3 convergence: desired=%d acked=%d progPend=%v eligPend=%d, want 1/1/false/0",
			des, ack, progPend, eligPend)
	}
}

// TestForwardingGroupsDeferredBeforeHelperReady19652 pins caching when
// forwarding groups and eligibility are configured before the helper has
// published its first snapshot.
func TestForwardingGroupsDeferredBeforeHelperReady19652(t *testing.T) {
	var events []string
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: 7272}}
	m.publishedSnapshot = 0
	m.lastSnapshot = &ConfigSnapshot{Generation: 1}
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		switch req.Type {
		case "ping":
			if status != nil {
				status.PID = 7272
				status.ConfigSnapshotProtocolVersion = ProtocolVersion
			}
			return nil
		case "apply_snapshot":
			events = append(events, req.Type)
			if status != nil {
				status.PID = 7272
				status.ConfigSnapshotProtocolVersion = ProtocolVersion
				status.LastSnapshotGeneration = req.Snapshot.Generation
			}
		case "forwarding_groups_elig", "forwarding_groups_install":
			events = append(events, req.Type)
		}
		return nil
	}

	if err := m.InstallForwardingGroups(sampleForwardingProgram19652()); err != nil {
		t.Fatalf("InstallForwardingGroups before snapshot: %v", err)
	}
	if err := m.UpdateForwardingGroupsElig(1, forwarding.EligStale, []forwarding.EligPrefixEntry{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Mask: 0x4},
	}); err != nil {
		t.Fatalf("UpdateForwardingGroupsElig before snapshot: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("expected deferred RPCs before snapshot publish, got %v", events)
	}

	m.mu.Lock()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()

	want := []string{"apply_snapshot", "forwarding_groups_elig", "forwarding_groups_install"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("initial publish replay order = %v, want %v", events, want)
	}
	des, ack, progPend, eligPend := m.ForwardingGroupsSyncGenerations()
	if des != 1 || ack != 1 || progPend || eligPend != 0 {
		t.Fatalf("after initial publish replay: desired=%d acked=%d progPend=%v eligPend=%d, want 1/1/false/0",
			des, ack, progPend, eligPend)
	}
}

// TestForwardingGroupsDirectInstallFlushesEligAndEmptyProgramClearsCache19652 pins #19652:
//  1. A direct InstallForwardingGroups call flushes pending eligibility debt
//     before dispatching forwarding_groups_install, and aborts without sending
//     install if eligibility replay fails.
//  2. Acknowledging an empty program clears hasProgram so subsequent restarts
//     do not replay spurious empty forwarding_groups_install RPCs.
func TestForwardingGroupsDirectInstallFlushesEligAndEmptyProgramClearsCache19652(t *testing.T) {
	failElig := 1
	var events []string
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: 8282}}
	m.publishedSnapshot = 1
	m.lastSnapshot = &ConfigSnapshot{Generation: 1}
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		switch req.Type {
		case "ping":
			if status != nil {
				status.PID = 8282
				status.ConfigSnapshotProtocolVersion = ProtocolVersion
			}
			return nil
		case "apply_snapshot":
			events = append(events, req.Type)
			if status != nil {
				status.PID = 8282
				status.ConfigSnapshotProtocolVersion = ProtocolVersion
				status.LastSnapshotGeneration = req.Snapshot.Generation
			}
		case "forwarding_groups_elig":
			events = append(events, req.Type)
			if failElig > 0 {
				failElig--
				return errors.New("transient elig failure")
			}
		case "forwarding_groups_install":
			events = append(events, req.Type)
		}
		return nil
	}

	// Step 1: elig update fails transiently -> leaves elig pending debt.
	if err := m.UpdateForwardingGroupsElig(0, forwarding.EligFresh, []forwarding.EligPrefixEntry{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Mask: 1},
	}); err == nil {
		t.Fatal("expected initial elig RPC to fail")
	}

	// Step 2: direct InstallForwardingGroups flushes elig FIRST, then sends install.
	events = nil
	if err := m.InstallForwardingGroups(sampleForwardingProgram19652()); err != nil {
		t.Fatalf("InstallForwardingGroups: %v", err)
	}
	if !reflect.DeepEqual(events, []string{"forwarding_groups_elig", "forwarding_groups_install"}) {
		t.Fatalf("direct InstallForwardingGroups order = %v, want [forwarding_groups_elig forwarding_groups_install]", events)
	}

	// Step 3: clearing forwarding groups with an empty spec clears hasProgram
	// once acked so a later restart does NOT replay an empty install.
	events = nil
	if err := m.InstallForwardingGroups(forwarding.ProgramDataplaneSpec{}); err != nil {
		t.Fatalf("empty InstallForwardingGroups: %v", err)
	}
	if !reflect.DeepEqual(events, []string{"forwarding_groups_install"}) {
		t.Fatalf("empty install events = %v, want [forwarding_groups_install]", events)
	}
	events = nil
	m.mu.Lock()
	m.resetAfterHelperGoneLocked()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: 9292}}
	m.resetForwardingGroupsHelperAckLocked()
	_ = m.syncSnapshotLocked()
	m.mu.Unlock()
	if !reflect.DeepEqual(events, []string{"apply_snapshot", "forwarding_groups_elig"}) {
		t.Fatalf("post-clear restart events = %v, want [apply_snapshot forwarding_groups_elig] (no empty install)", events)
	}
}
