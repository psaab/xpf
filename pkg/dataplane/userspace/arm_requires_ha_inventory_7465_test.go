package userspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// arm_requires_ha_inventory_7465_test.go pins the #7465 gate: a chassis-cluster
// helper must not be ARMED before it has been sent an HA inventory.
//
// Why the window exists at all — arming and inventory publication are
// INDEPENDENT. desiredForwardingArmedLocked never reads the helper's HA state;
// on a clustered node it returns true whenever any RG with ID>0 is configured.
// The 1 Hz status poll calls syncDesiredForwardingStateLocked unconditionally
// while the HA publish above it is gated on an active signature, a 2s
// post-activation hold and a 5s throttle. So a helper holding a snapshot but no
// inventory gets armed, and the Rust per-packet gate reads an empty ha_state as
// "not clustered" and delivers LocalDelivery traffic ungated.
//
// It is reachable because an ORDINARY apply failure does not disarm or stop the
// helper (#5679): the daemon records a deferred commit error and continues, and
// compileErrorMustAbortApply is true only for the required-protocol gate.
//
// NOTE TO ANYONE EXTENDING THIS FILE: no cell here creates a real BPF map, and
// that is deliberate. ebpf.NewMap fails on a host without MEMLOCK headroom
// ("operation not permitted"), so a map-backed cell SKIPS and `go test` still
// prints `ok` — a skipped cell is indistinguishable from a passing one in
// aggregate output, so the property would be asserted by a test that never ran.
// Every cell below asserts on manager state and executes unconditionally. If you
// need a map-backed property, put it beside
// TestHAMapsDeclaredAsFullArrays7465 in pkg/dataplane, where the load-bearing
// assertion is on the DECLARATION and the map-backed half is explicitly a bonus.

// newArmGateManager7465 builds the minimum Manager the arm path reads. No helper
// process is contacted: every cell here stops at the gate, which sits before any
// request, and m.proc is present only because the arm path requires a live
// process to consider sending anything.
func newArmGateManager7465(t *testing.T, clustered bool) *Manager {
	t.Helper()
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	// The gate sits behind a ForwardingSupported check; without this the call
	// returns early and a cell would pass without ever reaching the gate.
	m.lastStatus.Capabilities.ForwardingSupported = true
	// Currently disarmed, so `desired != current` and the arm direction is live.
	m.lastStatus.ForwardingArmed = false
	m.clusterHA = clustered
	cfg := &config.Config{}
	if clustered {
		cfg.Chassis.Cluster = &config.ClusterConfig{
			RedundancyGroups: []*config.RedundancyGroup{{ID: 1}},
		}
	}
	// lastSnapshot drives configHasDataRGLocked, which is what makes `desired`
	// true on a clustered node without any group being active.
	m.lastSnapshot = &ConfigSnapshot{Config: cfg}
	return m
}

// FAIL-ON-REVERT: delete the `m.clusterHA && !m.helperHAStatePublished` gate
// in ensureForwardingArmAllowedLocked (shared by syncDesiredForwardingStateLocked
// and SetForwardingArmed) and this cell reds.
func TestArmRefusedBeforeHAInventoryPublished7465(t *testing.T) {
	m := newArmGateManager7465(t, true)

	// Precondition: without the gate this WOULD arm. Asserting it makes the cell
	// fail loudly if a future change makes `desired` false for another reason —
	// which would leave the gate untested while the cell still passed.
	if !m.desiredForwardingArmedLocked() {
		t.Fatal("setup: desired must be true, or this cell never reaches the arm gate")
	}
	if m.helperHAStatePublished {
		t.Fatal("setup: a fresh manager must not claim the helper was told anything")
	}

	err := m.syncDesiredForwardingStateLocked()
	if err == nil {
		t.Fatal("armed a clustered helper with no HA inventory. The helper reads an " +
			"empty ha_state as \"not clustered\" and delivers host-destined traffic " +
			"without gating it on redundancy-group ownership (#7465)")
	}
	if !strings.Contains(err.Error(), "HA inventory") {
		t.Errorf("error %q should name the missing HA inventory, so an operator "+
			"reading a non-forwarding cluster node knows what is missing", err)
	}
}

// CONTROL: once the inventory has been published, the same manager arms.
// Without this the cell above passes against a build that never arms anything.
func TestArmAllowedAfterHAInventoryPublished7465(t *testing.T) {
	m := newArmGateManager7465(t, true)
	m.helperHAStatePublished = true

	// The gate must be the ONLY thing that changed. This still fails later (no
	// real helper to send to), so assert on the gate's own message being absent
	// rather than on success — asserting nil here would test the socket, not the
	// gate.
	err := m.syncDesiredForwardingStateLocked()
	if err != nil && strings.Contains(err.Error(), "HA inventory") {
		t.Errorf("gate still refused after a successful publish: %v", err)
	}
}

// CONTROL: a STANDALONE node must be unaffected. This is the direction that
// carries real risk — clearHelperHAStateLocked drives the helper's map empty on
// purpose for standalone, and a gate that fired there would refuse to arm every
// non-cluster firewall, which is a total forwarding outage (#1928's shape).
func TestArmUnaffectedOnStandalone7465(t *testing.T) {
	m := newArmGateManager7465(t, false)
	if !m.desiredForwardingArmedLocked() {
		t.Fatal("setup: a standalone node with forwarding supported must want to arm")
	}
	if m.helperHAStatePublished {
		t.Fatal("setup: nothing published yet")
	}
	err := m.syncDesiredForwardingStateLocked()
	if err != nil && strings.Contains(err.Error(), "HA inventory") {
		t.Errorf("the #7465 gate fired on a STANDALONE node: %v. Standalone helpers "+
			"are driven to an empty ha_state deliberately, so gating them would "+
			"refuse to arm every non-cluster firewall", err)
	}
}

// The DISARM direction must never be blocked. A gate that also blocked disarms
// would strand an armed helper that must stop forwarding — the fail-OPEN
// direction, and the reason the sibling #6165 gate is arm-only too.
func TestDisarmNeverBlockedByHAInventoryGate7465(t *testing.T) {
	m := newArmGateManager7465(t, true)
	// Currently ARMED, and no longer desired: forwarding unsupported flips
	// desired to false without touching the cluster fields.
	m.lastStatus.ForwardingArmed = true
	m.lastStatus.Capabilities.ForwardingSupported = false
	if m.desiredForwardingArmedLocked() {
		t.Fatal("setup: desired must be false so this is a DISARM")
	}
	err := m.syncDesiredForwardingStateLocked()
	if err != nil && strings.Contains(err.Error(), "HA inventory") {
		t.Errorf("the gate blocked a DISARM: %v. A disarm must never be refused — "+
			"blocking it leaves a helper forwarding when it must not", err)
	}
}

// A restarted helper must not inherit the previous process's publication. The
// new helper starts with an empty inventory, so the flag has to be cleared with
// the rest of the per-process state.
//
// FAIL-ON-REVERT: drop the `m.helperHAStatePublished = false` line in
// resetAfterHelperGoneLocked and this cell reds.
func TestHelperRestartClearsHAInventoryPublished7465(t *testing.T) {
	m := newArmGateManager7465(t, true)
	m.helperHAStatePublished = true

	m.resetAfterHelperGoneLocked()

	if m.helperHAStatePublished {
		t.Error("a restarted helper inherited the previous process's HA-inventory " +
			"publication. The new helper's inventory is EMPTY, so the gate would " +
			"pass on exactly the state it exists to refuse (#7465)")
	}
}

// The flag must be set ONLY by a real publish. syncHAStateLocked returns nil
// EARLY when the manager's inventory is empty — a silent no-publish that reads
// as success — so setting the flag anywhere but after the update_ha_state
// request would mark it on exactly the case the gate exists to catch, and the
// gate would then pass while the helper still knows nothing.
//
// This binds the PLACEMENT decision, which the other cells cannot see: they set
// helperHAStatePublished by hand, so they would all stay green with the
// assignment moved to the early return.
//
// FAIL-ON-REVERT: move `m.helperHAStatePublished = true` above the
// `if len(m.haGroups) == 0 { return nil }` early return and this cell reds.
func TestEmptyInventoryDoesNotCountAsPublished7465(t *testing.T) {
	m := newArmGateManager7465(t, true)
	// No bpfShim: refreshHAWatchdogOnlyFromMapsLocked returns nil when the map
	// is absent, so control reaches the empty-inventory early return rather than
	// erroring out before it — the cell must exercise the RETURN, not a failure
	// on the way to it.
	m.haGroups = map[int]HAGroupStatus{}

	if err := m.syncHAStateLocked(); err != nil {
		t.Fatalf("syncHAStateLocked with an empty inventory should no-op, got: %v", err)
	}

	if m.helperHAStatePublished {
		t.Error("an empty-inventory no-op was recorded as a publish. syncHAStateLocked " +
			"returned without sending update_ha_state, so the helper knows nothing — " +
			"marking it published lets the arm gate pass on precisely the state it " +
			"exists to refuse (#7465)")
	}

	// And the gate must still refuse, which is the consequence that matters.
	if err := m.syncDesiredForwardingStateLocked(); err == nil ||
		!strings.Contains(err.Error(), "HA inventory") {
		t.Errorf("after a no-op publish the arm gate did not refuse: %v", err)
	}
}

// A FAILED publish must not count as a publish.
//
// This is the keying question, and no other cell in this file can see it: they
// all set helperHAStatePublished by hand, and the cluster smoke cannot see it
// either because its publishes succeed. It matters because the poll path
// SWALLOWS publish errors — process_status.go only slog.Warns on
// syncHAWatchdogOnlyLocked (which is syncHAStateLocked) and discards
// refreshHAStateFromMapsLocked's error with `_ =`. So a tick whose publish
// FAILED still falls through to the arm. If the flag were set on "we attempted
// a publish" rather than "the helper acknowledged one", that fall-through would
// re-open the exact window this gate closes, on the error path.
//
// FAIL-ON-REVERT: move `m.helperHAStatePublished = true` above the
// `if err := m.requestLocked(req, &status); err != nil { return err }` in
// syncHAStateLocked and this cell reds while every other cell stays green.
func TestFailedPublishDoesNotCountAsPublished7465(t *testing.T) {
	m := newArmGateManager7465(t, true)
	// Non-empty inventory so syncHAStateLocked gets past the empty early return
	// and actually attempts the update_ha_state request.
	m.haGroups = map[int]HAGroupStatus{1: {RGID: 1}}
	// No control socket is listening, so requestLocked fails: a publish that the
	// helper never acknowledged.
	m.cfg.ControlSocket = "/nonexistent/xpf-7465-no-such.sock"

	err := m.syncHAStateLocked()
	if err == nil {
		t.Fatal("setup: the publish was expected to fail with no socket listening; " +
			"without a failure this cell proves nothing")
	}

	if m.helperHAStatePublished {
		t.Error("a FAILED update_ha_state was recorded as a publish. The helper never " +
			"acknowledged the inventory, so it still reads an empty ha_state as " +
			"\"not clustered\" — and because the poll swallows publish errors and arms " +
			"anyway, the gate would pass on the error path it exists to close (#7465)")
	}

	// The consequence that matters: the gate must still refuse to arm.
	armErr := m.syncDesiredForwardingStateLocked()
	if armErr == nil || !strings.Contains(armErr.Error(), "HA inventory") {
		t.Errorf("after a failed publish the arm gate did not refuse: %v", armErr)
	}
}

// recordingArmServer19493 is a map-free unix control server that records every
// ControlRequest and tracks forwarding_armed like the Rust helper.
type recordingArmServer19493 struct {
	sock string
	mu   sync.Mutex
	reqs []ControlRequest
}

func startRecordingArmServer19493(t *testing.T, protoVersion int) *recordingArmServer19493 {
	t.Helper()
	dir, err := os.MkdirTemp("", "x19493")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen control socket: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		ln.Close()
		<-done
	})

	srv := &recordingArmServer19493{sock: sock}
	startedAt := time.Now().UTC()
	var armedState bool
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var req ControlRequest
			if err := json.NewDecoder(conn).Decode(&req); err == nil {
				srv.mu.Lock()
				srv.reqs = append(srv.reqs, req)
				if req.Type == "set_forwarding_state" && req.Forwarding != nil {
					armedState = req.Forwarding.Armed
				}
				armedNow := armedState
				srv.mu.Unlock()
				_ = json.NewEncoder(conn).Encode(ControlResponse{
					OK: true,
					Status: &ProcessStatus{
						PID:                           os.Getpid(),
						StartedAt:                     startedAt,
						ControlSocket:                 sock,
						Enabled:                       armedNow,
						ForwardingArmed:               armedNow,
						ConfigSnapshotProtocolVersion: protoVersion,
						Capabilities: UserspaceCapabilities{
							ForwardingSupported: true,
						},
					},
				})
			}
			conn.Close()
		}
	}()
	return srv
}

func (s *recordingArmServer19493) requests() []ControlRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ControlRequest, len(s.reqs))
	copy(out, s.reqs)
	return out
}

func (s *recordingArmServer19493) clear() {
	s.mu.Lock()
	s.reqs = nil
	s.mu.Unlock()
}

func attachMapFreeArmServer19493(m *Manager, srv *recordingArmServer19493, protoVersion int) {
	m.cfg.ControlSocket = srv.sock
	m.lastStatus.ConfigSnapshotProtocolVersion = protoVersion
	m.helperStatusCtrlMapHook = &policyRecoveryCtrlMapForTest{}
	m.helperStatusBindingsMapHook = &policyRecoveryBindingsMapForTest{}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.neighborsPrewarmed = true
	m.xskLivenessProven = true
}

// #19493 FAIL-ON-REVERT: operator arm verb SetForwardingArmed(true) must
// enforce the same #7465 HA-inventory gate as syncDesiredForwardingStateLocked.
// Deleting the ensureForwardingArmAllowedLocked() call in SetForwardingArmed
// lets every subtest below either skip the HA-inventory refusal or send wire
// RPCs to a clustered helper whose ha_state is still empty.
func TestSetForwardingArmedRefusedBeforeHAInventoryPublished19493(t *testing.T) {
	t.Run("minimal-7465-fixture", func(t *testing.T) {
		m := newArmGateManager7465(t, true)
		status, err := m.SetForwardingArmed(true)
		if !errors.Is(err, errArmRequiresHAInventory) {
			t.Fatalf("SetForwardingArmed(true) err = %v, want %v", err, errArmRequiresHAInventory)
		}
		if !strings.Contains(err.Error(), "HA inventory") {
			t.Errorf("error %q must name the missing HA inventory", err)
		}
		if status.ForwardingArmed {
			t.Error("refused SetForwardingArmed(true) reported ForwardingArmed=true")
		}
	})

	t.Run("zero-rpcs-sent-to-clustered-helper", func(t *testing.T) {
		srv := startRecordingArmServer19493(t, ProtocolVersion)
		m := newArmGateManager7465(t, true)
		attachMapFreeArmServer19493(m, srv, ProtocolVersion)

		_, err := m.SetForwardingArmed(true)
		if !errors.Is(err, errArmRequiresHAInventory) {
			t.Fatalf("SetForwardingArmed(true) err = %v, want %v", err, errArmRequiresHAInventory)
		}
		if reqs := srv.requests(); len(reqs) != 0 {
			t.Fatalf("SetForwardingArmed(true) sent %d RPCs to clustered helper without HA inventory (want 0): %+v",
				len(reqs), reqs)
		}
	})

	t.Run("refused-even-when-lastSnapshot-nil", func(t *testing.T) {
		srv := startRecordingArmServer19493(t, ProtocolVersion)
		m := newArmGateManager7465(t, true)
		m.lastSnapshot = nil
		attachMapFreeArmServer19493(m, srv, ProtocolVersion)

		_, err := m.SetForwardingArmed(true)
		if !errors.Is(err, errArmRequiresHAInventory) {
			t.Fatalf("SetForwardingArmed(true) with nil lastSnapshot err = %v, want %v",
				err, errArmRequiresHAInventory)
		}
		if reqs := srv.requests(); len(reqs) != 0 {
			t.Fatalf("SetForwardingArmed(true) sent %d RPCs with nil lastSnapshot (want 0): %+v",
				len(reqs), reqs)
		}
	})

	// Proves gate order: HA-inventory check runs BEFORE
	// ensureRequiredSnapshotProtocolLocked. If the protocol gate ran first,
	// observed==0 or observed==ProtocolVersion-1 would send a "status" RPC
	// against the stale server and return ErrEgressZoneProtocolIncompatible.
	t.Run("ha-inventory-checked-before-protocol-zero-rpcs", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			cachedProto int
		}{
			{"unobserved-cached-proto-0", 0},
			{"stale-cached-proto", ProtocolVersion - 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := startRecordingArmServer19493(t, ProtocolVersion-1)
				m := newArmGateManager7465(t, true)
				attachMapFreeArmServer19493(m, srv, tc.cachedProto)

				_, err := m.SetForwardingArmed(true)
				if !errors.Is(err, errArmRequiresHAInventory) {
					t.Fatalf("SetForwardingArmed(true) err = %v, want %v (HA-inventory gate must run before protocol re-poll)",
						err, errArmRequiresHAInventory)
				}
				if reqs := srv.requests(); len(reqs) != 0 {
					t.Fatalf("SetForwardingArmed(true) sent %d wire RPCs before HA-inventory refusal (want 0, including zero status polls): %+v",
						len(reqs), reqs)
				}
			})
		}
	})
}

// #19493 CONTROL: SetForwardingArmed(false) (disarm) must NEVER be blocked by
// the HA-inventory gate even on a clustered helper with unpublished inventory.
func TestSetForwardingArmedDisarmNeverBlockedByHAInventoryGate19493(t *testing.T) {
	srv := startRecordingArmServer19493(t, ProtocolVersion)
	m := newArmGateManager7465(t, true)
	m.lastStatus.ForwardingArmed = true
	attachMapFreeArmServer19493(m, srv, ProtocolVersion)

	status, err := m.SetForwardingArmed(false)
	if err != nil {
		t.Fatalf("SetForwardingArmed(false) failed on unpublished clustered helper: %v", err)
	}
	if status.ForwardingArmed {
		t.Fatal("SetForwardingArmed(false) returned ForwardingArmed=true")
	}
	reqs := srv.requests()
	if len(reqs) != 1 || reqs[0].Type != "set_forwarding_state" ||
		reqs[0].Forwarding == nil || reqs[0].Forwarding.Armed {
		t.Fatalf("requests = %+v, want single set_forwarding_state{Armed:false}", reqs)
	}
}

// #19493 CONTROL: once an update_ha_state publish has been acknowledged by the
// clustered helper (helperHAStatePublished == true), SetForwardingArmed(true)
// succeeds and sends set_forwarding_state{Armed:true}.
func TestSetForwardingArmedAllowedAfterAcknowledgedUpdateHAState19493(t *testing.T) {
	srv := startRecordingArmServer19493(t, ProtocolVersion)
	m := newArmGateManager7465(t, true)
	attachMapFreeArmServer19493(m, srv, ProtocolVersion)
	m.haGroups = map[int]HAGroupStatus{1: {RGID: 1}}

	// Before publish: refused with zero RPCs.
	if _, err := m.SetForwardingArmed(true); !errors.Is(err, errArmRequiresHAInventory) {
		t.Fatalf("pre-publish SetForwardingArmed(true) err = %v, want %v", err, errArmRequiresHAInventory)
	}
	if reqs := srv.requests(); len(reqs) != 0 {
		t.Fatalf("pre-publish sent %d RPCs, want 0: %+v", len(reqs), reqs)
	}

	// Acknowledge HA inventory via real syncHAStateLocked.
	m.mu.Lock()
	err := m.syncHAStateLocked()
	published := m.helperHAStatePublished
	m.mu.Unlock()
	if err != nil {
		t.Fatalf("syncHAStateLocked failed: %v", err)
	}
	if !published {
		t.Fatal("syncHAStateLocked succeeded but helperHAStatePublished is false")
	}

	// Disarm then re-arm explicitly via operator verb to prove SetForwardingArmed(true)
	// sends set_forwarding_state{Armed:true} cleanly once inventory is published.
	if _, err := m.SetForwardingArmed(false); err != nil {
		t.Fatalf("SetForwardingArmed(false) failed: %v", err)
	}
	srv.clear()

	status, err := m.SetForwardingArmed(true)
	if err != nil {
		t.Fatalf("post-publish SetForwardingArmed(true) failed: %v", err)
	}
	if !status.ForwardingArmed {
		t.Fatal("post-publish SetForwardingArmed(true) returned ForwardingArmed=false")
	}
	reqs := srv.requests()
	if len(reqs) != 1 || reqs[0].Type != "set_forwarding_state" ||
		reqs[0].Forwarding == nil || !reqs[0].Forwarding.Armed {
		t.Fatalf("requests = %+v, want single set_forwarding_state{Armed:true}", reqs)
	}
}

// #19493 FAIL-ON-REVERT: after helper restart resets helperHAStatePublished to
// false, SetForwardingArmed(true) must refuse again until a fresh acknowledged
// update_ha_state lands on the replacement process.
func TestSetForwardingArmedRefusedAgainAfterHelperRestart19493(t *testing.T) {
	srv := startRecordingArmServer19493(t, ProtocolVersion)
	m := newArmGateManager7465(t, true)
	attachMapFreeArmServer19493(m, srv, ProtocolVersion)
	m.helperHAStatePublished = true

	// Control before restart: arms cleanly.
	if _, err := m.SetForwardingArmed(true); err != nil {
		t.Fatalf("pre-restart SetForwardingArmed(true) failed: %v", err)
	}
	srv.clear()

	// Helper exits and respawns: resetAfterHelperGoneLocked clears
	// helperHAStatePublished; new process reports ForwardingSupported=true
	// before any update_ha_state has landed.
	m.mu.Lock()
	m.resetAfterHelperGoneLocked()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.lastStatus.Capabilities.ForwardingSupported = true
	m.lastStatus.ConfigSnapshotProtocolVersion = ProtocolVersion
	m.mu.Unlock()

	if _, err := m.SetForwardingArmed(true); !errors.Is(err, errArmRequiresHAInventory) {
		t.Fatalf("post-restart SetForwardingArmed(true) err = %v, want %v", err, errArmRequiresHAInventory)
	}
	if reqs := srv.requests(); len(reqs) != 0 {
		t.Fatalf("post-restart SetForwardingArmed(true) sent %d RPCs (want 0): %+v", len(reqs), reqs)
	}
}

// #19493 CONTROL: standalone helpers (clusterHA == false) must still arm
// cleanly via SetForwardingArmed(true) with helperHAStatePublished == false.
func TestSetForwardingArmedUnaffectedOnStandalone19493(t *testing.T) {
	srv := startRecordingArmServer19493(t, ProtocolVersion)
	m := newArmGateManager7465(t, false)
	attachMapFreeArmServer19493(m, srv, ProtocolVersion)

	status, err := m.SetForwardingArmed(true)
	if err != nil {
		t.Fatalf("standalone SetForwardingArmed(true) failed: %v", err)
	}
	if !status.ForwardingArmed {
		t.Fatal("standalone SetForwardingArmed(true) returned ForwardingArmed=false")
	}
	reqs := srv.requests()
	if len(reqs) != 1 || reqs[0].Type != "set_forwarding_state" ||
		reqs[0].Forwarding == nil || !reqs[0].Forwarding.Armed {
		t.Fatalf("requests = %+v, want single set_forwarding_state{Armed:true}", reqs)
	}
}

// #19493 CONTROL: once HA inventory IS published on a clustered helper, the
// shared ensureForwardingArmAllowedLocked gate must still enforce the required
// snapshot protocol gate (#5648/#6722) on SetForwardingArmed(true).
func TestSetForwardingArmedStillEnforcesProtocolGateAfterHAInventory19493(t *testing.T) {
	staleProto := ProtocolVersion - 1
	srv := startRecordingArmServer19493(t, staleProto)
	m := newArmGateManager7465(t, true)
	attachMapFreeArmServer19493(m, srv, staleProto)
	m.helperHAStatePublished = true

	_, err := m.SetForwardingArmed(true)
	if !errors.Is(err, ErrEgressZoneProtocolIncompatible) {
		t.Fatalf("SetForwardingArmed(true) on stale clustered helper err = %v, want %v",
			err, ErrEgressZoneProtocolIncompatible)
	}
	for _, req := range srv.requests() {
		if req.Type == "set_forwarding_state" {
			t.Fatalf("stale clustered helper received set_forwarding_state despite protocol mismatch: %+v", req)
		}
	}
}

// #19493 ANTI-REGRESSION STATIC CENSUS: every production emitter of
// `set_forwarding_state` / `ForwardingControlRequest` in
// pkg/dataplane/userspace must be EITHER an explicit literal disarm
// (`Armed: false`, with no `.Armed` mutation anywhere in the function) OR
// dominated on every arming path by a fail-closed
// `ensureForwardingArmAllowedLocked()` check whose error triggers a
// terminating `return`. Also binds the shared gate itself so neither the
// HA-inventory check nor the protocol check can be silently dropped from it.
func TestAllSetForwardingStateEmittersEnforceSharedArmGate19493(t *testing.T) {
	fset := token.NewFileSet()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	sort.Strings(paths)

	files := make(map[string]*ast.File, len(paths))
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		files[filepath.Base(path)] = f
	}

	res := auditForwardingStateEmitters19493(fset, files, true)
	for _, prob := range res.problems {
		t.Error(prob)
	}

	wantArm := []string{
		"manager_ha.go:syncDesiredForwardingStateLocked",
		"manager_status.go:SetForwardingArmed",
	}
	wantDisarm := []string{
		"manager_compile.go:disarmSnapshotProtocolFailureLocked",
		"manager_ha.go:disarmBeforeUnsupportedPublishLocked",
	}
	if !slices.Equal(res.armCapable, wantArm) {
		t.Errorf("arm-capable set_forwarding_state emitters = %v, want %v", res.armCapable, wantArm)
	}
	if !slices.Equal(res.disarmOnly, wantDisarm) {
		t.Errorf("disarm-only set_forwarding_state emitters = %v, want %v", res.disarmOnly, wantDisarm)
	}
}

// #19493 NEGATIVE SENSITIVITY: feeds synthetic Go snippets directly to
// auditForwardingStateEmitters19493 to prove the AST census rejects bypass
// shapes (dead `if false` gate, ignored error or non-returning error handler,
// `new(ForwardingControlRequest)` / field-assigned `req.Type`, omitted `Armed`
// or post-literal `.Armed = true` in a disarm function, sibling-branch gate,
// defer/closure gate, and post-gate arm-var reassignment) while accepting the
// real gated patterns.
func TestForwardingStateEmitterCensusNegativeSensitivity19493(t *testing.T) {
	auditSnippet := func(t *testing.T, src string) emitterAuditResult19493 {
		t.Helper()
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "synthetic.go", src, 0)
		if err != nil {
			t.Fatalf("parse synthetic snippet: %v", err)
		}
		return auditForwardingStateEmitters19493(fset, map[string]*ast.File{"synthetic.go": f}, false)
	}

	mustReject := []struct {
		name string
		src  string
	}{
		{
			name: "dead-if-false-gate-ignored-err",
			src: `package userspace
func f(m *Manager, armed bool) error {
	if false {
		_ = m.ensureForwardingArmAllowedLocked()
	}
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	return nil
}`,
		},
		{
			name: "dead-if-false-gate-with-return",
			src: `package userspace
func f(m *Manager, armed bool) error {
	if false {
		if err := m.ensureForwardingArmAllowedLocked(); err != nil {
			return err
		}
	}
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	return nil
}`,
		},
		{
			name: "ignored-error-blank-assign",
			src: `package userspace
func f(m *Manager, armed bool) error {
	_ = m.ensureForwardingArmAllowedLocked()
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	return nil
}`,
		},
		{
			name: "error-logged-without-return",
			src: `package userspace
func f(m *Manager, armed bool) error {
	if err := m.ensureForwardingArmAllowedLocked(); err != nil {
		_ = err
	}
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	return nil
}`,
		},
		{
			name: "new-ForwardingControlRequest-ungated",
			src: `package userspace
func f(m *Manager) error {
	req := new(ForwardingControlRequest)
	req.Armed = true
	_ = req
	return nil
}`,
		},
		{
			name: "zero-value-var-ControlRequest-field-assign",
			src: `package userspace
func f(m *Manager) error {
	var req ControlRequest
	req.Type = "set_forwarding_state"
	_ = req
	return nil
}`,
		},
		{
			name: "disarm-omitted-Armed-field",
			src: `package userspace
func f(m *Manager) error {
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{}}
	return nil
}`,
		},
		{
			name: "disarm-post-literal-Armed-mutation",
			src: `package userspace
func f(m *Manager) error {
	req := ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: false}}
	req.Forwarding.Armed = true
	_ = req
	return nil
}`,
		},
		{
			name: "sibling-branch-gate-leaves-second-emit-uncovered",
			src: `package userspace
func f(m *Manager, cond bool, armed bool) error {
	if cond {
		if err := m.ensureForwardingArmAllowedLocked(); err != nil {
			return err
		}
		_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
		return nil
	}
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	return nil
}`,
		},
		{
			name: "else-branch-emit-uncovered",
			src: `package userspace
func f(m *Manager, cond bool, armed bool) error {
	if cond {
		if err := m.ensureForwardingArmAllowedLocked(); err != nil {
			return err
		}
		_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	} else {
		_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	}
	return nil
}`,
		},
		{
			name: "scoped-gate-wrong-var-for-emit",
			src: `package userspace
func f(m *Manager, cond bool, armed bool) error {
	if cond {
		if err := m.ensureForwardingArmAllowedLocked(); err != nil {
			return err
		}
	}
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	return nil
}`,
		},
		{
			name: "scoped-gate-arm-var-reassigned-before-emit",
			src: `package userspace
func f(m *Manager, armed bool) error {
	if armed {
		if err := m.ensureForwardingArmAllowedLocked(); err != nil {
			return err
		}
	}
	armed = true
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	return nil
}`,
		},
		{
			name: "defer-and-funclit-gate-do-not-dominate",
			src: `package userspace
func f(m *Manager, armed bool) error {
	defer func() {
		if err := m.ensureForwardingArmAllowedLocked(); err != nil {
			return
		}
	}()
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	return nil
}`,
		},
		{
			name: "package-level-const-set-forwarding-state",
			src: `package userspace
const hiddenVerb = "set_forwarding_state"`,
		},
	}

	for _, tc := range mustReject {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			res := auditSnippet(t, tc.src)
			if len(res.problems) == 0 {
				t.Fatalf("census failed to reject %s (arm=%v disarm=%v)", tc.name, res.armCapable, res.disarmOnly)
			}
		})
	}

	mustAccept := []struct {
		name       string
		src        string
		wantArm    []string
		wantDisarm []string
	}{
		{
			name: "scoped-arm-var-gate-before-emit",
			src: `package userspace
func f(m *Manager, armed bool) error {
	if armed {
		if err := m.ensureForwardingArmAllowedLocked(); err != nil {
			return err
		}
	}
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: armed}}
	return nil
}`,
			wantArm: []string{"synthetic.go:f"},
		},
		{
			name: "unconditional-two-stmt-gate-before-emit",
			src: `package userspace
func f(m *Manager) error {
	err := m.ensureForwardingArmAllowedLocked()
	if err != nil {
		return err
	}
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: true}}
	return nil
}`,
			wantArm: []string{"synthetic.go:f"},
		},
		{
			name: "explicit-literal-disarm-without-mutation",
			src: `package userspace
func f(m *Manager) error {
	_ = ControlRequest{Type: "set_forwarding_state", Forwarding: &ForwardingControlRequest{Armed: false}}
	return nil
}`,
			wantDisarm: []string{"synthetic.go:f"},
		},
	}

	for _, tc := range mustAccept {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			res := auditSnippet(t, tc.src)
			if len(res.problems) != 0 {
				t.Fatalf("census unexpectedly rejected %s: %v", tc.name, res.problems)
			}
			if !slices.Equal(res.armCapable, tc.wantArm) {
				t.Errorf("armCapable = %v, want %v", res.armCapable, tc.wantArm)
			}
			if !slices.Equal(res.disarmOnly, tc.wantDisarm) {
				t.Errorf("disarmOnly = %v, want %v", res.disarmOnly, tc.wantDisarm)
			}
		})
	}
}

type emitterAuditResult19493 struct {
	armCapable []string
	disarmOnly []string
	problems   []string
}

type gateScope19493 struct {
	unconditional bool
	forVar        map[string]bool
}

func newGateScope19493() gateScope19493 {
	return gateScope19493{forVar: make(map[string]bool)}
}

func (s gateScope19493) clone() gateScope19493 {
	cp := gateScope19493{
		unconditional: s.unconditional,
		forVar:        make(map[string]bool, len(s.forVar)),
	}
	for k, v := range s.forVar {
		cp.forVar[k] = v
	}
	return cp
}

func (s gateScope19493) covers(armVar string) bool {
	if s.unconditional {
		return true
	}
	return armVar != "" && s.forVar[armVar]
}

type funcEmitterTracker19493 struct {
	fset             *token.FileSet
	label            string
	hasArmedMutation bool
	sawEmit          bool
	allLiteralDisarm bool
	problems         []string
}

func auditForwardingStateEmitters19493(
	fset *token.FileSet,
	files map[string]*ast.File,
	requireSharedGateDef bool,
) emitterAuditResult19493 {
	var res emitterAuditResult19493
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	foundSharedGate := false
	sharedGateChecksClusterHA := false
	sharedGateChecksPublished := false
	sharedGateCallsProtocol := false

	for _, name := range names {
		f := files[name]
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				// Reject any non-type-definition package-level mention of
				// "set_forwarding_state" or ForwardingControlRequest.
				ast.Inspect(decl, func(n ast.Node) bool {
					if _, isTypeSpec := n.(*ast.TypeSpec); isTypeSpec {
						return false
					}
					if vs, isValSpec := n.(*ast.ValueSpec); isValSpec &&
						name == "control_work_deadline_9344.go" &&
						len(vs.Names) == 1 && vs.Names[0].Name == "controlVerbDeadlineFloors9344" {
						// Pure verb -> time.Duration deadline floor table (#20108),
						// not a ControlRequest/ForwardingControlRequest emitter.
						return false
					}
					switch x := n.(type) {
					case *ast.BasicLit:
						if isSetForwardingStateStr19493(x) {
							res.problems = append(res.problems, fmt.Sprintf(
								"%s:%d: package-level \"set_forwarding_state\" outside gated function",
								name, fset.Position(x.Pos()).Line))
						}
					case *ast.Ident:
						if x.Name == "ForwardingControlRequest" {
							res.problems = append(res.problems, fmt.Sprintf(
								"%s:%d: package-level ForwardingControlRequest reference outside gated function",
								name, fset.Position(x.Pos()).Line))
						}
					}
					return true
				})
				continue
			}
			if fn.Body == nil {
				continue
			}
			if fn.Name.Name == "ensureForwardingArmAllowedLocked" {
				foundSharedGate = true
				sharedGateChecksClusterHA, sharedGateChecksPublished, sharedGateCallsProtocol = inspectSharedGateBody19493(fn.Body)
			}

			tr := &funcEmitterTracker19493{
				fset:             fset,
				label:            name + ":" + fn.Name.Name,
				hasArmedMutation: hasArmedAssign19493(fn.Body),
				allLiteralDisarm: true,
			}
			tr.walkBlock(fn.Body.List, newGateScope19493())
			res.problems = append(res.problems, tr.problems...)
			if !tr.sawEmit {
				continue
			}
			if tr.allLiteralDisarm && !tr.hasArmedMutation {
				res.disarmOnly = append(res.disarmOnly, tr.label)
			} else {
				res.armCapable = append(res.armCapable, tr.label)
			}
		}
	}

	if requireSharedGateDef {
		if !foundSharedGate {
			res.problems = append(res.problems, "shared gate ensureForwardingArmAllowedLocked not found in pkg/dataplane/userspace")
		} else if !sharedGateChecksClusterHA || !sharedGateChecksPublished || !sharedGateCallsProtocol {
			res.problems = append(res.problems, fmt.Sprintf(
				"ensureForwardingArmAllowedLocked missing required guards: clusterHA=%v helperHAStatePublished=%v protocol=%v",
				sharedGateChecksClusterHA, sharedGateChecksPublished, sharedGateCallsProtocol))
		}
	}

	sort.Strings(res.armCapable)
	sort.Strings(res.disarmOnly)
	return res
}

func inspectSharedGateBody19493(body *ast.BlockStmt) (checksClusterHA, checksPublished, callsProtocol bool) {
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit, *ast.DeferStmt:
			return false
		case *ast.IfStmt:
			if id, ok := x.Cond.(*ast.Ident); ok && id.Name == "false" {
				return false
			}
		case *ast.SelectorExpr:
			if x.Sel.Name == "clusterHA" {
				checksClusterHA = true
			}
			if x.Sel.Name == "helperHAStatePublished" {
				checksPublished = true
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "ensureRequiredSnapshotProtocolLocked" {
				callsProtocol = true
			}
		}
		return true
	})
	return checksClusterHA, checksPublished, callsProtocol
}

func (tr *funcEmitterTracker19493) walkBlock(stmts []ast.Stmt, scope gateScope19493) {
	for i := 0; i < len(stmts); i++ {
		stmt := stmts[i]

		// Two-statement unconditional fail-closed gate:
		//   err := m.ensureForwardingArmAllowedLocked()
		//   if err != nil { ... return ... }
		if errVar, ok := isSharedGateAssign19493(stmt); ok && i+1 < len(stmts) {
			if nextIf, ok := stmts[i+1].(*ast.IfStmt); ok &&
				nextIf.Init == nil &&
				isErrNotNilCond19493(nextIf.Cond, errVar) &&
				blockAlwaysReturns19493(nextIf.Body) {
				tr.walkBlock(nextIf.Body.List, scope.clone())
				if nextIf.Else != nil {
					tr.walkStmt(nextIf.Else, scope.clone())
				}
				scope.unconditional = true
				i++
				continue
			}
		}

		// Single-statement unconditional fail-closed gate:
		//   if err := m.ensureForwardingArmAllowedLocked(); err != nil { ... return ... }
		if isFailClosedGateIf19493(stmt) {
			ifStmt := stmt.(*ast.IfStmt)
			tr.walkBlock(ifStmt.Body.List, scope.clone())
			if ifStmt.Else != nil {
				tr.walkStmt(ifStmt.Else, scope.clone())
			}
			scope.unconditional = true
			continue
		}

		// Arm-direction-scoped fail-closed gate:
		//   if armed { if err := m.ensureForwardingArmAllowedLocked(); err != nil { return ... } }
		if armVar, isTrueLit, ok := isScopedFailClosedGateIf19493(stmt); ok {
			ifStmt := stmt.(*ast.IfStmt)
			tr.walkBlock(ifStmt.Body.List, scope.clone())
			if isTrueLit {
				scope.unconditional = true
			} else {
				scope.forVar[armVar] = true
			}
			continue
		}

		// Walk the statement itself (scanning expressions and recursing into
		// nested blocks with cloned scopes so sibling branches never leak gates).
		tr.walkStmt(stmt, scope)

		// Any reassignment to a tracked arm variable invalidates its scoped gate.
		invalidateAssignedVars19493(stmt, scope.forVar)
	}
}

func (tr *funcEmitterTracker19493) walkStmt(stmt ast.Stmt, scope gateScope19493) {
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		tr.walkBlock(s.List, scope.clone())
	case *ast.IfStmt:
		if s.Init != nil {
			tr.scanExpr(s.Init, scope)
		}
		if s.Cond != nil {
			tr.scanExpr(s.Cond, scope)
		}
		tr.walkBlock(s.Body.List, scope.clone())
		if s.Else != nil {
			tr.walkStmt(s.Else, scope.clone())
		}
	case *ast.ForStmt:
		if s.Init != nil {
			tr.scanExpr(s.Init, scope)
		}
		if s.Cond != nil {
			tr.scanExpr(s.Cond, scope)
		}
		if s.Post != nil {
			tr.scanExpr(s.Post, scope)
		}
		tr.walkBlock(s.Body.List, scope.clone())
	case *ast.RangeStmt:
		if s.X != nil {
			tr.scanExpr(s.X, scope)
		}
		tr.walkBlock(s.Body.List, scope.clone())
	case *ast.SwitchStmt:
		if s.Init != nil {
			tr.scanExpr(s.Init, scope)
		}
		if s.Tag != nil {
			tr.scanExpr(s.Tag, scope)
		}
		for _, c := range s.Body.List {
			if cc, ok := c.(*ast.CaseClause); ok {
				for _, e := range cc.List {
					tr.scanExpr(e, scope)
				}
				tr.walkBlock(cc.Body, scope.clone())
			}
		}
	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			tr.scanExpr(s.Init, scope)
		}
		if s.Assign != nil {
			tr.scanExpr(s.Assign, scope)
		}
		for _, c := range s.Body.List {
			if cc, ok := c.(*ast.CaseClause); ok {
				tr.walkBlock(cc.Body, scope.clone())
			}
		}
	case *ast.SelectStmt:
		for _, c := range s.Body.List {
			if cc, ok := c.(*ast.CommClause); ok {
				if cc.Comm != nil {
					tr.scanExpr(cc.Comm, scope)
				}
				tr.walkBlock(cc.Body, scope.clone())
			}
		}
	case *ast.LabeledStmt:
		tr.walkStmt(s.Stmt, scope)
	case *ast.DeferStmt:
		tr.scanExpr(s.Call, scope)
	case *ast.GoStmt:
		tr.scanExpr(s.Call, scope)
	default:
		tr.scanExpr(stmt, scope)
	}
}

func (tr *funcEmitterTracker19493) scanExpr(root ast.Node, scope gateScope19493) {
	if root == nil {
		return
	}
	handled := make(map[ast.Node]bool)
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil || handled[n] {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			// Closures may execute asynchronously or outside the dominating
			// path; audit their body with an empty scope and never leak gates.
			tr.walkBlock(x.Body.List, newGateScope19493())
			return false
		case *ast.CompositeLit:
			if typeLit, ok := controlReqSetForwardingTypeLit19493(x); ok {
				handled[typeLit] = true
				literalDisarm := false
				armVar := ""
				if fcl := controlReqForwardingLit19493(x); fcl != nil {
					handled[fcl] = true
					handled[fcl.Type] = true
					literalDisarm = forwardingReqIsLiteralDisarm19493(fcl)
					armVar = forwardingReqArmVar19493(fcl)
				}
				tr.recordEmit(x.Pos(), literalDisarm, armVar, scope)
				return true
			}
			if isForwardingControlReqLit19493(x) {
				handled[x.Type] = true
				tr.recordEmit(x.Pos(), forwardingReqIsLiteralDisarm19493(x), forwardingReqArmVar19493(x), scope)
				return true
			}
		case *ast.BasicLit:
			if isSetForwardingStateStr19493(x) {
				// Dynamic / field-assigned "set_forwarding_state" is never a
				// literal disarm and requires an unconditional dominating gate.
				tr.recordEmit(x.Pos(), false, "", scope)
			}
		case *ast.Ident:
			if x.Name == "ForwardingControlRequest" {
				// Unstructured ForwardingControlRequest reference (e.g.
				// new(ForwardingControlRequest), var f ForwardingControlRequest)
				// is never a literal disarm and requires an unconditional gate.
				tr.recordEmit(x.Pos(), false, "", scope)
			}
		}
		return true
	})
}

func (tr *funcEmitterTracker19493) recordEmit(pos token.Pos, literalDisarm bool, armVar string, scope gateScope19493) {
	tr.sawEmit = true
	if literalDisarm && !tr.hasArmedMutation {
		return
	}
	tr.allLiteralDisarm = false
	if !scope.covers(armVar) {
		tr.problems = append(tr.problems, fmt.Sprintf(
			"%s:%d emits arm-capable set_forwarding_state without a dominating fail-closed ensureForwardingArmAllowedLocked() gate (armVar=%q, armedMutation=%v)",
			tr.label, tr.fset.Position(pos).Line, armVar, tr.hasArmedMutation))
	}
}

func hasArmedAssign19493(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range as.Lhs {
			if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Armed" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func invalidateAssignedVars19493(stmt ast.Stmt, vars map[string]bool) {
	if len(vars) == 0 {
		return
	}
	as, ok := stmt.(*ast.AssignStmt)
	if !ok {
		return
	}
	for _, lhs := range as.Lhs {
		if id, ok := lhs.(*ast.Ident); ok {
			delete(vars, id.Name)
		}
	}
}

func isSharedGateCall19493(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "ensureForwardingArmAllowedLocked"
}

func isSharedGateAssign19493(stmt ast.Stmt) (string, bool) {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return "", false
	}
	id, ok := as.Lhs[0].(*ast.Ident)
	if !ok || id.Name == "_" {
		return "", false
	}
	if !isSharedGateCall19493(as.Rhs[0]) {
		return "", false
	}
	return id.Name, true
}

func isFailClosedGateIf19493(stmt ast.Stmt) bool {
	ifStmt, ok := stmt.(*ast.IfStmt)
	if !ok || ifStmt.Init == nil {
		return false
	}
	errVar, ok := isSharedGateAssign19493(ifStmt.Init)
	if !ok {
		return false
	}
	return isErrNotNilCond19493(ifStmt.Cond, errVar) && blockAlwaysReturns19493(ifStmt.Body)
}

func isScopedFailClosedGateIf19493(stmt ast.Stmt) (armVar string, isTrueLit bool, ok bool) {
	ifStmt, ok := stmt.(*ast.IfStmt)
	if !ok || ifStmt.Init != nil || ifStmt.Else != nil {
		return "", false, false
	}
	condID, ok := ifStmt.Cond.(*ast.Ident)
	if !ok || condID.Name == "false" {
		return "", false, false
	}
	if !blockIsFailClosedGate19493(ifStmt.Body) {
		return "", false, false
	}
	if condID.Name == "true" {
		return "", true, true
	}
	return condID.Name, false, true
}

func blockIsFailClosedGate19493(block *ast.BlockStmt) bool {
	if block == nil {
		return false
	}
	if len(block.List) == 1 && isFailClosedGateIf19493(block.List[0]) {
		return true
	}
	if len(block.List) == 2 {
		if errVar, ok := isSharedGateAssign19493(block.List[0]); ok {
			if ifStmt, ok := block.List[1].(*ast.IfStmt); ok &&
				ifStmt.Init == nil &&
				isErrNotNilCond19493(ifStmt.Cond, errVar) &&
				blockAlwaysReturns19493(ifStmt.Body) {
				return true
			}
		}
	}
	return false
}

func isErrNotNilCond19493(expr ast.Expr, errVar string) bool {
	bin, ok := expr.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	xID, xOK := bin.X.(*ast.Ident)
	yID, yOK := bin.Y.(*ast.Ident)
	if !xOK || !yOK {
		return false
	}
	return (xID.Name == errVar && yID.Name == "nil") || (xID.Name == "nil" && yID.Name == errVar)
}

func blockAlwaysReturns19493(block *ast.BlockStmt) bool {
	if block == nil || len(block.List) == 0 {
		return false
	}
	return stmtAlwaysReturns19493(block.List[len(block.List)-1])
}

func stmtAlwaysReturns19493(stmt ast.Stmt) bool {
	switch s := stmt.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BlockStmt:
		return blockAlwaysReturns19493(s)
	case *ast.IfStmt:
		if s.Else == nil {
			return false
		}
		return blockAlwaysReturns19493(s.Body) && stmtAlwaysReturns19493(s.Else)
	}
	return false
}

func isSetForwardingStateStr19493(lit *ast.BasicLit) bool {
	if lit == nil || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	return err == nil && s == "set_forwarding_state"
}

func controlReqSetForwardingTypeLit19493(cl *ast.CompositeLit) (*ast.BasicLit, bool) {
	id, ok := cl.Type.(*ast.Ident)
	if !ok || id.Name != "ControlRequest" {
		return nil, false
	}
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		k, ok := kv.Key.(*ast.Ident)
		if !ok || k.Name != "Type" {
			continue
		}
		if lit, ok := kv.Value.(*ast.BasicLit); ok && isSetForwardingStateStr19493(lit) {
			return lit, true
		}
	}
	return nil, false
}

func controlReqForwardingLit19493(cl *ast.CompositeLit) *ast.CompositeLit {
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		k, ok := kv.Key.(*ast.Ident)
		if !ok || k.Name != "Forwarding" {
			continue
		}
		val := kv.Value
		if unary, ok := val.(*ast.UnaryExpr); ok && unary.Op == token.AND {
			val = unary.X
		}
		if fcl, ok := val.(*ast.CompositeLit); ok && isForwardingControlReqLit19493(fcl) {
			return fcl
		}
	}
	return nil
}

func isForwardingControlReqLit19493(cl *ast.CompositeLit) bool {
	id, ok := cl.Type.(*ast.Ident)
	return ok && id.Name == "ForwardingControlRequest"
}

// forwardingReqIsLiteralDisarm19493 requires EXPLICIT `Armed: false` (keyed).
// Omitting Armed or using positional fields is rejected as ambiguous.
func forwardingReqIsLiteralDisarm19493(cl *ast.CompositeLit) bool {
	sawExplicitFalse := false
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			return false
		}
		k, ok := kv.Key.(*ast.Ident)
		if !ok || k.Name != "Armed" {
			continue
		}
		v, ok := kv.Value.(*ast.Ident)
		if !ok || v.Name != "false" {
			return false
		}
		sawExplicitFalse = true
	}
	return sawExplicitFalse
}

func forwardingReqArmVar19493(cl *ast.CompositeLit) string {
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			return ""
		}
		k, ok := kv.Key.(*ast.Ident)
		if !ok || k.Name != "Armed" {
			continue
		}
		if v, ok := kv.Value.(*ast.Ident); ok && v.Name != "true" && v.Name != "false" {
			return v.Name
		}
	}
	return ""
}
