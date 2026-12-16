package userspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestReconcileVerbsGetWorkDeadlineFloor20108 pins #20108:
//   - Every control verb whose Rust handler can synchronously enter
//     reconcile_status_bindings / finish_binding_reconcile (tear_down +
//     10 s bring_up_workers + optional 2 s Deferred::Settle) has a work floor
//     at or above workerStartupBarrierTimeout19312 + controlBaseDeadline (and
//     includes bindingSettleTimeout20108 for settle-capable verbs).
//   - bindingSettleTimeout20108 matches the Rust Deferred::Settle(Duration::from_secs(N))
//     literal in userspace-dp/src/server/helpers/status.rs.
//   - Ordinary frequent small verbs (status, drain_session_deltas,
//     update_ha_state) keep controlBaseDeadline (3 s).
//   - Live unix-socket round trips via requestDetailedLocked arm the work
//     floor for each settle-capable reconcile verb.
func TestReconcileVerbsGetWorkDeadlineFloor20108(t *testing.T) {
	// Lockstep check against Rust Deferred::Settle duration.
	statusSrc, err := os.ReadFile("../../../userspace-dp/src/server/helpers/status.rs")
	if err != nil {
		t.Fatalf("read helper status.rs: %v", err)
	}
	re := regexp.MustCompile(`Deferred::Settle\(\s*Duration::from_secs\(([0-9]+)\)`)
	m := re.FindSubmatch(statusSrc)
	if m == nil {
		t.Fatalf("could not find Deferred::Settle(Duration::from_secs(...)) in status.rs")
	}
	secs, err := strconv.Atoi(string(m[1]))
	if err != nil || secs <= 0 {
		t.Fatalf("parse settle secs %q: %v", string(m[1]), err)
	}
	if want := time.Duration(secs) * time.Second; bindingSettleTimeout20108 != want {
		t.Fatalf("bindingSettleTimeout20108 = %v, Rust Deferred::Settle = %v", bindingSettleTimeout20108, want)
	}

	// Verify every Rust handler file calling reconcile_status_bindings* or
	// finish_binding_reconcile maps to a floored verb.
	handlerVerb := map[string]string{
		"rebind.rs":     "rebind",
		"snapshot.rs":   "apply_snapshot",
		"forwarding.rs": "set_forwarding_state",
		"queue.rs":      "set_queue_state",
		"binding.rs":    "set_binding_state",
	}
	handlerDir := "../../../userspace-dp/src/server/handlers"
	entries, err := os.ReadDir(handlerDir)
	if err != nil {
		t.Fatalf("read handlers dir: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".rs") || entry.Name() == "mod.rs" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(handlerDir, entry.Name()))
		if err != nil {
			t.Fatalf("read handler %s: %v", entry.Name(), err)
		}
		src := string(raw)
		if !strings.Contains(src, "reconcile_status_bindings") && !strings.Contains(src, "finish_binding_reconcile") {
			continue
		}
		verb, ok := handlerVerb[entry.Name()]
		if !ok {
			t.Errorf("handler %s calls binding reconcile but is not mapped in TestReconcileVerbsGetWorkDeadlineFloor20108", entry.Name())
			continue
		}
		floor, ok := controlVerbDeadlineFloors9344[verb]
		if !ok {
			t.Errorf("reconcile-driving verb %q (handler %s) missing from controlVerbDeadlineFloors9344", verb, entry.Name())
			continue
		}
		if floor < workerStartupBarrierTimeout19312+controlBaseDeadline {
			t.Errorf("verb %q floor = %v, want >= %v", verb, floor, workerStartupBarrierTimeout19312+controlBaseDeadline)
		}
	}

	const smallBody = 64
	wantSettleFloor := workerStartupBarrierTimeout19312 + bindingSettleTimeout20108 + controlBaseDeadline
	reachableBound := controlBaseDeadline + 64*controlDeadlinePerMiB
	settleVerbs := []string{"apply_snapshot", "set_forwarding_state", "set_queue_state", "set_binding_state"}
	for _, verb := range settleVerbs {
		got := controlWorkDeadline(verb, smallBody)
		if got != wantSettleFloor {
			t.Errorf("controlWorkDeadline(%q, %d) = %v, want %v", verb, smallBody, got, wantSettleFloor)
		}
		if got >= reachableBound {
			t.Errorf("verb %q floor %v must stay below #7675 reachable bound %v", verb, got, reachableBound)
		}
		// Large bodies still scale above the floor.
		large := controlWorkDeadline(verb, 30<<20)
		if large != controlBaseDeadline+30*controlDeadlinePerMiB {
			t.Errorf("controlWorkDeadline(%q, 30 MiB) = %v, want %v", verb, large, controlBaseDeadline+30*controlDeadlinePerMiB)
		}
	}

	// Frequent non-reconcile verbs keep the 3 s base deadline.
	for _, verb := range []string{"status", "drain_session_deltas", "update_ha_state", "ping"} {
		if got := controlWorkDeadline(verb, smallBody); got != controlBaseDeadline {
			t.Errorf("controlWorkDeadline(%q, %d) = %v, want %v", verb, smallBody, got, controlBaseDeadline)
		}
	}

	// Live socket arming check for all four settle-capable reconcile verbs.
	dir, err := os.MkdirTemp("", "x20108")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	replies := make([]pageReply9344, len(settleVerbs))
	startPagingHelper9344(t, sock, replies)

	mgr := New()
	mgr.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	mgr.cfg.ControlSocket = sock
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	for _, verb := range settleVerbs {
		if _, err := mgr.requestDetailedLocked(ControlRequest{Type: verb}); err != nil {
			t.Fatalf("%s round trip: %v", verb, err)
		}
		mgr.ctrlIOMu.Lock()
		armed := mgr.lastArmedControlDeadline
		mgr.ctrlIOMu.Unlock()
		if armed != wantSettleFloor {
			t.Fatalf("requestDetailedLocked(%q) armed %v, want %v", verb, armed, wantSettleFloor)
		}
	}
}
