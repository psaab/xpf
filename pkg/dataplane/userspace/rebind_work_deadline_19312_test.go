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

// TestRebindWorkDeadlineMatchesHelperBarrier19312 binds Go's rebind work
// deadline floor to the helper's WORKER_STARTUP_BARRIER_TIMEOUT_NS by reading
// the Rust source directly so the two cannot silently drift.
func TestRebindWorkDeadlineMatchesHelperBarrier19312(t *testing.T) {
	src, err := os.ReadFile("../../../userspace-dp/src/afxdp/coordinator/reconcile/bringup.rs")
	if err != nil {
		t.Fatalf("read helper bringup.rs: %v", err)
	}
	re := regexp.MustCompile(`const\s+WORKER_STARTUP_BARRIER_TIMEOUT_NS:\s*u64\s*=\s*([0-9_]+);`)
	m := re.FindSubmatch(src)
	if m == nil {
		t.Fatalf("could not find WORKER_STARTUP_BARRIER_TIMEOUT_NS in bringup.rs")
	}
	raw := strings.ReplaceAll(string(m[1]), "_", "")
	ns, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ns <= 0 {
		t.Fatalf("parse WORKER_STARTUP_BARRIER_TIMEOUT_NS %q: %v", string(m[1]), err)
	}
	wantBarrier := time.Duration(ns) * time.Nanosecond
	if workerStartupBarrierTimeout19312 != wantBarrier {
		t.Errorf("workerStartupBarrierTimeout19312 = %v, helper WORKER_STARTUP_BARRIER_TIMEOUT_NS = %v; keep in lockstep",
			workerStartupBarrierTimeout19312, wantBarrier)
	}
}

// TestRebindGetsWorkDeadlineFloor19312 pins both the sizing function and live
// requestDetailedLocked socket wiring for the `rebind` verb.
//
// Fail-on-revert: delete `"rebind"` from controlVerbDeadlineFloors9344 and
// `rebind` falls back to controlBaseDeadline (3 s), reding both the sizing
// check and the live socket arming check.
func TestRebindGetsWorkDeadlineFloor19312(t *testing.T) {
	const smallBody = 20 // {"type":"rebind"}
	if got := controlRoundtripDeadline(smallBody); got != controlBaseDeadline {
		t.Fatalf("control: %d-byte body sizes to %v, want %v", smallBody, got, controlBaseDeadline)
	}

	wantFloor := workerStartupBarrierTimeout19312 + controlBaseDeadline
	got := controlWorkDeadline("rebind", smallBody)
	if got != wantFloor {
		t.Fatalf("controlWorkDeadline(rebind, %d) = %v, want %v (barrier %v + base %v)",
			smallBody, got, wantFloor, workerStartupBarrierTimeout19312, controlBaseDeadline)
	}
	if got <= workerStartupBarrierTimeout19312 {
		t.Errorf("rebind deadline %v must exceed helper startup barrier %v",
			got, workerStartupBarrierTimeout19312)
	}
	reachableBound := controlBaseDeadline + 64*controlDeadlinePerMiB
	if got >= reachableBound {
		t.Errorf("rebind floor %v must stay below the #7675 reachable bound %v", got, reachableBound)
	}

	// Unrelated small verbs must stay on controlBaseDeadline (no floor leakage).
	for _, verb := range []string{"status", "drain_session_deltas", "update_ha_state"} {
		if d := controlWorkDeadline(verb, smallBody); d != controlBaseDeadline {
			t.Errorf("%q with small body = %v, want %v base unchanged", verb, d, controlBaseDeadline)
		}
	}

	// Wiring pin: drive a real round trip over a unix socket and verify
	// requestDetailedLocked armed the rebind work-deadline floor on the conn.
	dir, err := os.MkdirTemp("", "x19312")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	startPagingHelper9344(t, sock, []pageReply9344{{deltas: 0, more: false}})

	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.cfg.ControlSocket = sock
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.requestDetailedLocked(ControlRequest{Type: "rebind"}); err != nil {
		t.Fatalf("rebind round trip: %v", err)
	}
	m.ctrlIOMu.Lock()
	armed := m.lastArmedControlDeadline
	m.ctrlIOMu.Unlock()
	if armed != wantFloor {
		t.Fatalf("requestDetailedLocked(rebind) armed %v, want %v", armed, wantFloor)
	}
}

// TestDurableEbusyWedgeTriggersAutoRebindAndGiveUp19312 verifies the Go half
// of the #19312 recovery contract: when durable EBUSY surfaces `LastError`
// across >=2 wedged bindings (never erased by a timeout shortfall), auto-rebind
// fires `maxConsecutiveAutoRebinds` times and then fires the #9043 GAVE-UP
// counter once.
func TestDurableEbusyWedgeTriggersAutoRebindAndGiveUp19312(t *testing.T) {
	m, srv := newWedgeRecoveryManager8558(t, true)
	m.lastStatus.Bindings = []BindingStatus{
		wedgeBinding8558(1, 0, false, "libxdp private bind(flags=0x0004): Device or resource busy"),
		wedgeBinding8558(2, 0, false, "libxdp private bind(flags=0x0004): Device or resource busy"),
		wedgeBinding8558(3, 1, false, ""),
	}

	giveupsBefore := BindingWedgeGiveups()
	now := time.Now()
	m.mu.Lock()
	m.bindingsBusySince = now.Add(-10 * time.Second)
	for attempt := 0; attempt < maxConsecutiveAutoRebinds; attempt++ {
		m.maybeAutoRebindBusyBindingsLocked(now.Add(time.Duration(attempt)*20*time.Second), false)
		// Durable EBUSY persists after each rebind attempt.
		m.lastStatus.Bindings = []BindingStatus{
			wedgeBinding8558(1, 0, false, "libxdp private bind(flags=0x0004): Device or resource busy"),
			wedgeBinding8558(2, 0, false, "libxdp private bind(flags=0x0004): Device or resource busy"),
			wedgeBinding8558(3, 1, false, ""),
		}
	}
	// Next poll past the cap triggers the one-shot #9043 GAVE-UP alarm.
	m.maybeAutoRebindBusyBindingsLocked(now.Add(time.Duration(maxConsecutiveAutoRebinds)*20*time.Second), false)
	m.mu.Unlock()

	if got := countRebinds8558(srv.requests()); got != maxConsecutiveAutoRebinds {
		t.Fatalf("durable EBUSY sent %d rebinds, want %d; requests=%v",
			got, maxConsecutiveAutoRebinds, srv.requests())
	}
	if got := BindingWedgeGiveups() - giveupsBefore; got != 1 {
		t.Fatalf("durable EBUSY incremented BindingWedgeGiveups by %d, want 1", got)
	}
}
