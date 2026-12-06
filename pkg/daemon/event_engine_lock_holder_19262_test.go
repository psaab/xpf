package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/rpm"
)

// #19262: while an event-engine remediation batch is parked on d.applySem
// inside initEventEngine's commitAndApply callback, the store must remain
// exclusively locked under a reserved system:event-engine:* holder so a
// named API/gRPC session cannot inject edits or rollback 0 into the candidate,
// and after commit the lock must be cleanly released.
func TestDaemonEventEngineApplySemWindowBlocksNamedSession19262(t *testing.T) {
	s := newConfigStore(t, t.TempDir()+"/xpf.conf")
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFromInput("system host-name before-event"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatal(err)
	}
	s.ExitConfigure()

	d := &Daemon{
		daemonCtx:        context.Background(),
		store:            s,
		applySem:         semaphore.NewWeighted(1),
		applyBodyForTest: func(*config.Config) {},
	}
	d.initEventEngine()
	defer d.eventEngine.Close()

	// Hold applySem so the event engine's commitAndApply parks deterministically
	// while holding its exclusive system config lock with staged edits.
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	semHeld := true
	releaseSem := func() {
		if semHeld {
			semHeld = false
			d.applySem.Release(1)
		}
	}
	defer releaseSem()

	d.eventEngine.Apply([]*config.EventPolicy{{
		Name:         "failover",
		Events:       []string{"ping_test_failed"},
		PlantClass:   config.EventPlantClassSuperuser,
		ThenCommands: []string{"set system host-name event-remediated"},
	}})
	d.eventEngine.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "p1"})

	// Wait until the event engine has acquired its exclusive system lock and
	// staged its edit (now parked on applySem).
	deadline := time.Now().Add(3 * time.Second)
	var holder string
	for time.Now().Before(deadline) {
		h, locked := s.ConfigHolder()
		if locked && strings.HasPrefix(h, configstore.EventEngineHolderPrefix) &&
			strings.Contains(s.ShowCandidateSet(), "event-remediated") {
			holder = h
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if holder == "" {
		h, locked := s.ConfigHolder()
		t.Fatalf("event engine did not hold reserved lock while parked on applySem; ConfigHolder=(%q, %v)", h, locked)
	}
	if !s.IsExclusiveLocked() {
		t.Fatal("expected exclusive lock while event engine waits on applySem")
	}

	// Named API/gRPC session attempts to inject edits or rollback 0 mid-wait.
	if err := s.SetFromInputAsPlantClass("conn-b", config.EventPlantClassSuperuser, "system host-name hijacked"); !errors.Is(err, configstore.ErrConfigLockedByOther) {
		t.Fatalf("SetFromInputAsPlantClass(conn-b) = %v, want ErrConfigLockedByOther", err)
	}
	if err := s.RollbackAsPlantClass("conn-b", config.EventPlantClassSuperuser, 0); !errors.Is(err, configstore.ErrConfigLockedByOther) {
		t.Fatalf("RollbackAsPlantClass(conn-b, 0) = %v, want ErrConfigLockedByOther", err)
	}

	releaseSem()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && d.eventEngine.Stats().Committed < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if d.eventEngine.Stats().Committed != 1 {
		t.Fatalf("event engine Stats() = %+v, want Committed=1", d.eventEngine.Stats())
	}
	// Wait briefly for defer ExitConfigureSession(holder) to complete after commitFn returns.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h, locked := s.ConfigHolder(); !locked && h == "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if h, locked := s.ConfigHolder(); locked || h != "" {
		t.Fatalf("post-commit ConfigHolder() = (%q, %v), want (\"\", false)", h, locked)
	}
	if active := s.ActiveConfig(); active == nil || active.System.HostName != "event-remediated" {
		t.Fatalf("active host-name = %+v, want event-remediated", active)
	}
	if entries, err := s.ListCommitHistory(0); err != nil || len(entries) == 0 || entries[len(entries)-1].Principal != configstore.EventEnginePrincipal {
		t.Fatalf("journal principal = %+v (err=%v), want %q", entries, err, configstore.EventEnginePrincipal)
	}
}

// #19262: if ForceExitConfigure evicts the event engine while its real
// commitAndApply callback is parked on d.applySem and a successor operator
// enters and stages edits, commitAndApply must refuse promotion with
// ErrConfigHolderTurnover and leave the successor's lock and candidate intact.
func TestDaemonEventEngineForceClearDuringApplySemWaitRefusesTurnover19262(t *testing.T) {
	s := newConfigStore(t, t.TempDir()+"/xpf.conf")
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFromInput("system host-name before-event"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatal(err)
	}
	s.ExitConfigure()

	d := &Daemon{
		daemonCtx:        context.Background(),
		store:            s,
		applySem:         semaphore.NewWeighted(1),
		applyBodyForTest: func(*config.Config) {},
	}
	d.initEventEngine()
	defer d.eventEngine.Close()

	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	semHeld := true
	releaseSem := func() {
		if semHeld {
			semHeld = false
			d.applySem.Release(1)
		}
	}
	defer releaseSem()

	d.eventEngine.Apply([]*config.EventPolicy{{
		Name:         "failover",
		Events:       []string{"ping_test_failed"},
		PlantClass:   config.EventPlantClassSuperuser,
		ThenCommands: []string{"set system host-name event-remediated"},
	}})
	d.eventEngine.HandleEvent(rpm.Event{Name: "ping_test_failed", TestOwner: "wan", TestName: "p1"})

	// Wait until the engine has staged its edit and parked on applySem.
	deadline := time.Now().Add(3 * time.Second)
	parked := false
	for time.Now().Before(deadline) {
		h, locked := s.ConfigHolder()
		if locked && strings.HasPrefix(h, configstore.EventEngineHolderPrefix) &&
			strings.Contains(s.ShowCandidateSet(), "event-remediated") {
			parked = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !parked {
		t.Fatal("event engine did not reach applySem wait")
	}

	// Operator force-clears the lock and conn-b enters and stages different work.
	s.ForceExitConfigure()
	if err := s.EnterConfigureSession("conn-b"); err != nil {
		t.Fatalf("successor EnterConfigureSession(conn-b): %v", err)
	}
	if err := s.SetFromInputAs("conn-b", "system host-name conn-b-staged"); err != nil {
		t.Fatalf("successor SetFromInputAs: %v", err)
	}

	releaseSem()

	// The evicted event-engine batch must reject rather than promoting conn-b's candidate.
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && d.eventEngine.Stats().Rejected < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if st := d.eventEngine.Stats(); st.Rejected != 1 || st.Committed != 0 {
		t.Fatalf("Stats() = %+v, want Rejected=1 Committed=0", st)
	}
	if active := s.ActiveConfig(); active == nil || active.System.HostName != "before-event" {
		t.Fatalf("active host-name = %+v, want before-event (conn-b edits must not promote)", active)
	}
	if h, locked := s.ConfigHolder(); !locked || h != "conn-b" {
		t.Fatalf("ConfigHolder() = (%q, %v), want (\"conn-b\", true)", h, locked)
	}
	if cand := s.ShowCandidateSet(); !strings.Contains(cand, "conn-b-staged") {
		t.Fatalf("conn-b candidate lost after evicted engine returned:\n%s", cand)
	}
}
