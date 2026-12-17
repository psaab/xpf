package lb

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func makeTenVIPConfig20772() *config.LoadBalancerConfig {
	vips := make(map[string]*config.LoadBalancerVIP, 10)
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("default/svc-%02d", i)
		vips[name] = &config.LoadBalancerVIP{
			Name:     name,
			Address:  fmt.Sprintf("10.96.1.%d", i+1),
			Protocol: "tcp",
			Port:     80,
			Mode:     "dnat",
			Backends: []*config.LoadBalancerBackend{
				{Address: fmt.Sprintf("10.244.0.%d", i+1), Weight: 100, HasWeight: true},
			},
		}
	}
	return &config.LoadBalancerConfig{VIPs: vips}
}

func TestSyncBackendsBatchSingleProgramBuildAndNoOpSkip20772(t *testing.T) {
	t.Parallel()

	var pushes atomic.Int32
	var lastProg Program
	mgr := New(func(p Program) error {
		pushes.Add(1)
		lastProg = p
		return nil
	}, nil)
	if err := mgr.SetConfig(makeTenVIPConfig20772()); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if err := mgr.RegisterAgent("k8s", 60); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}

	// ConfiguredVIPs must read VIP headers without triggering an effective program build.
	buildsBefore := mgr.ProgramBuildCount()
	vips := mgr.ConfiguredVIPs()
	if len(vips) != 10 {
		t.Fatalf("ConfiguredVIPs len = %d, want 10", len(vips))
	}
	if got := mgr.ProgramBuildCount(); got != buildsBefore {
		t.Fatalf("ConfiguredVIPs incremented ProgramBuildCount from %d to %d", buildsBefore, got)
	}

	// 1. Initial 10-VIP batch: exactly ONE program build and ONE dataplane push.
	batch := make(map[string][]BackendInput, 10)
	for i := 0; i < 10; i++ {
		batch[fmt.Sprintf("default/svc-%02d", i)] = []BackendInput{
			{Address: fmt.Sprintf("10.244.1.%d", i+1), TargetPort: 8080, Weight: 100},
		}
	}
	pushesBefore := pushes.Load()
	buildsBefore = mgr.ProgramBuildCount()
	perErrs, err := mgr.SyncBackendsBatch("k8s", batch)
	if err != nil || len(perErrs) != 0 {
		t.Fatalf("SyncBackendsBatch(10 VIPs): perErrs=%v err=%v", perErrs, err)
	}
	if got := mgr.ProgramBuildCount() - buildsBefore; got != 1 {
		t.Fatalf("10-VIP SyncBackendsBatch program builds = %d, want 1", got)
	}
	if got := pushes.Load() - pushesBefore; got != 1 {
		t.Fatalf("10-VIP SyncBackendsBatch dataplane pushes = %d, want 1", got)
	}

	// 2. Unchanged 10-VIP replay: ZERO program builds and ZERO dataplane pushes.
	pushesBefore = pushes.Load()
	buildsBefore = mgr.ProgramBuildCount()
	perErrs, err = mgr.SyncBackendsBatch("k8s", batch)
	if err != nil || len(perErrs) != 0 {
		t.Fatalf("SyncBackendsBatch(unchanged): perErrs=%v err=%v", perErrs, err)
	}
	if got := mgr.ProgramBuildCount() - buildsBefore; got != 0 {
		t.Fatalf("unchanged 10-VIP SyncBackendsBatch program builds = %d, want 0", got)
	}
	if got := pushes.Load() - pushesBefore; got != 0 {
		t.Fatalf("unchanged 10-VIP SyncBackendsBatch pushes = %d, want 0", got)
	}

	// 3. Mutate 2 VIPs + withdraw 1 VIP in one batch: ONE program build & ONE push
	// exposing all 3 changes atomically.
	batch["default/svc-02"] = []BackendInput{{Address: "10.244.2.2", TargetPort: 8080, Weight: 100}}
	batch["default/svc-07"] = []BackendInput{{Address: "10.244.2.7", TargetPort: 8080, Weight: 100}}
	batch["default/svc-09"] = nil
	pushesBefore = pushes.Load()
	buildsBefore = mgr.ProgramBuildCount()
	perErrs, err = mgr.SyncBackendsBatch("k8s", batch)
	if err != nil || len(perErrs) != 0 {
		t.Fatalf("SyncBackendsBatch(2 changed + 1 withdrawn): perErrs=%v err=%v", perErrs, err)
	}
	if got := mgr.ProgramBuildCount() - buildsBefore; got != 1 {
		t.Fatalf("2-changed+1-withdrawn SyncBackendsBatch program builds = %d, want 1", got)
	}
	if got := pushes.Load() - pushesBefore; got != 1 {
		t.Fatalf("2-changed+1-withdrawn SyncBackendsBatch pushes = %d, want 1", got)
	}
	byName := make(map[string]ProgramVIP, len(lastProg.VIPs))
	for _, v := range lastProg.VIPs {
		byName[v.Name] = v
	}
	if byName["default/svc-02"].Backends[0].Address != "10.244.2.2" ||
		byName["default/svc-07"].Backends[0].Address != "10.244.2.7" ||
		byName["default/svc-09"].Backends[0].Address != "10.244.0.10" {
		t.Fatalf("batched program missing updates: svc-02=%+v svc-07=%+v svc-09=%+v",
			byName["default/svc-02"].Backends, byName["default/svc-07"].Backends, byName["default/svc-09"].Backends)
	}

	// 4. Per-VIP capacity rejection does not block valid sibling updates.
	oversized := make([]BackendInput, MaxBackendsPerVIP+1)
	for i := range oversized {
		oversized[i] = BackendInput{Address: fmt.Sprintf("10.244.%d.%d", (i/250)+10, (i%250)+1), Weight: 100}
	}
	perErrs, err = mgr.SyncBackendsBatch("k8s", map[string][]BackendInput{
		"default/svc-00": oversized,
		"default/svc-01": {{Address: "10.244.3.1", TargetPort: 8080, Weight: 100}},
	})
	if err != nil {
		t.Fatalf("unexpected batch sync error: %v", err)
	}
	if !errors.Is(perErrs["default/svc-00"], ErrTooManyBackends) {
		t.Fatalf("expected ErrTooManyBackends for svc-00, got %v", perErrs)
	}
	prog := mgr.EffectiveProgram()
	for _, v := range prog.VIPs {
		if v.Name == "default/svc-01" && v.Backends[0].Address != "10.244.3.1" {
			t.Fatalf("sibling valid VIP svc-01 was not updated: %+v", v.Backends)
		}
		if v.Name == "default/svc-00" && v.Backends[0].Address != "10.244.1.1" {
			t.Fatalf("rejected oversized VIP svc-00 unexpectedly mutated: %+v", v.Backends)
		}
	}
}

func TestSyncBackendsBatchRetriesAfterTransientPushFailure20772(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	mgr := New(func(_ Program) error {
		// Fail the second push (first batch sync after SetConfig).
		if attempts.Add(1) == 2 {
			return errors.New("transient push error")
		}
		return nil
	}, nil)
	if err := mgr.SetConfig(makeTenVIPConfig20772()); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if err := mgr.RegisterAgent("k8s", 60); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	batch := map[string][]BackendInput{
		"default/svc-00": {{Address: "10.244.9.1", TargetPort: 8080, Weight: 100}},
	}
	if _, err := mgr.SyncBackendsBatch("k8s", batch); err == nil {
		t.Fatal("expected transient push error on first batch sync")
	}
	// Retrying the identical batch MUST still run syncProgram because syncPending is true.
	if _, err := mgr.SyncBackendsBatch("k8s", batch); err != nil {
		t.Fatalf("retry of identical batch after transient failure failed: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("push attempts = %d, want 3 (SetConfig + failed batch + retried batch)", got)
	}
}

func TestSyncBackendsBatchConcurrentLinearizabilityAndAllInvalidNoEmptyPush20772(t *testing.T) {
	t.Parallel()

	// 1. All-invalid batch before SetConfig (lastDigest == "") must NOT push an empty Program{}.
	var preCfgPushes atomic.Int32
	mgrEmpty := New(func(_ Program) error {
		preCfgPushes.Add(1)
		return nil
	}, nil)
	if err := mgrEmpty.RegisterAgent("k8s", 60); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	buildsBefore := mgrEmpty.ProgramBuildCount()
	perErrs, err := mgrEmpty.SyncBackendsBatch("k8s", map[string][]BackendInput{
		"nonexistent-vip": {{Address: "10.244.1.1", Weight: 100}},
	})
	if err != nil {
		t.Fatalf("unexpected syncErr on all-invalid batch: %v", err)
	}
	if len(perErrs) != 1 {
		t.Fatalf("expected 1 per-VIP error, got %v", perErrs)
	}
	if got := preCfgPushes.Load(); got != 0 {
		t.Fatalf("all-invalid batch before SetConfig pushed %d times, want 0", got)
	}
	if got := mgrEmpty.ProgramBuildCount() - buildsBefore; got != 0 {
		t.Fatalf("all-invalid batch before SetConfig built program %d times, want 0", got)
	}

	// 2. Concurrent push linearizability: while batch A is in flight inside pushFn,
	// batch B mutates another VIP (setting syncPending=true); final pushed program
	// must reflect BOTH updates.
	pushAStarted := make(chan struct{})
	pushARelease := make(chan struct{})
	var pushAOnce sync.Once
	var pushMu sync.Mutex
	var lastProg Program

	mgr := New(func(p Program) error {
		pushMu.Lock()
		lastProg = p
		pushMu.Unlock()
		for _, v := range p.VIPs {
			if v.Name == "default/svc-00" && len(v.Backends) == 1 && v.Backends[0].Address == "10.244.8.1" {
				pushAOnce.Do(func() {
					close(pushAStarted)
					<-pushARelease
				})
			}
		}
		return nil
	}, nil)
	if err := mgr.SetConfig(makeTenVIPConfig20772()); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if err := mgr.RegisterAgent("k8s", 60); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = mgr.SyncBackendsBatch("k8s", map[string][]BackendInput{
			"default/svc-00": {{Address: "10.244.8.1", TargetPort: 8080, Weight: 100}},
		})
	}()
	<-pushAStarted

	// While push A is blocked in pushFn, run batch B updating svc-01.
	bDone := make(chan struct{})
	go func() {
		defer close(bDone)
		_, _ = mgr.SyncBackendsBatch("k8s", map[string][]BackendInput{
			"default/svc-01": {{Address: "10.244.8.2", TargetPort: 8080, Weight: 100}},
		})
	}()
	// Wait until B has mutated agent state and set m.syncPending = true under m.mu.
	for {
		mgr.mu.Lock()
		pending := mgr.syncPending
		mgr.mu.Unlock()
		if pending {
			break
		}
	}
	close(pushARelease)
	wg.Wait()
	<-bDone

	pushMu.Lock()
	final := lastProg
	pushMu.Unlock()
	byName := make(map[string]ProgramVIP, len(final.VIPs))
	for _, v := range final.VIPs {
		byName[v.Name] = v
	}
	if byName["default/svc-00"].Backends[0].Address != "10.244.8.1" ||
		byName["default/svc-01"].Backends[0].Address != "10.244.8.2" {
		t.Fatalf("concurrent batches lost update: svc-00=%+v svc-01=%+v",
			byName["default/svc-00"].Backends, byName["default/svc-01"].Backends)
	}
}
