package nicjournal

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"
)

type fakeGROOps20679 struct {
	mu       sync.Mutex
	features map[string]map[string]FeatureState
	setCalls []groSetCall
	onSetCtx func(ctx context.Context, ifname string, features []string, enable bool) error
}

type groSetCall struct {
	ifname   string
	features []string
	enable   bool
}

func newFakeGROOps20679(devs ...string) *fakeGROOps20679 {
	f := &fakeGROOps20679{
		features: map[string]map[string]FeatureState{},
	}
	for _, dev := range devs {
		f.features[dev] = map[string]FeatureState{
			"rx-gro": {Active: true, Changeable: true},
			"rx-lro": {Active: true, Changeable: true},
		}
	}
	return f
}

func (f *fakeGROOps20679) GetFeatures(ifname string) (map[string]FeatureState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]FeatureState, len(f.features[ifname]))
	for k, v := range f.features[ifname] {
		out[k] = v
	}
	return out, nil
}

func (f *fakeGROOps20679) SetFeatures(ifname string, features []string, enable bool) error {
	return f.SetFeaturesContext(context.Background(), ifname, features, enable)
}

func (f *fakeGROOps20679) SetFeaturesContext(ctx context.Context, ifname string, features []string, enable bool) error {
	if f.onSetCtx != nil {
		if err := f.onSetCtx(ctx, ifname, features, enable); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setCalls = append(f.setCalls, groSetCall{
		ifname:   ifname,
		features: append([]string(nil), features...),
		enable:   enable,
	})
	if m, ok := f.features[ifname]; ok {
		for _, feat := range features {
			st := m[feat]
			st.Active = enable
			m[feat] = st
		}
	}
	return nil
}

func mkSysNetLower(t *testing.T, root, upper, lower string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, upper), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, lower), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", lower), filepath.Join(root, upper, "lower_"+lower)); err != nil {
		t.Fatal(err)
	}
}

func TestLowerGROGuardReconcilesDepartedLowers20679(t *testing.T) {
	sysRoot := t.TempDir()
	mkSysNetLower(t, sysRoot, "vlan10", "lowerA")
	mkSysNetLower(t, sysRoot, "vlan20", "lowerA")
	if err := os.MkdirAll(filepath.Join(sysRoot, "lowerB"), 0o755); err != nil {
		t.Fatal(err)
	}

	jPath := filepath.Join(t.TempDir(), "nic-journal.json")
	nicOps := newFakeNicOps()
	nicOps.ifindices["lowerA"] = 10
	nicOps.ifindices["lowerB"] = 11
	nicOps.procStarts[4001] = 44444
	journal, err := NewJournal(jPath, nicOps)
	if err != nil {
		t.Fatalf("NewJournal: %v", err)
	}
	journal.pidFn = func() int { return 4001 }

	groOps := newFakeGROOps20679("lowerA", "lowerB")
	guard := NewLowerGROGuard(sysRoot, journal, groOps)

	// Both vlan10 and vlan20 sit on lowerA in generic mode.
	guard.Reconcile("vlan10", "generic")
	guard.Reconcile("vlan20", "generic")
	if groOps.features["lowerA"]["rx-gro"].Active {
		t.Fatal("expected lowerA rx-gro disabled")
	}

	// Move vlan10 from lowerA -> lowerB without changing xdpMode.
	if err := os.Remove(filepath.Join(sysRoot, "vlan10", "lower_lowerA")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "lowerB"), filepath.Join(sysRoot, "vlan10", "lower_lowerB")); err != nil {
		t.Fatal(err)
	}
	guard.Reconcile("vlan10", "generic")

	// lowerB is now disabled, while lowerA stays disabled because vlan20 still holds it.
	if groOps.features["lowerB"]["rx-gro"].Active {
		t.Fatal("expected lowerB rx-gro disabled after vlan10 moved to lowerB")
	}
	if groOps.features["lowerA"]["rx-gro"].Active {
		t.Fatal("lowerA must remain disabled while vlan20 still references it")
	}
	if _, ok := journal.Snapshot()["lowerA"]; !ok {
		t.Fatal("lowerA must remain in journal while vlan20 still references it")
	}

	// Now move vlan20 off lowerA as well (still generic mode, no lower).
	if err := os.Remove(filepath.Join(sysRoot, "vlan20", "lower_lowerA")); err != nil {
		t.Fatal(err)
	}
	guard.Reconcile("vlan20", "generic")

	// lowerA's last upper departed: GRO/LRO restored and journal entry forgotten.
	if !groOps.features["lowerA"]["rx-gro"].Active || !groOps.features["lowerA"]["rx-lro"].Active {
		t.Fatalf("expected lowerA GRO/LRO restored after all uppers departed, got %+v", groOps.features["lowerA"])
	}
	if _, still := journal.Snapshot()["lowerA"]; still {
		t.Fatal("expected lowerA forgotten from journal after restoration")
	}
	// lowerB is still held by vlan10.
	if groOps.features["lowerB"]["rx-gro"].Active {
		t.Fatal("expected lowerB to remain disabled while vlan10 holds it")
	}

	// Incomplete sysfs walk (upper sysfs dir transiently missing) must NOT drop lowerB's hold.
	if err := os.RemoveAll(filepath.Join(sysRoot, "vlan10")); err != nil {
		t.Fatal(err)
	}
	guard.Reconcile("vlan10", "generic")
	if groOps.features["lowerB"]["rx-gro"].Active {
		t.Fatal("lowerB hold was wrongly dropped during incomplete sysfs walk")
	}
	if _, ok := journal.Snapshot()["lowerB"]; !ok {
		t.Fatal("lowerB journal entry was wrongly dropped during incomplete sysfs walk")
	}
}

func TestLowerGROGuardReleaseContextBoundsRestoration20688(t *testing.T) {
	sysRoot := t.TempDir()
	mkSysNetLower(t, sysRoot, "bond0", "ethA")
	mkSysNetLower(t, sysRoot, "bond0", "ethB")

	jPath := filepath.Join(t.TempDir(), "nic-journal.json")
	nicOps := newFakeNicOps()
	nicOps.ifindices["ethA"] = 20
	nicOps.ifindices["ethB"] = 21
	nicOps.procStarts[5001] = 55555
	journal, err := NewJournal(jPath, nicOps)
	if err != nil {
		t.Fatalf("NewJournal: %v", err)
	}
	journal.pidFn = func() int { return 5001 }

	groOps := newFakeGROOps20679("ethA", "ethB")
	guard := NewLowerGROGuard(sysRoot, journal, groOps)
	guard.Reconcile("bond0", "generic")

	// Block ethA restoration until ctx is cancelled, and record every attempted restore.
	started := make(chan string, 2)
	var attempted []string
	var attemptMu sync.Mutex
	groOps.onSetCtx = func(ctx context.Context, ifname string, _ []string, enable bool) error {
		if !enable {
			return nil
		}
		attemptMu.Lock()
		attempted = append(attempted, ifname)
		attemptMu.Unlock()
		started <- ifname
		<-ctx.Done()
		return ctx.Err()
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- guard.ReleaseContext(ctx, "bond0")
	}()

	select {
	case first := <-started:
		if first != "ethA" {
			t.Fatalf("expected deterministic sorted restore starting with ethA, got %q", first)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ReleaseContext to begin ethA restoration")
	}

	cancel()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected context.Canceled error from ReleaseContext")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReleaseContext did not return promptly after ctx cancellation")
	}

	attemptMu.Lock()
	gotAttempted := append([]string(nil), attempted...)
	attemptMu.Unlock()
	if !reflect.DeepEqual(gotAttempted, []string{"ethA"}) {
		t.Fatalf("ReleaseContext should stop after cancelled ethA without starting ethB, attempted=%v", gotAttempted)
	}
	// Both holds and journal entries must remain intact for retry/crash recovery.
	snap := journal.Snapshot()
	if _, ok := snap["ethA"]; !ok {
		t.Fatal("ethA journal entry lost after cancelled ReleaseContext")
	}
	if _, ok := snap["ethB"]; !ok {
		t.Fatal("ethB journal entry lost after cancelled ReleaseContext")
	}

	// Uncancelled retry restores both ethA and ethB cleanly and forgets both from journal.
	groOps.onSetCtx = nil
	if err := guard.ReleaseContext(context.Background(), "bond0"); err != nil {
		t.Fatalf("uncancelled ReleaseContext: %v", err)
	}
	if !groOps.features["ethA"]["rx-gro"].Active || !groOps.features["ethB"]["rx-gro"].Active {
		t.Fatalf("expected both lowers restored on retry: ethA=%+v ethB=%+v",
			groOps.features["ethA"], groOps.features["ethB"])
	}
	if len(journal.Snapshot()) != 0 {
		t.Fatalf("expected journal empty after full ReleaseContext, got %+v", journal.Snapshot())
	}
}
