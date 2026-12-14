package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/networkd"
	"github.com/psaab/xpf/pkg/testutil"
	"github.com/psaab/xpf/pkg/vrrp"
)

func validateReloadFDBaseline(base testutil.Snapshot) error {
	if base.FDReadErr != nil {
		return fmt.Errorf("reload leak probe requires valid FD baseline: %w", base.FDReadErr)
	}
	if base.OpenFDs < 0 {
		return fmt.Errorf("reload leak probe requires valid FD baseline: OpenFDs=%d", base.OpenFDs)
	}
	return nil
}

func validateFDPositiveControl(rep testutil.LeakReport) error {
	if !rep.Leaked {
		return fmt.Errorf("FD-only positive control did not trigger Leaked: %s", rep.Detail())
	}
	if rep.Delta.FDProbeErr != nil {
		return fmt.Errorf("FD-only positive control hit FD probe error: %v", rep.Delta.FDProbeErr)
	}
	if rep.Delta.OpenFDs < 1 {
		return fmt.Errorf("FD-only positive control missing positive OpenFDs delta (got %d): %s",
			rep.Delta.OpenFDs, rep.Detail())
	}
	return nil
}

func validateGoroutinePositiveControl(rep testutil.LeakReport) error {
	if !rep.Leaked {
		return fmt.Errorf("goroutine-only positive control did not trigger Leaked: %s", rep.Detail())
	}
	if rep.Delta.Goroutines < 1 {
		return fmt.Errorf("goroutine-only positive control missing positive Goroutines delta (got %d): %s",
			rep.Delta.Goroutines, rep.Detail())
	}
	return nil
}

// TestConfigReloadCyclesNoResourceLeak_19591 wires pkg/testutil.LeakProbe into
// REAL configstore promotion (SyncApply) + production applyConfigLocked +
// networkctlReload cycles (with no stubbing of applyBodyForTest) to assert zero
// goroutine or file-descriptor leaks across repeated config commits/reloads,
// plus independent FD-only and goroutine-only positive controls.
func TestConfigReloadCyclesNoResourceLeak_19591(t *testing.T) {
	networkd.ResetReloadDebtForTest()
	t.Cleanup(networkd.ResetReloadDebtForTest)

	installFakeNetworkctl(t)
	installSSHDSeam(t, &sshdSeamRecorder{})

	storePath := filepath.Join(t.TempDir(), "config.db")
	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		vrrpMgr:  vrrp.NewManager(),
		store:    newConfigStore(t, storePath),
		opts:     Options{NoDataplane: true},
	}
	d.setDataplane(&runtimeOnlyApplyTestDP{})

	applyRev := func(rev int) {
		t.Helper()
		cfgText := fmt.Sprintf("system {\n    host-name reload-leak-19591-%d;\n}\n", rev)
		if _, err := d.store.SyncApply(cfgText, nil); err != nil {
			t.Fatalf("rev %d SyncApply: %v", rev, err)
		}
		if err := d.applyConfigLocked(context.Background(), d.store.ActiveConfig()); err != nil {
			t.Fatalf("rev %d applyConfigLocked: %v", rev, err)
		}
		if err := networkctlReload(); err != nil {
			t.Fatalf("rev %d networkctlReload: %v", rev, err)
		}
	}

	// Warm one full real commit+apply+reload cycle before taking baseline so
	// lazy one-time fixture initialization is already settled.
	applyRev(0)

	probe := testutil.NewLeakProbe(testutil.LeakOptions{
		SettleTimeout:  500 * time.Millisecond,
		SettleInterval: 10 * time.Millisecond,
	})
	if err := validateReloadFDBaseline(probe.Baseline()); err != nil {
		t.Fatalf("initial baseline check failed: %v", err)
	}

	const cycles = 12
	for i := 1; i <= cycles; i++ {
		applyRev(i)
	}
	probe.AssertNoLeak(t)

	// Positive control 1 (FD-only): an intentional descriptor leak alone MUST
	// trigger a positive OpenFDs delta without any goroutine leak masking it.
	leakedFD, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer leakedFD.Close()

	fdRep := probe.Check()
	_ = leakedFD.Close()
	if err := validateFDPositiveControl(fdRep); err != nil {
		t.Fatalf("FD positive control failed: %v", err)
	}
	if !strings.Contains(fdRep.Detail(), os.DevNull) {
		t.Fatalf("FD positive control detail missing %q:\n%s", os.DevNull, fdRep.Detail())
	}
	probe.AssertNoLeak(t)

	// Positive control 2 (goroutine-only): an intentional goroutine leak alone
	// MUST trigger a positive Goroutines delta.
	block := make(chan struct{})
	started := make(chan struct{})
	go func() {
		close(started)
		<-block
	}()
	<-started

	gRep := probe.Check()
	close(block)
	if err := validateGoroutinePositiveControl(gRep); err != nil {
		t.Fatalf("goroutine positive control failed: %v", err)
	}
	probe.AssertNoLeak(t)
}

func TestConfigReloadLeakGateRejectsMissingFDBaseline_19795(t *testing.T) {
	badErrBase := testutil.Snapshot{
		Goroutines: 8,
		OpenFDs:    -1,
		FDReadErr:  errors.New("open /proc/self/fd: permission denied"),
	}
	if err := validateReloadFDBaseline(badErrBase); err == nil {
		t.Fatal("expected unavailable FD baseline with FDReadErr to fail")
	}

	badNegBase := testutil.Snapshot{
		Goroutines: 8,
		OpenFDs:    -1,
	}
	if err := validateReloadFDBaseline(badNegBase); err == nil {
		t.Fatal("expected unavailable FD baseline with OpenFDs=-1 to fail")
	}

	partialErrBase := testutil.Snapshot{
		Goroutines: 8,
		OpenFDs:    12,
		FDReadErr:  errors.New("partial /proc/self/fd read error"),
	}
	if err := validateReloadFDBaseline(partialErrBase); err == nil {
		t.Fatal("expected FD baseline with non-nil FDReadErr to fail")
	}

	validBase := testutil.Snapshot{
		Goroutines: 8,
		OpenFDs:    12,
	}
	if err := validateReloadFDBaseline(validBase); err != nil {
		t.Fatalf("unexpected error for valid baseline: %v", err)
	}

	// Simulate an unavailable initial FD baseline where a goroutine leak still
	// sets Leaked=true while FD delta stays 0: the FD-only control validator
	// MUST reject it rather than passing on the goroutine signal.
	afterWithGoroutineAndFD := testutil.Snapshot{
		Goroutines: 9,
		OpenFDs:    13,
	}
	maskedDelta := afterWithGoroutineAndFD.Since(badErrBase)
	maskedRep := testutil.LeakReport{
		Before: badErrBase,
		After:  afterWithGoroutineAndFD,
		Delta:  maskedDelta,
		Leaked: maskedDelta.Leaked(testutil.DefaultLeakOptions()),
	}
	if !maskedRep.Leaked {
		t.Fatal("expected simulated goroutine delta to mark maskedRep.Leaked=true")
	}
	if err := validateFDPositiveControl(maskedRep); err == nil {
		t.Fatal("expected FD positive control validator to reject report with zero FD delta")
	}
}
