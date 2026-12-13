package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/networkd"
	"github.com/psaab/xpf/pkg/testutil"
	"github.com/psaab/xpf/pkg/vrrp"
)

// TestConfigReloadCyclesNoResourceLeak_19591 wires pkg/testutil.LeakProbe into
// REAL configstore promotion (SyncApply) + production applyConfigLocked +
// networkctlReload cycles (with no stubbing of applyBodyForTest) to assert zero
// goroutine or file-descriptor leaks across repeated config commits/reloads,
// plus a negative control proving an injected leak fails the probe.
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

	const cycles = 12
	for i := 1; i <= cycles; i++ {
		applyRev(i)
	}
	probe.AssertNoLeak(t)

	// Positive control: an intentional FD + goroutine leak during a reload
	// cycle MUST be caught by the same probe.
	leakedFD, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer leakedFD.Close()
	block := make(chan struct{})
	started := make(chan struct{})
	go func() {
		close(started)
		<-block
	}()
	<-started

	rep := probe.Check()
	close(block)
	_ = leakedFD.Close()
	if !rep.Leaked {
		t.Fatalf("positive control failed: probe did not catch injected FD+goroutine leak: %s", rep.Detail())
	}
	probe.AssertNoLeak(t)
}
