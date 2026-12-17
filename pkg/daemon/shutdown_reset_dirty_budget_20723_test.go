package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/configstore"
	"golang.org/x/sync/semaphore"
)

func TestResetShutdownBlockedDirtyWriterStaysWithinBudget20723(t *testing.T) {
	seamTransitClose9686(t)

	for _, tc := range []struct {
		name               string
		blockDataplaneStop bool
		exhaustAfterDPStop bool
		wantReasonSubstr   string
	}{
		{
			name:               "dataplane-stop timeout arm",
			blockDataplaneStop: true,
			wantReasonSubstr:   "dataplane stop timed out",
		},
		{
			name:               "reset-helper-state-sweep skipped arm",
			exhaustAfterDPStop: true,
			wantReasonSubstr:   "helper state sweep timed out or skipped",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			origFlag := configstore.ResetHandoffPath
			configstore.ResetHandoffPath = filepath.Join(root, "run", "xpf", "reset-handoff.json")
			if err := os.MkdirAll(filepath.Dir(configstore.ResetHandoffPath), 0o755); err != nil {
				t.Fatalf("mkdir reset handoff dir: %v", err)
			}
			t.Cleanup(func() { configstore.ResetHandoffPath = origFlag })

			// Pre-seed pending handoff before teardown (normal reset invariant).
			if err := configstore.WriteResetHandoff("boot-pre-teardown", configstore.ResetHandoffPending, ""); err != nil {
				t.Fatalf("seed pending reset handoff: %v", err)
			}

			writerBlocked := make(chan struct{})
			releaseWriter := make(chan struct{})
			writerDone := make(chan struct{})
			var seenReason atomic.Value
			origMark := markResetHandoffDirtyFn
			markResetHandoffDirtyFn = func(reason string) error {
				defer close(writerDone)
				seenReason.Store(reason)
				close(writerBlocked)
				<-releaseWriter
				return nil
			}
			t.Cleanup(func() {
				close(releaseWriter)
				select {
				case <-writerBlocked:
					<-writerDone
				default:
				}
				markResetHandoffDirtyFn = origMark
			})

			daemonCtx, cancelDaemon := context.WithCancel(context.Background())
			t.Cleanup(cancelDaemon)

			store, err := configstore.New(filepath.Join(root, "xpf.conf"))
			if err != nil {
				t.Fatalf("configstore.New: %v", err)
			}

			const injectedBudget = 60 * time.Millisecond
			d := &Daemon{
				store:                  store,
				applySem:               semaphore.NewWeighted(1),
				daemonCtx:              daemonCtx,
				shutdownBudgetOverride: injectedBudget,
			}
			if tc.blockDataplaneStop {
				dpGate := make(chan struct{})
				t.Cleanup(func() { close(dpGate) })
				d.setDataplane(&blockingCloseDP19108{gate: dpGate})
			} else {
				d.setDataplane(&budgetTestDP19108{ha: &budgetTestHA19108{}})
			}
			if tc.exhaustAfterDPStop {
				d.shutdownStepObserver = func(step string, _ bool) {
					if step == "dataplane-stop" {
						time.Sleep(injectedBudget + 15*time.Millisecond)
					}
				}
			}
			d.enterResetGeneration()

			var runWg sync.WaitGroup
			t0 := time.Now()
			if err := d.runShutdownSequence(context.Background(), &runWg, func() {}, nil); err != nil {
				t.Fatalf("runShutdownSequence: %v", err)
			}
			elapsed := time.Since(t0)

			if elapsed > 2*time.Second {
				t.Fatalf("reset shutdown with blocked dirty writer took %v; expected bounded return", elapsed)
			}
			select {
			case <-writerBlocked:
			default:
				t.Fatal("expected markResetHandoffDirtyFn to be invoked on timeout arm")
			}
			if got, _ := seenReason.Load().(string); !strings.Contains(got, tc.wantReasonSubstr) {
				t.Fatalf("dirty reason = %q, want substring %q", got, tc.wantReasonSubstr)
			}

			// Pre-persisted pending reset handoff gate must remain intact on disk.
			_, dirty, _, present, err := configstore.ReadResetHandoff()
			if err != nil || !present || dirty != configstore.ResetHandoffPending {
				t.Fatalf("expected persisted pending reset handoff intact on disk, got present=%v dirty=%q err=%v",
					present, dirty, err)
			}
		})
	}
}
