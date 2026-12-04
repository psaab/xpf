package api

import (
	"sync"
	"testing"
)

// TestDefaultTLSSelfSignedDirForTestingContract19102 pins the #19102 getter,
// restore closure, and concurrent-reader race safety of
// SetDefaultTLSSelfSignedDirForTesting.
func TestDefaultTLSSelfSignedDirForTestingContract19102(t *testing.T) {
	before := DefaultTLSSelfSignedDirForTesting()
	if before != "/etc/xpf/tls" {
		t.Fatalf("initial DefaultTLSSelfSignedDirForTesting = %q, want /etc/xpf/tls", before)
	}

	dir := t.TempDir()
	restore := SetDefaultTLSSelfSignedDirForTesting(dir)
	if got := DefaultTLSSelfSignedDirForTesting(); got != dir {
		restore()
		t.Fatalf("after SetDefaultTLSSelfSignedDirForTesting: got %q, want %q", got, dir)
	}

	// Verify concurrent readers against a concurrent restore do not data-race
	// under -race (even though callers are documented to avoid concurrent use).
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					v := getDefaultTLSSelfSignedDir()
					if v != dir && v != before {
						t.Errorf("unexpected defaultTLSSelfSignedDir value %q", v)
						return
					}
				}
			}
		}()
	}

	restore()
	close(stop)
	wg.Wait()

	if got := DefaultTLSSelfSignedDirForTesting(); got != before {
		t.Fatalf("after restore: got %q, want %q", got, before)
	}
}
