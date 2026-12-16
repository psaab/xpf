package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

type fabricSnapshotCLIDP20554 struct {
	dataplane.DataPlane
	vals map[uint32]uint64
	errs map[uint32]error
}

func (f *fabricSnapshotCLIDP20554) IsLoaded() bool { return true }

func (f *fabricSnapshotCLIDP20554) ReadGlobalCounter(index uint32) (uint64, error) {
	if err, ok := f.errs[index]; ok {
		return 0, err
	}
	return f.vals[index], nil
}

// TestShowChassisClusterFabricStatisticsUsesReadGlobalCounters20554 verifies
// #20554:
//   - ErrCounterNotPopulated on GlobalCtrFabricRedirect (userspace dataplane)
//     renders "unavailable" with NO warning and NO fabricated 0;
//   - a genuine error on a later counter (e.g. fab1) is NOT masked by the
//     earlier ErrCounterNotPopulated sentinel, emits the genuine warning text,
//     and renders the failed counter as "unavailable" rather than 0.
func TestShowChassisClusterFabricStatisticsUsesReadGlobalCounters20554(t *testing.T) {
	t.Run("known_unsourced_total_renders_unavailable_without_warning", func(t *testing.T) {
		dp := &fabricSnapshotCLIDP20554{
			vals: map[uint32]uint64{
				dataplane.GlobalCtrFabricRedirectFab0: 40,
				dataplane.GlobalCtrFabricRedirectFab1: 50,
				dataplane.GlobalCtrFabricRedirectZone: 10,
				dataplane.GlobalCtrFabricFwdDrop:      3,
			},
			errs: map[uint32]error{
				dataplane.GlobalCtrFabricRedirect: dataplane.ErrCounterNotPopulated,
			},
		}
		c := &CLI{dp: dp}
		out := captureStdout(t, func() {
			if err := c.showChassisClusterFabricStatistics(); err != nil {
				t.Fatalf("showChassisClusterFabricStatistics: %v", err)
			}
		})
		if strings.Contains(out, "warning:") {
			t.Fatalf("known-unsourced counter emitted spurious warning:\n%s", out)
		}
		if strings.Contains(out, "Total redirects:          0") {
			t.Fatalf("known-unsourced counter printed fabricated zero:\n%s", out)
		}
		for _, want := range []string{
			"Total redirects:          unavailable",
			"fab0 redirects:           40",
			"fab1 redirects:           50",
			"Zone-encoded redirects:   10",
			"Redirect drops:           3",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("later_genuine_error_surfaces_unmasked", func(t *testing.T) {
		dp := &fabricSnapshotCLIDP20554{
			vals: map[uint32]uint64{
				dataplane.GlobalCtrFabricRedirectFab0: 40,
				dataplane.GlobalCtrFabricRedirectZone: 10,
				dataplane.GlobalCtrFabricFwdDrop:      3,
			},
			errs: map[uint32]error{
				dataplane.GlobalCtrFabricRedirect:     dataplane.ErrCounterNotPopulated,
				dataplane.GlobalCtrFabricRedirectFab1: errors.New("helper bridge broken"),
			},
		}
		c := &CLI{dp: dp}
		out := captureStdout(t, func() {
			if err := c.showChassisClusterFabricStatistics(); err != nil {
				t.Fatalf("showChassisClusterFabricStatistics: %v", err)
			}
		})
		if !strings.Contains(out, "warning:") || !strings.Contains(out, "helper bridge broken") {
			t.Fatalf("genuine fab1 read error was masked or dropped:\n%s", out)
		}
		if !strings.Contains(out, "fab1 redirects:           unavailable") {
			t.Fatalf("failed fab1 counter did not render unavailable:\n%s", out)
		}
		if !strings.Contains(out, "fab0 redirects:           40") {
			t.Fatalf("healthy fab0 counter missing:\n%s", out)
		}
	})
}
