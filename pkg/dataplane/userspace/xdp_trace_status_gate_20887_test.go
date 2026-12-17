package userspace

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/cilium/ebpf"
)

var _ perCPUStatsMapLookup = (*ebpf.Map)(nil)

type stubPerCPUStatsMap20887 struct {
	lookups atomic.Int64
	values  map[uint32][]uint64
}

func (s *stubPerCPUStatsMap20887) Lookup(key, valueOut any) error {
	s.lookups.Add(1)
	k, ok := key.(uint32)
	if !ok {
		return fmt.Errorf("unexpected key type %T", key)
	}
	dst, ok := valueOut.(*[]uint64)
	if !ok {
		return fmt.Errorf("unexpected valueOut type %T", valueOut)
	}
	if vals, exists := s.values[k]; exists {
		cp := make([]uint64, len(vals))
		copy(cp, vals)
		*dst = cp
		return nil
	}
	*dst = []uint64{0, 0}
	return nil
}

func installStubPerCPUStatsMap20887(t *testing.T, m *Manager, name string, stub perCPUStatsMapLookup) {
	t.Helper()
	key := statsMapOverrideKey{mgr: m, name: name}
	statsMapOverrides.Store(key, stub)
	statsMapOverrideCount.Add(1)
	t.Cleanup(func() {
		statsMapOverrides.Delete(key)
		statsMapOverrideCount.Add(-1)
	})
}

// TestDisabledXDPTraceSkipsBranchMapLookups20887 pins #20887:
// when XPF_DEBUG_XDP_TRACE is disabled (unset/0/false), recurring status
// publications and direct readXDPBranchStatsLocked calls perform zero per-CPU
// lookups on userspace_branch_stats and publish nil XDPBranchCounters while
// degraded-path counter collection remains active and accurate.
func TestDisabledXDPTraceSkipsBranchMapLookups20887(t *testing.T) {
	for _, envVal := range []string{"", "0", "false"} {
		t.Run("env="+envVal, func(t *testing.T) {
			t.Setenv(xdpTraceEnvVar, envVal)
			m := New()
			branchStub := &stubPerCPUStatsMap20887{
				values: map[uint32][]uint64{
					11: {3, 4},       // session_hit_redirect = 7
					21: {10, 25, 5},  // redirect = 40
					9:  {0, 0, 0, 0}, // wg_steer = 0 (omitted)
				},
			}
			degradedStub := &stubPerCPUStatsMap20887{
				values: map[uint32][]uint64{
					15: {7, 11},   // transit_drop = 18
					19: {2, 0, 3}, // land_drop = 5
				},
			}
			installStubPerCPUStatsMap20887(t, m, mapNameUserspaceShimBranchStats, branchStub)
			installStubPerCPUStatsMap20887(t, m, mapNameUserspaceShimDegradedStats, degradedStub)

			for pub := 1; pub <= 2; pub++ {
				st := ProcessStatus{PID: 4242}
				m.mu.Lock()
				m.recordHelperStatusLocked(&st)
				m.mu.Unlock()

				if got := branchStub.lookups.Load(); got != 0 {
					t.Fatalf("publication %d: disabled XDP trace performed %d branch-stats map lookups, want 0", pub, got)
				}
				if st.XDPBranchCounters != nil {
					t.Fatalf("publication %d: disabled XDP trace published XDPBranchCounters=%v, want nil", pub, st.XDPBranchCounters)
				}
				if got, want := st.DegradedPathCounters["transit_drop"], uint64(18); got != want {
					t.Fatalf("publication %d: DegradedPathCounters[transit_drop] = %d, want %d", pub, got, want)
				}
				if got, want := st.DegradedPathCounters["land_drop"], uint64(5); got != want {
					t.Fatalf("publication %d: DegradedPathCounters[land_drop] = %d, want %d", pub, got, want)
				}
				if len(st.DegradedPathCounters) != 2 {
					t.Fatalf("publication %d: DegradedPathCounters len = %d (%v), want 2 nonzero reasons", pub, len(st.DegradedPathCounters), st.DegradedPathCounters)
				}
			}

			// Direct readXDPBranchStatsLocked must also short-circuit with zero lookups.
			m.mu.Lock()
			direct := m.readXDPBranchStatsLocked()
			m.mu.Unlock()
			if direct != nil {
				t.Fatalf("direct readXDPBranchStatsLocked while disabled = %v, want nil", direct)
			}
			if got := branchStub.lookups.Load(); got != 0 {
				t.Fatalf("after direct read while disabled: branch-stats lookups = %d, want 0", got)
			}
			if got, want := degradedStub.lookups.Load(), int64(2*len(degradedPathReasonNames)); got != want {
				t.Fatalf("degraded-stats lookups = %d, want %d across 2 publications", got, want)
			}
			cached, ok := m.CachedStatus()
			if !ok {
				t.Fatal("CachedStatus returned ok=false after status publications")
			}
			if cached.XDPBranchCounters != nil {
				t.Fatalf("CachedStatus().XDPBranchCounters = %v, want nil while tracing disabled", cached.XDPBranchCounters)
			}
		})
	}
}

// TestXDPTraceEnableDisableEnableTransitionsClearStaleCounters20887 pins #20887:
//   - Tracing enabled reads all 28 per-CPU branch arms, sums across CPUs, and
//     omits zero arms while keeping degraded-path counters unchanged.
//   - Transitioning enabled -> disabled stops all recurring lookups (0 new
//     lookups across multiple publications) and clears any stale trace counters
//     from both a reused ProcessStatus struct and the manager's cached status.
//   - Transitioning disabled -> enabled resumes per-CPU reads and publishes the
//     fresh counter snapshot.
func TestXDPTraceEnableDisableEnableTransitionsClearStaleCounters20887(t *testing.T) {
	m := New()
	branchStub := &stubPerCPUStatsMap20887{
		values: map[uint32][]uint64{
			11: {3, 4},       // session_hit_redirect = 7
			21: {10, 25, 5},  // redirect = 40
			9:  {0, 0, 0, 0}, // wg_steer = 0
		},
	}
	degradedStub := &stubPerCPUStatsMap20887{
		values: map[uint32][]uint64{
			15: {7, 11}, // transit_drop = 18
		},
	}
	installStubPerCPUStatsMap20887(t, m, mapNameUserspaceShimBranchStats, branchStub)
	installStubPerCPUStatsMap20887(t, m, mapNameUserspaceShimDegradedStats, degradedStub)

	// Phase 1: enabled — reads all 28 arms and sums across CPUs.
	t.Setenv(xdpTraceEnvVar, "1")
	st := ProcessStatus{PID: 5150}
	m.mu.Lock()
	m.recordHelperStatusLocked(&st)
	m.mu.Unlock()

	if got, want := branchStub.lookups.Load(), int64(len(xdpBranchArmNames)); got != want {
		t.Fatalf("enabled phase: branch-stats lookups = %d, want %d", got, want)
	}
	if len(st.XDPBranchCounters) != 2 || st.XDPBranchCounters["redirect"] != 40 || st.XDPBranchCounters["session_hit_redirect"] != 7 {
		t.Fatalf("enabled phase: XDPBranchCounters = %v, want redirect=40 session_hit_redirect=7", st.XDPBranchCounters)
	}
	if st.DegradedPathCounters["transit_drop"] != 18 {
		t.Fatalf("enabled phase: DegradedPathCounters[transit_drop] = %d, want 18", st.DegradedPathCounters["transit_drop"])
	}
	cached, ok := m.CachedStatus()
	if !ok || cached.XDPBranchCounters["redirect"] != 40 || cached.XDPBranchCounters["session_hit_redirect"] != 7 {
		t.Fatalf("enabled phase: CachedStatus().XDPBranchCounters = %v (ok=%v), want redirect=40 session_hit_redirect=7", cached.XDPBranchCounters, ok)
	}

	// Phase 2: enabled -> disabled — zero new lookups across two publications,
	// and stale counters on both a reused ProcessStatus and CachedStatus/Status
	// are cleared to nil.
	t.Setenv(xdpTraceEnvVar, "0")
	reused := ProcessStatus{
		PID:               5150,
		XDPBranchCounters: map[string]uint64{"redirect": 40, "stale_arm": 999},
	}
	for pub := 1; pub <= 2; pub++ {
		m.mu.Lock()
		m.recordHelperStatusLocked(&reused)
		m.mu.Unlock()

		if got, want := branchStub.lookups.Load(), int64(len(xdpBranchArmNames)); got != want {
			t.Fatalf("disabled phase pub %d: branch-stats lookups advanced to %d, want unchanged %d", pub, got, want)
		}
		if reused.XDPBranchCounters != nil {
			t.Fatalf("disabled phase pub %d: stale XDPBranchCounters survived on status: %v", pub, reused.XDPBranchCounters)
		}
		if reused.DegradedPathCounters["transit_drop"] != 18 {
			t.Fatalf("disabled phase pub %d: DegradedPathCounters[transit_drop] = %d, want 18", pub, reused.DegradedPathCounters["transit_drop"])
		}
		cached, ok = m.CachedStatus()
		if !ok || cached.XDPBranchCounters != nil {
			t.Fatalf("disabled phase pub %d: CachedStatus().XDPBranchCounters = %v (ok=%v), want nil", pub, cached.XDPBranchCounters, ok)
		}
		live, err := m.Status()
		if err != nil || live.XDPBranchCounters != nil {
			t.Fatalf("disabled phase pub %d: Status().XDPBranchCounters = %v (err=%v), want nil", pub, live.XDPBranchCounters, err)
		}
	}

	// Phase 3: disabled -> enabled — resumes lookups and publishes fresh sums.
	branchStub.values = map[uint32][]uint64{
		9:  {9, 1},     // wg_steer = 10
		11: {0, 0},     // session_hit_redirect = 0 (now omitted)
		21: {100, 200}, // redirect = 300
	}
	t.Setenv(xdpTraceEnvVar, "yes")
	st3 := ProcessStatus{PID: 5150}
	m.mu.Lock()
	m.recordHelperStatusLocked(&st3)
	m.mu.Unlock()

	if got, want := branchStub.lookups.Load(), int64(2*len(xdpBranchArmNames)); got != want {
		t.Fatalf("re-enabled phase: branch-stats lookups = %d, want %d", got, want)
	}
	if len(st3.XDPBranchCounters) != 2 || st3.XDPBranchCounters["redirect"] != 300 || st3.XDPBranchCounters["wg_steer"] != 10 {
		t.Fatalf("re-enabled phase: XDPBranchCounters = %v, want redirect=300 wg_steer=10", st3.XDPBranchCounters)
	}
	if _, stale := st3.XDPBranchCounters["session_hit_redirect"]; stale {
		t.Fatalf("re-enabled phase: zeroed arm session_hit_redirect remained in XDPBranchCounters: %v", st3.XDPBranchCounters)
	}
	cached, ok = m.CachedStatus()
	if !ok || cached.XDPBranchCounters["redirect"] != 300 || cached.XDPBranchCounters["wg_steer"] != 10 {
		t.Fatalf("re-enabled phase: CachedStatus().XDPBranchCounters = %v (ok=%v), want redirect=300 wg_steer=10", cached.XDPBranchCounters, ok)
	}
	if st3.DegradedPathCounters["transit_drop"] != 18 {
		t.Fatalf("re-enabled phase: DegradedPathCounters[transit_drop] = %d, want 18", st3.DegradedPathCounters["transit_drop"])
	}
}
