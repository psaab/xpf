package sysinfo

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWriteProcessesSummaryCPUUnavailableVsValidZero20807(t *testing.T) {
	origRead, origSleep := readProcStat, cpuSleep
	t.Cleanup(func() {
		readProcStat = origRead
		cpuSleep = origSleep
	})
	cpuSleep = func(time.Duration) {}

	psFixture := []byte("PID USER PRI NI VSZ RSS STAT TIME %CPU COMMAND\n42 root 20 0 2048 1024 R 00:01 12.5 fixture\n")

	t.Run("failed_second_read_renders_unavailable", func(t *testing.T) {
		calls := 0
		readProcStat = func() ([]byte, error) {
			calls++
			if calls == 1 {
				return []byte("cpu  100 0 50 1000 0 0 0 0 0 0\n"), nil
			}
			return nil, errors.New("injected /proc/stat read failure")
		}
		var out strings.Builder
		WriteProcessesSummary(&out, psFixture)
		got := out.String()
		if !strings.Contains(got, "CPU: unavailable") {
			t.Fatalf("failed second /proc/stat read did not render unavailable:\n%s", got)
		}
		if strings.Contains(got, "0.0% user") {
			t.Fatalf("failed second /proc/stat read printed measured zeros:\n%s", got)
		}
		if !strings.Contains(got, "fixture") {
			t.Fatalf("process rows missing when CPU unavailable:\n%s", got)
		}
	})

	t.Run("identical_nonadvancing_counters_render_unavailable", func(t *testing.T) {
		readProcStat = func() ([]byte, error) {
			return []byte("cpu  100 0 50 1000 0 0 0 0 0 0\n"), nil
		}
		var out strings.Builder
		WriteProcessesSummary(&out, psFixture)
		got := out.String()
		if !strings.Contains(got, "CPU: unavailable") {
			t.Fatalf("identical counters did not render unavailable:\n%s", got)
		}
	})

	t.Run("positive_idle_interval_renders_100pct_idle", func(t *testing.T) {
		calls := 0
		readProcStat = func() ([]byte, error) {
			calls++
			if calls == 1 {
				return []byte("cpu  100 0 50 1000 0 0 0 0 0 0\n"), nil
			}
			return []byte("cpu  100 0 50 1100 0 0 0 0 0 0\n"), nil
		}
		var out strings.Builder
		WriteProcessesSummary(&out, psFixture)
		if !strings.Contains(out.String(), "CPU: 0.0% user, 0.0% system, 100.0% idle") {
			t.Fatalf("positive idle interval mismatch:\n%s", out.String())
		}
	})

	t.Run("valid_all_iowait_interval_remains_measurable", func(t *testing.T) {
		calls := 0
		readProcStat = func() ([]byte, error) {
			calls++
			if calls == 1 {
				return []byte("cpu  100 0 50 1000 10 0 0 0 0 0\n"), nil
			}
			return []byte("cpu  100 0 50 1000 110 0 0 0 0 0\n"), nil
		}
		var out strings.Builder
		WriteProcessesSummary(&out, psFixture)
		if !strings.Contains(out.String(), "CPU: 0.0% user, 0.0% system, 0.0% idle") {
			t.Fatalf("valid all-iowait interval should render measured 0.0%% triple:\n%s", out.String())
		}
	})
}
