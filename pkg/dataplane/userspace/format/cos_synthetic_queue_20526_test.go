package format

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	userspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestFormatCoSSyntheticBestEffortParity20526 pins the #14637/#19310/#20526
// synthetic best-effort queue rules against userspace-dp/src/afxdp/
// forwarding_build/cos.rs:
//  1. Renamed low-priority queue-0 class suppresses synthetic best-effort (both
//     config-only and runtime-merged — no phantom row survives).
//  2. Unset scheduler priority on queue 0 defaults to "low" and also suppresses
//     synthetic best-effort.
//  3. Real queues without best-effort and without low-priority queue 0 (e.g.
//     high-priority queue 0 or non-zero queue) synthesize a residual-only
//     best-effort queue (Guarantee=no, Transmit rate=-) using the global
//     forwarding-class table for its queue ID (skipping IDs owned by other
//     global classes).
//  4. Shaped unit with no scheduler-map keeps the full-root guaranteed
//     synthetic best-effort queue (Guarantee=yes, Transmit rate=shaping rate).
func TestFormatCoSSyntheticBestEffortParity20526(t *testing.T) {
	t.Parallel()

	t.Run("renamed low-priority queue-0 suppresses phantom best-effort", func(t *testing.T) {
		t.Parallel()
		cfg := &config.Config{
			ClassOfService: &config.ClassOfServiceConfig{
				ForwardingClasses: map[string]*config.CoSForwardingClass{
					"be": {Name: "be", Queue: 0},
				},
				Schedulers: map[string]*config.CoSScheduler{
					"be-sched": {Name: "be-sched", TransmitRateBytes: 12_500_000, TransmitRateExact: true, Priority: "low"},
				},
				SchedulerMaps: map[string]*config.CoSSchedulerMap{
					"sm": {Name: "sm", Entries: map[string]*config.CoSSchedulerMapEntry{
						"be": {ForwardingClass: "be", Scheduler: "be-sched"},
					}},
				},
				Interfaces: map[string]*config.CoSInterface{
					"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.CoSInterfaceUnit{
						0: {Unit: 0, ShapingRateBytes: 125_000_000, SchedulerMap: "sm"},
					}},
				},
			},
			Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			}},
		}

		// Config-only view: no synthetic best-effort row.
		outCfg := FormatCoSInterfaceSummary(cfg, nil, "ge-0/0/0.0")
		if strings.Contains(outCfg, "best-effort") {
			t.Fatalf("config-only view synthesized phantom best-effort beside low-priority queue-0 class:\n%s", outCfg)
		}
		if !strings.Contains(outCfg, "be") {
			t.Fatalf("config-only view missing renamed queue-0 class 'be':\n%s", outCfg)
		}

		// Runtime-merged view (helper reports only queue 0 'be'): phantom row must not appear.
		garTrue := true
		status := &userspace.ProcessStatus{
			CoSInterfaces: []userspace.CoSInterfaceStatus{{
				InterfaceName:    "ge-0/0/0.0",
				ShapingRateBytes: 125_000_000,
				Queues: []userspace.CoSQueueStatus{{
					QueueID:           0,
					ForwardingClass:   "be",
					Priority:          5,
					Exact:             true,
					GuaranteeEnabled:  &garTrue,
					TransmitRateBytes: 12_500_000,
				}},
			}},
		}
		outRT := FormatCoSInterfaceSummary(cfg, status, "ge-0/0/0.0")
		if strings.Contains(outRT, "best-effort") {
			t.Fatalf("runtime-merged view retained phantom best-effort beside low-priority queue-0 class:\n%s", outRT)
		}
	})

	t.Run("unset priority on queue-0 defaults to low and suppresses synthesis", func(t *testing.T) {
		t.Parallel()
		cfg := &config.Config{
			ClassOfService: &config.ClassOfServiceConfig{
				ForwardingClasses: map[string]*config.CoSForwardingClass{
					"bulk": {Name: "bulk", Queue: 0},
				},
				Schedulers: map[string]*config.CoSScheduler{
					"bulk-sched": {Name: "bulk-sched", TransmitRateBytes: 10_000_000},
				},
				SchedulerMaps: map[string]*config.CoSSchedulerMap{
					"sm": {Name: "sm", Entries: map[string]*config.CoSSchedulerMapEntry{
						"bulk": {ForwardingClass: "bulk", Scheduler: "bulk-sched"},
					}},
				},
				Interfaces: map[string]*config.CoSInterface{
					"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.CoSInterfaceUnit{
						0: {Unit: 0, ShapingRateBytes: 125_000_000, SchedulerMap: "sm"},
					}},
				},
			},
			Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			}},
		}
		out := FormatCoSInterfaceSummary(cfg, nil, "ge-0/0/0.0")
		if strings.Contains(out, "best-effort") {
			t.Fatalf("queue-0 with unset (default low) priority must suppress synthetic best-effort:\n%s", out)
		}
	})

	t.Run("omitted best-effort beside real queues is residual-only and avoids global class IDs", func(t *testing.T) {
		t.Parallel()
		cfg := &config.Config{
			ClassOfService: &config.ClassOfServiceConfig{
				ForwardingClasses: map[string]*config.CoSForwardingClass{
					// Queue 0 is claimed globally by "voice" (high), queue 1 by "other-global"
					// (not in this interface's map), so synthetic best-effort must pick queue 2.
					"voice":        {Name: "voice", Queue: 0},
					"other-global": {Name: "other-global", Queue: 1},
				},
				Schedulers: map[string]*config.CoSScheduler{
					"voice-sched": {Name: "voice-sched", TransmitRateBytes: 12_500_000, Priority: "strict-high"},
				},
				SchedulerMaps: map[string]*config.CoSSchedulerMap{
					"sm": {Name: "sm", Entries: map[string]*config.CoSSchedulerMapEntry{
						"voice": {ForwardingClass: "voice", Scheduler: "voice-sched"},
					}},
				},
				Interfaces: map[string]*config.CoSInterface{
					"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.CoSInterfaceUnit{
						0: {Unit: 0, ShapingRateBytes: 125_000_000, SchedulerMap: "sm"},
					}},
				},
			},
			Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			}},
		}
		out := FormatCoSInterfaceSummary(cfg, nil, "ge-0/0/0.0")
		var beLine string
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "best-effort") {
				beLine = line
				break
			}
		}
		if beLine == "" {
			t.Fatalf("expected synthetic best-effort fallback beside strict-high queue 0:\n%s", out)
		}
		fields := strings.Fields(beLine)
		// Columns: Queue Owner Class Priority Exact Guarantee TransmitRate ...
		if len(fields) < 7 {
			t.Fatalf("unexpected best-effort row %q in:\n%s", beLine, out)
		}
		if fields[0] != "2" {
			t.Errorf("synthetic best-effort queue ID = %s, want 2 (skipping global IDs 0 and 1):\n%s", fields[0], out)
		}
		if fields[5] != "no" {
			t.Errorf("synthetic best-effort beside real queues Guarantee = %s, want no (residual-only):\n%s", fields[5], out)
		}
		if fields[6] != "-" {
			t.Errorf("synthetic best-effort beside real queues Transmit rate = %s, want -:\n%s", fields[6], out)
		}
	})

	t.Run("shaped unit without scheduler-map retains full-root guaranteed synthetic best-effort", func(t *testing.T) {
		t.Parallel()
		cfg := &config.Config{
			ClassOfService: &config.ClassOfServiceConfig{
				ForwardingClasses: map[string]*config.CoSForwardingClass{
					"best-effort": {Name: "best-effort", Queue: 3},
					"other":       {Name: "other", Queue: 0},
				},
				Interfaces: map[string]*config.CoSInterface{
					"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.CoSInterfaceUnit{
						0: {Unit: 0, ShapingRateBytes: 125_000_000},
					}},
				},
			},
			Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			}},
		}
		out := FormatCoSInterfaceSummary(cfg, nil, "ge-0/0/0.0")
		var beLine string
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "best-effort") {
				beLine = line
				break
			}
		}
		if beLine == "" {
			t.Fatalf("expected synthetic best-effort for shaped-no-map unit:\n%s", out)
		}
		fields := strings.Fields(beLine)
		if len(fields) < 8 {
			t.Fatalf("unexpected best-effort row %q in:\n%s", beLine, out)
		}
		if fields[0] != "3" {
			t.Errorf("synthetic best-effort queue ID = %s, want global best-effort ID 3:\n%s", fields[0], out)
		}
		if fields[5] != "yes" {
			t.Errorf("shaped-no-map synthetic best-effort Guarantee = %s, want yes:\n%s", fields[5], out)
		}
		if fields[6]+" "+fields[7] != "1.00 Gb/s" {
			t.Errorf("shaped-no-map synthetic best-effort Transmit rate = %s %s, want 1.00 Gb/s:\n%s", fields[6], fields[7], out)
		}
	})
}
