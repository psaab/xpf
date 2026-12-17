package rpm

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #20824: when the latest RPM attempt failed/timed out after an earlier
// success, WriteProbeResults must NOT pair the historical RTT inline on the
// current "Status: fail" line; it must label the historical RTT separately
// with its own success timestamp while retaining min/max/avg aggregates, and
// a subsequent success must update the current inline RTT.
func TestWriteProbeResultsDoesNotPairHistoricalRTTWithFailedAttempt_20824(t *testing.T) {
	tSuccess := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	tFail := tSuccess.Add(15 * time.Second)
	tRecover := tFail.Add(15 * time.Second)

	// 1. Successful 8ms probe: inline Status: pass, RTT: 8ms.
	res := &ProbeResult{
		ProbeName:     "wan-probe",
		TestName:      "t1",
		ProbeType:     "icmp-ping",
		Target:        "198.51.100.1",
		LastStatus:    "pass",
		LastRTT:       8 * time.Millisecond,
		MinRTT:        8 * time.Millisecond,
		MaxRTT:        8 * time.Millisecond,
		AvgRTT:        8 * time.Millisecond,
		TotalSent:     1,
		TotalRecv:     1,
		LastProbeAt:   tSuccess,
		LastSuccessAt: tSuccess,
	}
	var passBuf bytes.Buffer
	WriteProbeResults(&passBuf, []*ProbeResult{res})
	if !strings.Contains(passBuf.String(), "Status: pass, RTT: 8ms\n") {
		t.Fatalf("pass output missing inline RTT:\n%s", passBuf.String())
	}

	// 2. Subsequent timeout/failure: Status line MUST NOT contain RTT: 8ms;
	// historical aggregates remain and Last successful RTT is explicitly dated.
	res.LastStatus = "fail"
	res.SuccFail = 1
	res.TotalSent = 2
	res.LastProbeAt = tFail
	var failBuf bytes.Buffer
	WriteProbeResults(&failBuf, []*ProbeResult{res})
	failOut := failBuf.String()
	if strings.Contains(failOut, "Status: fail, RTT:") {
		t.Fatalf("failed status line paired stale RTT with failed attempt:\n%s", failOut)
	}
	if !strings.Contains(failOut, "Status: fail\n") {
		t.Fatalf("failed output missing bare Status: fail line:\n%s", failOut)
	}
	if !strings.Contains(failOut, "Last successful RTT: 8ms (2026-12-16 10:00:00)\n") {
		t.Fatalf("failed output missing dated historical RTT:\n%s", failOut)
	}
	if !strings.Contains(failOut, "RTT: min 8ms, max 8ms, avg 8ms") {
		t.Fatalf("failed output lost historical aggregates:\n%s", failOut)
	}

	// 3. Subsequent 6ms success updates inline current timing cleanly.
	res.LastStatus = "pass"
	res.SuccFail = 0
	res.TotalSent = 3
	res.TotalRecv = 2
	res.LastRTT = 6 * time.Millisecond
	res.MinRTT = 6 * time.Millisecond
	res.LastProbeAt = tRecover
	res.LastSuccessAt = tRecover
	var recBuf bytes.Buffer
	WriteProbeResults(&recBuf, []*ProbeResult{res})
	recOut := recBuf.String()
	if !strings.Contains(recOut, "Status: pass, RTT: 6ms\n") {
		t.Fatalf("recovered output missing updated inline RTT:\n%s", recOut)
	}
	if strings.Contains(recOut, "Last successful RTT:") {
		t.Fatalf("recovered output unexpectedly printed historical-only RTT line:\n%s", recOut)
	}
}

// #20892: SetConfigAndRethMap must precompute TunnelNameMap once per config
// generation so repeated destination-bound probeOpts calls do not rebuild the
// tunnel map on every probe attempt, while a new config generation immediately
// reflects updated tunnel mappings.
func TestProbeOptsReusesPrecomputedTunnelNameMapPerGeneration_20892(t *testing.T) {
	origBuild := rpmBuildTunnelMapFn
	t.Cleanup(func() { rpmBuildTunnelMapFn = origBuild })

	builds := 0
	rpmBuildTunnelMapFn = func(cfg *config.Config) map[string]string {
		builds++
		m := cfg.TunnelNameMap()
		if m == nil {
			return map[string]string{}
		}
		return m
	}

	cfg1 := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"gr-0/0/0": {
					Name: "gr-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Tunnel: &config.TunnelConfig{Name: "gr-0-0-0-u0", Mode: "gre"}},
					},
				},
			},
		},
	}

	m := New()
	m.SetConfigAndRethMap(cfg1, nil)
	if builds != 1 {
		t.Fatalf("builds after first SetConfigAndRethMap = %d, want 1", builds)
	}

	test := &config.RPMTest{Name: "t1", DestinationInterface: "gr-0/0/0.0"}
	for i := 0; i < 10; i++ {
		opts := m.probeOpts(test, "p1/t1")
		if opts.BindDevice != "gr-0-0-0-u0" {
			t.Fatalf("attempt %d BindDevice = %q, want gr-0-0-0-u0", i, opts.BindDevice)
		}
	}
	if builds != 1 {
		t.Fatalf("builds after 10 probeOpts calls = %d, want 1 (#20892)", builds)
	}

	// Empty destination-interface control: no rebuild, empty BindDevice.
	emptyOpts := m.probeOpts(&config.RPMTest{Name: "t2"}, "p1/t2")
	if emptyOpts.BindDevice != "" || builds != 1 {
		t.Fatalf("empty DestinationInterface got (%q, builds=%d), want (\"\", 1)", emptyOpts.BindDevice, builds)
	}

	// Config generation update with new tunnel unit rebuilds once and selects immediately.
	cfg2 := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"gr-0/0/0": {
					Name: "gr-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						1: {Number: 1, Tunnel: &config.TunnelConfig{Name: "gr-0-0-0-u1", Mode: "gre"}},
					},
				},
			},
		},
	}
	m.SetConfigAndRethMap(cfg2, nil)
	if builds != 2 {
		t.Fatalf("builds after second SetConfigAndRethMap = %d, want 2", builds)
	}
	opts2 := m.probeOpts(&config.RPMTest{Name: "t1", DestinationInterface: "gr-0/0/0.1"}, "p1/t1")
	if opts2.BindDevice != "gr-0-0-0-u1" {
		t.Fatalf("updated generation BindDevice = %q, want gr-0-0-0-u1", opts2.BindDevice)
	}
}
