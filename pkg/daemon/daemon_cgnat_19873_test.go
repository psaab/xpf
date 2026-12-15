package daemon

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/flowexport"
)

// TestCGNATReconcileUpdatesSyslogHostnameWithoutRedial19873 pins #19873:
// committing a hostname change with identical CGNAT collector targets must
// update the retained NATAttributionExporter's RFC 5424 HOSTNAME header on
// the next syslog batch without reconstructing the exporter or losing state.
func TestCGNATReconcileUpdatesSyslogHostnameWithoutRedial19873(t *testing.T) {
	mkCfg := func(hostname string) *config.Config {
		return &config.Config{
			System: config.SystemConfig{
				HostName: hostname,
				Syslog: &config.SystemSyslogConfig{
					Hosts: []*config.SyslogHostConfig{
						{Address: "127.0.0.1", Port: 5514},
					},
				},
			},
			ForwardingOptions: config.ForwardingOptionsConfig{
				Sampling: &config.SamplingConfig{
					Instances: map[string]*config.SamplingInstance{
						"cgnat": {
							FamilyInet: &config.SamplingFamily{
								FlowServers: []*config.FlowServer{
									{Address: "127.0.0.1", Port: 4739},
								},
							},
						},
					},
				},
			},
		}
	}

	d := &Daemon{}
	t.Cleanup(d.stopCGNAT)

	d.reconcileCGNAT(mkCfg("fw-alpha"))
	d.cgnatMu.Lock()
	expA := d.natAttrExporter
	d.cgnatMu.Unlock()
	if expA == nil {
		t.Fatal("reconcileCGNAT did not construct natAttrExporter")
	}

	var mu sync.Mutex
	var lines []string
	expA.SetSyslogHook(func(line string) {
		mu.Lock()
		lines = append(lines, line)
		mu.Unlock()
	})

	ev := flowexport.NATAttributionEvent{
		Kind:         "block-alloc",
		PoolName:     "cgnat-pool",
		SubscriberIP: netip.MustParseAddr("100.64.0.20"),
		ExternalIP:   netip.MustParseAddr("203.0.113.20"),
		PortLow:      2048,
		PortHigh:     2111,
		Timestamp:    time.Date(2026, 12, 15, 6, 1, 0, 0, time.UTC),
	}

	expA.FlushBatch([]flowexport.NATAttributionEvent{ev})

	// Commit hostname change with identical collector targets.
	d.reconcileCGNAT(mkCfg("fw-beta"))
	d.cgnatMu.Lock()
	expB := d.natAttrExporter
	d.cgnatMu.Unlock()
	if expB != expA {
		t.Fatal("reconcileCGNAT replaced natAttrExporter instead of updating hostname in place")
	}

	expB.FlushBatch([]flowexport.NATAttributionEvent{ev})

	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 2 {
		t.Fatalf("captured %d syslog lines, want 2", len(lines))
	}
	if !strings.Contains(lines[0], " fw-alpha xpf-nat ") {
		t.Fatalf("first batch missing fw-alpha hostname: %q", lines[0])
	}
	if !strings.Contains(lines[1], " fw-beta xpf-nat ") {
		t.Fatalf("second batch retained stale hostname after reconcileCGNAT: %q", lines[1])
	}
}
