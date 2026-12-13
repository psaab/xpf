package cli

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/lb"
)

func captureStdoutLB(t *testing.T, fn func() error) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("command failed: %v", runErr)
	}
	return buf.String()
}

func TestShowServicesLoadBalancerCLI(t *testing.T) {
	c := &CLI{}
	c.SetLBStateFn(func() lb.StateSnapshot {
		return lb.StateSnapshot{
			Enabled:            true,
			AgentsActive:       1,
			DNATSessionsActive: 9,
			VIPs: []lb.VIPState{
				{
					Name:     "web",
					Address:  "203.0.113.10",
					Protocol: "tcp",
					Port:     443,
					Mode:     "dnat",
					Source:   "health-agent",
					Backends: []lb.BackendState{
						{Address: "10.0.1.11", Weight: 100, TargetPort: 8443, Packets: 42, Bytes: 4200, Connections: 3},
						{Address: "10.0.1.12", Weight: 0, TargetPort: 8443, Drained: true, Packets: 10, Bytes: 1000, Connections: 1},
					},
				},
			},
		}
	})
	c.SetLBAgentsFn(func() []lb.AgentInfo {
		return []lb.AgentInfo{
			{Name: "hc-1", TTLSeconds: 30, VIPs: 1, Backends: 2, ExpiresAt: "2026-12-13T12:00:30Z"},
		}
	})

	full := captureStdoutLB(t, func() error {
		return c.handleShowServices([]string{"load-balancer"})
	})
	for _, want := range []string{"Maglev L4 Load Balancer: 1 VIP(s)", "VIP: web", "10.0.1.11", "active", "10.0.1.12", "draining", "8443"} {
		if !strings.Contains(full, want) {
			t.Errorf("full output missing %q:\n%s", want, full)
		}
	}

	summary := captureStdoutLB(t, func() error {
		return c.handleShowServices([]string{"load-balancer", "summary"})
	})
	if !strings.Contains(summary, "1/2 live") {
		t.Errorf("summary output missing '1/2 live':\n%s", summary)
	}

	agents := captureStdoutLB(t, func() error {
		return c.handleShowServices([]string{"load-balancer", "agents"})
	})
	if !strings.Contains(agents, "hc-1") || !strings.Contains(agents, "30") {
		t.Errorf("agents output missing hc-1:\n%s", agents)
	}
}
