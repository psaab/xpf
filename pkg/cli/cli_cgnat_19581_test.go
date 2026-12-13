package cli

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestShowNATConsistencyAndRequestTestLogging19581(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	c := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)

	testLogCalls := 0
	c.SetCGNATCallbacks(
		func() (*dpuserspace.NATConsistencyReportWire, error) {
			return &dpuserspace.NATConsistencyReportWire{
				PoolsAudited:      2,
				ActivePBABlocks:   6,
				QuarantinedBlocks: 1,
				AllocatedPorts:    48,
				ActiveSessions:    48,
				Consistent:        false,
				Violations: []dpuserspace.NATConsistencyViolationWire{{
					PoolName: "cgnat-pool",
					Check:    "block_port_mismatch",
					Detail:   "subscriber 100.64.0.10 block [1024..1087] active_ports=2 != occupied=1",
				}},
			}, nil
		},
		func() (string, error) {
			testLogCalls++
			return "Emitted synthetic RFC 8158 test event (ipfix=1 syslog=1)", nil
		},
	)

	out, err := captureStdout19582(t, func() error { return c.handleShowNAT([]string{"consistency"}) })
	if err != nil {
		t.Fatalf("show security nat consistency: %v", err)
	}
	for _, want := range []string{
		"NAT Consistency Audit: INCONSISTENT",
		"Pools audited:      2",
		"Active PBA blocks:  6",
		"Quarantined blocks: 1",
		"pool=cgnat-pool",
		"[block_port_mismatch]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show security nat consistency missing %q:\n%s", want, out)
		}
	}

	out, err = captureStdout19582(t, func() error { return c.handleRequestSecurityNAT([]string{"test-logging"}) })
	if err != nil {
		t.Fatalf("request security nat test-logging: %v", err)
	}
	if testLogCalls != 1 || !strings.Contains(out, "Emitted synthetic RFC 8158 test event") {
		t.Fatalf("unexpected test-logging result: calls=%d out=%q", testLogCalls, out)
	}

	if err := c.handleRequestSecurityNAT([]string{"bogus"}); err == nil {
		t.Fatal("expected error for unknown request security nat target")
	}
	if err := c.handleRequestSecurityNAT([]string{"test-logging", "extra"}); err == nil {
		t.Fatal("expected usage error for extra arg to request security nat test-logging")
	}

	// Seat 3 #1/#4: printNATSourceCGNATSummary uses passed-in occ (no duplicate
	// Status() RPC), sorts pool names, includes LogDrops/Quarantined pools, and
	// sanitizes ANSI escape sequences via termsafe.
	occ := map[string]dpuserspace.SourceNATPoolStatus{
		"pool-b\x1b[31m": {PoolName: "pool-b\x1b[31m", PBAEnabled: true, PBABlockSize: 64, PBAActiveBlocks: 3},
		"pool-a":         {PoolName: "pool-a", NATLogEventsDroppedTotal: 4},
	}
	sumOut, err := captureStdout19582(t, func() error {
		c.printNATSourceCGNATSummary(occ)
		return nil
	})
	if err != nil {
		t.Fatalf("printNATSourceCGNATSummary: %v", err)
	}
	if strings.ContainsRune(sumOut, '\x1b') {
		t.Fatalf("printNATSourceCGNATSummary leaked raw ESC byte: %q", sumOut)
	}
	if idxA, idxB := strings.Index(sumOut, "pool-a"), strings.Index(sumOut, "pool-b"); idxA < 0 || idxB < 0 || idxA >= idxB {
		t.Fatalf("expected pool-a before pool-b in:\n%s", sumOut)
	}
}
