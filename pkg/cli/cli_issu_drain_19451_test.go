package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
)

func newCLIIssuTestManager19451(t *testing.T) *cluster.Manager {
	t.Helper()
	m := cluster.NewManager(0, 1)
	m.UpdateConfig(&config.ClusterConfig{
		ClusterID: 1,
		NodeID:    0,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	for drained := true; drained; {
		select {
		case <-m.Events():
		default:
			drained = false
		}
	}
	return m
}

func TestHandleRequestSystemSoftwareRefusesUnreadyPeer19451(t *testing.T) {
	m := newCLIIssuTestManager19451(t)
	// Peer alive on RG0 only (RG1 missing -> not ready to take over RG1).
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)

	c := &CLI{
		cluster:    m,
		readLineFn: func() (string, error) { return "yes", nil },
	}
	var err error
	captureStdout(t, func() {
		err = c.handleRequestSystemSoftware([]string{"in-service-upgrade"})
	})
	if !errors.Is(err, cluster.ErrPeerNotTakeoverReady) {
		t.Fatalf("handleRequestSystemSoftware err = %v, want ErrPeerNotTakeoverReady", err)
	}
	for _, rg := range m.GroupStates() {
		if rg.State != cluster.StatePrimary || rg.Weight == 0 || rg.ManualFailover {
			t.Errorf("RG %d mutated despite refusal: %+v", rg.GroupID, rg)
		}
	}
}

func TestHandleRequestSystemSoftwareUnconfirmedTimeoutRollsBackPin19451(t *testing.T) {
	origTimeout, origPoll := issuHandoffTimeout, issuHandoffPoll
	issuHandoffTimeout = 30 * time.Millisecond
	issuHandoffPoll = 5 * time.Millisecond
	t.Cleanup(func() {
		issuHandoffTimeout = origTimeout
		issuHandoffPoll = origPoll
	})

	m := newCLIIssuTestManager19451(t)
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	m.SetPeerGroupStateForTesting(1, cluster.StateSecondary)

	c := &CLI{
		cluster:    m,
		readLineFn: func() (string, error) { return "yes", nil },
	}
	var err error
	out := captureStdout(t, func() {
		err = c.handleRequestSystemSoftware([]string{"in-service-upgrade"})
	})
	if err == nil {
		t.Fatal("handleRequestSystemSoftware returned nil when peer never took over; want error after rollback")
	}
	for _, want := range []string{
		"NOT confirmed",
		"rolled back",
		"Do NOT stop xpfd yet",
		"request chassis cluster failover reset redundancy-group <id>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("CLI output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "systemctl stop") {
		t.Errorf("unconfirmed CLI output must not contain systemctl stop:\n%s", out)
	}

	// Weight-0 pin must be cleared and local node must reclaim primary.
	for _, rg := range m.GroupStates() {
		if rg.ManualFailover || rg.Weight == 0 || rg.State != cluster.StatePrimary {
			t.Errorf("RG %d left pinned/demoted after unconfirmed timeout rollback: %+v", rg.GroupID, rg)
		}
	}
}

func TestHandleRequestSystemSoftwareConfirmedHandoffSucceeds19451(t *testing.T) {
	origTimeout, origPoll := issuHandoffTimeout, issuHandoffPoll
	issuHandoffTimeout = time.Second
	issuHandoffPoll = 5 * time.Millisecond
	t.Cleanup(func() {
		issuHandoffTimeout = origTimeout
		issuHandoffPoll = origPoll
	})

	m := newCLIIssuTestManager19451(t)
	m.SetPeerGroupStateForTesting(0, cluster.StateSecondary)
	m.SetPeerGroupStateForTesting(1, cluster.StateSecondary)

	// Simulate peer taking over as soon as local pre-hook finishes (or shortly after).
	m.SetPreManualFailoverHook(func(rgID int) error {
		if rgID == 1 {
			go func() {
				time.Sleep(15 * time.Millisecond)
				m.SetPeerGroupStateForTesting(0, cluster.StatePrimary)
				m.SetPeerGroupStateForTesting(1, cluster.StatePrimary)
			}()
		}
		return nil
	})

	c := &CLI{
		cluster:    m,
		readLineFn: func() (string, error) { return "yes", nil },
	}
	var err error
	out := captureStdout(t, func() {
		err = c.handleRequestSystemSoftware([]string{"in-service-upgrade"})
	})
	if err != nil {
		t.Fatalf("handleRequestSystemSoftware on confirmed handoff returned %v", err)
	}
	if !strings.Contains(out, "traffic drained to peer") || !strings.Contains(out, "systemctl stop xpfd") {
		t.Errorf("confirmed CLI output missing drain certification:\n%s", out)
	}
	for _, rg := range m.GroupStates() {
		if rg.State != cluster.StateSecondary || rg.Weight != 0 || !rg.ManualFailover {
			t.Errorf("RG %d should remain drained secondary after confirmed handoff: %+v", rg.GroupID, rg)
		}
	}
}
