package ra

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestFormatSenderStatusFailedRows19653(t *testing.T) {
	senders := []SenderInfo{
		{
			Interface:   "ge-0/0/1.0",
			State:       "active",
			SrcAddr:     "fe80::1",
			Lifetime:    1800,
			Preference:  "medium",
			MaxInterval: 600,
			MinInterval: 200,
			Prefixes:    []string{"2001:db8:1::/64"},
			LastRA:      "3s ago",
		},
		{
			Interface:     "ge-0/0/2.0",
			State:         "failed",
			FailureReason: "sender not started",
			Lifetime:      1800,
			Preference:    "medium",
			MaxInterval:   600,
			MinInterval:   200,
			Prefixes:      []string{"2001:db8:2::/64"},
			LastRA:        "never",
		},
		{
			Interface:     "ge-0/0/3.0",
			State:         "failed",
			FailureReason: "repeated send failures",
			SrcAddr:       "fe80::3",
			Lifetime:      1800,
			Preference:    "high",
			MaxInterval:   600,
			MinInterval:   200,
			Managed:       true,
			Other:         true,
			LinkMTU:       1500,
			Prefixes:      []string{"2001:db8:3::/64"},
			DNSServers:    []string{"2001:db8::53"},
			NAT64Prefix:   "64:ff9b::/96",
			LastRA:        "4s ago",
		},
		{
			Interface: "ge-0/0/4.0",
			State:     "degraded",
			Lifetime:  1800,
			LastRA:    "never",
		},
	}

	var buf bytes.Buffer
	FormatSenderStatus(&buf, senders)
	out := buf.String()

	sections := strings.Split(out, "\nInterface: ")
	if len(sections) != 5 {
		t.Fatalf("expected 4 interface blocks, got %d:\n%s", len(sections)-1, out)
	}
	activeBlock := sections[1]
	wantedOnlyBlock := sections[2]
	deadAfterSuccessBlock := sections[3]
	unknownNonActiveBlock := sections[4]

	if !strings.Contains(activeBlock, "State:              active") {
		t.Errorf("active row missing explicit active state:\n%s", activeBlock)
	}
	if !strings.Contains(activeBlock, "Source address:     fe80::1") || !strings.Contains(activeBlock, "Router lifetime:    1800s") {
		t.Errorf("active row missing emitted option labels:\n%s", activeBlock)
	}

	if !strings.Contains(wantedOnlyBlock, "State:              failed (sender not started; not advertising)") {
		t.Errorf("wanted-only row missing failed state:\n%s", wantedOnlyBlock)
	}
	if !strings.Contains(wantedOnlyBlock, "Configured source:  (none)") ||
		!strings.Contains(wantedOnlyBlock, "Configured lifetime: 1800s") ||
		!strings.Contains(wantedOnlyBlock, "Configured prefix:  2001:db8:2::/64") ||
		!strings.Contains(wantedOnlyBlock, "Last RA sent:       never") {
		t.Errorf("wanted-only row must distinguish configured options from active emission:\n%s", wantedOnlyBlock)
	}
	if strings.Contains(wantedOnlyBlock, "Source address:") || strings.Contains(wantedOnlyBlock, "Router lifetime:") {
		t.Errorf("wanted-only row must not reuse active emission labels:\n%s", wantedOnlyBlock)
	}

	if !strings.Contains(deadAfterSuccessBlock, "State:              failed (repeated send failures; not advertising)") {
		t.Errorf("dead-after-success row missing failed state:\n%s", deadAfterSuccessBlock)
	}
	if !strings.Contains(deadAfterSuccessBlock, "Configured source:  fe80::3") ||
		!strings.Contains(deadAfterSuccessBlock, "Configured managed: on") ||
		!strings.Contains(deadAfterSuccessBlock, "Configured other:   on") ||
		!strings.Contains(deadAfterSuccessBlock, "Configured MTU:     1500") ||
		!strings.Contains(deadAfterSuccessBlock, "Configured DNS:     2001:db8::53") ||
		!strings.Contains(deadAfterSuccessBlock, "Configured PREF64:  64:ff9b::/96") ||
		!strings.Contains(deadAfterSuccessBlock, "Last RA sent:       4s ago") {
		t.Errorf("dead-after-success row missing configured option labels or last RA:\n%s", deadAfterSuccessBlock)
	}

	if !strings.Contains(unknownNonActiveBlock, "State:              degraded (not advertising)") {
		t.Errorf("non-active non-draining row must render explicit state:\n%s", unknownNonActiveBlock)
	}
}

func TestManagerStatusFormatFailedLifecycle19653(t *testing.T) {
	if _, err := net.InterfaceByName(missingRAInterface15214); err == nil {
		t.Fatalf("host unexpectedly has the missing-interface name %q", missingRAInterface15214)
	}
	requireLo(t)
	getConn, _ := installFakeListen(t)

	m := New()
	defer func() { _ = m.Clear() }()

	// Wanted-not-started interface: fails immediately at Apply.
	if err := m.Apply([]*config.RAInterfaceConfig{
		testCfg("lo"),
		testCfg(missingRAInterface15214),
	}); err == nil {
		t.Fatal("Apply with missing netdev returned nil; want error")
	}

	fc := waitConn(t, getConn, "lo")
	waitWrites(t, fc, 1)

	var activeBuf bytes.Buffer
	FormatSenderStatus(&activeBuf, m.Status())
	activeOut := activeBuf.String()
	if !strings.Contains(activeOut, "State:              active") {
		t.Fatalf("expected active lo sender in output:\n%s", activeOut)
	}
	if !strings.Contains(activeOut, "State:              failed (sender not started; not advertising)") {
		t.Fatalf("expected failed wanted-not-started sender in output:\n%s", activeOut)
	}

	// Now mark the previously active lo sender dead via repeated send failures
	// (set sendDead atomically to avoid racing the owner goroutine's burst).
	m.mu.Lock()
	s := m.senders["lo"]
	m.mu.Unlock()
	s.sendDead.Store(true)

	var deadBuf bytes.Buffer
	FormatSenderStatus(&deadBuf, m.Status())
	deadOut := deadBuf.String()
	if strings.Contains(deadOut, "State:              active") {
		t.Fatalf("no sender should remain active after ENODEV death:\n%s", deadOut)
	}
	if !strings.Contains(deadOut, "State:              failed (repeated send failures; not advertising)") {
		t.Fatalf("dead-after-success lo sender missing failed state:\n%s", deadOut)
	}
	if !strings.Contains(deadOut, "State:              failed (sender not started; not advertising)") {
		t.Fatalf("wanted-only sender missing failed state:\n%s", deadOut)
	}
}
