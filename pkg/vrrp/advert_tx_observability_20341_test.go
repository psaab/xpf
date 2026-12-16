package vrrp

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
)

// TestAdvertTXFailureObservabilityAndThrottle20341 verifies that persistent
// IPv4 and IPv6 VRRP advertisement transmit errors increment operator-visible
// counters (RXDropStats, InstanceStates, RuntimeStatusSnapshot, Status),
// never falsely claim send success, rate-limit warnings across repeated ticks
// (including the IPv6 no-link-local path), and re-arm warnings after recovery
// (#20341).
func TestAdvertTXFailureObservabilityAndThrottle20341(t *testing.T) {
	var logBuf bytes.Buffer
	prevLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prevLog) })

	m := NewManager()
	vi := newInstance(Instance{
		Interface:         "reth0",
		GroupID:           10,
		Priority:          200,
		AdvertiseInterval: 30,
		VirtualAddresses:  []string{"10.0.0.1/24", "2001:db8::1/64"},
	}, &net.Interface{Name: "reth0", Index: 1, MTU: 1500}, m.eventCh, nil)
	vi.setState(StateMaster)
	m.mu.Lock()
	m.instances[instanceKey{iface: "reth0", groupID: 10}] = vi
	m.mu.Unlock()

	failSend := true
	prevSend := sendPacketFn
	sendPacketFn = func(sender *vrrpInstance, pkt *VRRPPacket, isIPv6 bool) error {
		if sender != vi {
			return nil
		}
		if failSend {
			if isIPv6 {
				return errors.New("no link-local IPv6 address on reth0")
			}
			return errors.New("network is down")
		}
		return nil
	}
	t.Cleanup(func() { sendPacketFn = prevSend })

	// 50 consecutive failed 30ms advert ticks: counters must advance per tick,
	// sendSeq must stay 0, and Warn logs must be throttled to 1 per family.
	for range 50 {
		vi.sendAdvert(200)
	}

	if got := vi.sendSeqNow(); got != 0 {
		t.Fatalf("failed sends advanced sendSeq to %d, want 0", got)
	}

	stats := m.RXDropStats()
	k := vi.key()
	if stats[k+"/tx_errors_ipv4"] != 50 || stats[k+"/tx_errors_ipv6"] != 50 || stats[k+"/tx_errors"] != 100 {
		t.Fatalf("RXDropStats TX errors = (v4=%d, v6=%d, total=%d), want (50, 50, 100)",
			stats[k+"/tx_errors_ipv4"], stats[k+"/tx_errors_ipv6"], stats[k+"/tx_errors"])
	}

	running, _ := m.RuntimeStatusSnapshot()
	ev := running[StateKey("reth0", 10, "")]
	if ev.AdvertTXFailures != 100 || !strings.Contains(ev.LastAdvertTXError, "network is down") || !strings.Contains(ev.LastAdvertTXError, "no link-local IPv6") {
		t.Fatalf("RuntimeStatusSnapshot TX fields = (%d, %q), want (100, both errors)", ev.AdvertTXFailures, ev.LastAdvertTXError)
	}

	states := m.InstanceStates()
	if len(states) != 1 || states[0].AdvertTXFailures != 100 {
		t.Fatalf("InstanceStates TX failures = %+v, want 100", states)
	}

	status := m.Status()
	if !strings.Contains(status, "Advert TX errors: 100") || !strings.Contains(status, "network is down") {
		t.Fatalf("Status() missing TX failure details:\n%s", status)
	}

	warnLines := strings.Count(logBuf.String(), "level=WARN")
	if warnLines != 2 {
		t.Fatalf("expected exactly 2 throttled Warn lines (1 IPv4 + 1 IPv6) across 50 ticks, got %d:\n%s", warnLines, logBuf.String())
	}

	// Recovery clears active error and re-arms immediate warning on a new fault.
	failSend = false
	vi.sendAdvert(200)
	if vi.sendSeqNow() != 1 {
		t.Fatalf("sendSeq after recovery = %d, want 1", vi.sendSeqNow())
	}
	running, _ = m.RuntimeStatusSnapshot()
	if got := running[StateKey("reth0", 10, "")].LastAdvertTXError; got != "" {
		t.Fatalf("LastAdvertTXError after recovery = %q, want empty", got)
	}

	failSend = true
	vi.sendAdvert(200)
	if got := strings.Count(logBuf.String(), "level=WARN"); got != 4 {
		t.Fatalf("expected immediate re-warn after recovery (total 4 Warn lines), got %d:\n%s", got, logBuf.String())
	}
}

// TestSendPacketIPv6NilLinkLocalThrottlesWarn20341 exercises the real
// sendPacketIPv6 path (without stubbing sendPacketFn) when no IPv6 link-local
// address resolves, proving repeated 30 ms ticks emit exactly one Warn rather
// than flooding on every tick (#20341).
func TestSendPacketIPv6NilLinkLocalThrottlesWarn20341(t *testing.T) {
	var logBuf bytes.Buffer
	prevLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prevLog) })

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dummy packet conn: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	vi := newInstance(Instance{
		Interface:         "reth0",
		GroupID:           11,
		Family:            "inet6",
		Priority:          200,
		AdvertiseInterval: 30,
		VirtualAddresses:  []string{"2001:db8::1/64"},
	}, &net.Interface{Name: "reth0", Index: 1, MTU: 1500}, make(chan VRRPEvent, 8), nil)
	vi.ipv6Conn = pc
	vi.addrsFn = func() ([]net.Addr, error) { return nil, nil }

	for range 20 {
		vi.sendAdvert(200)
	}

	total, _, v6, lastErr := vi.advertTXSnapshot()
	if total != 20 || v6 != 20 || !strings.Contains(lastErr, "no link-local IPv6 address") {
		t.Fatalf("real sendPacketIPv6 TX snapshot = (total=%d, v6=%d, err=%q), want (20, 20, no link-local)", total, v6, lastErr)
	}
	if warns := strings.Count(logBuf.String(), "level=WARN"); warns != 1 {
		t.Fatalf("real sendPacketIPv6 nil link-local emitted %d Warn lines across 20 ticks, want 1 (#20341):\n%s", warns, logBuf.String())
	}
}
