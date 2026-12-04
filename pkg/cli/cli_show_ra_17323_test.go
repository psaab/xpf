package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ra"
)

// #17323: console `show ipv6 router-advertisement` renders live raMgr.Status()
// via the shared ra.FormatSenderStatus formatter (byte-identical to gRPC
// ShowText, including active senders, draining withdrawing senders, and
// draining join-timed-out senders), and explicitly labels the configured
// fallback when raMgr is nil (offline CLI / unit test).
func TestShowIPv6RouterAdvertisement17323(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	store.SetCompiledForTesting(&config.Config{
		Protocols: config.ProtocolsConfig{
			RouterAdvertisement: []*config.RAInterfaceConfig{
				{Interface: "ge-0/0/1.0", MaxAdvInterval: 600},
			},
		},
	})

	// 1. Unwired raMgr: explicitly labeled configured fallback.
	offline := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	out := captureStdout(t, func() {
		if err := offline.showIPv6RouterAdvertisement(); err != nil {
			t.Fatalf("showIPv6RouterAdvertisement (offline): %v", err)
		}
	})
	if !strings.Contains(out, "configured (live RA sender status unavailable)") {
		t.Errorf("offline RA view must label itself as configured:\n%s", out)
	}

	// 2. Wired raMgr (no active senders): renders live status instead of
	// conflating configured interfaces with active senders.
	live := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	live.SetRAManager(ra.New())
	out = captureStdout(t, func() {
		if err := live.showIPv6RouterAdvertisement(); err != nil {
			t.Fatalf("showIPv6RouterAdvertisement (live empty): %v", err)
		}
	})
	if !strings.Contains(out, "Router Advertisements: no active senders") {
		t.Errorf("live RA view with empty manager = %q, want no active senders", out)
	}

	// 3. Non-empty live senders (active + draining withdrawing + draining
	// join-timed-out): exercises every field and proves byte-identity with the
	// shared ra.FormatSenderStatus formatter used by gRPC ShowText.
	senders := []ra.SenderInfo{
		{
			Interface:   "ge-0/0/1.0",
			State:       "active",
			SrcAddr:     "fe80::1",
			Lifetime:    1800,
			Preference:  "high",
			MaxInterval: 600,
			MinInterval: 200,
			Managed:     true,
			Other:       true,
			LinkMTU:     1500,
			Prefixes:    []string{"2001:db8:1::/64"},
			DNSServers:  []string{"2001:db8::53", "2001:db8::54"},
			NAT64Prefix: "64:ff9b::/96",
			LastRA:      "3s ago",
		},
		{
			Interface: "ge-0/0/2.0",
			State:     "draining",
		},
		{
			Interface:    "ge-0/0/3.0",
			State:        "draining",
			JoinTimedOut: true,
		},
	}
	livePopulated := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	livePopulated.raStatusFn = func() []ra.SenderInfo { return senders }
	got := captureStdout(t, func() {
		if err := livePopulated.showIPv6RouterAdvertisement(); err != nil {
			t.Fatalf("showIPv6RouterAdvertisement (live populated): %v", err)
		}
	})
	var wantBuf bytes.Buffer
	ra.FormatSenderStatus(&wantBuf, senders)
	if got != wantBuf.String() {
		t.Fatalf("console RA output diverged from shared ra.FormatSenderStatus:\n--- got ---\n%s\n--- want ---\n%s", got, wantBuf.String())
	}
	for _, want := range []string{
		"Router Advertisement: 3 sender(s)",
		"Source address:     fe80::1",
		"Managed flag:       on",
		"Other config flag:  on",
		"Link MTU:           1500",
		"Prefix:             2001:db8:1::/64",
		"DNS servers:        2001:db8::53, 2001:db8::54",
		"PREF64:             64:ff9b::/96",
		"Last RA sent:       3s ago",
		"State:              draining (withdrawing)",
		"State:              draining (join timed out; reclaiming)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("live RA output missing %q:\n%s", want, got)
		}
	}
}
