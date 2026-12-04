package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ra"
)

// #17323: console `show ipv6 router-advertisement` renders live raMgr.Status()
// when wired (matching gRPC ShowText), and explicitly labels the configured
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
			t.Fatalf("showIPv6RouterAdvertisement (live): %v", err)
		}
	})
	if !strings.Contains(out, "Router Advertisements: no active senders") {
		t.Errorf("live RA view with empty manager = %q, want no active senders", out)
	}
}
