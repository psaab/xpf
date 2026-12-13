package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

func TestShowServicesApplicationIdentificationPrefixAndStatistics19583(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	store.SetCompiledForTesting(&config.Config{
		Services: config.ServicesConfig{
			ApplicationIdentification: true,
			AppID: &config.AppIDConfig{
				MaxPackets:    14,
				MaxBytes:      65536,
				PendingAction: "permit",
			},
		},
	})
	c := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)

	// Prefix resolution: `app statu` -> status.
	outStatus := captureStdout(t, func() {
		if err := c.handleShowServices([]string{"app", "statu"}); err != nil {
			t.Fatalf("handleShowServices(app statu): %v", err)
		}
	})
	if !strings.Contains(outStatus, "Application identification (AppID) status:") {
		t.Fatalf("unexpected status output:\n%s", outStatus)
	}

	// Prefix resolution: `app stati` -> statistics.
	outStats := captureStdout(t, func() {
		if err := c.handleShowServices([]string{"app", "stati"}); err != nil {
			t.Fatalf("handleShowServices(app stati): %v", err)
		}
	})
	if !strings.Contains(outStats, "Application identification (AppID) L7 DPI statistics:") {
		t.Fatalf("unexpected statistics output:\n%s", outStats)
	}

	// Ambiguous prefix `stat` must error instead of guessing.
	if err := c.handleShowServices([]string{"application-identification", "stat"}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous error for `stat`, got: %v", err)
	}
}
