package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ra"
)

func TestShowIPv6RouterAdvertisementFailedSenders19653(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}

	senders := []ra.SenderInfo{
		{
			Interface:   "ge-0/0/1.0",
			State:       "active",
			SrcAddr:     "fe80::1",
			Lifetime:    1800,
			Preference:  "medium",
			MaxInterval: 600,
			MinInterval: 200,
			LastRA:      "2s ago",
		},
		{
			Interface:     "ge-0/0/2.0",
			State:         "failed",
			FailureReason: "sender not started",
			Lifetime:      1800,
			Preference:    "medium",
			MaxInterval:   600,
			MinInterval:   200,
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
			LastRA:        "5s ago",
		},
	}

	c := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	c.raStatusFn = func() []ra.SenderInfo { return senders }
	got := captureStdout(t, func() {
		if err := c.showIPv6RouterAdvertisement(); err != nil {
			t.Fatalf("showIPv6RouterAdvertisement: %v", err)
		}
	})

	var want bytes.Buffer
	ra.FormatSenderStatus(&want, senders)
	if got != want.String() {
		t.Fatalf("console CLI diverged from shared ra.FormatSenderStatus:\n--- got ---\n%s\n--- want ---\n%s", got, want.String())
	}
	for _, needle := range []string{
		"State:              active",
		"State:              failed (sender not started; not advertising)",
		"State:              failed (repeated send failures; not advertising)",
		"Configured source:  (none)",
		"Configured source:  fe80::3",
	} {
		if !strings.Contains(got, needle) {
			t.Errorf("console RA output missing %q:\n%s", needle, got)
		}
	}
}
