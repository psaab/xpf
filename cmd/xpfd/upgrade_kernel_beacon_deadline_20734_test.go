package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestUpgradeKernelBeaconDeadlineValidation20734(t *testing.T) {
	accept := []struct {
		verb string
		args []string
		want time.Duration
	}{
		{"promote", nil, 20 * time.Second},
		{"promote", []string{"--beacon-deadline=0"}, 0},
		{"promote", []string{"--beacon-deadline=0s"}, 0},
		{"promote", []string{"--beacon-deadline=5s"}, 5 * time.Second},
		{"promote", []string{"--beacon-deadline=45s"}, 45 * time.Second},
		{"arm", []string{"--beacon-deadline=10s", "6.18.1"}, 10 * time.Second},
	}
	for _, tc := range accept {
		flags, err := parseKernelVerbArgs(tc.verb, tc.args)
		if err != nil {
			t.Errorf("parseKernelVerbArgs(%q, %v) = %v; want accepted", tc.verb, tc.args, err)
			continue
		}
		if flags.beaconDeadline != tc.want {
			t.Errorf("parseKernelVerbArgs(%q, %v).beaconDeadline = %s, want %s",
				tc.verb, tc.args, flags.beaconDeadline, tc.want)
		}
	}

	refuse := []struct {
		verb string
		args []string
	}{
		{"promote", []string{"--beacon-deadline=-1ns"}},
		{"promote", []string{"--beacon-deadline=-500ms"}},
		{"promote", []string{"--beacon-deadline=-5s"}},
		{"arm", []string{"--beacon-deadline=-1s", "6.18.1"}},
		{"status", []string{"--beacon-deadline=-1s"}},
	}
	for _, tc := range refuse {
		_, err := parseKernelVerbArgs(tc.verb, tc.args)
		if err == nil || !strings.Contains(err.Error(), "negative") {
			t.Errorf("parseKernelVerbArgs(%q, %v) = %v; want negative-duration rejection",
				tc.verb, tc.args, err)
		}
	}

	// Verify positive beacon deadline reaches the production ForwardBeacon probe
	// with a live (non-expired) context budget. Helper status returns up-but-not-
	// forwarding so the test stays independent of host/netns default routes.
	var sawLiveDeadline bool
	var helperStatusCalled bool
	restoreUnit := swapUnitActive(func(ctx context.Context, _ string) (bool, error) {
		dl, ok := ctx.Deadline()
		if ok && time.Until(dl) > 0 {
			sawLiveDeadline = true
		}
		return true, nil
	})
	defer restoreUnit()
	restoreStatus := swapHelperStatus(func(string, time.Duration) (bool, bool, int, error) {
		helperStatusCalled = true
		return true, false, 1, nil
	})
	defer restoreStatus()
	restoreSock := swapControlSock(func(string) string { return "/unused.sock" })
	defer restoreSock()

	flags, err := parseKernelVerbArgs("promote", []string{"--beacon-deadline=2s"})
	if err != nil {
		t.Fatalf("parseKernelVerbArgs positive: %v", err)
	}
	cfg := newKernelConfig(flags.journalPath, flags.strictWatchdog, flags.beaconDeadline, flags.unit)
	if cfg.BeaconDeadline != 2*time.Second {
		t.Fatalf("cfg.BeaconDeadline = %s, want 2s", cfg.BeaconDeadline)
	}
	_, _ = cfg.Sys.ForwardBeacon(cfg.BeaconDeadline)
	if !sawLiveDeadline {
		t.Fatal("ForwardBeacon did not pass a positive deadline context to unit probe")
	}
	if !helperStatusCalled {
		t.Fatal("ForwardBeacon did not advance past unit probe into helper status check")
	}
}
