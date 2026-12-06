package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/upgrade"
)

func TestParseUpgradeArgs_IfActive_19531(t *testing.T) {
	flags, err := parseUpgradeArgs([]string{"--if-active"})
	if err != nil {
		t.Fatalf("parseUpgradeArgs(--if-active) failed: %v", err)
	}
	if !flags.ifActive {
		t.Fatal("expected flags.ifActive=true")
	}

	if _, err := parseUpgradeArgs([]string{"--if-active", "--rolling"}); err == nil || !strings.Contains(err.Error(), "--if-active") {
		t.Fatalf("expected --if-active --rolling to be rejected, got: %v", err)
	}
	if _, err := parseUpgradeArgs([]string{"--if-active", "--rollback"}); err == nil || !strings.Contains(err.Error(), "--if-active") {
		t.Fatalf("expected --if-active --rollback to be rejected, got: %v", err)
	}
}

func TestUpgradeRunExitCode_19531(t *testing.T) {
	if got := upgradeRunExitCode(nil); got != 0 {
		t.Fatalf("upgradeRunExitCode(nil) = %d, want 0", got)
	}
	if got := upgradeRunExitCode(errors.New("generic failure")); got != 1 {
		t.Fatalf("upgradeRunExitCode(generic) = %d, want 1", got)
	}
	wrappedInactive := fmt.Errorf("pre-STOP check: %w", upgrade.ErrUnitInactiveBeforeStop)
	if got := upgradeRunExitCode(wrappedInactive); got != 4 {
		t.Fatalf("upgradeRunExitCode(ErrUnitInactiveBeforeStop) = %d, want 4", got)
	}
	wrappedProbe := fmt.Errorf("pre-STOP probe: %w", upgrade.ErrUnitActiveProbeFailed)
	if got := upgradeRunExitCode(wrappedProbe); got != 5 {
		t.Fatalf("upgradeRunExitCode(ErrUnitActiveProbeFailed) = %d, want 5", got)
	}
}
