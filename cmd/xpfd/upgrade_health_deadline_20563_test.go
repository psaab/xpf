package main

import (
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/upgrade"
)

func TestUpgradeHealthDeadlineValidation20563(t *testing.T) {
	accept := []struct {
		args []string
		want time.Duration
	}{
		{nil, upgrade.DefaultStartHealthDeadline},
		{[]string{"--health-deadline=0"}, upgrade.DefaultStartHealthDeadline},
		{[]string{"--health-deadline=0s"}, upgrade.DefaultStartHealthDeadline},
		{[]string{"--health-deadline=" + upgrade.MinStartHealthDeadline.String()}, upgrade.MinStartHealthDeadline},
		{[]string{"--health-deadline=45s"}, 45 * time.Second},
		{[]string{"--rollback", "--health-deadline=15s"}, 15 * time.Second},
		{[]string{"--rolling", "--health-deadline=20s"}, 20 * time.Second},
	}
	for _, tc := range accept {
		flags, err := parseUpgradeArgs(tc.args)
		if err != nil {
			t.Errorf("parseUpgradeArgs(%v) = %v; want accepted", tc.args, err)
			continue
		}
		if flags.healthDeadline != tc.want {
			t.Errorf("parseUpgradeArgs(%v) health deadline = %s, want %s", tc.args, flags.healthDeadline, tc.want)
		}
		if got := newUpgradeConfig(flags).StartHealthDeadline; got != tc.want {
			t.Errorf("newUpgradeConfig(%v).StartHealthDeadline = %s, want %s", tc.args, got, tc.want)
		}
	}

	refuse := []struct {
		args []string
		want string
	}{
		{[]string{"--health-deadline=-1s"}, "is negative"},
		{[]string{"--rollback", "--health-deadline=-500ms"}, "is negative"},
		{[]string{"--rolling", "--health-deadline=-1ns"}, "is negative"},
		{[]string{"--health-deadline=1ns"}, "below the " + upgrade.MinStartHealthDeadline.String() + " minimum"},
		{[]string{"--health-deadline=100ms"}, "below the " + upgrade.MinStartHealthDeadline.String() + " minimum"},
		{[]string{"--health-deadline=4s"}, "below the " + upgrade.MinStartHealthDeadline.String() + " minimum"},
	}
	for _, tc := range refuse {
		_, err := parseUpgradeArgs(tc.args)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseUpgradeArgs(%v) = %v; want error containing %q", tc.args, err, tc.want)
		}
	}
}
