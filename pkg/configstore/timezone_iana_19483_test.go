package configstore

// #19483: end-to-end Store commit-check / commit / CheckText rejection and
// public Store.Load / Store.SyncApply tolerant-ingress (#1960 no-brick)
// warning + alarm-deduplication coverage for `system time-zone` IANA zoneinfo
// validation.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestCommitAndCheckTextRejectInvalidSystemTimeZone19483(t *testing.T) {
	reject := []struct {
		tz      string
		wantSub string
	}{
		{"America/Not_A_City", "time-zone"},
		{"America/Los_Angles", "time-zone"},
		{"GMT+2", "Etc/GMT+2"},
		{"GMT-5", "Etc/GMT-5"},
		{"GMT0", "Etc/GMT0"},
		{"America", "directory"},
		{"Local", "process-local sentinel"},
		{"localtime", "/etc/localtime"},
		{"posixrules", "tzcode"},
		{"Factory", "tzcode"},
		{"right/UTC", "tzcode internal namespace"},
		{"posix/UTC", "tzcode internal namespace"},
		{"leapseconds", "time-zone"},
	}
	for _, tc := range reject {
		t.Run(tc.tz, func(t *testing.T) {
			s := newTestStore(t)
			if err := s.EnterConfigure(); err != nil {
				t.Fatalf("EnterConfigure: %v", err)
			}
			if err := s.SetFromInput("system time-zone " + tc.tz); err != nil {
				t.Fatalf("SetFromInput: %v", err)
			}
			if _, err := s.CommitCheck(); err == nil {
				t.Fatalf("CommitCheck accepted invalid time-zone %q", tc.tz)
			} else if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("CommitCheck(%q) = %v, want substring %q", tc.tz, err, tc.wantSub)
			}
			if _, err := s.Commit(); err == nil {
				t.Fatalf("Commit accepted invalid time-zone %q", tc.tz)
			} else if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("Commit(%q) = %v, want substring %q", tc.tz, err, tc.wantSub)
			}
			// Direct CheckText (`xpfd check-config`) rejects the same values.
			if _, err := CheckText("system { time-zone "+tc.tz+"; }\n", -1); err == nil {
				t.Fatalf("CheckText accepted invalid time-zone %q", tc.tz)
			} else if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("CheckText(%q) = %v, want substring %q", tc.tz, err, tc.wantSub)
			}
		})
	}

	// Valid IANA zones commit and pass CheckText cleanly.
	for _, tz := range []string{"UTC", "Etc/UTC", "GMT", "America/New_York", "America/Los_Angeles", "Etc/GMT+2"} {
		t.Run("accept-"+tz, func(t *testing.T) {
			s := newTestStore(t)
			if err := s.EnterConfigure(); err != nil {
				t.Fatalf("EnterConfigure: %v", err)
			}
			if err := s.SetFromInput("system time-zone " + tz); err != nil {
				t.Fatalf("SetFromInput: %v", err)
			}
			cfg, err := s.Commit()
			if err != nil {
				t.Fatalf("Commit(%q) rejected valid IANA zone: %v", tz, err)
			}
			if cfg == nil || cfg.System.TimeZone != tz {
				t.Fatalf("committed TimeZone = %v, want %q", cfg, tz)
			}
			checked, err := CheckText("system { time-zone "+tz+"; }\n", -1)
			if err != nil {
				t.Fatalf("CheckText(%q) rejected valid IANA zone: %v", tz, err)
			}
			if checked == nil || checked.System.TimeZone != tz {
				t.Fatalf("CheckText TimeZone = %v, want %q", checked, tz)
			}
		})
	}
}

func TestCommitRejectsInvalidTimeZoneFromApplyGroups19483(t *testing.T) {
	s := newTestStore(t)
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"groups tz-grp system time-zone America/Not_A_City",
		"apply-groups tz-grp",
	} {
		if err := s.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := s.CommitCheck(); err == nil {
		t.Fatal("CommitCheck accepted invalid time-zone inherited via apply-groups")
	}
}

func assertTolerantTimeZoneConfig19483(t *testing.T, label, tz string, cfg *config.Config) {
	t.Helper()
	if cfg == nil || cfg.System.TimeZone != tz {
		t.Fatalf("%s lost TimeZone %q: %+v", label, tz, cfg)
	}
	var sawSchedulerFailClosed bool
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "system time-zone") &&
			strings.Contains(w, "fail closed") &&
			strings.Contains(w, "scheduler") {
			sawSchedulerFailClosed = true
		}
	}
	if !sawSchedulerFailClosed {
		t.Errorf("%s missing scheduler fail-closed impact warning: %v", label, cfg.Warnings)
	}
	// Verify show system/security alarms concatenation emits exactly ONE
	// time-zone alarm (deduplicated against `[typed-leaf-tolerated]`).
	alarms := append(config.ValidateConfig(cfg), config.ToleratedTypedLeafWarnings(cfg)...)
	tzAlarms := 0
	for _, a := range alarms {
		if strings.Contains(a, "time-zone") {
			tzAlarms++
			if !strings.Contains(a, "fail closed") || !strings.Contains(a, "scheduler") {
				t.Errorf("%s alarm row missing scheduler fail-closed impact: %q", label, a)
			}
		}
	}
	if tzAlarms != 1 {
		t.Errorf("%s show-alarms time-zone count = %d, want 1 (no duplicate): %v", label, tzAlarms, alarms)
	}
}

func TestPublicLoadAndSyncApplyTolerateInvalidTimeZone19483(t *testing.T) {
	for _, tz := range []string{"America/Los_Angles", "GMT+2", "America", "Local", "localtime", "right/UTC"} {
		t.Run(tz, func(t *testing.T) {
			text := fmt.Sprintf(`
system {
    time-zone %s;
}
schedulers {
    scheduler business-hours {
        daily {
            start-time 09:00:00;
            stop-time 17:00:00;
        }
    }
}
`, tz)
			// 1. Public Store.Load() on a persisted legacy config (#1960 no-brick).
			sLoad := newTestStore(t)
			tree, perrs := config.NewParser(text).Parse()
			if len(perrs) > 0 {
				t.Fatalf("parse errors: %v", perrs)
			}
			if err := sLoad.db.WriteActive(tree); err != nil {
				t.Fatalf("WriteActive: %v", err)
			}
			if err := sLoad.Load(); err != nil {
				t.Fatalf("Store.Load(%q) must not brick (#1960): %v", tz, err)
			}
			assertTolerantTimeZoneConfig19483(t, "Store.Load("+tz+")", tz, sLoad.ActiveConfig())

			// 2. Public Store.SyncApply() from an HA peer (#1960 no-brick).
			sSync := newTestStore(t)
			synced, err := sSync.SyncApply(text, nil)
			if err != nil {
				t.Fatalf("Store.SyncApply(%q) must not brick (#1960): %v", tz, err)
			}
			assertTolerantTimeZoneConfig19483(t, "Store.SyncApply("+tz+")", tz, synced)
		})
	}
}
