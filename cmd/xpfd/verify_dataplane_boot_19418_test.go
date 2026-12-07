package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

// #19418: split deploy pre-flight vs every-boot ExecStartPre semantics for
// `xpfd verify-dataplane`.
//
// Deploy/upgrade/bake pre-flight (default, no --boot) MUST remain strictly
// fail-closed across every non-PASS arm (exit 1/3/4/5) with the old dataplane
// still forwarding, regardless of ambient build-time env vars such as
// XPF_SHIM_ALLOW_LOW_HEADROOM=1.
//
// Every-boot ExecStartPre (`xpfd verify-dataplane --boot`) MUST still fail
// closed on kernel verifier REJECT (exit 3) and hard/ABI errors (exit 1), but
// when the running kernel ACCEPTED the shim and headroom is below the 15%
// floor (deploy exit 4) or unmeasured (deploy exit 5), it MUST emit a loud
// WARNING ALARM diagnostic on stderr (preserving kernel, counts, headroom,
// and floor) and exit 0 so xpfd.service starts and opens the early boot
// fences (xpf_input_barrier / xpf_transit_barrier).

func TestVerifyDataplaneBootVsDeploySemantics19418(t *testing.T) {
	passStats := dataplane.ShimVerifierStats{ProcessedInsns: 696219, InsnLimit: 1000000}
	floorStats := dataplane.ShimVerifierStats{ProcessedInsns: 850000, InsnLimit: 1000000}
	lowStats := dataplane.ShimVerifierStats{ProcessedInsns: 977241, InsnLimit: 1000000}
	unmeasuredStats := dataplane.ShimVerifierStats{}
	rejectErr := fmt.Errorf("load: %w", dataplane.ErrUserspaceShimVerifierReject)
	hardErr := fmt.Errorf("live pinned map ABI mismatch")

	tests := []struct {
		name         string
		args         []string
		stats        dataplane.ShimVerifierStats
		kernel       string
		err          error
		wantCode     int
		wantStdout   []string
		forbidStdout []string
		wantStderr   []string
		wantEmptyErr bool
		wantEmptyOut bool
	}{
		{
			name:         "deploy PASS above floor exits 0",
			args:         nil,
			stats:        passStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitOK,
			wantStdout:   []string{"PASS embedded userspace shim", "696219", "1000000", "7.0.0-30-generic", "floor 15.0%"},
			wantEmptyErr: true,
		},
		{
			name:         "deploy PASS at exact floor exits 0",
			args:         nil,
			stats:        floorStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitOK,
			wantStdout:   []string{"PASS embedded userspace shim", "850000", "floor 15.0%"},
			wantEmptyErr: true,
		},
		{
			name:         "deploy low headroom refuses exit 4",
			args:         nil,
			stats:        lowStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitLowHeadroom,
			wantStdout:   []string{"LOW-HEADROOM", "977241", "7.0.0-30-generic", "floor 15.0%"},
			forbidStdout: []string{"PASS"},
			wantEmptyErr: true,
		},
		{
			name:         "deploy --boot=false low headroom still refuses exit 4",
			args:         []string{"--boot=false"},
			stats:        lowStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitLowHeadroom,
			wantStdout:   []string{"LOW-HEADROOM", "977241", "7.0.0-30-generic", "floor 15.0%"},
			forbidStdout: []string{"PASS"},
			wantEmptyErr: true,
		},
		{
			name:         "deploy unmeasured refuses exit 5",
			args:         nil,
			stats:        unmeasuredStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitUnmeasured,
			wantStdout:   []string{"UNMEASURED-HEADROOM", "7.0.0-30-generic", "15.0%"},
			forbidStdout: []string{"PASS"},
			wantEmptyErr: true,
		},
		{
			name:         "deploy --boot=false unmeasured still refuses exit 5",
			args:         []string{"--boot=false"},
			stats:        unmeasuredStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitUnmeasured,
			wantStdout:   []string{"UNMEASURED-HEADROOM", "7.0.0-30-generic", "15.0%"},
			forbidStdout: []string{"PASS"},
			wantEmptyErr: true,
		},
		{
			name:         "deploy verifier reject exits 3",
			args:         nil,
			kernel:       "7.0.0-30-generic",
			err:          rejectErr,
			wantCode:     verifyDataplaneExitReject,
			wantStdout:   []string{"REJECT embedded userspace shim"},
			forbidStdout: []string{"PASS"},
			wantEmptyErr: true,
		},
		{
			name:         "deploy hard error exits 1",
			args:         nil,
			kernel:       "7.0.0-30-generic",
			err:          hardErr,
			wantCode:     verifyDataplaneExitOther,
			wantEmptyOut: true,
			wantStderr:   []string{"verify-dataplane:", "live pinned map ABI mismatch"},
		},
		{
			name:         "boot PASS above floor exits 0 cleanly",
			args:         []string{"--boot"},
			stats:        passStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitOK,
			wantStdout:   []string{"PASS embedded userspace shim", "696219", "7.0.0-30-generic"},
			wantEmptyErr: true,
		},
		{
			name:         "boot low headroom warns loudly on stderr and exits 0",
			args:         []string{"--boot"},
			stats:        lowStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitOK,
			wantEmptyOut: true,
			forbidStdout: []string{"PASS"},
			wantStderr:   []string{"WARNING", "ALARM", "LOW-HEADROOM", "977241", "1000000", "2.28%", "7.0.0-30-generic", "floor 15.0%", "exit 4"},
		},
		{
			name:         "boot --boot=true low headroom warns loudly on stderr and exits 0",
			args:         []string{"--boot=true"},
			stats:        lowStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitOK,
			wantEmptyOut: true,
			forbidStdout: []string{"PASS"},
			wantStderr:   []string{"WARNING", "ALARM", "LOW-HEADROOM", "977241", "exit 4"},
		},
		{
			name:         "boot single-dash -boot low headroom warns loudly and exits 0",
			args:         []string{"-boot"},
			stats:        lowStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitOK,
			wantEmptyOut: true,
			wantStderr:   []string{"WARNING", "ALARM", "LOW-HEADROOM", "977241"},
		},
		{
			name:         "boot unmeasured warns loudly on stderr and exits 0",
			args:         []string{"--boot"},
			stats:        unmeasuredStats,
			kernel:       "7.0.0-30-generic",
			wantCode:     verifyDataplaneExitOK,
			wantEmptyOut: true,
			forbidStdout: []string{"PASS"},
			wantStderr:   []string{"WARNING", "ALARM", "UNMEASURED-HEADROOM", "7.0.0-30-generic", "15.0%", "exit 5"},
		},
		{
			name:         "boot verifier reject STILL fails closed with exit 3",
			args:         []string{"--boot"},
			kernel:       "7.0.0-30-generic",
			err:          rejectErr,
			wantCode:     verifyDataplaneExitReject,
			wantStdout:   []string{"REJECT embedded userspace shim"},
			forbidStdout: []string{"PASS"},
			wantEmptyErr: true,
		},
		{
			name:         "boot hard error STILL fails closed with exit 1",
			args:         []string{"--boot"},
			kernel:       "7.0.0-30-generic",
			err:          hardErr,
			wantCode:     verifyDataplaneExitOther,
			wantEmptyOut: true,
			wantStderr:   []string{"verify-dataplane:", "live pinned map ABI mismatch"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := runVerifyDataplaneCLI(tc.args, &stdout, &stderr, gateWith(tc.stats, tc.kernel, tc.err))
			if got != tc.wantCode {
				t.Fatalf("exit = %d, want %d; stdout=%q stderr=%q", got, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantEmptyOut && stdout.Len() != 0 {
				t.Fatalf("expected empty stdout, got %q", stdout.String())
			}
			if tc.wantEmptyErr && stderr.Len() != 0 {
				t.Fatalf("expected empty stderr, got %q", stderr.String())
			}
			for _, want := range tc.wantStdout {
				if !strings.Contains(stdout.String(), want) {
					t.Fatalf("stdout %q missing %q", stdout.String(), want)
				}
			}
			for _, forbid := range tc.forbidStdout {
				if strings.Contains(stdout.String(), forbid) {
					t.Fatalf("stdout %q unexpectedly contains %q", stdout.String(), forbid)
				}
			}
			for _, want := range tc.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Fatalf("stderr %q missing %q", stderr.String(), want)
				}
			}
		})
	}
}

func TestVerifyDataplaneIgnoresBuildOverrideEnvInDeployMode19418(t *testing.T) {
	t.Setenv("XPF_SHIM_ALLOW_LOW_HEADROOM", "1")
	lowStats := dataplane.ShimVerifierStats{ProcessedInsns: 977241, InsnLimit: 1000000}

	var stdout, stderr bytes.Buffer
	got := runVerifyDataplaneCLI(nil, &stdout, &stderr, gateWith(lowStats, "7.0.0-30-generic", nil))
	if got != verifyDataplaneExitLowHeadroom {
		t.Fatalf("deploy mode with XPF_SHIM_ALLOW_LOW_HEADROOM=1: exit = %d, want %d; stdout=%q stderr=%q",
			got, verifyDataplaneExitLowHeadroom, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	got = runVerifyDataplaneCLI(nil, &stdout, &stderr, gateWith(dataplane.ShimVerifierStats{}, "7.0.0-30-generic", nil))
	if got != verifyDataplaneExitUnmeasured {
		t.Fatalf("deploy mode unmeasured with XPF_SHIM_ALLOW_LOW_HEADROOM=1: exit = %d, want %d; stdout=%q stderr=%q",
			got, verifyDataplaneExitUnmeasured, stdout.String(), stderr.String())
	}
}

func TestVerifyDataplaneFlagValidation19418(t *testing.T) {
	if got := classifyCommand([]string{"xpfd", "verify-dataplane", "--boot"}); got != cmdVerifyDataplane {
		t.Fatalf("classifyCommand(verify-dataplane --boot) = %d, want cmdVerifyDataplane (%d)", got, cmdVerifyDataplane)
	}

	badArgvs := [][]string{
		{"--unknown"},
		{"-x"},
		{"--allow-low-headroom"},
		{"/tmp/bad.o"},
		{"--boot", "/tmp/bad.o"},
		{"/tmp/bad.o", "--boot"},
		{"--boot=notabool"},
		{"--boot", "--unknown"},
		{"--boot", "--obj", "/tmp/bad.o"},
		{"--obj", "/tmp/bad.o", "--boot"},
		{"--", "--boot"},
	}
	for _, argv := range badArgvs {
		t.Run(strings.Join(argv, "_"), func(t *testing.T) {
			called := false
			gate := func() (dataplane.ShimVerifierStats, string, error) {
				called = true
				return dataplane.ShimVerifierStats{ProcessedInsns: 1, InsnLimit: 1000000}, "7.0.0", nil
			}
			var stdout, stderr bytes.Buffer
			got := runVerifyDataplaneCLI(argv, &stdout, &stderr, gate)
			if got != verifyDataplaneExitUsage {
				t.Fatalf("args=%q: exit = %d, want %d; stdout=%q stderr=%q", argv, got, verifyDataplaneExitUsage, stdout.String(), stderr.String())
			}
			if called {
				t.Fatalf("args=%q: verifier gate ran despite invalid flags/args", argv)
			}
			if stdout.Len() != 0 {
				t.Fatalf("args=%q: expected empty stdout, got %q", argv, stdout.String())
			}
			if stderr.Len() == 0 {
				t.Fatalf("args=%q: expected usage diagnostic on stderr", argv)
			}
		})
	}
}

func TestCapabilityCheckAdvertisesVerifyDataplaneBoot19418(t *testing.T) {
	var buf bytes.Buffer
	writeCapabilityCheck(&buf)
	out := buf.String()
	for _, want := range []string{
		"configdb-envelope-version=",
		"configdb-min-reader-version=",
		"verify-dataplane-boot=1\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("--capability-check output missing %q:\n%s", want, out)
		}
	}
}
