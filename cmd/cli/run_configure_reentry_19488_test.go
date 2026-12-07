package main

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/chzyer/readline"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

// #19488: `run configure`, `run configure exclusive`, `run configure private`,
// `run configure shared`, etc. inside remote CLI configuration mode previously
// dispatched into dispatchOperational -> EnterConfigure RPC on the same gRPC
// connection (reclaiming the session's own expired idle lease and wiping its
// staged candidate on the daemon) AND cleared c.editPath = nil.
//
// FAIL-ON-REVERT: removing the `run configure` guard in cmd/cli/shared.go
// turns these tests RED (EnterConfigure RPC is sent, c.editPath is wiped, and
// "Entering configuration mode" is printed).

type runConfigureFake19488 struct {
	pb.BpfrxServiceClient
	enterCalls     int
	enterExclusive []bool
	exitCalls      int
	showTextCalls  int
}

func (f *runConfigureFake19488) EnterConfigure(
	_ context.Context, req *pb.EnterConfigureRequest, _ ...grpc.CallOption,
) (*pb.EnterConfigureResponse, error) {
	f.enterCalls++
	f.enterExclusive = append(f.enterExclusive, req.GetExclusive())
	return &pb.EnterConfigureResponse{}, nil
}

func (f *runConfigureFake19488) ExitConfigure(
	_ context.Context, _ *pb.ExitConfigureRequest, _ ...grpc.CallOption,
) (*pb.ExitConfigureResponse, error) {
	f.exitCalls++
	return &pb.ExitConfigureResponse{}, nil
}

func (f *runConfigureFake19488) GetConfigModeStatus(
	_ context.Context, _ *pb.GetConfigModeStatusRequest, _ ...grpc.CallOption,
) (*pb.GetConfigModeStatusResponse, error) {
	return &pb.GetConfigModeStatusResponse{InConfigMode: true}, nil
}

func (f *runConfigureFake19488) ShowText(
	_ context.Context, _ *pb.ShowTextRequest, _ ...grpc.CallOption,
) (*pb.ShowTextResponse, error) {
	f.showTextCalls++
	return &pb.ShowTextResponse{Output: "xpf-remote-19488\n"}, nil
}

func interactiveCtl19488(t *testing.T, fake pb.BpfrxServiceClient) *ctl {
	t.Helper()
	rl, err := readline.NewEx(&readline.Config{
		Stdin:  io.NopCloser(strings.NewReader("")),
		Stdout: io.Discard,
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("readline.NewEx: %v", err)
	}
	// Drain EOF synchronously so chzyer/readline's Terminal.ioloop goroutine
	// finishes before rl.Close() runs in cleanup (avoids upstream v1.5.1
	// Terminal.ioloop vs Terminal.Close data race under -race).
	_, _ = rl.Readline()
	t.Cleanup(func() { rl.Close() })
	return &ctl{client: fake, rl: rl, username: "admin", hostname: "fw1"}
}

func TestRemoteCLIRunConfigureRejectedInConfigMode19488(t *testing.T) {
	modes := []struct {
		name      string
		enterCmd  string
		exclusive bool
	}{
		{"from-shared", "configure", false},
		{"from-exclusive", "configure exclusive", true},
	}

	reentryCmds := []string{
		"run configure",
		"run configure exclusive",
		"run configure private",
		"run configure shared",
		"top run configure exclusive",
		"run configure | no-more",
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			fake := &runConfigureFake19488{}
			c := interactiveCtl19488(t, fake)

			var err error
			captureStdout(t, func() { err = c.dispatch(mode.enterCmd) })
			if err != nil {
				t.Fatalf("dispatch(%q): %v", mode.enterCmd, err)
			}
			if fake.enterCalls != 1 || fake.enterExclusive[0] != mode.exclusive {
				t.Fatalf("initial enter calls=%d exclusive=%v, want 1 / %v", fake.enterCalls, fake.enterExclusive, mode.exclusive)
			}
			c.editPath = []string{"security", "zones"}

			for _, cmd := range reentryCmds {
				out := captureStdout(t, func() { err = c.dispatch(cmd) })
				if err == nil {
					t.Fatalf("dispatch(%q) succeeded (out=%q); want already-in-configuration-mode error", cmd, out)
				}
				if !strings.Contains(err.Error(), "already in configuration mode") {
					t.Errorf("dispatch(%q) err = %q, want 'already in configuration mode'", cmd, err.Error())
				}
				if strings.Contains(out, "Entering configuration mode") {
					t.Errorf("dispatch(%q) printed enter banner: %q", cmd, out)
				}
				if fake.enterCalls != 1 {
					t.Fatalf("dispatch(%q) sent EnterConfigure RPC (total calls=%d, want 1)", cmd, fake.enterCalls)
				}
				if !c.configMode.Load() {
					t.Fatalf("dispatch(%q) cleared configMode", cmd)
				}
				if got := strings.Join(c.editPath, " "); got != "security zones" {
					t.Fatalf("dispatch(%q) wiped editPath = %q, want %q", cmd, got, "security zones")
				}
			}

			// Defense-in-depth: direct dispatchOperational("configure ...")
			// while configMode is true must also refuse without sending RPC.
			for _, directCmd := range []string{"configure", "configure exclusive"} {
				out := captureStdout(t, func() { err = c.dispatchOperational(directCmd) })
				if err == nil || !strings.Contains(err.Error(), "already in configuration mode") {
					t.Errorf("direct dispatchOperational(%q) = (%q, %v), want already-in-configuration-mode error", directCmd, out, err)
				}
				if fake.enterCalls != 1 {
					t.Fatalf("direct dispatchOperational(%q) sent EnterConfigure RPC (calls=%d)", directCmd, fake.enterCalls)
				}
			}

			// Control: normal `run show version` still works inside config mode.
			out := captureStdout(t, func() { err = c.dispatch("run show version") })
			if err != nil || !strings.Contains(out, "xpf-remote-19488") || fake.showTextCalls != 1 {
				t.Fatalf("run show version = (%q, %v, calls=%d), want version output", out, err, fake.showTextCalls)
			}

			// Control: after top + exit, operational configure (opposite mode) works.
			captureStdout(t, func() { err = c.dispatch("top") })
			if err != nil {
				t.Fatalf("top: %v", err)
			}
			captureStdout(t, func() { err = c.dispatch("exit") })
			if err != nil {
				t.Fatalf("exit: %v", err)
			}
			if c.configMode.Load() {
				t.Fatal("configMode still true after exit")
			}
			nextCmd := "configure exclusive"
			if mode.exclusive {
				nextCmd = "configure"
			}
			captureStdout(t, func() { err = c.dispatch(nextCmd) })
			if err != nil {
				t.Fatalf("dispatch(%q) after exit: %v", nextCmd, err)
			}
			if fake.enterCalls != 2 || fake.enterExclusive[1] == mode.exclusive {
				t.Fatalf("post-exit enter calls=%d exclusive=%v, want 2 / %v", fake.enterCalls, fake.enterExclusive, !mode.exclusive)
			}
		})
	}
}

// Even when rl == nil (e.g. unit-test fixture with configMode=true), direct
// dispatchOperational("configure") and dispatch("run configure ...") report
// already-in-configuration-mode rather than the non-TTY error and send 0 RPCs.
func TestRemoteCLIRunConfigureRejectedWithNilReadlineInConfigMode19488(t *testing.T) {
	fake := &runConfigureFake19488{}
	c := configModeCtl(fake)
	c.editPath = []string{"system"}

	for _, cmd := range []string{"run configure", "run configure exclusive", "run configure private", "run configure shared"} {
		err := c.dispatch(cmd)
		if err == nil || !strings.Contains(err.Error(), "already in configuration mode") {
			t.Errorf("dispatch(%q) = %v, want already-in-configuration-mode error", cmd, err)
		}
	}
	if err := c.dispatchOperational("configure exclusive"); err == nil || !strings.Contains(err.Error(), "already in configuration mode") {
		t.Errorf("dispatchOperational(configure exclusive) = %v, want already-in-configuration-mode error", err)
	}
	if fake.enterCalls != 0 {
		t.Fatalf("EnterConfigure RPC issued %d times, want 0", fake.enterCalls)
	}
	if got := strings.Join(c.editPath, " "); got != "system" {
		t.Fatalf("editPath mutated to %q, want %q", got, "system")
	}
}
