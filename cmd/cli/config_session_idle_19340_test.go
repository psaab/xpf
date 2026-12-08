package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chzyer/readline"
	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func waitUntil19340(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

func startPrimaryServer19340(t *testing.T) (*configstore.Store, string) {
	t.Helper()
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("seed EnterConfigure: %v", err)
	}
	if err := store.SetFromInput("system host-name initial-19340"); err != nil {
		t.Fatalf("seed SetFromInput: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("seed Commit: %v", err)
	}
	store.ExitConfigure()

	srv := grpcapi.NewServer("127.0.0.1:0", grpcapi.Config{
		Store: store,
		PeerLookupFn: func(net.Addr, net.Addr) authz.PeerIdentity {
			return authz.PeerIdentity{UID: 0, OK: true, Local: true}
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	var addr string
	if !waitUntil19340(5*time.Second, func() bool {
		eff := srv.EffectiveListener()
		if eff.Addr != "" && eff.Addr != "127.0.0.1:0" {
			addr = eff.Addr
			return true
		}
		return false
	}) {
		t.Fatal("grpcapi primary server did not bind an ephemeral loopback port within 5s")
	}
	return store, addr
}

type syncPromptBuf19340 struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncPromptBuf19340) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncPromptBuf19340) Reset() {
	b.mu.Lock()
	b.buf.Reset()
	b.mu.Unlock()
}

func (b *syncPromptBuf19340) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newTestCtlWithPrompt19340(t *testing.T, client pb.BpfrxServiceClient) (*ctl, *syncPromptBuf19340) {
	t.Helper()
	out := &syncPromptBuf19340{}
	rl, err := readline.NewEx(&readline.Config{
		Stdin:               io.NopCloser(strings.NewReader("")),
		Stdout:              out,
		Stderr:              io.Discard,
		ForceUseInteractive: true,
	})
	if err != nil {
		t.Fatalf("readline.NewEx: %v", err)
	}
	// Drain EOF synchronously so chzyer/readline's Terminal.ioloop goroutine
	// finishes before rl.Close() runs in cleanup (avoids upstream v1.5.1
	// Terminal.ioloop vs Terminal.Close data race under -race).
	_, _ = rl.Readline()
	t.Cleanup(func() { _ = rl.Close() })
	c := &ctl{
		client:   client,
		rl:       rl,
		username: "op",
		hostname: "fw0",
	}
	return c, out
}

func captureStderr19340(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = w
	fn()
	_ = w.Close()
	os.Stderr = orig
	data, _ := io.ReadAll(r)
	_ = r.Close()
	return string(data)
}

// TestRemoteCLIConfigSessionSurvivesIdleTimeout_19340 pins the end-to-end
// #19340 acceptance criterion against a real grpcapi primary server
// (buildPrimaryServer + configLockStatsHandler + primaryIdleStatsHandler):
//
//  1. Production dialOpts() includes grpc.WithIdleTimeout(0), overriding even a
//     shrunk baseline grpc.WithIdleTimeout(150ms) passed before it, so a CLI
//     sitting idle in configure mode keeps the exact same TCP connection alive
//     and preserves Store.InConfigMode() and Store.IsDirty().
//     RED-on-revert: removing grpc.WithIdleTimeout(0) from dialOpts() leaves
//     the 150ms timeout active, grpc-go hard-closes the subchannel, ConnEnd
//     discards the candidate/lock, and this subtest goes RED.
//  2. Negative control: appending grpc.WithIdleTimeout(150ms) AFTER dialOpts()
//     reproduces the pre-fix teardown against buildPrimaryServer(), and a
//     follow-up config command on that CLI clears c.configMode, clears
//     c.editPath, resets the readline prompt back to operational `>`, and
//     surfaces the session-loss message.
//  3. Pre-prompt checkConfigModePrompt() against a live server clears
//     c.configMode/editPath and resets the prompt when the lock is force-cleared.
func TestRemoteCLIConfigSessionSurvivesIdleTimeout_19340(t *testing.T) {
	const shrunkIdle = 150 * time.Millisecond

	t.Run("production_dialOpts_preserves_session_past_shrunk_idle_window", func(t *testing.T) {
		store, addr := startPrimaryServer19340(t)

		var dials atomic.Int32
		countingDialer := grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", target)
		})

		// Seed a shrunk 150ms idle timeout BEFORE production dialOpts():
		// dialOpts() MUST override it back to 0 (disabled).
		opts := append([]grpc.DialOption{grpc.WithIdleTimeout(shrunkIdle)}, dialOpts(countingDialer)...)
		conn, err := grpc.NewClient(addr, opts...)
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer conn.Close()

		c, _ := newTestCtlWithPrompt19340(t, pb.NewBpfrxServiceClient(conn))
		captureStdout(t, func() {
			if err := c.dispatchOperational("configure"); err != nil {
				t.Fatalf("configure: %v", err)
			}
		})
		if err := c.dispatchConfig("set system host-name idle-preserved-19340"); err != nil {
			t.Fatalf("set before idle: %v", err)
		}
		if !store.InConfigMode() || !store.IsDirty() {
			t.Fatalf("before idle: InConfigMode=%v IsDirty=%v, want true/true",
				store.InConfigMode(), store.IsDirty())
		}
		if got := dials.Load(); got != 1 {
			t.Fatalf("initial dial count = %d, want 1", got)
		}

		// Sit completely idle for 3x the shrunk idle window: zero RPCs.
		time.Sleep(3 * shrunkIdle)

		if !store.InConfigMode() {
			t.Fatal("Store.InConfigMode() became false across idle window; dialOpts() did not disable client idle timeout (#19340)")
		}
		if !store.IsDirty() {
			t.Fatal("Store.IsDirty() became false across idle window; staged candidate was discarded (#19340)")
		}
		st, err := c.client.GetConfigModeStatus(context.Background(), &pb.GetConfigModeStatusRequest{})
		if err != nil {
			t.Fatalf("GetConfigModeStatus after idle: %v", err)
		}
		if !st.GetInConfigMode() || !st.GetDirty() {
			t.Fatalf("GetConfigModeStatus after idle = (inConfig=%v, dirty=%v), want (true, true)",
				st.GetInConfigMode(), st.GetDirty())
		}
		if err := c.dispatchConfig("set system domain-name survived.example"); err != nil {
			t.Fatalf("follow-up set after idle failed: %v", err)
		}
		if got := dials.Load(); got != 1 {
			t.Fatalf("dial count after idle + follow-up set = %d, want 1 (transport was torn down and redialed)", got)
		}
		captureStdout(t, func() {
			if err := c.dispatchConfig("exit"); err != nil {
				t.Fatalf("exit after idle: %v", err)
			}
		})
	})

	t.Run("overridden_idle_timeout_reproduces_teardown_and_resyncs_prompt", func(t *testing.T) {
		store, addr := startPrimaryServer19340(t)

		var dials atomic.Int32
		countingDialer := grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", target)
		})

		// Negative control: override dialOpts()'s WithIdleTimeout(0) by passing
		// a short timeout AFTER dialOpts() so the pre-fix idle teardown fires.
		conn, err := grpc.NewClient(addr, dialOpts(countingDialer, grpc.WithIdleTimeout(shrunkIdle))...)
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer conn.Close()

		c, promptBuf := newTestCtlWithPrompt19340(t, pb.NewBpfrxServiceClient(conn))
		captureStdout(t, func() {
			if err := c.dispatchOperational("configure"); err != nil {
				t.Fatalf("configure: %v", err)
			}
			if err := c.dispatchConfig("edit system"); err != nil {
				t.Fatalf("edit system: %v", err)
			}
		})
		if err := c.dispatchConfig("set host-name will-be-dropped"); err != nil {
			t.Fatalf("set before forced idle drop: %v", err)
		}

		// Wait deterministically for grpc-go's idle teardown + server ConnEnd.
		if !waitUntil19340(5*time.Second, func() bool {
			return !store.InConfigMode() && !store.IsDirty()
		}) {
			t.Fatalf("negative control failed: server did not release config lock after overridden %s idle timeout (InConfigMode=%v IsDirty=%v)",
				shrunkIdle, store.InConfigMode(), store.IsDirty())
		}

		// Next config command transparently redials onto a new connection with
		// a fresh conn-... session ID; server rejects with "not in configuration
		// mode", and CLI MUST exit stale config mode and reset the prompt.
		promptBuf.Reset()
		err = c.dispatchConfig("set domain-name after-drop.example")
		if err == nil {
			t.Fatal("follow-up set after ConnEnd unexpectedly succeeded")
		}
		if !strings.Contains(err.Error(), "not in configuration mode") {
			t.Fatalf("follow-up set err = %v, want 'not in configuration mode'", err)
		}
		if !strings.Contains(err.Error(), "configuration session lost; returned to operational mode") {
			t.Fatalf("follow-up set err = %v, want session-loss transition notice", err)
		}
		if c.configMode.Load() {
			t.Fatal("c.configMode stayed true after server reported session lost")
		}
		if len(c.editPath) != 0 {
			t.Fatalf("c.editPath = %v, want cleared after session loss", c.editPath)
		}
		if got := dials.Load(); got < 2 {
			t.Fatalf("negative control dial count = %d, want >= 2 after idle teardown", got)
		}
		c.rl.Refresh()
		if !strings.Contains(promptBuf.String(), c.operationalPrompt()) {
			t.Fatalf("readline prompt after session loss = %q, want operational prompt %q",
				promptBuf.String(), c.operationalPrompt())
		}
	})

	t.Run("force_clear_resyncs_prompt_before_next_readline", func(t *testing.T) {
		store, addr := startPrimaryServer19340(t)

		countingDialer := grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", target)
		})
		conn, err := grpc.NewClient(addr, dialOpts(countingDialer)...)
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer conn.Close()

		c, promptBuf := newTestCtlWithPrompt19340(t, pb.NewBpfrxServiceClient(conn))
		captureStdout(t, func() {
			if err := c.dispatchOperational("configure"); err != nil {
				t.Fatalf("configure: %v", err)
			}
			if err := c.dispatchConfig("edit system"); err != nil {
				t.Fatalf("edit system: %v", err)
			}
		})
		if err := c.dispatchConfig("set host-name cleared-19340"); err != nil {
			t.Fatalf("set: %v", err)
		}

		// Simulate `clear system config-lock` or a daemon restart.
		store.ForceExitConfigure()
		promptBuf.Reset()

		var pending bool
		stderr := captureStderr19340(t, func() {
			pending = c.checkConfigModePrompt()
		})
		if pending {
			t.Fatal("checkConfigModePrompt() = true after ForceExitConfigure, want false")
		}
		if c.configMode.Load() {
			t.Fatal("c.configMode stayed true after checkConfigModePrompt observed InConfigMode=false")
		}
		if len(c.editPath) != 0 {
			t.Fatalf("c.editPath = %v, want cleared after pre-prompt resync", c.editPath)
		}
		if !strings.Contains(stderr, "configuration session lost; returning to operational mode") {
			t.Fatalf("stderr = %q, want operator warning on pre-prompt resync", stderr)
		}
		c.rl.Refresh()
		if !strings.Contains(promptBuf.String(), c.operationalPrompt()) {
			t.Fatalf("readline prompt after pre-prompt resync = %q, want %q",
				promptBuf.String(), c.operationalPrompt())
		}
	})
}

type configSessionLossFake19340 struct {
	pb.BpfrxServiceClient
	rpcErr    error
	status    *pb.GetConfigModeStatusResponse
	statusErr error
}

func (f *configSessionLossFake19340) Set(context.Context, *pb.SetRequest, ...grpc.CallOption) (*pb.SetResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.SetResponse{}, nil
}

func (f *configSessionLossFake19340) Delete(context.Context, *pb.DeleteRequest, ...grpc.CallOption) (*pb.DeleteResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.DeleteResponse{}, nil
}

func (f *configSessionLossFake19340) Rollback(context.Context, *pb.RollbackRequest, ...grpc.CallOption) (*pb.RollbackResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.RollbackResponse{}, nil
}

func (f *configSessionLossFake19340) Load(context.Context, *pb.LoadRequest, ...grpc.CallOption) (*pb.LoadResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.LoadResponse{}, nil
}

func (f *configSessionLossFake19340) Commit(context.Context, *pb.CommitRequest, ...grpc.CallOption) (*pb.CommitResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.CommitResponse{}, nil
}

func (f *configSessionLossFake19340) CommitCheck(context.Context, *pb.CommitCheckRequest, ...grpc.CallOption) (*pb.CommitCheckResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.CommitCheckResponse{}, nil
}

func (f *configSessionLossFake19340) CommitConfirmed(context.Context, *pb.CommitConfirmedRequest, ...grpc.CallOption) (*pb.CommitConfirmedResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.CommitConfirmedResponse{}, nil
}

func (f *configSessionLossFake19340) ShowCompare(context.Context, *pb.ShowCompareRequest, ...grpc.CallOption) (*pb.ShowCompareResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.ShowCompareResponse{}, nil
}

func (f *configSessionLossFake19340) ShowConfig(context.Context, *pb.ShowConfigRequest, ...grpc.CallOption) (*pb.ShowConfigResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.ShowConfigResponse{}, nil
}

func (f *configSessionLossFake19340) ExitConfigure(context.Context, *pb.ExitConfigureRequest, ...grpc.CallOption) (*pb.ExitConfigureResponse, error) {
	if f.rpcErr != nil {
		return nil, f.rpcErr
	}
	return &pb.ExitConfigureResponse{}, nil
}

func (f *configSessionLossFake19340) GetConfigModeStatus(context.Context, *pb.GetConfigModeStatusRequest, ...grpc.CallOption) (*pb.GetConfigModeStatusResponse, error) {
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	if f.status != nil {
		return f.status, nil
	}
	return &pb.GetConfigModeStatusResponse{InConfigMode: true}, nil
}

// TestConfigModeSessionLossResync_19340 pins Leg B of #19340:
//   - Genuine daemon session-loss errors across every config-mode RPC verb
//     (and prefixed `top`/`up` commands) clear c.configMode, clear c.editPath,
//     reset the readline prompt to operational `>`, and surface a single clear
//     operator notice.
//   - Pre-prompt checkConfigModePrompt() clears local config mode on
//     InConfigMode=false while leaving it intact on transient RPC errors.
//   - Ordinary syntax, validation, echoed-phrase, permission, rescue-not-found,
//     commit-tail Unavailable, and #5812 exit transport errors keep
//     c.configMode == true and c.editPath intact.
func TestConfigModeSessionLossResync_19340(t *testing.T) {
	loadFile := filepath.Join(t.TempDir(), "snippet.set")
	if err := os.WriteFile(loadFile, []byte("set system host-name loaded\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	notInConfigErr := status.Error(codes.InvalidArgument, "not in configuration mode")
	lockedByOtherErr := status.Errorf(codes.FailedPrecondition, "%v", configstore.ErrConfigLockedByOther)
	reclaimedErr := status.Errorf(codes.FailedPrecondition,
		"%v: this session's configuration lock was reclaimed after the 10m0s idle lease; re-enter configure mode",
		configstore.ErrConfigLockedByOther)
	turnoverErr := status.Errorf(codes.InvalidArgument, "%v", configstore.ErrConfigHolderTurnover)

	lossCases := []struct {
		name string
		line string
		err  error
	}{
		{"set_not_in_config", "set host-name edge", notInConfigErr},
		{"delete_not_in_config", "delete host-name", notInConfigErr},
		{"deactivate_not_in_config", "deactivate host-name", notInConfigErr},
		{"activate_not_in_config", "activate host-name", notInConfigErr},
		{"annotate_not_in_config", `annotate host-name "note"`, notInConfigErr},
		{"copy_not_in_config", "copy host-name to host-name2", notInConfigErr},
		{"rename_not_in_config", "rename host-name to host-name2", notInConfigErr},
		{"insert_not_in_config", "insert policy p1 before p2", notInConfigErr},
		{"rollback_not_in_config", "rollback 0", notInConfigErr},
		{"load_rescue_not_in_config", "load rescue", notInConfigErr},
		{"load_set_not_in_config", "load set " + loadFile, notInConfigErr},
		{"commit_check_not_in_config", "commit check", notInConfigErr},
		{"commit_locked_by_other", "commit", lockedByOtherErr},
		{"commit_comment_reclaimed", `commit comment "deploy"`, reclaimedErr},
		{"commit_confirmed_locked_by_other", "commit confirmed 5", lockedByOtherErr},
		{"commit_holder_turnover", "commit", turnoverErr},
		{"show_compare_not_in_config", "show | compare rollback 1", notInConfigErr},
		{"top_prefixed_set_not_in_config", "top set system host-name edge", notInConfigErr},
	}

	for _, tc := range lossCases {
		t.Run("loss/"+tc.name, func(t *testing.T) {
			fake := &configSessionLossFake19340{rpcErr: tc.err}
			c, promptBuf := newTestCtlWithPrompt19340(t, fake)
			c.configMode.Store(true)
			c.editPath = []string{"system"}
			c.rl.SetPrompt(c.configPrompt())
			promptBuf.Reset()

			err := c.dispatchConfig(tc.line)
			if err == nil {
				t.Fatalf("%q: expected error, got nil", tc.line)
			}
			if c.configMode.Load() {
				t.Fatalf("%q: c.configMode stayed true after session-loss error %v", tc.line, tc.err)
			}
			if len(c.editPath) != 0 {
				t.Fatalf("%q: c.editPath = %v, want cleared after session loss", tc.line, c.editPath)
			}
			if got := strings.Count(err.Error(), "configuration session lost; returned to operational mode"); got != 1 {
				t.Fatalf("%q: session-loss notice count = %d in %q, want 1", tc.line, got, err.Error())
			}
			c.rl.Refresh()
			if !strings.Contains(promptBuf.String(), c.operationalPrompt()) {
				t.Fatalf("%q: prompt = %q, want operational prompt %q",
					tc.line, promptBuf.String(), c.operationalPrompt())
			}
		})
	}

	stayCases := []struct {
		name string
		line string
		err  error
	}{
		{"local_syntax_missing_path", "set", nil},
		{"local_commit_unknown_option", "commit bogus", nil},
		{"local_unknown_command", "frobnicate", nil},
		{"validation_error", "set host-name bad!", status.Error(codes.InvalidArgument, "invalid host-name")},
		{"echoed_phrase_in_validation_error", `set host-name "not in configuration mode"`,
			status.Error(codes.InvalidArgument, `invalid host-name "not in configuration mode"`)},
		{"commit_check_validation_error", "commit check", status.Error(codes.InvalidArgument, "validation failed: missing zone")},
		{"commit_check_busy", "commit check", status.Error(codes.ResourceExhausted, configstore.ErrCommitCheckBusy.Error())},
		{"commit_tail_unavailable", "commit", status.Error(codes.Unavailable, "non-fatal tail reconcile failed")},
		{"permission_denied", "set login user bob", status.Error(codes.PermissionDenied, "permission denied")},
		{"load_rescue_not_found", "load rescue", status.Error(codes.FailedPrecondition, configstore.ErrRescueNotFound.Error())},
		{"exit_transport_unavailable_5812", "exit", status.Error(codes.Unavailable, "transport closing")},
	}

	for _, tc := range stayCases {
		t.Run("stay/"+tc.name, func(t *testing.T) {
			fake := &configSessionLossFake19340{rpcErr: tc.err}
			c, _ := newTestCtlWithPrompt19340(t, fake)
			c.configMode.Store(true)
			if tc.name != "exit_transport_unavailable_5812" {
				c.editPath = []string{"system"}
			}
			c.rl.SetPrompt(c.configPrompt())

			err := c.dispatchConfig(tc.line)
			if err == nil {
				t.Fatalf("%q: expected error, got nil", tc.line)
			}
			if !c.configMode.Load() {
				t.Fatalf("%q: falsely exited configuration mode on ordinary error: %v", tc.line, err)
			}
			if tc.name != "exit_transport_unavailable_5812" && strings.Join(c.editPath, " ") != "system" {
				t.Fatalf("%q: editPath = %v, want [system] preserved", tc.line, c.editPath)
			}
			if strings.Contains(err.Error(), "configuration session lost") {
				t.Fatalf("%q: ordinary error falsely reported session loss: %v", tc.line, err)
			}
		})
	}

	t.Run("pre_prompt_status_probe", func(t *testing.T) {
		// Daemon reports InConfigMode=true, ConfirmPending=true -> stay in config mode.
		fake := &configSessionLossFake19340{
			status: &pb.GetConfigModeStatusResponse{InConfigMode: true, ConfirmPending: true},
		}
		c, _ := newTestCtlWithPrompt19340(t, fake)
		c.configMode.Store(true)
		c.editPath = []string{"security"}
		if !c.checkConfigModePrompt() {
			t.Fatal("checkConfigModePrompt() = false when ConfirmPending=true, want true")
		}
		if !c.configMode.Load() || strings.Join(c.editPath, " ") != "security" {
			t.Fatalf("unexpected state change when still in config mode: configMode=%v editPath=%v",
				c.configMode.Load(), c.editPath)
		}

		// Transient probe error -> stay in config mode (#5812).
		fake.statusErr = status.Error(codes.Unavailable, "daemon restarting")
		if c.checkConfigModePrompt() {
			t.Fatal("checkConfigModePrompt() = true on RPC error, want false")
		}
		if !c.configMode.Load() || strings.Join(c.editPath, " ") != "security" {
			t.Fatalf("transient probe error cleared local config mode: configMode=%v editPath=%v",
				c.configMode.Load(), c.editPath)
		}

		// Daemon positively reports InConfigMode=false -> clear local config mode.
		fake.statusErr = nil
		fake.status = &pb.GetConfigModeStatusResponse{InConfigMode: false}
		stderr := captureStderr19340(t, func() {
			if c.checkConfigModePrompt() {
				t.Fatal("checkConfigModePrompt() = true when InConfigMode=false, want false")
			}
		})
		if c.configMode.Load() || len(c.editPath) != 0 {
			t.Fatalf("InConfigMode=false did not clear local state: configMode=%v editPath=%v",
				c.configMode.Load(), c.editPath)
		}
		if !strings.Contains(stderr, "configuration session lost; returning to operational mode") {
			t.Fatalf("stderr = %q, want session-loss warning", stderr)
		}
	})

	t.Run("isConfigSessionLostError_non_grpc_error_false", func(t *testing.T) {
		if isConfigSessionLostError(fmt.Errorf("not in configuration mode")) {
			t.Fatal("plain non-gRPC error must not trigger session-loss classification")
		}
		if isConfigSessionLostError(nil) {
			t.Fatal("nil error must return false")
		}
	})
}
