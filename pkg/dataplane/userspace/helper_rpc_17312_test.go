package userspace

import (
	"bufio"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

// TestHelperRPCSingleTransportCallSites17312 pins the #17312 structural
// invariant via Go AST: all helper-socket round trips in
// pkg/dataplane/userspace funnel through helper_rpc.go:roundTrip, leaving
// exactly ONE non-test call site to boundedResponseReader and ONE non-test
// call site to dialTrustedHelperSocket.
func TestHelperRPCSingleTransportCallSites17312(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}
	var boundedSites, dialSites, rawUnixDialSites []string
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			site := filepath.Base(path) + ":" + fn.Name.Name
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					switch fun.Name {
					case "boundedResponseReader":
						boundedSites = append(boundedSites, site)
					case "dialTrustedHelperSocket":
						dialSites = append(dialSites, site)
					}
				case *ast.SelectorExpr:
					if id, ok := fun.X.(*ast.Ident); ok && id.Name == "net" && fun.Sel.Name == "DialTimeout" {
						if len(call.Args) > 0 {
							if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Value == `"unix"` && filepath.Base(path) != "socket_trust_9003.go" {
								rawUnixDialSites = append(rawUnixDialSites, site)
							}
						}
					}
				}
				return true
			})
		}
	}
	wantSite := "helper_rpc.go:roundTrip"
	if len(boundedSites) != 1 || boundedSites[0] != wantSite {
		t.Fatalf("non-test boundedResponseReader call sites = %v, want [%s]", boundedSites, wantSite)
	}
	if len(dialSites) != 1 || dialSites[0] != wantSite {
		t.Fatalf("non-test dialTrustedHelperSocket call sites = %v, want [%s]", dialSites, wantSite)
	}
	if len(rawUnixDialSites) != 0 {
		t.Fatalf("direct net.DialTimeout(\"unix\", ...) outside socket_trust_9003.go: %v", rawUnixDialSites)
	}
}

// startCountingFakeUnixHelper17312 listens on path, counts accepted connections,
// reads one newline-delimited request line, and invokes reply on each accepted
// connection.
func startCountingFakeUnixHelper17312(t *testing.T, path string, reply func(net.Conn)) *atomic.Int64 {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen %s: %v", path, err)
	}
	var accepted atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = bufio.NewReader(c).ReadBytes('\n')
				_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
				reply(c)
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return &accepted
}

func injectEncodeFailure17312(t *testing.T, err error) {
	t.Helper()
	prev := marshalControlRequest
	marshalControlRequest = func(*ControlRequest) ([]byte, error) {
		return nil, err
	}
	t.Cleanup(func() { marshalControlRequest = prev })
}

// TestHelperRPCRoundTripFailureClassification17312 verifies every closed
// rpcFailure enum variant returned by roundTrip directly.
func TestHelperRPCRoundTripFailureClassification17312(t *testing.T) {
	t.Run("unsent_empty_control_path", func(t *testing.T) {
		_, fail := roundTrip("", "control socket", time.Second, fixedDeadlineArm(time.Second), ControlRequest{Type: "status"})
		if fail.kind != rpcFailUnsent || fail.isTransport() || !isKnownUnsentFailure(fail.err) || !errors.Is(fail.err, errControlSocketNotConfigured) {
			t.Fatalf("empty control path failure = %+v, want rpcFailUnsent with errControlSocketNotConfigured", fail)
		}
	})

	t.Run("unsent_empty_session_path", func(t *testing.T) {
		_, fail := roundTrip("", "session socket", time.Second, fixedDeadlineArm(time.Second), ControlRequest{Type: "session_sync"})
		if fail.kind != rpcFailUnsent || fail.isTransport() || !isKnownUnsentFailure(fail.err) || fail.err.Error() != "session socket not configured" {
			t.Fatalf("empty session path failure = %+v, want rpcFailUnsent with session socket message", fail)
		}
	})

	t.Run("unsent_encode_failure_skips_dial", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "encode.sock")
		accepted := startCountingFakeUnixHelper17312(t, sock, func(c net.Conn) {
			_, _ = c.Write([]byte(`{"ok":true}` + "\n"))
		})
		injectEncodeFailure17312(t, errors.New("synthetic encode error"))
		_, fail := roundTrip(sock, "control socket", time.Second, fixedDeadlineArm(time.Second), ControlRequest{Type: "status"})
		if fail.kind != rpcFailUnsent || fail.isTransport() || !isKnownUnsentFailure(fail.err) || !errors.Is(fail.err, errControlRequestEncode) {
			t.Fatalf("encode failure = %+v, want rpcFailUnsent with errControlRequestEncode", fail)
		}
		if got := accepted.Load(); got != 0 {
			t.Fatalf("accepted = %d on encode failure, want 0 (must fail pre-dial)", got)
		}
	})

	t.Run("dial_missing_socket", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "missing.sock")
		_, fail := roundTrip(sock, "session socket", time.Second, fixedDeadlineArm(time.Second), ControlRequest{Type: "session_sync"})
		if fail.kind != rpcFailDial || !fail.isTransport() || fail.isTimeout() {
			t.Fatalf("missing socket failure = %+v, want non-timeout rpcFailDial", fail)
		}
	})

	t.Run("read_timeout", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "timeout.sock")
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		startCountingFakeUnixHelper17312(t, sock, func(net.Conn) {
			<-release
		})
		_, fail := roundTrip(sock, "session socket", time.Second, fixedDeadlineArm(25*time.Millisecond), ControlRequest{Type: "session_sync"})
		if fail.kind != rpcFailRead || fail.readKind != rpcReadTimeout || !fail.isTransport() || !fail.isTimeout() {
			t.Fatalf("timeout failure = %+v, want rpcFailRead(rpcReadTimeout)", fail)
		}
	})

	t.Run("rejected_preserves_code_and_class", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "reject.sock")
		startCountingFakeUnixHelper17312(t, sock, func(c net.Conn) {
			_ = json.NewEncoder(c).Encode(ControlResponse{
				OK:              false,
				Error:           "post-teardown refusal",
				ErrorCode:       errorCodeSnapshotPostTeardown,
				ErrorRetryClass: errorRetryClassRetryDebt,
			})
		})
		_, fail := roundTrip(sock, "control socket", time.Second, fixedDeadlineArm(time.Second), ControlRequest{Type: "apply_snapshot"})
		if fail.kind != rpcFailRejected || fail.isTransport() || !fail.received {
			t.Fatalf("rejected failure = %+v, want rpcFailRejected with received=true", fail)
		}
		if fail.msg != "post-teardown refusal" || fail.code != errorCodeSnapshotPostTeardown || fail.class != errorRetryClassRetryDebt {
			t.Fatalf("rejected metadata = (%q, %q, %q), want verbatim msg/code/class", fail.msg, fail.code, fail.class)
		}
	})
}

// TestHelperRPCAllFourEntryPointsAgree17312 drives all four helper-socket entry
// points (control, session-sync, session-HA, ProbeStatus) through a real fake
// Unix listener and asserts identical classification across:
//   - encode failure (unsent, pre-dial, never charges SessionSocketErrors)
//   - EOF (transport failure carrying the EOF hint, never misclassified as cap)
//   - cap overflow (transport failure naming the response cap, never EOF hint)
//   - {"ok":false} (in-band rejection carrying error_code/class; ProbeStatus
//     returns its documented (nil, nil); session sockets leave
//     SessionSocketErrors unchanged)
func TestHelperRPCAllFourEntryPointsAgree17312(t *testing.T) {
	type entryResult struct {
		err     error
		status  *ProcessStatus
		manager *Manager
	}
	type entryPoint struct {
		name      string
		isSession bool
		isProbe   bool
		invoke    func(t *testing.T, dir string, reply func(net.Conn)) (entryResult, *atomic.Int64)
	}

	entries := []entryPoint{
		{
			name: "control",
			invoke: func(t *testing.T, dir string, reply func(net.Conn)) (entryResult, *atomic.Int64) {
				sock := filepath.Join(dir, "control.sock")
				accepted := startCountingFakeUnixHelper17312(t, sock, reply)
				m := New()
				m.cfg.ControlSocket = sock
				_, err := m.requestDetailedAtSocket(ControlRequest{Type: "apply_snapshot"}, sock)
				return entryResult{err: err, manager: m}, accepted
			},
		},
		{
			name:      "session_sync",
			isSession: true,
			invoke: func(t *testing.T, dir string, reply func(net.Conn)) (entryResult, *atomic.Int64) {
				ctrl := filepath.Join(dir, "control.sock")
				m := New()
				m.cfg.ControlSocket = ctrl
				accepted := startCountingFakeUnixHelper17312(t, m.sessionSocketPath(), reply)
				_, err := m.requestSessionSyncResponse(ControlRequest{Type: "session_sync"})
				return entryResult{err: err, manager: m}, accepted
			},
		},
		{
			name:      "session_ha",
			isSession: true,
			invoke: func(t *testing.T, dir string, reply func(net.Conn)) (entryResult, *atomic.Int64) {
				ctrl := filepath.Join(dir, "control.sock")
				m := New()
				m.cfg.ControlSocket = ctrl
				sock := m.sessionSocketPath()
				accepted := startCountingFakeUnixHelper17312(t, sock, reply)
				err := m.requestHAWatchdogSessionAtPath([]HAGroupStatus{{RGID: 1, Active: true}}, sock)
				return entryResult{err: err, manager: m}, accepted
			},
		},
		{
			name:    "probe_status",
			isProbe: true,
			invoke: func(t *testing.T, dir string, reply func(net.Conn)) (entryResult, *atomic.Int64) {
				sock := filepath.Join(dir, "probe.sock")
				accepted := startCountingFakeUnixHelper17312(t, sock, reply)
				st, err := ProbeStatus(sock, 2*time.Second)
				return entryResult{err: err, status: st}, accepted
			},
		},
	}

	t.Run("encode_failure", func(t *testing.T) {
		for _, ep := range entries {
			t.Run(ep.name, func(t *testing.T) {
				injectEncodeFailure17312(t, errors.New("encode boom"))
				res, accepted := ep.invoke(t, shortSockDir9322(t), func(c net.Conn) {
					_, _ = c.Write([]byte(`{"ok":true}` + "\n"))
				})
				if res.err == nil {
					t.Fatal("expected encode failure error, got nil")
				}
				if !isKnownUnsentFailure(res.err) {
					t.Fatalf("err = %v, want isKnownUnsentFailure=true", res.err)
				}
				if !errors.Is(res.err, errControlRequestEncode) {
					t.Fatalf("err = %v, want errors.Is(errControlRequestEncode)", res.err)
				}
				if errors.Is(res.err, errSessionHelperUnreachable) {
					t.Fatalf("unsent encode failure wrapped as errSessionHelperUnreachable: %v", res.err)
				}
				if got := accepted.Load(); got != 0 {
					t.Fatalf("accepted = %d, want 0 (encode failure must never dial)", got)
				}
				if ep.isSession {
					s := res.manager.HATakeoverReadiness()
					if s.SessionSocketErrors != 0 || s.SessionSocketTimeouts != 0 {
						t.Fatalf("unsent encode failure charged session counters: errors=%d timeouts=%d, want 0/0",
							s.SessionSocketErrors, s.SessionSocketTimeouts)
					}
				}
			})
		}
	})

	t.Run("eof", func(t *testing.T) {
		for _, ep := range entries {
			t.Run(ep.name, func(t *testing.T) {
				res, _ := ep.invoke(t, shortSockDir9322(t), preReplyClose9322)
				if res.err == nil {
					t.Fatal("expected EOF error, got nil")
				}
				if !errors.Is(res.err, io.EOF) && !errors.Is(res.err, io.ErrUnexpectedEOF) {
					t.Fatalf("err = %v, want wrapped io.EOF / io.ErrUnexpectedEOF", res.err)
				}
				if !strings.Contains(res.err.Error(), "closed with no response") ||
					!strings.Contains(res.err.Error(), "helper rejected it before replying") {
					t.Fatalf("err = %q, want unified EOF diagnostic hint", res.err)
				}
				if isResponseCapError(res.err) || isKnownUnsentFailure(res.err) || errors.Is(res.err, errHelperRejected) {
					t.Fatalf("EOF misclassified: err = %v", res.err)
				}
				if ep.isSession {
					if !errors.Is(res.err, errSessionHelperUnreachable) {
						t.Fatalf("session EOF lost errSessionHelperUnreachable wrapper: %v", res.err)
					}
					s := res.manager.HATakeoverReadiness()
					if s.SessionSocketErrors != 1 || s.SessionSocketTimeouts != 0 {
						t.Fatalf("session EOF counters: errors=%d timeouts=%d, want 1/0",
							s.SessionSocketErrors, s.SessionSocketTimeouts)
					}
				}
			})
		}
	})

	t.Run("cap_overflow", func(t *testing.T) {
		smallResponseCap9697(t)
		for _, ep := range entries {
			t.Run(ep.name, func(t *testing.T) {
				res, _ := ep.invoke(t, shortSockDir9322(t), oversizeReply9322)
				if res.err == nil {
					t.Fatal("expected cap overflow error, got nil")
				}
				if !isResponseCapError(res.err) {
					t.Fatalf("err = %v, want isResponseCapError=true", res.err)
				}
				if !strings.Contains(res.err.Error(), "control-response cap") {
					t.Fatalf("err = %q, want cap diagnostic", res.err)
				}
				if strings.Contains(res.err.Error(), "helper rejected it before replying") {
					t.Fatalf("cap overflow falsely carries pre-reply EOF hint: %q", res.err)
				}
				if isKnownUnsentFailure(res.err) || errors.Is(res.err, errHelperRejected) {
					t.Fatalf("cap overflow misclassified: err = %v", res.err)
				}
				if ep.isSession {
					if !errors.Is(res.err, errSessionHelperUnreachable) {
						t.Fatalf("session cap overflow lost errSessionHelperUnreachable wrapper: %v", res.err)
					}
					s := res.manager.HATakeoverReadiness()
					if s.SessionSocketErrors != 1 {
						t.Fatalf("session cap overflow errors=%d, want 1", s.SessionSocketErrors)
					}
				}
			})
		}
	})

	t.Run("ok_false_rejection", func(t *testing.T) {
		reply := func(c net.Conn) {
			_ = json.NewEncoder(c).Encode(ControlResponse{
				OK:    false,
				Error: "helper refused request",
			})
		}
		for _, ep := range entries {
			t.Run(ep.name, func(t *testing.T) {
				res, _ := ep.invoke(t, shortSockDir9322(t), reply)
				if ep.isProbe {
					if res.err != nil || res.status != nil {
						t.Fatalf("ProbeStatus(!ok) = (%+v, %v), want (nil, nil)", res.status, res.err)
					}
					return
				}
				if res.err == nil {
					t.Fatal("expected helper rejection error, got nil")
				}
				if !errors.Is(res.err, errHelperRejected) {
					t.Fatalf("err = %v, want errors.Is(errHelperRejected)", res.err)
				}
				if res.err.Error() != "helper refused request" {
					t.Fatalf("err.Error() = %q, want verbatim message", res.err.Error())
				}
				if errors.Is(res.err, errSessionHelperUnreachable) || isKnownUnsentFailure(res.err) || isResponseCapError(res.err) {
					t.Fatalf("in-band rejection misclassified: %v", res.err)
				}
				if ep.isSession {
					s := res.manager.HATakeoverReadiness()
					if s.SessionSocketErrors != 0 || s.SessionSocketTimeouts != 0 {
						t.Fatalf("in-band rejection charged session counters: errors=%d timeouts=%d, want 0/0",
							s.SessionSocketErrors, s.SessionSocketTimeouts)
					}
				}
			})
		}
	})

	t.Run("ok_false_structured_error_code", func(t *testing.T) {
		reply := func(c net.Conn) {
			_ = json.NewEncoder(c).Encode(ControlResponse{
				OK:              false,
				Error:           "worker spawn failed after teardown",
				ErrorCode:       errorCodeSnapshotPostTeardown,
				ErrorRetryClass: errorRetryClassRetryDebt,
			})
		}
		for _, ep := range entries {
			t.Run(ep.name, func(t *testing.T) {
				res, _ := ep.invoke(t, shortSockDir9322(t), reply)
				if ep.isProbe {
					if res.err != nil || res.status != nil {
						t.Fatalf("ProbeStatus(!ok) = (%+v, %v), want (nil, nil)", res.status, res.err)
					}
					return
				}
				if !errors.Is(res.err, errHelperPostTeardown) || errors.Is(res.err, errHelperRejected) {
					t.Fatalf("structured error_code rejection = %v, want errHelperPostTeardown (not errHelperRejected)", res.err)
				}
				if ep.isSession {
					s := res.manager.HATakeoverReadiness()
					if s.SessionSocketErrors != 0 {
						t.Fatalf("structured rejection charged SessionSocketErrors=%d, want 0", s.SessionSocketErrors)
					}
				}
			})
		}
	})
}

// TestSessionHANeedsControlSocketDoesNotChargeSessionSocketErrors17312 asserts
// that a healthy helper answering NeedsControlSocket (as well as unsent encode
// errors and synced-import refusals) leaves SessionSocketErrors unchanged,
// while transport failures (dial/read/timeout) still increment it (#13301/#17312).
func TestSessionHANeedsControlSocketDoesNotChargeSessionSocketErrors17312(t *testing.T) {
	dir := shortSockDir9322(t)
	m := New()
	m.cfg.ControlSocket = filepath.Join(dir, "control.sock")
	sock := m.sessionSocketPath()

	var mode atomic.Int32 // 0=NeedsControlSocket, 1=synced-import-refused
	startCountingFakeUnixHelper17312(t, sock, func(c net.Conn) {
		switch mode.Load() {
		case 0:
			_ = json.NewEncoder(c).Encode(ControlResponse{
				OK:    false,
				Error: haRefreshNeedsControlPrefix + "transition",
			})
		case 1:
			_ = json.NewEncoder(c).Encode(ControlResponse{
				OK:    false,
				Error: syncedImportRefusedPrefix + "policy-mismatch",
			})
		}
	})

	// 1. NeedsControlSocket on session-HA: classified as sentinel, 0 transport errors.
	err := m.requestHAWatchdogSessionAtPath([]HAGroupStatus{{RGID: 1, Active: true}}, sock)
	if !errors.Is(err, errHARefreshNeedsControlSocket) {
		t.Fatalf("NeedsControlSocket reply = %v, want errHARefreshNeedsControlSocket", err)
	}
	s := m.HATakeoverReadiness()
	if s.SessionSocketRequests != 1 || s.SessionSocketErrors != 0 || s.SessionSocketTimeouts != 0 {
		t.Fatalf("after NeedsControlSocket: requests=%d errors=%d timeouts=%d, want 1/0/0",
			s.SessionSocketRequests, s.SessionSocketErrors, s.SessionSocketTimeouts)
	}

	// 2. Synced-import refusal on session-sync: classified as ErrSyncedImportRefused, 0 transport errors.
	mode.Store(1)
	_, err = m.requestSessionSyncResponse(ControlRequest{Type: "session_sync"})
	if !errors.Is(err, dataplane.ErrSyncedImportRefused) {
		t.Fatalf("synced-import refusal = %v, want dataplane.ErrSyncedImportRefused", err)
	}
	s = m.HATakeoverReadiness()
	if s.SessionSocketRequests != 2 || s.SessionSocketErrors != 0 || s.SessionSocketTimeouts != 0 {
		t.Fatalf("after synced-import refusal: requests=%d errors=%d timeouts=%d, want 2/0/0",
			s.SessionSocketRequests, s.SessionSocketErrors, s.SessionSocketTimeouts)
	}

	// 3. Real transport failure (missing socket path -> dial error): MUST charge SessionSocketErrors.
	missingSock := filepath.Join(shortSockDir9322(t), "missing.sock")
	err = m.requestHAWatchdogSessionAtPath([]HAGroupStatus{{RGID: 1, Active: true}}, missingSock)
	if !errors.Is(err, errSessionHelperUnreachable) {
		t.Fatalf("missing session socket = %v, want errSessionHelperUnreachable", err)
	}
	s = m.HATakeoverReadiness()
	if s.SessionSocketRequests != 3 || s.SessionSocketErrors != 1 || s.SessionSocketTimeouts != 0 {
		t.Fatalf("after dial failure: requests=%d errors=%d timeouts=%d, want 3/1/0",
			s.SessionSocketRequests, s.SessionSocketErrors, s.SessionSocketTimeouts)
	}
}
