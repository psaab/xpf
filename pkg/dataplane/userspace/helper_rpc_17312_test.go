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
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

func isUnixNetworkLit17312(expr ast.Expr) bool {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	unquoted, err := strconv.Unquote(lit.Value)
	if err != nil {
		return false
	}
	return unquoted == "unix" || unquoted == "unixgram" || unquoted == "unixpacket"
}

// isDirectUnixDial17312 reports whether call dials an AF_UNIX socket directly
// via net.Dial, net.DialTimeout, net.DialUnix, or a dialer's Dial/DialContext
// method targeting a unix network.
func isDirectUnixDial17312(call *ast.CallExpr) (string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	if id, ok := sel.X.(*ast.Ident); ok && id.Name == "net" {
		switch sel.Sel.Name {
		case "DialUnix":
			return "net.DialUnix", true
		case "Dial", "DialTimeout":
			if len(call.Args) > 0 && isUnixNetworkLit17312(call.Args[0]) {
				return "net." + sel.Sel.Name, true
			}
		}
		return "", false
	}
	switch sel.Sel.Name {
	case "Dial":
		if len(call.Args) > 0 && isUnixNetworkLit17312(call.Args[0]) {
			return ".Dial", true
		}
	case "DialContext":
		if len(call.Args) > 1 && isUnixNetworkLit17312(call.Args[1]) {
			return ".DialContext", true
		}
	}
	return "", false
}

// TestHelperRPCSingleTransportCallSites17312 pins the #17312 structural
// invariants via Go AST across whole non-test files (including package-level
// initializers):
//   - exactly ONE non-test call site to boundedResponseReader (helper_rpc.go:roundTrip)
//   - exactly ONE non-test call site to dialTrustedHelperSocket (helper_rpc.go:roundTrip)
//   - exact non-test caller set of roundTrip = the 4 helper-socket entry points
//   - zero non-test roundTrip calls passing literal nil for arm
//   - zero direct Unix socket dials (net.Dial/DialTimeout/DialUnix/.Dial/.DialContext)
//     outside socket_trust_9003.go
func TestHelperRPCSingleTransportCallSites17312(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}
	var boundedSites, dialSites, nilArmSites, rawUnixDialSites []string
	roundTripCallers := map[string]bool{}

	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		base := filepath.Base(path)
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}

		inspectNode := func(site string, node ast.Node) {
			ast.Inspect(node, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok {
					switch id.Name {
					case "boundedResponseReader":
						boundedSites = append(boundedSites, site)
					case "dialTrustedHelperSocket":
						dialSites = append(dialSites, site)
					case "roundTrip":
						roundTripCallers[site] = true
						if len(call.Args) >= 4 {
							if argID, ok := call.Args[3].(*ast.Ident); ok && argID.Name == "nil" {
								nilArmSites = append(nilArmSites, site)
							}
						}
					}
					return true
				}
				if base != "socket_trust_9003.go" {
					if kind, hit := isDirectUnixDial17312(call); hit {
						rawUnixDialSites = append(rawUnixDialSites, site+" ("+kind+")")
					}
				}
				return true
			})
		}

		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				if fn.Body != nil {
					inspectNode(base+":"+fn.Name.Name, fn.Body)
				}
				continue
			}
			inspectNode(base+":<package-init>", decl)
		}
	}

	wantSite := "helper_rpc.go:roundTrip"
	if len(boundedSites) != 1 || boundedSites[0] != wantSite {
		t.Fatalf("non-test boundedResponseReader call sites = %v, want [%s]", boundedSites, wantSite)
	}
	if len(dialSites) != 1 || dialSites[0] != wantSite {
		t.Fatalf("non-test dialTrustedHelperSocket call sites = %v, want [%s]", dialSites, wantSite)
	}
	if len(nilArmSites) != 0 {
		t.Fatalf("non-test roundTrip call(s) passing literal nil arm: %v", nilArmSites)
	}
	if len(rawUnixDialSites) != 0 {
		t.Fatalf("direct AF_UNIX dial(s) outside socket_trust_9003.go: %v", rawUnixDialSites)
	}

	wantRoundTripCallers := map[string]bool{
		"process_control.go:requestDetailedAtSocket":              true,
		"process_control.go:requestSessionSyncResponseLocked":     true,
		"process_control.go:requestHAWatchdogSessionLockedAtPath": true,
		"boot_probe.go:ProbeStatus":                               true,
	}
	var extraRT, missingRT []string
	for site := range roundTripCallers {
		if !wantRoundTripCallers[site] {
			extraRT = append(extraRT, site)
		}
	}
	for site := range wantRoundTripCallers {
		if !roundTripCallers[site] {
			missingRT = append(missingRT, site)
		}
	}
	sort.Strings(extraRT)
	sort.Strings(missingRT)
	if len(extraRT) > 0 || len(missingRT) > 0 {
		t.Fatalf("non-test roundTrip callers mismatch: extra=%v missing=%v", extraRT, missingRT)
	}
}

// startCountingFakeUnixHelper17312 listens on path, counts accepted connections,
// reads one newline-delimited request line, and invokes reply on each accepted
// connection. Cleanup closes the listener and waits for both the accept loop
// and every handler goroutine to exit before outer cleanups (such as
// smallResponseCap9697) restore package state.
//
// Callers whose reply blocks on a release channel MUST register their
// `t.Cleanup(func() { close(release) })` AFTER calling this helper so LIFO
// cleanup unblocks handlers before connWG.Wait().
func startCountingFakeUnixHelper17312(t *testing.T, path string, reply func(net.Conn)) *atomic.Int64 {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen %s: %v", path, err)
	}
	var accepted atomic.Int64
	var acceptWG sync.WaitGroup
	var connWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			connWG.Add(1)
			go func(c net.Conn) {
				defer connWG.Done()
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = bufio.NewReader(c).ReadBytes('\n')
				_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
				reply(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		acceptWG.Wait()
		connWG.Wait()
	})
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

func injectOversizeRequest17312(t *testing.T) {
	t.Helper()
	prev := marshalControlRequest
	marshalControlRequest = func(*ControlRequest) ([]byte, error) {
		return make([]byte, MaxControlRequestBytes+1), nil
	}
	t.Cleanup(func() { marshalControlRequest = prev })
}

// TestHelperRPCRoundTripFailureClassification17312 verifies every closed
// rpcFailure enum variant returned by roundTrip directly.
func TestHelperRPCRoundTripFailureClassification17312(t *testing.T) {
	t.Run("none_ok_true", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "ok.sock")
		startCountingFakeUnixHelper17312(t, sock, func(c net.Conn) {
			_ = json.NewEncoder(c).Encode(ControlResponse{
				OK: true,
				Status: &ProcessStatus{
					PID:             4242,
					StartedAt:       time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC),
					ControlSocket:   sock,
					Enabled:         true,
					ForwardingArmed: true,
				},
			})
		})
		resp, fail := roundTrip(sock, "control socket", time.Second, fixedDeadlineArm(time.Second), ControlRequest{Type: "status"})
		if fail.kind != rpcFailNone || fail.isTransport() || fail.isTimeout() || !fail.received {
			t.Fatalf("ok response failure = %+v, want rpcFailNone with received=true", fail)
		}
		if !resp.OK || resp.Status == nil || resp.Status.PID != 4242 {
			t.Fatalf("ok response = %+v, want OK with PID 4242", resp)
		}
	})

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

	t.Run("unsent_nil_arm_refused_pre_dial", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "nilarm.sock")
		accepted := startCountingFakeUnixHelper17312(t, sock, func(c net.Conn) {
			_, _ = c.Write([]byte(`{"ok":true}` + "\n"))
		})
		_, fail := roundTrip(sock, "control socket", time.Second, nil, ControlRequest{Type: "status"})
		if fail.kind != rpcFailUnsent || fail.isTransport() || !isKnownUnsentFailure(fail.err) || !errors.Is(fail.err, errHelperDeadlineNotArmed) {
			t.Fatalf("nil arm failure = %+v, want rpcFailUnsent with errHelperDeadlineNotArmed", fail)
		}
		if got := accepted.Load(); got != 0 {
			t.Fatalf("accepted = %d on nil arm, want 0 (must fail closed pre-dial)", got)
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

	t.Run("unsent_oversize_request_skips_dial_and_session_errors", func(t *testing.T) {
		dir := shortSockDir9322(t)
		m := New()
		m.cfg.ControlSocket = filepath.Join(dir, "control.sock")
		sock := m.sessionSocketPath()
		accepted := startCountingFakeUnixHelper17312(t, sock, func(c net.Conn) {
			_, _ = c.Write([]byte(`{"ok":true}` + "\n"))
		})
		injectOversizeRequest17312(t)

		_, fail := roundTrip(sock, "session socket", time.Second, fixedDeadlineArm(time.Second), ControlRequest{Type: "session_sync"})
		if fail.kind != rpcFailUnsent || fail.isTransport() || !isKnownUnsentFailure(fail.err) || !errors.Is(fail.err, errControlRequestTooLarge) {
			t.Fatalf("oversize roundTrip failure = %+v, want rpcFailUnsent with errControlRequestTooLarge", fail)
		}

		_, err := m.requestSessionSyncResponse(ControlRequest{Type: "session_sync"})
		if err == nil || !isKnownUnsentFailure(err) || !errors.Is(err, errControlRequestTooLarge) || errors.Is(err, errSessionHelperUnreachable) {
			t.Fatalf("oversize session-sync err = %v, want unsent errControlRequestTooLarge (not unreachable)", err)
		}
		if got := accepted.Load(); got != 0 {
			t.Fatalf("accepted = %d on oversize request, want 0 (must fail pre-dial)", got)
		}
		s := m.HATakeoverReadiness()
		if s.SessionSocketRequests != 1 || s.SessionSocketErrors != 0 || s.SessionSocketTimeouts != 0 {
			t.Fatalf("oversize session-sync counters = %d/%d/%d, want 1/0/0",
				s.SessionSocketRequests, s.SessionSocketErrors, s.SessionSocketTimeouts)
		}
	})

	t.Run("dial_missing_socket", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "missing.sock")
		_, fail := roundTrip(sock, "session socket", time.Second, fixedDeadlineArm(time.Second), ControlRequest{Type: "session_sync"})
		if fail.kind != rpcFailDial || !fail.isTransport() || fail.isTimeout() {
			t.Fatalf("missing socket failure = %+v, want non-timeout rpcFailDial", fail)
		}
	})

	t.Run("write_error_non_timeout", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "writeerr.sock")
		startCountingFakeUnixHelper17312(t, sock, func(c net.Conn) {
			_, _ = c.Write([]byte(`{"ok":true}` + "\n"))
		})
		closeInArm := func(conn net.Conn, _ int) func() {
			_ = conn.Close()
			return nil
		}
		_, fail := roundTrip(sock, "session socket", time.Second, closeInArm, ControlRequest{Type: "session_sync"})
		if fail.kind != rpcFailWrite || !fail.isTransport() || fail.isTimeout() || fail.received {
			t.Fatalf("write error failure = %+v, want non-timeout rpcFailWrite", fail)
		}
	})

	t.Run("write_timeout_and_session_counters", func(t *testing.T) {
		dir := shortSockDir9322(t)
		m := New()
		m.cfg.ControlSocket = filepath.Join(dir, "control.sock")
		sock := m.sessionSocketPath()
		startCountingFakeUnixHelper17312(t, sock, func(c net.Conn) {
			_, _ = c.Write([]byte(`{"ok":true}` + "\n"))
		})
		expiredArm := func(conn net.Conn, _ int) func() {
			_ = conn.SetDeadline(time.Now().Add(-time.Second))
			return nil
		}
		_, fail := roundTrip(sock, "session socket", time.Second, expiredArm, ControlRequest{Type: "session_sync"})
		if fail.kind != rpcFailWrite || !fail.isTransport() || !fail.isTimeout() || fail.received {
			t.Fatalf("write timeout failure = %+v, want timeout rpcFailWrite", fail)
		}

		// Drive write timeout through requestSessionSyncResponse to verify
		// #13301 charges both SessionSocketErrors and SessionSocketTimeouts.
		prevDeadline := sessionSyncRoundtripDeadline
		sessionSyncRoundtripDeadline = -time.Second
		t.Cleanup(func() { sessionSyncRoundtripDeadline = prevDeadline })
		_, err := m.requestSessionSyncResponse(ControlRequest{Type: "session_sync"})
		if !errors.Is(err, errSessionHelperUnreachable) || !strings.Contains(err.Error(), "write session request") {
			t.Fatalf("session-sync write timeout err = %v, want unreachable write session request", err)
		}
		s := m.HATakeoverReadiness()
		if s.SessionSocketRequests != 1 || s.SessionSocketErrors != 1 || s.SessionSocketTimeouts != 1 {
			t.Fatalf("session-sync write timeout counters = %d/%d/%d, want 1/1/1",
				s.SessionSocketRequests, s.SessionSocketErrors, s.SessionSocketTimeouts)
		}
	})

	t.Run("read_timeout", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "timeout.sock")
		release := make(chan struct{})
		startCountingFakeUnixHelper17312(t, sock, func(net.Conn) {
			<-release
		})
		// Registered AFTER startCountingFakeUnixHelper17312 so LIFO cleanup
		// unblocks handlers before connWG.Wait().
		t.Cleanup(func() { close(release) })
		_, fail := roundTrip(sock, "session socket", time.Second, fixedDeadlineArm(25*time.Millisecond), ControlRequest{Type: "session_sync"})
		if fail.kind != rpcFailRead || fail.readKind != rpcReadTimeout || !fail.isTransport() || !fail.isTimeout() {
			t.Fatalf("timeout failure = %+v, want rpcFailRead(rpcReadTimeout)", fail)
		}
	})

	t.Run("read_other_malformed_json_and_status_decode_tag", func(t *testing.T) {
		sock := filepath.Join(shortSockDir9322(t), "malformed.sock")
		startCountingFakeUnixHelper17312(t, sock, func(c net.Conn) {
			_, _ = c.Write([]byte(`{"ok":true,"status":{"pid":"bad","started_at":"2026-12-04T00:00:00Z","control_socket":"/tmp/c.sock"}}` + "\n"))
		})
		_, fail := roundTrip(sock, "control socket", time.Second, fixedDeadlineArm(time.Second), ControlRequest{Type: "status"})
		if fail.kind != rpcFailRead || fail.readKind != rpcReadOther || !fail.isTransport() || fail.isTimeout() || !fail.received {
			t.Fatalf("malformed reply failure = %+v, want rpcFailRead(rpcReadOther) with received=true", fail)
		}

		// requestDetailedAtSocket wraps status decode failures in statusDecodeError
		// (#18293) and leaves non-status verbs unwrapped.
		m := New()
		_, statusErr := m.requestDetailedAtSocket(ControlRequest{Type: "status"}, sock)
		if !errors.Is(statusErr, errStatusDecode) {
			t.Fatalf("status malformed reply err = %v, want errStatusDecode", statusErr)
		}
		_, pingErr := m.requestDetailedAtSocket(ControlRequest{Type: "ping"}, sock)
		if pingErr == nil || errors.Is(pingErr, errStatusDecode) {
			t.Fatalf("ping malformed reply err = %v, want non-nil without errStatusDecode", pingErr)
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

	release := make(chan struct{})
	var mode atomic.Int32 // 0=NeedsControlSocket, 1=synced-import-refused, 2=hang(timeout)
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
		case 2:
			<-release
		}
	})
	// Registered AFTER startCountingFakeUnixHelper17312 so LIFO cleanup
	// unblocks hanging handlers before connWG.Wait().
	t.Cleanup(func() { close(release) })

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

	// 4. Session-HA read timeout: MUST charge both SessionSocketErrors and SessionSocketTimeouts.
	mode.Store(2)
	prevDeadline := sessionSyncRoundtripDeadline
	sessionSyncRoundtripDeadline = 25 * time.Millisecond
	t.Cleanup(func() { sessionSyncRoundtripDeadline = prevDeadline })
	err = m.requestHAWatchdogSessionAtPath([]HAGroupStatus{{RGID: 1, Active: true}}, sock)
	if !errors.Is(err, errSessionHelperUnreachable) || !isStatusReadTimeout(err) {
		t.Fatalf("session-HA timeout = %v, want unreachable read timeout", err)
	}
	s = m.HATakeoverReadiness()
	if s.SessionSocketRequests != 4 || s.SessionSocketErrors != 2 || s.SessionSocketTimeouts != 1 {
		t.Fatalf("after session-HA timeout: requests=%d errors=%d timeouts=%d, want 4/2/1",
			s.SessionSocketRequests, s.SessionSocketErrors, s.SessionSocketTimeouts)
	}
}
