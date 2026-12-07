// vtysh.go holds the FRR shell-out surface for the package.
//
// All vtysh + frr-reload.py shell-outs go through the frrExecutor
// interface so tests can inject fakes. realExecutor wraps os/exec and
// is the production default; New() pre-populates Manager.exec with it.
//
// Symbols:
//   - frrExecutor interface (Vtysh / FrrReloadPy / VtyshLoad / VtyshStream)
//   - realExecutor (production implementation, exec.Command-backed)
//   - Manager.ExecVtysh (public)
//   - Thin raw-output shells: GetBFDPeers, GetRouteMapList,
//     GetISISAdjacencyDetail, GetISISDatabase, GetISISRoutes,
//     GetOSPFNeighborDetail, GetOSPFDatabase, GetOSPFInterface,
//     GetOSPFRoutes, GetBGPNeighborReceivedRoutes,
//     GetBGPNeighborAdvertisedRoutes, GetBGPNeighborDetail.
package frr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/diagcmd"
)

// vtyshTimeout bounds every `vtysh -c` shell-out. Vtysh backs the
// show/clear operational paths (status_parse.go, ExecVtysh via
// gRPC/CLI), not the apply path — but a wedged vtysh (zebra hung, FRR
// mid-restart) would hang those gRPC/CLI handlers indefinitely, the
// same hang class #1794 bounded elsewhere. Same 15s budget as
// reloadTimeout (manager.go), which already covers FrrReloadPy /
// VtyshLoad via caller-supplied contexts. #1794/#1800.
const vtyshTimeout = 15 * time.Second

// frrReloadScript is the FRR diff-reload engine (frr-pythontools
// package). Invoked DIRECTLY — never via `systemctl reload frr`: on
// FRR 10.6 the unit's ExecReload (frrinit.sh reload) unconditionally
// restarts watchfrr, which is the Type=forking unit's MainPID, so every
// systemd-mediated reload cancels its own job, parks frr.service in
// stop-sigterm for TimeoutStopSec (2 minutes), and ends with systemd
// SIGKILLing every FRR daemon (#1880). Bypassing the systemd job
// machinery keeps the unit state untouched.
//
// Declared as a package var (like vtyshBinary below) so unit tests can point
// it at a controllable script and exercise realExecutor's scrubbing and
// tail-bounding paths directly without live FRR (#19295). Production never
// assigns it; tests that do restore it with t.Cleanup.
var frrReloadScript = "/usr/lib/frr/frr-reload.py"

// vtyshBinary is the `vtysh` executable realExecutor runs. It is a package var
// rather than a literal ONLY so a test can point it at a real, controllable
// child (a shell script that sleeps) and exercise realExecutor's own context
// handling — the code that actually reaps the process.
//
// #9143 added it because the mutation matrix caught a hole the cells could not
// see: every existing pkg/frr test injects a FAKE frrExecutor, so
// realExecutor.Vtysh — the only place the caller's context is composed with
// vtyshTimeout and handed to exec.CommandContext — had no coverage at all.
// Reverting it to context.Background() left the whole suite green. A guard that
// cannot be driven is not a guard, so the production path is made exercisable
// rather than excused.
//
// Production never assigns it; the tests that do restore it with t.Cleanup.
var vtyshBinary = "vtysh"

// frrReloadOutputTail bounds how much frr-reload.py output a failure
// message carries (the interesting part is at the tail).
const frrReloadOutputTail = 1024

// frrReloadLogfile and frrReloadLogLevel harden every frr-reload.py
// invocation (#19463):
//   - H64-R3-F2: Debian packages /var/log/frr as frr:adm 0755 (non-sticky,
//     non-world-writable, so fs.protected_symlinks does not block root from
//     following a symlink planted by uid frr). Upstream frr-reload.py opens
//     --logfile via Python logging.FileHandler (append without O_NOFOLLOW)
//     unconditionally under --reload — even when --stdout is also passed.
//     Routing --logfile to /dev/null ensures root xpfd never opens a file in
//     frr-owned /var/log/frr.
//   - G38-R1-F3: frr-reload.py defaults to --log-level info, dumping every
//     added/deleted config line (including cleartext BGP/OSPF/IS-IS/RIP
//     passwords) into its logfile, and logs failed delete commands at ERROR.
//     Pairing --logfile /dev/null with --log-level error keeps cleartext
//     routing secrets off disk across adds, deletes, rotations, and errors
//     and skips formatting INFO pformat diffs, while frr-reload.py's ERROR
//     stdout handler and vtysh child pipes still return diagnostics to
//     CombinedOutput() where realExecutor scrubs them with
//     scrubFRROutputForConf.
const (
	frrReloadLogfile  = os.DevNull
	frrReloadLogLevel = "error"
)

// frrExecutor is the package-private indirection that all vtysh and
// frr-reload.py shell-outs route through. Production code uses
// realExecutor; tests inject a fake. The interface covers the distinct
// command, load, daemon-scoped, and streaming call shapes in this package.
type frrExecutor interface {
	// Vtysh runs `vtysh -c <command>` under ctx and returns stdout. Errors
	// include the captured stderr in the message string.
	//
	// #9143: ctx is a PARAMETER, not context.Background(). Before, every
	// buffered FRR read hardcoded context.Background() with a 15s timeout, so
	// a client that abandoned its request left the forked vtysh child running
	// to completion — the server paid the full budget for an answer nobody
	// would read, at a concurrency the client chose. The 15s cap is still
	// applied ON TOP of ctx, so a caller with no deadline is bit-identical to
	// before and a caller with a shorter deadline wins.
	Vtysh(ctx context.Context, command string) (string, error)

	// FrrReloadPy runs `frr-reload.py --reload --logfile /dev/null --log-level error --rundir <0700-tmp> <conf>`
	// with the supplied context (which carries the 15s reload timeout). The
	// config path is a parameter so tests that override Manager.frrConf
	// exercise the real wiring. A nil return means the FULL diff (including
	// removals) converged. (#1880 — replaces the retired SystemctlReload;
	// #19463 hardens logfile, log-level, and private 0700 rundir.)
	FrrReloadPy(ctx context.Context, conf string) error

	// FrrReloadPyTest runs `frr-reload.py --test --stdout --logfile /dev/null --log-level error <conf>`
	// under ctx: it asks frr-reload.py to compute the diff against the LIVE
	// running config WITHOUT applying it. A nil return means the running
	// config already matches conf (no Lines To Add / Lines To Delete); a
	// non-nil return means a diff remains (or the check itself failed).
	// reloadLocked uses it after a failed --reload to tell a benign failure
	// whose end state is already correct (#15203) from a genuine
	// non-convergence. (#19463 pins --logfile and --log-level.)
	FrrReloadPyTest(ctx context.Context, conf string) error

	// VtyshLoad runs integrated `vtysh -f <conf>` and returns CombinedOutput.
	// The load is additive and broadcasts config to connected daemons; callers
	// that need daemon-local state must scope commands or clean/verify copies.
	VtyshLoad(ctx context.Context, conf string) ([]byte, error)
	// VtyshLoadDaemon runs `vtysh -d <daemon> -f <conf>`. On FRR versions
	// where daemon-scoped loads silently no-op, callers must verify state.
	VtyshLoadDaemon(ctx context.Context, daemon, conf string) ([]byte, error)
	// VtyshDaemon runs a read-only `vtysh -d <daemon> -c <command>` query.
	VtyshDaemon(ctx context.Context, daemon, command string) ([]byte, error)

	// VtyshStream runs `vtysh -c <command>` under ctx and returns stdout
	// as an io.ReadCloser plus a finish func that reaps the process. The
	// caller scans the reader INCREMENTALLY so a huge table (a full
	// internet BGP RIB, ~1M routes) is never buffered whole the way the
	// string-returning Vtysh does; cancelling ctx (client disconnect /
	// write failure) kills the vtysh process so it stops producing output
	// for a response nobody will read (#5056). The caller MUST call
	// finish() to release the process. finish() reports a genuine
	// non-zero exit; a kill triggered by the caller cancelling ctx to
	// stop early is EXPECTED and the caller's to interpret (StreamBGPRoutes
	// suppresses it on the truncate/callback-abort paths).
	VtyshStream(ctx context.Context, command string) (io.ReadCloser, func() error, error)
}

// realExecutor is the production frrExecutor. It is intentionally
// zero-field so it can be returned as a value from the zero-value
// accessor on Manager.
type realExecutor struct{}

// Vtysh runs `vtysh -c <command>` under the CALLER's ctx, capped at
// vtyshTimeout, and returns stdout. The output shape is the historical vtyshCmd
// free function's (frr.go:1597-1605 pre-split); since #19083 (R24 NEW-A) the
// error also carries up to 512 bytes of stdout, where vtysh prints its own
// `% Unknown command` (exit 1). The timeout bound was added in #1800 (U3) and
// the caller's context in #9143.
//
// WithTimeout(ctx, ...) composes: the effective deadline is the EARLIER of the
// caller's and 15s, and cancelling ctx (an HTTP client disconnect, a cancelled
// gRPC stream) makes exec.CommandContext kill and reap the child immediately
// rather than letting it run out the budget.
func (realExecutor) Vtysh(ctx context.Context, command string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, vtyshTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, vtyshBinary, "-c", command)
	// WaitDelay caps the post-SIGKILL pipe-drain window.
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// vtysh prints its own parse errors (`% Unknown command: ...`) on
		// STDOUT and exits 1, so the error carries a bounded copy of stdout
		// too: callers such as the #19083 binding restore must tell a command
		// vtysh does not know from a daemon that did not answer. Scrub
		// command, stderr, and stdout BEFORE bounding so truncation never
		// severs a directive keyword from its secret operand (#19295).
		return "", fmt.Errorf("vtysh %q: %w: %s%s",
			scrubFRRAuthDirectives(command), err,
			scrubFRRAuthDirectives(stderr.String()),
			boundedVtyshOutput(scrubFRRAuthDirectives(stdout.String())))
	}
	return stdout.String(), nil
}

// boundedVtyshOutput returns at most vtyshErrOutputMax bytes of out, for error
// text.
func boundedVtyshOutput(out string) string {
	const vtyshErrOutputMax = 512
	if len(out) > vtyshErrOutputMax {
		return out[:vtyshErrOutputMax] + "..."
	}
	return out
}

// VtyshStream runs `vtysh -c <command>` under ctx and streams stdout
// through a pipe instead of buffering the whole result (the memory bound
// for full-RIB dumps, #5056). exec.CommandContext kills the process when
// ctx is cancelled, so a client disconnect or a downstream write failure
// stops vtysh mid-dump rather than letting it render a multi-hundred-MB
// table nobody will read. WaitDelay bounds the post-kill pipe-drain
// window, matching Vtysh.
func (realExecutor) VtyshStream(ctx context.Context, command string) (io.ReadCloser, func() error, error) {
	cmd := exec.CommandContext(ctx, vtyshBinary, "-c", command)
	cmd.WaitDelay = 5 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("vtysh %q: stdout pipe: %w", scrubFRRAuthDirectives(command), err)
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("vtysh %q: %w: %s", scrubFRRAuthDirectives(command), err, scrubFRRAuthDirectives(stderr.String()))
	}
	finish := func() error {
		if err := cmd.Wait(); err != nil {
			return fmt.Errorf("vtysh %q: %w: %s", scrubFRRAuthDirectives(command), err, scrubFRRAuthDirectives(stderr.String()))
		}
		return nil
	}
	return stdout, finish, nil
}

// mkFrrReloadRunDir creates a per-invocation 0700 directory for frr-reload.py's
// --rundir temp file (reload-XXXXXX.txt, which carries cleartext routing-auth
// lines during the add pass; #19463). Upstream defaults --rundir to
// frr-owned /var/run/frr (0755), exposing the same uid-frr -> root boundary
// and stranding cleartext temp files if SIGKILL fires on timeout. Prefers a
// root-owned non-symlink /run/xpf (tmpfs) when running as root; otherwise
// creates a private 0700 directory via os.MkdirTemp.
func mkFrrReloadRunDir() (string, error) {
	if os.Geteuid() == 0 {
		if st, err := os.Lstat("/run/xpf"); err == nil && st.IsDir() {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid == 0 {
				if dir, merr := os.MkdirTemp("/run/xpf", "frr-reload-*"); merr == nil {
					return dir, nil
				}
			}
		}
	}
	return os.MkdirTemp("", "xpf-frr-reload-*")
}

// FrrReloadPy runs `frr-reload.py --reload --logfile /dev/null --log-level error --rundir <0700-tmp> <conf>`
// under ctx (#19463: never opens a root logfile inside frr-owned /var/log/frr,
// never stages cleartext reload-XXXXXX.txt temps inside frr-owned /var/run/frr,
// and never writes cleartext routing-auth secrets to disk).
//
// Process-group teardown contract (#1880): frr-reload.py spawns vtysh
// children to apply the diff; exec.CommandContext's default Cancel
// kills only the direct python process, which could leave a child
// vtysh writer racing the fallback `vtysh -f`. Setpgid puts the whole
// tree in its own process group and Cancel SIGKILLs the group, so by
// the time Run returns (bounded by WaitDelay) no child writer
// survives. The deferred os.RemoveAll(runDir) runs after Run returns so
// any reload-XXXXXX.txt stranded by SIGKILL is always removed.
func (realExecutor) FrrReloadPy(ctx context.Context, conf string) error {
	runDir, err := mkFrrReloadRunDir()
	if err != nil {
		return fmt.Errorf("%s --reload %s: create private rundir: %w", frrReloadScript, conf, err)
	}
	defer os.RemoveAll(runDir)

	cmd := exec.CommandContext(ctx, frrReloadScript,
		"--reload",
		"--logfile", frrReloadLogfile,
		"--log-level", frrReloadLogLevel,
		"--rundir", runDir,
		conf,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative pid = the whole process group (Setpgid above).
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	// WaitDelay caps the post-SIGKILL pipe-drain window; the fallback
	// is only entered after Run (i.e. Wait) returns.
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Scrub BEFORE tail-slicing so a cut at frrReloadOutputTail never
		// severs a directive keyword from its secret operand (#19295).
		scrubbed := scrubFRROutputForConf(string(out), conf)
		if len(scrubbed) > frrReloadOutputTail {
			scrubbed = scrubbed[len(scrubbed)-frrReloadOutputTail:]
		}
		return fmt.Errorf("%s --reload %s: %w: %s", frrReloadScript, conf, err, scrubbed)
	}
	return nil
}

// FrrReloadPyTest runs `frr-reload.py --test --stdout --logfile /dev/null --log-level error <conf>`
// under ctx (#19463). Same process-group teardown contract as FrrReloadPy: the
// script spawns vtysh children to read the running config, and none may survive
// a cancel.
func (realExecutor) FrrReloadPyTest(ctx context.Context, conf string) error {
	cmd := exec.CommandContext(ctx, frrReloadScript,
		"--test",
		"--stdout",
		"--logfile", frrReloadLogfile,
		"--log-level", frrReloadLogLevel,
		conf,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		scrubbed := scrubFRROutputForConf(string(out), conf)
		if len(scrubbed) > frrReloadOutputTail {
			scrubbed = scrubbed[len(scrubbed)-frrReloadOutputTail:]
		}
		return fmt.Errorf("%s --test %s: %w: %s", frrReloadScript, conf, err, scrubbed)
	}
	// --test exits 0 even when a diff remains; the diff is in the output.
	// Evaluate diff presence on the raw output, then scrub before embedding
	// the diff in the returned error (#19295).
	if len(out) > 0 && reloadTestHasDiff15203(out) {
		scrubbed := scrubFRROutputForConf(string(out), conf)
		if len(scrubbed) > frrReloadOutputTail {
			scrubbed = scrubbed[len(scrubbed)-frrReloadOutputTail:]
		}
		return fmt.Errorf("%s --test %s: diff remains: %s", frrReloadScript, conf, scrubbed)
	}
	return nil
}

// reloadTestHasDiff15203 reports whether `frr-reload.py --test --stdout`
// output lists any line to add or delete. The script prints a
// "Lines To Add" / "Lines To Delete" section header followed by the
// commands; an empty diff prints neither section with content.
func reloadTestHasDiff15203(out []byte) bool {
	lines := strings.Split(string(out), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "Lines To Add" && trimmed != "Lines To Delete" {
			continue
		}
		for _, next := range lines[i+1:] {
			next = strings.TrimSpace(next)
			if next == "" || strings.HasPrefix(next, "=") {
				continue
			}
			if next == "Lines To Add" || next == "Lines To Delete" {
				break
			}
			return true
		}
	}
	return false
}

// VtyshLoad runs `vtysh -f <conf>` under ctx and returns CombinedOutput.
// Mirrors the historical reload() fallback (frr.go:1068-1069 pre-split).
// Output is scrubbed of routing-auth secrets before returning (#19295).
func (realExecutor) VtyshLoad(ctx context.Context, conf string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, vtyshBinary, "-f", conf)
	// WaitDelay caps the post-SIGKILL pipe-drain window (apply-reachable
	// via the FRR reload fallback).
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		out = []byte(scrubFRROutputForConf(string(out), conf))
	}
	return out, err
}

// VtyshLoadDaemon loads a config file into a single daemon.
// Output is scrubbed of routing-auth secrets before returning (#19295).
func (realExecutor) VtyshLoadDaemon(ctx context.Context, daemon, conf string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, vtyshBinary, "-d", daemon, "-f", conf)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		out = []byte(scrubFRROutputForConf(string(out), conf))
	}
	return out, err
}

// VtyshDaemon runs a command against exactly one daemon and returns
// CombinedOutput for state verification. On error, output is scrubbed of
// routing-auth secrets (#19295).
func (realExecutor) VtyshDaemon(ctx context.Context, daemon, command string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, vtyshBinary, "-d", daemon, "-c", command)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) > 0 {
		out = []byte(scrubFRRAuthDirectives(string(out)))
	}
	return out, err
}

// ErrVtyshBusy is returned when the process-wide FRR shell-out admission bound
// (diagcmd.VtyshLimiter) is already at capacity. Callers map it to their
// surface's overload signal: HTTP 429 (REST) / codes.ResourceExhausted (gRPC),
// the same mapping diagcmd.ErrBusy already gets for ping/traceroute.
//
// It is a REFUSAL, not a fault: the FRR daemons are healthy and we declined to
// ask. Reporting it as a 5xx would send an operator debugging FRR after a load
// condition (the mistake #9142 fixed on the session-clear surface, and the one
// peerFetchErrorStatus (#7294/#8308) exists to avoid on the peer surfaces).
var ErrVtyshBusy = errors.New("FRR vtysh concurrency limit reached")

// vtysh is the SINGLE funnel every BUFFERED operational FRR shell-out in this
// package goes through. It applies the process-wide admission bound and then
// hands the caller's context to the executor. The one STREAMING read is exempt
// by design -- see #9755 below.
//
// #9143: the bound lives here, not at each handler, and that placement is the
// point. #6809 gated ONE branch of ONE handler (the REST full-RIB stream) and
// every other FRR read stayed unbounded — REST ospf (both branches) and bgp
// summary, plus the gRPC OSPF/BGP/RIP/IS-IS/route status RPCs. Gating them one
// at a time would leave the twentieth FRR read to be added unbounded again. A
// funnel makes every present AND future BUFFERED FRR read bounded by
// construction.
//
// #9755 establishes the streaming exception: StreamBGPRoutes calls VtyshStream
// directly, outside this buffered-read funnel. A full-RIB scan needs a
// 10-minute budget rather than vtyshTimeout's 15 seconds, so it must not occupy
// one of the four slots while every other FRR read waits. The REST and gRPC
// callers each hold their own two-slot admission limiter and elapsed budget.
// Those limits are deliberately separate; the process-wide worst case is four
// buffered children plus two streams per surface. The census test
// TestStreamPathKeepsEveryCallerBounded9755 pins each call site to its bound.
//
// Admission is FAIL-FAST, mirroring diagcmd.Limiter's contract and #6809's
// stated reason: a queued request holds the same connection it would have held
// while running, so queueing converts a concurrency bound into a latency bound
// and buys nothing.
//
// It bounds the operational read path only. FrrReloadPy and VtyshLoad are the
// APPLY path, are driven by the daemon rather than by a client, and are already
// serialized by the reload lock — putting them behind a client-facing budget
// would let a status flood refuse a config commit.
func (m *Manager) vtysh(ctx context.Context, command string) (string, error) {
	release, err := diagcmd.VtyshLimiter.Acquire()
	if err != nil {
		return "", ErrVtyshBusy
	}
	defer release()
	out, err := m.executor().Vtysh(ctx, command)
	if err != nil {
		return "", scrubError(err, nil)
	}
	return out, nil
}

// ExecVtysh runs an arbitrary vtysh command and returns the output.
func (m *Manager) ExecVtysh(ctx context.Context, command string) (string, error) {
	return m.vtysh(ctx, command)
}

// GetBFDPeers returns BFD peer status from FRR.
func (m *Manager) GetBFDPeers(ctx context.Context) (string, error) {
	return m.vtysh(ctx, "show bfd peers")
}

// GetRouteMapList returns the route-map configuration from FRR.
func (m *Manager) GetRouteMapList(ctx context.Context) (string, error) {
	return m.vtysh(ctx, "show route-map")
}

// GetISISAdjacencyDetail returns detailed IS-IS adjacency output.
func (m *Manager) GetISISAdjacencyDetail(ctx context.Context) (string, error) {
	return m.vtysh(ctx, "show isis neighbor detail")
}

// GetISISDatabase returns raw IS-IS link-state database output.
func (m *Manager) GetISISDatabase(ctx context.Context) (string, error) {
	return m.vtysh(ctx, "show isis database detail")
}

// GetISISRoutes returns raw IS-IS route output.
func (m *Manager) GetISISRoutes(ctx context.Context) (string, error) {
	return m.vtysh(ctx, "show isis route")
}

// GetOSPFNeighborDetail returns detailed OSPF neighbor output.
func (m *Manager) GetOSPFNeighborDetail(ctx context.Context) (string, error) {
	return m.vtysh(ctx, "show ip ospf neighbor detail")
}

// GetOSPFDatabase returns raw OSPF database output.
func (m *Manager) GetOSPFDatabase(ctx context.Context) (string, error) {
	return m.vtysh(ctx, "show ip ospf database")
}

// GetOSPFInterface returns raw OSPF interface output.
func (m *Manager) GetOSPFInterface(ctx context.Context) (string, error) {
	return m.vtysh(ctx, "show ip ospf interface")
}

// GetOSPFRoutes returns raw OSPF route output.
func (m *Manager) GetOSPFRoutes(ctx context.Context) (string, error) {
	return m.vtysh(ctx, "show ip ospf route")
}

// GetBGPNeighborReceivedRoutes returns received routes for a BGP neighbor.
//
// The neighbor IP is concatenated straight into the `vtysh -c` command,
// so it MUST be a syntactically valid IP address. This is the belt that
// keeps a raw, newline- or space-bearing token off the vtysh command
// line: the show path is reachable over the UNAUTHENTICATED local gRPC
// channel (GetBGPStatus, 127.0.0.1:50051) and, unlike the config path
// (sanitizeFRRValue/validateNodesControlChars, #4097/#1798), never went
// through a sanitizer. net.ParseIP rejects empty, spaces, and embedded
// newlines while accepting both IPv4 and IPv6 neighbors (#4588).
func (m *Manager) GetBGPNeighborReceivedRoutes(ctx context.Context, ip string) (string, error) {
	if net.ParseIP(ip) == nil {
		return "", fmt.Errorf("invalid neighbor IP %q", ip)
	}
	return m.vtysh(ctx, "show bgp neighbor "+ip+" received-routes")
}

// GetBGPNeighborAdvertisedRoutes returns advertised routes for a BGP neighbor.
//
// The neighbor IP is validated with net.ParseIP before it reaches the
// vtysh command line — see GetBGPNeighborReceivedRoutes for the rationale
// (unauthenticated local gRPC show path, no config-style sanitizer, #4588).
func (m *Manager) GetBGPNeighborAdvertisedRoutes(ctx context.Context, ip string) (string, error) {
	if net.ParseIP(ip) == nil {
		return "", fmt.Errorf("invalid neighbor IP %q", ip)
	}
	return m.vtysh(ctx, "show bgp neighbor "+ip+" advertised-routes")
}

// GetBGPNeighborDetail returns detailed info for a specific BGP neighbor,
// or all neighbors if ip is empty.
//
// An empty ip is legal (it selects every neighbor). A non-empty ip is
// validated with net.ParseIP so no raw token reaches the vtysh command
// line — see GetBGPNeighborReceivedRoutes for the rationale (#4588).
func (m *Manager) GetBGPNeighborDetail(ctx context.Context, ip string) (string, error) {
	cmd := "show bgp neighbor"
	if ip != "" {
		if net.ParseIP(ip) == nil {
			return "", fmt.Errorf("invalid neighbor IP %q", ip)
		}
		cmd += " " + ip
	}
	return m.vtysh(ctx, cmd)
}

// VtyshConfigLines runs one vtysh process:
// `vtysh -c "configure terminal" -c <line>... -c end` (#19050 B). With no
// lines it is the in-doubt barrier: a fresh configuration session through
// mgmtd that must succeed. The caller's ctx carries the bound (reloadTimeout
// under reloadMu); cancelling it SIGKILLs the process group, as for
// frr-reload.py. Whether FRR still applies a line whose client was killed is
// exactly what the in-doubt state exists for. The #19083 static-NHT
// re-evaluation (ReevaluateStaticNHT19083) uses the same method.
func (realExecutor) VtyshConfigLines(ctx context.Context, lines []string) ([]byte, error) {
	args := []string{"-c", "configure terminal"}
	for _, l := range lines {
		args = append(args, "-c", l)
	}
	args = append(args, "-c", "end")
	cmd := exec.CommandContext(ctx, vtyshBinary, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		if len(out) > 0 {
			out = []byte(scrubFRROutput(string(out), extractFRRAuthSecrets(strings.Join(lines, "\n"))...))
		}
		return out, fmt.Errorf("vtysh configure (%d lines): %w", len(lines), err)
	}
	// vtysh can exit 0 after FRR rejected a line in a multi -c batch; a
	// rejection message means the batch is partial, which is in doubt.
	if bytes.Contains(out, []byte("% ")) {
		out = []byte(scrubFRROutput(string(out), extractFRRAuthSecrets(strings.Join(lines, "\n"))...))
		return out, fmt.Errorf("vtysh configure (%d lines): FRR reported an error", len(lines))
	}
	return out, nil
}

// FrrReloadPyTestOutput runs `frr-reload.py --test --stdout --logfile /dev/null --log-level error <conf>`
// and returns its output unjudged (#19050 B: the in-doubt resolution matches
// the diff against the in-doubt lines itself; #19463: suppresses INFO logs and
// pins --logfile to /dev/null). Same process-group contract as FrrReloadPyTest.
func (realExecutor) FrrReloadPyTestOutput(ctx context.Context, conf string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, frrReloadScript,
		"--test",
		"--stdout",
		"--logfile", frrReloadLogfile,
		"--log-level", frrReloadLogLevel,
		conf,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		if len(out) > 0 {
			out = []byte(scrubFRROutputForConf(string(out), conf))
		}
		return out, fmt.Errorf("%s --test %s: %w", frrReloadScript, conf, err)
	}
	return out, nil
}
