// cli is the remote CLI client for xpfd.
//
// It connects to the xpfd gRPC API and provides the same Junos-style
// interactive CLI as the embedded console.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chzyer/readline"
	"github.com/psaab/xpf/pkg/cliterm"
	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var errExit = fmt.Errorf("exit")

var pipeFilterDescs = map[string]string{
	"count":   "Count occurrences",
	"display": "Show additional kinds of information",
	"except":  "Show only text that does not match a pattern",
	"find":    "Search for first occurrence of pattern",
	"grep":    "Show only text that matches a pattern",
	"last":    "Display end of output only",
	"match":   "Show only text that matches a pattern",
	"no-more": "Don't paginate output",
}

type ctl struct {
	client   pb.BpfrxServiceClient
	rl       *readline.Instance
	hostname string
	username string
	// configMode is read by the SIGINT goroutine (main.go) concurrently
	// with the main loop's mode transitions, so it MUST be accessed
	// atomically. A racy read let a Ctrl-C that landed during a
	// configure/exit/EOF transition observe stale state and skip the
	// explicit ExitConfigure cleanup on the way out (#5053).
	configMode    atomic.Bool
	editPath      []string
	clusterRole   string // "primary", "secondary", or "" (not clustered)
	clusterNodeID int32

	// Command cancellation: Ctrl-C during a running command cancels it.
	cmdMu     sync.Mutex
	cmdCtx    context.Context    // per-command context, cancelled by Ctrl-C
	cmdCancel context.CancelFunc // non-nil while a command is executing
}

type remoteCompleter struct {
	ctl         *ctl
	helpWritten bool // set by ? Listener to suppress duplicate help from Do()
}

// startCmd creates a cancellable context for the current command.
// Must call endCmd() when the command finishes.
func (c *ctl) startCmd() {
	c.cmdMu.Lock()
	c.cmdCtx, c.cmdCancel = context.WithCancel(context.Background())
	c.cmdMu.Unlock()
}

// endCmd clears the per-command context.
func (c *ctl) endCmd() {
	c.cmdMu.Lock()
	if c.cmdCancel != nil {
		c.cmdCancel()
	}
	c.cmdCtx = nil
	c.cmdCancel = nil
	c.cmdMu.Unlock()
}

// ctx returns the current command context, or background if none.
func (c *ctl) ctx() context.Context {
	c.cmdMu.Lock()
	defer c.cmdMu.Unlock()
	if c.cmdCtx != nil {
		return c.cmdCtx
	}
	return context.Background()
}

// cancelCmd cancels any running command. Returns true if a command was cancelled.
func (c *ctl) cancelCmd() bool {
	c.cmdMu.Lock()
	defer c.cmdMu.Unlock()
	if c.cmdCancel != nil {
		c.cmdCancel()
		return true
	}
	return false
}

func (c *ctl) dispatch(line string) error {
	// Extract pipe filter (| match, | except, | find, | count, | last, | no-more).
	// Skip | display set and | compare.
	if cmd, pipeType, pipeArg, ok := cliterm.SplitPipe(line); ok {
		return c.dispatchWithPipe(cmd, pipeType, pipeArg)
	}

	if c.configMode.Load() {
		return c.dispatchConfig(line)
	}
	return c.dispatchOperational(line)
}

// extractPipe splits a line at the last "| <filter>" expression.

// dispatchWithPipe runs the command and applies the pipe filter.
//
// #7210: the filter runs CONCURRENTLY with the command, reading its output from
// r as it is produced and writing the filtered result straight to the real
// stdout. Previously this did io.ReadAll into a []byte and then
// strings.Split into a []string — materializing the entire output TWICE before
// the filter ran, so `show log messages | match error` against a large syslog
// buffer, or `show route | count` on a big table, could OOM the operator's own
// cli process on a memory-constrained jump host. (Client-side only: the daemon
// streams normally and was never affected.)
//
// The filter itself is pkg/cliterm.FilterStream, the SAME implementation the
// in-process CLI uses. That is the other half of the fix: the remote surface
// used to carry its own copy, and it drifted (#4968). Every filter reads to EOF
// — which arrives when w is closed — so no early-return drain is needed to
// unblock the writer.
func (c *ctl) dispatchWithPipe(cmd, pipeType, pipeArg string) (retErr error) {
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	os.Stdout = w

	var filterErr error
	done := make(chan struct{})
	go func() {
		filterErr = cliterm.FilterStream(r, origStdout, pipeType, pipeArg)
		r.Close()
		close(done)
	}()

	// Restore stdout and reap the filter in ONE deferred block (#7171) so no
	// exit path can leave the process's stdout pointing at the pipe. The
	// failure this was filed for -- a panic between the swap and the restore
	// -- is NOT reachable today: nothing on this path recovers, so a panic
	// takes the process down and a leaked swap cannot be observed. The class
	// that IS reachable is an early return: both of these functions are short
	// enough that adding an error check between the swap and the restore is a
	// natural edit, and such a return would have left every later write going
	// into a pipe nobody drains AND leaked the filter goroutine blocked on
	// read. Closing w must precede <-done or the filter never sees EOF and
	// this deadlocks.
	defer func() {
		w.Close()
		os.Stdout = origStdout
		<-done
		if retErr == nil && filterErr != nil {
			retErr = filterErr
		}
	}()

	return c.dispatch(cmd)
}

func (c *ctl) dispatchOperational(line string) error {
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return nil
	}

	// #16798: refuse an unknown/unimplemented token under a
	// keyword-only node before routing. Without this, handlers for
	// such nodes print tree help and return nil, so `cli -c` exits 0
	// having done nothing (e.g. `clear security ike
	// security-associations`, `request system software add`, a
	// misspelt `failover`). Bare keyword nodes canonicalize OK and
	// keep their help; value-slot/leaf failures fall through to the
	// existing strict handlers. `?`/`help` are client verbs absent
	// from the operational tree and are handled below.
	// #18664: the shared gate judges only the words before the first bare
	// `|`; see cmdtree.ValidateOperationalGate for the pipe rule.
	if parts[0] != "?" && parts[0] != "help" {
		if err := cmdtree.ValidateOperationalGate(parts); err != nil {
			return err
		}
	}
	switch parts[0] {
	case "configure":
		// #19488: defense-in-depth if dispatchOperational("configure ...") is
		// invoked directly while already in configuration mode. Checked before
		// the non-TTY guard and before issuing EnterConfigure RPC so neither
		// the daemon lock nor local editPath is disturbed.
		if c.configMode.Load() {
			return fmt.Errorf("already in configuration mode; exit configuration mode before running configure")
		}
		// Hard-error when the readline instance is nil (i.e. `cli -c
		// "configure"` from a non-TTY context). Entering configuration
		// mode without a follow-up interactive command is useless: -c
		// runs a single command and exits, so the configMode flag is
		// immediately discarded. Worse, the daemon-side gRPC
		// configLockInterceptor (pkg/grpcapi/server.go) is a UNARY
		// interceptor — it only fires while an RPC is in flight, never
		// on connection close. Issuing EnterConfigure here and exiting
		// would leak the daemon-side config lock until daemon restart.
		// Exclusive locks were historically worse: EnterConfigureExclusive
		// records the holder in `exclusiveHolder`, but ExitConfigureSession
		// used to release only when the session matched `configHolder`, so
		// even an explicit teardown could not recover them. #3979 fixed the
		// release path to match the effective holder; this -c leak is
		// unaffected by that fix because it stems from the interceptor never
		// firing on an idle connection close, not the holder mismatch.
		// See #1563, #3979.
		if c.rl == nil {
			return fmt.Errorf(
				"configuration mode requires an interactive terminal " +
					"(TTY); not available in -c mode")
		}
		exclusive := len(parts) >= 2 && parts[1] == "exclusive"
		_, err := c.client.EnterConfigure(c.ctx(), &pb.EnterConfigureRequest{
			Exclusive: exclusive,
		})
		if err != nil {
			return fmt.Errorf("%v", err)
		}
		c.editPath = nil
		c.configMode.Store(true)
		c.rl.SetPrompt(c.configPrompt())
		if exclusive {
			fmt.Println("Entering configuration mode (exclusive)")
		} else {
			fmt.Println("Entering configuration mode")
		}
		fmt.Println("[edit]")
		return nil

	case "show":
		if len(parts) >= 2 && parts[1] == "version" {
			return c.showCommand("show version")
		}
		return c.handleShow(parts[1:])

	case "clear":
		return c.handleClear(parts[1:])

	case "ping":
		return c.handlePing(parts[1:])

	case "traceroute":
		return c.handleTraceroute(parts[1:])

	case "request":
		return c.handleRequest(parts[1:])

	case "test":
		return c.handleTest(parts[1:])

	case "monitor":
		return c.handleMonitor(parts[1:])

	case "quit", "exit":
		return errExit

	case "?", "help":
		c.showOperationalHelp()
		return nil

	default:
		return fmt.Errorf("unknown command: %s", parts[0])
	}
}

// parseRollbackSelector converts a rollback slot/index token into the int32
// the rollback RPCs carry. strconv.Atoi returns a 64-bit int on this target,
// so a value like 4294967297 parsed clean, passed a naive lower-bound check,
// then int32() WRAPPED to a different in-range slot (4294967297 -> 1): the
// mutating path silently discarded the candidate (#4868) and the read-only
// display/compare selectors silently rendered the WRONG rollback with a
// success exit (#5052). ParseInt with a 32-bit width returns strconv.ErrRange
// for any value outside int32 range instead of wrapping, so the truncation can
// never reach the wire.
//
// min is the smallest accepted value: 0 for the mutating `rollback` (0 =
// revert to active / discard candidate), 1 for the read-only display/compare
// selectors that require a positive history slot. usage is the caller's syntax
// hint, echoed on every failure so the operator sees the offending command.
func parseRollbackSelector(token, usage string, min int32) (int32, error) {
	v, err := strconv.ParseInt(token, 10, 32)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, fmt.Errorf("rollback number %q out of range; %s", token, usage)
		}
		return 0, fmt.Errorf("%s", usage)
	}
	if v < int64(min) {
		return 0, fmt.Errorf("%s", usage)
	}
	return int32(v), nil
}

// isConfigSessionLostError reports whether err carries a daemon gRPC status
// proving this CLI no longer owns an active configuration session (for example
// after daemon restart, `clear system config-lock`, idle-lease reclamation, or
// transport disconnect/reconnect) (#19340).
//
// Matching is deliberately narrow so ordinary syntax, validation, commit-check,
// permission, rescue-not-found, tail-apply (codes.Unavailable), and transient
// transport errors return false and keep the operator in configuration mode
// (preserving the #5812 exit retry contract):
//   - codes.InvalidArgument with exact message "not in configuration mode"
//     (exact equality avoids false positives if a validation error echoes user
//     input containing that phrase);
//   - codes.FailedPrecondition whose message starts with
//     configstore.ErrConfigLockedByOther (including the #9632 reclaimed-lease
//     suffix);
//   - codes.InvalidArgument or codes.FailedPrecondition carrying
//     configstore.ErrConfigHolderTurnover.
func isConfigSessionLostError(err error) bool {
	if err == nil {
		return false
	}
	// Extract the underlying gRPC status directly via errors.As rather than
	// status.FromError: for wrapped errors (%w), status.FromError replaces
	// Message() with the outer formatted err.Error() string ("rpc error: ..."),
	// obscuring the exact server message.
	var gs interface{ GRPCStatus() *status.Status }
	if !errors.As(err, &gs) {
		return false
	}
	st := gs.GRPCStatus()
	if st == nil {
		return false
	}
	msg := strings.TrimSpace(st.Message())
	switch st.Code() {
	case codes.InvalidArgument:
		return msg == "not in configuration mode" ||
			strings.Contains(msg, configstore.ErrConfigHolderTurnover.Error())
	case codes.FailedPrecondition:
		return strings.HasPrefix(msg, configstore.ErrConfigLockedByOther.Error()) ||
			strings.Contains(msg, configstore.ErrConfigHolderTurnover.Error())
	default:
		return false
	}
}

// exitLostConfigMode transitions local CLI state out of configuration mode
// after the daemon confirms this session no longer owns the config lock
// (#19340). Uses an atomic Swap so nested calls (e.g. `top set ...` re-entering
// dispatchConfig via dispatchTopUp15082) transition once, prevent stale cursor
// restoration (#16702), and avoid duplicate operator notices.
func (c *ctl) exitLostConfigMode() bool {
	if !c.configMode.Swap(false) {
		return false
	}
	c.editPath = nil
	if c.rl != nil {
		c.rl.SetPrompt(c.operationalPrompt())
	}
	return true
}

func (c *ctl) dispatchConfig(line string) error {
	err := c.dispatchConfigCommand(line)
	if err != nil && isConfigSessionLostError(err) && c.exitLostConfigMode() {
		return fmt.Errorf("%w (configuration session lost; returned to operational mode)", err)
	}
	return err
}

func (c *ctl) dispatchConfigCommand(line string) error {
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return nil
	}

	switch parts[0] {
	case "edit":
		// #14716: lex the typed fragment and keep only the lexed cursor,
		// as the local CLI does; raw Fields tokens desync the server gate
		// from store execution for quoted/comment-decorated paths.
		frag, fragOK := config.ParseEditFragment(line)
		if !fragOK {
			return fmt.Errorf("edit: invalid path")
		}
		if len(frag) == 0 {
			fmt.Println("edit: missing path")
			return nil
		}
		// #16608: store the lexed cursor (Normalize is idempotent on it)
		// and quote the banner, as the local CLI does.
		c.editPath = config.NormalizeEditPathTokens(append(config.NormalizeEditPathTokens(c.editPath), frag...))
		if c.rl != nil {
			c.rl.SetPrompt(c.configPrompt())
		}
		fmt.Printf("[edit %s]\n", config.JoinConfigPathTokens(c.editPath))
		return nil

	case "top", "up":
		// #15082: prefixed form executes at the target level and
		// restores the cursor; bare form is pure navigation.
		// Previously trailing tokens were ignored with a nil
		// return and no RPC, so `top delete ... allow-all`
		// silently kept the permit policy.
		return c.dispatchTopUp15082(line)

	case "set", "delete":
		// #15237 A53-07: send the RAW remainder after the verb (only
		// the verb token and its following whitespace are stripped),
		// with the lexed edit-path tokens prepended (each quoted if
		// it would not re-lex as itself). strings.Fields+Join here
		// collapsed interior whitespace inside a quoted value
		// (`message "a  b"`, a PSK with doubled spaces), so the
		// stored secret silently differed from the peer's. The
		// daemon lexes the wire line with the same lexer `load set`
		// uses, so the quoted value now arrives byte-for-byte.
		verb := parts[0]
		raw := rawRemainderAfterVerb(line, verb)
		if strings.TrimSpace(raw) == "" {
			return fmt.Errorf("%s: missing path", verb)
		}
		input := raw
		if norm := config.NormalizeEditPathTokens(c.editPath); len(norm) > 0 {
			input = config.JoinConfigPathTokens(norm) + " " + raw
		}
		var err error
		if verb == "set" {
			_, err = c.client.Set(c.ctx(), &pb.SetRequest{Input: input})
		} else {
			_, err = c.client.Delete(c.ctx(), &pb.DeleteRequest{Input: input})
		}
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		return nil

	case "deactivate", "activate":
		// #2051: activate/deactivate ride the Set RPC with the verb kept as
		// the input prefix. The gRPC Set handler prefix-routes "deactivate "/
		// "activate " to Deactivate/ActivateFromInput; sending the bare path
		// (or using the Delete RPC) would mangle it into a junk "set" path.
		// #16790: lex the path with the canonical config lexer, as the
		// console (pkg/cli) and the remote set/delete arms do. The previous
		// strings.Fields split broke a quoted element (`policy "allow
		// web"`) into `policy`, `"allow`, `web"` and JoinConfigPathTokens
		// re-quoted those literals, so a whitespace-bearing name could
		// never be (de)activated remotely (fail-closed: path not found),
		// and a comment's words leaked into the wire path. Refuse a line
		// that does not lex cleanly instead of sending a Fields path.
		verb, lexedPath, ok := config.ParseDeactivateActivateCommand(line)
		if !ok {
			return fmt.Errorf("%s: invalid path", parts[0])
		}
		if len(lexedPath) == 0 {
			return fmt.Errorf("%s: missing path", verb)
		}
		fullPath := append(append([]string{}, config.NormalizeEditPathTokens(c.editPath)...), lexedPath...)
		_, err := c.client.Set(c.ctx(), &pb.SetRequest{
			Input: verb + " " + config.JoinConfigPathTokens(fullPath),
		})
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		return nil

	case "annotate":
		// #13554: annotate rides Set like the other config mutations routed
		// through Server.Set, with the verb retained for authorization.
		// #15760: split with the canonical #14717 parser
		// (ParseAnnotateRemainder): the comment is the LAST token and
		// only when authored quoted, so a quoted path element stays in
		// the path. The previous first-quote split
		// (cliterm.AnnotateCommentFromLine) truncated the path at the
		// first '"' and mangled the remainder into the comment, so the
		// wire path was shorter than the one the server gate
		// adjudicates. JoinConfigPathTokens re-quotes any token that
		// needs it, so the wire line re-lexes to the same path.
		annotPath, comment, ok := config.ParseAnnotateRemainder(strings.TrimSpace(strings.TrimPrefix(line, parts[0])))
		if !ok || len(annotPath) == 0 {
			fmt.Println("usage: annotate <path> \"comment\"")
			return nil
		}
		fullPath := append(append([]string{}, config.NormalizeEditPathTokens(c.editPath)...), annotPath...)
		input := "annotate " + config.JoinConfigPathTokens(fullPath) + " \"" + cliterm.EscapeAnnotateComment(comment) + "\""
		_, err := c.client.Set(c.ctx(), &pb.SetRequest{Input: input})
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		fmt.Println("annotation set")
		return nil
	case "copy", "rename":
		// #14147: split with the canonical lexer parser the server
		// gate adjudicates (only a bare `to` separates), then re-join
		// the lexed tokens for the wire. strings.Fields here split
		// at a different `to` than the gate and sent endpoints
		// nobody authorized.
		srcParts, dstParts, ok := config.ParseCopyRenameCommand(line)
		if !ok {
			fmt.Printf("usage: %s <src-path> to <dst-path>\n", parts[0])
			return nil
		}
		if norm := config.NormalizeEditPathTokens(c.editPath); len(norm) > 0 {
			// #16825: resolve via the one shared helper the server
			// gate adjudicates with (cursor-prepend unless bare,
			// then bare-resolve under the source parent).
			dstParts = config.ResolveCopyRenameDestination(norm, srcParts, dstParts)
			srcParts = append(append([]string{}, norm...), srcParts...)
		}
		fullInput := parts[0] + " " + config.JoinConfigPathTokens(srcParts) + " to " + config.JoinConfigPathTokens(dstParts)
		_, err := c.client.Set(c.ctx(), &pb.SetRequest{Input: fullInput})
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		return nil
	case "insert":
		// #14147: canonical split, as in copy/rename above.
		elemParts, refTokens, isBefore, ok := config.ParseInsertCommandTokens(line)
		if !ok {
			fmt.Println("usage: insert <element-path> before|after <ref-identifier>")
			return nil
		}
		kw := "after"
		if isBefore {
			kw = "before"
		}
		if norm := config.NormalizeEditPathTokens(c.editPath); len(norm) > 0 {
			elemParts = append(append([]string{}, norm...), elemParts...)
		}
		fullInput := "insert " + config.JoinConfigPathTokens(elemParts) + " " + kw + " " + config.JoinConfigPathTokens(refTokens)
		_, err := c.client.Set(c.ctx(), &pb.SetRequest{Input: fullInput})
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		return nil

	case "show":
		// #16790 (R3-A54-03 leg): lex the typed path with the canonical
		// config lexer before splitting the pipe, as the console does.
		// The previous strings.Fields hand-off split a quoted element
		// (show security zones security-zone "lan in") into `"lan` /
		// `in"` and the server looked up a path that does not exist
		// (fail-closed: not found), and comment words leaked into the
		// lookup path. A quoted "|" stays data, not a pipe.
		showArgs, showQuoted, err := lexConfigShowArgs16790(line)
		if err != nil {
			return err
		}
		return c.handleConfigShow(showArgs, showQuoted)

	case "commit":
		return c.handleCommit(parts[1:])

	case "rollback":
		n := int32(0)
		if len(parts) >= 2 {
			// Strict integer parse via the shared selector parser
			// (#3447/#4868/#5052): a malformed token ("foo", "1x"), a
			// negative value, or an int32-overflowing value must NOT
			// silently fall through to rollback 0 (which discards the
			// candidate). min=0 keeps `rollback 0` valid (revert to
			// active). See parseRollbackSelector for the int32-wrap
			// rationale.
			v, err := parseRollbackSelector(parts[1], "rollback: rollback number must be a non-negative integer within int32 range", 0)
			if err != nil {
				return err
			}
			n = v
		}
		_, err := c.client.Rollback(c.ctx(), &pb.RollbackRequest{N: n})
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		fmt.Println("configuration rolled back")
		return nil

	case "load":
		return c.handleLoad(parts[1:])

	case "run":
		if len(parts) < 2 {
			return fmt.Errorf("run: missing command")
		}
		// #19488: reject `run configure ...` from inside configuration mode so
		// the active session never sends a cross-mode EnterConfigure RPC on
		// the same gRPC connection or clears its local editPath.
		if parts[1] == "configure" {
			return fmt.Errorf("already in configuration mode; exit configuration mode before running configure")
		}
		return c.dispatchOperational(strings.Join(parts[1:], " "))

	case "exit", "quit":
		// #15237 A53-03: at a non-empty edit path, exit/quit behave
		// like `up` (one schema identity) and stay in configuration
		// mode — previously they called ExitConfigure regardless of
		// depth, discarding the candidate with no warning. At the
		// top level, a dirty candidate (GetConfigModeStatus) warns
		// before the release, mirroring the local CLI.
		if norm := config.NormalizeEditPathTokens(c.editPath); len(norm) > 0 {
			c.editPath = config.PopEditPathIdentity(norm)
			if c.rl != nil {
				c.rl.SetPrompt(c.configPrompt())
			}
			if len(c.editPath) > 0 {
				fmt.Printf("[edit %s]\n", config.JoinConfigPathTokens(c.editPath))
			} else {
				fmt.Println("[edit]")
			}
			return nil
		}
		if st, stErr := c.client.GetConfigModeStatus(c.ctx(), &pb.GetConfigModeStatusRequest{}); stErr == nil && st != nil && st.GetDirty() {
			fmt.Println("warning: uncommitted changes will be discarded")
		}
		// #5812: an explicit exit/quit is a TRANSACTIONAL client state change,
		// not best-effort teardown. If the ExitConfigure release RPC fails (a
		// transport timeout/disconnect before it reaches the daemon), the
		// server-side configuration lock + candidate may still be owned by THIS
		// session — so do NOT clear local config-mode state. Clearing it would
		// drop the operator to operational mode believing they released, throwing
		// away the only immediate in-process retry path (the session still holds
		// the lock, so re-issuing `exit` IS the correct recovery). Surface the
		// error and stay in configuration mode with editPath/prompt intact. The
		// RPC is idempotent server-side, so a retry after a response-lost success
		// still returns success and transitions cleanly. Only Store(false) on
		// success (the SIGINT goroutine reads configMode concurrently, #5053).
		// The EOF / process-teardown path (main.go exitConfigureBounded) stays
		// best-effort and is deliberately left unchanged — the client is exiting
		// anyway and has no interactive recovery.
		if _, err := c.client.ExitConfigure(c.ctx(), &pb.ExitConfigureRequest{}); err != nil {
			return fmt.Errorf("failed to release configuration lock: %w; still in configuration mode, retry `exit`", err)
		}
		c.configMode.Store(false)
		c.editPath = nil
		if c.rl != nil {
			c.rl.SetPrompt(c.operationalPrompt())
		}
		fmt.Println("Exiting configuration mode")
		return nil

	case "?", "help":
		c.showConfigHelp()
		return nil

	default:
		return fmt.Errorf("unknown command: %s (in configuration mode)", parts[0])
	}
}

func (c *ctl) refreshPrompt() {
	if h, err := os.Hostname(); err == nil && h != "" {
		c.hostname = h
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if resp, err := c.client.GetStatus(ctx, &pb.GetStatusRequest{}); err == nil {
		c.clusterRole = resp.ClusterRole
		c.clusterNodeID = resp.ClusterNodeId
	}
	cancel()
	if c.rl != nil {
		if c.configMode.Load() {
			c.rl.SetPrompt(c.configPrompt())
		} else {
			c.rl.SetPrompt(c.operationalPrompt())
		}
	}
}

// --- Prompts ---

func (c *ctl) clusterPrefix() string {
	if c.clusterRole == "" {
		return ""
	}
	return fmt.Sprintf("{%s:node%d}", c.clusterRole, c.clusterNodeID)
}

func (c *ctl) operationalPrompt() string {
	return fmt.Sprintf("%s%s@%s> ", c.clusterPrefix(), c.username, c.hostname)
}

func (c *ctl) configPrompt() string {
	return fmt.Sprintf("%s%s@%s# ", c.clusterPrefix(), c.username, c.hostname)
}

// rawRemainderAfterVerb returns the line's remainder after the first
// (verb) token, preserving interior whitespace byte-for-byte
// (#15237 A53-07). Only the verb token and the whitespace run after
// it are stripped; a quoted value's doubled spaces survive.
func rawRemainderAfterVerb(line, verb string) string {
	trimmed := strings.TrimLeft(line, " \t")
	if !strings.HasPrefix(trimmed, verb) {
		return strings.TrimSpace(line)
	}
	return strings.TrimLeft(trimmed[len(verb):], " \t")
}

// lexConfigShowArgs16790 lexes a full config-mode `show ...` line into
// argument values and their quote provenance (#16790, #17809). Quoted
// elements are unquoted to single tokens and comments are skipped, exactly
// as the console adjudicates. The strict config lexer rejects a bare pipe,
// so the fallback recovers the pipe modifier and its tokens from the raw
// remainder; the pipe operator is explicitly marked unquoted.
func lexConfigShowArgs16790(line string) ([]string, []bool, error) {
	tokens, quoted, ok := config.ParseConfigMutationLine(line)
	if ok {
		if len(tokens) == 0 || tokens[0] != "show" {
			return nil, nil, fmt.Errorf("show: invalid path")
		}
		return tokens[1:], quoted[1:], nil
	}
	// The strict lexer stops at a bare pipe; re-lex just the path head
	// before that unquoted pipe. Tokens carry their lexer quote provenance.
	lex := config.NewLexer(line)
	var path []string
	var pathQuoted []bool
	sawShow := false
	for {
		tok := lex.Next()
		switch tok.Type {
		case config.TokenIdentifier, config.TokenString:
			if !sawShow {
				if tok.Type == config.TokenString || tok.Value != "show" {
					return nil, nil, fmt.Errorf("show: invalid path")
				}
				sawShow = true
				continue
			}
			path = append(path, tok.Value)
			pathQuoted = append(pathQuoted, tok.Type == config.TokenString)
		case config.TokenPipe:
			if !sawShow {
				return nil, nil, fmt.Errorf("show: invalid path")
			}
			pipeEnd := lex.Position()
			pipeStart := pipeEnd - len(tok.Value)
			leftGlued := pipeStart > 0 &&
				len(strings.TrimRight(line[:pipeStart], " \t\n\r")) == pipeStart
			rightGlued := pipeEnd < len(line) &&
				len(strings.TrimLeft(line[pipeEnd:], " \t\n\r")) == len(line)-pipeEnd
			if leftGlued || rightGlued {
				left := strings.TrimRight(line[:pipeStart], " \t\n\r")
				right := strings.TrimLeft(line[pipeEnd:], " \t\n\r")
				suggestion := left + " | " + right
				return nil, nil, fmt.Errorf("show: invalid path (separate the pipe with spaces: %q)", suggestion)
			}
			args := append(append([]string{}, path...), "|")
			argQuoted := append(append([]bool{}, pathQuoted...), false)
			rest := strings.TrimSpace(line[pipeEnd:])
			if rest == "" {
				// Trailing pipe: let handleConfigShow report the
				// missing modifier.
				return args, argQuoted, nil
			}
			modifiers := strings.Fields(rest)
			args = append(args, modifiers...)
			argQuoted = append(argQuoted, make([]bool, len(modifiers))...)
			return args, argQuoted, nil
		default:
			return nil, nil, fmt.Errorf("show: invalid path")
		}
	}
}

// --- Help ---

func (c *ctl) showOperationalHelp() {
	cmdtree.WriteHelp(os.Stdout, cmdtree.HelpCandidates(cmdtree.OperationalTree))
}

func (c *ctl) showConfigHelp() {
	cmdtree.WriteHelp(os.Stdout, cmdtree.HelpCandidates(cmdtree.ConfigTopLevel))
}

// completionCursor derives the CompleteRequest cursor fields from a readline
// (line, pos) pair. readline reports pos as a RUNE index into the rune slice,
// but the server's Complete interprets CompleteRequest.Pos as a BYTE offset
// into CompleteRequest.Line (it does text[:req.Pos]). Send the byte length of
// the prefix so the two units agree even when the prefix holds multibyte runes.
//
// Sending the rune index made pos < len(prefixBytes) whenever a multibyte rune
// preceded the cursor, so the server re-sliced req.Line mid-rune and corrupted
// the token being completed (#4970). Because text is already the prefix up to
// the cursor, its byte length equals len(text) and the server's guard
// (int(req.Pos) < len(text)) is then false — it never re-slices. This matches
// the `?` help listener in main.go, which already sends int32(len(text)).
func completionCursor(line []rune, pos int) (string, int32) {
	text := string(line[:pos])
	return text, int32(len(text))
}

// remoteCompletionSuffix returns the portion of name that follows the
// already-typed partial, guarding against slice-bounds panics when a server
// candidate or common prefix is shorter than or does not start with partial
// (for example, `show f zzzzz<TAB>` where cmdtree returns unfiltered `f`
// matches whose common prefix "f" is shorter than "zzzzz") (#20243, #2288).
func remoteCompletionSuffix(name, partial string) (string, bool) {
	if len(partial) > len(name) || !strings.HasPrefix(name, partial) {
		return "", false
	}
	return name[len(partial):], true
}

func (rc *remoteCompleter) helpWriter() io.Writer {
	if rc != nil && rc.ctl != nil && rc.ctl.rl != nil {
		return rc.ctl.rl.Stdout()
	}
	return io.Discard
}

func (rc *remoteCompleter) Do(line []rune, pos int) ([][]rune, int) {
	if rc.helpWritten {
		rc.helpWritten = false
		return nil, 0
	}

	text, cursor := completionCursor(line, pos)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := rc.ctl.client.Complete(ctx, &pb.CompleteRequest{
		Line:       text,
		Pos:        cursor,
		ConfigMode: rc.ctl.configMode.Load(),
		EditPath:   config.NormalizeEditPathTokens(rc.ctl.editPath),
	})
	if err != nil || len(resp.Candidates) == 0 {
		return nil, 0
	}

	isPipe := strings.Contains(text, "|")
	var partial string
	if isPipe {
		idx := strings.LastIndex(text, "|")
		after := strings.TrimLeft(text[idx+1:], " ")
		trailingSpace := len(text) > 0 && text[len(text)-1] == ' '
		if !trailingSpace && after != "" {
			partial = after
		}
	} else {
		words := strings.Fields(text)
		trailingSpace := len(text) > 0 && text[len(text)-1] == ' '
		if !trailingSpace && len(words) > 0 {
			partial = words[len(words)-1]
		}
	}

	sort.Strings(resp.Candidates)

	if len(resp.Candidates) == 1 {
		suffix, ok := remoteCompletionSuffix(resp.Candidates[0], partial)
		if !ok {
			return nil, 0
		}
		return [][]rune{[]rune(suffix + " ")}, len(partial)
	}

	words := strings.Fields(text)
	candidates := make([]cmdtree.Candidate, len(resp.Candidates))
	for i, name := range resp.Candidates {
		desc := ""
		if i < len(resp.Descriptions) && resp.Descriptions[i] != "" {
			desc = resp.Descriptions[i]
		} else if isPipe {
			desc = pipeFilterDescs[name]
		} else {
			desc = remoteLookupDesc(words, name, rc.ctl.configMode.Load())
		}
		candidates[i] = cmdtree.Candidate{Name: name, Desc: desc}
	}
	cmdtree.WriteHelp(rc.helpWriter(), candidates)

	cp := cmdtree.CommonPrefix(resp.Candidates)
	suffix, ok := remoteCompletionSuffix(cp, partial)
	if !ok || suffix == "" {
		return nil, 0
	}
	return [][]rune{[]rune(suffix)}, len(partial)
}

// remoteLookupDesc finds the description for a candidate name by walking
// the canonical command tree in pkg/cmdtree. No manual desc map needed.
func remoteLookupDesc(words []string, name string, configMode bool) string {
	return cmdtree.LookupDesc(words, name, configMode)
}

// printRemoteTreeHelp prints self-generating help by walking the canonical
// command tree. path elements are used to navigate to the right subtree.
func printRemoteTreeHelp(header string, path ...string) {
	cmdtree.PrintTreeHelp(header, cmdtree.OperationalTree, path...)
}

// printConfigTreeHelp prints self-generating help from the config tree.
func printConfigTreeHelp(header string, path ...string) {
	cmdtree.PrintTreeHelp(header, cmdtree.ConfigTopLevel, path...)
}

// dispatchTopUp15082 handles bare and prefixed top/up (#15082) on
// the remote surface. The inner command re-enters dispatchConfig
// with the target cursor installed, so it issues exactly the RPC
// the un-prefixed command would issue at that level; the cursor
// is restored afterwards, including on error.
func (c *ctl) dispatchTopUp15082(line string) error {
	saved := append([]string{}, c.editPath...)
	target, inner, innerLine, ok := config.ParseTopUpPrefix15082(config.NormalizeEditPathTokens(saved), line)
	if !ok {
		return fmt.Errorf("%s: invalid up count or malformed prefix", strings.Fields(line)[0])
	}
	if len(inner) == 0 {
		c.editPath = target
		if c.rl != nil {
			c.rl.SetPrompt(c.configPrompt())
		}
		if len(target) > 0 {
			fmt.Printf("[edit %s]\n", config.JoinConfigPathTokens(target))
		} else {
			fmt.Println("[edit]")
		}
		return nil
	}
	if inner[0] == "top" || inner[0] == "up" || inner[0] == "edit" {
		return fmt.Errorf("%s: %s cannot follow a top/up prefix", strings.Fields(line)[0], inner[0])
	}
	// #15759: dispatch the raw inner tail (quotes/brackets/pipes
	// intact), not a re-join of lexed tokens.
	c.editPath = append([]string{}, target...)
	err := c.dispatchConfig(innerLine)
	// #16702: the inner command may have been a top-level exit/quit
	// that released configuration mode (configMode=false,
	// editPath=nil, operational prompt). Restoring the pre-exit
	// cursor/prompt unconditionally would resurrect stale state:
	// the next configure prints [edit] at the root while later
	// commands are prefixed with the stale cursor. Restore only
	// while still in configuration mode.
	if c.configMode.Load() {
		// #16608: restore the NORMALIZED cursor, not the raw saved
		// spelling, so a pre-fix whitespace-bearing cursor cannot
		// re-enter split.
		c.editPath = config.NormalizeEditPathTokens(saved)
		if c.rl != nil {
			c.rl.SetPrompt(c.configPrompt())
		}
	}
	return err
}
