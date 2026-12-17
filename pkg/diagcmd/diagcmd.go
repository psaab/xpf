// Package diagcmd holds the shared argv-construction logic for the
// ping/traceroute diagnostics that the local CLI, the REST API, and the
// gRPC API all expose. Keeping the VRF-device normalization and the
// option-confusion hardening in one place prevents the three control
// surfaces from drifting apart. The VRF mapping itself is owned by
// pkg/routing (routing.VRFDeviceName, prepended unconditionally,
// #16664); this package delegates to it. The "--" end-of-options
// separator (#2084) likewise had to be applied three times; it now
// lives here too.
package diagcmd

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/routing"
)

// PingRequestOptions is the validated CLI ping selector set. Numeric values
// are parsed here so command surfaces cannot silently ignore malformed input.
type PingRequestOptions struct {
	Target, Source, RoutingInstance string
	Count, Size                     int
	SizeSet                         bool
}

func isRangeErr(err error) bool { return errors.Is(err, strconv.ErrRange) }

// Ping budget shared by the server handlers and the remote CLI client
// (#15235 A51-02, #17203). This is the sole implementation: the REST
// (pkg/api) and gRPC (pkg/grpcapi) handlers and the remote CLI
// (cmd/cli) all call it, so tuning any constant below moves every
// surface together. The server sizes its exec budget as count*1s+15s
// (30s floor, 150s ceiling); the client must outlive that plus stream
// slack or a count-100 ping loses its summary when the 60s client
// deadline fires first.
//
// Ping budget constants (#1819, #15235, #17203).
const (
	// PingPacketInterval is the per-packet budget: the handlers do not
	// pass -i, so ping sends one packet per second (iputils default).
	// If an interval knob is ever added, this must become a parameter.
	PingPacketInterval = 1 * time.Second
	// PingExecSlack absorbs exec/VRF setup, DNS resolution, and the
	// final per-packet reply timeout so a fully-successful run never
	// grazes the deadline.
	PingExecSlack = 15 * time.Second
	// PingFloor is the previous hardcoded ping bound; the #1819
	// right-sizing must not tighten any existing budget.
	PingFloor = 30 * time.Second
	// DiagExecCeiling caps every request-sized diag budget. The Count
	// clamp (≤100 → 115s) keeps well under it today; the ceiling is
	// defense-in-depth so a future clamp change cannot let one request
	// pin a handler goroutine for minutes.
	DiagExecCeiling = 150 * time.Second
	// TracerouteTimeout bounds REST/gRPC traceroute. Neither request
	// carries max_ttl, so this is a constant rather than a formula;
	// 60s is the pre-#1819 HTTP bound, kept when the 30s gRPC path
	// was aligned to it.
	TracerouteTimeout = 60 * time.Second
	// PingClientSlack is the extra client-side margin over the server
	// budget for round-trip/stream delivery of the final summary.
	PingClientSlack = 15 * time.Second
)

// Exec budget constants shared by the request-path exec helpers
// (#1805, #17203). The 15s/5s values mirror the apply-path contract
// in pkg/daemon/exec_timeout.go (#1794), which remains the contract
// reference; they live here so pkg/api and pkg/grpcapi share one
// definition instead of mirrors. pkg/daemon cannot be imported by
// those packages (it imports them).
const (
	// RequestExecTimeout bounds a request-path child process runtime;
	// on expiry the process is killed.
	RequestExecTimeout = 15 * time.Second
	// RequestExecWaitDelay caps the post-kill pipe-drain window:
	// without it, Wait blocks until every inherited write end of the
	// output pipes closes, which may be long after the main process
	// dies. Hard ceiling per exec becomes its context timeout + 5s.
	RequestExecWaitDelay = 5 * time.Second
)

// PingExecTimeout is the server-side request-sized ping budget:
// count × 1s/packet + slack, floored at the previous 30s bound and
// capped at the diag ceiling. The count is clamped internally, so
// callers may pass the raw request count.
func PingExecTimeout(count int) time.Duration {
	d := time.Duration(ClampPingCount(count))*PingPacketInterval + PingExecSlack
	if d < PingFloor {
		d = PingFloor
	}
	if d > DiagExecCeiling {
		d = DiagExecCeiling
	}
	return d
}

// ClampDiagTimeout enforces DiagExecCeiling on any diag-stream
// budget; the gRPC stream runner applies it to whatever the caller
// passes so no future formula can exceed the ceiling.
func ClampDiagTimeout(d time.Duration) time.Duration {
	if d > DiagExecCeiling {
		return DiagExecCeiling
	}
	return d
}

// PingClientTimeout is the remote-CLI deadline for one Ping RPC: the
// server budget for the clamped count plus PingClientSlack.
func PingClientTimeout(count int) time.Duration {
	return PingExecTimeout(count) + PingClientSlack
}

// RunTimeout runs a command under the request-path bound, discarding
// output. Used by the deferred power-action goroutines, which pass
// context.Background() — a client disconnect must not cancel a
// confirmed reboot/halt — and ignore the returned error exactly as
// the raw .Run() calls did.
func RunTimeout(ctx context.Context, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, RequestExecTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = RequestExecWaitDelay
	return cmd.Run()
}

// OutputTimeout runs a command under the request-path bound,
// returning stdout only.
func OutputTimeout(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestExecTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = RequestExecWaitDelay
	return cmd.Output()
}

// CombinedOutputTimeout runs a command under the request-path
// bound, returning combined stdout+stderr.
func CombinedOutputTimeout(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestExecTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = RequestExecWaitDelay
	return cmd.CombinedOutput()
}

// TracerouteRequestOptions is the validated CLI traceroute selector set.
type TracerouteRequestOptions struct {
	Target, Source, RoutingInstance string
}

// ParsePingOptions parses the positional target and its optional selectors.
func ParsePingOptions(args []string) (PingRequestOptions, error) {
	if len(args) == 0 {
		return PingRequestOptions{}, fmt.Errorf("ping requires a target")
	}
	out := PingRequestOptions{Target: args[0], Count: DefaultPingCount}
	seen := map[string]bool{}
	for i := 1; i < len(args); i++ {
		key := args[i]
		if key != "count" && key != "source" && key != "size" && key != "routing-instance" {
			return PingRequestOptions{}, fmt.Errorf("ping: unknown option %q", key)
		}
		if seen[key] {
			return PingRequestOptions{}, fmt.Errorf("ping: duplicate option %q", key)
		}
		seen[key] = true
		if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
			return PingRequestOptions{}, fmt.Errorf("ping: option %q requires a value", key)
		}
		value := args[i+1]
		if value == "count" || value == "source" || value == "size" || value == "routing-instance" {
			return PingRequestOptions{}, fmt.Errorf("ping: option %q requires a non-option value", key)
		}
		i++
		switch key {
		case "count":
			n, err := strconv.Atoi(value)
			if err != nil {
				if isRangeErr(err) && !strings.HasPrefix(value, "-") {
					out.Count = MaxPingCount
					break
				}
				return PingRequestOptions{}, fmt.Errorf("ping: invalid count %q: must be a number", value)
			}
			out.Count = ClampPingCount(n)
		case "size":
			n, err := strconv.Atoi(value)
			if err != nil {
				if isRangeErr(err) && !strings.HasPrefix(value, "-") {
					out.Size = MaxPingSize
					out.SizeSet = true
					break
				}
				return PingRequestOptions{}, fmt.Errorf("ping: invalid size %q: must be a number", value)
			}
			// #20827: Reject negative sizes before any wire int32 narrowing
			// (e.g. -4294967295 would otherwise narrow to positive int32(1) on
			// 64-bit remote clients). Explicit 0 remains allowed (SizeSet=true).
			if n < 0 {
				return PingRequestOptions{}, fmt.Errorf("ping: invalid size %q: must be non-negative", value)
			}
			if n > MaxPingSize {
				n = MaxPingSize
			}
			out.Size = n
			out.SizeSet = true
		case "source":
			out.Source = value
		case "routing-instance":
			out.RoutingInstance = value
		}
	}
	return out, nil
}

// ParseTracerouteOptions parses the positional target and its optional selectors.
func ParseTracerouteOptions(args []string) (TracerouteRequestOptions, error) {
	if len(args) == 0 {
		return TracerouteRequestOptions{}, fmt.Errorf("traceroute requires a target")
	}
	out := TracerouteRequestOptions{Target: args[0]}
	seen := map[string]bool{}
	for i := 1; i < len(args); i++ {
		key := args[i]
		if key != "source" && key != "routing-instance" {
			return TracerouteRequestOptions{}, fmt.Errorf("traceroute: unknown option %q", key)
		}
		if seen[key] {
			return TracerouteRequestOptions{}, fmt.Errorf("traceroute: duplicate option %q", key)
		}
		seen[key] = true
		if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
			return TracerouteRequestOptions{}, fmt.Errorf("traceroute: option %q requires a value", key)
		}
		value := args[i+1]
		if value == "source" || value == "routing-instance" {
			return TracerouteRequestOptions{}, fmt.Errorf("traceroute: option %q requires a non-option value", key)
		}
		i++
		if key == "source" {
			out.Source = value
		} else {
			out.RoutingInstance = value
		}
	}
	return out, nil
}

// ParseTestInterface parses test security-zone's one required interface selector.
func ParseTestInterface(args []string) (value string, present bool, err error) {
	if len(args) == 0 {
		return "", false, nil
	}
	if args[0] != "interface" {
		return "", false, fmt.Errorf("unknown selector %q (want \"interface <name>\")", args[0])
	}
	if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
		return "", false, fmt.Errorf("selector \"interface\" requires a value")
	}
	if strings.ContainsAny(args[1], ",=") {
		return "", false, fmt.Errorf("interface %q contains a comma or equals, which the test security-zone topic cannot carry", args[1])
	}
	if len(args) > 2 {
		return "", false, fmt.Errorf("unknown selector %q (want \"interface <name>\")", args[2])
	}
	return args[1], true, nil
}

// VRFDeviceName maps a Junos routing-instance name to the kernel VRF
// master device name the daemon created for it. It delegates to
// routing.VRFDeviceName — the single source of truth owned by the
// package that creates the device — which prepends "vrf-"
// unconditionally (#16664): an instance literally named "vrf-cust"
// is realised as "vrf-vrf-cust", so resolving it to "vrf-cust" would
// silently probe sibling instance "cust" (or a nonexistent device),
// and an instance named "vrf-mgmt" must never map onto the management
// VRF "vrf-mgmt". An empty name yields "".
//
// History: #2143 introduced an exactly-once guard (already-prefixed
// input returned unchanged) on the premise that operators type device
// names. That premise is false for every config-sourced consumer
// (DDNS, HA/FRR readiness) and for ping/traceroute, whose
// routing-instance argument is an instance name; the guard is removed.
func VRFDeviceName(name string) string {
	return routing.VRFDeviceName(name)
}

// MaxPingSize is the largest ping payload (ping -s) any control surface
// accepts. It is the maximum ICMP echo data an IPv4 datagram can carry —
// 65535 (max IP total length) − 20 (IP header) − 8 (ICMP header) = 65507
// — so a request above it could never produce a valid probe anyway. All
// three callers — REST, gRPC, and the local console CLI — clamp the
// operator size to this bound before building the options so an oversized
// -s can neither be passed to the ping child nor wrapped negative;
// validation and clamping stay with the callers per the PingOptions
// contract, but the shared ceiling lives here so every surface stays in
// lockstep (#5250 A8-b1 F4 for REST/gRPC; #6382 for the console CLI).
const MaxPingSize = 65507

// MaxArgLen bounds each operator-supplied diagnostic STRING argument
// (target, source, routing-instance) at every control surface (#6904).
//
// It is a CHOSEN ceiling, not a protocol constant, and it lives here for the
// same reason MaxPingSize does: two surfaces enforcing the same rule from two
// literals is how they drift. #6904 is that drift — gRPC bounded these fields
// and REST did not, so the guarantee the gRPC check was supposed to give was
// not a system property.
//
// The value is derived from the largest LEGITIMATE input with headroom: a DNS
// name is capped at 253 octets (RFC 1035), an IPv6 literal at ~45, and a VRF
// name is short. 512 accepts every legitimate value while rejecting a
// pathological field far below the streamDiagCmd line-scanner token cap. The
// gRPC receive limit is 16 MiB, so without this bound a multi-kilobyte target
// reaches exec and surfaces as a single combined-output line larger than the
// scanner token size — the ErrTooLong leak vector fixed in streamDiagCmd
// (#5060). REST has no equivalent receive cap of its own.
const MaxArgLen = 512

// CheckArg rejects an over-length diagnostic argument so an oversized field
// never reaches exec or the combined-output line scanner (#6904).
//
// It returns a plain error naming the field and both lengths; each surface
// reports it in its own vocabulary — gRPC as codes.InvalidArgument, REST as
// a 400, the CLI unwrapped — so the surfaces share the RULE without sharing
// a status vocabulary.
func CheckArg(name, v string) error {
	if len(v) > MaxArgLen {
		return fmt.Errorf("%s exceeds %d bytes (%d)", name, MaxArgLen, len(v))
	}
	return nil
}

// CheckArgs bounds the shared ping/traceroute string fields in one pass, in a
// FIXED order so every surface reports the same field first for a request that
// violates more than one.
func CheckArgs(target, source, routingInstance string) error {
	for _, f := range []struct{ name, val string }{
		{"target", target},
		{"source", source},
		{"routing-instance", routingInstance},
	} {
		if err := CheckArg(f.name, f.val); err != nil {
			return err
		}
	}
	return nil
}

// DefaultPingCount is the probe count used when the operator does not supply
// one (a REST/gRPC 0, an omitted CLI `count`), and MaxPingCount is the ceiling
// every control surface enforces. They live here next to MaxPingSize and
// MaxArgLen for the same reason: three surfaces enforcing one rule from three
// literals is how they drift (#10727 DR-26:A10-F5 — the local CLI never clamped
// count at all while REST and gRPC each clamped to their own inline 5/100).
const (
	DefaultPingCount = 5
	MaxPingCount     = 100
)

// ClampPingCount maps an operator-supplied probe count to the 1..100 range
// every control surface enforces: <= 0 means "unset" and yields the default 5,
// above 100 is capped at 100. REST and gRPC call it on their structured count;
// the CLI calls it on a successfully-parsed count token (a non-numeric token is
// preserved for the ping child to reject, mirroring the -s handling in the CLI
// builder).
func ClampPingCount(n int) int {
	if n <= 0 {
		return DefaultPingCount
	}
	if n > MaxPingCount {
		return MaxPingCount
	}
	return n
}

// PingOptions carries the already-validated, already-clamped ping
// parameters the three control surfaces collect from their respective
// request shapes (CLI argv, REST JSON, gRPC protobuf). The builder owns
// argv layout only — validation and clamping stay with the callers.
type PingOptions struct {
	Target string
	// Count is the ICMP probe count passed to ping -c. Callers clamp it
	// with ClampPingCount before constructing the options.
	Count string
	// Source is an optional source address (ping -I); empty means omit.
	Source string
	// Size is an optional payload size (ping -s); empty means omit.
	Size string
	// RoutingInstance is the Junos routing-instance name (NOT the
	// vrf-prefixed device name); empty means the global/default table.
	RoutingInstance string
}

// PingArgv builds the full argv for a ping diagnostic. When a
// routing-instance is requested the command is wrapped in
// `ip vrf exec <device> ...` with the device name normalized by
// VRFDeviceName. The user-supplied target is placed after a "--"
// end-of-options separator so a "-"-prefixed target is treated as the
// destination operand rather than a ping flag (#2084).
func PingArgv(opts PingOptions) []string {
	var cmd []string
	if dev := VRFDeviceName(opts.RoutingInstance); dev != "" {
		cmd = append(cmd, "ip", "vrf", "exec", dev)
	}
	cmd = append(cmd, "ping", "-c", opts.Count)
	if opts.Source != "" {
		cmd = append(cmd, "-I", opts.Source)
	}
	if opts.Size != "" {
		cmd = append(cmd, "-s", opts.Size)
	}
	cmd = append(cmd, "--", opts.Target)
	return cmd
}

// TracerouteOptions carries the already-validated traceroute parameters
// the three control surfaces collect from their request shapes.
type TracerouteOptions struct {
	Target string
	// Source is an optional source address (traceroute -s); empty means
	// omit.
	Source string
	// RoutingInstance is the Junos routing-instance name (NOT the
	// vrf-prefixed device name); empty means the global/default table.
	RoutingInstance string
}

// TracerouteArgv builds the full argv for a traceroute diagnostic,
// mirroring PingArgv: VRF wrapping via VRFDeviceName (#16664)
// and the "--" end-of-options separator before the target (#2084).
func TracerouteArgv(opts TracerouteOptions) []string {
	var cmd []string
	if dev := VRFDeviceName(opts.RoutingInstance); dev != "" {
		cmd = append(cmd, "ip", "vrf", "exec", dev)
	}
	cmd = append(cmd, "traceroute")
	if opts.Source != "" {
		cmd = append(cmd, "-s", opts.Source)
	}
	cmd = append(cmd, "--", opts.Target)
	return cmd
}
