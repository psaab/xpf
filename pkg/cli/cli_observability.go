package cli

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/termsafe"
	"golang.org/x/sys/unix"
)

type cliObservabilityProvider interface {
	CaptureStart(req dpuserspace.CaptureControlRequest) (*dpuserspace.CaptureControlResponse, error)
	CaptureDrain(sessionID uint64, drainMax uint32) (*dpuserspace.CaptureControlResponse, error)
	CaptureStop(sessionID uint64) (*dpuserspace.CaptureControlResponse, error)
	TraceControl(action string, req dpuserspace.TraceControlRequest) (*dpuserspace.TraceControlResponse, error)
	ProfileControl(action string, req dpuserspace.ProfileControlRequest) (*dpuserspace.ProfileControlResponse, error)
}

// Compile-time check that the production userspace dataplane adapter satisfies
// the local CLI observability provider contract (#19586).
var _ cliObservabilityProvider = (*dpuserspace.LegacyDataPlaneAdapter)(nil)

func (c *CLI) observabilityProvider() (cliObservabilityProvider, error) {
	if c == nil || c.dp == nil {
		return nil, fmt.Errorf("userspace dataplane observability unavailable")
	}
	p, ok := c.dpProbe().(cliObservabilityProvider)
	if !ok {
		return nil, fmt.Errorf("userspace dataplane observability unavailable")
	}
	return p, nil
}

// resolveDataplaneMonitorKeyword resolves unambiguous prefix abbreviations for
// `monitor traffic` option keywords (matching cmdtree's unique-prefix rules).
func resolveDataplaneMonitorKeyword(tok string) (string, bool) {
	if tok == "" {
		return "", false
	}
	if dataplaneCaptureKeywords[tok] {
		return tok, true
	}
	match := ""
	for kw := range dataplaneCaptureKeywords {
		if strings.HasPrefix(kw, tok) {
			if match != "" {
				return "", false // ambiguous prefix (e.g. "d" matches dataplane + direction)
			}
			match = kw
		}
	}
	if match == "" {
		return "", false
	}
	return match, true
}

// hasDataplaneMonitorFlag walks `monitor traffic` option positions (skipping
// keyword values and `matching` filter expressions) so an interface literally
// named `dataplane` or `matching host dataplane` never misfires, while unique
// abbreviations like `data` are recognized.
func hasDataplaneMonitorFlag(args []string) bool {
	for i := 0; i < len(args); i++ {
		kw, ok := resolveDataplaneMonitorKeyword(args[i])
		if !ok {
			continue
		}
		switch kw {
		case "dataplane":
			return true
		case "interface", "direction", "snaplen", "count", "timeout", "format":
			i++ // skip value token
		case "matching":
			for j := i + 1; j < len(args); j++ {
				tok := strings.ToLower(args[j])
				switch tok {
				case "host", "net", "port", "portrange", "src", "source", "dst", "dest", "destination", "proto", "protocol", "src-port", "dst-port":
					j++ // skip value argument belonging to this filter qualifier
					continue
				}
				if _, isKW := resolveDataplaneMonitorKeyword(args[j]); isKW {
					i = j - 1
					goto nextArg
				}
			}
			return false
		}
	nextArg:
	}
	return false
}

type dataplaneCaptureArgs struct {
	iface       string
	direction   string
	snaplen     uint16
	count       uint64
	timeoutSecs uint64
	format      string
	matching    string
	allowHost   bool
}

var dataplaneCaptureKeywords = map[string]bool{
	"interface":                     true,
	"dataplane":                     true,
	"direction":                     true,
	"snaplen":                       true,
	"count":                         true,
	"timeout":                       true,
	"format":                        true,
	"matching":                      true,
	monitorTrafficHostInterfaceFlag: true,
}

func parseDataplaneCaptureArgs(args []string) (dataplaneCaptureArgs, error) {
	out := dataplaneCaptureArgs{
		direction:   "both",
		snaplen:     256,
		count:       100,
		timeoutSecs: 30,
		format:      "text",
	}
	for i := 0; i < len(args); i++ {
		kw, ok := resolveDataplaneMonitorKeyword(args[i])
		if !ok {
			return out, fmt.Errorf("monitor traffic dataplane: unrecognized token %q", args[i])
		}
		switch kw {
		case "dataplane":
			// mode marker
		case monitorTrafficHostInterfaceFlag:
			out.allowHost = true
		case "interface":
			if i+1 >= len(args) || dataplaneCaptureKeywords[args[i+1]] {
				return out, fmt.Errorf("monitor traffic dataplane: 'interface' requires a value")
			}
			i++
			out.iface = args[i]
		case "direction":
			if i+1 >= len(args) || dataplaneCaptureKeywords[args[i+1]] {
				return out, fmt.Errorf("monitor traffic dataplane: 'direction' requires a value")
			}
			i++
			out.direction = args[i]
		case "format":
			if i+1 >= len(args) || dataplaneCaptureKeywords[args[i+1]] {
				return out, fmt.Errorf("monitor traffic dataplane: 'format' requires a value")
			}
			i++
			f := strings.ToLower(args[i])
			if f != "text" && f != "pcapng" && f != "pcap" {
				return out, fmt.Errorf("monitor traffic dataplane: invalid format %q (expected text|pcapng|pcap)", args[i])
			}
			out.format = f
		case "snaplen":
			if i+1 >= len(args) || dataplaneCaptureKeywords[args[i+1]] {
				return out, fmt.Errorf("monitor traffic dataplane: 'snaplen' requires a value")
			}
			i++
			v, err := strconv.ParseUint(args[i], 10, 16)
			if err != nil || v < 64 || v > 2048 {
				return out, fmt.Errorf("monitor traffic dataplane: 'snaplen' must be 64..2048, got %q", args[i])
			}
			out.snaplen = uint16(v)
		case "count":
			if i+1 >= len(args) || dataplaneCaptureKeywords[args[i+1]] {
				return out, fmt.Errorf("monitor traffic dataplane: 'count' requires a value")
			}
			i++
			v, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil || v > 100000 {
				return out, fmt.Errorf("monitor traffic dataplane: 'count' must be 0..100000, got %q", args[i])
			}
			out.count = v
		case "timeout":
			if i+1 >= len(args) || dataplaneCaptureKeywords[args[i+1]] {
				return out, fmt.Errorf("monitor traffic dataplane: 'timeout' requires a value")
			}
			i++
			v, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil || v < 1 || v > 600 {
				return out, fmt.Errorf("monitor traffic dataplane: 'timeout' must be 1..600, got %q", args[i])
			}
			out.timeoutSecs = v
		case "matching":
			var rest []string
			for j := i + 1; j < len(args); j++ {
				if _, isKW := resolveDataplaneMonitorKeyword(args[j]); isKW {
					break
				}
				rest = append(rest, args[j])
			}
			if len(rest) == 0 {
				return out, fmt.Errorf("monitor traffic dataplane: 'matching' requires a filter expression")
			}
			i += len(rest)
			out.matching = stripSurroundingQuotes(strings.Join(rest, " "))
		}
	}
	return out, nil
}

// applyMatchingFilterTokens translates lightweight fast-path filter tokens
// (e.g. `tcp port 443`, `host 10.0.1.1`, `udp src 10.0.0.0/24 dst-port 53`)
// into CaptureControlRequest fields.
func applyMatchingFilterTokens(req *dpuserspace.CaptureControlRequest, expr string) error {
	toks := strings.Fields(expr)
	for i := 0; i < len(toks); i++ {
		tok := strings.ToLower(toks[i])
		switch tok {
		case "and":
			continue
		case "tcp", "udp", "icmp", "icmpv6", "arp", "gre", "esp":
			req.Protocol = tok
		case "proto", "protocol":
			if i+1 >= len(toks) {
				return fmt.Errorf("matching: %q requires a value", tok)
			}
			i++
			req.Protocol = toks[i]
		case "host":
			if i+1 >= len(toks) {
				return fmt.Errorf("matching: 'host' requires an IP/prefix")
			}
			i++
			req.Host = toks[i]
		case "src", "source":
			if i+1 >= len(toks) {
				return fmt.Errorf("matching: 'src' requires an IP/prefix")
			}
			i++
			req.SrcPrefix = toks[i]
		case "dst", "dest", "destination":
			if i+1 >= len(toks) {
				return fmt.Errorf("matching: 'dst' requires an IP/prefix")
			}
			i++
			req.DstPrefix = toks[i]
		case "port":
			if i+1 >= len(toks) {
				return fmt.Errorf("matching: 'port' requires a number")
			}
			i++
			p, err := strconv.ParseUint(toks[i], 10, 16)
			if err != nil {
				return fmt.Errorf("matching: invalid port %q", toks[i])
			}
			req.Port = uint16(p)
		case "src-port":
			if i+1 >= len(toks) {
				return fmt.Errorf("matching: 'src-port' requires a number")
			}
			i++
			p, err := strconv.ParseUint(toks[i], 10, 16)
			if err != nil {
				return fmt.Errorf("matching: invalid src-port %q", toks[i])
			}
			req.SrcPort = uint16(p)
		case "dst-port":
			if i+1 >= len(toks) {
				return fmt.Errorf("matching: 'dst-port' requires a number")
			}
			i++
			p, err := strconv.ParseUint(toks[i], 10, 16)
			if err != nil {
				return fmt.Errorf("matching: invalid dst-port %q", toks[i])
			}
			req.DstPort = uint16(p)
		default:
			return fmt.Errorf("matching: unsupported dataplane filter token %q", toks[i])
		}
	}
	return nil
}

// dataplaneCaptureWriterIsTTY probes whether the capture output writer is an
// interactive terminal. It uses TCGETS (not os.ModeCharDevice, so /dev/null is
// not mistaken for a terminal) and is a package var so unit tests can simulate
// TTY stdout without requiring a PTY device (#20141).
var dataplaneCaptureWriterIsTTY = writerIsTerminal

func writerIsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// validateDataplaneCaptureOutput refuses raw binary PCAP/PCAPNG streaming onto
// an interactive terminal (#20141, #7389): captured packet payloads can carry
// attacker-controlled terminal escape sequences, whereas sanitizing the stream
// would corrupt the binary capture format. Redirected output (file/pipe) stays
// byte-exact.
func validateDataplaneCaptureOutput(out io.Writer, format string) error {
	if (format == "pcap" || format == "pcapng") && dataplaneCaptureWriterIsTTY(out) {
		return fmt.Errorf("refusing to write raw binary %s capture to a terminal; redirect stdout to a file or pipe, or use `format text`", format)
	}
	return nil
}

// validateDataplaneCaptureDest refuses raw binary PCAP/PCAPNG capture both
// when stdout (or the real pre-pipe stdout behind dispatchWithPipe) is a TTY
// and when a Junos CLI text pipe filter (such as `| no-more`, `| match`, or
// `| count`) is active (#20141). CLI pipe filters temporarily swap os.Stdout
// to an internal pipe and forward line-split bytes back to the real terminal,
// which would otherwise bypass a bare os.Stdout TTY check and corrupt the
// binary stream.
func (c *CLI) validateDataplaneCaptureDest(format string) error {
	if format != "pcap" && format != "pcapng" {
		return nil
	}
	if c != nil && c.pendingPipeSuffix != "" {
		return fmt.Errorf("refusing to write raw binary %s capture through CLI pipe %q; redirect stdout to a file outside the CLI or use `format text`", format, c.pendingPipeSuffix)
	}
	dest := io.Writer(os.Stdout)
	if c != nil && c.pipeOrigStdout != nil {
		dest = c.pipeOrigStdout
	}
	return validateDataplaneCaptureOutput(dest, format)
}

func buildDataplaneCaptureWriter(
	out io.Writer,
	parsed dataplaneCaptureArgs,
	kernelIface string,
	effectiveSnaplen uint32,
	linkType uint16,
) (func(dpuserspace.CapturePacketWire) error, func(captured, dropped, delivered uint64, drainErr error) error, error) {
	if err := validateDataplaneCaptureOutput(out, parsed.format); err != nil {
		return nil, nil, err
	}
	switch parsed.format {
	case "pcapng":
		pw := dpuserspace.NewPCAPNGStreamWriter(out, effectiveSnaplen)
		if err := pw.WriteHeader(); err != nil {
			return nil, nil, err
		}
		if err := pw.WriteInterface(linkType, parsed.iface); err != nil {
			return nil, nil, err
		}
		finish := func(captured, dropped, delivered uint64, drainErr error) error {
			var comment string
			if drainErr != nil {
				comment = fmt.Sprintf("capture aborted: %v", drainErr)
			}
			return pw.WriteInterfaceStats(dpuserspace.PCAPNGInterfaceStats{
				InterfaceID: 0,
				Received:    captured + dropped,
				Dropped:     dropped,
				Delivered:   delivered,
				Comment:     comment,
			})
		}
		return pw.WritePacket, finish, nil
	case "pcap":
		pw := dpuserspace.NewPCAPStreamWriter(out, effectiveSnaplen, uint32(linkType))
		if err := pw.WriteHeader(); err != nil {
			return nil, nil, err
		}
		finish := func(captured, dropped, _ uint64, drainErr error) error {
			if dropped > 0 || drainErr != nil {
				fmt.Fprintf(os.Stderr, "capture summary: %d packets captured (%d dropped in worker rings)\n", captured, dropped)
			}
			return nil
		}
		return pw.WritePacket, finish, nil
	default:
		fmt.Fprintf(out, "Capturing AF_XDP fast-path packets on %s (dir=%s snaplen=%d count=%d timeout=%ds, Ctrl+C to stop)...\n",
			termsafe.SanitizeForDisplay(kernelIface), parsed.direction, effectiveSnaplen, parsed.count, parsed.timeoutSecs)
		writePkt := func(p dpuserspace.CapturePacketWire) error {
			raw, _ := hex.DecodeString(p.DataHex)
			ts := time.Unix(int64(p.TsSec), int64(p.TsNsec)).UTC().Format("15:04:05.000000000")
			fmt.Fprintf(out, "%s %s q=%d dir=%s len=%d/%d link=%d\n",
				ts, termsafe.SanitizeForDisplay(p.Interface), p.QueueID, p.Direction, len(raw), p.OrigLen, p.LinkType)
			return nil
		}
		return writePkt, nil, nil
	}
}

func streamDataplaneCaptureLoop(
	ctx context.Context,
	obs cliObservabilityProvider,
	sessionID uint64,
	parsed dataplaneCaptureArgs,
	writePkt func(dpuserspace.CapturePacketWire) error,
	onFinish ...func(captured, dropped, delivered uint64, drainErr error) error,
) error {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var (
		printed       uint64
		capturedTotal uint64
		droppedTotal  uint64
	)
	finish := func(drainErr error) error {
		for _, fn := range onFinish {
			if fn != nil {
				if ferr := fn(capturedTotal, droppedTotal, printed, drainErr); ferr != nil && drainErr == nil {
					return ferr
				}
			}
		}
		return drainErr
	}
	for {
		drained, err := obs.CaptureDrain(sessionID, 256)
		if err != nil {
			return finish(err)
		}
		if drained.CapturedTotal > capturedTotal {
			capturedTotal = drained.CapturedTotal
		}
		if drained.DroppedTotal > droppedTotal {
			droppedTotal = drained.DroppedTotal
		}
		for _, pkt := range drained.Packets {
			if err := writePkt(pkt); err != nil {
				return err
			}
			printed++
			if parsed.count > 0 && printed >= parsed.count {
				if parsed.format == "text" {
					fmt.Printf("\n%d packets captured (%d dropped in worker rings)\n", capturedTotal, droppedTotal)
				}
				return finish(nil)
			}
		}
		if !drained.Armed && drained.PendingPackets == 0 {
			if parsed.format == "text" {
				fmt.Printf("\n%d packets captured (%d dropped in worker rings)\n", capturedTotal, droppedTotal)
			}
			return finish(nil)
		}
		select {
		case <-ctx.Done():
			if parsed.format == "text" {
				fmt.Println()
			}
			return finish(nil)
		case <-ticker.C:
		}
	}
}

func (c *CLI) handleMonitorTrafficDataplane(args []string) error {
	parsed, err := parseDataplaneCaptureArgs(args)
	if err != nil {
		return err
	}
	if parsed.iface == "" {
		fmt.Println("usage: monitor traffic interface <name> dataplane [direction rx|tx|both|tunnel-inner|all] [snaplen 64..2048] [count N] [timeout S] [format text|pcapng|pcap] [matching <filter>]")
		return nil
	}
	linkType, err := dpuserspace.CaptureDirectionLinkType(parsed.direction, parsed.format != "pcap")
	if err != nil {
		return err
	}
	if err := c.validateDataplaneCaptureDest(parsed.format); err != nil {
		return err
	}
	obs, err := c.observabilityProvider()
	if err != nil {
		return err
	}
	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	kernelIface, err := resolveMonitorTrafficInterface(cfg, parsed.iface, parsed.allowHost)
	if err != nil {
		return err
	}
	req := dpuserspace.CaptureControlRequest{
		Interface:   kernelIface,
		Direction:   parsed.direction,
		Snaplen:     parsed.snaplen,
		MaxPackets:  parsed.count,
		TimeoutSecs: parsed.timeoutSecs,
	}
	if parsed.matching != "" {
		if err := applyMatchingFilterTokens(&req, parsed.matching); err != nil {
			return err
		}
	}
	started, err := obs.CaptureStart(req)
	if err != nil {
		return fmt.Errorf("dataplane capture start failed: %w", err)
	}
	sessionID := started.SessionID
	defer func() {
		_, _ = obs.CaptureStop(sessionID)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.cmdMu.Lock()
	c.cmdCancel = cancel
	c.cmdMu.Unlock()
	defer func() {
		c.cmdMu.Lock()
		c.cmdCancel = nil
		c.cmdMu.Unlock()
	}()

	effectiveSnaplen := uint32(started.Snaplen)
	if effectiveSnaplen == 0 {
		effectiveSnaplen = uint32(parsed.snaplen)
	}
	writePkt, finish, err := buildDataplaneCaptureWriter(os.Stdout, parsed, kernelIface, effectiveSnaplen, linkType)
	if err != nil {
		return err
	}
	return streamDataplaneCaptureLoop(ctx, obs, sessionID, parsed, writePkt, finish)
}

func (c *CLI) handleRequestSecurityPacketTrace(args []string) error {
	if len(args) == 0 {
		fmt.Println("usage: request security packet-trace start [interface <if>] [zone <z>] [protocol <p>] [source-prefix <cidr>] [destination-prefix <cidr>] [source-port <n>] [destination-port <n>] [count <n>] [timeout <s>] | stop")
		return nil
	}
	obs, err := c.observabilityProvider()
	if err != nil {
		return err
	}
	switch args[0] {
	case "stop":
		if len(args) > 1 {
			return fmt.Errorf("request security packet-trace stop takes no arguments")
		}
		resp, err := obs.TraceControl("stop", dpuserspace.TraceControlRequest{})
		if err != nil {
			return err
		}
		fmt.Printf("Packet trace stopped (session=%d, captured=%d/%d)\n",
			resp.SessionID, resp.CapturedPackets, resp.MaxPackets)
		return nil
	case "start":
		req, err := dpuserspace.ParsePacketTraceStartArgs(args[1:])
		if err != nil {
			return err
		}
		if req.Interface != "" && c.store != nil {
			if cfg := c.store.ActiveConfig(); cfg != nil {
				req.Interface = cfg.ResolveKernelIfName(req.Interface)
			}
		}
		resp, err := obs.TraceControl("start", req)
		if err != nil {
			return err
		}
		fmt.Printf("Packet trace started (session=%d, max=%d, remaining=%dms)\n",
			resp.SessionID, resp.MaxPackets, resp.RemainingMs)
		return nil
	default:
		return fmt.Errorf("unknown packet-trace action %q (expected start or stop)", args[0])
	}
}

func formatPacketTraceOutput(w io.Writer, resp *dpuserspace.TraceControlResponse) {
	dpuserspace.FormatPacketTraceOutput(w, resp)
}

func (c *CLI) showSecurityPacketTrace() error {
	obs, err := c.observabilityProvider()
	if err != nil {
		return err
	}
	resp, err := obs.TraceControl("status", dpuserspace.TraceControlRequest{})
	if err != nil {
		return err
	}
	formatPacketTraceOutput(os.Stdout, resp)
	return nil
}

func formatDataplaneProfileOutput(w io.Writer, resp *dpuserspace.ProfileControlResponse) {
	dpuserspace.FormatStageProfileOutput(w, resp)
}

func (c *CLI) handleShowDataplane(args []string) error {
	if len(args) == 0 || !strings.HasPrefix("profile", args[0]) {
		fmt.Println("usage: show dataplane profile")
		return nil
	}
	if len(args) > 1 {
		return fmt.Errorf("show dataplane profile takes no arguments")
	}
	obs, err := c.observabilityProvider()
	if err != nil {
		return err
	}
	resp, err := obs.ProfileControl("status", dpuserspace.ProfileControlRequest{})
	if err != nil {
		return err
	}
	formatDataplaneProfileOutput(os.Stdout, resp)
	return nil
}

func (c *CLI) handleRequestDataplane(args []string) error {
	if len(args) < 2 || !strings.HasPrefix("profile", args[0]) {
		fmt.Println("usage: request dataplane profile start [stride 1..1024] [timeout 1..600] [reset] | stop | reset")
		return nil
	}
	obs, err := c.observabilityProvider()
	if err != nil {
		return err
	}
	action := args[1]
	var req dpuserspace.ProfileControlRequest
	switch action {
	case "start":
		req, err = dpuserspace.ParseProfileStartArgs(args[2:])
		if err != nil {
			return err
		}
	case "stop", "reset":
		if len(args) > 2 {
			return fmt.Errorf("request dataplane profile %s takes no arguments", action)
		}
	default:
		return fmt.Errorf("unknown profile action %q (expected start|stop|reset)", action)
	}
	resp, err := obs.ProfileControl(action, req)
	if err != nil {
		return err
	}
	formatDataplaneProfileOutput(os.Stdout, resp)
	return nil
}
