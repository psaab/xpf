package userspace

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/termsafe"
)

// ParsePacketTraceStartArgs parses CLI arguments after `request security packet-trace start`.
func ParsePacketTraceStartArgs(args []string) (TraceControlRequest, error) {
	req := TraceControlRequest{MaxPackets: 64, TimeoutSecs: 60}
	for i := 0; i < len(args); i++ {
		if i+1 >= len(args) {
			return req, fmt.Errorf("request security packet-trace start: %q requires a value", args[i])
		}
		key, val := args[i], args[i+1]
		i++
		switch key {
		case "interface":
			req.Interface = val
		case "zone":
			req.Zone = val
		case "protocol":
			req.Protocol = val
		case "source-prefix":
			req.SrcPrefix = val
		case "destination-prefix":
			req.DstPrefix = val
		case "source-port":
			p, err := strconv.ParseUint(val, 10, 16)
			if err != nil {
				return req, fmt.Errorf("invalid source-port %q", val)
			}
			req.SrcPort = uint16(p)
		case "destination-port":
			p, err := strconv.ParseUint(val, 10, 16)
			if err != nil {
				return req, fmt.Errorf("invalid destination-port %q", val)
			}
			req.DstPort = uint16(p)
		case "count":
			n, err := strconv.ParseUint(val, 10, 32)
			if err != nil || n < 1 || n > 1024 {
				return req, fmt.Errorf("count must be 1..1024, got %q", val)
			}
			req.MaxPackets = uint32(n)
		case "timeout":
			t, err := strconv.ParseUint(val, 10, 64)
			if err != nil || t < 1 || t > 600 {
				return req, fmt.Errorf("timeout must be 1..600, got %q", val)
			}
			req.TimeoutSecs = t
		default:
			return req, fmt.Errorf("unknown packet-trace option %q", key)
		}
	}
	return req, nil
}

// ParseProfileStartArgs parses CLI arguments after `request dataplane profile start`.
func ParseProfileStartArgs(args []string) (ProfileControlRequest, error) {
	req := ProfileControlRequest{Stride: 16, TimeoutSecs: 60}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "reset":
			req.Reset = true
		case "stride":
			if i+1 >= len(args) {
				return req, fmt.Errorf("stride requires a value")
			}
			i++
			v, err := strconv.ParseUint(args[i], 10, 32)
			if err != nil || v < 1 || v > 1024 {
				return req, fmt.Errorf("stride must be 1..1024, got %q", args[i])
			}
			req.Stride = uint32(v)
		case "timeout":
			if i+1 >= len(args) {
				return req, fmt.Errorf("timeout requires a value")
			}
			i++
			v, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil || v < 1 || v > 600 {
				return req, fmt.Errorf("timeout must be 1..600, got %q", args[i])
			}
			req.TimeoutSecs = v
		default:
			return req, fmt.Errorf("unknown dataplane profile option %q", args[i])
		}
	}
	return req, nil
}

// FormatPacketTraceOutput renders a human-readable per-packet stage trace table.
func FormatPacketTraceOutput(w io.Writer, resp *TraceControlResponse) {
	state := "disarmed"
	if resp.Armed {
		state = fmt.Sprintf("armed (%dms remaining)", resp.RemainingMs)
	}
	fmt.Fprintf(w, "Packet Trace: session=%d state=%s captured=%d/%d\n",
		resp.SessionID, state, resp.CapturedPackets, resp.MaxPackets)
	if len(resp.Records) == 0 {
		fmt.Fprintln(w, "  (no traced packets)")
		return
	}
	for _, r := range resp.Records {
		fmt.Fprintf(w, "\nPacket #%d  worker=%d  ingress=%s(q=%d,vlan=%d,zone=%s)  proto=%d  len=%d\n",
			r.Seq, r.WorkerID, termsafe.SanitizeForDisplay(r.IngressInterface), r.IngressQueue, r.VLANID,
			termsafe.SanitizeForDisplay(r.IngressZone), r.Protocol, r.PktLen)
		fmt.Fprintf(w, "  Pre-NAT : %s:%d -> %s:%d\n", r.SrcIP, r.SrcPort, r.DstIP, r.DstPort)
		if r.NATApplied {
			fmt.Fprintf(w, "  Post-NAT: %s:%d -> %s:%d  (%s rule=%d)\n",
				r.NATSrcIP, r.NATSrcPort, r.NATDstIP, r.NATDstPort, r.NATKind, r.NATRuleID)
		}
		verdict := r.Verdict
		if r.DropReason != "" {
			verdict += " (" + r.DropReason + ")"
		}
		fmt.Fprintf(w, "  Verdict : %s  session_hit=%v session_id=%d policy=%d fib_table=%d nexthop=%s egress=%s(cos_q=%d)\n",
			verdict, r.SessionHit, r.SessionID, r.PolicyID, r.FIBTableID,
			r.FIBNextHop, termsafe.SanitizeForDisplay(r.EgressInterface), r.EgressCoSQueue)
		if len(r.Stages) > 0 {
			parts := make([]string, 0, len(r.Stages))
			for _, st := range r.Stages {
				parts = append(parts, fmt.Sprintf("%s:%s", st.Stage, st.Outcome))
			}
			fmt.Fprintf(w, "  Stages  : %s\n", strings.Join(parts, " -> "))
		}
	}
}

// FormatStageProfileOutput renders a human-readable per-stage cycle profile table.
func FormatStageProfileOutput(w io.Writer, resp *ProfileControlResponse) {
	state := "disarmed"
	if resp.Armed {
		state = fmt.Sprintf("armed (%dms remaining)", resp.RemainingMs)
	}
	fmt.Fprintf(w, "Dataplane Per-Stage Cycle Profile: state=%s stride=1/%d clock=%s unit=%s tsc=%.3fGHz bracket=%d\n",
		state, resp.Stride, resp.ClockSource, resp.Unit, resp.TSCGHz, resp.BracketOverheadCycles)
	fmt.Fprintf(w, "%-16s %12s %10s %9s %12s %12s\n",
		"Stage", "Cycles/Pkt", "ns/Pkt", "CPU%", "Packets", "Calls")
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 76))
	for _, s := range resp.Stages {
		fmt.Fprintf(w, "%-16s %12.2f %10.2f %8.1f%% %12d %12d\n",
			s.Stage, s.CyclesPerPkt, s.NsPerPkt, s.CPUSharePct, s.Packets, s.Calls)
	}
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 76))
	fmt.Fprintf(w, "%-16s %12.2f %10.2f %8.1f%%\n",
		"TOTAL", resp.TotalCyclesPerPkt, resp.TotalNsPerPkt, 100.0)
}
