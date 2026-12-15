package flowexport

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// IPFIXApplicationEnginePANAL7 is the IANA RFC 6759 Classification Engine ID
// for PANA-L7 (13) used to encode 4-byte IPFIX applicationId (IE 95) values
// from xpf's 16-bit L7/L4 AppID selector (#19583).
const IPFIXApplicationEnginePANAL7 uint8 = 13

// EncodeIPFIXApplicationID encodes a non-zero xpf AppID into the 4-byte
// RFC 6759 applicationId (IE 95) format: byte 0 = Classification Engine ID 13
// (PANA-L7), bytes 1..3 = 24-bit Selector ID. Returns 0 when appID is 0.
func EncodeIPFIXApplicationID(appID uint16) uint32 {
	if appID == 0 {
		return 0
	}
	return (uint32(IPFIXApplicationEnginePANAL7) << 24) | uint32(appID)
}

// InterfaceNameMapping pairs an interface SNMP ifIndex (IE 10) with its
// human-readable name (IE 82) for IPFIX Options Data Records (#19588).
type InterfaceNameMapping struct {
	IfIndex uint32
	Name    string
}

// DefaultIfNameProvider enumerates live OS network interfaces as
// InterfaceNameMapping entries sorted by IfIndex.
func DefaultIfNameProvider() []InterfaceNameMapping {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]InterfaceNameMapping, 0, len(ifaces))
	for _, ifc := range ifaces {
		if ifc.Index <= 0 || ifc.Name == "" {
			continue
		}
		out = append(out, InterfaceNameMapping{
			IfIndex: uint32(ifc.Index),
			Name:    ifc.Name,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IfIndex < out[j].IfIndex })
	return out
}

// TestExportTargetResult reports the local template and data write outcomes for
// a single configured collector during an on-demand diagnostic export (#19702).
type TestExportTargetResult struct {
	Collector    string `json:"collector"`
	TemplateSent bool   `json:"template_sent"`
	DataSent     bool   `json:"data_sent"`
	Skipped      bool   `json:"skipped,omitempty"`
	Error        string `json:"error,omitempty"`
}

// TestExportResult reports the outcome of an on-demand diagnostic flow export
// triggered via `request services flow-monitoring test-export` or
// `POST /api/v1/flows/export/test` (#19588, #19702, #19706).
type TestExportResult struct {
	Protocol   string                   `json:"protocol"`
	Instance   string                   `json:"instance,omitempty"`
	Template   string                   `json:"template,omitempty"`
	Family     string                   `json:"family"`
	Collectors int                      `json:"collectors"`
	Sent       bool                     `json:"sent"`
	Partial    bool                     `json:"partial,omitempty"`
	Status     string                   `json:"status,omitempty"`
	Error      string                   `json:"error,omitempty"`
	Targets    []TestExportTargetResult `json:"targets,omitempty"`
}

// EffectiveStatus returns the normalized status label ("sent", "partial", or
// "failed") for a TestExportResult.
func (r TestExportResult) EffectiveStatus() string {
	if r.Status != "" {
		return r.Status
	}
	if r.Sent {
		return "sent"
	}
	if r.Partial {
		return "partial"
	}
	return "failed"
}

// FormatTestExportResultLine formats one TestExportResult consistently across
// local CLI and remote gRPC SystemAction outputs (#19702, #19706).
func FormatTestExportResultLine(r TestExportResult) string {
	st := r.EffectiveStatus()
	if st != "sent" && r.Error != "" {
		st += " (" + r.Error + ")"
	}
	inst := r.Instance
	if inst == "" {
		inst = "default"
	}
	return fmt.Sprintf("Flow test-export: protocol=%s family=%s instance=%s collectors=%d status=%s",
		r.Protocol, r.Family, inst, r.Collectors, st)
}

// FormatCollectorHealthLabel formats the shared identity header for one
// collector health row across local CLI and remote gRPC statistics views
// (#19930). Family is included explicitly so dual-family groups targeting the
// same collector address remain unambiguous without relying on row order.
func FormatCollectorHealthLabel(h ExporterCollectorHealth) string {
	var b strings.Builder
	addr := h.Address
	if addr == "" {
		addr = "(none)"
	}
	fmt.Fprintf(&b, "Collector %s (%s)", addr, h.Protocol)
	if h.Family != "" {
		fmt.Fprintf(&b, " family %s", h.Family)
	}
	if h.SourceAddress != "" {
		fmt.Fprintf(&b, " source %s", h.SourceAddress)
	}
	if h.Instance != "" {
		fmt.Fprintf(&b, " instance %s", h.Instance)
	}
	if h.Template != "" {
		fmt.Fprintf(&b, " template %s", h.Template)
	}
	return b.String()
}

// FormatCollectorStatistics renders the passive per-collector NetFlow v9 /
// IPFIX statistics view shared by local CLI and remote gRPC ShowText (#2464,
// #19930, #19931). Live collectors show write-health counters; unbuilt groups
// whose constructor failed render BUILD FAILED with their construction error
// instead of collapsing to "No flow export configured".
func FormatCollectorStatistics(health []ExporterCollectorHealth) string {
	if len(health) == 0 {
		return "No flow export configured\n"
	}
	var b strings.Builder
	b.WriteString("Flow export collector statistics:\n")
	for _, h := range health {
		fmt.Fprintf(&b, "  %s\n", FormatCollectorHealthLabel(h))
		if h.BuildFailed {
			b.WriteString("    State:          BUILD FAILED\n")
			if h.LastError != "" {
				fmt.Fprintf(&b, "    Last error:     %s\n", h.LastError)
			}
			continue
		}
		state := "up"
		if !h.Healthy {
			state = "DOWN"
		}
		fmt.Fprintf(&b, "    State:          %s\n", state)
		fmt.Fprintf(&b, "    Write attempts: %d\n", h.WriteAttempts)
		fmt.Fprintf(&b, "    Write failures: %d\n", h.WriteFailures)
		if h.WriteSkipped > 0 {
			fmt.Fprintf(&b, "    Write skipped:  %d (unhealthy backoff)\n", h.WriteSkipped)
		}
		if !h.LastSuccessTime.IsZero() {
			fmt.Fprintf(&b, "    Last success:   %s\n", h.LastSuccessTime.Format("2006-01-02 15:04:05"))
		}
		if !h.LastFailureTime.IsZero() {
			fmt.Fprintf(&b, "    Last failure:   %s\n", h.LastFailureTime.Format("2006-01-02 15:04:05"))
		}
		if h.LastError != "" {
			fmt.Fprintf(&b, "    Last error:     %s\n", h.LastError)
		}
	}
	return b.String()
}

func combineTestExportTargets(tmpl, data []collectorWriteOutcome) []TestExportTargetResult {
	n := len(tmpl)
	if len(data) > n {
		n = len(data)
	}
	if n == 0 {
		return nil
	}
	targets := make([]TestExportTargetResult, n)
	for i := 0; i < n; i++ {
		var tOut, dOut collectorWriteOutcome
		if i < len(tmpl) {
			tOut = tmpl[i]
		}
		if i < len(data) {
			dOut = data[i]
		}
		addr := tOut.addr
		if addr == "" {
			addr = dOut.addr
		}
		errMsg := tOut.err
		if errMsg == "" {
			errMsg = dOut.err
		}
		targets[i] = TestExportTargetResult{
			Collector:    addr,
			TemplateSent: tOut.sent,
			DataSent:     dOut.sent,
			Skipped:      tOut.skipped || dOut.skipped,
			Error:        errMsg,
		}
	}
	return targets
}

func finalizeTestExportResult(res *TestExportResult, targets []TestExportTargetResult) {
	res.Targets = targets
	if len(targets) == 0 {
		res.Sent = false
		res.Partial = false
		res.Status = "failed"
		if res.Error == "" {
			res.Error = "collector write failed"
		}
		return
	}
	var fullOK, anyOK, skipped, tmplFailed, dataFailed int
	var firstErr string
	for _, t := range targets {
		if t.TemplateSent && t.DataSent {
			fullOK++
		}
		if t.TemplateSent || t.DataSent {
			anyOK++
		}
		if t.Skipped {
			skipped++
		}
		if !t.TemplateSent {
			tmplFailed++
		}
		if !t.DataSent {
			dataFailed++
		}
		if firstErr == "" && t.Error != "" {
			firstErr = t.Error
		}
	}
	if fullOK == len(targets) {
		res.Sent = true
		res.Partial = false
		res.Status = "sent"
		res.Error = ""
		return
	}
	res.Sent = false
	var parts []string
	if anyOK > 0 {
		res.Partial = true
		res.Status = "partial"
		parts = append(parts, fmt.Sprintf("%d/%d collectors delivered", fullOK, len(targets)))
		if skipped > 0 {
			parts = append(parts, fmt.Sprintf("%d skipped", skipped))
		}
		if tmplFailed > skipped {
			parts = append(parts, fmt.Sprintf("%d template failed", tmplFailed))
		}
		if dataFailed > skipped {
			parts = append(parts, fmt.Sprintf("%d data failed", dataFailed))
		}
	} else {
		res.Partial = false
		res.Status = "failed"
		if skipped == len(targets) {
			parts = append(parts, fmt.Sprintf("all %d collectors skipped in backoff", skipped))
		} else if firstErr != "" {
			parts = append(parts, firstErr)
		} else {
			parts = append(parts, "collector write failed")
		}
	}
	res.Error = strings.Join(parts, "; ")
}

// syntheticTestRecord constructs a deterministic RFC 5737 / RFC 3849
// documentation-address test flow record so an operator can verify collector
// reachability and template decoding without mistaking it for real traffic.
func syntheticTestRecord(isV6 bool, now time.Time) FlowRecord {
	var src, dst, nh net.IP
	if isV6 {
		src = net.ParseIP("2001:db8::1")
		dst = net.ParseIP("2001:db8::2")
		nh = net.ParseIP("2001:db8::fe")
	} else {
		src = net.IPv4(192, 0, 2, 1).To4()
		dst = net.IPv4(198, 51, 100, 1).To4()
		nh = net.IPv4(192, 0, 2, 254).To4()
	}
	return FlowRecord{
		SrcIP:           src,
		DstIP:           dst,
		SrcPort:         12345,
		DstPort:         443,
		Protocol:        6, // TCP
		TOS:             0,
		TCPFlags:        0x12, // SYN+ACK
		InIf:            1,
		OutIf:           2,
		Packets:         1,
		Bytes:           64,
		RevPackets:      1,
		RevBytes:        64,
		StartTime:       now.Add(-time.Second),
		EndTime:         now,
		SrcMask:         24,
		DstMask:         24,
		IsIPv6:          isV6,
		NATSrcIP:        src,
		NATDstIP:        dst,
		NATSrcPort:      12345,
		NATDstPort:      443,
		NextHopIP:       nh,
		SrcAS:           64512,
		DstAS:           64513,
		IngressVRFID:    0,
		FlowEndReason:   FlowEndReasonForcedEnd,
		FirewallEvent:   FirewallEventFlowDeleted,
		ApplicationID:   0,
		ApplicationName: "xpf-test-export",
	}
}
