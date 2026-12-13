package grpcapi

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/termsafe"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// FormatNATConsistencyReport renders a live two-pass NAT consistency audit
// report for `show security nat consistency` (#19581). All helper-sourced
// strings are sanitized with termsafe.SanitizeForDisplay before emission.
func FormatNATConsistencyReport(rep *dpuserspace.NATConsistencyReportWire) string {
	var buf bytes.Buffer
	if rep == nil {
		buf.WriteString("NAT consistency audit unavailable (userspace dataplane not active)\n")
		return buf.String()
	}
	verdict := "CONSISTENT"
	if !rep.Consistent {
		verdict = "INCONSISTENT"
	}
	fmt.Fprintf(&buf, "NAT Consistency Audit: %s\n", verdict)
	fmt.Fprintf(&buf, "  Pools audited:      %d\n", rep.PoolsAudited)
	fmt.Fprintf(&buf, "  Active sessions:    %d\n", rep.ActiveSessions)
	fmt.Fprintf(&buf, "  Allocated ports:    %d\n", rep.AllocatedPorts)
	fmt.Fprintf(&buf, "  Active PBA blocks:  %d\n", rep.ActivePBABlocks)
	fmt.Fprintf(&buf, "  Quarantined blocks: %d\n", rep.QuarantinedBlocks)
	fmt.Fprintf(&buf, "  PCP pinned ports:   %d\n", rep.PCPPins)
	fmt.Fprintf(&buf, "  Transient findings: %d\n", rep.TransientFindings)
	fmt.Fprintf(&buf, "  Violations:         %d\n", len(rep.Violations))
	for _, v := range rep.Violations {
		check := termsafe.SanitizeForDisplay(v.Check)
		detail := termsafe.SanitizeForDisplay(v.Detail)
		if v.PoolName != "" {
			pool := termsafe.SanitizeForDisplay(v.PoolName)
			fmt.Fprintf(&buf, "  - [%s] pool=%s: %s\n", check, pool, detail)
		} else {
			fmt.Fprintf(&buf, "  - [%s]: %s\n", check, detail)
		}
	}
	return buf.String()
}

// FormatNATSourceCGNATSummary renders the sorted CGNAT PBA / per-subscriber
// quota / hairpin / attribution log summary table shared by local CLI and
// remote gRPC `show security nat source summary` (#19581). Returns "" when no
// pool has PBA enabled or non-zero CGNAT counters.
func FormatNATSourceCGNATSummary(occ map[string]dpuserspace.SourceNATPoolStatus) string {
	if len(occ) == 0 {
		return ""
	}
	names := make([]string, 0, len(occ))
	for name, p := range occ {
		if name == "" {
			continue
		}
		if !p.PBAEnabled &&
			p.PBAQuarantinedBlocks == 0 &&
			p.SubscriberQuotaHitsTotal == 0 &&
			p.HairpinHitsTotal == 0 &&
			p.NATLogEventsDroppedTotal == 0 {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)

	var buf bytes.Buffer
	buf.WriteString("\nCGNAT PBA & Per-Subscriber Quota Summary:\n")
	fmt.Fprintf(&buf, "%-20s %-6s %-10s %-12s %-12s %-10s %-10s\n",
		"Pool", "PBA", "ActiveBlks", "Quarantined", "QuotaHits", "Hairpins", "LogDrops")
	for _, name := range names {
		p := occ[name]
		pbaStr := "off"
		if p.PBAEnabled {
			pbaStr = fmt.Sprintf("%d", p.PBABlockSize)
		}
		safeName := termsafe.SanitizeForDisplay(name)
		fmt.Fprintf(&buf, "%-20s %-6s %-10d %-12d %-12d %-10d %-10d\n",
			safeName, pbaStr, p.PBAActiveBlocks, p.PBAQuarantinedBlocks,
			p.SubscriberQuotaHitsTotal, p.HairpinHitsTotal, p.NATLogEventsDroppedTotal)
	}
	return buf.String()
}

func (s *Server) showNATConsistency(buf *strings.Builder) error {
	if s.natConsistencyFn == nil {
		buf.WriteString("NAT consistency audit not available\n")
		return nil
	}
	rep, err := s.natConsistencyFn()
	if err != nil {
		return status.Errorf(codes.Internal, "NAT consistency audit failed: %s",
			termsafe.SanitizeForDisplay(err.Error()))
	}
	buf.WriteString(FormatNATConsistencyReport(rep))
	return nil
}

func (s *Server) showNATSourceCGNATSummary(buf *strings.Builder) error {
	provider, ok := s.dpProbe().(userspaceStatusProvider)
	if !ok {
		return nil
	}
	st, err := provider.Status()
	if err != nil {
		return status.Errorf(codes.Internal, "NAT pool runtime status read failed: %s",
			termsafe.SanitizeForDisplay(err.Error()))
	}
	occ := dpuserspace.SourceNATPoolOccupancy(st)
	buf.WriteString(FormatNATSourceCGNATSummary(occ))
	return nil
}

func (s *Server) natTestLoggingAction() (*pb.SystemActionResponse, error) {
	if s.natTestLoggingFn == nil {
		return nil, status.Error(codes.Unavailable, "NAT attribution logging not available")
	}
	msg, err := s.natTestLoggingFn()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "NAT test-logging failed: %s",
			termsafe.SanitizeForDisplay(err.Error()))
	}
	return &pb.SystemActionResponse{Message: termsafe.SanitizeForDisplay(msg)}, nil
}
