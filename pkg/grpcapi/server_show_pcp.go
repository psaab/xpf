package grpcapi

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/pcp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// maxNATPCPSummaryLeases bounds the inline mappings preview in `nat-pcp`
	// summary responses so summary/statistics remain independent of large
	// lease tables (#20365).
	maxNATPCPSummaryLeases = 100
	// maxNATPCPMappingsLeases bounds a single unary `nat-pcp-mappings`
	// response to match GetSessions' 10,000-row page ceiling (#20365).
	maxNATPCPMappingsLeases = 10000
	// maxNATPCPTextBytes keeps the serialized ShowTextResponse strictly below
	// maxSendMsgSize (17 MiB) even for worst-case IPv6 rows (#20365).
	maxNATPCPTextBytes = maxSendMsgSize - (1 << 20)
)

func (s *Server) showNATPCP(cfg *config.Config, buf *strings.Builder, mode string) {
	var pcpCfg *config.PCPConfig
	if cfg != nil {
		pcpCfg = cfg.Security.NAT.PCP
	}
	var st *pcp.Stats
	if s.pcpStatsFn != nil && (mode == "summary" || mode == "statistics") {
		st = s.pcpStatsFn()
	}
	if mode == "summary" {
		if pcpCfg == nil || !pcpCfg.Enabled {
			buf.WriteString("PCP (RFC 6887) server: disabled\n")
		} else {
			switch {
			case st != nil && st.ListenerStateKnown && st.BindingsActive == 0:
				fmt.Fprintf(buf, "PCP (RFC 6887) server: enabled (UDP port %d) -- NOT LISTENING (%s)\n",
					pcpCfg.ListenPort, st.ListenerStatusSummary())
			case st != nil && st.ListenerDegraded():
				fmt.Fprintf(buf, "PCP (RFC 6887) server: enabled (UDP port %d) -- DEGRADED (%s)\n",
					pcpCfg.ListenPort, st.ListenerStatusSummary())
			default:
				fmt.Fprintf(buf, "PCP (RFC 6887) server: enabled (UDP port %d)\n", pcpCfg.ListenPort)
			}
			if len(pcpCfg.ListenInterfaces) > 0 {
				fmt.Fprintf(buf, "  Listen interfaces: %s\n", strings.Join(pcpCfg.ListenInterfaces, ", "))
			}
			if len(pcpCfg.ListenVRFs) > 0 {
				fmt.Fprintf(buf, "  Listen VRFs: %s\n", strings.Join(pcpCfg.ListenVRFs, ", "))
			}
			fmt.Fprintf(buf, "  Lifetimes: min=%ds max=%ds  Max mappings/subscriber: %d\n",
				pcpCfg.MinLifetime, pcpCfg.MaxLifetime, pcpCfg.MaxMappings)
			fmt.Fprintf(buf, "  Allow PEER: %v  Allow THIRD_PARTY: %v\n",
				pcpCfg.AllowPeer, pcpCfg.AllowThirdParty)
			fmt.Fprintf(buf, "  Rate limits: per-client=%d/s global=%d/s\n",
				pcpCfg.RatePerClient, pcpCfg.RateGlobal)
		}
		buf.WriteByte('\n')
	}

	if mode == "summary" || mode == "statistics" {
		if s.pcpStatsFn == nil {
			buf.WriteString("PCP runtime statistics unavailable\n")
		} else {
			pcp.FormatStats(buf, st)
		}
		if mode == "summary" {
			buf.WriteByte('\n')
		}
	}

	if mode == "summary" || mode == "mappings" {
		if s.pcpLeasesBoundedFn == nil && s.pcpLeasesFn == nil {
			buf.WriteString("PCP mappings unavailable\n")
			return
		}
		limit := maxNATPCPMappingsLeases
		if mode == "summary" {
			limit = maxNATPCPSummaryLeases
		}
		if s.pcpLeasesBoundedFn != nil {
			formatPCPDisplaySnapshotBounded(buf, s.pcpLeasesBoundedFn(limit), time.Now(), maxNATPCPTextBytes)
			return
		}
		formatPCPLeasesBounded(buf, s.pcpLeasesFn(), time.Now(), limit, maxNATPCPTextBytes)
	}
}

func formatPCPLeasesBounded(buf *strings.Builder, leases []pcp.LeaseInfo, now time.Time, limit, byteBudget int) {
	formatPCPDisplaySnapshotBounded(buf, pcp.SelectSmallestLeaseDisplays(leases, limit), now, byteBudget)
}

func formatPCPDisplaySnapshotBounded(buf *strings.Builder, snap pcp.LeaseDisplaySnapshot, now time.Time, byteBudget int) {
	if snap.Total == 0 {
		buf.WriteString("No active PCP mappings\n")
		return
	}
	pcp.FormatLeasesHeader(buf, snap.Total)

	const truncReserve = 160
	rendered := 0
	for _, l := range snap.Rows {
		row := pcp.FormatLeaseDisplayRow(l, now)
		if byteBudget > 0 && rendered > 0 && buf.Len()+len(row)+truncReserve > byteBudget {
			break
		}
		buf.WriteString(row)
		rendered++
	}
	if rendered < snap.Total {
		fmt.Fprintf(buf, "... truncated: showing %d of %d active PCP mappings (%d omitted to stay within gRPC response budget)\n",
			rendered, snap.Total, snap.Total-rendered)
	}
}

func (s *Server) clearNATPCPAction(target string) (*pb.SystemActionResponse, error) {
	var addr netip.Addr
	if target != "" {
		parsed, err := netip.ParseAddr(target)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid PCP subscriber IP address %q: %v", target, err)
		}
		addr = parsed.Unmap()
	}
	if s.pcpClearFn == nil {
		return &pb.SystemActionResponse{Message: "PCP server not running"}, nil
	}
	cleared := s.pcpClearFn(addr)
	if addr.IsValid() {
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Cleared %d PCP mapping(s) for %s", cleared, addr),
		}, nil
	}
	return &pb.SystemActionResponse{
		Message: fmt.Sprintf("Cleared %d PCP mapping(s)", cleared),
	}, nil
}
