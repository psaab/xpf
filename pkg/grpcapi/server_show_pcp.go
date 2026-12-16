package grpcapi

import (
	"fmt"
	"net/netip"
	"sort"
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
		if s.pcpLeasesFn == nil {
			buf.WriteString("PCP mappings unavailable\n")
			return
		}
		limit := maxNATPCPMappingsLeases
		if mode == "summary" {
			limit = maxNATPCPSummaryLeases
		}
		formatPCPLeasesBounded(buf, s.pcpLeasesFn(), time.Now(), limit, maxNATPCPTextBytes)
	}
}

func comparePCPLease(a, b pcp.LeaseInfo) int {
	if a.VRF != b.VRF {
		if a.VRF < b.VRF {
			return -1
		}
		return 1
	}
	if c := a.Internal.Addr().Compare(b.Internal.Addr()); c != 0 {
		return c
	}
	if a.Internal.Port() != b.Internal.Port() {
		if a.Internal.Port() < b.Internal.Port() {
			return -1
		}
		return 1
	}
	if a.Proto != b.Proto {
		if a.Proto < b.Proto {
			return -1
		}
		return 1
	}
	if c := a.External.Addr().Compare(b.External.Addr()); c != 0 {
		return c
	}
	if a.External.Port() != b.External.Port() {
		if a.External.Port() < b.External.Port() {
			return -1
		}
		return 1
	}
	return 0
}

func selectSmallestPCPLeases(leases []pcp.LeaseInfo, limit int) []pcp.LeaseInfo {
	if limit < 1 {
		limit = 1
	}
	if len(leases) <= limit {
		selected := append([]pcp.LeaseInfo(nil), leases...)
		sort.Slice(selected, func(i, j int) bool {
			return comparePCPLease(selected[i], selected[j]) < 0
		})
		return selected
	}
	// Bounded max-heap of size limit avoids copying or sorting the full
	// 150k+ lease table when only a bounded prefix will be rendered (#20365).
	h := make([]pcp.LeaseInfo, 0, limit)
	for _, l := range leases {
		if len(h) < limit {
			h = append(h, l)
			for i := len(h) - 1; i > 0; {
				p := (i - 1) / 2
				if comparePCPLease(h[i], h[p]) <= 0 {
					break
				}
				h[i], h[p] = h[p], h[i]
				i = p
			}
			continue
		}
		if comparePCPLease(l, h[0]) >= 0 {
			continue
		}
		h[0] = l
		for i := 0; ; {
			left := 2*i + 1
			if left >= len(h) {
				break
			}
			largest := left
			if right := left + 1; right < len(h) && comparePCPLease(h[right], h[left]) > 0 {
				largest = right
			}
			if comparePCPLease(h[largest], h[i]) <= 0 {
				break
			}
			h[i], h[largest] = h[largest], h[i]
			i = largest
		}
	}
	sort.Slice(h, func(i, j int) bool {
		return comparePCPLease(h[i], h[j]) < 0
	})
	return h
}

func formatPCPLeasesBounded(buf *strings.Builder, leases []pcp.LeaseInfo, now time.Time, limit, byteBudget int) {
	if len(leases) == 0 {
		buf.WriteString("No active PCP mappings\n")
		return
	}
	total := len(leases)
	selected := selectSmallestPCPLeases(leases, limit)
	fmt.Fprintf(buf, "Active PCP Mappings (%d):\n", total)
	fmt.Fprintf(buf, "  %-6s %-5s %-4s %-22s %-22s %-22s %-8s %s\n",
		"OPCODE", "PROTO", "VRF", "INTERNAL", "EXTERNAL", "REMOTE/FILTERS", "TTL", "CLIENT")

	const truncReserve = 160
	rendered := 0
	for _, l := range selected {
		rem := l.Expires.Sub(now).Truncate(time.Second)
		if rem < 0 {
			rem = 0
		}
		scope := "*"
		if l.Remote.IsValid() {
			scope = l.Remote.String()
		} else if len(l.Filters) > 0 {
			scope = fmt.Sprintf("%d filter(s)", len(l.Filters))
		}
		row := fmt.Sprintf("  %-6s %-5d %-4d %-22s %-22s %-22s %-8s %s\n",
			pcp.OpcodeName(l.Opcode), l.Proto, l.VRF,
			l.Internal.String(), l.External.String(), scope,
			rem.String(), l.Client.String())
		if byteBudget > 0 && rendered > 0 && buf.Len()+len(row)+truncReserve > byteBudget {
			break
		}
		buf.WriteString(row)
		rendered++
	}
	if rendered < total {
		fmt.Fprintf(buf, "... truncated: showing %d of %d active PCP mappings (%d omitted to stay within gRPC response budget)\n",
			rendered, total, total-rendered)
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
