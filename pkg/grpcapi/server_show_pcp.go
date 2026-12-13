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

func (s *Server) showNATPCP(cfg *config.Config, buf *strings.Builder, mode string) {
	var pcpCfg *config.PCPConfig
	if cfg != nil {
		pcpCfg = cfg.Security.NAT.PCP
	}
	if mode == "summary" {
		if pcpCfg == nil || !pcpCfg.Enabled {
			buf.WriteString("PCP (RFC 6887) server: disabled\n")
		} else {
			fmt.Fprintf(buf, "PCP (RFC 6887) server: enabled (UDP port %d)\n", pcpCfg.ListenPort)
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
			pcp.FormatStats(buf, s.pcpStatsFn())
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
		pcp.FormatLeases(buf, s.pcpLeasesFn(), time.Now())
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
