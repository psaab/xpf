package grpcapi

import (
	"errors"
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/termsafe"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type bridgeDataplaneProvider19575 interface {
	ReadBridgeMACTable(bdFilter string) ([]dpuserspace.L2MacEntryStatus, error)
	ClearBridgeMACTable(bdFilter string) (uint64, error)
	ReadBridgeDomains(bdFilter string) ([]dpuserspace.L2BridgeDomainStatus, error)
}

func (s *Server) bridgeDataplane19575() (bridgeDataplaneProvider19575, bool) {
	if s == nil {
		return nil, false
	}
	p, ok := s.dpProbe().(bridgeDataplaneProvider19575)
	return p, ok
}

func l2DataplaneError(err error) error {
	if errors.Is(err, dpuserspace.ErrUserspaceHelperNotRunning) {
		return status.Errorf(codes.Unavailable, "L2 userspace dataplane helper not running: %v", err)
	}
	return dataplaneActionError(err)
}

func (s *Server) showBridgeMACTable(bdFilter string, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	var entries []dpuserspace.L2MacEntryStatus
	if p, ok := s.bridgeDataplane19575(); ok {
		got, err := p.ReadBridgeMACTable(bdFilter)
		if err != nil {
			return nil, l2DataplaneError(err)
		}
		entries = got
	}
	buf.WriteString(dpuserspace.FormatBridgeMACTable(entries, bdFilter))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

func (s *Server) showBridgeDomains(bdFilter string, cfg *config.Config, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	var domains []dpuserspace.L2BridgeDomainStatus
	configOnly := false
	if p, ok := s.bridgeDataplane19575(); ok {
		got, err := p.ReadBridgeDomains(bdFilter)
		if err != nil {
			return nil, l2DataplaneError(err)
		}
		domains = got
	} else if cfg != nil && len(cfg.BridgeDomains) > 0 {
		domains = dpuserspace.BuildConfigFallbackBridgeDomains(cfg, bdFilter)
		configOnly = len(domains) > 0
	}
	var l2Stats *dpuserspace.L2StatsStatus
	if st, err := s.userspaceDataplaneStatus(); err == nil && st.L2Stats != nil {
		l2Stats = st.L2Stats
	}
	if configOnly {
		buf.WriteString("Note: dataplane not attached — showing configuration only\n")
	}
	buf.WriteString(dpuserspace.FormatBridgeDomains(domains, l2Stats, bdFilter))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

func (s *Server) clearBridgeMACTableAction(target string) (*pb.SystemActionResponse, error) {
	p, ok := s.bridgeDataplane19575()
	if !ok {
		return nil, status.Error(codes.Unavailable, "userspace dataplane not loaded")
	}
	bdFilter := strings.TrimSpace(target)
	cleared, err := p.ClearBridgeMACTable(bdFilter)
	if err != nil {
		return nil, l2DataplaneError(err)
	}
	if bdFilter != "" {
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Cleared %d dynamic MAC entries in bridge domain %s", cleared, termsafe.SanitizeForDisplay(bdFilter)),
		}, nil
	}
	return &pb.SystemActionResponse{
		Message: fmt.Sprintf("Cleared %d dynamic MAC entries across all bridge domains", cleared),
	}, nil
}
