package grpcapi

import (
	"strings"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/lacpshow"
)

func (s *Server) showLACPInterfaces(filter string, cfg *config.Config, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	st := lacpshow.QueryPktIOStatus(s.dp)
	lacpshow.RenderInterfaces(buf, cfg, st, strings.TrimSpace(filter))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

func (s *Server) showLACPStatistics(filter string, cfg *config.Config, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	st := lacpshow.QueryPktIOStatus(s.dp)
	lacpshow.RenderStatistics(buf, cfg, st, strings.TrimSpace(filter))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}
