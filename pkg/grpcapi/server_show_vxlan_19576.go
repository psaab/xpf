package grpcapi

import (
	"errors"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

type vxlanDataplaneProvider19576 interface {
	ReadVxlanVteps() ([]dpuserspace.VxlanVtepStatus, error)
	ReadEvpnDatabase(bdFilter string) ([]dpuserspace.EvpnDatabaseEntryStatus, error)
}

func (s *Server) vxlanDataplane19576() (vxlanDataplaneProvider19576, bool) {
	if s == nil {
		return nil, false
	}
	p, ok := s.dpProbe().(vxlanDataplaneProvider19576)
	return p, ok
}

func (s *Server) showEvpnDatabase(bdFilter string, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	var entries []dpuserspace.EvpnDatabaseEntryStatus
	if p, ok := s.vxlanDataplane19576(); ok {
		got, err := p.ReadEvpnDatabase(bdFilter)
		if err != nil {
			if !errors.Is(err, dpuserspace.ErrUserspaceHelperNotRunning) {
				return nil, dataplaneActionError(err)
			}
		} else {
			entries = got
		}
	}
	buf.WriteString(dpuserspace.FormatEvpnDatabase(entries, bdFilter))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}

func (s *Server) showVxlanVteps(cfg *config.Config, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	var vteps []dpuserspace.VxlanVtepStatus
	if p, ok := s.vxlanDataplane19576(); ok {
		got, err := p.ReadVxlanVteps()
		if err != nil {
			if !errors.Is(err, dpuserspace.ErrUserspaceHelperNotRunning) {
				return nil, dataplaneActionError(err)
			}
		} else {
			vteps = got
		}
	}
	if len(vteps) == 0 && cfg != nil {
		vteps = dpuserspace.BuildConfigFallbackVxlanVteps(cfg)
	}
	var vxStats *dpuserspace.VxlanStatsStatus
	if st, err := s.userspaceDataplaneStatus(); err == nil && st.VxlanStats != nil {
		vxStats = st.VxlanStats
	}
	buf.WriteString(dpuserspace.FormatVxlanVteps(vteps, vxStats))
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}
