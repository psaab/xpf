package grpcapi

import (
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane/mgmtview"
	"github.com/psaab/xpf/pkg/routing"
)

func (s *Server) renderMPLSLabelTable(cfg *config.Config, buf *strings.Builder) {
	liveRows, summary := mgmtview.MPLSDisplayFromStatus(mgmtview.FetchLiveMPLSStatus(s.dp))
	rows := routing.CollectMPLSLabelRows(cfg, liveRows)
	buf.WriteString(routing.FormatMPLSLabelTable(rows, summary))
}

func (s *Server) renderMPLSLSPs(cfg *config.Config, buf *strings.Builder) {
	buf.WriteString(routing.FormatMPLSLSPs(cfg))
}

func (s *Server) renderMPLSInterfaces(cfg *config.Config, buf *strings.Builder) {
	var liveIfaces []string
	if live := mgmtview.FetchLiveMPLSStatus(s.dp); live != nil {
		liveIfaces = live.Interfaces
		if liveIfaces == nil {
			liveIfaces = []string{}
		}
	}
	buf.WriteString(routing.FormatMPLSInterfaces(cfg, liveIfaces))
}
