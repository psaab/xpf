package grpcapi

import (
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

func (s *Server) showServicesLoadBalancer(cfg *config.Config, buf *strings.Builder, summary bool) {
	var state lb.StateSnapshot
	if s.lbStateFn != nil {
		state = s.lbStateFn()
	} else if cfg != nil {
		state = lb.StateFromConfig(cfg.Services.LoadBalancer)
	}
	buf.WriteString(lb.FormatState(state, summary))
}

func (s *Server) showServicesLoadBalancerAgents(buf *strings.Builder) {
	var agents []lb.AgentInfo
	if s.lbAgentsFn != nil {
		agents = s.lbAgentsFn()
	}
	buf.WriteString(lb.FormatAgents(agents))
}
