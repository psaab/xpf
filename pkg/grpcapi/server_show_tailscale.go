package grpcapi

import (
	"strings"

	"github.com/psaab/xpf/pkg/tailscale"
)

func (s *Server) showTailscaleStatus(buf *strings.Builder) {
	var st tailscale.Status
	if s.tailscaleStatusFn != nil {
		st = s.tailscaleStatusFn()
	} else if s.store != nil {
		if cfg := s.store.ActiveConfig(); cfg != nil {
			if tc := cfg.EffectiveTailscaleConfig(); tc != nil {
				st = tailscale.StatusFromConfig(tc, tc.RedundancyGroup == 0)
			}
		}
	}
	buf.WriteString(tailscale.RenderStatus(st))
}
