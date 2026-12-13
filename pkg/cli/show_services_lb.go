package cli

import (
	"fmt"

	"github.com/psaab/xpf/pkg/lb"
)

func (c *CLI) showServicesLoadBalancer(summary bool) error {
	var state lb.StateSnapshot
	if c.lbStateFn != nil {
		state = c.lbStateFn()
	} else if cfg := c.store.ActiveConfig(); cfg != nil {
		state = lb.StateFromConfig(cfg.Services.LoadBalancer)
	}
	fmt.Print(lb.FormatState(state, summary))
	return nil
}

func (c *CLI) showServicesLoadBalancerAgents() error {
	var agents []lb.AgentInfo
	if c.lbAgentsFn != nil {
		agents = c.lbAgentsFn()
	}
	fmt.Print(lb.FormatAgents(agents))
	return nil
}
