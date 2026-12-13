package cli

import (
	"fmt"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/tailscale"
)

// SetTailscaleStatusFn registers the daemon callback returning live native
// Tailscale node, peer, DISCO/DERP, and AF_XDP fast-path status (#19578).
func (c *CLI) SetTailscaleStatusFn(fn func() tailscale.Status) {
	c.tailscaleStatusFn = fn
}

func (c *CLI) handleShowTailscale(args []string) error {
	if len(args) == 0 {
		return c.showTailscaleStatus()
	}
	if args[0] != "status" {
		return fmt.Errorf("unknown tailscale target: %s (expected `status`)", args[0])
	}
	return c.showTailscaleStatus()
}

func (c *CLI) handleShowServicesTailscale(args []string) error {
	if len(args) == 0 {
		cmdtree.PrintTreeHelp("show services tailscale:", operationalTree, "show", "services", "tailscale")
		return nil
	}
	if args[0] != "status" {
		return fmt.Errorf("unknown tailscale target: %s (expected `status`)", args[0])
	}
	return c.showTailscaleStatus()
}

func (c *CLI) showTailscaleStatus() error {
	var st tailscale.Status
	if c.tailscaleStatusFn != nil {
		st = c.tailscaleStatusFn()
	} else if c.store != nil {
		if cfg := c.store.ActiveConfig(); cfg != nil {
			if tc := cfg.EffectiveTailscaleConfig(); tc != nil {
				st = tailscale.StatusFromConfig(tc, tc.RedundancyGroup == 0)
			}
		}
	}
	fmt.Print(tailscale.RenderStatus(st))
	return nil
}
