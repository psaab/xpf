package cli

import (
	"os"
	"time"

	"github.com/psaab/xpf/pkg/lldp"
)

func (c *CLI) showLLDP() error {
	cfg := c.store.ActiveConfig()
	var lldpCfg *lldp.LLDPConfig
	if cfg != nil && cfg.Protocols.LLDP != nil {
		src := cfg.Protocols.LLDP
		lldpCfg = &lldp.LLDPConfig{
			Interval:       src.Interval,
			HoldMultiplier: src.HoldMultiplier,
			Disable:        src.Disable,
		}
		for _, iface := range src.Interfaces {
			lldpCfg.Interfaces = append(lldpCfg.Interfaces, lldp.LLDPInterface{Name: iface.Name, Disable: iface.Disable})
		}
	}
	neighbors := -1
	if c.lldpNeighborsFn != nil {
		neighbors = len(c.lldpNeighborsFn().Neighbors)
	}
	lldp.RenderSummary(os.Stdout, lldpCfg, neighbors)
	return nil
}

func (c *CLI) showLLDPNeighbors() error {
	var snap lldp.NeighborSnapshot
	if c.lldpNeighborsFn != nil {
		snap = c.lldpNeighborsFn()
	}
	lldp.RenderNeighbors(os.Stdout, snap, time.Now())
	return nil
}
