package cli

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

func (c *CLI) showNATPCP(cfg *config.Config, args []string) error {
	mode := "summary"
	if len(args) > 0 {
		switch args[0] {
		case "mappings", "statistics":
			if len(args) > 1 {
				return fmt.Errorf("usage: show security nat pcp [mappings|statistics]")
			}
			mode = args[0]
		default:
			return fmt.Errorf("usage: show security nat pcp [mappings|statistics]")
		}
	}

	var pcpCfg *config.PCPConfig
	if cfg != nil {
		pcpCfg = cfg.Security.NAT.PCP
	}
	var st *pcp.Stats
	if c.pcpStatsFn != nil && (mode == "summary" || mode == "statistics") {
		st = c.pcpStatsFn()
	}
	if mode == "summary" {
		if pcpCfg == nil || !pcpCfg.Enabled {
			fmt.Println("PCP (RFC 6887) server: disabled")
		} else {
			switch {
			case st != nil && st.ListenerStateKnown && st.BindingsActive == 0:
				fmt.Printf("PCP (RFC 6887) server: enabled (UDP port %d) -- NOT LISTENING (%s)\n",
					pcpCfg.ListenPort, st.ListenerStatusSummary())
			case st != nil && st.ListenerDegraded():
				fmt.Printf("PCP (RFC 6887) server: enabled (UDP port %d) -- DEGRADED (%s)\n",
					pcpCfg.ListenPort, st.ListenerStatusSummary())
			default:
				fmt.Printf("PCP (RFC 6887) server: enabled (UDP port %d)\n", pcpCfg.ListenPort)
			}
			if len(pcpCfg.ListenInterfaces) > 0 {
				fmt.Printf("  Listen interfaces: %s\n", strings.Join(pcpCfg.ListenInterfaces, ", "))
			}
			if len(pcpCfg.ListenVRFs) > 0 {
				fmt.Printf("  Listen VRFs: %s\n", strings.Join(pcpCfg.ListenVRFs, ", "))
			}
			fmt.Printf("  Lifetimes: min=%ds max=%ds  Max mappings/subscriber: %d\n",
				pcpCfg.MinLifetime, pcpCfg.MaxLifetime, pcpCfg.MaxMappings)
			fmt.Printf("  Allow PEER: %v  Allow THIRD_PARTY: %v\n",
				pcpCfg.AllowPeer, pcpCfg.AllowThirdParty)
			fmt.Printf("  Rate limits: per-client=%d/s global=%d/s\n",
				pcpCfg.RatePerClient, pcpCfg.RateGlobal)
		}
		fmt.Println()
	}

	if mode == "summary" || mode == "statistics" {
		if c.pcpStatsFn == nil {
			fmt.Println("PCP runtime statistics unavailable")
		} else {
			pcp.FormatStats(os.Stdout, st)
		}
		if mode == "summary" {
			fmt.Println()
		}
	}

	if mode == "summary" || mode == "mappings" {
		if c.pcpLeasesFn == nil {
			fmt.Println("PCP mappings unavailable")
			return nil
		}
		pcp.FormatLeases(os.Stdout, c.pcpLeasesFn(), time.Now())
	}
	return nil
}

func (c *CLI) clearNATPCP(args []string) error {
	var target netip.Addr
	switch len(args) {
	case 0:
		// Clear all PCP mappings.
	case 2:
		if args[0] != "address" {
			return fmt.Errorf("usage: clear security nat pcp [address <ip>]")
		}
		addr, err := netip.ParseAddr(args[1])
		if err != nil {
			return fmt.Errorf("invalid subscriber IP address %q: %w", args[1], err)
		}
		target = addr.Unmap()
	default:
		return fmt.Errorf("usage: clear security nat pcp [address <ip>]")
	}

	if c.pcpClearFn == nil {
		fmt.Println("PCP server not running")
		return nil
	}
	cleared := c.pcpClearFn(target)
	if target.IsValid() {
		fmt.Printf("Cleared %d PCP mapping(s) for %s\n", cleared, target)
	} else {
		fmt.Printf("Cleared %d PCP mapping(s)\n", cleared)
	}
	return nil
}
