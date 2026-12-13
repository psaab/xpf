package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/argforms"
	"github.com/psaab/xpf/pkg/cmdtree"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/termsafe"
)

type cliBridgeDataplaneProvider19575 interface {
	ReadBridgeMACTable(bdFilter string) ([]dpuserspace.L2MacEntryStatus, error)
	ClearBridgeMACTable(bdFilter string) (uint64, error)
	ReadBridgeDomains(bdFilter string) ([]dpuserspace.L2BridgeDomainStatus, error)
}

func (c *CLI) bridgeDataplane19575() (cliBridgeDataplaneProvider19575, bool) {
	if c == nil {
		return nil, false
	}
	p, ok := c.dpProbe().(cliBridgeDataplaneProvider19575)
	return p, ok
}

func parseOptionalBridgeDomainArg19575(cmd string, args []string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	if len(args) > 1 {
		return "", fmt.Errorf("unexpected argument(s) %v after %q", args[1:], cmd)
	}
	bd := strings.TrimSpace(args[0])
	if !argforms.IsSingleBridgeDomainToken(bd) {
		return "", fmt.Errorf("invalid bridge-domain argument %q after %q", args[0], cmd)
	}
	return bd, nil
}

func (c *CLI) handleShowBridge(args []string) error {
	if len(args) < 1 {
		cmdtree.PrintTreeHelp("show bridge:", operationalTree, "show", "bridge")
		return nil
	}
	sub, err := resolveCommand(args[0], []string{"domain", "mac-table"})
	if err != nil {
		return err
	}
	switch sub {
	case "domain":
		bdFilter, err := parseOptionalBridgeDomainArg19575("show bridge domain", args[1:])
		if err != nil {
			return err
		}
		return c.showBridgeDomains(bdFilter)
	case "mac-table":
		bdFilter, err := parseOptionalBridgeDomainArg19575("show bridge mac-table", args[1:])
		if err != nil {
			return err
		}
		return c.showBridgeMACTable(bdFilter)
	default:
		cmdtree.PrintTreeHelp("show bridge:", operationalTree, "show", "bridge")
		return nil
	}
}

func (c *CLI) handleShowEthernetSwitching(args []string) error {
	if len(args) < 1 {
		cmdtree.PrintTreeHelp("show ethernet-switching:", operationalTree, "show", "ethernet-switching")
		return nil
	}
	sub, err := resolveCommand(args[0], []string{"table", "vxlan-tunnel-end-point"})
	if err != nil {
		return err
	}
	if sub == "vxlan-tunnel-end-point" {
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument(s) %v after %q", args[1:], "show ethernet-switching vxlan-tunnel-end-point")
		}
		return c.showVxlanVteps()
	}
	bdFilter := ""
	if len(args) >= 2 {
		opt, err := resolveCommand(args[1], []string{"bridge-domain"})
		if err != nil || opt != "bridge-domain" {
			return fmt.Errorf("unexpected argument(s) %v after %q", args[1:], "show ethernet-switching table")
		}
		if len(args) < 3 {
			return fmt.Errorf("missing bridge-domain name after %q", "show ethernet-switching table bridge-domain")
		}
		bdFilter, err = parseOptionalBridgeDomainArg19575("show ethernet-switching table bridge-domain", args[2:])
		if err != nil {
			return err
		}
	}
	return c.showBridgeMACTable(bdFilter)
}

func (c *CLI) showBridgeMACTable(bdFilter string) error {
	var entries []dpuserspace.L2MacEntryStatus
	if p, ok := c.bridgeDataplane19575(); ok {
		got, err := p.ReadBridgeMACTable(bdFilter)
		if err != nil {
			if !errors.Is(err, dpuserspace.ErrUserspaceHelperNotRunning) {
				return err
			}
		} else {
			entries = got
		}
	}
	fmt.Print(dpuserspace.FormatBridgeMACTable(entries, bdFilter))
	return nil
}

func (c *CLI) showBridgeDomains(bdFilter string) error {
	var domains []dpuserspace.L2BridgeDomainStatus
	if p, ok := c.bridgeDataplane19575(); ok {
		got, err := p.ReadBridgeDomains(bdFilter)
		if err != nil {
			if !errors.Is(err, dpuserspace.ErrUserspaceHelperNotRunning) {
				return err
			}
		} else {
			domains = got
		}
	}
	if len(domains) == 0 && c.store != nil {
		if cfg := c.store.ActiveConfig(); cfg != nil && len(cfg.BridgeDomains) > 0 {
			domains = dpuserspace.BuildConfigFallbackBridgeDomains(cfg, bdFilter)
		}
	}
	var l2Stats *dpuserspace.L2StatsStatus
	if p, ok := c.dpProbe().(cliUserspaceStatusProvider); ok {
		if st, err := p.Status(); err == nil && st.L2Stats != nil {
			l2Stats = st.L2Stats
		}
	}
	fmt.Print(dpuserspace.FormatBridgeDomains(domains, l2Stats, bdFilter))
	return nil
}

func (c *CLI) handleClearBridge(args []string) error {
	if len(args) < 1 {
		cmdtree.PrintTreeHelp("clear bridge:", operationalTree, "clear", "bridge")
		return nil
	}
	sub, err := resolveCommand(args[0], []string{"mac-table"})
	if err != nil || sub != "mac-table" {
		return err
	}
	bdFilter, err := parseOptionalBridgeDomainArg19575("clear bridge mac-table", args[1:])
	if err != nil {
		return err
	}
	return c.clearBridgeMACTable(bdFilter)
}

func (c *CLI) handleClearEthernetSwitching(args []string) error {
	if len(args) < 1 {
		cmdtree.PrintTreeHelp("clear ethernet-switching:", operationalTree, "clear", "ethernet-switching")
		return nil
	}
	sub, err := resolveCommand(args[0], []string{"table"})
	if err != nil || sub != "table" {
		return err
	}
	bdFilter, err := parseOptionalBridgeDomainArg19575("clear ethernet-switching table", args[1:])
	if err != nil {
		return err
	}
	return c.clearBridgeMACTable(bdFilter)
}

func (c *CLI) clearBridgeMACTable(bdFilter string) error {
	p, ok := c.bridgeDataplane19575()
	if !ok {
		return fmt.Errorf("userspace dataplane not loaded")
	}
	cleared, err := p.ClearBridgeMACTable(bdFilter)
	if err != nil {
		return err
	}
	if bdFilter != "" {
		fmt.Printf("Cleared %d dynamic MAC entries in bridge domain %s\n", cleared, termsafe.SanitizeForDisplay(bdFilter))
	} else {
		fmt.Printf("Cleared %d dynamic MAC entries across all bridge domains\n", cleared)
	}
	return nil
}
