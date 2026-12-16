package cli

import (
	"fmt"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane/mgmtview"
	"github.com/psaab/xpf/pkg/routing"
)

func (c *CLI) handleShowMPLS(args []string) error {
	if len(args) == 0 {
		cmdtree.PrintTreeHelp("show mpls:", operationalTree, "show", "mpls")
		return nil
	}
	resolved, err := resolveCommand(args[0], []string{"interface", "label-table", "lsp"})
	if err != nil {
		return fmt.Errorf("show mpls: %w", err)
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: show mpls %s", resolved)
	}
	switch resolved {
	case "label-table":
		return c.showMPLSLabelTable()
	case "lsp":
		return c.showMPLSLSPs()
	case "interface":
		return c.showMPLSInterfaces()
	default:
		return fmt.Errorf("unknown show mpls target: %s", args[0])
	}
}

func (c *CLI) showMPLSLabelTable() error {
	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	liveRows, summary := mgmtview.MPLSDisplayFromStatus(mgmtview.FetchLiveMPLSStatus(c.dp))
	rows := routing.CollectMPLSLabelRows(cfg, liveRows)
	fmt.Print(routing.FormatMPLSLabelTable(rows, summary))
	return nil
}

func (c *CLI) showMPLSLSPs() error {
	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	fmt.Print(routing.FormatMPLSLSPs(cfg))
	return nil
}

func (c *CLI) showMPLSInterfaces() error {
	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	var liveIfaces []string
	if live := mgmtview.FetchLiveMPLSStatus(c.dp); live != nil {
		liveIfaces = live.Interfaces
		if liveIfaces == nil {
			liveIfaces = []string{}
		}
	}
	fmt.Print(routing.FormatMPLSInterfaces(cfg, liveIfaces))
	return nil
}
