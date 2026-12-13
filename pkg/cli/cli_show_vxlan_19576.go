package cli

import (
	"errors"
	"fmt"

	"github.com/psaab/xpf/pkg/cmdtree"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type cliVxlanDataplaneProvider19576 interface {
	ReadVxlanVteps() ([]dpuserspace.VxlanVtepStatus, error)
	ReadEvpnDatabase(bdFilter string) ([]dpuserspace.EvpnDatabaseEntryStatus, error)
}

func (c *CLI) vxlanDataplane19576() (cliVxlanDataplaneProvider19576, bool) {
	if c == nil {
		return nil, false
	}
	p, ok := c.dpProbe().(cliVxlanDataplaneProvider19576)
	return p, ok
}

func (c *CLI) handleShowEVPN(args []string) error {
	if len(args) < 1 {
		cmdtree.PrintTreeHelp("show evpn:", operationalTree, "show", "evpn")
		return nil
	}
	sub, err := resolveCommand(args[0], []string{"database"})
	if err != nil || sub != "database" {
		return err
	}
	bdFilter := ""
	if len(args) >= 2 {
		opt, err := resolveCommand(args[1], []string{"bridge-domain"})
		if err != nil || opt != "bridge-domain" {
			return fmt.Errorf("unexpected argument(s) %v after %q", args[1:], "show evpn database")
		}
		if len(args) < 3 {
			return fmt.Errorf("missing bridge-domain name after %q", "show evpn database bridge-domain")
		}
		bdFilter, err = parseOptionalBridgeDomainArg19575("show evpn database bridge-domain", args[2:])
		if err != nil {
			return err
		}
	}
	return c.showEvpnDatabase(bdFilter)
}

func (c *CLI) showEvpnDatabase(bdFilter string) error {
	var entries []dpuserspace.EvpnDatabaseEntryStatus
	if p, ok := c.vxlanDataplane19576(); ok {
		got, err := p.ReadEvpnDatabase(bdFilter)
		if err != nil {
			if !errors.Is(err, dpuserspace.ErrUserspaceHelperNotRunning) {
				return err
			}
		} else {
			entries = got
		}
	}
	fmt.Print(dpuserspace.FormatEvpnDatabase(entries, bdFilter))
	return nil
}

func (c *CLI) showVxlanVteps() error {
	var vteps []dpuserspace.VxlanVtepStatus
	if p, ok := c.vxlanDataplane19576(); ok {
		got, err := p.ReadVxlanVteps()
		if err != nil {
			if !errors.Is(err, dpuserspace.ErrUserspaceHelperNotRunning) {
				return err
			}
		} else {
			vteps = got
		}
	}
	if len(vteps) == 0 && c.store != nil {
		if cfg := c.store.ActiveConfig(); cfg != nil {
			vteps = dpuserspace.BuildConfigFallbackVxlanVteps(cfg)
		}
	}
	var vxStats *dpuserspace.VxlanStatsStatus
	if p, ok := c.dpProbe().(cliUserspaceStatusProvider); ok {
		if st, err := p.Status(); err == nil && st.VxlanStats != nil {
			vxStats = st.VxlanStats
		}
	}
	fmt.Print(dpuserspace.FormatVxlanVteps(vteps, vxStats))
	return nil
}
