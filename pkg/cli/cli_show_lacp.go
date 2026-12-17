package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/lacpshow"
)

func (c *CLI) showLACP(args []string) error {
	var cfg *config.Config
	if c.store != nil {
		cfg = c.store.ActiveConfig()
	}
	st := lacpshow.QueryPktIOStatus(c.dp)

	if len(args) == 0 {
		lacpshow.RenderInterfaces(os.Stdout, cfg, st, "")
		return nil
	}
	sub, err := resolveCommand(args[0], []string{"interfaces", "statistics"})
	if err != nil {
		return err
	}
	var filter string
	if len(args) > 2 {
		return fmt.Errorf("unexpected argument %q after `show lacp %s`", args[2], sub)
	}
	if len(args) == 2 {
		filter = strings.TrimSpace(args[1])
	}
	switch sub {
	case "interfaces":
		lacpshow.RenderInterfaces(os.Stdout, cfg, st, filter)
		return nil
	case "statistics":
		lacpshow.RenderStatistics(os.Stdout, cfg, st, filter)
		return nil
	default:
		return fmt.Errorf("unknown lacp subcommand: %s", args[0])
	}
}

// queryAEStatus returns live PktIO/LACP status when configured ae* interfaces
// are present so `show interfaces detail`/`extensive` avoids unnecessary helper
// queries when no LAGs are configured (#20932).
func (c *CLI) queryAEStatus(cfg *config.Config) *dpuserspace.PktIOStatusWire {
	if cfg == nil || len(cfg.AEBondSpecs()) == 0 {
		return nil
	}
	return lacpshow.QueryPktIOStatus(c.dp)
}
