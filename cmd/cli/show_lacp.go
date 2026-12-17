package main

import (
	"fmt"
	"strings"
)

func (c *ctl) handleShowLACP(args []string) error {
	if len(args) == 0 {
		return c.showText("lacp-interfaces")
	}
	sub, err := resolveBridgeSubcommand19575(args[0], []string{"interfaces", "statistics"})
	if err != nil {
		return err
	}
	if len(args) > 2 {
		return fmt.Errorf("unexpected argument %q after `show lacp %s`", args[2], sub)
	}
	var iface string
	if len(args) == 2 {
		iface = strings.TrimSpace(args[1])
	}
	switch sub {
	case "interfaces":
		if iface != "" {
			return c.showText("lacp-interfaces:" + iface)
		}
		return c.showText("lacp-interfaces")
	case "statistics":
		if iface != "" {
			return c.showText("lacp-statistics:" + iface)
		}
		return c.showText("lacp-statistics")
	default:
		printRemoteTreeHelp("show lacp:", "show", "lacp")
		return nil
	}
}
