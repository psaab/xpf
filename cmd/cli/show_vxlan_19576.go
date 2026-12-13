package main

import "fmt"

// handleShowEVPN dispatches `show evpn database [bridge-domain <name>]` over gRPC ShowText (#19576).
func (c *ctl) handleShowEVPN(args []string) error {
	if len(args) < 1 {
		printRemoteTreeHelp("show evpn:", "show", "evpn")
		return nil
	}
	sub, err := resolveBridgeSubcommand19575(args[0], []string{"database"})
	if err != nil || sub != "database" {
		return err
	}
	bdFilter := ""
	if len(args) >= 2 {
		opt, err := resolveBridgeSubcommand19575(args[1], []string{"bridge-domain"})
		if err != nil || opt != "bridge-domain" {
			return fmt.Errorf("unexpected argument(s) %v after %q", args[1:], "show evpn database")
		}
		if len(args) < 3 {
			return fmt.Errorf("missing bridge-domain name after %q", "show evpn database bridge-domain")
		}
		bdFilter, err = parseOptionalRemoteBridgeDomainArg19575("show evpn database bridge-domain", args[2:])
		if err != nil {
			return err
		}
	}
	if bdFilter != "" {
		return c.showText("evpn-database:" + bdFilter)
	}
	return c.showText("evpn-database")
}
