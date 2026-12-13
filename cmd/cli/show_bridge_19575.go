package main

import (
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/argforms"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func resolveBridgeSubcommand19575(input string, valid []string) (string, error) {
	for _, cmd := range valid {
		if input == cmd {
			return cmd, nil
		}
	}
	var matches []string
	for _, cmd := range valid {
		if strings.HasPrefix(cmd, input) {
			matches = append(matches, cmd)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("ambiguous command %q: %s", input, strings.Join(matches, ", "))
	}
	return "", fmt.Errorf("unknown command: %s", input)
}

func parseOptionalRemoteBridgeDomainArg19575(cmd string, args []string) (string, error) {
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

func (c *ctl) handleShowBridge(args []string) error {
	if len(args) < 1 {
		printRemoteTreeHelp("show bridge:", "show", "bridge")
		return nil
	}
	sub, err := resolveBridgeSubcommand19575(args[0], []string{"domain", "mac-table"})
	if err != nil {
		return err
	}
	switch sub {
	case "domain":
		bdFilter, err := parseOptionalRemoteBridgeDomainArg19575("show bridge domain", args[1:])
		if err != nil {
			return err
		}
		if bdFilter != "" {
			return c.showText("bridge-domains:" + bdFilter)
		}
		return c.showText("bridge-domains")
	case "mac-table":
		bdFilter, err := parseOptionalRemoteBridgeDomainArg19575("show bridge mac-table", args[1:])
		if err != nil {
			return err
		}
		if bdFilter != "" {
			return c.showText("bridge-mac-table:" + bdFilter)
		}
		return c.showText("bridge-mac-table")
	default:
		printRemoteTreeHelp("show bridge:", "show", "bridge")
		return nil
	}
}

func (c *ctl) handleShowEthernetSwitching(args []string) error {
	if len(args) < 1 {
		printRemoteTreeHelp("show ethernet-switching:", "show", "ethernet-switching")
		return nil
	}
	sub, err := resolveBridgeSubcommand19575(args[0], []string{"table", "vxlan-tunnel-end-point"})
	if err != nil {
		return err
	}
	if sub == "vxlan-tunnel-end-point" {
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument(s) %v after %q", args[1:], "show ethernet-switching vxlan-tunnel-end-point")
		}
		return c.showText("ethernet-switching-vxlan-vtep")
	}
	bdFilter := ""
	if len(args) >= 2 {
		opt, err := resolveBridgeSubcommand19575(args[1], []string{"bridge-domain"})
		if err != nil || opt != "bridge-domain" {
			return fmt.Errorf("unexpected argument(s) %v after %q", args[1:], "show ethernet-switching table")
		}
		if len(args) < 3 {
			return fmt.Errorf("missing bridge-domain name after %q", "show ethernet-switching table bridge-domain")
		}
		bdFilter, err = parseOptionalRemoteBridgeDomainArg19575("show ethernet-switching table bridge-domain", args[2:])
		if err != nil {
			return err
		}
	}
	if bdFilter != "" {
		return c.showText("ethernet-switching-table:" + bdFilter)
	}
	return c.showText("ethernet-switching-table")
}

func (c *ctl) handleClearBridge(args []string) error {
	if len(args) < 1 {
		printRemoteTreeHelp("clear bridge:", "clear", "bridge")
		return nil
	}
	sub, err := resolveBridgeSubcommand19575(args[0], []string{"mac-table"})
	if err != nil || sub != "mac-table" {
		return err
	}
	bdFilter, err := parseOptionalRemoteBridgeDomainArg19575("clear bridge mac-table", args[1:])
	if err != nil {
		return err
	}
	return c.clearBridgeMACTable("clear-bridge-mac-table", bdFilter)
}

func (c *ctl) handleClearEthernetSwitching(args []string) error {
	if len(args) < 1 {
		printRemoteTreeHelp("clear ethernet-switching:", "clear", "ethernet-switching")
		return nil
	}
	sub, err := resolveBridgeSubcommand19575(args[0], []string{"table"})
	if err != nil || sub != "table" {
		return err
	}
	bdFilter, err := parseOptionalRemoteBridgeDomainArg19575("clear ethernet-switching table", args[1:])
	if err != nil {
		return err
	}
	return c.clearBridgeMACTable("clear-ethernet-switching-table", bdFilter)
}

func (c *ctl) clearBridgeMACTable(action, bdFilter string) error {
	resp, err := c.client.SystemAction(c.ctx(), &pb.SystemActionRequest{
		Action: action,
		Target: bdFilter,
	})
	if err != nil {
		return fmt.Errorf("%v", err)
	}
	fmt.Println(resp.Message)
	return nil
}
