package main

import (
	"fmt"
	"strings"
)

func resolveServicePrefix(input string, candidates []string) (string, error) {
	for _, c := range candidates {
		if c == input {
			return c, nil
		}
	}
	var matches []string
	for _, c := range candidates {
		if strings.HasPrefix(c, input) {
			matches = append(matches, c)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return "", fmt.Errorf("unknown target: %s", input)
	default:
		return "", fmt.Errorf("ambiguous command %q: matches %s", input, strings.Join(matches, ", "))
	}
}

func (c *ctl) handleShowServices(args []string) error {
	if len(args) == 0 {
		printRemoteTreeHelp("show services:", "show", "services")
		return nil
	}
	target := args[0]
	if resolved, err := resolveServicePrefix(args[0], []string{"rpm", "ip-monitoring", "application-identification", "user-identification", "dynamic-dns", "load-balancer", "geoip", "tailscale"}); err == nil {
		target = resolved
	} else if strings.Contains(err.Error(), "ambiguous") {
		return err
	}
	switch target {
	case "rpm":
		return c.showCommand("show services rpm")
	case "ip-monitoring":
		// #1827: only `ip-monitoring status` is valid per cmdtree.
		rest := args[1:]
		if len(rest) == 0 {
			printRemoteTreeHelp("show services ip-monitoring:", "show", "services", "ip-monitoring")
			return nil
		}
		if rest[0] != "status" {
			return fmt.Errorf("unknown ip-monitoring target: %s (expected `status`)", rest[0])
		}
		return c.showCommand("show services ip-monitoring status")
	case "application-identification":
		// #653/#19583: valid leaves are `status` and `statistics`; resolve
		// unique prefixes and reject unknown or ambiguous targets.
		rest := args[1:]
		if len(rest) == 0 {
			printRemoteTreeHelp("show services application-identification:",
				"show", "services", "application-identification")
			return nil
		}
		sub, err := resolveServicePrefix(rest[0], []string{"status", "statistics"})
		if err != nil {
			if strings.Contains(err.Error(), "ambiguous") {
				return err
			}
			return fmt.Errorf("unknown application-identification target: %s "+
				"(expected `status` or `statistics`)", rest[0])
		}
		switch sub {
		case "status":
			return c.showCommand("show services application-identification status")
		case "statistics":
			return c.showCommand("show services application-identification statistics")
		default:
			return fmt.Errorf("unknown application-identification target: %s "+
				"(expected `status` or `statistics`)", rest[0])
		}
	case "user-identification":
		// #16078: only `user-identification status` is valid.
		rest := args[1:]
		if len(rest) == 0 {
			printRemoteTreeHelp("show services user-identification:",
				"show", "services", "user-identification")
			return nil
		}
		if rest[0] != "status" {
			return fmt.Errorf("unknown user-identification target: %s "+
				"(expected `status`)", rest[0])
		}
		return c.showCommand("show services user-identification status")
	case "dynamic-dns":
		// #2691 P2: Surface A (router/interface-address) DDNS status.
		if len(args) >= 2 && args[1] == "detail" {
			return c.showCommand("show services dynamic-dns detail")
		}
		return c.showCommand("show services dynamic-dns")
	case "load-balancer":
		// #19580: Maglev L4 load-balancer VIPs, backends, and health-agent leases.
		rest := args[1:]
		if len(rest) == 0 {
			return c.showCommand("show services load-balancer")
		}
		switch rest[0] {
		case "summary":
			return c.showCommand("show services load-balancer summary")
		case "agents":
			return c.showCommand("show services load-balancer agents")
		default:
			return fmt.Errorf("unknown load-balancer target: %s (expected `summary` or `agents`)", rest[0])
		}
	case "geoip":
		rest := args[1:]
		if len(rest) == 0 {
			printRemoteTreeHelp("show services geoip:", "show", "services", "geoip")
			return nil
		}
		switch rest[0] {
		case "status":
			return c.showCommand("show services geoip status")
		case "lookup":
			if len(rest) != 2 {
				return fmt.Errorf("usage: show services geoip lookup <ip>")
			}
			return c.showText("services-geoip-lookup:" + rest[1])
		default:
			return fmt.Errorf("unknown geoip target: %s (expected `status` or `lookup <ip>`)", rest[0])
		}
	case "tailscale":
		rest := args[1:]
		if len(rest) == 0 {
			printRemoteTreeHelp("show services tailscale:", "show", "services", "tailscale")
			return nil
		}
		if rest[0] != "status" {
			return fmt.Errorf("unknown tailscale target: %s (expected `status`)", rest[0])
		}
		return c.showCommand("show services tailscale status")
	default:
		return fmt.Errorf("unknown services target: %s", args[0])
	}
}
