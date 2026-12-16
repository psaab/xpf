package cli

// Operational CLI presenters for RFC 7854 BMP receiver and Intent-Based
// Weighted Forwarding Groups (#19579, #20372):
//   - show routing bmp [sessions | provenance]
//   - show bmp [sessions | provenance]
//   - show forwarding-groups [<group-name>]
//   - show forwarding-policy [<policy-name>]
//   - test forwarding interface <if> source-ip <ip> destination-ip <ip> [protocol <p>] [source-port <n>] [destination-port <n>] [application <a>]

import (
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/psaab/xpf/pkg/grpcapi"
)

func (c *CLI) handleShowRouting(args []string) error {
	if len(args) == 0 {
		cmdtree.PrintTreeHelp("show routing:", operationalTree, "show", "routing")
		return nil
	}
	sub, err := resolveCommand(args[0], []string{"bmp"})
	if err != nil {
		return fmt.Errorf("unknown show routing target: %s", args[0])
	}
	if sub == "bmp" {
		return c.showBMP(args[1:])
	}
	return fmt.Errorf("unknown show routing target: %s", args[0])
}

func (c *CLI) showBMP(args []string) error {
	if c.bmpStatusFn == nil {
		fmt.Println("BMP receiver: not configured")
		return nil
	}
	sub := ""
	if len(args) > 0 {
		if len(args) > 1 {
			return fmt.Errorf("usage: show routing bmp [sessions | provenance]")
		}
		resolved, err := resolveCommand(args[0], []string{"sessions", "provenance"})
		if err != nil {
			return fmt.Errorf("usage: show routing bmp [sessions | provenance]")
		}
		sub = resolved
	}
	includeProv := sub == "provenance"
	var buf strings.Builder
	grpcapi.RenderBMP(c.bmpStatusFn(includeProv, 256), sub, &buf)
	fmt.Print(buf.String())
	return nil
}

func (c *CLI) showForwardingGroups(args []string) error {
	if c.forwardingMgrFn == nil || c.forwardingMgrFn() == nil {
		fmt.Println("No forwarding groups configured")
		return nil
	}
	filterName := ""
	if len(args) == 1 {
		filterName = args[0]
	} else if len(args) > 1 {
		return fmt.Errorf("usage: show forwarding-groups [<group-name>]")
	}
	var buf strings.Builder
	if !grpcapi.RenderForwardingGroups(c.forwardingMgrFn().State(), filterName, &buf) {
		return fmt.Errorf("forwarding group %q not found", filterName)
	}
	fmt.Print(buf.String())
	return nil
}

func (c *CLI) showForwardingPolicy(args []string) error {
	if c.forwardingMgrFn == nil || c.forwardingMgrFn() == nil {
		fmt.Println("No forwarding policies configured")
		return nil
	}
	filterName := ""
	if len(args) == 1 {
		filterName = args[0]
	} else if len(args) > 1 {
		return fmt.Errorf("usage: show forwarding-policy [<policy-name>]")
	}
	var buf strings.Builder
	if !grpcapi.RenderForwardingPolicy(c.forwardingMgrFn().State(), filterName, &buf) {
		return fmt.Errorf("forwarding policy %q not found", filterName)
	}
	fmt.Print(buf.String())
	return nil
}

func (c *CLI) testForwarding(args []string) error {
	if len(args) == 0 {
		fmt.Println(cmdtree.TestForwardingUsage)
		return nil
	}
	spec, err := cmdtree.ParseTestForwardingArgs(args)
	if err != nil {
		return err
	}

	if c.forwardingMgrFn == nil || c.forwardingMgrFn() == nil {
		if c.store != nil {
			if cfg := c.store.ActiveConfig(); cfg != nil && len(cfg.Interfaces.Interfaces) > 0 {
				if _, ok := config.ResolveForwardingInterface(cfg, spec.Interface); !ok {
					return fmt.Errorf("unknown interface %q", spec.Interface)
				}
			}
		}
		fmt.Println("Decision: fib (no forwarding groups configured)")
		return nil
	}
	ex, err := c.forwardingMgrFn().Explain(forwarding.ExplainRequest{
		Interface:   spec.Interface,
		Src:         spec.Src,
		Dst:         spec.Dst,
		Proto:       spec.Proto,
		SrcPort:     spec.SrcPort,
		DstPort:     spec.DstPort,
		SrcPortSet:  spec.SrcPortSet,
		Application: spec.Application,
	})
	if err != nil {
		return err
	}
	var buf strings.Builder
	grpcapi.RenderTestForwardingExplain(ex, &buf)
	fmt.Print(buf.String())
	return nil
}
