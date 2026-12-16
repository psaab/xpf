package cli

// Operational CLI presenters for RFC 7854 BMP receiver and Intent-Based
// Weighted Forwarding Groups (#19579):
//   - show routing bmp [sessions | provenance]
//   - show bmp [sessions | provenance]
//   - show forwarding-groups [<group-name>]
//   - show forwarding-policy [<policy-name>]
//   - test forwarding interface <if> source-ip <ip> destination-ip <ip> [protocol <p>] [source-port <n>] [destination-port <n>] [application <a>]

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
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
	st := c.bmpStatusFn(includeProv, 256)
	if !st.Configured {
		fmt.Println("BMP receiver: not configured")
		return nil
	}

	fmt.Printf("BMP receiver:\n")
	fmt.Printf("  Listen:        %s\n", st.Listen)
	fmt.Printf("  Table:         %s\n", st.Table)
	if st.Error != "" {
		fmt.Printf("  Error:         %s\n", st.Error)
		return nil
	}
	fmt.Printf("  Connected:     %v\n", st.Stats.Connected)
	fmt.Printf("  Provenance:    %s (%d prefixes)\n", st.State, st.PrefixCount)
	if st.Stats.SysName != "" {
		fmt.Printf("  Sender:        %s (%s)\n", st.Stats.SysName, st.Stats.SysDescr)
	}
	fmt.Printf("  Messages:      %d (routes=%d peer-ups=%d peer-downs=%d parse-errors=%d rejected=%d idle-drops=%d)\n",
		st.Stats.Messages, st.Stats.Routes, st.Stats.PeerUps, st.Stats.PeerDowns,
		st.Stats.ParseErrors, st.Stats.Rejected, st.Stats.IdleDrops)

	if sub == "" || sub == "sessions" {
		if len(st.Peers) == 0 {
			fmt.Println("  Peers:         none")
		} else {
			fmt.Printf("  %-22s %-8s %-8s %-8s %-10s %s\n", "Peer", "AS", "State", "Bound", "Prefixes", "Since")
			for _, p := range st.Peers {
				state := "down"
				if p.Up {
					state = "up"
					if p.Stale {
						state = "up(stale)"
					}
				}
				since := "-"
				if !p.Since.IsZero() {
					since = p.Since.Format(time.RFC3339)
				}
				fmt.Printf("  %-22s %-8d %-8s %-8v %-10d %s\n",
					p.Addr.String(), p.AS, state, p.Bound, p.Prefixes, since)
			}
		}
	}

	if includeProv {
		if len(st.Provenance) == 0 {
			fmt.Println("  Provenance entries: none")
		} else {
			fmt.Printf("  %-24s %s\n", "Prefix", "Eligible Peers")
			for _, e := range st.Provenance {
				fmt.Printf("  %-24s %s\n", e.Prefix, strings.Join(e.Peers, ", "))
			}
		}
	}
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
	st := c.forwardingMgrFn().State()
	if len(st.Groups) == 0 {
		fmt.Println("No forwarding groups configured")
		return nil
	}
	matched := 0
	for _, g := range st.Groups {
		if filterName != "" && g.Name != filterName {
			continue
		}
		matched++
		eligStr := "off"
		if g.BGPEligibility {
			eligStr = g.EligState
		}
		fmt.Printf("Forwarding group: %s (table=%s fallback=%s bgp-eligibility=%s decisions=%d fallbacks=%d drops=%d)\n",
			g.Name, g.Table, g.Fallback, eligStr, g.Decisions, g.Fallbacks, g.Drops)
		fmt.Printf("  %-14s %-18s %-12s %-7s %-10s %-10s %-8s %-8s %s\n",
			"Member", "Next-Hop", "Interface", "Weight", "Admin", "Health", "State", "Share%", "Coverage")
		for _, m := range g.Members {
			nh := m.NextHop
			if nh == "" {
				nh = "-"
			}
			iface := m.Interface
			if iface == "" {
				iface = "-"
			}
			cov := "-"
			if m.EligBound {
				cov = m.Coverage
			}
			fmt.Printf("  %-14s %-18s %-12s %-7d %-10s %-10s %-8s %-7d%% %s\n",
				m.Name, nh, iface, m.Weight, m.Admin, m.Health, m.State, m.SharePct, cov)
		}
	}
	if filterName != "" && matched == 0 {
		return fmt.Errorf("forwarding group %q not found", filterName)
	}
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
	st := c.forwardingMgrFn().State()
	if len(st.Policies) == 0 {
		fmt.Println("No forwarding policies configured")
		return nil
	}
	matched := 0
	for _, p := range st.Policies {
		if filterName != "" && p.Name != filterName {
			continue
		}
		matched++
		ifaces := strings.Join(p.Interfaces, ", ")
		if ifaces == "" {
			ifaces = "unattached"
		}
		fmt.Printf("Forwarding policy: %s (interfaces: %s)\n", p.Name, ifaces)
		fmt.Printf("  %-20s %-20s %s\n", "Term", "Target", "Hits")
		for _, t := range p.Terms {
			fmt.Printf("  %-20s %-20s %d\n", t.Term, t.Group, t.Hits)
		}
	}
	if filterName != "" && matched == 0 {
		return fmt.Errorf("forwarding policy %q not found", filterName)
	}
	return nil
}

func (c *CLI) testForwarding(args []string) error {
	const usage = "usage: test forwarding interface <if> source-ip <ip> destination-ip <ip> [protocol <proto>] [source-port <port>] [destination-port <port>] [application <app>]"
	if len(args) == 0 {
		fmt.Println(usage)
		return nil
	}
	var iface, srcStr, dstStr, protoStr, app string
	var sport, dport uint16
	var sportSet bool
	for i := 0; i < len(args); i++ {
		if i+1 >= len(args) {
			return fmt.Errorf("%s", usage)
		}
		k, v := args[i], args[i+1]
		i++
		switch k {
		case "interface":
			iface = v
		case "source-ip":
			srcStr = v
		case "destination-ip":
			dstStr = v
		case "protocol":
			protoStr = v
		case "source-port":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 65535 {
				return fmt.Errorf("invalid source-port %q", v)
			}
			sport, sportSet = uint16(n), true
		case "destination-port":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 65535 {
				return fmt.Errorf("invalid destination-port %q", v)
			}
			dport = uint16(n)
		case "application":
			app = v
		default:
			return fmt.Errorf("unknown test forwarding selector %q (%s)", k, usage)
		}
	}
	if iface == "" || srcStr == "" || dstStr == "" {
		return fmt.Errorf("%s", usage)
	}
	src, err := netip.ParseAddr(srcStr)
	if err != nil {
		return fmt.Errorf("invalid source-ip %q: %w", srcStr, err)
	}
	dst, err := netip.ParseAddr(dstStr)
	if err != nil {
		return fmt.Errorf("invalid destination-ip %q: %w", dstStr, err)
	}
	proto := uint8(6)
	switch strings.ToLower(protoStr) {
	case "", "tcp":
		proto = 6
	case "udp":
		proto = 17
	case "icmp":
		proto = 1
	case "icmpv6", "icmp6":
		proto = 58
	default:
		n, err := strconv.Atoi(protoStr)
		if err != nil || n < 0 || n > 255 {
			return fmt.Errorf("invalid protocol %q", protoStr)
		}
		proto = uint8(n)
	}

	if c.forwardingMgrFn == nil || c.forwardingMgrFn() == nil {
		if c.store != nil {
			if cfg := c.store.ActiveConfig(); cfg != nil && len(cfg.Interfaces.Interfaces) > 0 {
				if _, ok := config.ResolveForwardingInterface(cfg, iface); !ok {
					return fmt.Errorf("unknown interface %q", iface)
				}
			}
		}
		fmt.Println("Decision: fib (no forwarding groups configured)")
		return nil
	}
	ex, err := c.forwardingMgrFn().Explain(forwarding.ExplainRequest{
		Interface:   iface,
		Src:         src,
		Dst:         dst,
		Proto:       proto,
		SrcPort:     sport,
		DstPort:     dport,
		SrcPortSet:  sportSet,
		Application: app,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Interface: %s\n", ex.Interface)
	if ex.Policy != "" {
		fmt.Printf("Policy:    %s (term=%s group=%s)\n", ex.Policy, ex.Term, ex.Group)
	}
	fmt.Printf("Decision:  %s", ex.Decision)
	if ex.Member != "" {
		fmt.Printf(" -> %s (next-hop=%s egress=%s)", ex.Member, ex.NextHop, ex.EgressIf)
	}
	fmt.Println()
	if ex.EligState != "" {
		fmt.Printf("EligState: %s\n", ex.EligState)
	}
	if ex.Note != "" {
		fmt.Printf("Note:      %s\n", ex.Note)
	}
	for _, m := range ex.Members {
		mark := " "
		if m.Chosen {
			mark = "*"
		}
		fmt.Printf("  %s %-14s state=%-8s share=%3d%% candidate=%-5v elig=%-22s %s\n",
			mark, m.Name, m.State, m.SharePct, m.Candidate, m.EligReason, m.Why)
	}
	return nil
}
