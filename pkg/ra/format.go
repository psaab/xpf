package ra

import (
	"fmt"
	"io"
	"strings"
)

// FormatSenderStatus writes the human-readable Router Advertisement sender
// status used by both gRPC ShowText (`ipv6-router-advertisement`) and the
// console CLI (`show ipv6 router-advertisement`) so the two surfaces stay
// byte-identical (#17323).
func FormatSenderStatus(w io.Writer, senders []SenderInfo) {
	if len(senders) == 0 {
		fmt.Fprintln(w, "Router Advertisements: no active senders")
		return
	}
	fmt.Fprintf(w, "Router Advertisement: %d sender(s)\n\n", len(senders))
	for _, info := range senders {
		fmt.Fprintf(w, "Interface: %s\n", info.Interface)
		if info.State == "draining" {
			// A withdrawing router (emitting its lifetime-0 goodbye);
			// no longer advertising. Report state and move on. #5094: a
			// join-timed-out entry is being self-healed by the reclaimer
			// (its wedged owner has not yet released) — surface that so
			// an operator sees a stuck drain, not a silent hang.
			if info.JoinTimedOut {
				fmt.Fprintln(w, "  State:              draining (join timed out; reclaiming)")
			} else {
				fmt.Fprintln(w, "  State:              draining (withdrawing)")
			}
			fmt.Fprintln(w)
			continue
		}
		if info.State != "" && info.State != "active" {
			// #19653: render every non-draining, non-active sender (such as
			// "failed" dead or never-started senders) with an explicit State
			// line and distinguish configured options from active emission so
			// operators never read a silent router as advertising.
			if info.FailureReason != "" {
				fmt.Fprintf(w, "  State:              %s (%s; not advertising)\n", info.State, info.FailureReason)
			} else {
				fmt.Fprintf(w, "  State:              %s (not advertising)\n", info.State)
			}
			src := info.SrcAddr
			if src == "" {
				src = "(none)"
			}
			fmt.Fprintf(w, "  Configured source:  %s\n", src)
			fmt.Fprintf(w, "  Configured lifetime: %ds\n", info.Lifetime)
			fmt.Fprintf(w, "  Configured pref:    %s\n", info.Preference)
			fmt.Fprintf(w, "  Configured max int: %ds\n", info.MaxInterval)
			fmt.Fprintf(w, "  Configured min int: %ds\n", info.MinInterval)
			if info.Managed {
				fmt.Fprintln(w, "  Configured managed: on")
			}
			if info.Other {
				fmt.Fprintln(w, "  Configured other:   on")
			}
			if info.LinkMTU > 0 {
				fmt.Fprintf(w, "  Configured MTU:     %d\n", info.LinkMTU)
			}
			for _, pfx := range info.Prefixes {
				fmt.Fprintf(w, "  Configured prefix:  %s\n", pfx)
			}
			if len(info.DNSServers) > 0 {
				fmt.Fprintf(w, "  Configured DNS:     %s\n", strings.Join(info.DNSServers, ", "))
			}
			if info.NAT64Prefix != "" {
				fmt.Fprintf(w, "  Configured PREF64:  %s\n", info.NAT64Prefix)
			}
			lastRA := info.LastRA
			if lastRA == "" {
				lastRA = "never"
			}
			fmt.Fprintf(w, "  Last RA sent:       %s\n", lastRA)
			fmt.Fprintln(w)
			continue
		}
		fmt.Fprintln(w, "  State:              active")
		fmt.Fprintf(w, "  Source address:     %s\n", info.SrcAddr)
		fmt.Fprintf(w, "  Router lifetime:    %ds\n", info.Lifetime)
		fmt.Fprintf(w, "  Preference:         %s\n", info.Preference)
		fmt.Fprintf(w, "  Max RA interval:    %ds\n", info.MaxInterval)
		fmt.Fprintf(w, "  Min RA interval:    %ds\n", info.MinInterval)
		if info.Managed {
			fmt.Fprintln(w, "  Managed flag:       on")
		}
		if info.Other {
			fmt.Fprintln(w, "  Other config flag:  on")
		}
		if info.LinkMTU > 0 {
			fmt.Fprintf(w, "  Link MTU:           %d\n", info.LinkMTU)
		}
		for _, pfx := range info.Prefixes {
			fmt.Fprintf(w, "  Prefix:             %s\n", pfx)
		}
		if len(info.DNSServers) > 0 {
			fmt.Fprintf(w, "  DNS servers:        %s\n", strings.Join(info.DNSServers, ", "))
		}
		if info.NAT64Prefix != "" {
			fmt.Fprintf(w, "  PREF64:             %s\n", info.NAT64Prefix)
		}
		fmt.Fprintf(w, "  Last RA sent:       %s\n", info.LastRA)
		fmt.Fprintln(w)
	}
}
