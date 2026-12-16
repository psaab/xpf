package grpcapi

// gRPC ShowText handlers for RFC 7854 BMP receiver and Intent-Based Weighted
// Forwarding Groups (#19579):
//   - "bmp", "bmp-sessions", "bmp-provenance"
//   - "forwarding-groups", "forwarding-groups:<group>"
//   - "forwarding-policy", "forwarding-policy:<policy>"
//   - "test-forwarding:interface=...,source-ip=...,destination-ip=...[,...]"

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/termsafe"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *Server) showBMP(sub string, buf *strings.Builder) {
	if s.bmpStatusFn == nil {
		buf.WriteString("BMP receiver: not configured\n")
		return
	}
	includeProv := sub == "provenance"
	st := s.bmpStatusFn(includeProv, 256)
	if !st.Configured {
		buf.WriteString("BMP receiver: not configured\n")
		return
	}
	fmt.Fprintf(buf, "BMP receiver:\n")
	fmt.Fprintf(buf, "  Listen:        %s\n", st.Listen)
	fmt.Fprintf(buf, "  Table:         %s\n", st.Table)
	if st.Error != "" {
		fmt.Fprintf(buf, "  Error:         %s\n", termsafe.SanitizeForDisplay(st.Error))
		return
	}
	fmt.Fprintf(buf, "  Connected:     %v\n", st.Stats.Connected)
	fmt.Fprintf(buf, "  Provenance:    %s (%d prefixes)\n", st.State, st.PrefixCount)
	if st.Stats.SysName != "" || st.Stats.SysDescr != "" {
		fmt.Fprintf(buf, "  Sender:        %s (%s)\n",
			termsafe.SanitizeForDisplay(st.Stats.SysName),
			termsafe.SanitizeForDisplay(st.Stats.SysDescr))
	}
	fmt.Fprintf(buf, "  Messages:      %d (routes=%d peer-ups=%d peer-downs=%d parse-errors=%d rejected=%d idle-drops=%d)\n",
		st.Stats.Messages, st.Stats.Routes, st.Stats.PeerUps, st.Stats.PeerDowns,
		st.Stats.ParseErrors, st.Stats.Rejected, st.Stats.IdleDrops)

	if sub == "" || sub == "sessions" {
		if len(st.Peers) == 0 {
			buf.WriteString("  Peers:         none\n")
		} else {
			fmt.Fprintf(buf, "  %-22s %-8s %-8s %-8s %-10s %s\n", "Peer", "AS", "State", "Bound", "Prefixes", "Since")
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
				fmt.Fprintf(buf, "  %-22s %-8d %-8s %-8v %-10d %s\n",
					p.Addr.String(), p.AS, state, p.Bound, p.Prefixes, since)
			}
		}
	}

	if includeProv {
		if len(st.Provenance) == 0 {
			buf.WriteString("  Provenance entries: none\n")
		} else {
			fmt.Fprintf(buf, "  %-24s %s\n", "Prefix", "Eligible Peers")
			for _, e := range st.Provenance {
				fmt.Fprintf(buf, "  %-24s %s\n", e.Prefix, strings.Join(e.Peers, ", "))
			}
		}
	}
}

func (s *Server) showForwardingGroups(filterName string, buf *strings.Builder) error {
	if s.forwardingMgrFn == nil || s.forwardingMgrFn() == nil {
		buf.WriteString("No forwarding groups configured\n")
		return nil
	}
	st := s.forwardingMgrFn().State()
	if len(st.Groups) == 0 {
		buf.WriteString("No forwarding groups configured\n")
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
		fmt.Fprintf(buf, "Forwarding group: %s (table=%s fallback=%s bgp-eligibility=%s decisions=%d fallbacks=%d drops=%d)\n",
			g.Name, g.Table, g.Fallback, eligStr, g.Decisions, g.Fallbacks, g.Drops)
		fmt.Fprintf(buf, "  %-14s %-18s %-12s %-7s %-10s %-10s %-8s %-8s %s\n",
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
			fmt.Fprintf(buf, "  %-14s %-18s %-12s %-7d %-10s %-10s %-8s %-7d%% %s\n",
				m.Name, nh, iface, m.Weight, m.Admin, m.Health, m.State, m.SharePct, cov)
		}
	}
	if filterName != "" && matched == 0 {
		return status.Errorf(codes.NotFound, "forwarding group %q not found", filterName)
	}
	return nil
}

func (s *Server) showForwardingPolicy(filterName string, buf *strings.Builder) error {
	if s.forwardingMgrFn == nil || s.forwardingMgrFn() == nil {
		buf.WriteString("No forwarding policies configured\n")
		return nil
	}
	st := s.forwardingMgrFn().State()
	if len(st.Policies) == 0 {
		buf.WriteString("No forwarding policies configured\n")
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
		fmt.Fprintf(buf, "Forwarding policy: %s (interfaces: %s)\n", p.Name, ifaces)
		fmt.Fprintf(buf, "  %-20s %-20s %s\n", "Term", "Target", "Hits")
		for _, t := range p.Terms {
			fmt.Fprintf(buf, "  %-20s %-20s %d\n", t.Term, t.Group, t.Hits)
		}
	}
	if filterName != "" && matched == 0 {
		return status.Errorf(codes.NotFound, "forwarding policy %q not found", filterName)
	}
	return nil
}

func (s *Server) showTestForwarding(req *pb.ShowTextRequest, buf *strings.Builder) (*pb.ShowTextResponse, error) {
	rest := strings.TrimPrefix(req.Topic, "test-forwarding:")
	var iface, srcStr, dstStr, protoStr, app string
	var sport, dport uint16
	var sportSet bool
	seen := map[string]bool{}
	for _, kv := range strings.Split(rest, ",") {
		if kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" || seen[k] {
			return nil, status.Errorf(codes.InvalidArgument, "invalid test-forwarding selector %q", kv)
		}
		seen[k] = true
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
				return nil, status.Errorf(codes.InvalidArgument, "invalid source-port %q", v)
			}
			sport, sportSet = uint16(n), true
		case "destination-port":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 65535 {
				return nil, status.Errorf(codes.InvalidArgument, "invalid destination-port %q", v)
			}
			dport = uint16(n)
		case "application":
			app = v
		default:
			return nil, status.Errorf(codes.InvalidArgument, "unknown test-forwarding selector %q", k)
		}
	}
	if iface == "" || srcStr == "" || dstStr == "" {
		return nil, status.Errorf(codes.InvalidArgument, "test forwarding requires interface, source-ip, and destination-ip")
	}
	src, err := netip.ParseAddr(srcStr)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid source-ip %q: %v", srcStr, err)
	}
	dst, err := netip.ParseAddr(dstStr)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid destination-ip %q: %v", dstStr, err)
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
			return nil, status.Errorf(codes.InvalidArgument, "invalid protocol %q", protoStr)
		}
		proto = uint8(n)
	}
	if s.forwardingMgrFn == nil || s.forwardingMgrFn() == nil {
		if s.store != nil {
			if cfg := s.store.ActiveConfig(); cfg != nil && len(cfg.Interfaces.Interfaces) > 0 {
				if _, ok := config.ResolveForwardingInterface(cfg, iface); !ok {
					return nil, status.Errorf(codes.InvalidArgument, "unknown interface %q", iface)
				}
			}
		}
		buf.WriteString("Decision: fib (no forwarding groups configured)\n")
		return &pb.ShowTextResponse{Output: buf.String()}, nil
	}
	ex, err := s.forwardingMgrFn().Explain(forwarding.ExplainRequest{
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
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	fmt.Fprintf(buf, "Interface: %s\n", ex.Interface)
	if ex.Policy != "" {
		fmt.Fprintf(buf, "Policy:    %s (term=%s group=%s)\n", ex.Policy, ex.Term, ex.Group)
	}
	fmt.Fprintf(buf, "Decision:  %s", ex.Decision)
	if ex.Member != "" {
		fmt.Fprintf(buf, " -> %s (next-hop=%s egress=%s)", ex.Member, ex.NextHop, ex.EgressIf)
	}
	buf.WriteString("\n")
	if ex.EligState != "" {
		fmt.Fprintf(buf, "EligState: %s\n", ex.EligState)
	}
	if ex.Note != "" {
		fmt.Fprintf(buf, "Note:      %s\n", ex.Note)
	}
	for _, m := range ex.Members {
		mark := " "
		if m.Chosen {
			mark = "*"
		}
		fmt.Fprintf(buf, "  %s %-14s state=%-8s share=%3d%% candidate=%-5v elig=%-22s %s\n",
			mark, m.Name, m.State, m.SharePct, m.Candidate, m.EligReason, m.Why)
	}
	return &pb.ShowTextResponse{Output: buf.String()}, nil
}
