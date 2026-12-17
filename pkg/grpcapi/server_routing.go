package grpcapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/diagcmd"
	"github.com/psaab/xpf/pkg/frr"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/termsafe"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	maxGRPCRoutes               = frr.MaxBGPRoutes
	maxGRPCBGPOutputBytes       = 8 << 20
	maxGRPCBGPPartialWarnBytes  = 1024
	maxConcurrentGRPCRIBStreams = 2
	bgpGRPCStreamBudget         = 10 * time.Minute
)

var (
	grpcBGPStreamLimiter  = diagcmd.NewLimiter(maxConcurrentGRPCRIBStreams)
	errGRPCBGPOutputLimit = errors.New("gRPC BGP routes response byte limit reached")
)

// #6468 D2: the routing show RPCs return captured `vtysh` stdout, and the
// remote `cli` prints resp.Output VERBATIM (cmd/cli/show_protocols.go:
// fmt.Print(resp.Output)) — the same terminal the in-process CLI writes to,
// reached over a different transport. That stdout carries text a REMOTE PEER
// advertised: the BGP hostname capability, IS-IS dynamic hostname TLVs, OSPF
// router IDs. Every Output on these handlers therefore passes through
// termsafe.SanitizeBlockForDisplay, the mirror of the fmt.Print guards in
// pkg/cli/cli_show_routing.go.
//
// The guard sits on the RESPONSE, not on each vtysh branch, so a case added to
// one of these switches later is covered by construction — the fail-open
// direction is what left this half of the class unfixed to begin with. The
// branches that build a structured table instead of returning raw stdout pay
// nothing: clean text takes the sanitizer's allocation-free fast path.

func (s *Server) GetRoutes(ctx context.Context, _ *pb.GetRoutesRequest) (*pb.GetRoutesResponse, error) {
	if s.routing == nil {
		return &pb.GetRoutesResponse{}, nil
	}

	resp := &pb.GetRoutesResponse{}
	appendRoute := func(route *pb.RouteInfo) bool {
		if len(resp.Routes) == maxGRPCRoutes {
			resp.Truncated = true
			return false
		}
		resp.Routes = append(resp.Routes, route)
		return true
	}
	stopped, err := s.routing.StreamRoutes(func(e routing.RouteEntry) bool {
		// ECMP route: emit one RouteInfo per equal-cost next-hop so the
		// structured view lists all of them, while counting each leg against
		// the response cap.
		if len(e.NextHops) > 0 {
			for _, nh := range e.NextHops {
				if !appendRoute(&pb.RouteInfo{
					Destination: e.Destination,
					NextHop:     nh.Gateway,
					Interface:   nh.Interface,
					Preference:  int32(e.Preference),
					Protocol:    e.Protocol,
				}) {
					return false
				}
			}
			return true
		}
		return appendRoute(&pb.RouteInfo{
			Destination: e.Destination,
			NextHop:     e.NextHop,
			Interface:   e.Interface,
			Preference:  int32(e.Preference),
			Protocol:    e.Protocol,
		})
	})
	resp.Truncated = resp.Truncated || stopped
	if err != nil {
		// A total failure (no routes: every family's dump failed) stays a
		// hard gRPC error. A partial per-family failure still has usable
		// routes; keep Truncated strictly for cap stops while exposing the
		// failed family(ies) structurally in FamilyErrors (#5125, #20667).
		if len(resp.Routes) == 0 {
			return nil, frrStatusErr("get routes", err)
		}
		resp.FamilyErrors = routeFamilyErrorsFromErr(err)
		slog.Warn("GetRoutes returning partial route dump", "error", err)
	}
	return resp, nil
}

func routeFamilyErrorsFromErr(err error) []*pb.RouteFamilyError {
	if err == nil {
		return nil
	}
	var subs []error
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		subs = joined.Unwrap()
	}
	if len(subs) == 0 {
		subs = []error{err}
	}
	out := make([]*pb.RouteFamilyError, 0, len(subs))
	for _, sub := range subs {
		if sub == nil {
			continue
		}
		msg := termsafe.SanitizeBlockForDisplay(sub.Error())
		family := "unknown"
		switch {
		case strings.HasPrefix(msg, "inet6 "), strings.Contains(msg, "inet6 "):
			family = "inet6"
		case strings.HasPrefix(msg, "inet "), strings.Contains(msg, "inet "):
			family = "inet"
		}
		out = append(out, &pb.RouteFamilyError{
			Family: family,
			Error:  msg,
		})
	}
	return out
}

func (s *Server) GetOSPFStatus(ctx context.Context, req *pb.GetOSPFStatusRequest) (*pb.GetOSPFStatusResponse, error) {
	if s.frr == nil {
		return &pb.GetOSPFStatusResponse{Output: "FRR not available"}, nil
	}
	var output string
	var err error
	switch req.Type {
	case "neighbor-detail":
		output, err = s.frr.GetOSPFNeighborDetail(ctx)
	case "database":
		output, err = s.frr.GetOSPFDatabase(ctx)
	case "interface":
		output, err = s.frr.GetOSPFInterface(ctx)
	case "routes":
		output, err = s.frr.GetOSPFRoutes(ctx)
	default:
		output, err = s.getOSPFStatusNeighbors(ctx)
	}
	if err != nil {
		return nil, frrStatusErr("", err)
	}
	return &pb.GetOSPFStatusResponse{Output: termsafe.SanitizeBlockForDisplay(output)}, nil
}

func (s *Server) GetBGPStatus(ctx context.Context, req *pb.GetBGPStatusRequest) (*pb.GetBGPStatusResponse, error) {
	if s.frr == nil {
		return &pb.GetBGPStatusResponse{Output: "FRR not available"}, nil
	}
	var b strings.Builder
	switch req.Type {
	case "routes":
		return s.getBGPStatusRoutes(ctx)
	case "groups":
		cfg := s.store.ActiveConfig()
		if cfg == nil || cfg.Protocols.BGP == nil || len(cfg.Protocols.BGP.Neighbors) == 0 {
			b.WriteString("No BGP groups configured\n")
		} else {
			// Group neighbors by GroupName
			groups := make(map[string][]*config.BGPNeighbor)
			for _, n := range cfg.Protocols.BGP.Neighbors {
				name := n.GroupName
				if name == "" {
					name = "(ungrouped)"
				}
				groups[name] = append(groups[name], n)
			}
			names := make([]string, 0, len(groups))
			for name := range groups {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				neighbors := groups[name]
				var peerAS uint32
				var exports []string
				if len(neighbors) > 0 {
					peerAS = neighbors[0].PeerAS
					exports = neighbors[0].Export
				}
				fmt.Fprintf(&b, "Group: %s  Peer-AS: %d  Neighbors: %d\n", name, peerAS, len(neighbors))
				if len(exports) > 0 {
					fmt.Fprintf(&b, "  Export: %s\n", strings.Join(exports, ", "))
				}
				for _, n := range neighbors {
					desc := ""
					if n.Description != "" {
						desc = " (" + n.Description + ")"
					}
					fmt.Fprintf(&b, "  Neighbor: %s%s\n", n.Address, desc)
				}
				b.WriteString("\n")
			}
		}
	default:
		// "received-routes:<ip>" for neighbor received routes.
		// Validate the IP at the trust boundary (this handler is reachable
		// over the UNAUTHENTICATED local gRPC listener) so a malformed or
		// newline-bearing token is rejected with InvalidArgument before it
		// reaches the vtysh command line. The frr wrappers re-check as the
		// load-bearing belt (#4588).
		if strings.HasPrefix(req.Type, "received-routes:") {
			ip := strings.TrimPrefix(req.Type, "received-routes:")
			if net.ParseIP(ip) == nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid neighbor IP %q", ip)
			}
			output, err := s.frr.GetBGPNeighborReceivedRoutes(ctx, ip)
			if err != nil {
				return nil, frrStatusErr("", err)
			}
			return &pb.GetBGPStatusResponse{Output: termsafe.SanitizeBlockForDisplay(output)}, nil
		}
		// "advertised-routes:<ip>" for neighbor advertised routes
		if strings.HasPrefix(req.Type, "advertised-routes:") {
			ip := strings.TrimPrefix(req.Type, "advertised-routes:")
			if net.ParseIP(ip) == nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid neighbor IP %q", ip)
			}
			output, err := s.frr.GetBGPNeighborAdvertisedRoutes(ctx, ip)
			if err != nil {
				return nil, frrStatusErr("", err)
			}
			return &pb.GetBGPStatusResponse{Output: termsafe.SanitizeBlockForDisplay(output)}, nil
		}
		// "neighbor" or "neighbor:<ip>" for detailed neighbor info.
		// An empty ip selects every neighbor (legal); a non-empty ip must
		// parse as an IP address before it reaches vtysh (#4588).
		if req.Type == "neighbor" || strings.HasPrefix(req.Type, "neighbor:") {
			ip := ""
			if strings.HasPrefix(req.Type, "neighbor:") {
				ip = strings.TrimPrefix(req.Type, "neighbor:")
			}
			if ip != "" && net.ParseIP(ip) == nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid neighbor IP %q", ip)
			}
			output, err := s.frr.GetBGPNeighborDetail(ctx, ip)
			if err != nil {
				return nil, frrStatusErr("", err)
			}
			return &pb.GetBGPStatusResponse{Output: termsafe.SanitizeBlockForDisplay(output)}, nil
		}
		peers, err := s.frr.GetBGPSummary(ctx)
		if err != nil {
			return nil, frrStatusErr("", err)
		}
		fmt.Fprintf(&b, "%-20s %-13s %-16s %-8s %-9s %-9s %-11s %-12s %s\n",
			"Neighbor", "AF", "Instance", "AS", "MsgRcvd", "MsgSent", "Up/Down", "State", "PfxRcd")
		for _, p := range peers {
			fmt.Fprintf(&b, "%-20s %-13s %-16s %-8s %-9s %-9s %-11s %-12s %s\n",
				termsafe.SanitizeRowForDisplay(
					p.Neighbor, p.AddressFamily, p.Instance, p.AS, p.MsgRcvd, p.MsgSent, p.UpDown, p.State, p.PfxRcd)...)
		}
	}
	return &pb.GetBGPStatusResponse{Output: termsafe.SanitizeBlockForDisplay(b.String())}, nil
}

// configuredProtocolVRFs mirrors pkg/cli's VRF discovery (#20553): returns
// whether the default instance has BGP (forBGP=true) or OSPF (forBGP=false)
// configured plus the sorted non-forwarding routing-instance names with that
// protocol configured. If neither default nor any VRF is configured (e.g.
// unit tests without an active config), includeDefault defaults to true so
// default-VRF callers keep their historical behavior.
func (s *Server) configuredProtocolVRFs(forBGP bool) (includeDefault bool, vrfs []string) {
	if s == nil || s.store == nil {
		return true, nil
	}
	cfg := s.store.ActiveConfig()
	if cfg == nil {
		return true, nil
	}
	if forBGP {
		includeDefault = cfg.Protocols.BGP != nil
	} else {
		includeDefault = cfg.Protocols.OSPF != nil
	}
	seen := make(map[string]bool)
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" || ri.InstanceType == "forwarding" || seen[ri.Name] {
			continue
		}
		if (forBGP && ri.BGP != nil) || (!forBGP && ri.OSPF != nil) {
			seen[ri.Name] = true
			vrfs = append(vrfs, ri.Name)
		}
	}
	sort.Strings(vrfs)
	if !includeDefault && len(vrfs) == 0 {
		includeDefault = true
	}
	return includeDefault, vrfs
}

// clearBGPSoft soft-clears BGP sessions across the default instance (when
// configured) and every configured BGP routing-instance VRF via
// s.frr.ClearBGPSoft, failing on vtysh process errors or '%'-prefixed
// warnings (#20553).
func (s *Server) clearBGPSoft(ctx context.Context) (*pb.SystemActionResponse, error) {
	includeDefault, bgpVRFs := s.configuredProtocolVRFs(true)
	res, err := s.frr.ClearBGPSoft(ctx, includeDefault, bgpVRFs)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%s", termsafe.SanitizeForDisplay(err.Error()))
	}
	summary := "BGP sessions cleared (soft reset)"
	if !(len(res.Cleared) == 1 && res.Cleared[0] == "default") {
		summary = fmt.Sprintf("BGP sessions cleared (soft reset: %s)", strings.Join(res.Cleared, ", "))
	}
	if res.Output != "" {
		out := strings.TrimRight(termsafe.SanitizeBlockForDisplay(res.Output), "\n")
		if out != "" {
			return &pb.SystemActionResponse{Message: out + "\n" + summary}, nil
		}
	}
	return &pb.SystemActionResponse{Message: summary}, nil
}

type ospfMultiQueryError struct {
	msg     string
	allBusy bool
	causes  []error
}

func (e *ospfMultiQueryError) Error() string { return e.msg }

func (e *ospfMultiQueryError) Unwrap() []error {
	if e.allBusy {
		return e.causes
	}
	// When an operational failure accompanies a busy refusal, suppress
	// ErrVtyshBusy from Unwrap so frrStatusErr classifies the mixed failure
	// as codes.Internal instead of ResourceExhausted (#20657).
	var nonBusy []error
	for _, err := range e.causes {
		if !errors.Is(err, frr.ErrVtyshBusy) {
			nonBusy = append(nonBusy, err)
		}
	}
	return nonBusy
}

func joinOSPFQueryErrors(queryErrs []string, rawErrs []error) error {
	if len(rawErrs) == 1 {
		return rawErrs[0]
	}
	allBusy := len(rawErrs) > 0
	for _, err := range rawErrs {
		if !errors.Is(err, frr.ErrVtyshBusy) {
			allBusy = false
			break
		}
	}
	return &ospfMultiQueryError{
		msg:     fmt.Sprintf("OSPF neighbors: %s", strings.Join(queryErrs, "; ")),
		allBusy: allBusy,
		causes:  rawErrs,
	}
}

func (s *Server) getOSPFStatusNeighbors(ctx context.Context) (string, error) {
	includeDefault, ospfVRFs := s.configuredProtocolVRFs(false)
	var neighbors []frr.OSPFNeighbor
	var queryErrs []string
	var rawErrs []error
	if includeDefault {
		n, err := s.frr.GetOSPFNeighbors(ctx)
		if err != nil {
			rawErrs = append(rawErrs, err)
			queryErrs = append(queryErrs, fmt.Sprintf("default: %v", err))
		} else {
			neighbors = append(neighbors, n...)
		}
	}
	for _, vrf := range ospfVRFs {
		n, err := s.frr.GetOSPFNeighborsVRF(ctx, vrf)
		if err != nil {
			rawErrs = append(rawErrs, err)
			queryErrs = append(queryErrs, fmt.Sprintf("%s: %v", vrf, err))
			continue
		}
		neighbors = append(neighbors, n...)
	}
	if len(neighbors) == 0 && len(queryErrs) > 0 {
		return "", joinOSPFQueryErrors(queryErrs, rawErrs)
	}

	showInstance := len(ospfVRFs) > 0
	if !showInstance {
		for _, n := range neighbors {
			if n.Instance != "" {
				showInstance = true
				break
			}
		}
	}

	var b strings.Builder
	if showInstance {
		if len(neighbors) > 0 {
			fmt.Fprintf(&b, "%-18s %-14s %-10s %-16s %-18s %s\n",
				"Neighbor ID", "Instance", "Priority", "State", "Address", "Interface")
			for _, n := range neighbors {
				inst := n.Instance
				if inst == "" {
					inst = "default"
				}
				fmt.Fprintf(&b, "%-18s %-14s %-10s %-16s %-18s %s\n",
					termsafe.SanitizeRowForDisplay(
						n.NeighborID, inst, n.Priority, n.State, n.Address, n.Interface)...)
			}
		}
	} else {
		for _, n := range neighbors {
			fmt.Fprintf(&b, "%-18s %-10s %-16s %-18s %s\n",
				termsafe.SanitizeRowForDisplay(
					n.NeighborID, n.Priority, n.State, n.Address, n.Interface)...)
		}
	}
	if len(queryErrs) > 0 {
		fmt.Fprintf(&b, "warning: partial OSPF neighbor display (%s)\n",
			termsafe.SanitizeForDisplay(strings.Join(queryErrs, "; ")))
	}
	return b.String(), nil
}

func (s *Server) getBGPStatusRoutes(ctx context.Context) (*pb.GetBGPStatusResponse, error) {
	release, err := grpcBGPStreamLimiter.Acquire()
	if err != nil {
		return nil, status.Errorf(codes.ResourceExhausted, "BGP route stream admission refused: %v", err)
	}
	defer release()

	streamCtx, cancel := context.WithTimeout(ctx, bgpGRPCStreamBudget)
	defer cancel()
	if err := streamCtx.Err(); err != nil {
		return nil, frrStatusErr("", err)
	}

	includeDefault, bgpVRFs := s.configuredProtocolVRFs(true)
	showInstance := len(bgpVRFs) > 0

	vrfTargets := make([]string, 0, len(bgpVRFs)+1)
	if includeDefault {
		vrfTargets = append(vrfTargets, "")
	}
	vrfTargets = append(vrfTargets, bgpVRFs...)

	notice := fmt.Sprintf("... table truncated at %d routes or %d response bytes; use the CLI 'show route protocol bgp' for the full table\n",
		maxGRPCRoutes, maxGRPCBGPOutputBytes)
	// Reserve a fixed budget for a partial-display warning when multiple VRFs
	// are queried so len(resp.Output) <= maxGRPCBGPOutputBytes always holds
	// even if one VRF fails while another fills the byte cap (#20553).
	warnReserve := 0
	if len(vrfTargets) > 1 {
		warnReserve = maxGRPCBGPPartialWarnBytes
	}
	bodyLimit := maxGRPCBGPOutputBytes - len(notice) - warnReserve
	instanceHeader := fmt.Sprintf("%-14s %-24s %-20s %s\n", "Instance", "Network", "Next-hop", "Path")

	var b strings.Builder
	b.Grow(64 << 10)
	emitted := 0
	headerWritten := false
	routeTruncated := false
	byteTruncated := false

	emitRoute := func(r frr.BGPRoute) error {
		if emitted >= maxGRPCRoutes {
			routeTruncated = true
			return errGRPCBGPOutputLimit
		}
		if showInstance {
			headerBytes := 0
			if !headerWritten {
				headerBytes = len(instanceHeader)
			}
			inst := r.Instance
			if inst == "" {
				inst = "default"
			}
			cells := termsafe.SanitizeRowForDisplay(inst, r.Network, r.NextHop, r.Path)
			instWidth := len(cells[0].(string))
			if instWidth < 14 {
				instWidth = 14
			}
			networkWidth := len(cells[1].(string))
			if networkWidth < 24 {
				networkWidth = 24
			}
			nextHopWidth := len(cells[2].(string))
			if nextHopWidth < 20 {
				nextHopWidth = 20
			}
			lineBytes := instWidth + networkWidth + nextHopWidth + len(cells[3].(string)) + 4
			if b.Len()+headerBytes+lineBytes > bodyLimit {
				byteTruncated = true
				return errGRPCBGPOutputLimit
			}
			if !headerWritten {
				b.WriteString(instanceHeader)
				headerWritten = true
			}
			fmt.Fprintf(&b, "%-14s %-24s %-20s %s\n", cells...)
		} else {
			cells := termsafe.SanitizeRowForDisplay(r.Network, r.NextHop, r.Path)
			networkWidth := len(cells[0].(string))
			if networkWidth < 24 {
				networkWidth = 24
			}
			nextHopWidth := len(cells[1].(string))
			if nextHopWidth < 20 {
				nextHopWidth = 20
			}
			// Include the two separators and trailing newline. Byte lengths may
			// overestimate Unicode display width, which only truncates earlier.
			lineBytes := networkWidth + nextHopWidth + len(cells[2].(string)) + 3
			if b.Len()+lineBytes > bodyLimit {
				byteTruncated = true
				return errGRPCBGPOutputLimit
			}
			fmt.Fprintf(&b, "%-24s %-20s %s\n", cells...)
		}
		emitted++
		return nil
	}

	var queryErrs []string
	var firstErr error

	for _, vrf := range vrfTargets {
		if routeTruncated || byteTruncated {
			break
		}
		remaining := maxGRPCRoutes - emitted
		if remaining <= 0 {
			// Pass 1 (never 0, which StreamBGPRoutesVRF treats as unbounded):
			// if this VRF has any route, emitRoute immediately returns
			// errGRPCBGPOutputLimit and stops vtysh; if empty, it finishes
			// cleanly without marking truncated (#20553).
			remaining = 1
		}
		vrfTrunc, err := s.frr.StreamBGPRoutesVRF(streamCtx, vrf, remaining, emitRoute)
		if errors.Is(err, errGRPCBGPOutputLimit) {
			err = nil
			routeTruncated = true
		} else if vrfTrunc {
			routeTruncated = true
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			label := vrf
			if label == "" {
				label = "default"
			}
			queryErrs = append(queryErrs, fmt.Sprintf("%s: %v", label, err))
		}
	}

	if emitted == 0 && len(queryErrs) > 0 {
		if len(queryErrs) == 1 {
			return nil, frrStatusErr("", firstErr)
		}
		return nil, frrStatusErr("", fmt.Errorf("BGP routes: %s", strings.Join(queryErrs, "; ")))
	}
	if routeTruncated || byteTruncated {
		b.WriteString(notice)
	}
	if len(queryErrs) > 0 {
		appendBoundedPartialBGPWarn(&b, queryErrs, maxGRPCBGPOutputBytes)
	}
	return &pb.GetBGPStatusResponse{Output: termsafe.SanitizeBlockForDisplay(b.String())}, nil
}

// appendBoundedPartialBGPWarn appends a sanitized partial-display warning to b
// without ever allowing b.Len() to exceed maxBytes (#20553).
func appendBoundedPartialBGPWarn(b *strings.Builder, queryErrs []string, maxBytes int) {
	avail := maxBytes - b.Len()
	if avail <= 0 {
		return
	}
	const prefix = "warning: partial BGP route display ("
	const suffix = ")\n"
	const ellipsis = "..."
	sanitized := termsafe.SanitizeForDisplay(strings.Join(queryErrs, "; "))
	if len(prefix)+len(sanitized)+len(suffix) <= avail {
		b.WriteString(prefix)
		b.WriteString(sanitized)
		b.WriteString(suffix)
		return
	}
	maxDetail := avail - len(prefix) - len(ellipsis) - len(suffix)
	if maxDetail > 0 {
		cut := maxDetail
		for cut > 0 && !utf8.RuneStart(sanitized[cut]) {
			cut--
		}
		b.WriteString(prefix)
		b.WriteString(sanitized[:cut])
		b.WriteString(ellipsis)
		b.WriteString(suffix)
		return
	}
	const shortWarn = "warning: partial BGP route display\n"
	if len(shortWarn) <= avail {
		b.WriteString(shortWarn)
	}
}

func (s *Server) GetRIPStatus(ctx context.Context, _ *pb.GetRIPStatusRequest) (*pb.GetRIPStatusResponse, error) {
	if s.frr == nil {
		return &pb.GetRIPStatusResponse{Output: "FRR not available"}, nil
	}
	routes, err := s.frr.GetRIPRoutes(ctx)
	if err != nil {
		return nil, frrStatusErr("", err)
	}
	var b strings.Builder
	if len(routes) == 0 {
		b.WriteString("No RIP routes\n")
	} else {
		hasInterface := false
		for _, r := range routes {
			if r.Interface != "" {
				hasInterface = true
				break
			}
		}
		if hasInterface {
			fmt.Fprintf(&b, "  %-20s %-18s %-8s %-18s %s\n", "Network", "Next Hop", "Metric", "From", "Interface")
			for _, r := range routes {
				fmt.Fprintf(&b, "  %-20s %-18s %-8s %-18s %s\n",
					termsafe.SanitizeRowForDisplay(r.Network, r.NextHop, r.Metric, r.From, r.Interface)...)
			}
		} else {
			fmt.Fprintf(&b, "  %-20s %-18s %-8s %s\n", "Network", "Next Hop", "Metric", "From")
			for _, r := range routes {
				fmt.Fprintf(&b, "  %-20s %-18s %-8s %s\n",
					termsafe.SanitizeRowForDisplay(r.Network, r.NextHop, r.Metric, r.From)...)
			}
		}
	}
	return &pb.GetRIPStatusResponse{Output: b.String()}, nil
}

func (s *Server) GetISISStatus(ctx context.Context, req *pb.GetISISStatusRequest) (*pb.GetISISStatusResponse, error) {
	if s.frr == nil {
		return &pb.GetISISStatusResponse{Output: "FRR not available"}, nil
	}
	var b strings.Builder
	switch req.Type {
	case "adjacency-detail":
		output, err := s.frr.GetISISAdjacencyDetail(ctx)
		if err != nil {
			return nil, frrStatusErr("", err)
		}
		b.WriteString(output)
	case "routes":
		output, err := s.frr.GetISISRoutes(ctx)
		if err != nil {
			return nil, frrStatusErr("", err)
		}
		b.WriteString(output)
	case "database":
		output, err := s.frr.GetISISDatabase(ctx)
		if err != nil {
			return nil, frrStatusErr("", err)
		}
		b.WriteString(output)
	default:
		adjs, err := s.frr.GetISISAdjacency(ctx)
		if err != nil {
			return nil, frrStatusErr("", err)
		}
		if len(adjs) == 0 {
			b.WriteString("No IS-IS adjacencies\n")
		} else {
			fmt.Fprintf(&b, "  %-20s %-14s %-10s %-10s %s\n",
				"System ID", "Interface", "Level", "State", "Hold Time")
			for _, a := range adjs {
				// #7430: an unparseable row is REPORTED, not dropped. A dropped row is
				// indistinguishable from "no such adjacency" to an operator debugging a
				// missing neighbour, and points at the wrong problem. Rendering it with
				// empty derived fields would report a neighbour in state "" — quieter
				// than column-forgery but still false — so the raw line is shown under a
				// single heading instead of split across the parsed columns.
				//
				// Raw is peer-influenced text and goes through termsafe exactly as the
				// parsed cells do (#6468).
				if a.Malformed {
					fmt.Fprintf(&b, "  %s\n",
						termsafe.SanitizeForDisplay("<unparseable IS-IS neighbor row: "+a.Raw+">"))
					continue
				}
				fmt.Fprintf(&b, "  %-20s %-14s %-10s %-10s %s\n",
					termsafe.SanitizeRowForDisplay(
						a.SystemID, a.Interface, a.Level, a.State, a.HoldTime)...)
			}
		}
	}
	return &pb.GetISISStatusResponse{Output: termsafe.SanitizeBlockForDisplay(b.String())}, nil
}

func (s *Server) GetIPsecSA(_ context.Context, _ *pb.GetIPsecSARequest) (*pb.GetIPsecSAResponse, error) {
	if s.ipsec == nil {
		return &pb.GetIPsecSAResponse{Output: "IPsec not available"}, nil
	}
	sas, err := s.ipsec.GetSAStatus()
	if err != nil {
		return nil, frrStatusErr("", err)
	}
	var b strings.Builder
	for _, sa := range sas {
		fmt.Fprintf(&b, "SA: %s  State: %s", sa.Name, sa.State)
		if sa.LocalAddr != "" {
			fmt.Fprintf(&b, "  Local: %s", sa.LocalAddr)
		}
		if sa.RemoteAddr != "" {
			fmt.Fprintf(&b, "  Remote: %s", sa.RemoteAddr)
		}
		b.WriteString("\n")
	}
	return &pb.GetIPsecSAResponse{Output: b.String()}, nil
}
