package grpcapi

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/diagcmd"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/termsafe"
)

// sessionEgressKey is config.SessionIfaceKey (#16065): the derivation
// is shared with the CLI, REST and daemon tables so no surface can
// resolve a unit's device differently.
type sessionEgressKey = config.SessionIfaceKey

// sessionWalkLimiter is the aggregate concurrency bound for the gRPC
// session-table walk paths (GetSessions list, GetSessionSummary,
// GetZonePairSummary, the ShowText "sessions-top:*" scan in
// server_show_flow.go, and the ClearSessions clear — both its clear-all and
// filtered full-table walks, #5779). It aliases the
// process-wide diagcmd.SessionWalkLimiter — the SAME instance the REST
// session list/summary/zone-pair handlers use (pkg/api/sessions.go) — so a
// session scan admitted over gRPC and one admitted over REST draw from one
// aggregate MaxConcurrentSessionWalks budget. Before #5708 the gRPC scans had
// NO admission bound, so a gRPC caller could issue unbounded full v4+v6
// conntrack-table walks (each holding per-bucket BPF-map locks against the
// live session-sync path), bypassing the REST gate — a CPU/contention DoS
// (codex-review-182 M35). Acquire is fail-fast; over-cap gRPC scans return
// codes.ResourceExhausted (the gRPC analog of the REST HTTP 429, matching the
// diagnostic ping/traceroute handlers, #5057). A package var so a test can
// swap in a fresh small-capacity limiter.
var sessionWalkLimiter = diagcmd.SessionWalkLimiter

// remoteWalkLimiter is the peer-directed budget (#7294 item 3). Aliased here
// beside sessionWalkLimiter so a test can substitute either independently,
// which is what the both-directions independence assertions need.
var remoteWalkLimiter = diagcmd.RemoteWalkLimiter

func (s *Server) GetSessions(ctx context.Context, req *pb.GetSessionsRequest) (*pb.GetSessionsResponse, error) {
	if s.dp == nil || !s.dp.IsLoaded() {
		return nil, status.Error(codes.Unavailable, "dataplane not loaded")
	}

	// Admission bound (#5708, codex-review-182 M35): GetSessions drives a full
	// v4+v6 conntrack-table walk (both the cursor and legacy paths below, plus
	// the peer fan-out) that contends with the live dataplane session-sync path
	// for per-bucket BPF-map locks. Acquire a slot fail-fast BEFORE the walk so
	// a concurrent gRPC scrape flood is rejected with ResourceExhausted rather
	// than each driving its own simultaneous walk. The limiter is SHARED with
	// the REST session scans, so a mix of REST+gRPC callers cannot collectively
	// exceed the aggregate bound. Release on every exit path via defer.
	//
	// #5880: use the request-graph-aware AcquireCtx so a REST list/summary
	// handler that already holds a slot and delegates to this RPC IN-PROCESS
	// (carrying the admission lease on ctx) REUSES that slot instead of
	// re-acquiring the same limiter and self-rejecting its own include_peer
	// fan-out at capacity. A direct external gRPC call carries no lease and
	// acquires exactly one slot as before.
	release, _, err := sessionWalkLimiter.AcquireCtx(ctx)
	if err != nil {
		return nil, status.Error(codes.ResourceExhausted,
			"session scan concurrency limit reached; retry shortly")
	}
	defer release()
	// #9041: publish the local slot so the peer fan-out can hand off to the
	// REMOTE budget before the RTT instead of pinning a local scan slot.
	ctx = withLocalWalkRelease(ctx, release)

	// req.Offset is a signed int32; a negative value made the legacy
	// path's `idx >= offset` test true for the first row (silently
	// behaving like offset 0) and was ignored entirely by the cursor
	// path. Reject it centrally — BEFORE the PageSize branch — so both
	// the cursor and legacy paths surface bad input as InvalidArgument
	// rather than a full page returned as success (#3439 L2).
	if req.Offset < 0 {
		return nil, status.Errorf(codes.InvalidArgument, "invalid offset %d", req.Offset)
	}

	// #5557: reject a negative page_size for symmetry with Offset above.
	// req.PageSize is a signed int32; a negative value silently fell
	// through the `PageSize > 0` guard below into the legacy limit/offset
	// path — surfacing bad input as a full page returned as success
	// rather than InvalidArgument.
	if req.PageSize < 0 {
		return nil, status.Errorf(codes.InvalidArgument, "invalid page_size %d", req.PageSize)
	}

	// #5557: reject a negative limit for symmetry with Offset and PageSize.
	// req.Limit is a signed int32 consumed only by the legacy path, where
	// `limit <= 0` collapses to the default page of 100 — so a NEGATIVE limit
	// silently behaved like the default rather than surfacing bad input.
	// limit == 0 is preserved as the legitimate default-100 sentinel; only a
	// strictly negative limit is an error.
	if req.Limit < 0 {
		return nil, status.Errorf(codes.InvalidArgument, "invalid limit %d", req.Limit)
	}

	// #8629: both pagination paths are converted HERE rather than at their
	// five interior returns, for the reason rpcStatus documents — a boundary
	// conversion covers every current return and every future one, where a
	// sweep leaves the next added return bare. An error that already carries a
	// status (the InvalidArgument checks above, and the cursor path's own)
	// passes through untouched.
	if req.PageSize > 0 {
		resp, err := s.getSessionsCursor(ctx, req)
		return resp, rpcStatus(err)
	}

	// Legacy limit/offset path (backward compatible).
	resp, err := s.getSessionsLegacy(ctx, req)
	return resp, rpcStatus(err)
}

// sessionHAActive derives HaActive from the session's owning data RG
// (#15236 A52-03), not RG0. ok=false means ownership is unknown and the
// caller must not stamp a guessed Active/Backup onto the entry.
func (s *Server) sessionHAActive(inIf, outIf string, inZone, outZone uint16, zoneNames map[uint16]string) (bool, bool) {
	if s.cluster == nil {
		return true, true // standalone default
	}
	var cfg *config.Config
	if s.store != nil {
		cfg = s.store.ActiveConfig()
	}
	state := config.SessionHAState(cfg, inIf, outIf, inZone, outZone, zoneNames, func(rg int) (bool, bool) {
		return s.cluster.LocalGroupPrimary(rg)
	})
	switch state {
	case "Active":
		return true, true
	case "Backup":
		return false, true
	default:
		return false, false
	}
}

// stampSessionHAState sets HaActive/HaState from sessionHAActive (#16697).
// Unknown ownership stamps HaState="unknown" and HaActive=false (retained
// bool for compat); renderers must prefer HaState. Standalone (no cluster)
// is Active/known.
func (s *Server) stampSessionHAState(se *pb.SessionEntry, inZone, outZone uint16, zoneNames map[uint16]string) {
	if active, known := s.sessionHAActive(se.IngressInterface, se.EgressInterface, inZone, outZone, zoneNames); known {
		se.HaActive = active
		if active {
			se.HaState = "Active"
		} else {
			se.HaState = "Backup"
		}
	} else {
		se.HaActive = false
		se.HaState = "unknown"
	}
}

func haStateFromActive(active bool) string {
	if active {
		return "Active"
	}
	return "Backup"
}

// getSessionsCursor implements cursor-based pagination.
// It iterates only up to page_size matching entries, skips enrichment when
// no_enrich is set, and computes the exact Total with a cancellation-sampled
// count-only scan shared by the filtered and unfiltered cases.
//
// If the cursor key encoded in page_token (or a live mid-walk anchor) has
// expired from the BPF hash map, IterateSessions[V6]From returns
// dataplane.ErrSessionCursorExpired rather than silently restarting from
// bucket 0; getSessionsCursor maps that sentinel to codes.FailedPrecondition
// so callers restart pagination instead of receiving duplicate rows or looping
// indefinitely (#19275).
//
// The cursor-iteration provider interface (sessionCursorIterator)
// lives in runtime.go alongside grpcRuntime and the userspace
// provider probes; we fall through to the legacy full-table scan
// when the underlying dataplane does not satisfy it.
func (s *Server) getSessionsCursor(ctx context.Context, req *pb.GetSessionsRequest) (*pb.GetSessionsResponse, error) {
	iterDP, ok := s.dpProbe().(sessionCursorIterator)
	if !ok {
		// Dataplane doesn't support cursor iteration; fall back to legacy.
		return s.getSessionsLegacy(ctx, req)
	}

	pageSize := int(req.PageSize)
	if pageSize > 10000 {
		pageSize = 10000
	}

	filter := s.buildSessionFilter(req)
	if err := filter.validate(); err != nil {
		return nil, err
	}
	noEnrich := req.NoEnrich

	now := monotonicSeconds()
	all := make([]*pb.SessionEntry, 0, pageSize)

	// #15236 (A52-03): HaActive is computed per session below.

	// Parse page_token to determine where to resume.
	startV4 := true  // iterate v4 sessions
	startV6 := false // iterate v6 after v4
	var cursorV4 *dataplane.SessionKey
	var cursorV6 *dataplane.SessionKeyV6

	if req.PageToken != "" {
		kind, keyBytes, err := parsePageToken(req.PageToken)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid page_token: %v", err)
		}
		switch kind {
		case "v4":
			k, err := decodeSessionKeyV4(keyBytes)
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid v4 page_token: %v", err)
			}
			cursorV4 = &k
		case "v6start":
			startV4 = false
			startV6 = true
		case "v6":
			startV4 = false
			startV6 = true
			k, err := decodeSessionKeyV6(keyBytes)
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid v6 page_token: %v", err)
			}
			cursorV6 = &k
		}
	}

	var lastV4Key dataplane.SessionKey
	var lastV6Key dataplane.SessionKeyV6
	v4Exhausted := !startV4
	v6Exhausted := true // set to false when we start v6

	// Phase 1: iterate v4 sessions from cursor.
	//
	// The adapter's cursor delegation can return
	// dpuserspace.ErrCursorIterationUnsupported when the embedded
	// dataplane is nil or does not implement cursor iteration
	// (test/edge configurations only — production
	// LegacyDataPlaneAdapter wraps a *dataplane.Manager which does
	// implement it). Detecting that sentinel and falling back to
	// the legacy offset/limit pagination preserves the master/
	// pre-#1516 user-visible behavior in those edge cases instead
	// of surfacing a codes.Internal to the client.
	cancelled := newSessionWalkCancelSampler(ctx, sessionWalkCancelInterval9060)
	if startV4 {
		if err := iterDP.IterateSessionsFrom(cursorV4, func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
			if cancelled() {
				return false
			}
			if len(all) >= pageSize {
				return false // page full
			}
			if !filter.matchV4(key, val) {
				return true
			}
			if !noEnrich {
				if rev, err := s.dp.GetSessionV4(val.ReverseKey); err == nil {
					val.RevPackets += rev.RevPackets
					val.RevBytes += rev.RevBytes
					val.FwdPackets += rev.FwdPackets
					val.FwdBytes += rev.FwdBytes
				}
			}
			se := sessionEntryV4(key, val, now, filter.zoneNames, filter.policyNames, filter.zoneIfaces, filter.egressIfaces, true)
			s.stampSessionHAState(se, val.IngressZone, val.EgressZone, filter.zoneNames)
			if !noEnrich {
				se.Application = appid.ResolveSessionNameWithIndex(filter.appNames, filter.cfg, filter.appFallback, key.Protocol, ntohs(key.SrcPort), ntohs(key.DstPort), val.AppID)
			}
			all = append(all, se)
			lastV4Key = key
			return true
		}); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, status.FromContextError(ctxErr).Err()
			}
			if errors.Is(err, dpuserspace.ErrCursorIterationUnsupported) {
				return s.getSessionsLegacy(ctx, req)
			}
			if errors.Is(err, dataplane.ErrSessionCursorExpired) {
				return nil, status.Errorf(codes.FailedPrecondition, "v4 session page_token cursor expired; restart pagination: %v", err)
			}
			return nil, status.Errorf(codes.Internal, "v4 session iteration: %v", err)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		if len(all) >= pageSize {
			// Page is full from v4; next page token resumes v4.
			resp := &pb.GetSessionsResponse{
				Sessions:      all,
				NextPageToken: encodePageTokenV4(lastV4Key),
			}
			if err := s.setSessionsTotal(ctx, resp, filter); err != nil {
				return nil, err
			}
			s.setSessionsNodeID(resp)
			s.fetchPeerSessions(ctx, req, resp)
			return resp, nil
		}
		v4Exhausted = true
		startV6 = true
	}

	// Phase 2: iterate v6 sessions.
	if startV6 {
		v6Exhausted = false
		if err := iterDP.IterateSessionsV6From(cursorV6, func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
			if cancelled() {
				return false
			}
			if len(all) >= pageSize {
				return false
			}
			if !filter.matchV6(key, val) {
				return true
			}
			if !noEnrich {
				if rev, err := s.dp.GetSessionV6(val.ReverseKey); err == nil {
					val.RevPackets += rev.RevPackets
					val.RevBytes += rev.RevBytes
					val.FwdPackets += rev.FwdPackets
					val.FwdBytes += rev.FwdBytes
				}
			}
			se := sessionEntryV6(key, val, now, filter.zoneNames, filter.policyNames, filter.zoneIfaces, filter.egressIfaces, true)
			s.stampSessionHAState(se, val.IngressZone, val.EgressZone, filter.zoneNames)
			if !noEnrich {
				se.Application = appid.ResolveSessionNameWithIndex(filter.appNames, filter.cfg, filter.appFallback, key.Protocol, ntohs(key.SrcPort), ntohs(key.DstPort), val.AppID)
			}
			all = append(all, se)
			lastV6Key = key
			return true
		}); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, status.FromContextError(ctxErr).Err()
			}
			if errors.Is(err, dpuserspace.ErrCursorIterationUnsupported) {
				return s.getSessionsLegacy(ctx, req)
			}
			if errors.Is(err, dataplane.ErrSessionCursorExpired) {
				return nil, status.Errorf(codes.FailedPrecondition, "v6 session page_token cursor expired; restart pagination: %v", err)
			}
			return nil, status.Errorf(codes.Internal, "v6 session iteration: %v", err)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		if len(all) >= pageSize {
			resp := &pb.GetSessionsResponse{
				Sessions:      all,
				NextPageToken: encodePageTokenV6(lastV6Key),
			}
			if err := s.setSessionsTotal(ctx, resp, filter); err != nil {
				return nil, err
			}
			s.setSessionsNodeID(resp)
			s.fetchPeerSessions(ctx, req, resp)
			return resp, nil
		}
		v6Exhausted = true
	}

	// Both v4 and v6 are exhausted — last page.
	_ = v4Exhausted
	_ = v6Exhausted
	resp := &pb.GetSessionsResponse{
		Sessions: all,
		// NextPageToken is empty — no more data.
	}
	if err := s.setSessionsTotal(ctx, resp, filter); err != nil {
		return nil, err
	}
	s.setSessionsNodeID(resp)
	s.fetchPeerSessions(ctx, req, resp)
	return resp, nil
}

// setSessionsTotal sets the Total field on the response to the exact count
// of filter-matching sessions.
//
// The count is a cancellation-sampled count-only scan — no reverse-entry
// merge, no app resolution, no allocation — shared by the filtered and
// unfiltered cases (#5034 / C175-HC-073, #12180). matchV4/matchV6 already
// skip reverse entries, so the count is forward-only, matching the legacy
// path's idx total. A filtered session view — including a cluster peer's
// session detail — now reports a meaningful "Total sessions" count rather
// than a negative sentinel.
//
// The unfiltered case deliberately does NOT use SessionCount(): that call
// walks both maps with no cancellation hook, so every unfiltered cursor page
// would pay a full v4+v6 walk under a shared scan slot even after the caller
// cancelled (#12180 F1). The sampled walk below stops at the next sampling
// point instead.
//
// An iterator error is propagated (codes.Internal) so a partial count
// fails the RPC rather than surfacing as a successful under-count, matching
// the #2469 discipline for the page-iteration scans above.
// Cancellation aborts a partial count and skips the second full-table walk.
func (s *Server) setSessionsTotal(ctx context.Context, resp *pb.GetSessionsResponse, f *sessionFilter) error {
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	total := 0
	cancelled := newSessionWalkCancelSampler(ctx, sessionWalkCancelInterval9060)
	if err := s.dp.IterateSessions(func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
		if cancelled() {
			return false
		}
		if f.matchV4(key, val) {
			total++
		}
		return true
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return status.FromContextError(ctxErr).Err()
		}
		return status.Errorf(codes.Internal, "v4 session count: %v", err)
	}
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if err := s.dp.IterateSessionsV6(func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
		if cancelled() {
			return false
		}
		if f.matchV6(key, val) {
			total++
		}
		return true
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return status.FromContextError(ctxErr).Err()
		}
		return status.Errorf(codes.Internal, "v6 session count: %v", err)
	}
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	resp.Total = clampInt32(int64(total))
	return nil
}

func (s *Server) setSessionsNodeID(resp *pb.GetSessionsResponse) {
	if s.cluster != nil {
		resp.NodeId = int32(s.cluster.NodeID())
	}
}

// sessionFilter holds pre-computed filter state for session iteration.
type sessionFilter struct {
	zoneFilter       uint32   // full u32 StableZoneID (0 = wildcard; #19351)
	zoneAmbiguous16  bool     // low-16 collision with another surviving zone or wireID == 0
	zoneTargetIfaces []string // bound interfaces of exact target zone for low-16 disambiguation
	proto            uint8
	hasProto         bool
	srcNet           *net.IPNet
	dstNet           *net.IPNet
	srcPort          uint16
	dstPort          uint16
	natOnly          bool
	appFilter        string
	ifaceFilter      string
	snatPool         string       // source-nat-pool filter: pool name ("" = off)
	snatPoolNets     []*net.IPNet // resolved pool address set
	snatPoolOK       bool         // pool name resolved to a configured source pool
	inputErr         error        // invalid filter input (bad prefix/port) — must fail the RPC
	cfg              *config.Config
	appFallback      *appid.FallbackIndex
	zoneNames        map[uint16]string
	// zoneIfaces holds EVERY interface bound to a zone, not just the first
	// (#6960). The single-value form was the pre-#4792 approximation: a
	// session ingressing (or, via the egress zone fallback, egressing) on
	// the 2nd+ interface of a multi-interface zone reported the zone's
	// FIRST interface, so `clear security flow session interface <first>`
	// from the remote `cli` tore down sessions on every SIBLING interface
	// of that zone.
	zoneIfaces   map[uint16][]string
	egressIfaces map[sessionEgressKey]string
	// ambiguousKeys: keys config.SessionIfaceTableFor REFUSED (shared
	// device, e.g. wg0.0/wg0.1). A filter-matching row whose identity
	// is refused narrows to parent-named candidates instead of
	// broadening to the zone (#16065, see resolveSessionIngressIfaces).
	ambiguousKeys map[sessionEgressKey]struct{}
	policyNames   map[uint32]string
	appNames      map[config.AssignedAppID]string
	hasFilters    bool // true if any filter narrows results
}

// parseSessionPrefix parses an operator prefix filter — a CIDR or a
// bare IP (bare IPs become host networks).
func parseSessionPrefix(prefix string) (*net.IPNet, error) {
	cidr := prefix
	if !strings.Contains(cidr, "/") {
		if strings.Contains(cidr, ":") {
			cidr += "/128"
		} else {
			cidr += "/32"
		}
	}
	_, n, err := net.ParseCIDR(cidr)
	return n, err
}

// setInputErr records the first invalid-input error.
func (f *sessionFilter) setInputErr(err error) {
	if f.inputErr == nil {
		f.inputErr = err
	}
}

// validate reports operator-input errors that must fail the RPC rather
// than silently match nothing (or, worse for clear paths, match
// everything).
func (f *sessionFilter) validate() error {
	if f.inputErr != nil {
		return f.inputErr
	}
	if f.snatPool != "" && !f.snatPoolOK {
		return status.Errorf(codes.InvalidArgument, "source NAT pool %q not found", f.snatPool)
	}
	return nil
}

// ProtocolNumberLenient equals the strict ProtocolNumber for current tables
// (#3393 closed the last gap, ipv6=41) and remains the stable filter seam.
func (s *Server) buildSessionFilter(req *pb.GetSessionsRequest) *sessionFilter {
	f := &sessionFilter{
		srcPort: uint16(req.SourcePort),
		dstPort: uint16(req.DestinationPort),
		// NOTE: every invalid-input branch below must set f.inputErr
		// instead of silently zeroing the predicate. The clear path
		// shares this matcher: a request like source_port=65536 or
		// source_prefix=10.0.0.300 carries a non-empty filter (so the
		// clear-all guard is bypassed) but a zeroed predicate would
		// match EVERY session — a filtered clear degrading to
		// clear-all (Codex r2 Critical).
		natOnly:       req.NatOnly,
		appFilter:     req.Application,
		ifaceFilter:   req.InterfaceFilter,
		snatPool:      req.SourceNatPool,
		cfg:           s.store.ActiveConfig(),
		zoneNames:     make(map[uint16]string),
		zoneIfaces:    make(map[uint16][]string),
		egressIfaces:  make(map[sessionEgressKey]string),
		ambiguousKeys: make(map[sessionEgressKey]struct{}),
	}
	if f.cfg != nil {
		f.appFallback = appid.NewFallbackIndex(f.cfg)
	}
	protoOK := true
	if req.Protocol != "" {
		f.proto, protoOK = appid.ParseProtocolFilterToken(req.Protocol)
		f.hasProto = protoOK
	}
	cr := s.applyResult()
	var zoneIDs map[string]uint32
	if cr != nil {
		zoneIDs = cr.ZoneIDs
	}
	if req.Zone != 0 {
		// #19351: StableZoneID was widened to u32 in #16557, so real zones
		// exceed 65535. Validate full u32 IDs against surviving zones while
		// still rejecting unknown >65535 values and guarding low-16 collisions
		// and low-16==0 against wildcard/cross-zone matching.
		zr := config.ResolveSessionZoneFilter(req.Zone, zoneIDs, f.cfg)
		if !zr.Valid {
			f.setInputErr(status.Errorf(codes.InvalidArgument, "invalid zone id %d", req.Zone))
		} else {
			f.zoneFilter = zr.FullID
			f.zoneAmbiguous16 = zr.Ambiguous16
			f.zoneTargetIfaces = zr.TargetIfaces
		}
	}
	f.hasFilters = req.Zone != 0 || f.hasProto || req.SourcePrefix != "" ||
		req.DestinationPrefix != "" || f.srcPort != 0 || f.dstPort != 0 ||
		f.natOnly || f.appFilter != "" || f.ifaceFilter != "" || f.snatPool != ""
	if f.snatPool != "" && f.cfg != nil {
		f.snatPoolNets, f.snatPoolOK = config.SourceNATPoolNets(&f.cfg.Security.NAT, f.snatPool)
	}
	if req.SourcePort > 65535 {
		f.setInputErr(status.Errorf(codes.InvalidArgument, "invalid source port %d", req.SourcePort))
	}
	if req.DestinationPort > 65535 {
		f.setInputErr(status.Errorf(codes.InvalidArgument, "invalid destination port %d", req.DestinationPort))
	}
	if req.Protocol != "" && !protoOK {
		f.setInputErr(status.Errorf(codes.InvalidArgument, "invalid protocol %q", req.Protocol))
	}

	// Parse CIDR prefix filters.
	if req.SourcePrefix != "" {
		n, err := parseSessionPrefix(req.SourcePrefix)
		if err != nil {
			f.setInputErr(status.Errorf(codes.InvalidArgument, "invalid source prefix %q", req.SourcePrefix))
		}
		f.srcNet = n
	}
	if req.DestinationPrefix != "" {
		n, err := parseSessionPrefix(req.DestinationPrefix)
		if err != nil {
			f.setInputErr(status.Errorf(codes.InvalidArgument, "invalid destination prefix %q", req.DestinationPrefix))
		}
		f.dstNet = n
	}

	// Build zone/policy/app name maps.
	if cr != nil {
		f.zoneNames = survivorZoneNames16(cr.ZoneIDs, f.cfg)
		f.policyNames = cr.PolicyNames
		f.appNames = cr.AppNames
	}
	if f.cfg != nil && cr != nil {
		for zoneName, zone := range f.cfg.Security.Zones {
			if zone == nil { // #3493: tolerant/HA-sync path can carry a nil zone value
				continue
			}
			if config.ZoneQuarantineExcludedReason(zoneName, f.cfg) != "" {
				continue
			}
			if zid, ok := cr.ZoneIDs[zoneName]; ok && len(zone.Interfaces) > 0 {
				// #6960: keep EVERY bound interface. Collapsing to
				// zone.Interfaces[0] made the ingress arm of the filter
				// independent of the session, so an interface-scoped
				// clear deleted sibling-interface sessions.
				f.zoneIfaces[uint16(zid)] = append(f.zoneIfaces[uint16(zid)], zone.Interfaces...)
			}
		}
		table := buildSessionTable(f.cfg, s.ifindexLookup())
		f.egressIfaces = table.Names
		f.ambiguousKeys = table.Ambiguous
	}
	return f
}

// ifindexLookup returns the netdev-name -> kernel-ifindex resolver used to
// build the session {ifindex, VLAN} -> interface-name table. Tests inject a
// fixed table; a nil field means the real kernel lookup.
func (s *Server) ifindexLookup() func(string) (int, error) {
	if s != nil && s.ifindexByName != nil {
		return s.ifindexByName
	}
	return func(name string) (int, error) {
		link, err := net.InterfaceByName(name)
		if err != nil {
			return 0, err
		}
		return link.Index, nil
	}
}

// buildSessionTable builds the full session table through
// config.SessionIfaceTableFor (#16065): each unit registers both
// {parent/bind ifindex, VID} (the ingress stamp) and {own-device
// ifindex, VID} (child/tunnel egress), and a key two different units
// share (wg0.0/wg0.1 on the one TUN, both VID 0) is refused — absent
// from Names, present in Ambiguous — so a filter matching that
// identity narrows instead of broadening to the zone. BOTH directions
// of the session filter read it (#6960).
func buildSessionTable(cfg *config.Config, lookupIfindex func(string) (int, error)) config.SessionIfaceTable {
	return config.SessionIfaceTableFor(cfg, lookupIfindex)
}

// buildSessionIfaceNames is the Names-only view of buildSessionTable,
// kept for display-only callers.
func buildSessionIfaceNames(cfg *config.Config, lookupIfindex func(string) (int, error)) map[sessionEgressKey]string {
	return buildSessionTable(cfg, lookupIfindex).Names
}

func (f *sessionFilter) matchZone(inZone, outZone uint16, inIfindex uint32, inVlan uint16, fibIfindex uint32, fibVlan uint16) bool {
	if f.zoneFilter == 0 {
		return true
	}
	wireID := uint16(f.zoneFilter)
	if !f.zoneAmbiguous16 && wireID != 0 {
		return inZone == wireID || outZone == wireID
	}
	// #19351: low-16 collision between two surviving zones or wireID == 0.
	// Require corroborated interface ownership in the target zone; fail closed
	// otherwise so colliding zones never cross-match or cross-clear.
	if len(f.zoneTargetIfaces) == 0 {
		return false
	}
	if inZone == wireID && inIfindex != 0 {
		if ifName := f.egressIfaces[sessionEgressKey{Ifindex: inIfindex, VlanID: inVlan}]; ifName != "" &&
			config.ZoneMemberMatchesSessionIface(f.zoneTargetIfaces, ifName) {
			return true
		}
	}
	if outZone == wireID && fibIfindex != 0 {
		if ifName := f.egressIfaces[sessionEgressKey{Ifindex: fibIfindex, VlanID: fibVlan}]; ifName != "" &&
			config.ZoneMemberMatchesSessionIface(f.zoneTargetIfaces, ifName) {
			return true
		}
	}
	return false
}

func (f *sessionFilter) matchV4(key dataplane.SessionKey, val dataplane.SessionValue) bool {
	if val.IsReverse != 0 {
		return false
	}
	if !f.matchZone(val.IngressZone, val.EgressZone, val.IngressIfindex, val.IngressVlanID, val.FibIfindex, val.FibVlanID) {
		return false
	}
	if !appid.ProtoFilterMatches(key.Protocol, f.proto, f.hasProto) {
		return false
	}
	if f.srcNet != nil && !f.srcNet.Contains(net.IP(key.SrcIP[:])) {
		return false
	}
	if f.dstNet != nil && !f.dstNet.Contains(net.IP(key.DstIP[:])) {
		return false
	}
	if f.srcPort != 0 && ntohs(key.SrcPort) != f.srcPort {
		return false
	}
	if f.dstPort != 0 && ntohs(key.DstPort) != f.dstPort {
		return false
	}
	if f.natOnly && val.Flags&(dataplane.SessFlagSNAT|dataplane.SessFlagDNAT) == 0 {
		return false
	}
	if f.appFilter != "" && !appid.SessionMatchesWithIndex(f.appFilter, f.appNames, f.cfg, f.appFallback,
		key.Protocol, ntohs(key.SrcPort), ntohs(key.DstPort), val.AppID) {
		return false
	}
	if f.ifaceFilter != "" {
		inIfs := resolveSessionIngressIfacesAmb(val.IngressIfindex, val.IngressVlanID, val.IngressZone, f.zoneIfaces, f.egressIfaces, f.ambiguousKeys)
		outIfs := resolveSessionEgressIfacesAmb(val.FibIfindex, val.FibVlanID, val.EgressZone, f.zoneIfaces, f.egressIfaces, f.ambiguousKeys)
		if !sessionIfaceMatchesAny(f.ifaceFilter, inIfs) && !sessionIfaceMatchesAny(f.ifaceFilter, outIfs) {
			return false
		}
	}
	if f.snatPool != "" {
		if val.Flags&dataplane.SessFlagSNAT == 0 ||
			!config.IPInNets(val.NATSrcAddr(), f.snatPoolNets) {
			return false
		}
	}
	return true
}

func (f *sessionFilter) matchV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
	if val.IsReverse != 0 {
		return false
	}
	if !f.matchZone(val.IngressZone, val.EgressZone, val.IngressIfindex, val.IngressVlanID, val.FibIfindex, val.FibVlanID) {
		return false
	}
	if !appid.ProtoFilterMatches(key.Protocol, f.proto, f.hasProto) {
		return false
	}
	if f.srcNet != nil && !f.srcNet.Contains(net.IP(key.SrcIP[:])) {
		return false
	}
	if f.dstNet != nil && !f.dstNet.Contains(net.IP(key.DstIP[:])) {
		return false
	}
	if f.srcPort != 0 && ntohs(key.SrcPort) != f.srcPort {
		return false
	}
	if f.dstPort != 0 && ntohs(key.DstPort) != f.dstPort {
		return false
	}
	if f.natOnly && val.Flags&(dataplane.SessFlagSNAT|dataplane.SessFlagDNAT) == 0 {
		return false
	}
	if f.appFilter != "" && !appid.SessionMatchesWithIndex(f.appFilter, f.appNames, f.cfg, f.appFallback,
		key.Protocol, ntohs(key.SrcPort), ntohs(key.DstPort), val.AppID) {
		return false
	}
	if f.ifaceFilter != "" {
		inIfs := resolveSessionIngressIfacesAmb(val.IngressIfindex, val.IngressVlanID, val.IngressZone, f.zoneIfaces, f.egressIfaces, f.ambiguousKeys)
		outIfs := resolveSessionEgressIfacesAmb(val.FibIfindex, val.FibVlanID, val.EgressZone, f.zoneIfaces, f.egressIfaces, f.ambiguousKeys)
		if !sessionIfaceMatchesAny(f.ifaceFilter, inIfs) && !sessionIfaceMatchesAny(f.ifaceFilter, outIfs) {
			return false
		}
	}
	if f.snatPool != "" {
		if val.Flags&dataplane.SessFlagSNAT == 0 ||
			!config.IPInNets(net.IP(val.NATSrcIP[:]), f.snatPoolNets) {
			return false
		}
	}
	return true
}

// fetchPeerSessions fetches sessions from the cluster peer if requested.
func (s *Server) fetchPeerSessions(ctx context.Context, req *pb.GetSessionsRequest, resp *pb.GetSessionsResponse) {
	// #8308: every arm below now RECORDS its outcome. Until the response
	// carried these fields there was nowhere to put one, which is why the
	// session-LIST surface reported no peer outcome at all — the discarded
	// error was downstream of a gap in the message, not the cause of it.
	//
	// The classification matches the summary surfaces exactly
	// (peerAbsentStatus, peerFetchErrorStatus), because a list and a summary
	// disagreeing about the same peer fetch would always be a bug.
	if !req.GetIncludePeer() || s.cluster == nil || !s.cluster.PeerAlive() {
		resp.PeerStatus = s.peerAbsentStatus()
		return
	}
	// When paginating via page_token, suppress peer results — the caller
	// is on a later local page but the peer would return its first page,
	// producing misleading mixed-page responses. Peer sessions should
	// only be fetched on the first page (no token).
	if req.GetPageToken() != "" {
		// NOT_APPLICABLE, not UNREACHABLE: nothing was attempted and nothing
		// failed. This is the one arm where the request itself, rather than
		// the cluster, is why there is no peer data.
		resp.PeerStatus = pb.PeerFetchStatus_PEER_FETCH_STATUS_NOT_APPLICABLE
		return
	}
	// #9041: the local walk is done; everything below is remote. Hand the
	// request off to the remote budget so a slow peer cannot pin a local scan
	// slot for the dial + RPC (up to ~7s).
	ctx, donePeerLeg, err := beginPeerLeg(ctx)
	if err != nil {
		resp.PeerStatus = peerFetchErrorStatus(err)
		resp.PeerError = err.Error()
		return
	}
	defer donePeerLeg()
	conn, err := s.dialPeer(ctx)
	if err != nil {
		slog.Warn("failed to dial peer for sessions", "err", err)
		resp.PeerStatus = peerFetchErrorStatus(err)
		resp.PeerError = err.Error()
		return
	}
	defer conn.Close()
	client := pb.NewBpfrxServiceClient(conn)
	peerCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// Forward all filters but NOT include_peer — prevents recursion.
	peerReq := selectorFromSessions(req)
	peerReq.Limit = req.Limit
	peerReq.Offset = req.Offset
	// Do NOT forward PageToken to peer — tokens encode local BPF map
	// keys and are meaningless on a different node's keyspace. Peer
	// always returns its full (first-page) result set.
	peerReq.PageSize = req.PageSize
	peerReq.NoEnrich = req.NoEnrich
	peerResp, err := client.GetSessions(peerCtx, peerReq)
	if err != nil {
		slog.Warn("failed to fetch peer sessions", "err", err)
		resp.PeerStatus = peerFetchErrorStatus(err)
		resp.PeerError = err.Error()
	} else {
		// #6851/#4626: the peer resolved these policy NAMES itself, so a peer
		// running a pre-#4626 build sent the name of ITS first configured
		// policy for every session carrying the reserved id 0 — host-inbound,
		// fabric, tunnel, and its entire table if IT is in turn syncing from an
		// older node. The #4626 guard covers rows THIS node renders from a raw
		// id; it does not cover a name arriving as DATA. Without this, the
		// misattribution is republished unchanged on every local surface: gRPC
		// clients, the REST `peer` block (sessionListFromPB), and the CLI.
		//
		// Only RESERVED ids are overridden — see PeerSessionPolicyName for why
		// re-resolving an unreserved peer id against the LOCAL map would be a
		// fresh misattribution rather than a fix.
		//
		// This is the choke point for the gRPC and REST surfaces: REST reaches
		// the peer through this same in-process response (writeSessionList
		// reads `pr.GetPeer()`), so guarding here covers both at once.
		//
		// It does NOT cover the on-box interactive CLI (#6851). `pkg/cli`
		// dials the peer daemon itself (session_filter.go dialPeer) and sets no
		// IncludePeer, so it neither passes through here nor triggers the
		// peer's own fan-out. That surface sanitizes at its own ingress —
		// sanitizePeerSessionPolicyNames — for the same reason and via the same
		// dataplane.PeerSessionPolicyName decision. Two call sites, one
		// decision function: a third normalization rule is what would rot.
		// The REMOTE cli binary is not a third case; it sets IncludePeer and
		// arrives here.
		attachPeerSessions(resp, peerResp)
		resp.PeerStatus = pb.PeerFetchStatus_PEER_FETCH_STATUS_OK
	}
}

// attachPeerSessions sanitizes a fan-out response's policy names and attaches
// it (#6851).
//
// The ATTACH lives inside the sanitizing function deliberately. Keeping them as
// two statements at the call site would let a future edit drop the guard while
// leaving the attach — the failure mode this whole PR is about, silent and
// green. Fused, the two cannot be separated by deleting a line.
//
// SCOPED (#6851 review): "fused" is a shape argument, not an enforced one.
// `attachPeerSessions(resp, nil)` on its own does NOT compile — peerResp goes
// unused — but with `_ = peerResp` beside it the whole suite passes while every
// peer session is dropped from all three surfaces. So this reads as loud to an
// OPERATOR (peer rows vanish), not to CI. Do not cite it as test-enforced.
//
// Residual, stated rather than implied: the tests below drive this function, so
// they bind the sanitize-and-attach pair. They do NOT bind `fetchPeerSessions`'
// call TO it — that needs a live cluster.Manager with PeerAlive() plus a real
// authenticated peer dial, neither of which is reachable from a unit test.
// Replacing this call with a bare `resp.Peer = peerResp` would not be caught
// here.
func attachPeerSessions(resp, peerResp *pb.GetSessionsResponse) {
	sanitizePeerPolicyNames(peerResp)
	resp.Peer = peerResp
}

// sanitizePeerPolicyNames rewrites the policy name of every peer session whose
// id is reserved, in place.
func sanitizePeerPolicyNames(peerResp *pb.GetSessionsResponse) {
	if peerResp == nil {
		return
	}
	for _, e := range peerResp.GetSessions() {
		if e == nil {
			continue
		}
		e.PolicyName = dataplane.PeerSessionPolicyName(e.GetPolicyName(), e.GetPolicyId())
	}
	// A peer that itself fanned out (it should not — include_peer is not
	// forwarded, precisely to prevent recursion) would nest another response
	// here. Guard it rather than assume the invariant holds across versions.
	sanitizePeerPolicyNames(peerResp.GetPeer())
}

// getSessionsLegacy is the original limit/offset iteration path.
func (s *Server) getSessionsLegacy(ctx context.Context, req *pb.GetSessionsRequest) (*pb.GetSessionsResponse, error) {
	limit := int(req.Limit)
	if limit <= 0 {
		limit = 100
	}
	if limit > 10000 {
		limit = 10000
	}
	// req.Offset (signed int32) is validated for negativity centrally in
	// GetSessions before path dispatch (#3439 L2).
	offset := int(req.Offset)
	noEnrich := req.NoEnrich

	filter := s.buildSessionFilter(req)
	if err := filter.validate(); err != nil {
		return nil, err
	}
	now := monotonicSeconds()
	all := make([]*pb.SessionEntry, 0, limit)
	idx := 0

	// #15236 (A52-03): HaActive is computed per session below.

	// A backend iterator error (e.g. helper restart mid-scan) must fail
	// the RPC rather than returning a partial session list as success —
	// matching the cursor path above (#2469).
	// #9060: abort the walk when the caller has gone. Both callbacks used to
	// `return true` unconditionally, so once started the walk ran to EOF holding
	// one of four session-walk slots that REST shares.
	cancelled := newSessionWalkCancelSampler(ctx, sessionWalkCancelInterval9060)

	if err := s.dp.IterateSessions(func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
		if cancelled() {
			return false
		}
		if !filter.matchV4(key, val) {
			return true
		}
		if idx >= offset && len(all) < limit {
			if !noEnrich {
				// Merge counters from reverse entry.
				if rev, err := s.dp.GetSessionV4(val.ReverseKey); err == nil {
					val.RevPackets += rev.RevPackets
					val.RevBytes += rev.RevBytes
					val.FwdPackets += rev.FwdPackets
					val.FwdBytes += rev.FwdBytes
				}
			}
			se := sessionEntryV4(key, val, now, filter.zoneNames, filter.policyNames, filter.zoneIfaces, filter.egressIfaces, true)
			s.stampSessionHAState(se, val.IngressZone, val.EgressZone, filter.zoneNames)
			if !noEnrich {
				se.Application = appid.ResolveSessionNameWithIndex(filter.appNames, filter.cfg, filter.appFallback, key.Protocol, ntohs(key.SrcPort), ntohs(key.DstPort), val.AppID)
			}
			all = append(all, se)
		}
		idx++
		return true
	}); err != nil {
		return nil, status.Errorf(codes.Internal, "v4 session iteration: %v", err)
	}

	if err := s.dp.IterateSessionsV6(func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
		if cancelled() {
			return false
		}
		if !filter.matchV6(key, val) {
			return true
		}
		if idx >= offset && len(all) < limit {
			if !noEnrich {
				if rev, err := s.dp.GetSessionV6(val.ReverseKey); err == nil {
					val.RevPackets += rev.RevPackets
					val.RevBytes += rev.RevBytes
					val.FwdPackets += rev.FwdPackets
					val.FwdBytes += rev.FwdBytes
				}
			}
			se := sessionEntryV6(key, val, now, filter.zoneNames, filter.policyNames, filter.zoneIfaces, filter.egressIfaces, true)
			s.stampSessionHAState(se, val.IngressZone, val.EgressZone, filter.zoneNames)
			if !noEnrich {
				se.Application = appid.ResolveSessionNameWithIndex(filter.appNames, filter.cfg, filter.appFallback, key.Protocol, ntohs(key.SrcPort), ntohs(key.DstPort), val.AppID)
			}
			all = append(all, se)
		}
		idx++
		return true
	}); err != nil {
		return nil, status.Errorf(codes.Internal, "v6 session iteration: %v", err)
	}

	// #9060: an aborted walk must NOT return its partial result as a success.
	// `Total` counts matching rows seen so far, so a cancelled walk yields a
	// truncated list AND a Total that understates the table -- and a client
	// reading that as an answer would conclude sessions had disappeared. Same
	// reasoning as the iterator-error arms above (#2469): a partial list is
	// never returned as success.
	//
	// The context error is returned rather than Internal, so a caller can tell
	// "you went away" from "the walk broke".
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}

	resp := &pb.GetSessionsResponse{
		Total:    int32(idx),
		Limit:    int32(limit),
		Offset:   int32(offset),
		Sessions: all,
	}

	s.setSessionsNodeID(resp)
	s.fetchPeerSessions(ctx, req, resp)
	return resp, nil
}

// buildSessionSummaryFilter reuses the GetSessions filter builder for the
// summary request's filter fields (#15236 A52-04), via the shared #17189
// selector projection.
func (s *Server) buildSessionSummaryFilter(req *pb.GetSessionSummaryRequest) *sessionFilter {
	return s.buildSessionFilter(selectorFromSummary(req))
}

func (s *Server) GetSessionSummary(ctx context.Context, req *pb.GetSessionSummaryRequest) (*pb.GetSessionSummaryResponse, error) {
	if s.dp == nil || !s.dp.IsLoaded() {
		return nil, status.Error(codes.Unavailable, "dataplane not loaded")
	}

	// Admission bound (#5708, codex-review-182 M35): the summary is an
	// unconditional full v4+v6 conntrack-table walk (same per-bucket BPF-map
	// lock contention as the list). Gate it through the SAME shared limiter as
	// GetSessions and the REST scans so a gRPC scrape flood cannot drive
	// unbounded concurrent walks. Release on every exit path via defer.
	//
	// #5880: AcquireCtx reuses an in-process admission lease so a REST
	// summary handler delegating here for include_peer does not double-charge
	// the limiter; a direct external gRPC caller acquires once as before.
	release, _, err := sessionWalkLimiter.AcquireCtx(ctx)
	if err != nil {
		return nil, status.Error(codes.ResourceExhausted,
			"session scan concurrency limit reached; retry shortly")
	}
	defer release()
	// #9041: publish the local slot so the peer fan-out can hand off to the
	// REMOTE budget before the RTT instead of pinning a local scan slot.
	ctx = withLocalWalkRelease(ctx, release)

	resp := &pb.GetSessionSummaryResponse{}

	// Set node ID from cluster manager (0 if standalone).
	if s.cluster != nil {
		resp.NodeId = int32(s.cluster.NodeID())
	}

	// A partial scan under-counts the summary; fail the RPC rather than
	// returning a healthy-looking but incomplete summary (#2469). Sample
	// cancellation every 1024 entries so an abandoned full-table scan releases
	// its shared admission slot and stops further lookup syscalls and their
	// RCU reads promptly.
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	// #15236 (A52-04): apply the request's filters (if any) so a filtered
	// summary — notably the peer leg of a filtered cluster summary — counts
	// only matching sessions instead of the whole table.
	summaryFilter := s.buildSessionSummaryFilter(req)
	if err := summaryFilter.validate(); err != nil {
		return nil, rpcStatus(err)
	}
	cancelled := newSessionWalkCancelSampler(ctx, sessionWalkCancelInterval9060)
	if err := s.dp.IterateSessions(func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
		if cancelled() {
			return false
		}
		if summaryFilter.hasFilters && !summaryFilter.matchV4(key, val) {
			return true
		}
		resp.TotalEntries++
		if val.IsReverse == 0 {
			resp.ForwardOnly++
			resp.Ipv4Sessions++
			if val.State == dataplane.SessStateEstablished {
				resp.Established++
			}
			if val.Flags&dataplane.SessFlagSNAT != 0 {
				resp.SnatSessions++
			}
			if val.Flags&dataplane.SessFlagDNAT != 0 {
				resp.DnatSessions++
			}
		}
		return true
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		return nil, status.Errorf(codes.Internal, "v4 session iteration: %v", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}

	if err := s.dp.IterateSessionsV6(func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
		if cancelled() {
			return false
		}
		if summaryFilter.hasFilters && !summaryFilter.matchV6(key, val) {
			return true
		}
		resp.TotalEntries++
		if val.IsReverse == 0 {
			resp.ForwardOnly++
			resp.Ipv6Sessions++
			if val.State == dataplane.SessStateEstablished {
				resp.Established++
			}
			if val.Flags&dataplane.SessFlagSNAT != 0 {
				resp.SnatSessions++
			}
			if val.Flags&dataplane.SessFlagDNAT != 0 {
				resp.DnatSessions++
			}
		}
		return true
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		return nil, status.Errorf(codes.Internal, "v6 session iteration: %v", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}

	// max_sessions is the dataplane's dynamic per-table capacity (#5323). The
	// live AF_XDP helper reports the replicated node ceiling, not worker_count
	// times the per-worker capacity. A dataplane with no userspace status
	// surface leaves it 0 = unknown, so a consumer renders "unknown" rather
	// than the old hardcoded 10000000.
	if st, err := s.userspaceDataplaneStatus(); err == nil {
		resp.MaxSessions = st.MaxSessions
	}

	// Fetch peer summary if requested (#5320). A peer-fetch failure is now
	// classified as UNREACHABLE (visible incompleteness) instead of being
	// logged and swallowed with peer=nil, which was indistinguishable from a
	// healthy standalone node. The local totals are still returned — the local
	// view is useful — but the response says whether it is complete.
	// #5968: the classification is factored into attachPeerSessionSummary so the
	// full path and the peer-ONLY path (PeerSessionSummary) cannot disagree
	// about it. A divergence there would always be a bug — the same peer fetch
	// must classify the same way whichever surface asked.
	if req.GetIncludePeer() {
		peerResp, perr := s.proxyPeerSessionSummary(ctx, req)
		s.attachPeerSessionSummary(resp, peerResp, perr)
	} else {
		resp.PeerStatus = pb.PeerFetchStatus_PEER_FETCH_STATUS_NOT_APPLICABLE
	}

	return resp, nil
}

// peerAbsentStatus classifies a (nil, nil) peer fetch (#5320): a genuinely
// standalone node (no cluster manager) is NOT_APPLICABLE, while a cluster node
// whose peer is currently not alive is UNREACHABLE — its summary is LOCAL-ONLY
// and understates cluster-wide state, so the incompleteness must be visible.
func (s *Server) peerAbsentStatus() pb.PeerFetchStatus {
	if s.cluster != nil && !s.cluster.PeerAlive() {
		return pb.PeerFetchStatus_PEER_FETCH_STATUS_UNREACHABLE
	}
	return pb.PeerFetchStatus_PEER_FETCH_STATUS_NOT_APPLICABLE
}

// proxyPeerSessionSummary forwards a session-summary request to the cluster
// peer for the include_peer fan-out (#5320), mirroring proxyPeerZonePairSummary.
// A wired peerSessionSummaryFn (test seam) takes precedence; otherwise it dials
// the peer only when one is alive, returning (nil, nil) for a standalone node /
// dead peer so the caller can classify the absence. The forwarded request
// carries include_peer=false so the peer answers from its local table without
// recursing back.
func (s *Server) proxyPeerSessionSummary(ctx context.Context, req *pb.GetSessionSummaryRequest) (*pb.GetSessionSummaryResponse, error) {
	if s.peerSessionSummaryFn != nil {
		return s.peerSessionSummaryFn(ctx)
	}
	if s.cluster == nil || !s.cluster.PeerAlive() {
		return nil, nil
	}
	// #9041: hand off to the remote budget before the dial (see beginPeerLeg).
	ctx, donePeerLeg, err := beginPeerLeg(ctx)
	if err != nil {
		return nil, err
	}
	defer donePeerLeg()
	conn, err := s.dialPeer(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	peerCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	fwd := forwardSelector(req)
	return pb.NewBpfrxServiceClient(conn).GetSessionSummary(peerCtx, fwd)
}

// GetZonePairSummary aggregates the local session table by (ingress-zone,
// egress-zone) pair with a per-protocol-class breakdown (tcp/udp/icmp/other),
// the gRPC analog of the REST sessionZonePairHandler. It exists so the REST
// zone-pair endpoint has an RPC to forward to for cross-node fan-out (#3592);
// before this RPC the breakdown was computed REST-locally with no peer path.
//
// include_peer mirrors GetSessionSummary: when set (and this is not itself a
// forwarded peer request) the local node fans out to the cluster peer and
// stamps the peer's OWN breakdown under resp.Peer. The peer request carries
// the x-peer-forwarded metadata recursion guard (proxyPeerZonePairSummary), so
// the peer answers from its local table without recursing back. A standalone
// node, an unreachable peer, or a failed peer RPC leaves resp.Peer nil (a
// read summary degrades gracefully rather than failing the whole call).
func (s *Server) GetZonePairSummary(ctx context.Context, req *pb.GetZonePairSummaryRequest) (*pb.GetZonePairSummaryResponse, error) {
	if s.dp == nil || !s.dp.IsLoaded() {
		return nil, status.Error(codes.Unavailable, "dataplane not loaded")
	}

	// Admission bound (#5708, codex-review-182 M35): the zone-pair breakdown is
	// an unconditional full v4+v6 conntrack-table walk (computeZonePairSummary,
	// same per-bucket BPF-map lock contention as GetSessionSummary). Gate it
	// through the SAME shared limiter as GetSessions/GetSessionSummary and the
	// REST scans — the REST zone-pair handler is already gated, so without this
	// zone-pairs is bounded on REST but unbounded on gRPC. Release on every exit
	// path via defer; the peer fan-out below dials the peer (which gates its own
	// walk), so this holds only the local slot.
	//
	// #5880: AcquireCtx reuses an in-process admission lease so a REST zone-pair
	// handler delegating here for include_peer does not double-charge the
	// limiter; a direct external gRPC caller acquires once as before.
	release, _, err := sessionWalkLimiter.AcquireCtx(ctx)
	if err != nil {
		return nil, status.Error(codes.ResourceExhausted,
			"session scan concurrency limit reached; retry shortly")
	}
	defer release()
	// #9041: publish the local slot so the peer fan-out can hand off to the
	// REMOTE budget before the RTT instead of pinning a local scan slot.
	ctx = withLocalWalkRelease(ctx, release)

	resp := &pb.GetZonePairSummaryResponse{}
	if s.cluster != nil {
		resp.NodeId = int32(s.cluster.NodeID())
	}

	pairs, err := s.computeZonePairSummary(ctx)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		// #8629: a server-side computation failed; the request was well formed.
		return nil, status.Errorf(codes.Internal, "compute zone-pair summary: %v", err)
	}
	resp.ZonePairs = pairs

	// Fan out to the peer when the operator opted in AND this is not itself a
	// forwarded peer request (recursion guard). proxyPeerZonePairSummary stamps
	// x-peer-forwarded on the outgoing context and, in production, dials the
	// peer only when one is alive; a unit test wires peerZonePairSummaryFn.
	// #5968: classification factored into attachPeerZonePairSummary, shared with
	// the peer-ONLY path (PeerZonePairSummary) — see attachPeerSessionSummary.
	if req.GetIncludePeer() && !peerForwardedFromContext(ctx) {
		peerResp, perr := s.proxyPeerZonePairSummary(ctx, &pb.GetZonePairSummaryRequest{})
		s.attachPeerZonePairSummary(resp, peerResp, perr)
	} else {
		resp.PeerStatus = pb.PeerFetchStatus_PEER_FETCH_STATUS_NOT_APPLICABLE
	}

	return resp, nil
}

// computeZonePairSummary iterates the local v4+v6 session tables and returns
// the per-zone-pair protocol breakdown, sorted by (from_zone, to_zone). A
// backend iterator error fails the call rather than returning a partial,
// healthy-looking breakdown (#2469), matching GetSessionSummary.
func (s *Server) computeZonePairSummary(ctx context.Context) ([]*pb.ZonePairSessionSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	var cfg *config.Config
	if s.store != nil {
		cfg = s.store.ActiveConfig()
	}
	zoneNames := make(map[uint16]string)
	if cr := s.applyResult(); cr != nil {
		zoneNames = survivorZoneNames16(cr.ZoneIDs, cfg)
	}

	type zpKey struct{ from, to uint16 }
	counts := make(map[zpKey]*pb.ZonePairSessionSummary)

	countSession := func(inZone, outZone uint16, proto uint8) {
		k := zpKey{inZone, outZone}
		zp, ok := counts[k]
		if !ok {
			zp = &pb.ZonePairSessionSummary{
				FromZone: zoneNames[inZone],
				ToZone:   zoneNames[outZone],
			}
			if zp.FromZone == "" {
				zp.FromZone = fmt.Sprintf("zone-%d", inZone)
			}
			if zp.ToZone == "" {
				zp.ToZone = fmt.Sprintf("zone-%d", outZone)
			}
			counts[k] = zp
		}
		switch proto {
		case 6:
			zp.Tcp++
		case 17:
			zp.Udp++
		case 1, dataplane.ProtoICMPv6:
			zp.Icmp++
		default:
			zp.Other++
		}
		zp.Total++
	}

	cancelled := newSessionWalkCancelSampler(ctx, sessionWalkCancelInterval9060)
	if err := s.dp.IterateSessions(func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
		if cancelled() {
			return false
		}
		if val.IsReverse == 0 {
			countSession(val.IngressZone, val.EgressZone, key.Protocol)
		}
		return true
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		return nil, status.Errorf(codes.Internal, "v4 session iteration: %v", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	if err := s.dp.IterateSessionsV6(func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
		if cancelled() {
			return false
		}
		if val.IsReverse == 0 {
			countSession(val.IngressZone, val.EgressZone, key.Protocol)
		}
		return true
	}); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		return nil, status.Errorf(codes.Internal, "v6 session iteration: %v", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}

	result := make([]*pb.ZonePairSessionSummary, 0, len(counts))
	for _, zp := range counts {
		result = append(result, zp)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].FromZone != result[j].FromZone {
			return result[i].FromZone < result[j].FromZone
		}
		return result[i].ToZone < result[j].ToZone
	})
	return result, nil
}

// proxyPeerZonePairSummary forwards a zone-pair summary request to the cluster
// peer, stamping x-peer-forwarded so the peer does not fan back out (#3592).
// It mirrors proxyPeerSystemAction: a wired peerZonePairSummaryFn (test seam)
// takes precedence; otherwise it dials the peer only when one is alive,
// returning (nil, nil) for a standalone node / dead peer so the caller leaves
// resp.Peer nil without logging a spurious failure.
func (s *Server) proxyPeerZonePairSummary(ctx context.Context, req *pb.GetZonePairSummaryRequest) (*pb.GetZonePairSummaryResponse, error) {
	peerCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	peerCtx = metadata.AppendToOutgoingContext(peerCtx, "x-peer-forwarded", "1")
	if s.peerZonePairSummaryFn != nil {
		return s.peerZonePairSummaryFn(peerCtx, req)
	}
	if s.cluster == nil || !s.cluster.PeerAlive() {
		return nil, nil
	}
	// #9041: hand off to the remote budget before the dial (see beginPeerLeg).
	// peerCtx is already derived from ctx above, so the deadline is unaffected;
	// only the ADMISSION budget moves.
	_, donePeerLeg, err := beginPeerLeg(ctx)
	if err != nil {
		return nil, err
	}
	defer donePeerLeg()
	conn, err := s.dialPeer(peerCtx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return pb.NewBpfrxServiceClient(conn).GetZonePairSummary(peerCtx, req)
}

func (s *Server) ClearSessions(ctx context.Context, req *pb.ClearSessionsRequest) (*pb.ClearSessionsResponse, error) {
	if s.dp == nil || !s.dp.IsLoaded() {
		return nil, status.Error(codes.Unavailable, "dataplane not loaded")
	}

	// Admission bound (#5779): ClearSessions drives a full v4+v6 conntrack-table
	// walk on BOTH branches — the clear-all path (ClearAllSessions is a chunked
	// full-table scan+delete, not O(1)) and the filtered path
	// (clearFilteredSessionsV4/V6, cursor or rescan) — each holding per-bucket
	// BPF-map locks that contend with the live session-sync path. This is the
	// same DoS class as the #5708 read scans, on the mutation path. Gate the
	// whole handler through the SAME shared limiter as the read scans; acquire
	// ONCE here so both branches (and the peer fan-out below) draw a single
	// slot, and a REST clear that delegates to this RPC is not double-charged.
	// Over-cap clears get codes.ResourceExhausted. There is no keyed
	// single-session (no-walk) branch in ClearSessions to exempt. Release on
	// every exit path via defer.
	release, err := sessionWalkLimiter.Acquire()
	if err != nil {
		return nil, status.Error(codes.ResourceExhausted,
			"session scan concurrency limit reached; retry shortly")
	}
	defer release()
	// #9041: publish the local slot so the peer fan-out can hand off to the
	// REMOTE budget before the RTT instead of pinning a local scan slot.
	ctx = withLocalWalkRelease(ctx, release)

	// Check if this is a forwarded request from a peer (prevent recursion).
	//
	// #5883: via the unforgeable capability, not raw metadata. This site read
	// the header directly rather than going through peerForwardedFromContext,
	// so it needed its own edit — which is exactly why the reserved keys are
	// also STRIPPED at both listeners: a site that reaches for the raw header
	// now finds nothing rather than finding a caller-supplied value.
	forwarded := peerForwardedFromContext(ctx)

	// If no filters, clear all
	if req.SourcePrefix == "" && req.DestinationPrefix == "" &&
		req.Protocol == "" && req.Zone == "" &&
		req.SourcePort == 0 && req.DestinationPort == 0 &&
		req.Application == "" && req.Interface == "" &&
		!req.NatOnly && req.SourceNatPool == "" {
		v4, v6, err := s.dp.ClearAllSessions()
		var agg clearErrors
		// Chunked clear-all is NON-atomic (#5882): ClearAllSessions walks and
		// deletes the IPv4 table, THEN the IPv6 table (clearSessionsChunkedV4
		// then …V6 in maps_session.go), so a V6-phase failure can leave IPv4
		// already fully deleted. ClearAllSessions returns the PARTIAL v4/v6
		// counts alongside the error, so surface them via the response
		// Failures / FailureSummary instead of discarding them behind a bare
		// RPC error — EXACTLY as the filtered clear path below does. An
		// operator/monitor then learns what was actually revoked (e.g. IPv4
		// cleared, IPv6 failed → retry only IPv6) instead of "0 cleared + hard
		// error". agg.add ignores a nil err, so the success path is unchanged
		// (Failures==0, accurate counts).
		agg.add("clear-all", err)
		if !forwarded {
			agg.add("peer clear", s.clearPeerSessions(ctx, req))
		}
		resp := &pb.ClearSessionsResponse{
			Ipv4Cleared: int32(v4),
			Ipv6Cleared: int32(v6),
		}
		agg.apply(resp)
		return resp, nil
	}

	// Build the SAME filter the show path uses (matchV4/matchV6) so
	// show and clear can never diverge (#1827 PR-3). This also fixes
	// the former inline filter comparing network-order key ports to
	// host-order request ports, and adds the interface / nat-only /
	// source-nat-pool filters the CLI advertises.
	getReq, clearZoneName := selectorFromClear(req)
	if clearZoneName != "" {
		// An unresolvable zone must fail the RPC: leaving the zone ID
		// at 0 would silently widen the clear to every zone.
		// #12891: a quarantined (ID-collision loser) name resolves in
		// cr.ZoneIDs to the SURVIVOR's ID; clearing by it would delete
		// the survivor's sessions. Reject it like an unknown zone.
		if cfg := s.store.ActiveConfig(); cfg != nil &&
			config.ZoneQuarantineExcludedReason(req.Zone, cfg) != "" {
			return nil, status.Errorf(codes.InvalidArgument, "zone %q not found", req.Zone)
		}
		var zoneID uint32
		if cr := s.applyResult(); cr != nil {
			zoneID = cr.ZoneIDs[req.Zone]
		}
		if zoneID == 0 {
			return nil, status.Errorf(codes.InvalidArgument, "zone %q not found", req.Zone)
		}
		getReq.Zone = zoneID
	}
	filter := s.buildSessionFilter(getReq)
	if err := filter.validate(); err != nil {
		// #8629: the CALLER's filter is malformed, which is the only site on
		// this RPC surface where the fault is the caller's. Bare, it surfaced as
		// codes.Unknown — indistinguishable from a server fault, so a client
		// could not tell "fix your request" from "retry later". The sibling
		// check eight lines above already types its rejection this way.
		return nil, status.Errorf(codes.InvalidArgument, "invalid session filter: %v", err)
	}

	var agg clearErrors

	// Clear matching IPv4 + IPv6 sessions with a BOUNDED handler working set
	// (#5454). The pre-#5454 path materialized EVERY matching forward key,
	// reverse companion into unbounded slices before the
	// first delete — O(N) handler-goroutine allocation where N is up to the
	// full (multi-million entry) session table. ClearSessions is fabric-
	// reachable (fabricAllowedUnaryMethods), so a PSK-holding peer could
	// trigger a broad filtered clear that retained hundreds of MB and stalled
	// the control-plane GC / OOM-killed the daemon. The helpers below hold at
	// most O(clearFilteredBatch) keys regardless of how many sessions match.
	v4Deleted := s.clearFilteredSessionsV4(ctx, filter, &agg)
	v6Deleted := s.clearFilteredSessionsV6(ctx, filter, &agg)

	if !forwarded {
		agg.add("peer clear", s.clearPeerSessions(ctx, req))
	}
	resp := &pb.ClearSessionsResponse{
		Ipv4Cleared: int32(v4Deleted),
		Ipv6Cleared: int32(v6Deleted),
	}
	agg.apply(resp)
	return resp, nil
}

// clearFilteredBatch bounds the number of matching session keys the filtered
// ClearSessions path holds in the handler goroutine at once (#5454). The
// session table can hold millions of entries; the pre-#5454 path collected
// every match (forward + reverse keys) before deleting, an O(matches)
// allocation a fabric-reachable caller could weaponize. Collection now stops at
// this many forward keys, deletes that chunk, and resumes, so peak key-slice
// memory is O(clearFilteredBatch), not O(matches). It is a var (not const) so a
// test can shrink it to exercise the multi-chunk path with a small table.
var clearFilteredBatch = 1024

// clearFilteredBatchObserver, when non-nil, is invoked once per collected key
// chunk with len(chunk) (the forward-key count). It is a test-only seam that
// lets a unit test assert the filtered clear collects keys in bounded chunks
// instead of one N-sized slice (#5454). A revert to the collect-all-then-delete
// path reports a single len==matches chunk, so the bounded-working-set
// assertion goes RED. Production leaves it nil.
var clearFilteredBatchObserver func(chunkLen int)

// clearBatchV4 accumulates one bounded chunk of matching v4 session keys plus
// each matched session's reverse companion keys, then deletes them.
type clearBatchV4 struct {
	fwd []dataplane.SessionKey
	rev []dataplane.SessionKey
}

func (b *clearBatchV4) reset() {
	b.fwd = b.fwd[:0]
	b.rev = b.rev[:0]
}

// collect appends a matched session's forward key plus its reverse companion,
// mirroring the exact key construction the pre-#5454 inline path used: the
// reverse companion is keyed on the TRANSLATED tuple val.ReverseKey
// (NOT a naive src/dst swap — #2733), skipped when ReverseKey.Protocol == 0
// (no companion installed).
// Returns true once the forward chunk has reached clearFilteredBatch.
func (b *clearBatchV4) collect(key dataplane.SessionKey, val dataplane.SessionValue) bool {
	b.fwd = append(b.fwd, key)
	if val.ReverseKey.Protocol != 0 {
		b.rev = append(b.rev, val.ReverseKey)
	}
	return len(b.fwd) >= clearFilteredBatch
}

// maxClearCursorExpiredRetries bounds consecutive zero-progress retries when a
// filtered clear's live anchor expires concurrently (#19275). When deletes
// remove keys (forward progress), the counter resets so a large clear always
// drains cleanly; only persistent zero-progress expiry stops and surfaces the
// error.
const maxClearCursorExpiredRetries = 8

// deleteAll deletes the collected forward keys (counting successes) and reverse
// companions, aggregating failures exactly as the
// pre-#5454 inline path did (a benign ErrKeyNotExist on the computed reverse
// companion of a NAT'd session is not a failure — #2468). Returns deleted
// (forward keys removed by this call) and removed (deleted plus already-gone
// forward keys, measuring forward progress when a cursor expires concurrently).
func (b *clearBatchV4) deleteAll(s *Server, agg *clearErrors) (deleted, removed int) {
	for _, key := range b.fwd {
		err := s.dp.DeleteSession(key)
		if err == nil {
			deleted++
			removed++
			continue
		}
		// A forward key already gone is benign here (GC race / anchor-restart
		// re-collect — see addExceptNotFound): not our delete, not a failure.
		agg.addExceptNotFound("v4 forward delete", err)
		if dataplane.IsKeyNotFound(err) {
			removed++
		}
	}
	for _, key := range b.rev {
		agg.addExceptNotFound("v4 reverse delete", s.dp.DeleteSession(key))
	}
	return deleted, removed
}

// clearFilteredSessionsV4 deletes every v4 session matching filter, plus each
// matched session's reverse companion, while holding at most
// O(clearFilteredBatch) keys in the handler goroutine (#5454). It returns the
// number of forward sessions deleted and records sub-operation failures on agg.
//
// Iterate-delete safety: the session table is a cilium/ebpf HASH map. Deleting
// the just-returned key from inside a live Map.Iterate() is UNSAFE — the next
// BPF_MAP_GET_NEXT_KEY on the now-absent key restarts iteration from the first
// bucket (kernel htab_map_get_next_key), so the iterator can repeat keys, skip
// keys, or abort with ErrIterationAborted (see cilium/ebpf MapIterator.Next).
// We therefore never delete during a live iterate: we collect a bounded chunk
// of matching keys and delete it only AFTER the iterate call returns.
//
// To keep the whole clear a single O(N) forward pass — rather than the O(N^2)
// a per-chunk fresh re-scan would cost when a filter matches a large fraction
// of a multi-million-entry table, which would trade the memory DoS for a CPU-
// stall DoS able to starve the HA watchdog (#4719) — we resume via
// IterateSessionsFrom from a LIVE anchor: the last key of the previous chunk is
// deliberately left undeleted so the cursor anchored on it stays valid, and it
// is deleted one round later once the cursor has advanced past it. A dataplane
// without cursor iteration (test/edge only — production's LegacyDataPlaneAdapter
// always implements it, compile-asserted in pkg/dataplane/userspace) falls back
// to a bounded fresh-rescan.
func (s *Server) clearFilteredSessionsV4(ctx context.Context, filter *sessionFilter, agg *clearErrors) int {
	iterDP, ok := s.dpProbe().(sessionCursorIterator)
	if !ok {
		return s.clearFilteredSessionsV4Rescan(ctx, filter, agg)
	}
	deleted := 0
	var a, b clearBatchV4
	cur, prev := &a, &b
	prevValid := false // prev holds the previous chunk, deferred for delete
	var cursor *dataplane.SessionKey
	expiredRetries := 0
	for {
		if ctx.Err() != nil {
			if prevValid {
				d, _ := prev.deleteAll(s, agg)
				deleted += d
			}
			agg.add("v4 clear canceled", ctx.Err())
			return deleted
		}
		cur.reset()
		examined := 0
		canceled := false
		iterErr := iterDP.IterateSessionsFrom(cursor, func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
			examined++
			if examined&0x3ff == 0 && ctx.Err() != nil {
				canceled = true
				return false // long non-matching run: stop promptly on cancel
			}
			if !filter.matchV4(key, val) {
				return true
			}
			return !cur.collect(key, val) // stop once the chunk is full
		})
		if errors.Is(iterErr, dataplane.ErrSessionCursorExpired) {
			// Live anchor (or mid-walk anchor) expired concurrently (#19275).
			// Drain collected chunks so the map shrinks, then reset cursor=nil
			// and continue clearing remaining matches instead of failing.
			if clearFilteredBatchObserver != nil && len(cur.fwd) > 0 {
				clearFilteredBatchObserver(len(cur.fwd))
			}
			attempted := 0
			removed := 0
			if prevValid {
				attempted += len(prev.fwd)
				d, r := prev.deleteAll(s, agg)
				deleted += d
				removed += r
				prevValid = false
			}
			if len(cur.fwd) > 0 {
				attempted += len(cur.fwd)
				d, r := cur.deleteAll(s, agg)
				deleted += d
				removed += r
			}
			if canceled {
				agg.add("v4 clear canceled", ctx.Err())
				return deleted
			}
			if attempted > 0 && removed == 0 {
				agg.add("v4 iterate", iterErr)
				return deleted
			}
			if removed > 0 {
				expiredRetries = 0
			} else {
				expiredRetries++
				if expiredRetries >= maxClearCursorExpiredRetries {
					agg.add("v4 iterate", iterErr)
					return deleted
				}
			}
			cursor = nil
			continue
		}
		expiredRetries = 0
		agg.add("v4 iterate", iterErr)
		if clearFilteredBatchObserver != nil {
			clearFilteredBatchObserver(len(cur.fwd))
		}
		// The previous chunk's anchor stayed live through this iterate (we
		// resumed from it), so it is safe to delete now that the call returned.
		if prevValid {
			d, _ := prev.deleteAll(s, agg)
			deleted += d
			prevValid = false
		}
		full := len(cur.fwd) >= clearFilteredBatch && iterErr == nil && !canceled
		if !full {
			d, _ := cur.deleteAll(s, agg)
			deleted += d
			if canceled {
				agg.add("v4 clear canceled", ctx.Err())
			}
			return deleted
		}
		// Carry this chunk (including its last key, the anchor) to the next
		// round; resume from the anchor, left undeleted so the cursor stays
		// valid. Ping-pong the two buffers so peak memory is O(chunk).
		anchor := cur.fwd[len(cur.fwd)-1]
		cursor = &anchor
		cur, prev = prev, cur
		prevValid = true
	}
}

// clearFilteredSessionsV4Rescan is the bounded fallback for a dataplane that
// does not implement cursor iteration (test/edge only). It collects up to
// clearFilteredBatch matching keys via a fresh full iterate (stopping before
// any delete, so no delete-during-iterate), deletes that chunk, then re-scans:
// because every collected key was deleted, a fresh scan returns the next chunk,
// so the loop converges while holding only O(chunk) keys.
func (s *Server) clearFilteredSessionsV4Rescan(ctx context.Context, filter *sessionFilter, agg *clearErrors) int {
	deleted := 0
	var b clearBatchV4
	for {
		if ctx.Err() != nil {
			agg.add("v4 clear canceled", ctx.Err())
			return deleted
		}
		b.reset()
		iterErr := s.dp.IterateSessions(func(key dataplane.SessionKey, val dataplane.SessionValue) bool {
			if !filter.matchV4(key, val) {
				return true
			}
			return !b.collect(key, val)
		})
		agg.add("v4 iterate", iterErr)
		if clearFilteredBatchObserver != nil {
			clearFilteredBatchObserver(len(b.fwd))
		}
		if len(b.fwd) == 0 {
			return deleted
		}
		d, _ := b.deleteAll(s, agg)
		deleted += d
		// A short chunk (or an iterate error) means the scan reached the end.
		if len(b.fwd) < clearFilteredBatch || iterErr != nil {
			return deleted
		}
	}
}

// clearBatchV6 is the IPv6 analogue of clearBatchV4.
type clearBatchV6 struct {
	fwd []dataplane.SessionKeyV6
	rev []dataplane.SessionKeyV6
}

func (b *clearBatchV6) reset() {
	b.fwd = b.fwd[:0]
	b.rev = b.rev[:0]
}

func (b *clearBatchV6) collect(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
	b.fwd = append(b.fwd, key)
	if val.ReverseKey.Protocol != 0 {
		b.rev = append(b.rev, val.ReverseKey)
	}
	return len(b.fwd) >= clearFilteredBatch
}

func (b *clearBatchV6) deleteAll(s *Server, agg *clearErrors) (deleted, removed int) {
	for _, key := range b.fwd {
		err := s.dp.DeleteSessionV6(key)
		if err == nil {
			deleted++
			removed++
			continue
		}
		// Already-gone forward key is benign here (see clearBatchV4.deleteAll).
		agg.addExceptNotFound("v6 forward delete", err)
		if dataplane.IsKeyNotFound(err) {
			removed++
		}
	}
	for _, key := range b.rev {
		agg.addExceptNotFound("v6 reverse delete", s.dp.DeleteSessionV6(key))
	}
	return deleted, removed
}

// clearFilteredSessionsV6 is the IPv6 analogue of clearFilteredSessionsV4; see
// that function for the iterate-delete-safety and bounded-cursor rationale.
func (s *Server) clearFilteredSessionsV6(ctx context.Context, filter *sessionFilter, agg *clearErrors) int {
	iterDP, ok := s.dpProbe().(sessionCursorIterator)
	if !ok {
		return s.clearFilteredSessionsV6Rescan(ctx, filter, agg)
	}
	deleted := 0
	var a, b clearBatchV6
	cur, prev := &a, &b
	prevValid := false
	var cursor *dataplane.SessionKeyV6
	expiredRetries := 0
	for {
		if ctx.Err() != nil {
			if prevValid {
				d, _ := prev.deleteAll(s, agg)
				deleted += d
			}
			agg.add("v6 clear canceled", ctx.Err())
			return deleted
		}
		cur.reset()
		examined := 0
		canceled := false
		iterErr := iterDP.IterateSessionsV6From(cursor, func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
			examined++
			if examined&0x3ff == 0 && ctx.Err() != nil {
				canceled = true
				return false
			}
			if !filter.matchV6(key, val) {
				return true
			}
			return !cur.collect(key, val)
		})
		if errors.Is(iterErr, dataplane.ErrSessionCursorExpired) {
			// Live anchor (or mid-walk anchor) expired concurrently (#19275).
			// Drain collected chunks so the map shrinks, then reset cursor=nil
			// and continue clearing remaining matches instead of failing.
			if clearFilteredBatchObserver != nil && len(cur.fwd) > 0 {
				clearFilteredBatchObserver(len(cur.fwd))
			}
			attempted := 0
			removed := 0
			if prevValid {
				attempted += len(prev.fwd)
				d, r := prev.deleteAll(s, agg)
				deleted += d
				removed += r
				prevValid = false
			}
			if len(cur.fwd) > 0 {
				attempted += len(cur.fwd)
				d, r := cur.deleteAll(s, agg)
				deleted += d
				removed += r
			}
			if canceled {
				agg.add("v6 clear canceled", ctx.Err())
				return deleted
			}
			if attempted > 0 && removed == 0 {
				agg.add("v6 iterate", iterErr)
				return deleted
			}
			if removed > 0 {
				expiredRetries = 0
			} else {
				expiredRetries++
				if expiredRetries >= maxClearCursorExpiredRetries {
					agg.add("v6 iterate", iterErr)
					return deleted
				}
			}
			cursor = nil
			continue
		}
		expiredRetries = 0
		agg.add("v6 iterate", iterErr)
		if clearFilteredBatchObserver != nil {
			clearFilteredBatchObserver(len(cur.fwd))
		}
		if prevValid {
			d, _ := prev.deleteAll(s, agg)
			deleted += d
			prevValid = false
		}
		full := len(cur.fwd) >= clearFilteredBatch && iterErr == nil && !canceled
		if !full {
			d, _ := cur.deleteAll(s, agg)
			deleted += d
			if canceled {
				agg.add("v6 clear canceled", ctx.Err())
			}
			return deleted
		}
		anchor := cur.fwd[len(cur.fwd)-1]
		cursor = &anchor
		cur, prev = prev, cur
		prevValid = true
	}
}

// clearFilteredSessionsV6Rescan is the bounded fallback analogue of
// clearFilteredSessionsV4Rescan.
func (s *Server) clearFilteredSessionsV6Rescan(ctx context.Context, filter *sessionFilter, agg *clearErrors) int {
	deleted := 0
	var b clearBatchV6
	for {
		if ctx.Err() != nil {
			agg.add("v6 clear canceled", ctx.Err())
			return deleted
		}
		b.reset()
		iterErr := s.dp.IterateSessionsV6(func(key dataplane.SessionKeyV6, val dataplane.SessionValueV6) bool {
			if !filter.matchV6(key, val) {
				return true
			}
			return !b.collect(key, val)
		})
		agg.add("v6 iterate", iterErr)
		if clearFilteredBatchObserver != nil {
			clearFilteredBatchObserver(len(b.fwd))
		}
		if len(b.fwd) == 0 {
			return deleted
		}
		d, _ := b.deleteAll(s, agg)
		deleted += d
		if len(b.fwd) < clearFilteredBatch || iterErr != nil {
			return deleted
		}
	}
}

// clearPeerSessions forwards a ClearSessions request to the cluster peer.
// Uses x-peer-forwarded metadata to prevent infinite recursion. Returns
// a non-nil error if the peer is unreachable or its clear failed (either
// via RPC error or in-band response Failures > 0) so the caller can
// report the partial success (#2468, #19353) rather than silently
// leaving the peer holding the sessions. The error names the PEER NODE
// so the failure_summary is operator-actionable (#3423) — a bare "dial
// peer" did not say which node still holds uncleared sessions.
//
// A standalone node (no cluster manager) has no peer to clear and
// returns nil — not a failure.
func (s *Server) clearPeerSessions(ctx context.Context, req *pb.ClearSessionsRequest) error {
	if s.cluster == nil {
		return nil
	}
	peerID := s.peerNodeIDForMsg()
	// #9041 part 2: the local clear is finished; the dial + 5s peer RPC below is
	// the longest peer leg on this surface. Hand off to the remote budget so it
	// cannot pin a local scan slot for ~9s (see beginPeerLeg).
	ctx, donePeerLeg, err := beginPeerLeg(ctx)
	if err != nil {
		return fmt.Errorf("peer node %d ClearSessions: %w", peerID, err)
	}
	defer donePeerLeg()
	conn, err := s.dialPeer(ctx)
	if err != nil {
		return fmt.Errorf("dial peer node %d: %w", peerID, err)
	}
	defer conn.Close()
	// #9041: derive from the CALLER's context, not context.Background().
	//
	// Every sibling in this fan-out already does (fetchPeerSessions,
	// proxyPeerSessionSummary, proxyPeerZonePairSummary, proxyMonitorInterface,
	// proxyPeerSystemAction); this one could not, because it did not take a ctx
	// at all. The cancel is REACHABLE by two independent routes: the REST
	// handler passes `r.Context()`, which net/http cancels when the client
	// disconnects, and the CLI passes `cmdCtx`, whose own field comment reads
	// "per-command context, cancelled by Ctrl-C".
	//
	// Without this the operator's cancel returned immediately while the PEER
	// clear ran to completion -- a ghost clear, the one outcome the #5882/#2468
	// partial-success apparatus cannot represent, since it reports what was
	// attempted and this was neither reported nor stopped.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "x-peer-forwarded", "1")
	resp, err := pb.NewBpfrxServiceClient(conn).ClearSessions(ctx, req)
	if err != nil {
		return fmt.Errorf("peer node %d ClearSessions: %w", peerID, err)
	}
	// #19353: Server.ClearSessions reports partial/dataplane clear failures
	// in-band via resp.Failures / resp.FailureSummary with err == nil (even
	// on peer-forwarded calls). Propagate them instead of discarding resp so
	// remote CLI and REST callers do not mistake a failed peer clear for
	// cluster-wide success (mirrors pkg/cli/cli_clear.go clearPeerSessions).
	if resp == nil {
		return fmt.Errorf("peer node %d ClearSessions: empty response", peerID)
	}
	if resp.Failures < 0 {
		return fmt.Errorf("peer node %d ClearSessions reported invalid failure count %d", peerID, resp.Failures)
	}
	if resp.Failures > 0 {
		if summary := sanitizePeerClearSummary(resp.FailureSummary); summary != "" {
			return fmt.Errorf("peer node %d ClearSessions reported %d failure(s): %s", peerID, resp.Failures, summary)
		}
		return fmt.Errorf("peer node %d ClearSessions reported %d failure(s) (no summary provided)", peerID, resp.Failures)
	}
	return nil
}

// maxPeerClearSummaryBytes bounds a peer's FailureSummary before display
// sanitization and error formatting (#19353). dialPeer permits up to
// FabricPeerMaxRecvMsgSize (17 MiB) on the cleartext fabric link; capping
// before SanitizeForDisplay keeps sanitization strictly O(cap) and prevents
// an oversized peer summary from bloating or failing the local loopback/REST
// response (which would drop local Ipv4Cleared/Ipv6Cleared counts).
const maxPeerClearSummaryBytes = 2048

// sanitizePeerClearSummary trims, bounds on a UTF-8 rune boundary, and
// terminal-sanitizes a peer ClearSessions FailureSummary before embedding it
// in the local response (#19353). Returns "" when the trimmed summary is empty.
func sanitizePeerClearSummary(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	truncated := false
	if len(s) > maxPeerClearSummaryBytes {
		truncated = true
		n := maxPeerClearSummaryBytes
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	s = termsafe.SanitizeForDisplay(s)
	if truncated {
		return s + "... (truncated)"
	}
	return s
}

// peerNodeIDForMsg returns the cluster peer's node id for operator-facing
// failure messages (#3423). PeerNodeID() is authoritative once a heartbeat
// has been seen; before that it defaults to the local id, so fall back to the
// deterministic other node of the two-node cluster (node ids are 0/1). The
// caller has already guarded s.cluster != nil.
func (s *Server) peerNodeIDForMsg() int {
	local := s.cluster.NodeID()
	if pid := s.cluster.PeerNodeID(); pid != local {
		return pid
	}
	return 1 - local
}

// clearErrors accumulates per-operation failures across a session clear
// without aborting the clear: enumeration, forward/reverse/companion
// deletes, and the HA peer-clear RPC each report independently so an
// operator sees the FULL failure picture instead of a bare success
// (#2468). nil errors (the common case) are ignored.
//
// The failure-STRING buffer is bounded to clearErrorsPartsCap entries with a
// trailing "…and N more" summary (#5531 review): a filtered clear over a
// multi-million-entry table could, in a degenerate cause (e.g. a GC race that
// re-collects and re-deletes keys), otherwise accumulate O(matches) failure
// strings — a residual unbounded-memory path this fix exists to close. count
// stays exact (a cheap int) so Failures is still honest; only the string slice
// is capped.
type clearErrors struct {
	count    int
	parts    []string
	overflow int // failures beyond clearErrorsPartsCap, summarized as a count
}

// clearErrorsPartsCap bounds the number of distinct failure strings retained.
const clearErrorsPartsCap = 64

// add records a failed sub-operation. nil errors are no-ops.
func (e *clearErrors) add(op string, err error) {
	if err == nil {
		return
	}
	e.count++
	if len(e.parts) < clearErrorsPartsCap {
		e.parts = append(e.parts, fmt.Sprintf("%s: %v", op, err))
	} else {
		e.overflow++
	}
}

// addExceptNotFound is add() for delete operations whose target key is
// COMPUTED, not enumerated — the reverse-session companion (a naive
// src/dst swap of the forward key). For a
// NAT'd session those computed keys frequently do not exist (the real
// reverse companion is keyed on the TRANSLATED tuple val.ReverseKey, not
// the naive swap), so the dataplane returns ebpf.ErrKeyNotExist. That is
// a benign idempotent not-found, NOT a clear failure — counting it would
// make a fully-successful NAT'd-session clear spuriously report
// Failures>0 (#2468). Any OTHER delete error (EIO/EINVAL/...) is a real
// failure and is aggregated. The bounded filtered clear (#5454/#5531) routes
// its FORWARD delete through this path too: an enumerated forward key can be
// legitimately gone by delete time — the GC reaped it, or a restart-from-
// bucket-0 after a GC-deleted anchor re-collected a key a prior chunk already
// deleted — and treating that as a failure would both inflate Failures and,
// at O(matches) re-deletes, regrow the failure-string buffer this fix bounds.
func (e *clearErrors) addExceptNotFound(op string, err error) {
	if err == nil || dataplane.IsKeyNotFound(err) {
		return
	}
	e.add(op, err)
}

// summary returns a single-line description of all accumulated failures,
// bounded to clearErrorsPartsCap distinct entries plus a trailing overflow
// count so the string can never grow O(matches).
func (e *clearErrors) summary() string {
	if e.overflow == 0 {
		return strings.Join(e.parts, "; ")
	}
	return fmt.Sprintf("%s; …and %d more", strings.Join(e.parts, "; "), e.overflow)
}

// apply records the accumulated failure count and summary on the
// response so a remote caller learns the clear was partial.
func (e *clearErrors) apply(resp *pb.ClearSessionsResponse) {
	resp.Failures = int32(e.count)
	resp.FailureSummary = e.summary()
}

func sessionStateName(state uint8) string {
	switch state {
	case dataplane.SessStateNone:
		return "None"
	case dataplane.SessStateNew:
		return "New"
	case dataplane.SessStateSynSent:
		return "SYN_SENT"
	case dataplane.SessStateSynRecv:
		return "SYN_RECV"
	case dataplane.SessStateEstablished:
		return "Established"
	case dataplane.SessStateFINWait:
		return "FIN_WAIT"
	case dataplane.SessStateCloseWait:
		return "CLOSE_WAIT"
	case dataplane.SessStateTimeWait:
		return "TIME_WAIT"
	case dataplane.SessStateClosed:
		return "Closed"
	default:
		return fmt.Sprintf("Unknown(%d)", state)
	}
}

func sessionEntryV4(key dataplane.SessionKey, val dataplane.SessionValue, now uint64, zoneNames map[uint16]string, policyNames map[uint32]string, zoneIfaces map[uint16][]string, egressIfaces map[sessionEgressKey]string, haActive bool) *pb.SessionEntry { // haActive retained for compat; HA is overwritten by caller when RG known
	inIf := sessionIngressIfaceDisplay(val.IngressIfindex, val.IngressVlanID, val.IngressZone, zoneIfaces, egressIfaces)
	if inIf == "" {
		inIf = zoneNames[val.IngressZone]
	}
	outIf := sessionEgressIfaceDisplay(val.FibIfindex, val.FibVlanID, val.EgressZone, zoneIfaces, egressIfaces)
	if outIf == "" {
		outIf = zoneNames[val.EgressZone]
	}
	se := &pb.SessionEntry{
		SrcAddr:  net.IP(key.SrcIP[:]).String(),
		DstAddr:  net.IP(key.DstIP[:]).String(),
		SrcPort:  uint32(ntohs(key.SrcPort)),
		DstPort:  uint32(ntohs(key.DstPort)),
		Protocol: protoName(key.Protocol),
		State:    sessionStateName(val.State),
		PolicyId: val.PolicyID,
		// #4626: reserved ids must not be resolved through the compiled map.
		PolicyName:       dataplane.SessionPolicyName(policyNames, val.PolicyID),
		IngressZone:      uint32(val.IngressZone),
		EgressZone:       uint32(val.EgressZone),
		IngressZoneName:  zoneNames[val.IngressZone],
		EgressZoneName:   zoneNames[val.EgressZone],
		IngressInterface: inIf,
		EgressInterface:  outIf,
		FwdPackets:       val.FwdPackets,
		FwdBytes:         val.FwdBytes,
		RevPackets:       val.RevPackets,
		RevBytes:         val.RevBytes,
		TimeoutSeconds:   val.Timeout,
		SessionId:        val.SessionID,
		HaActive:         haActive,
		HaState:          haStateFromActive(haActive),
		Origin:           sessionOriginLabel(val.Flags),
	}
	if val.Created > 0 && now > val.Created {
		se.AgeSeconds = int64(now - val.Created)
	}
	if val.LastSeen > 0 && now > val.LastSeen {
		se.IdleSeconds = int64(now - val.LastSeen)
	}
	var natParts []string
	if val.Flags&dataplane.SessFlagSNAT != 0 {
		port := effectiveNATSrcPort(val.Flags, ntohs(val.NATSrcPort), ntohs(key.SrcPort))
		natParts = append(natParts, fmt.Sprintf("SNAT %s:%d", val.NATSrcAddr(), port))
		se.NatSrcAddr = val.NATSrcAddr().String()
		se.NatSrcPort = uint32(port)
	}
	if val.Flags&dataplane.SessFlagDNAT != 0 {
		port := effectiveNATDstPort(val.Flags, ntohs(val.NATDstPort), ntohs(key.DstPort))
		natParts = append(natParts, fmt.Sprintf("DNAT %s:%d", val.NATDstAddr(), port))
		se.NatDstAddr = val.NATDstAddr().String()
		se.NatDstPort = uint32(port)
	}
	se.Nat = strings.Join(natParts, "; ")
	return se
}

func sessionEntryV6(key dataplane.SessionKeyV6, val dataplane.SessionValueV6, now uint64, zoneNames map[uint16]string, policyNames map[uint32]string, zoneIfaces map[uint16][]string, egressIfaces map[sessionEgressKey]string, haActive bool) *pb.SessionEntry {
	inIf := sessionIngressIfaceDisplay(val.IngressIfindex, val.IngressVlanID, val.IngressZone, zoneIfaces, egressIfaces)
	if inIf == "" {
		inIf = zoneNames[val.IngressZone]
	}
	outIf := sessionEgressIfaceDisplay(val.FibIfindex, val.FibVlanID, val.EgressZone, zoneIfaces, egressIfaces)
	if outIf == "" {
		outIf = zoneNames[val.EgressZone]
	}
	se := &pb.SessionEntry{
		SrcAddr:  net.IP(key.SrcIP[:]).String(),
		DstAddr:  net.IP(key.DstIP[:]).String(),
		SrcPort:  uint32(ntohs(key.SrcPort)),
		DstPort:  uint32(ntohs(key.DstPort)),
		Protocol: protoName(key.Protocol),
		State:    sessionStateName(val.State),
		PolicyId: val.PolicyID,
		// #4626: reserved ids must not be resolved through the compiled map.
		PolicyName:       dataplane.SessionPolicyName(policyNames, val.PolicyID),
		IngressZone:      uint32(val.IngressZone),
		EgressZone:       uint32(val.EgressZone),
		IngressZoneName:  zoneNames[val.IngressZone],
		EgressZoneName:   zoneNames[val.EgressZone],
		IngressInterface: inIf,
		EgressInterface:  outIf,
		FwdPackets:       val.FwdPackets,
		FwdBytes:         val.FwdBytes,
		RevPackets:       val.RevPackets,
		RevBytes:         val.RevBytes,
		TimeoutSeconds:   val.Timeout,
		SessionId:        val.SessionID,
		HaActive:         haActive,
		HaState:          haStateFromActive(haActive),
		Origin:           sessionOriginLabel(val.Flags),
	}
	if val.Created > 0 && now > val.Created {
		se.AgeSeconds = int64(now - val.Created)
	}
	if val.LastSeen > 0 && now > val.LastSeen {
		se.IdleSeconds = int64(now - val.LastSeen)
	}
	var natParts []string
	if val.Flags&dataplane.SessFlagSNAT != 0 {
		port := effectiveNATSrcPort(val.Flags, ntohs(val.NATSrcPort), ntohs(key.SrcPort))
		natParts = append(natParts, fmt.Sprintf("SNAT [%s]:%d", net.IP(val.NATSrcIP[:]).String(), port))
		se.NatSrcAddr = net.IP(val.NATSrcIP[:]).String()
		se.NatSrcPort = uint32(port)
	}
	if val.Flags&dataplane.SessFlagDNAT != 0 {
		port := effectiveNATDstPort(val.Flags, ntohs(val.NATDstPort), ntohs(key.DstPort))
		natParts = append(natParts, fmt.Sprintf("DNAT [%s]:%d", net.IP(val.NATDstIP[:]).String(), port))
		se.NatDstAddr = net.IP(val.NATDstIP[:]).String()
		se.NatDstPort = uint32(port)
	}
	se.Nat = strings.Join(natParts, "; ")
	return se
}

// sessionIfaceMatches checks whether ifName matches a filter interface name,
// including parent-to-subinterface matching (e.g. "ge-0/0/0" matches "ge-0/0/0.50").
func sessionIfaceMatches(filter, ifName string) bool {
	if ifName == "" {
		return false
	}
	return ifName == filter || strings.HasPrefix(ifName, filter+".")
}

// sessionIfaceMatchesAny reports whether ANY candidate interface name
// matches the operator's filter (see sessionIfaceMatches). The candidate
// lists come from resolveSessionIngressIfaces / resolveSessionEgressIfaces,
// which return one exact name when the session carries a corroborated
// identity and the zone approximation otherwise. A zone binds more than one
// interface, so a single-name comparison could only ever answer for the
// first (#6960).
func sessionIfaceMatchesAny(filter string, ifNames []string) bool {
	for _, ifName := range ifNames {
		if sessionIfaceMatches(filter, ifName) {
			return true
		}
	}
	return false
}

// zoneBindsIface reports whether zoneMembers contains an entry naming the
// same logical interface as ifName. The two come from different tables and
// spell a unit differently — a zone binds "ge-0/0/0.0" while the
// {ifindex, VLAN} name map renders unit 0 as the bare "ge-0/0/0" — and a
// zone may bind a PARENT to cover all of its units. So the comparison is
// the same parent/unit equivalence sessionIfaceMatches uses, in both
// directions, not string equality.
func zoneBindsIface(zoneMembers []string, ifName string) bool {
	if ifName == "" {
		return false
	}
	for _, member := range zoneMembers {
		if member == "" {
			continue
		}
		if member == ifName ||
			strings.HasPrefix(member, ifName+".") ||
			strings.HasPrefix(ifName, member+".") {
			return true
		}
	}
	return false
}

// sessionIngressIfaceIdentity resolves the interface name a session's
// RECORDED ingress identity ({IngressIfindex, IngressVlanID}, stamped by the
// dataplane at install — #4983) names in the CURRENT interface table, and
// reports whether that name is CORROBORATED by the session's own recorded
// ingress zone.
//
// The corroboration check exists because the two halves of the lookup come
// from different points in time: the ifindex was recorded at install, the
// name map is rebuilt from the current config and the current kernel
// ifindexes at every query. A kernel ifindex is RECYCLED — a tunnel, VLAN
// unit or XFRM interface is destroyed and its number handed to a different
// interface later — so a stale ifindex can HIT the rebuilt map and name an
// interface the session never arrived on (#6987). An uncorroborated hit is
// therefore not returned as fact: callers widen (the filter) or decline to
// name an interface at all (the display).
//
// Two distinct situations produce an uncorroborated hit and the row cannot tell
// them apart: a recycled ifindex (the name is wrong), and an interface REZONED
// since the session installed (the name is right, the zone moved). Because the
// filter feeds `clear`, the tie breaks toward NOT acting on the name: an
// uncorroborated hit is treated as a MISS and the zone answers instead — the
// same answer this surface gave before it read the identity at all. Selecting
// on an untrustworthy name would DELETE sessions that never touched the named
// interface, which is the failure #6960 exists to remove; a rezone that loses
// one route in is recoverable and the row is still reachable through its
// egress arm and by zone.
//
// Residual, deliberately not closed here: a recycle WITHIN one zone
// corroborates and still names the wrong sibling (#7239). Separating those
// needs an install-time generation carried on the session row itself — a
// dataplane wire change, out of scope for a control-plane fix. The EGRESS
// resolution below carries the same hazard uncorroborated (#7240).
func sessionIngressIfaceIdentity(ingressIfindex uint32, ingressVlanID uint16, ingressZone uint16, zoneIfaces map[uint16][]string, egressIfaces map[sessionEgressKey]string) (string, bool) {
	if ingressIfindex == 0 {
		return "", false
	}
	ifName := egressIfaces[sessionEgressKey{Ifindex: ingressIfindex, VlanID: ingressVlanID}]
	if ifName == "" {
		return "", false
	}
	return ifName, zoneBindsIface(zoneIfaces[ingressZone], ifName)
}

// resolveSessionIngressIfaces resolves a session's candidate INGRESS
// interface names for FILTER matching.
//
// A corroborated identity collapses the candidate set to the single
// interface the first packet actually arrived on, which is what removes the
// #6960 over-reach: before this the ingress arm read zoneIfaces[IngressZone]
// and so did not depend on the session at all, and `clear security flow
// session interface <name>` through gRPC deleted every session in that zone.
//
// Everything else falls back to EVERY interface bound to the ingress zone
// rather than to nothing, because a filter that answers "matches nothing"
// hides a live session from `show` and leaves it behind on `clear`. Ingress
// identity 0 — the reverse companion, an HA peer-synced row (#7095 does not
// sync it), the host-outbound GRE encapsulation path — a non-zero ifindex the
// config cannot name, and an uncorroborated hit all take that fallback.
func resolveSessionIngressIfaces(ingressIfindex uint32, ingressVlanID uint16, ingressZone uint16, zoneIfaces map[uint16][]string, egressIfaces map[sessionEgressKey]string) []string {
	return resolveSessionIngressIfacesAmb(ingressIfindex, ingressVlanID, ingressZone, zoneIfaces, egressIfaces, nil)
}

// resolveSessionIngressIfacesAmb is resolveSessionIngressIfaces with
// the table's ambiguity set: a REFUSED recorded identity (shared
// device, wg0.0/wg0.1 on one TUN) narrows to parent-named candidates
// instead of broadening to every zone member, so `clear interface
// wg0.1` cannot delete wg0.0's sessions through the fallback (#16065).
// A genuinely absent identity (0 / unnameable / peer-synced) keeps
// the zone fallback above.
func resolveSessionIngressIfacesAmb(ingressIfindex uint32, ingressVlanID uint16, ingressZone uint16, zoneIfaces map[uint16][]string, egressIfaces map[sessionEgressKey]string, ambiguous map[sessionEgressKey]struct{}) []string {
	if ifName, corroborated := sessionIngressIfaceIdentity(ingressIfindex, ingressVlanID, ingressZone, zoneIfaces, egressIfaces); corroborated {
		return []string{ifName}
	}
	if ingressIfindex != 0 {
		if _, refused := ambiguous[sessionEgressKey{Ifindex: ingressIfindex, VlanID: ingressVlanID}]; refused {
			return narrowedAmbiguousCandidates(zoneIfaces[ingressZone])
		}
	}
	return zoneIfaces[ingressZone]
}

// narrowedAmbiguousCandidates returns the single common parent name
// of a zone's members (e.g. "wg0" for [wg0.0 wg0.1]), or nil when the
// members span several parents. Only a filter naming that parent
// exactly matches it (sessionIfaceMatches: exact, or candidate
// starting with filter+"." — "wg0" matches filter "wg0", never
// filter "wg0.1"), so a sibling-unit filter cannot reach the row.
func narrowedAmbiguousCandidates(members []string) []string {
	parent := ""
	for _, m := range members {
		p := m
		if i := strings.Index(m, "."); i >= 0 {
			p = m[:i]
		}
		if parent == "" {
			parent = p
			continue
		}
		if p != parent {
			return nil
		}
	}
	if parent == "" {
		return nil
	}
	return []string{parent}
}

// resolveSessionEgressIfaces resolves a session's candidate EGRESS interface
// names from the recorded FIB result, falling back to EVERY interface bound
// to the egress zone (#6960 — the zone's FIRST interface answered for all of
// them).
func resolveSessionEgressIfaces(fibIfindex uint32, fibVlanID uint16, egressZone uint16, zoneIfaces map[uint16][]string, egressIfaces map[sessionEgressKey]string) []string {
	return resolveSessionEgressIfacesAmb(fibIfindex, fibVlanID, egressZone, zoneIfaces, egressIfaces, nil)
}

// resolveSessionEgressIfacesAmb is the egress twin of
// resolveSessionIngressIfacesAmb (#16065 refused-key narrowing).
func resolveSessionEgressIfacesAmb(fibIfindex uint32, fibVlanID uint16, egressZone uint16, zoneIfaces map[uint16][]string, egressIfaces map[sessionEgressKey]string, ambiguous map[sessionEgressKey]struct{}) []string {
	if fibIfindex != 0 {
		if ifName, ok := egressIfaces[sessionEgressKey{Ifindex: fibIfindex, VlanID: fibVlanID}]; ok && ifName != "" {
			return []string{ifName}
		}
		if _, refused := ambiguous[sessionEgressKey{Ifindex: fibIfindex, VlanID: fibVlanID}]; refused {
			return narrowedAmbiguousCandidates(zoneIfaces[egressZone])
		}
	}
	return zoneIfaces[egressZone]
}

// sessionIngressIfaceDisplay resolves the single interface name to REPORT for
// a session's ingress, or "" when no interface name is defensible and the
// caller should fall back to the zone name.
//
// Reporting is stricter than filtering. A filter that is too wide costs the
// operator extra rows; a name in an interface column is read as fact and
// becomes the input to an incident decision, so it is only printed when it
// is one of:
//
//   - a CORROBORATED recorded identity — exact;
//   - the ingress zone's single bound interface, when no identity is carried
//     at all: with one member the zone approximation has exactly one answer,
//     so it is not an approximation.
//
// An UNCORROBORATED hit prints nothing, even if the zone has one member: the
// row carries positive evidence that the interface table and the recorded
// zone disagree, which is the one case where a confident name is most likely
// to be the wrong one (#6987).
func sessionIngressIfaceDisplay(ingressIfindex uint32, ingressVlanID uint16, ingressZone uint16, zoneIfaces map[uint16][]string, egressIfaces map[sessionEgressKey]string) string {
	ifName, corroborated := sessionIngressIfaceIdentity(ingressIfindex, ingressVlanID, ingressZone, zoneIfaces, egressIfaces)
	if corroborated {
		return ifName
	}
	// An UNCORROBORATED hit reports nothing, even when the zone binds exactly
	// one interface: the row carries positive evidence that the interface
	// table and its own recorded ingress zone disagree, which is the one case
	// where a confident name is most likely to be the wrong one (#6987).
	if ifName != "" {
		return ""
	}
	return zoneDisplayIface(zoneIfaces[ingressZone])
}

// sessionEgressIfaceDisplay is the egress counterpart: the FIB-resolved name
// when the session carries one, else the egress zone's single bound
// interface, else "" so the caller reports the zone.
func sessionEgressIfaceDisplay(fibIfindex uint32, fibVlanID uint16, egressZone uint16, zoneIfaces map[uint16][]string, egressIfaces map[sessionEgressKey]string) string {
	if fibIfindex != 0 {
		if ifName, ok := egressIfaces[sessionEgressKey{Ifindex: fibIfindex, VlanID: fibVlanID}]; ok && ifName != "" {
			return ifName
		}
	}
	return zoneDisplayIface(zoneIfaces[egressZone])
}

// zoneDisplayIface is the zone-derived interface name to report when a session
// carries no usable identity: the zone's interface when it binds exactly ONE,
// else "" so the caller reports the zone.
//
// With one member the zone approximation has exactly one answer, so it is not
// an approximation. With two or more, naming the first is one interface
// answering for all of its siblings — the reporting counterpart of the #6960
// filter defect, and a claim the row does not support (#6987).
func zoneDisplayIface(zoneMembers []string) string {
	if len(zoneMembers) == 1 {
		return zoneMembers[0]
	}
	return ""
}

func monotonicSeconds() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)
}

// --- Cursor-based pagination helpers for GetSessions ---

// Page token format: "v4:<hex-key>" | "v6:<hex-key>" | "v6start"
// v4:<key> means "resume v4 iteration after this key, then v6"
// v6:<key> means "v4 done, resume v6 iteration after this key"
// v6start means "v4 done, start v6 from the beginning"

func encodePageTokenV4(key dataplane.SessionKey) string {
	b := make([]byte, binary.Size(key))
	copy(b[0:4], key.SrcIP[:])
	copy(b[4:8], key.DstIP[:])
	binary.NativeEndian.PutUint16(b[8:10], key.SrcPort)
	binary.NativeEndian.PutUint16(b[10:12], key.DstPort)
	b[12] = key.Protocol
	// pad bytes b[13:16]
	return base64.RawURLEncoding.EncodeToString([]byte("v4:" + hex.EncodeToString(b)))
}

func encodePageTokenV6(key dataplane.SessionKeyV6) string {
	b := make([]byte, binary.Size(key))
	copy(b[0:16], key.SrcIP[:])
	copy(b[16:32], key.DstIP[:])
	binary.NativeEndian.PutUint16(b[32:34], key.SrcPort)
	binary.NativeEndian.PutUint16(b[34:36], key.DstPort)
	b[36] = key.Protocol
	// pad bytes b[37:40]
	return base64.RawURLEncoding.EncodeToString([]byte("v6:" + hex.EncodeToString(b)))
}

func encodePageTokenV6Start() string {
	return base64.RawURLEncoding.EncodeToString([]byte("v6start"))
}

// maxPageTokenLen caps the encoded page_token before any base64/hex decode
// (#5649, C181-C11). The longest legitimate token is "v6:" plus the hex of a
// SessionKeyV6 (base64 of ~83 bytes, under 128); anything larger is
// noncanonical. Without this cap a caller could send a token near the 16 MiB
// gRPC receive limit and force transient base64/hex allocations many times the
// key size before the ABI prefix decode discards the excess. 256 leaves ample
// headroom for the real formats while rejecting the amplification.
const maxPageTokenLen = 256

// parsePageToken returns kind ("v4", "v6", "v6start") and raw key bytes.
func parsePageToken(token string) (kind string, keyBytes []byte, err error) {
	if len(token) > maxPageTokenLen {
		return "", nil, fmt.Errorf("page_token too long: %d bytes", len(token))
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", nil, fmt.Errorf("invalid page_token encoding: %w", err)
	}
	s := string(raw)
	if s == "v6start" {
		return "v6start", nil, nil
	}
	if strings.HasPrefix(s, "v4:") {
		b, err := hex.DecodeString(s[3:])
		if err != nil {
			return "", nil, fmt.Errorf("invalid v4 page_token hex: %w", err)
		}
		return "v4", b, nil
	}
	if strings.HasPrefix(s, "v6:") {
		b, err := hex.DecodeString(s[3:])
		if err != nil {
			return "", nil, fmt.Errorf("invalid v6 page_token hex: %w", err)
		}
		return "v6", b, nil
	}
	return "", nil, fmt.Errorf("invalid page_token prefix")
}

func decodeSessionKeyV4(b []byte) (dataplane.SessionKey, error) {
	var key dataplane.SessionKey
	// #5649 (C181-C11): require the EXACT ABI key length. A `<` check accepted
	// trailing bytes, so many distinct oversized tokens hex-decoded to the same
	// cursor (a noncanonical opaque token) and amplified allocations. The
	// encoder always emits exactly binary.Size(key) bytes.
	if len(b) != binary.Size(key) {
		return key, fmt.Errorf("v4 key wrong length: %d (want %d)", len(b), binary.Size(key))
	}
	copy(key.SrcIP[:], b[0:4])
	copy(key.DstIP[:], b[4:8])
	key.SrcPort = binary.NativeEndian.Uint16(b[8:10])
	key.DstPort = binary.NativeEndian.Uint16(b[10:12])
	key.Protocol = b[12]
	return key, nil
}

func decodeSessionKeyV6(b []byte) (dataplane.SessionKeyV6, error) {
	var key dataplane.SessionKeyV6
	// #5649 (C181-C11): exact ABI key length — see decodeSessionKeyV4.
	if len(b) != binary.Size(key) {
		return key, fmt.Errorf("v6 key wrong length: %d (want %d)", len(b), binary.Size(key))
	}
	copy(key.SrcIP[:], b[0:16])
	copy(key.DstIP[:], b[16:32])
	key.SrcPort = binary.NativeEndian.Uint16(b[32:34])
	key.DstPort = binary.NativeEndian.Uint16(b[34:36])
	key.Protocol = b[36]
	return key, nil
}
