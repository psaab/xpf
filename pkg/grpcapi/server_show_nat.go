// NAT-related ShowText case bodies.
//
// #1687: the byte-identical NAT renderers (static, nptv6,
// persistent-nat, persistent-nat-detail, source-rule-detail,
// dest-rule-detail, nat64) are extracted to the shared pkg/natshow
// package so the gRPC ShowText path and the CLI show path single-source
// them. The methods below are thin sink-binding wrappers that pass the
// gRPC *strings.Builder as the io.Writer. NAT64 joined the shared set
// in #16681: the two copies had diverged (gRPC omitted zone/RI scope,
// both omitted source-address scope), and they now single-source
// natshow.RenderNAT64 with the gRPC empty message as canonical.
//
// History: Phase 3 of #1043 first extracted these case bodies from the
// ShowText switch into dedicated methods (verbatim, no behavior change).

package grpcapi

import (
	"context"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/diagcmd"
	"github.com/psaab/xpf/pkg/natshow"
)

// showNATStatic renders `cli show security nat static` — static NAT and
// NPTv6 rule-sets from configuration.
func (s *Server) showNATStatic(cfg *config.Config, buf *strings.Builder) {
	natshow.RenderStatic(buf, cfg)
}
func (s *Server) showNATStaticRule(cfg *config.Config, buf *strings.Builder, detail bool) {
	natshow.RenderStaticRule(buf, cfg, detail)
}

// showNATNPTv6 renders `cli show security nat nptv6` — only the NPTv6
// rules within the static rule-sets.
func (s *Server) showNATNPTv6(cfg *config.Config, buf *strings.Builder) {
	natshow.RenderNPTv6(buf, cfg)
}

// acquireNATSnapshotRead takes a diagcmd.SnapshotReadLimiter slot for a
// `show security nat` topic that copies an IN-PROCESS structure rather than
// walking the conntrack table.
//
// #8151: `persistent-nat` used acquireNATShowWalk above, charging the
// session-scan budget for work that is not a session scan.
// `natshow.RenderPersistent`'s only dataplane read is
// `PersistentNATTable.All()` — an O(bindings) snapshot copy under that table's
// own RWMutex — so it touches no conntrack bucket and contends with nothing
// the session walks contend for. Pinned by TestRenderPersistentDrivesNoWalk7315
// and TestShowTextPersistentNATDrivesNoWalk7315, which count conntrack rows
// visited and require zero; if a walk is ever added here those red, and this
// topic must move back to acquireNATShowWalk.
//
// The bound is kept, on a separate budget. ShowText is fabric-reachable, so
// this surface is peer-reachable and an O(bindings) allocation is still worth
// bounding — but sharing the 4-slot session budget meant a peer polling
// persistent-nat could starve `GET /api/v1/sessions`, `GetSessions` and
// `GetStatus`'s SessionCount. Removing the bound outright would have been a
// security-shaped change smuggled into a correction about which budget applies.
//
// No AcquireCtx: RenderPersistent takes no context and drives no cancellable
// work, so a lease context here would be a cancellation guarantee over
// nothing. Admission is the only half that means anything for a map copy.
func (s *Server) acquireNATSnapshotRead(what string) (func(), error) {
	release, err := diagcmd.SnapshotReadLimiter.Acquire()
	if err != nil {
		return nil, status.Errorf(codes.ResourceExhausted,
			"%s: snapshot-read concurrency limit reached; retry shortly", what)
	}
	return release, nil
}

// acquireNATShowWalk takes a sessionWalkLimiter slot for a `show security nat`
// topic that drives a full v4+v6 conntrack walk inside pkg/natshow (#6553),
// and returns the ADMISSION-LEASE context the walk must run under (#7315).
//
// These topics are reachable over the FABRIC listener (ShowText is on
// fabricAllowedUnaryMethods), unlike the loopback-only NAT RPCs, and before
// #6553 they walked the whole table with no admission at all.
//
// #6553 could only land the ADMISSION half: pkg/natshow's Render* helpers took
// no context and are shared with pkg/cli, so it used the plain Acquire and
// disclosed cancellation as a residual. #7315 threads the context through
// pkg/natshow, so this now AcquireCtx's and hands the lease context down.
// Admission bounds CONCURRENCY; the lease bounds DURATION under a
// disconnected client — and the two fail independently, because a handler can
// hold its slot correctly and still run the walk to completion after the
// client is gone. That matters here specifically because REST and gRPC alias
// ONE 4-slot diagcmd.SessionWalkLimiter: the slot a departed client's walk
// keeps is a slot the REST surfaces that DO honour cancellation are queueing
// for.
//
// AcquireCtx rather than Acquire also makes these topics consistent with
// GetNATPoolStats / GetNATDestination (server_nat.go), which have taken the
// lease form since #6553. There is no in-process delegation under ShowText
// today, so the lease-REUSE arm of AcquireCtx is not exercised from here; it
// is the cancellation propagation that is load-bearing.
//
// ShowText returns this handler error verbatim, so an over-cap topic surfaces
// as codes.ResourceExhausted.
func (s *Server) acquireNATShowWalk(ctx context.Context, what string) (func(), context.Context, error) {
	release, walkCtx, err := sessionWalkLimiter.AcquireCtx(ctx)
	if err != nil {
		return nil, ctx, status.Errorf(codes.ResourceExhausted,
			"%s: session scan concurrency limit reached; retry shortly", what)
	}
	return release, walkCtx, nil
}

// showPersistentNAT renders the persistent-NAT bindings table with
// remaining timeout per binding.
//
// It passes NO context to the renderer because RenderPersistent drives no
// conntrack walk — its only dataplane read is an O(bindings) snapshot copy of
// the in-process persistent-NAT map under that table's own RWMutex. #7315's
// premise counted it among the four walking topics, citing two persistent.go
// line numbers that are both inside RenderPersistentDetail. Giving it a
// context would be a cancellation guarantee over nothing.
//
// #8151 resolved that judgement: the bound is kept but moved to
// diagcmd.SnapshotReadLimiter, its own budget, so it no longer competes with
// full-table scans. See acquireNATSnapshotRead.
func (s *Server) showPersistentNAT(_ context.Context, buf *strings.Builder) error {
	release, err := s.acquireNATSnapshotRead("persistent-nat")
	if err != nil {
		return err
	}
	defer release()
	natshow.RenderPersistent(buf, s.dp)
	return nil
}

// showNATSourceRuleDetail renders detailed source NAT rule information,
// including pool details, translation hit counters, and active session
// counts per rule-set.
func (s *Server) showNATSourceRuleDetail(ctx context.Context, cfg *config.Config, buf *strings.Builder) error {
	release, walkCtx, err := s.acquireNATShowWalk(ctx, "nat-source-rule-detail")
	if err != nil {
		return err
	}
	defer release()
	natshow.RenderSourceRuleDetailWithRuntime(walkCtx, buf, cfg, s.dp, s.applyResult, func() natshow.RuntimeVerdicts {
		v := s.natRuntimeVerdicts()
		if !v.Available {
			return nil
		}
		if len(v.SourceNATRuleVerdicts) > 0 {
			out := make(natshow.RuntimeVerdicts, len(v.SourceNATRuleVerdicts))
			for k, reason := range v.SourceNATRuleVerdicts {
				out[natshow.SourceRuleRuntimeKey(k.RuleSet, k.Rule)] = reason
			}
			return out
		}
		if len(v.SourceNATRules) == 0 {
			return nil
		}
		return natshow.RuntimeVerdicts(v.SourceNATRules)
	}())
	return nil
}

// showNATDestRuleDetail renders detailed destination NAT rule
// information, including pool address/port, translation hit counters,
// and active session counts per rule-set.
func (s *Server) showNATDestRuleDetail(ctx context.Context, cfg *config.Config, buf *strings.Builder) error {
	release, walkCtx, err := s.acquireNATShowWalk(ctx, "nat-dest-rule-detail")
	if err != nil {
		return err
	}
	defer release()
	natshow.RenderDestRuleDetail(walkCtx, buf, cfg, s.dp, s.applyResult)
	return nil
}

// showPersistentNATDetail renders per-binding detail for persistent-NAT
// bindings, including current session counts per (NAT IP, NAT port).
func (s *Server) showPersistentNATDetail(ctx context.Context, buf *strings.Builder) error {
	release, walkCtx, err := s.acquireNATShowWalk(ctx, "persistent-nat-detail")
	if err != nil {
		return err
	}
	defer release()
	natshow.RenderPersistentDetail(walkCtx, buf, s.dp)
	return nil
}

// showNAT64 renders `cli show security nat nat64` — NAT64 rule-sets
// from configuration.
func (s *Server) showNAT64(cfg *config.Config, buf *strings.Builder) {
	v := s.natRuntimeVerdicts()
	var runtime natshow.RuntimeVerdicts
	if v.Available && len(v.NAT64Rules) > 0 {
		runtime = natshow.RuntimeVerdicts(v.NAT64Rules)
	}
	natshow.RenderNAT64(buf, cfg, runtime)
}
