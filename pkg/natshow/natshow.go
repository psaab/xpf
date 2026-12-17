// Package natshow renders the security/NAT operational show topics that
// the gRPC ShowText path (pkg/grpcapi/server_show_nat.go) and the CLI
// show path (pkg/cli/cli_show_nat.go) previously duplicated verbatim.
//
// Background (#1687, promoted from #1661 item 3): the broad "shared
// security/NAT/flow presentation package" premise was killed at plan
// time — the security topics (alg, address-book, applications, screen,
// ike, security-log, dynamic-address) are independently authored,
// structurally divergent operator contracts and are intentionally NOT
// shared. The NAT detail/table renderers, by contrast, were
// byte-identical between the two consumers (differing only in the
// output sink: gRPC writes a *strings.Builder, the CLI prints to
// os.Stdout, plus a return/return-nil wrapper). Those six renderers
// move here behind an io.Writer sink so both consumers single-source
// them. Golden tests on both consumers assert byte-identical output
// vs the pre-extraction master behavior.
//
// The functions take the gRPC behavior as the canonical contract (the
// gRPC nil/empty guards are reproduced verbatim; the trailing-newline
// shape is the gRPC "\n\n" form, which equals the CLI's
// fmt.Printf("...\n")+fmt.Println() byte-for-byte).
//
// This package imports root pkg/dataplane only for the session/counter
// types named by the session-iteration callbacks and counter reads
// (SessionKey/Value, CounterValue, PersistentNATTable). That import is
// tracked in the #1451 retirement-boundary canary allowlist
// (pkg/dataplane/retirement_boundary_canary_test.go) and the docs table
// in docs/pr/1373-retire-ebpf-dataplane/README.md — it is a net-neutral
// consolidation of the import that already lived in the two source
// files, not #1451 regressing. natshow must never import pkg/grpcapi or
// pkg/cli.
//
// # Session walks and cancellation
//
// Three of the renderers here tally live sessions by walking the FULL v4+v6
// conntrack table: RenderPersistentDetail, RenderSourceRuleDetail and
// RenderDestRuleDetail. Each takes a context.Context and routes its walk
// through the single walkSessionValues authority (walk.go), which is the ONLY
// place that samples the context — a per-renderer visitor cannot decide to
// keep walking, so a renderer added later inherits the check.
//
// The context is the caller's ADMISSION-LEASE context on the gRPC ShowText
// path (diagcmd.Limiter.AcquireCtx via pkg/grpcapi/server_show_nat.go) and
// context.Background() on the local CLI path, which has no request to cancel.
// Admission bounds how MANY walks run at once; the lease bounds how LONG one
// runs for a client that has already disconnected. Both matter because REST
// and gRPC alias ONE 4-slot diagcmd.SessionWalkLimiter (#6553 admission,
// #7315 cancellation).
//
// RenderPersistent is NOT one of the walking renderers and takes no context:
// its only dataplane read is PersistentNATTable.All(), an in-process snapshot
// copy. Renderers that read config alone (RenderStatic, RenderStaticRule,
// RenderNPTv6, RenderNAT64) take no context for the same reason; RenderNAT64
// (#16681) additionally takes the #16547 runtime verdict map, not a Reader.
package natshow

import (
	"errors"
	"fmt"
	"io"

	"github.com/psaab/xpf/pkg/config"

	"github.com/psaab/xpf/pkg/dataplane"
)

// noteSessionScanError emits a caveat line when a dataplane session scan
// that backs the per-rule / per-binding "active session" counts failed.
// The detail renderers scan the conntrack table to tally sessions; a
// transient read error (map busy, dataplane reload) otherwise left the
// counts silently understated — a zero that reads as "no sessions"
// rather than "could not read". Surfacing the error tells the operator
// the displayed counts are partial (#5557).
//
// A walk stopped by cancellation (ErrSessionWalkCancelled, #9902 F-096)
// maps to a "counts are partial" caveat rather than the error line: there
// is no error value to format, and the partial tally still prints.
func noteSessionScanError(w io.Writer, err error) {
	if err == nil {
		return
	}
	if errors.Is(err, ErrSessionWalkCancelled) {
		fmt.Fprintln(w, "Warning: active session counts are partial (session walk cancelled)")
		return
	}
	fmt.Fprintf(w, "Warning: active session counts may be incomplete: %v\n", err)
}

// noteNotInstalled emits the #6534 exclusion annotation for a NAT object the
// userspace snapshot builder drops or disarms. reason is the operator-facing
// text from the shared pkg/config predicate that the BUILDER also consults, so
// the annotation cannot claim something the dataplane disagrees with.
//
// Nothing is printed when reason is empty, so an installed rule's output is
// byte-identical to the pre-#6534 form — the golden tests on both consumers
// keep asserting the same bytes for every healthy config, and only a rule the
// dataplane is genuinely not enforcing gains a line.
//
// The wording leads with NOT INSTALLED rather than appending a parenthetical to
// the Action line: an operator scanning a long rule list is looking down the
// left margin, and a rule that is silently unenforced is exactly the thing that
// must not read as a footnote.
func noteNotInstalled(w io.Writer, reason string) {
	if reason == "" {
		return
	}
	fmt.Fprintf(w, "    Status:                  NOT INSTALLED — %s\n", reason)
}

// noteDNATOffShadowed emits the #9879 partial-shadow warning for a
// destination-NAT `off` rule a narrower later translate rule re-enters. reason
// is the operator-facing text from the shared pkg/config predicate
// (config.DNATOffShadowReason) the COMMIT GATE also consults, so the
// annotation cannot claim something the gate disagrees with. This is
// deliberately NOT a noteNotInstalled: the `off` entry IS installed and still
// exempts the non-overlapping remainder — only the re-entered subspace
// translates. Saying NOT INSTALLED would promise fall-through that does not
// happen (the same reason noteLenientMatchDropped is not one). Nothing is
// printed when reason is empty, so a healthy rule's output is byte-identical
// to the pre-#9879 form.
func noteDNATOffShadowed(w io.Writer, reason string) {
	if reason == "" {
		return
	}
	fmt.Fprintf(w, "    Warning:                 PARTIALLY SHADOWED — %s\n", reason)
}

// noteDNATOffShadowPotential reports a #11352 candidate the config gate cannot
// prove either way. Keep it distinct from PARTIALLY SHADOWED so the show output
// does not claim that the translation definitely wins.
func noteDNATOffShadowPotential(w io.Writer, reason string) {
	if reason == "" {
		return
	}
	fmt.Fprintf(w, "    Warning:                 POTENTIAL SHADOW — %s\n", reason)
}

// noteLenientTerminalAction annotates a rule admitted by the tolerant config
// path despite strict NAT-terminal validation rejecting its reason (#7640/#17253).
//
// It reads config.Config.LenientNATTerminalActionRules rather than re-deriving
// the finding, so the annotation, the xpf_nat_rules_lenient_terminal_action
// gauge and the compile-time warning agree about which rules are affected.
//
// The text names the consequence for the stored reason. Unknown reasons are
// deliberately not interpreted as actionless: they provide no safe annotation.
func noteLenientTerminalAction(w io.Writer, cfg *config.Config, kind, ruleSet, rule string) {
	if cfg == nil {
		return
	}
	for _, r := range cfg.LenientNATTerminalActionRules {
		if r.Kind != kind || r.RuleSet != ruleSet || r.Rule != rule {
			continue
		}
		var consequence string
		switch r.Reason {
		case config.LenientNATTerminalActionReasonActionless:
			// #6823: ONE arm for both kinds, because the decision is that the
			// CONSEQUENCE is kind-independent — an actionless rule is
			// NON-TERMINAL either way. Source NAT reaches that by publishing
			// the rule and letting the Rust matcher's `else` arm continue;
			// destination NAT by not publishing it at all. Naming the
			// MECHANISM per kind is what went wrong before: the destination
			// arm said only "the rule is not published to the dataplane at
			// all", which is true and reads as INERT — the exact framing the
			// #5717/#6820 work retired — so the operator whose DNAT exemption
			// silently does nothing was told the reassuring half of the
			// sentence. The mechanism is already covered on that side by the
			// #6534 NOT INSTALLED line; the consequence is what this one owes.
			consequence = "it installs no translation and does NOT stop rule " +
				"evaluation, so matching traffic falls through to any later " +
				"broader rule"
		case config.LenientNATTerminalActionReasonMultiAction:
			consequence = fmt.Sprintf("it carries %d mutually-exclusive actions; "+
				"all but one are discarded by a fixed precedence, not by "+
				"configuration order", r.Actions)
		case config.LenientNATTerminalActionReasonPackedContradiction:
			consequence = fmt.Sprintf("it packs %d mutually-exclusive terminal modes "+
				"onto one node; the first authored mode takes effect and all remaining "+
				"modes are silently discarded, so their order determines the applied "+
				"action", r.Actions)
		case config.LenientNATTerminalActionReasonDuplicatePools:
			consequence = fmt.Sprintf("the `then` block names %d different pools; "+
				"those names collapse during lowering, and which pool value survives "+
				"depends on the compiled `then` shape. If the compiled rule also "+
				"retains `off`, no pool is translated.", r.Actions)
		default:
			continue
		}
		fmt.Fprintf(w, "    Status:                  ADMITTED BY TOLERANT LOAD — "+
			"a commit would REJECT this rule: %s\n", consequence)
		return
	}
}

// noteLenientMatchDropped annotates a source-NAT rule the TOLERANT config path
// admitted despite its authored `match` constraining nothing (#9874).
//
// It reads rule.LenientMatchDropped directly — the same marker the snapshot
// builder ships and the Rust table fails closed on — so the annotation and the
// dataplane disposition cannot disagree. The rule IS installed (it occupies a
// table slot), which is why this is NOT a noteNotInstalled: it claims in-scope
// flows and the dataplane DROPS them (drop + count) instead of translating,
// and rule evaluation STOPS there rather than falling through. Saying "not
// installed" would tell the operator traffic falls through to later rules,
// which is exactly wrong. The #7640 ADMITTED shape fits instead: the rule
// survives only on the tolerant load / peer-sync / rollback paths, and a
// commit would reject it.
//
// Operative-cause precedence: when this marker is set it is printed INSTEAD
// OF the pool-disarm and tolerant-terminal-action notes, not beside them.
// The poison check runs before action handling in the Rust match loop, so a
// marked rule drops no matter what its pool or action arity is — and the
// terminal-action note's "falls through to any later broader rule" would be
// false beside it. Callers gate those notes on !LenientMatchDropped.
func noteLenientMatchDropped(w io.Writer) {
	fmt.Fprintf(w, "    Status:                  ADMITTED BY TOLERANT LOAD — "+
		"a commit would REJECT this rule: the match block constrains nothing, "+
		"so matching traffic is dropped and rule evaluation stops here (#9874)\n")
}

// noteNotInstalledStatic is noteNotInstalled at the static-NAT renderers' wider
// label column ("Match destination-address:" / "Then static-nat prefix:"), so
// the annotation lines up with the fields it is qualifying instead of hanging
// four columns short of them.
func noteNotInstalledStatic(w io.Writer, reason string) {
	if reason == "" {
		return
	}
	fmt.Fprintf(w, "    Status:                    NOT INSTALLED — %s\n", reason)
}

// Reader is the narrow dataplane surface the NAT renderers need. Both
// the gRPC grpcRuntime (pkg/grpcapi/runtime.go) and the CLI cliRuntime
// (pkg/cli/runtime.go) already satisfy it structurally. A nil Reader is
// permitted and reproduces the "not loaded" / unavailable branches.
// natCounterUnarmed is what a NAT counter renders as when the dataplane is not
// armed (#7423 rows 3+4). It is a positive statement rather than an omitted
// line: a missing row is easy to read past, and the defect being fixed is
// precisely an operator trusting a number that was never measured. One constant
// so the hits row and the session row cannot drift into saying different things
// about the same condition.
const natCounterUnarmed = "n/a (dataplane not armed)"

// natCounterNoID distinguishes a rule with no assigned translation counter
// from a measured zero. In the short window between rule apply and counter-ID
// publication, absence of the ID means the hit count is unknown.
const natCounterNoID = "unknown (no counter assigned)"

// noteNATCounterReadError surfaces failures reading an assigned NAT counter.
// Like noteSessionScanError, the warning keeps an unavailable measurement from
// looking like a rule that saw no traffic.
func noteNATCounterReadError(w io.Writer, err error) {
	if err != nil {
		fmt.Fprintf(w, "Warning: translation hits could not be read: %v\n", err)
	}
}

// natScopeNATCounterUnmeasured is what the rule-set session row renders
// when the tally is keyed by zone pair but the rule-set is not scoped by
// zone on a side (#14579). n/a follows the #7423 contract: no unqualified
// number that is not a measurement.
const natScopeNATCounterUnmeasured = "n/a (rule-set not zone-scoped)"

// natRuleSetZoneScoped reports whether both sides of a source/destination
// NAT rule-set are zone-scoped (or, for destination, the to side is
// absent), so the zone-pair session tally actually keys this rule-set.
// An interface-, routing-instance-, or match-any-scoped side leaves the
// corresponding zone empty, and the {FromZone, ToZone} lookup would miss
// unconditionally — printing its zero would claim an idle rule-set that
// was never measured. Destination rule-sets carry no `to` clause, so an
// empty ToZone/ToInterface/ToRoutingInstance there is the normal
// from-zone-only shape, not a non-zone scope.
func NATRuleSetZoneScoped(rs *config.NATRuleSet, dest bool) bool {
	if rs == nil {
		return false
	}
	if rs.FromZone == "" {
		return false
	}
	if dest {
		return rs.ToZone == "" && rs.ToInterface == "" && rs.ToRoutingInstance == ""
	}
	return rs.ToZone != ""
}

// NATScopeKey is a typed configured-scope key carrying explicit kind and value
// on both from and to axes (distinguishing zone, interface, routing-instance,
// explicit default routing-instance, and match-any) so interface-mode pool
// deduplication never collapses distinct interface or routing-instance scopes
// that share empty zone fields (#20659).
type NATScopeKey struct {
	FromKind  string
	FromValue string
	ToKind    string
	ToValue   string
}

// NATRuleSetScopeKey returns the typed configured-scope key for rs (#20659).
func NATRuleSetScopeKey(rs *config.NATRuleSet) NATScopeKey {
	axis := func(zone, iface, ri string, riDefault bool) (string, string) {
		switch {
		case iface != "":
			return "interface", iface
		case ri != "":
			return "routing-instance", ri
		case riDefault:
			return "routing-instance-default", "default"
		case zone != "":
			return "zone", zone
		default:
			return "any", ""
		}
	}
	if rs == nil {
		return NATScopeKey{FromKind: "any", ToKind: "any"}
	}
	fk, fv := axis(rs.FromZone, rs.FromInterface, rs.FromRoutingInstance, rs.FromRoutingInstanceDefault)
	tk, tv := axis(rs.ToZone, rs.ToInterface, rs.ToRoutingInstance, rs.ToRoutingInstanceDefault)
	return NATScopeKey{FromKind: fk, FromValue: fv, ToKind: tk, ToValue: tv}
}

// natScopePart is one rendered scope side: a kind label and its value.
type natScopePart struct {
	label string
	value string
}

// natScopeParts returns the scope sides to render for a rule-set, in
// from-then-to order. Each side prefers its non-empty #3096 field; a
// zone field that is set wins its side. A side with no field set is
// match-any and renders as "any" rather than a blank zone. Zone values
// carry the quarantine qualifier when the zone is quarantined.
func natScopeParts(rs *config.NATRuleSet, cfg *config.Config, dest bool) (from, to natScopePart, hasTo bool) {
	qualify := func(name string) string {
		if name != "" && config.ZoneQuarantineExcludedReason(name, cfg) != "" {
			return name + " " + config.ZoneQuarantineReferenceQualifier
		}
		return name
	}
	side := func(zone, iface, ri string, riDefault bool) natScopePart {
		switch {
		case iface != "":
			return natScopePart{"interface", iface}
		case ri != "":
			return natScopePart{"routing-instance", ri}
		case riDefault:
			// #16604: explicit master scope, not match-any.
			return natScopePart{"routing-instance", "default"}
		case zone != "":
			return natScopePart{"zone", qualify(zone)}
		default:
			return natScopePart{"zone", "any"}
		}
	}
	if rs == nil {
		return natScopePart{"zone", "any"}, natScopePart{}, false
	}
	from = side(rs.FromZone, rs.FromInterface, rs.FromRoutingInstance, rs.FromRoutingInstanceDefault)
	if dest && rs.ToZone == "" && rs.ToInterface == "" && rs.ToRoutingInstance == "" && !rs.ToRoutingInstanceDefault {
		return from, natScopePart{}, false
	}
	return from, side(rs.ToZone, rs.ToInterface, rs.ToRoutingInstance, rs.ToRoutingInstanceDefault), true
}

// natScopeLine renders the per-rule scope header for the source and
// destination detail renderers. Zone-scoped sides keep the historical
// "From zone: X    To zone: Y" bytes; a non-zone side renders its actual
// scope ("From interface: ge-0/0/1.0") so the operator sees what the
// rule-set matches instead of a blank zone.
func natScopeLine(rs *config.NATRuleSet, cfg *config.Config, dest bool) string {
	from, to, hasTo := natScopeParts(rs, cfg, dest)
	if !hasTo {
		return fmt.Sprintf("From %s: %s", from.label, from.value)
	}
	return fmt.Sprintf("From %s: %s    To %s: %s", from.label, from.value, to.label, to.value)
}

// NATScopeLabelCLI renders one rule-set's scope for the non-detail CLI
// listings (rule-set / rule-all views) in the same vocabulary as the
// detail header: "trust -> untrust" for a source zone pair, the actual
// interface/routing-instance value for a #3096-scoped side, and "any"
// for a match-any side. Destination rule-sets (dest=true) render only
// the from side when they carry no to scope — the historical
// "(from untrust)" spelling.
func NATScopeLabelCLI(rs *config.NATRuleSet, dest bool) string {
	if rs == nil {
		return ""
	}
	from, to, hasTo := natScopeParts(rs, nil, dest)
	part := func(p natScopePart) string {
		if p.label == "zone" {
			return p.value
		}
		return p.label + " " + p.value
	}
	if !hasTo {
		return part(from)
	}
	return part(from) + " -> " + part(to)
}

// NATScopeSlashLabelCLI is NATScopeLabelCLI with "/" between the sides,
// preserving the historical interface-pool row spelling ("trust/untrust").
func NATScopeSlashLabelCLI(rs *config.NATRuleSet) string {
	if rs == nil {
		return ""
	}
	from, to, _ := natScopeParts(rs, nil, false)
	part := func(p natScopePart) string {
		if p.label == "zone" {
			return p.value
		}
		return p.label + " " + p.value
	}
	return part(from) + "/" + part(to)
}

// NATScopePairName renders the historical structured interface-pool name
// "trust->untrust" for a zone pair, and the scope label
// ("interface ge-0/0/1.0 -> zone untrust") for a #3096-scoped rule-set,
// whose empty zones would otherwise render as the meaningless "->".
func NATScopePairName(rs *config.NATRuleSet) string {
	if rs == nil {
		return ""
	}
	if rs.FromZone != "" && rs.ToZone != "" {
		return rs.FromZone + "->" + rs.ToZone
	}
	return NATScopeLabelCLI(rs, false)
}

// NATRuleSetScopeLabel renders a rule-set's full scope as one label for
// structured surfaces (#14579): "zone trust -> zone untrust",
// "interface ge-0/0/1.0 -> zone untrust", "any -> any", and for a
// destination rule-set with no to scope just its from side
// ("routing-instance blue"). It tells a consumer WHY a zone-pair session
// row is absent for this rule-set.
func NATRuleSetScopeLabel(rs *config.NATRuleSet, dest bool) string {
	if rs == nil {
		return ""
	}
	from, to, hasTo := natScopeParts(rs, nil, dest)
	part := func(p natScopePart) string { return p.label + " " + p.value }
	if !hasTo {
		return part(from)
	}
	return part(from) + " -> " + part(to)
}

// NATScopeHeaderCLI renders the "From zone: X, To zone: Y" header the
// non-detail CLI listings historically used, with the #14579 scope
// substitution: a non-zone side renders its actual scope
// ("From interface: ge-0/0/1.0, To zone: untrust") and a match-any side
// renders "any", never a blank. Destination rule-sets with no to scope
// render only the from side. Zone values keep the quarantine qualifier.
func NATScopeHeaderCLI(rs *config.NATRuleSet, cfg *config.Config, dest bool) string {
	from, to, hasTo := natScopeParts(rs, cfg, dest)
	if !hasTo {
		return fmt.Sprintf("From %s: %s", from.label, from.value)
	}
	return fmt.Sprintf("From %s: %s, To %s: %s", from.label, from.value, to.label, to.value)
}

// ZonePairQuarantined reports whether any named zone is excluded by
// StableZoneID/reserved/poisoned zone quarantine or has configured interfaces
// that are ALL quarantined by duplicate membership (#16659/#17691). A zone
// with surviving healthy interfaces (or no configured interfaces) is not
// suppressed by interface quarantine so mixed pairs retain their live tally.
func ZonePairQuarantined(cfg *config.Config, zones ...string) bool {
	if cfg == nil {
		return false
	}
	for _, zoneName := range zones {
		if zoneName == "" {
			continue
		}
		if config.ZoneQuarantineExcludedReason(zoneName, cfg) != "" {
			return true
		}
		zone := cfg.Security.Zones[zoneName]
		if zone == nil || len(zone.Interfaces) == 0 {
			continue
		}
		allQuarantined := true
		for _, ifName := range zone.Interfaces {
			if config.ZoneInterfaceQuarantineReason(cfg, zoneName, ifName) == "" {
				allQuarantined = false
				break
			}
		}
		if allQuarantined {
			return true
		}
	}
	return false
}

type Reader interface {
	IsLoaded() bool
	IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error
	IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error
	ReadNATRuleCounter(counterID uint32) (dataplane.CounterValue, error)
	GetPersistentNAT() *dataplane.PersistentNATTable
}
