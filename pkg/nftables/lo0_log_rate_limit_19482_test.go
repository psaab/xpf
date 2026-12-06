package nftables

import (
	"strings"
	"testing"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// #19482: lo0 `then log` / `then syslog` terms must emit a dedicated
// rate-limited non-terminating nft log rule strictly ahead of the term's
// unconditional counter/verdict rule(s).
//
// FAIL-ON-REVERT:
//   - Restoring unthrottled inline `a.logPrefix(...)` fails every logged cell
//     below (missing `*expr.Limit`, log embedded in the counter/verdict rule).
//   - Placing `*expr.Limit` inline ahead of counter/verdict fails every cell
//     below because a failing nft `limit` stops evaluating remaining expressions
//     in the same rule, causing over-limit packets to skip counters and fail
//     open past `drop`/`reject`.

func assertRateLimitedLogRule19482(t *testing.T, p *nlPlan, rule []expr.Any, wantPrefix string) {
	t.Helper()
	limitIdx := -1
	logIdx := -1
	for i, e := range rule {
		switch x := e.(type) {
		case *expr.Limit:
			if limitIdx != -1 {
				t.Errorf("log rule has duplicate expr.Limit:\n  %s", canonRule(p, rule))
			}
			limitIdx = i
			if x.Type != expr.LimitTypePkts || x.Over || x.Rate != 10 || x.Unit != expr.LimitTimeSecond || x.Burst != 20 {
				t.Errorf("log rule limit = {type=%d over=%t rate=%d unit=%d burst=%d}, want {type=%d over=false rate=10 unit=%d burst=20}",
					x.Type, x.Over, x.Rate, x.Unit, x.Burst,
					expr.LimitTypePkts, expr.LimitTimeSecond)
			}
		case *expr.Log:
			if logIdx != -1 {
				t.Errorf("log rule has duplicate expr.Log:\n  %s", canonRule(p, rule))
			}
			logIdx = i
			wantKey := uint32(1 << unix.NFTA_LOG_PREFIX)
			if x.Key != wantKey || string(x.Data) != wantPrefix {
				t.Errorf("log rule log = {key=%d prefix=%q}, want {key=%d prefix=%q}",
					x.Key, string(x.Data), wantKey, wantPrefix)
			}
		case *expr.Objref:
			t.Errorf("log rule must NOT carry counter objref (over-limit packets would skip counter):\n  %s", canonRule(p, rule))
		case *expr.Verdict:
			t.Errorf("log rule must be non-terminating (no verdict), got verdict(%d):\n  %s", x.Kind, canonRule(p, rule))
		case *expr.Reject:
			t.Errorf("log rule must be non-terminating (no reject), got reject(%d/%d):\n  %s", x.Type, x.Code, canonRule(p, rule))
		}
	}
	if limitIdx < 0 {
		t.Errorf("log rule missing expr.Limit:\n  %s", canonRule(p, rule))
	}
	if logIdx < 0 {
		t.Errorf("log rule missing expr.Log:\n  %s", canonRule(p, rule))
	}
	if limitIdx >= 0 && logIdx >= 0 && limitIdx >= logIdx {
		t.Errorf("expr.Limit (idx %d) must precede expr.Log (idx %d):\n  %s", limitIdx, logIdx, canonRule(p, rule))
	}
	if logIdx != len(rule)-1 {
		t.Errorf("expr.Log must be the final expression of the log rule (idx %d of %d):\n  %s", logIdx, len(rule), canonRule(p, rule))
	}
}

func assertUnconditionalRuleNoLogOrLimit19482(t *testing.T, p *nlPlan, rule []expr.Any, wantCount string, wantVerdict *expr.VerdictKind, wantRejectType *uint32) {
	t.Helper()
	hasCounter := false
	hasVerdict := false
	hasReject := false
	for _, e := range rule {
		switch x := e.(type) {
		case *expr.Limit:
			t.Errorf("counter/verdict rule must NOT carry expr.Limit (fail-open over log rate):\n  %s", canonRule(p, rule))
		case *expr.Log:
			t.Errorf("counter/verdict rule must NOT carry expr.Log (log belongs in dedicated preceding rule):\n  %s", canonRule(p, rule))
		case *expr.Objref:
			if x.Type == nftObjTypeCounter {
				hasCounter = true
				if wantCount == "" {
					t.Errorf("unexpected counter %q on rule:\n  %s", x.Name, canonRule(p, rule))
				} else if x.Name != Lo0CounterName(wantCount) {
					t.Errorf("counter = %q, want %q", x.Name, Lo0CounterName(wantCount))
				}
			}
		case *expr.Verdict:
			hasVerdict = true
			if wantVerdict == nil {
				t.Errorf("unexpected verdict(%d) on non-terminating rule:\n  %s", x.Kind, canonRule(p, rule))
			} else if x.Kind != *wantVerdict {
				t.Errorf("verdict = %d, want %d:\n  %s", x.Kind, *wantVerdict, canonRule(p, rule))
			}
		case *expr.Reject:
			hasReject = true
			if wantRejectType == nil {
				t.Errorf("unexpected reject(%d) on rule:\n  %s", x.Type, canonRule(p, rule))
			} else if x.Type != *wantRejectType {
				t.Errorf("reject type = %d, want %d:\n  %s", x.Type, *wantRejectType, canonRule(p, rule))
			}
		}
	}
	if (wantCount != "") != hasCounter {
		t.Errorf("counter present=%t, want %t (count=%q):\n  %s", hasCounter, wantCount != "", wantCount, canonRule(p, rule))
	}
	if (wantVerdict != nil) != hasVerdict {
		t.Errorf("verdict present=%t, want %t:\n  %s", hasVerdict, wantVerdict != nil, canonRule(p, rule))
	}
	if (wantRejectType != nil) != hasReject {
		t.Errorf("reject present=%t, want %t:\n  %s", hasReject, wantRejectType != nil, canonRule(p, rule))
	}
}

func TestLo0LoggedRuleShapesSplitRateLimitedLogFromEnforcement19482(t *testing.T) {
	acceptKind := expr.VerdictAccept
	dropKind := expr.VerdictDrop
	rejectTCP := uint32(unix.NFT_REJECT_TCP_RST)
	rejectICMPX := uint32(unix.NFT_REJECT_ICMPX_UNREACH)

	type tailRuleExpect struct {
		wantCount      string
		wantVerdict    *expr.VerdictKind
		wantRejectType *uint32
	}
	cases := []struct {
		name               string
		term               Lo0FilterTerm
		wantTail           []tailRuleExpect
		wantLogHasTCPGuard bool
	}{
		{
			name: "accept_with_count_and_sets",
			term: Lo0FilterTerm{
				Name:             "allow-mgmt",
				SourcePorts:      []string{"1024", "2048"},
				DestinationPorts: []string{"22"},
				Protocols:        []string{"tcp"},
				Log:              true,
				Count:            "mgmt_ok",
				Action:           "accept",
			},
			wantTail: []tailRuleExpect{{wantCount: "mgmt_ok", wantVerdict: &acceptKind}},
		},
		{
			name: "discard_with_count",
			term: Lo0FilterTerm{
				Name:             "drop-udp",
				Protocols:        []string{"udp"},
				DestinationPorts: []string{"161"},
				Log:              true,
				Count:            "snmp_drop",
				Action:           "discard",
			},
			wantTail: []tailRuleExpect{{wantCount: "snmp_drop", wantVerdict: &dropKind}},
		},
		{
			name: "discard_without_count",
			term: Lo0FilterTerm{
				Name:   "drop-all",
				Log:    true,
				Action: "discard",
			},
			wantTail: []tailRuleExpect{{wantVerdict: &dropKind}},
		},
		{
			name: "reject_unconstrained_protocols",
			term: Lo0FilterTerm{
				Name:   "rej-all",
				Log:    true,
				Count:  "rej_cnt",
				Action: "reject",
			},
			wantTail: []tailRuleExpect{
				{wantCount: "rej_cnt", wantRejectType: &rejectTCP},
				{wantCount: "rej_cnt", wantRejectType: &rejectICMPX},
			},
		},
		{
			name: "reject_tcp_only",
			term: Lo0FilterTerm{
				Name:      "rej-tcp",
				Protocols: []string{"tcp"},
				Log:       true,
				Count:     "rej_tcp",
				Action:    "reject",
			},
			wantTail: []tailRuleExpect{
				{wantCount: "rej_tcp", wantRejectType: &rejectTCP},
			},
		},
		{
			name: "reject_udp_only",
			term: Lo0FilterTerm{
				Name:      "rej-udp",
				Protocols: []string{"udp"},
				Log:       true,
				Count:     "rej_udp",
				Action:    "reject",
			},
			wantTail: []tailRuleExpect{
				{wantCount: "rej_udp", wantRejectType: &rejectICMPX},
			},
		},
		{
			name: "reject_tcp_and_udp",
			term: Lo0FilterTerm{
				Name:      "rej-both",
				Protocols: []string{"tcp", "udp"},
				Log:       true,
				Action:    "reject",
			},
			wantTail: []tailRuleExpect{
				{wantRejectType: &rejectTCP},
				{wantRejectType: &rejectICMPX},
			},
		},
		{
			name: "next_term_log_only",
			term: Lo0FilterTerm{
				Name:      "audit-log",
				Protocols: []string{"tcp"},
				Log:       true,
				NextTerm:  true,
			},
			wantTail: nil, // single non-terminating rate-limited log rule
		},
		{
			name: "next_term_log_and_count",
			term: Lo0FilterTerm{
				Name:      "audit-both",
				Protocols: []string{"tcp"},
				Log:       true,
				Count:     "audit_cnt",
				NextTerm:  true,
			},
			wantTail: []tailRuleExpect{{wantCount: "audit_cnt"}},
		},
		{
			name: "modifier_only_implicit_accept",
			term: Lo0FilterTerm{
				Name:      "mod-accept",
				Protocols: []string{"tcp"},
				Log:       true,
				Count:     "mod_cnt",
			},
			wantTail: []tailRuleExpect{{wantCount: "mod_cnt", wantVerdict: &acceptKind}},
		},
		{
			name: "routing_instance_terminates_accept",
			term: Lo0FilterTerm{
				Name:            "pbr-steer",
				Log:             true,
				Count:           "pbr_cnt",
				RoutingInstance: "mgmt",
			},
			wantTail: []tailRuleExpect{{wantCount: "pbr_cnt", wantVerdict: &acceptKind}},
		},
		{
			name: "unknown_action_fails_closed_drop",
			term: Lo0FilterTerm{
				Name:   "unknown-act",
				Log:    true,
				Count:  "unk_cnt",
				Action: "frobnicate",
			},
			wantTail: []tailRuleExpect{{wantCount: "unk_cnt", wantVerdict: &dropKind}},
		},
		{
			name: "tcp_flags_fail_closed_drop",
			term: Lo0FilterTerm{
				Name:     "bad-flags",
				TCPFlags: []string{"syn", "|", "ack"},
				Log:      true,
				Count:    "flags_cnt",
				Action:   "accept",
			},
			wantTail:           []tailRuleExpect{{wantCount: "flags_cnt", wantVerdict: &dropKind}},
			wantLogHasTCPGuard: true,
		},
	}

	for _, fam := range []struct {
		name string
		f    nlFamily
	}{
		{"v4", famV4},
		{"v6", famV6},
	} {
		for _, tc := range cases {
			t.Run(fam.name+"/"+tc.name, func(t *testing.T) {
				p := newBuildPlan(t, "xpf_19482", lo0FilterPriority)
				buildLo0TermNetlink(p, tc.term, fam.f)
				if p.err != nil {
					t.Fatalf("buildLo0TermNetlink failed: %v", p.err)
				}
				wantTotal := 1 + len(tc.wantTail)
				if len(p.rules) != wantTotal {
					t.Fatalf("got %d rules, want %d:\n%s", len(p.rules), wantTotal, canonRules(p))
				}

				// Rule 0: dedicated non-terminating rate-limited log rule.
				assertRateLimitedLogRule19482(t, p, p.rules[0], nftLo0LogPrefix(tc.term.Name))
				if tc.wantLogHasTCPGuard {
					gotLogCanon := canonRule(p, p.rules[0])
					if !strings.Contains(gotLogCanon, "meta(key=16,reg=1) cmp(op=0,reg=1,06)") {
						t.Errorf("tcpFailClosed log rule must carry meta l4proto 6 scope:\n  %s", gotLogCanon)
					}
				}

				// Remaining rules: unconditional counter/verdict with NO limit or log.
				for i, tail := range tc.wantTail {
					assertUnconditionalRuleNoLogOrLimit19482(t, p, p.rules[i+1], tail.wantCount, tail.wantVerdict, tail.wantRejectType)
				}

				// Verify the log rule carries the exact match scope of every
				// enforcement rule (including reject legs: the ICMPX leg and
				// TCP-only leg match verbatim, while a two-leg reject's TCP-RST
				// leg adds only the `meta l4proto 6` guard).
				logMatch := canonRule(p, p.rules[0][:len(p.rules[0])-2])
				for i, tail := range tc.wantTail {
					tailEnd := len(p.rules[i+1])
					if tail.wantVerdict != nil || tail.wantRejectType != nil {
						tailEnd--
					}
					if tail.wantCount != "" {
						tailEnd--
					}
					tailMatch := canonRule(p, p.rules[i+1][:tailEnd])
					wantTailMatch := logMatch
					if tail.wantRejectType != nil && *tail.wantRejectType == rejectTCP && len(tc.wantTail) == 2 {
						wantTailMatch = logMatch + " meta(key=16,reg=1) cmp(op=0,reg=1,06)"
					}
					if tailMatch != wantTailMatch {
						t.Errorf("tail rule[%d] match scope differs from log rule:\n  got:  %s\n  want: %s", i+1, tailMatch, wantTailMatch)
					}
				}
			})
		}
	}
}

func TestLo0UnloggedTermsEmitNoLimitOrLogControl19482(t *testing.T) {
	terms := []struct {
		name      string
		term      Lo0FilterTerm
		wantRules int
	}{
		{"accept", Lo0FilterTerm{Name: "a", Count: "c1", Action: "accept"}, 1},
		{"discard", Lo0FilterTerm{Name: "d", Count: "c2", Action: "discard"}, 1},
		{"reject", Lo0FilterTerm{Name: "r", Count: "c3", Action: "reject"}, 2},
		{"next_term_count", Lo0FilterTerm{Name: "n", Count: "c4", NextTerm: true}, 1},
		{"tcp_fail_closed", Lo0FilterTerm{Name: "f", TCPFlags: []string{"syn", "|", "ack"}, Action: "accept"}, 1},
	}
	for _, tc := range terms {
		t.Run(tc.name, func(t *testing.T) {
			p := newBuildPlan(t, "xpf_19482_ctrl", lo0FilterPriority)
			buildLo0TermNetlink(p, tc.term, famV4)
			if p.err != nil {
				t.Fatalf("buildLo0TermNetlink: %v", p.err)
			}
			if len(p.rules) != tc.wantRules {
				t.Fatalf("unlogged %s: got %d rules, want %d:\n%s", tc.name, len(p.rules), tc.wantRules, canonRules(p))
			}
			for i, r := range p.rules {
				for _, e := range r {
					if _, isLim := e.(*expr.Limit); isLim {
						t.Errorf("unlogged %s rule[%d] emitted unexpected expr.Limit:\n  %s", tc.name, i, canonRule(p, r))
					}
					if _, isLog := e.(*expr.Log); isLog {
						t.Errorf("unlogged %s rule[%d] emitted unexpected expr.Log:\n  %s", tc.name, i, canonRule(p, r))
					}
				}
			}
		})
	}
}

func TestLo0LogRateLimitMutationSensitivity19482(t *testing.T) {
	ref := mutBuild(t, func(p *nlPlan) {
		buildLo0TermNetlink(p, Lo0FilterTerm{
			Name:   "flood",
			Log:    true,
			Count:  "flood_cnt",
			Action: "discard",
		}, famV4)
	})
	mutations := []struct {
		name  string
		build func(p *nlPlan)
	}{
		{
			name: "dropped_limit_unthrottled_log",
			build: func(p *nlPlan) {
				al := p.rule()
				al.needNfproto(famV4)
				al.logPrefix(nftLo0LogPrefix("flood")).emit()
				ad := p.rule()
				ad.needNfproto(famV4)
				ad.counterRef(Lo0CounterName("flood_cnt")).emit(verdictDrop()...)
			},
		},
		{
			name: "inline_limit_before_drop_fail_open",
			build: func(p *nlPlan) {
				a := p.rule()
				a.needNfproto(famV4)
				a.limitRatePktsPerSec(10, 20).
					logPrefix(nftLo0LogPrefix("flood")).
					counterRef(Lo0CounterName("flood_cnt")).
					emit(verdictDrop()...)
			},
		},
		{
			name: "inverted_limit_over_true",
			build: func(p *nlPlan) {
				al := p.rule()
				al.needNfproto(famV4)
				al.add(&expr.Limit{
					Type:  expr.LimitTypePkts,
					Rate:  10,
					Unit:  expr.LimitTimeSecond,
					Burst: 20,
					Over:  true,
				}).logPrefix(nftLo0LogPrefix("flood")).emit()
				ad := p.rule()
				ad.needNfproto(famV4)
				ad.counterRef(Lo0CounterName("flood_cnt")).emit(verdictDrop()...)
			},
		},
		{
			name: "changed_rate_or_burst",
			build: func(p *nlPlan) {
				al := p.rule()
				al.needNfproto(famV4)
				al.limitRatePktsPerSec(100, 20).
					logPrefix(nftLo0LogPrefix("flood")).emit()
				ad := p.rule()
				ad.needNfproto(famV4)
				ad.counterRef(Lo0CounterName("flood_cnt")).emit(verdictDrop()...)
			},
		},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			got := mutBuild(t, m.build)
			if got == ref {
				t.Errorf("mutation %s was NOT detected by canonical rule representation:\n%s", m.name, ref)
			}
		})
	}
}
