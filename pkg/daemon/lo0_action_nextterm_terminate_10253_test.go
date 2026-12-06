package daemon

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #10253 (nft mirror falls through on action+next-term): a non-routing-instance
// term carrying a REAL terminating action (accept/discard/reject/unknown)
// AND `then next term` is a contradiction the strict commit gate rejects
// (validateFilterTerminalConflictStrict, #5142/#9140), but the tolerant load /
// peer-sync path downgrades that gate to a warning (#1960 no-brick), so the
// shape can still reach this lowering from an already-persisted or peer-synced
// config. The Rust evaluator resolves the contradiction in favour of the
// action — `continue_term: snap.next_term && snap.action.is_empty() &&
// snap.routing_instance.is_empty()` (userspace-dp/src/filter/compiler.rs,
// #14632/#5142) — and TERMINATES. #10012 fixed the snapshot RENDER to mirror
// that predicate; the nft LOWERING still branched on
// `(term.NextTerm || term.Action == "") && term.RoutingInstance == ""`
// (daemon_nft_term_lower.go:527, pkg/nftables/netlink_lo0.go:262) and fell
// through, emitting no rule (or a non-terminating modifier rule) where the
// runtime enforces a terminating verdict.
//
// These cells pin the corrected contract: any non-empty action terminates on
// the nft path regardless of the advisory NextTerm bit, with the honored
// log/count modifiers riding the terminating rule. Under #14632 an
// actionless term WITHOUT the authored bit (modifier-only) also terminates
// (implicit accept); only the authored-bit actionless term falls through.
// Routing-instance terms are unchanged.
//
// FAIL-ON-REVERT: restore the `(term.NextTerm || ...)` fall-through branch
// and the issue cells go RED — the lowering again emits no terminating
// verdict while the Rust predicate terminates.

// TestNftActionNextTermTerminatesMirroringRust10253 is the issue cell: every
// non-empty action with NextTerm set must lower to its terminating verdict,
// exactly as the same term without NextTerm does.
func TestNftActionNextTermTerminatesMirroringRust10253(t *testing.T) {
	prefixLists := map[string]*config.PrefixList{}

	single := []struct {
		name   string
		action config.FilterAction
		want   string
	}{
		{"accept", config.FilterActionAccept, "accept"},
		{"discard", config.FilterActionDiscard, "drop"},
		// An unknown non-empty action must still fail CLOSED to drop (#3724
		// M08) — the NextTerm bit must not suppress the fail-closed verdict
		// into a silent fall-through.
		{"unknown-fails-closed", config.FilterAction("frobnicate"), "drop"},
	}
	nfprotoFor := func(fam string) string {
		if fam == "ip6" {
			return "meta nfproto ipv6"
		}
		return "meta nfproto ipv4"
	}
	for _, c := range single {
		t.Run(c.name, func(t *testing.T) {
			for _, fam := range []string{"ip", "ip6"} {
				term := &config.FirewallFilterTerm{
					Name:     "clash",
					Action:   c.action,
					NextTerm: true,
				}
				// #18747: every authored lo0 rule carries its family nfproto guard.
				want := nfprotoFor(fam) + " " + c.want
				if got := nftRule(t, term, fam, prefixLists); got != want {
					t.Errorf("action %q + next-term (%s): got %q, want terminating %q "+
						"(must terminate like Rust continue_term=false, #5142/#10253)",
						c.action, fam, got, want)
				}
			}
		})
	}

	// reject+next-term must reach the faithful two-rule lowering (TCP RST +
	// ICMP admin-prohibited, #3445), not fall through to no rule.
	t.Run("reject", func(t *testing.T) {
		for _, fam := range []string{"ip", "ip6"} {
			term := &config.FirewallFilterTerm{
				Name:     "clash",
				Action:   config.FilterActionReject,
				NextTerm: true,
			}
			rules := nftRulesFromTerm(term, fam, prefixLists)
			nf := nfprotoFor(fam)
			want := []string{
				nf + " meta l4proto 6 reject with tcp reset",
				nf + " reject with icmpx type admin-prohibited",
			}
			if len(rules) != len(want) {
				t.Fatalf("reject + next-term (%s): got %d rules, want %d: %v "+
					"(must terminate like Rust, #10253)", fam, len(rules), len(want), rules)
			}
			for i := range want {
				if rules[i] != want[i] {
					t.Errorf("reject + next-term (%s) rule[%d]: got %q, want %q",
						fam, i, rules[i], want[i])
				}
			}
		}
	})

	// The honored modifiers must apply without letting the term fall through:
	// #19482 splits the rate-limited non-terminating log rule ahead of the
	// unconditional counter + terminating accept rule.
	t.Run("modifiers-ride-terminating-rule", func(t *testing.T) {
		term := &config.FirewallFilterTerm{
			Name:     "clash-mods",
			Count:    "hits",
			Log:      true,
			Action:   config.FilterActionAccept,
			NextTerm: true,
		}
		rules := nftRulesFromTerm(term, "ip", prefixLists)
		wantLog := `meta nfproto ipv4 limit rate 10/second burst 20 packets log prefix "xpf-lo0 clash-mods: "`
		wantAccept := `meta nfproto ipv4 counter name "xpflo0_hits" accept`
		if len(rules) != 2 {
			t.Fatalf("accept + next-term + log/count: got %d rules, want 2: %v", len(rules), rules)
		}
		if rules[0] != wantLog || rules[1] != wantAccept {
			t.Errorf("accept + next-term + log/count:\n  got:  %q\n  want: [%q %q]", rules, wantLog, wantAccept)
		}
	})
}

// TestNftActionlessAndRITermsUnaffected10253 pins the actionless shapes under
// #14632: an authored-bit actionless term still falls through (no rule
// without a honored modifier, a NON-TERMINATING rule with one); a
// modifier-only term WITHOUT the bit now TERMINATES as implicit accept (the
// #14632 change); a pure terminal still terminates; and a routing-instance
// term still terminates as accept with or without NextTerm (#3427 M08,
// #9140).
func TestNftActionlessAndRITermsUnaffected10253(t *testing.T) {
	prefixLists := map[string]*config.PrefixList{}

	// Explicit `then next term` with no action and no honored modifier: no rule.
	for _, fam := range []string{"ip", "ip6"} {
		term := &config.FirewallFilterTerm{Name: "t1", NextTerm: true}
		if got := nftRule(t, term, fam, prefixLists); got != "" {
			t.Errorf("pure fall-through (%s): got %q, want no rule", fam, got)
		}
	}

	// Authored-bit fall-through with honored modifiers: NON-TERMINATING rules
	// (rate-limited log rule + unconditional counter rule, #19482). Modifier-only
	// WITHOUT the bit: rate-limited non-terminating log rule + TERMINATING
	// counter+accept rule.
	for _, c := range []struct {
		name        string
		term        *config.FirewallFilterTerm
		wantVerdict bool
	}{
		{"explicit-bit", &config.FirewallFilterTerm{Name: "t1", Count: "hits", Log: true, NextTerm: true}, false},
		{"implicit-modifier-only", &config.FirewallFilterTerm{Name: "t1", Count: "hits", Log: true}, true},
	} {
		rules := nftRulesFromTerm(c.term, "ip", prefixLists)
		if len(rules) != 2 {
			t.Fatalf("%s: got %d rules, want 2: %v", c.name, len(rules), rules)
		}
		if strings.HasSuffix(rules[0], " accept") {
			t.Errorf("%s: log rule must be non-terminating: %q", c.name, rules[0])
		}
		hasVerdict := strings.HasSuffix(rules[1], " accept")
		if hasVerdict != c.wantVerdict {
			t.Errorf("%s: terminating-accept=%v, want %v: %q", c.name, hasVerdict, c.wantVerdict, rules[1])
		}
	}

	// Pure terminal without NextTerm: carries its family nfproto guard (#18747).
	if got := nftRule(t, &config.FirewallFilterTerm{Name: "t1", Action: config.FilterActionDiscard}, "ip", prefixLists); got != "meta nfproto ipv4 drop" {
		t.Errorf("pure discard: got %q, want %q", got, "meta nfproto ipv4 drop")
	}

	// Routing-instance terms terminate as accept with or without NextTerm.
	for _, nextTerm := range []bool{false, true} {
		term := &config.FirewallFilterTerm{
			Name:            "steer",
			RoutingInstance: "mgmt-vrf",
			NextTerm:        nextTerm,
		}
		if got := nftRule(t, term, "ip", prefixLists); got != "meta nfproto ipv4 accept" {
			t.Errorf("routing-instance (nextTerm=%v): got %q, want terminating %q", nextTerm, got, "meta nfproto ipv4 accept")
		}
	}
}

// TestLo0PayloadActionNextTermShadowsLaterDeny10253 is the end-to-end proof:
// an accept term carrying NextTerm followed by a discard term must TERMINATE
// at the first term (first-match-wins), so the accept appears in the payload
// above the drop. Before the fix the first term emitted nothing and the
// discard stood alone — the kernel mirror enforced a different policy than
// the Rust evaluator on the same config.
func TestLo0PayloadActionNextTermShadowsLaterDeny10253(t *testing.T) {
	cfg := &config.Config{}
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"lo0-in": {
			Name: "lo0-in",
			Terms: []*config.FirewallFilterTerm{
				{Name: "clash", Protocols: []string{"tcp"}, Action: config.FilterActionAccept, NextTerm: true},
				{Name: "block-ssh", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: config.FilterActionDiscard},
			},
		},
	}

	payload := buildLo0FilterPayload(cfg, "lo0-in", "")

	if !strings.Contains(payload, "meta l4proto 6 accept") {
		t.Fatalf("accept + next-term emitted no terminating accept in the lo0 payload "+
			"(fell through while Rust terminates, #10253):\n%s", payload)
	}
	if !strings.Contains(payload, "th dport 22 drop") {
		t.Fatalf("discard term missing from lo0 payload:\n%s", payload)
	}
	acceptIdx := strings.Index(payload, "meta l4proto 6 accept")
	dropIdx := strings.Index(payload, "th dport 22 drop")
	if acceptIdx > dropIdx {
		t.Fatalf("term order inverted in the payload:\n%s", payload)
	}
}
