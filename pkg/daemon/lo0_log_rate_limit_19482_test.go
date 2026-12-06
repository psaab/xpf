package daemon

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19482: lo0 `then log` / `then syslog` terms must render a dedicated
// rate-limited non-terminating nft log rule ahead of the unconditional
// counter/verdict rule(s), never an unthrottled bare `log` and never an inline
// `limit` ahead of `counter`/`<verdict>` (which would fail open when packets
// exceed the log rate limit).

func TestLo0OracleLoggedRuleShapesRateLimitedAndSplit19482(t *testing.T) {
	prefixLists := map[string]*config.PrefixList{}
	nfFor := func(fam string) string {
		if fam == "ip6" {
			return "meta nfproto ipv6"
		}
		return "meta nfproto ipv4"
	}

	for _, fam := range []string{"ip", "ip6"} {
		nf := nfFor(fam)
		cases := []struct {
			name string
			term *config.FirewallFilterTerm
			want []string
		}{
			{
				name: "accept_with_count",
				term: &config.FirewallFilterTerm{
					Name:             "allow-ssh",
					Protocols:        []string{"tcp"},
					DestinationPorts: []string{"22"},
					Log:              true,
					Count:            "ssh_ok",
					Action:           config.FilterActionAccept,
				},
				want: []string{
					nf + ` meta l4proto 6 th dport 22 limit rate 10/second burst 20 packets log prefix "xpf-lo0 allow-ssh: "`,
					nf + ` meta l4proto 6 th dport 22 counter name "xpflo0_ssh_ok" accept`,
				},
			},
			{
				name: "discard_with_count",
				term: &config.FirewallFilterTerm{
					Name:             "drop-snmp",
					Protocols:        []string{"udp"},
					DestinationPorts: []string{"161"},
					Log:              true,
					Count:            "snmp_drop",
					Action:           config.FilterActionDiscard,
				},
				want: []string{
					nf + ` meta l4proto 17 th dport 161 limit rate 10/second burst 20 packets log prefix "xpf-lo0 drop-snmp: "`,
					nf + ` meta l4proto 17 th dport 161 counter name "xpflo0_snmp_drop" drop`,
				},
			},
			{
				name: "reject_with_count",
				term: &config.FirewallFilterTerm{
					Name:   "rej-bad",
					Log:    true,
					Count:  "rej_cnt",
					Action: config.FilterActionReject,
				},
				want: []string{
					nf + ` limit rate 10/second burst 20 packets log prefix "xpf-lo0 rej-bad: "`,
					nf + ` meta l4proto 6 counter name "xpflo0_rej_cnt" reject with tcp reset`,
					nf + ` counter name "xpflo0_rej_cnt" reject with icmpx type admin-prohibited`,
				},
			},
			{
				name: "next_term_log_only",
				term: &config.FirewallFilterTerm{
					Name:      "audit-only",
					Protocols: []string{"tcp"},
					Log:       true,
					NextTerm:  true,
				},
				want: []string{
					nf + ` meta l4proto 6 limit rate 10/second burst 20 packets log prefix "xpf-lo0 audit-only: "`,
				},
			},
			{
				name: "next_term_log_and_count",
				term: &config.FirewallFilterTerm{
					Name:      "audit-both",
					Protocols: []string{"tcp"},
					Log:       true,
					Count:     "audit_cnt",
					NextTerm:  true,
				},
				want: []string{
					nf + ` meta l4proto 6 limit rate 10/second burst 20 packets log prefix "xpf-lo0 audit-both: "`,
					nf + ` meta l4proto 6 counter name "xpflo0_audit_cnt"`,
				},
			},
			{
				name: "modifier_only_implicit_accept",
				term: &config.FirewallFilterTerm{
					Name:      "mod-accept",
					Protocols: []string{"tcp"},
					Log:       true,
					Count:     "mod_cnt",
				},
				want: []string{
					nf + ` meta l4proto 6 limit rate 10/second burst 20 packets log prefix "xpf-lo0 mod-accept: "`,
					nf + ` meta l4proto 6 counter name "xpflo0_mod_cnt" accept`,
				},
			},
			{
				name: "routing_instance_accept",
				term: &config.FirewallFilterTerm{
					Name:            "steer",
					Log:             true,
					Count:           "steer_cnt",
					RoutingInstance: "mgmt",
				},
				want: []string{
					nf + ` limit rate 10/second burst 20 packets log prefix "xpf-lo0 steer: "`,
					nf + ` counter name "xpflo0_steer_cnt" accept`,
				},
			},
			{
				name: "unknown_action_fails_closed",
				term: &config.FirewallFilterTerm{
					Name:   "unknown-act",
					Log:    true,
					Count:  "unk_cnt",
					Action: config.FilterAction("frobnicate"),
				},
				want: []string{
					nf + ` limit rate 10/second burst 20 packets log prefix "xpf-lo0 unknown-act: "`,
					nf + ` counter name "xpflo0_unk_cnt" drop`,
				},
			},
			{
				name: "tcp_flags_fail_closed",
				term: &config.FirewallFilterTerm{
					Name:     "bad-flags",
					TCPFlags: []string{"syn", "|", "ack"},
					Log:      true,
					Count:    "flags_cnt",
					Action:   config.FilterActionAccept,
				},
				want: []string{
					nf + ` meta l4proto 6 limit rate 10/second burst 20 packets log prefix "xpf-lo0 bad-flags: "`,
					nf + ` meta l4proto 6 counter name "xpflo0_flags_cnt" drop`,
				},
			},
		}

		for _, tc := range cases {
			t.Run(fam+"/"+tc.name, func(t *testing.T) {
				got := nftRulesFromTerm(tc.term, fam, prefixLists)
				if len(got) != len(tc.want) {
					t.Fatalf("got %d rules, want %d:\n  got:  %q\n  want: %q", len(got), len(tc.want), got, tc.want)
				}
				for i := range tc.want {
					if got[i] != tc.want[i] {
						t.Errorf("rule[%d]:\n  got:  %q\n  want: %q", i, got[i], tc.want[i])
					}
				}
				// Invariant: log rule ends at `log prefix "..."` (no trailing counter
				// or terminating verdict) and carries no counter anywhere; enforcement
				// rules never carry limit or log.
				wantSuffix := `limit rate 10/second burst 20 packets log prefix "` + nftLo0LogPrefix(tc.term.Name) + `"`
				if !strings.HasSuffix(got[0], wantSuffix) {
					t.Errorf("log rule must end with %q (no counter or verdict): %q", wantSuffix, got[0])
				}
				if strings.Contains(got[0], "counter name") {
					t.Errorf("log rule must not carry counter: %q", got[0])
				}
				for i := 1; i < len(got); i++ {
					if strings.Contains(got[i], "limit rate") || strings.Contains(got[i], "log prefix") {
						t.Errorf("enforcement rule[%d] must not carry limit/log: %q", i, got[i])
					}
				}
			})
		}
	}
}

func TestLo0BothThenLogAndThenSyslogCompileToRateLimitedRules19482(t *testing.T) {
	const text = `
interfaces {
    lo0 {
        unit 0 {
            family inet {
                filter {
                    input protect-re;
                }
            }
            family inet6 {
                filter {
                    input protect-re6;
                }
            }
        }
    }
}
firewall {
    family inet {
        filter protect-re {
            term log-term {
                from {
                    protocol udp;
                    destination-port 161;
                }
                then {
                    count c-log;
                    log;
                    discard;
                }
            }
            term syslog-term {
                from {
                    protocol tcp;
                    destination-port 23;
                }
                then {
                    count c-syslog;
                    syslog;
                    reject;
                }
            }
            term unlogged-allow {
                from {
                    protocol tcp;
                    destination-port 22;
                }
                then {
                    accept;
                }
            }
        }
    }
    family inet6 {
        filter protect-re6 {
            term syslog-v6 {
                from {
                    protocol udp;
                    destination-port 161;
                }
                then {
                    syslog;
                    discard;
                }
            }
        }
    }
}
`
	tree, errs := config.NewParser(text).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse errors: %v", errs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile config: %v", err)
	}

	payload := buildLo0FilterPayload(cfg, "protect-re", "protect-re6")
	wantLines := []string{
		`meta nfproto ipv4 meta l4proto 17 th dport 161 limit rate 10/second burst 20 packets log prefix "xpf-lo0 log-term: "`,
		`meta nfproto ipv4 meta l4proto 17 th dport 161 counter name "xpflo0_c-log" drop`,
		`meta nfproto ipv4 meta l4proto 6 th dport 23 limit rate 10/second burst 20 packets log prefix "xpf-lo0 syslog-term: "`,
		`meta nfproto ipv4 meta l4proto 6 th dport 23 meta l4proto 6 counter name "xpflo0_c-syslog" reject with tcp reset`,
		`meta nfproto ipv4 meta l4proto 6 th dport 22 accept`,
		`meta nfproto ipv6 meta l4proto 17 th dport 161 limit rate 10/second burst 20 packets log prefix "xpf-lo0 syslog-v6: "`,
		`meta nfproto ipv6 meta l4proto 17 th dport 161 drop`,
	}
	for _, want := range wantLines {
		if !strings.Contains(payload, want) {
			t.Errorf("lo0 payload missing expected line %q:\n%s", want, payload)
		}
	}

	// Verify no bare unthrottled `log prefix` appears anywhere in the payload,
	// and unlogged terms carry neither limit nor log.
	for _, line := range strings.Split(payload, "\n") {
		if strings.Contains(line, "log prefix") && !strings.Contains(line, "limit rate 10/second burst 20 packets") {
			t.Errorf("unthrottled log statement in lo0 payload: %q", line)
		}
		if strings.Contains(line, "th dport 22") && (strings.Contains(line, "limit rate") || strings.Contains(line, "log prefix")) {
			t.Errorf("unlogged positive-control term emitted unexpected limit/log: %q", line)
		}
	}

	// Verify netlink spec conversion forwards Log for both `then log` and `then syslog`
	// and leaves unlogged terms with Log=false.
	spec := toNftLo0Spec(cfg, "protect-re", "protect-re6")
	if len(spec.V4Terms) != 3 || !spec.V4Terms[0].Log || !spec.V4Terms[1].Log || spec.V4Terms[2].Log {
		t.Fatalf("unexpected V4Terms Log flags: %+v", spec.V4Terms)
	}
	if len(spec.V6Terms) != 1 || !spec.V6Terms[0].Log {
		t.Fatalf("unexpected V6Terms Log flags: %+v", spec.V6Terms)
	}
}
