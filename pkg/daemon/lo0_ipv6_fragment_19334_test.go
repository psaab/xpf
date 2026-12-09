package daemon

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// TestLo0IPv6FragmentTextRendererRefuses19334 proves #19334 on the daemon
// text-oracle renderer: IPv6 `from is-fragment` on lo0 must refuse the atomic
// ruleset update via a constant nft-invalid sentinel rather than rendering
// `exthdr frag exists` (which cannot match after nf_defrag_ipv6 reassembly and
// violates #14631 trailing-only semantics on atomic/first fragments).
//
// FAIL-ON-REVERT: removing the IPv6 refusal arm in nftRulesFromTerm restores
// `meta nfproto ipv6 exthdr frag exists drop`.
func TestLo0IPv6FragmentTextRendererRefuses19334(t *testing.T) {
	prefixLists := map[string]*config.PrefixList{}
	term := &config.FirewallFilterTerm{
		Name:       "drop-frags6",
		IsFragment: true,
		Action:     config.FilterActionDiscard,
	}
	rules := nftRulesFromTerm(term, "ip6", prefixLists)
	if len(rules) != 1 || !strings.Contains(rules[0], "__xpf_refuse_ipv6_lo0_fragment__") {
		t.Fatalf("nftRulesFromTerm(ip6, is-fragment) = %q, want single refusal sentinel __xpf_refuse_ipv6_lo0_fragment__", rules)
	}
	if strings.Contains(rules[0], "exthdr frag exists") || strings.Contains(rules[0], "ip frag-off") {
		t.Fatalf("nftRulesFromTerm(ip6, is-fragment) emitted forbidden fragment match: %q", rules[0])
	}

	cfg := &config.Config{}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"lo0f6": {Terms: []*config.FirewallFilterTerm{term}},
	}
	cfg.PolicyOptions.PrefixLists = prefixLists
	oracle := buildLo0FilterPayload(cfg, "", "lo0f6")
	if !strings.Contains(oracle, "__xpf_refuse_ipv6_lo0_fragment__") {
		t.Fatalf("buildLo0FilterPayload did not refuse IPv6 lo0 fragment filter:\n%s", oracle)
	}
	if strings.Contains(oracle, "exthdr frag exists") {
		t.Fatalf("buildLo0FilterPayload emitted `exthdr frag exists` for IPv6 lo0:\n%s", oracle)
	}
	spec := toNftLo0Spec(cfg, "", "lo0f6")
	if len(spec.V6Terms) != 1 || !spec.V6Terms[0].IsFragment {
		t.Fatalf("toNftLo0Spec lost IPv6 fragment marker: %+v", spec.V6Terms)
	}
}

// TestLo0IPv6FragmentPreHandoffRetainsEarlyInputBarrierUnbounded19334 pins the
// daemon-side #19334/#10751/#17854 failure and recovery lifecycle when a
// pre-existing persisted IPv6 lo0 `from is-fragment` filter arrives via the
// tolerant boot-load path (`CompileConfigLenient`):
//
//  1. Precondition: strict `config.CompileConfig` MUST reject with `#19334`.
//  2. Pre-handoff, `requireEarlyInputProtectionPreApply` installs the lifeline-
//     admitting early host-input barrier (`EarlyInputBarrierPresent() == true`).
//  3. `applyLo0Filter` lowers the filter via `toNftLo0Spec` and hits the
//     #19334 IPv6 fragment refusal (not an empty-render skip, because the text
//     oracle emits the refusal sentinel), installs the cold-boot fence, and
//     records `lo0LastFailed = true`.
//  4. `applyHostInboundFilter` retains `EarlyInputBarrierPresent() == true`
//     UNBOUNDED across subsequent applies — even far past the #16785 pending
//     DHCP handoff bound (#17854).
//  5. Once the operator removes `from is-fragment` (passing strict
//     `CompileConfig`), `applyLo0Filter` succeeds and `applyHostInboundFilter`
//     hands off cleanly (`EarlyInputBarrierPresent() == false`,
//     `earlyInputHandoffDone == true`).
func TestLo0IPv6FragmentPreHandoffRetainsEarlyInputBarrierUnbounded19334(t *testing.T) {
	badText := `
interfaces {
    lo0 {
        unit 0 {
            family inet6 {
                filter {
                    input protect-re6;
                }
            }
        }
    }
    ge-0/0/0 {
        unit 0 {
            family inet6 {
                address 2001:db8:50::8/64;
            }
        }
    }
}
security {
    zones {
        security-zone wan {
            interfaces {
                ge-0/0/0.0 {
                    host-inbound-traffic {
                        system-services {
                            ssh;
                        }
                    }
                }
            }
        }
    }
}
firewall {
    family inet6 {
        filter protect-re6 {
            term drop-frags6 {
                from {
                    is-fragment;
                }
                then discard;
            }
            term allow-rest {
                then accept;
            }
        }
    }
}
`
	badTree, errs := config.NewParser(badText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse bad fixture: %v", errs[0])
	}
	// Precondition (#19334): strict compile MUST reject this config with #19334.
	if _, err := config.CompileConfig(badTree); err == nil || !strings.Contains(err.Error(), "#19334") {
		t.Fatalf("strict CompileConfig(badTree) = %v, want #19334 rejection", err)
	}
	badCfg, err := config.CompileConfigLenient(badTree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}

	barrierPresent := false
	coldBootFenceCalls := 0
	fake := &fakeNftInstaller{
		earlyInputBarrierInstall: func() error {
			barrierPresent = true
			return nil
		},
		earlyInputBarrierLifelineInstall: func([]string) error {
			barrierPresent = true
			return nil
		},
		earlyInputBarrierRemove: func() error {
			barrierPresent = false
			return nil
		},
		earlyInputBarrierPresent: func() (bool, error) {
			return barrierPresent, nil
		},
		lo0ColdBootFence: func(xnft.FenceSpec) error {
			coldBootFenceCalls++
			return nil
		},
		lo0: func(spec xnft.Lo0FilterSpec) error {
			for _, term := range spec.V6Terms {
				if term.IsFragment {
					return fmt.Errorf("lo0 filter term %q: IPv6 is-fragment cannot be enforced after kernel nf_defrag_ipv6 reassembly at the input hook (#19334)", term.Name)
				}
			}
			return nil
		},
	}
	withBound17854(t, fake, time.Minute)
	d := &Daemon{}
	now := withClock17854(t, d)

	if err := d.requireEarlyInputProtectionPreApply(badCfg); err != nil {
		t.Fatalf("requireEarlyInputProtectionPreApply: %v", err)
	}
	if present, err := nftInst().EarlyInputBarrierPresent(); err != nil || !present {
		t.Fatalf("pre-apply EarlyInputBarrierPresent = (%v, %v), want (true, nil)", present, err)
	}
	if err := d.applyLo0Filter(badCfg); err == nil || !strings.Contains(err.Error(), "#19334") {
		t.Fatalf("applyLo0Filter(badCfg) = %v, want #19334 refusal", err)
	}
	if coldBootFenceCalls != 1 {
		t.Fatalf("coldBootFenceCalls = %d, want 1", coldBootFenceCalls)
	}
	if !d.lo0LastFailed.Load() || d.lo0Enforced.Load() {
		t.Fatalf("post-fail flags: lo0LastFailed=%v lo0Enforced=%v, want true/false",
			d.lo0LastFailed.Load(), d.lo0Enforced.Load())
	}
	if err := d.applyHostInboundFilter(badCfg); err != nil {
		t.Fatalf("applyHostInboundFilter(badCfg #1): %v", err)
	}
	if present, err := nftInst().EarlyInputBarrierPresent(); err != nil || !present {
		t.Fatalf("post-apply #1 EarlyInputBarrierPresent = (%v, %v), want (true, nil)", present, err)
	}
	if d.earlyInputHandoffDone.Load() {
		t.Fatal("earlyInputHandoffDone must stay false while lo0 refuses install")
	}

	for i := 2; i <= 4; i++ {
		now.Set(now.Now().Add(10 * time.Minute))
		if err := d.applyLo0Filter(badCfg); err == nil || !strings.Contains(err.Error(), "#19334") {
			t.Fatalf("applyLo0Filter(badCfg #%d) = %v, want #19334 refusal", i, err)
		}
		if err := d.applyHostInboundFilter(badCfg); err != nil {
			t.Fatalf("applyHostInboundFilter(badCfg #%d): %v", i, err)
		}
		if present, err := nftInst().EarlyInputBarrierPresent(); err != nil || !present {
			t.Fatalf("apply #%d EarlyInputBarrierPresent = (%v, %v), want (true, nil) unbounded", i, present, err)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatalf("apply #%d: earlyInputHandoffDone flipped true despite failed lo0", i)
		}
		if st := d.HostInboundApplied(); !st.BarrierRetained {
			t.Fatalf("apply #%d: HostInboundApplied().BarrierRetained = false, want true", i)
		}
	}

	goodText := strings.Replace(badText, `            term drop-frags6 {
                from {
                    is-fragment;
                }
                then discard;
            }
`, "", 1)
	goodTree, errs := config.NewParser(goodText).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse good fixture: %v", errs[0])
	}
	goodCfg, err := config.CompileConfig(goodTree)
	if err != nil {
		t.Fatalf("strict CompileConfig(goodCfg): %v", err)
	}
	if err := d.applyLo0Filter(goodCfg); err != nil {
		t.Fatalf("applyLo0Filter(goodCfg): %v", err)
	}
	if !d.lo0Enforced.Load() || d.lo0LastFailed.Load() {
		t.Fatalf("post-repair flags: lo0Enforced=%v lo0LastFailed=%v, want true/false",
			d.lo0Enforced.Load(), d.lo0LastFailed.Load())
	}
	if err := d.applyHostInboundFilter(goodCfg); err != nil {
		t.Fatalf("applyHostInboundFilter(goodCfg): %v", err)
	}
	if present, err := nftInst().EarlyInputBarrierPresent(); err != nil || present {
		t.Fatalf("post-repair EarlyInputBarrierPresent = (%v, %v), want (false, nil)", present, err)
	}
	if !d.earlyInputHandoffDone.Load() {
		t.Fatal("post-repair earlyInputHandoffDone = false, want true")
	}
}

// TestLo0IPv6FragmentRollbackTargetPreflight19334 pins the #6707/#9615
// commit-confirmed rollback-target preflight integration for #19334:
//   - rollbackTargetAppliablePreflight refuses a leniently-compiled IPv6 lo0
//     `from is-fragment` target with errRollbackTargetUnappliable naming the
//     filter, term, `is-fragment`, and `#19334`;
//   - rollbackTargetAppliablePreflight permits a repaired IPv6 lo0 target and
//     a transit IPv6 `from is-fragment` control target;
//   - rollbackTargetAppliablePreflight on a target with BOTH IPv4 and IPv6 lo0
//     `is-fragment` reports both reasons (`"(and 1 more)"`);
//   - rollbackTargetRefusedOnlyForFeeds and rollbackTargetRefusedOnlyForDNSRefreshed
//     return false when an IPv6 lo0 `from is-fragment` filter is also present,
//     while returning true for the same feed/DNS-only targets once `is-fragment`
//     is removed.
//
// FAIL-ON-REVERT: removing the Lo0IPv6FragmentRefusal arm from
// rollbackTargetAppliablePreflight or from the #9615 feed/DNS classifiers
// breaks the corresponding subtests below.
func TestLo0IPv6FragmentRollbackTargetPreflight19334(t *testing.T) {
	compileLenient := func(text string) *config.Config {
		t.Helper()
		tree, errs := config.NewParser(text).Parse()
		if len(errs) > 0 {
			t.Fatalf("parse fixture: %v", errs[0])
		}
		cfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		return cfg
	}

	lo0V6BadStanza := `
interfaces {
    lo0 {
        unit 0 {
            family inet6 {
                filter {
                    input protect-re6;
                }
            }
        }
    }
}
firewall {
    family inet6 {
        filter protect-re6 {
            term drop-frags6 {
                from {
                    is-fragment;
                }
                then discard;
            }
            term allow-rest {
                then accept;
            }
        }
    }
}
`
	lo0V6GoodStanza := `
interfaces {
    lo0 {
        unit 0 {
            family inet6 {
                filter {
                    input protect-re6;
                }
            }
        }
    }
}
firewall {
    family inet6 {
        filter protect-re6 {
            term allow-rest {
                then accept;
            }
        }
    }
}
`
	transitV6FragStanza := `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet6 {
                filter {
                    input wan-in6;
                }
            }
        }
    }
}
firewall {
    family inet6 {
        filter wan-in6 {
            term drop-frags6 {
                from {
                    is-fragment;
                }
                then discard;
            }
            term allow-rest {
                then accept;
            }
        }
    }
}
`
	lo0BothBadStanza := `
interfaces {
    lo0 {
        unit 0 {
            family inet {
                filter {
                    input protect-re4;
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
        filter protect-re4 {
            term drop-frags4 {
                from {
                    is-fragment;
                }
                then discard;
            }
        }
    }
    family inet6 {
        filter protect-re6 {
            term drop-frags6 {
                from {
                    is-fragment;
                }
                then discard;
            }
        }
    }
}
`

	t.Run("preflight_refuses_lo0_ipv6_fragment_and_permits_controls", func(t *testing.T) {
		badTarget := compileLenient(lo0V6BadStanza)
		err := rollbackTargetAppliablePreflight(badTarget, nil)
		if err == nil {
			t.Fatal("rollbackTargetAppliablePreflight accepted legacy IPv6 lo0 `from is-fragment` target (#19334/#6707)")
		}
		if !errors.Is(err, errRollbackTargetUnappliable) {
			t.Fatalf("err = %v, want errors.Is(_, errRollbackTargetUnappliable)", err)
		}
		for _, want := range []string{"inet6", "protect-re6", "drop-frags6", "is-fragment", "#19334"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("rollbackTargetAppliablePreflight error missing %q: %v", want, err)
			}
		}

		if err := rollbackTargetAppliablePreflight(compileLenient(lo0V6GoodStanza), nil); err != nil {
			t.Fatalf("repaired IPv6 lo0 target unexpectedly refused: %v", err)
		}
		if err := rollbackTargetAppliablePreflight(compileLenient(transitV6FragStanza), nil); err != nil {
			t.Fatalf("transit IPv6 `from is-fragment` control unexpectedly refused: %v", err)
		}

		bothErr := rollbackTargetAppliablePreflight(compileLenient(lo0BothBadStanza), nil)
		if bothErr == nil || !strings.Contains(bothErr.Error(), "(and 1 more)") {
			t.Fatalf("dual-stack v4+v6 lo0 is-fragment target err = %v, want '(and 1 more)' covering both families", bothErr)
		}
	})

	t.Run("mixed_feed_and_lo0_ipv6_fragment_is_not_feed_only", func(t *testing.T) {
		feedPolicy := `
security {
    dynamic-address {
        feed-server fs1 {
            url https://feeds.example.invalid/list.txt;
            feed-name bad-ips {
                path /bad.txt;
            }
        }
        address-name dyn-bad {
            profile {
                feed-name bad-ips;
            }
        }
    }
    zones {
        security-zone trust {
            interfaces { ge-0/0/0.0; }
        }
        security-zone untrust {
            interfaces { ge-0/0/1.0; }
        }
    }
    policies {
        from-zone trust to-zone untrust {
            policy block-feed {
                match {
                    source-address any;
                    destination-address dyn-bad;
                    application any;
                }
                then {
                    deny;
                }
            }
        }
    }
}
`
		mixed := compileLenient(feedPolicy + lo0V6BadStanza)
		if rollbackTargetRefusedOnlyForFeeds(mixed) {
			t.Fatal("rollbackTargetRefusedOnlyForFeeds misclassified mixed feed + IPv6 lo0 `is-fragment` target as feed-only (#19334/#9615)")
		}
		feedOnlyControl := compileLenient(feedPolicy + lo0V6GoodStanza)
		if !rollbackTargetRefusedOnlyForFeeds(feedOnlyControl) {
			t.Fatal("positive control: feed-only target with repaired IPv6 lo0 must classify as feed-only")
		}
	})

	t.Run("mixed_dns_and_lo0_ipv6_fragment_is_not_dns_only", func(t *testing.T) {
		restore := config.SetLookupAddressDNSNameForTest(func(string) ([]string, error) {
			return nil, errors.New("dial udp: no upstream")
		})
		defer restore()

		dnsPolicy := `
security {
    address-book {
        global {
            address ext-host {
                dns-name ext.example.invalid;
            }
        }
    }
    zones {
        security-zone trust {
            interfaces { ge-0/0/0.0; }
        }
        security-zone untrust {
            interfaces { ge-0/0/1.0; }
        }
    }
    policies {
        from-zone trust to-zone untrust {
            policy allow-ext {
                match {
                    source-address any;
                    destination-address ext-host;
                    application any;
                }
                then {
                    permit;
                }
            }
        }
    }
}
`
		mixed := compileLenient(dnsPolicy + lo0V6BadStanza)
		if !targetHasUnavailableDNSResolution(mixed) {
			t.Fatal("precondition: mixed target must carry an unavailable DNS entry")
		}
		mixedRefreshed := config.RefreshDNSForPreflight(mixed)
		if rollbackTargetRefusedOnlyForDNSRefreshed(mixed, mixedRefreshed) {
			t.Fatal("rollbackTargetRefusedOnlyForDNSRefreshed misclassified mixed DNS + IPv6 lo0 `is-fragment` target as DNS-only (#19334/#9615)")
		}
		if rollbackTargetRefusedOnlyForDNS(mixed) {
			t.Fatal("rollbackTargetRefusedOnlyForDNS misclassified mixed DNS + IPv6 lo0 `is-fragment` target as DNS-only (#19334/#9615)")
		}

		dnsOnlyControl := compileLenient(dnsPolicy + lo0V6GoodStanza)
		dnsRefreshed := config.RefreshDNSForPreflight(dnsOnlyControl)
		if !rollbackTargetRefusedOnlyForDNSRefreshed(dnsOnlyControl, dnsRefreshed) {
			t.Fatal("positive control: DNS-only target with repaired IPv6 lo0 must classify as DNS-only")
		}
	})
}
