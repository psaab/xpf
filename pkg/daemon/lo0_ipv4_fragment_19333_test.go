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

// TestLo0IPv4FragmentPreHandoffRetainsEarlyInputBarrierUnbounded19333 pins the
// daemon-side #19333/#13955/#10751/#17854 failure and recovery lifecycle when a
// pre-existing persisted IPv4 lo0 `from is-fragment` filter arrives via the
// tolerant boot-load path (`CompileConfigLenient`):
//
//  1. Pre-handoff, `requireEarlyInputProtectionPreApply` installs the lifeline-
//     admitting early host-input barrier (`EarlyInputBarrierPresent() == true`).
//  2. `applyLo0Filter` lowers the filter via `toNftLo0Spec` and hits the
//     #13955 IPv4 fragment refusal (not an empty-render skip, because the text
//     oracle emits `nftRefuseIPv4Lo0Fragment`), installs the cold-boot fence,
//     and records `lo0LastFailed = true`.
//  3. `applyHostInboundFilter` retains `EarlyInputBarrierPresent() == true`
//     UNBOUNDED across subsequent applies — even far past the #16785 pending
//     DHCP handoff bound (#17854).
//  4. Once the operator removes `from is-fragment` (passing strict
//     `CompileConfig`), `applyLo0Filter` succeeds and `applyHostInboundFilter`
//     hands off cleanly (`EarlyInputBarrierPresent() == false`,
//     `earlyInputHandoffDone == true`).
func TestLo0IPv4FragmentPreHandoffRetainsEarlyInputBarrierUnbounded19333(t *testing.T) {
	// Compile the persisted uninstallable config through the tolerant path.
	badText := `
interfaces {
    lo0 {
        unit 0 {
            family inet {
                filter {
                    input protect-re;
                }
            }
        }
    }
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 172.16.50.8/24;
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
    family inet {
        filter protect-re {
            term drop-frags {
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
	// Precondition (#19333): strict compile MUST reject this config with #13955.
	if _, err := config.CompileConfig(badTree); err == nil || !strings.Contains(err.Error(), "#13955") {
		t.Fatalf("strict CompileConfig(badTree) = %v, want #19333/#13955 rejection", err)
	}
	badCfg, err := config.CompileConfigLenient(badTree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}

	// Track dynamic early-input barrier presence and mirror buildLo0FilterNetlink's
	// real #13955 refusal on V4Terms carrying IsFragment.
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
			for _, term := range spec.V4Terms {
				if term.IsFragment {
					return fmt.Errorf("lo0 filter term %q: IPv4 is-fragment cannot be enforced after kernel defragmentation at the input hook (#13955)", term.Name)
				}
			}
			return nil
		},
	}
	withBound17854(t, fake, time.Minute)
	d := &Daemon{}
	now := withClock17854(t, d)

	// Restart / pre-handoff apply #1: barrier installed, lo0 fails with #13955
	// and installs the cold-boot fence, host-inbound retains the barrier.
	if err := d.requireEarlyInputProtectionPreApply(badCfg); err != nil {
		t.Fatalf("requireEarlyInputProtectionPreApply: %v", err)
	}
	if present, err := nftInst().EarlyInputBarrierPresent(); err != nil || !present {
		t.Fatalf("pre-apply EarlyInputBarrierPresent = (%v, %v), want (true, nil)", present, err)
	}
	if err := d.applyLo0Filter(badCfg); err == nil || !strings.Contains(err.Error(), "#13955") {
		t.Fatalf("applyLo0Filter(badCfg) = %v, want #13955 refusal", err)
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

	// Subsequent applies far past the #16785 5-minute pending-DHCP bound: the
	// early input barrier MUST remain present unbounded (#17854).
	for i := 2; i <= 4; i++ {
		now.Set(now.Now().Add(10 * time.Minute))
		if err := d.applyLo0Filter(badCfg); err == nil || !strings.Contains(err.Error(), "#13955") {
			t.Fatalf("applyLo0Filter(badCfg #%d) = %v, want #13955 refusal", i, err)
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

	// Repair: operator removes `from is-fragment` from the lo0 inet filter.
	// Strict CompileConfig now succeeds, lo0 applies cleanly, and the early
	// input barrier hands off.
	goodText := strings.Replace(badText, `            term drop-frags {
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

// TestLo0IPv4FragmentRollbackTargetPreflight19333 pins the #6707/#9615
// commit-confirmed rollback-target preflight integration for #19333:
//   - rollbackTargetAppliablePreflight refuses a leniently-compiled IPv4 lo0
//     `from is-fragment` target with errRollbackTargetUnappliable naming the
//     filter, term, and #13955 (preventing a rollback timeout from reverting
//     the store to an uninstallable filter while leaving kernel xpf_lo0 stuck
//     on the unconfirmed candidate);
//   - rollbackTargetAppliablePreflight permits both a repaired IPv4 lo0 target
//     and an IPv6 lo0 `from is-fragment` control target;
//   - rollbackTargetRefusedOnlyForFeeds and rollbackTargetRefusedOnlyForDNSRefreshed
//     return false when an IPv4 lo0 `from is-fragment` filter is also present,
//     while returning true for the same feed/DNS-only targets once `is-fragment`
//     is removed.
//
// FAIL-ON-REVERT: removing the Lo0IPv4FragmentRefusal arm from
// rollbackTargetAppliablePreflight or from the #9615 feed/DNS classifiers
// breaks the corresponding subtests below.
func TestLo0IPv4FragmentRollbackTargetPreflight19333(t *testing.T) {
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

	lo0BadStanza := `
interfaces {
    lo0 {
        unit 0 {
            family inet {
                filter {
                    input protect-re;
                }
            }
        }
    }
}
firewall {
    family inet {
        filter protect-re {
            term drop-frags {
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
	lo0GoodStanza := `
interfaces {
    lo0 {
        unit 0 {
            family inet {
                filter {
                    input protect-re;
                }
            }
        }
    }
}
firewall {
    family inet {
        filter protect-re {
            term allow-rest {
                then accept;
            }
        }
    }
}
`
	lo0V6FragStanza := `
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

	t.Run("preflight_refuses_lo0_ipv4_fragment_and_permits_controls", func(t *testing.T) {
		badTarget := compileLenient(lo0BadStanza)
		err := rollbackTargetAppliablePreflight(badTarget, nil)
		if err == nil {
			t.Fatal("rollbackTargetAppliablePreflight accepted legacy IPv4 lo0 `from is-fragment` target (#19333/#6707)")
		}
		if !errors.Is(err, errRollbackTargetUnappliable) {
			t.Fatalf("err = %v, want errors.Is(_, errRollbackTargetUnappliable)", err)
		}
		for _, want := range []string{"protect-re", "drop-frags", "is-fragment", "#13955"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("rollbackTargetAppliablePreflight error missing %q: %v", want, err)
			}
		}

		if err := rollbackTargetAppliablePreflight(compileLenient(lo0GoodStanza), nil); err != nil {
			t.Fatalf("repaired IPv4 lo0 target unexpectedly refused: %v", err)
		}
		if err := rollbackTargetAppliablePreflight(compileLenient(lo0V6FragStanza), nil); err != nil {
			t.Fatalf("IPv6 lo0 `from is-fragment` control unexpectedly refused: %v", err)
		}
	})

	t.Run("mixed_feed_and_lo0_ipv4_fragment_is_not_feed_only", func(t *testing.T) {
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
		mixed := compileLenient(feedPolicy + lo0BadStanza)
		if rollbackTargetRefusedOnlyForFeeds(mixed) {
			t.Fatal("rollbackTargetRefusedOnlyForFeeds misclassified mixed feed + IPv4 lo0 `is-fragment` target as feed-only (#19333/#9615)")
		}
		// Positive control: once `is-fragment` is removed, the same target is feed-only.
		feedOnlyControl := compileLenient(feedPolicy + lo0GoodStanza)
		if !rollbackTargetRefusedOnlyForFeeds(feedOnlyControl) {
			t.Fatal("positive control: feed-only target with repaired lo0 must classify as feed-only")
		}
	})

	t.Run("mixed_dns_and_lo0_ipv4_fragment_is_not_dns_only", func(t *testing.T) {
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
		mixed := compileLenient(dnsPolicy + lo0BadStanza)
		if !targetHasUnavailableDNSResolution(mixed) {
			t.Fatal("precondition: mixed target must carry an unavailable DNS entry")
		}
		mixedRefreshed := config.RefreshDNSForPreflight(mixed)
		if rollbackTargetRefusedOnlyForDNSRefreshed(mixed, mixedRefreshed) {
			t.Fatal("rollbackTargetRefusedOnlyForDNSRefreshed misclassified mixed DNS + IPv4 lo0 `is-fragment` target as DNS-only (#19333/#9615)")
		}
		if rollbackTargetRefusedOnlyForDNS(mixed) {
			t.Fatal("rollbackTargetRefusedOnlyForDNS misclassified mixed DNS + IPv4 lo0 `is-fragment` target as DNS-only (#19333/#9615)")
		}

		// Positive control: once `is-fragment` is removed, the same target is DNS-only.
		dnsOnlyControl := compileLenient(dnsPolicy + lo0GoodStanza)
		dnsRefreshed := config.RefreshDNSForPreflight(dnsOnlyControl)
		if !rollbackTargetRefusedOnlyForDNSRefreshed(dnsOnlyControl, dnsRefreshed) {
			t.Fatal("positive control: DNS-only target with repaired lo0 must classify as DNS-only")
		}
	})
}
