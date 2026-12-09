package daemon

// daemon_nft_netlink_parity_test.go is the #6387 PR-2 T1 ruleset-parity CI — the
// SECURITY MERGE GATE. It proves the production pkg/nftables netlink installer is
// ruleset-equivalent to the CURRENT exec-`nft` payload builders in
// daemon_nft.go (the ORACLE) for a construct-complete matrix (§9 / §12.1):
//
//   render the oracle `nft -f -` text, load it into a fresh netns, dump
//   `nft list table`; install the NETLINK ruleset into the same fresh netns,
//   dump again; normalize (strip handles, sort set elements — but NEVER reorder
//   rules within a chain) and DIFF. Any diff fails the build.
//
// Because a dropped/widened/weakened rule is a host-inbound fail-open on the
// PRIMARY host path, this gate MUST run (not silently SKIP) wherever `nft` + a
// private netns are available. It self-isolates by re-executing under
// `unshare -rn`, so the forked `nft` and the Go netlink install share ONE
// private network namespace and the host ruleset is never touched. When `nft`
// or `unshare` is absent it SKIPs with an explicit logged reason (memory rule:
// no silent caps) — the parent runs it where `nft` exists.
//
// The production converter in daemon_nft_netlink.go maps daemon dpuserspace
// views/programs/terms to pkg/nftables specs. This test exercises that converter
// while comparing the resulting ruleset with the retained exec-`nft` oracle.
//
// SHARED-DERIVATION BOUNDARY (#17324 / R4-Q30-03):
// The oracle calls a small reviewed allowlist of 8 shared pkg/nftables rule
// derivation helpers (HostInboundStaleReplyGuardRules,
// HostInboundStaleReplyFenceRules, HostInboundScreenFloodRules,
// HostInboundWGIngressByZone, CanonicalHostInputFenceOverlay,
// Lo0NeedsPortProtocolFallback, Lo0TermComparesPort, Lo0PortFallbackProtocols)
// and feeds the first four through the same toNftViews() converter. For those
// constructs a bare oracle-vs-netlink diff proves RENDERING parity only — a
// common-mode bug in the helper or in toNftViews would cancel out. See the
// "T1 proves rendering only for" table in pkg/daemon/README.md for the
// canonical inventory.
//
// Three layers close that blind spot:
//   1. TestOracleSharesOnlyAllowlistedDerivations (daemon_nft_oracle_census_test.go)
//      enforces the exact AST allowlist across daemon_nft*.go, split oracle
//      helper files (host_inbound_ingress_9637.go, host_inbound_reinject_9637.go),
//      all files reachable from text-oracle entrypoints via intra-package call
//      graph, and this file, plus bidirectional README table sync.
//   2. The property_*_from_config subtests below assert config-derived security
//      properties directly on BOTH the oracle kernel dump and the netlink kernel
//      dump without calling any shared pkg/nftables derivation helper.
//   3. Pure-unit property cells in daemon_nft_oracle_property_test.go and
//      pkg/nftables/oracle_shared_derivation_property_test.go pin both sides
//      even without a netns.

import (
	"errors"
	"github.com/psaab/xpf/internal/testguard"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	gnft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const t1InnerEnv = "XPF_T1_PARITY_INNER"

// TestNftNetlinkParity is the T1 gate. The OUTER invocation re-execs the test
// binary under `unshare -rn` (a private netns) so nft + netlink share one
// namespace; the INNER invocation runs the actual oracle-vs-netlink diffs.
func TestNftNetlinkParity(t *testing.T) {
	if os.Getenv(t1InnerEnv) == "1" {
		runNftNetlinkParityInner(t)
		return
	}
	// #6613: use findNft, not a bare LookPath — nft ships in /usr/sbin on this
	// distro and a non-root PATH omits it, so the bare lookup made THE SECURITY
	// MERGE GATE silently SKIP while still reporting a green `make test`.
	if findNft() == "" {
		testguard.NetnsUnavailable(t, "T1 ruleset-parity gate SKIPPED: `nft` binary not found in PATH — "+
			"this gate MUST run where nft exists (the parent runs it); it proves the "+
			"normalized netlink output is ruleset-equivalent to the exec-nft oracle")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		testguard.NetnsUnavailable(t, "T1 ruleset-parity gate SKIPPED: `unshare` not found — cannot self-isolate a private netns")
	}
	// Re-exec ONLY this test inside a fresh netns so a forked `nft` shares it and
	// the host ruleset is never touched.
	args := append(testguard.UnshareFlags("-rn"), os.Args[0], "-test.run", "^TestNftNetlinkParity$", "-test.v")
	cmd := testguard.ReexecCommand(t, unshare, args...)
	cmd.Env = append(os.Environ(), t1InnerEnv+"=1")
	out, err := cmd.CombinedOutput()
	t.Logf("inner T1 output:\n%s", out)
	// A FAIL here is the netlink build diverging from the exec-nft oracle.
	testguard.RequireChildPass(t, "TestNftNetlinkParity", out, err)
}

func runNftNetlinkParityInner(t *testing.T) {
	inst := xnft.NewNetlinkInstaller()
	views, unzonedV4, unzonedV6, programs, wg, wgZones := parityHostInboundInputs()
	// #12846: the owner zone's WG accept must include an address present only
	// in IngressDeny*, and the exact row remains covered by this netlink/text
	// per-rule parity harness below.
	if oracle := buildHostInboundFilterPayload(views, unzonedV4, unzonedV6, programs, wgZones, true); !strings.Contains(oracle,
		`iifname "lifeline-vrf" meta sdifname "ge-lifeline-vrf" ip daddr 192.0.2.88 udp dport 51823 accept`) {
		t.Fatalf("text oracle lacks WG ingress admission for IngressDeny address:\n%s", oracle)
	}
	// #12959: the cold-boot/lo0/gap fence WG admits must carry the same
	// IngressDeny destination as the steady-state mapping; the cold_boot_fence /
	// lo0_cold_boot_fence / gap_fence parity cases below pin text/netlink
	// rule-equality for it.
	if oracle := buildHostInboundFencePayload(views, unzonedV4, unzonedV6, wg, wgZones, nil, nil, dhcpBackstopLists{}); !strings.Contains(oracle,
		`iifname "lifeline-vrf" meta sdifname "ge-lifeline-vrf" ip daddr 192.0.2.88 udp dport 51823 accept`) {
		t.Fatalf("text fence oracle lacks WG admission for IngressDeny address:\n%s", oracle)
	}
	t.Run("host_inbound", func(t *testing.T) {
		oracle := buildHostInboundFilterPayload(views, unzonedV4, unzonedV6, programs, wgZones, true)
		spec := toNftHostInboundSpec(views, unzonedV4, unzonedV6, programs, wg, wgZones, true)
		// parityCheck compares the nft-text dump AND the PER-RULE iifname scope
		// (read byte-for-byte via netlink, since google/nftables v0.3.0 renders
		// anonymous string-set elements empty in `nft list`, so the TEXT cannot
		// carry the iifname scope). The per-rule comparison — not a global union —
		// is what catches a scope move/widen between the narrow IKE/ident exemption
		// and the broad zone deny (#6405 FIX-2).
		parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallHostInbound(spec) })
	})
	t.Run("host_inbound_unzoned_ingress_11409", func(t *testing.T) {
		issueViews := []dpuserspace.ZoneHostInboundView{{
			Zone: "lan", SystemServices: []string{"ssh"},
			V4Addrs: []string{"10.0.61.1"}, IngressNetdevs: []string{"fw-zone"},
		}}
		issueUnzonedV4 := []string{"198.51.100.1"}
		issueUnzonedIngress := []string{"fw-unzoned"}
		issueUnzonedVRFSlaves := []string{"vrf-unzoned"}
		oracle := buildHostInboundFilterPayloadWithUnzonedIngress(
			issueViews, issueUnzonedV4, nil, issueUnzonedIngress, issueUnzonedVRFSlaves,
			nil, nil, true, nil, nil, nil, dhcpBackstopLists{},
		)
		spec := toNftHostInboundSpecWithUnzonedIngress(
			issueViews, issueUnzonedV4, nil, issueUnzonedIngress, issueUnzonedVRFSlaves, nil, nil, nil, true, nil,
		)
		parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallHostInbound(spec) })
	})
	t.Run("host_inbound_screen_alarm_mode", func(t *testing.T) {
		alarmViews := append([]dpuserspace.ZoneHostInboundView(nil), views...)
		alarmViews[0].AlarmWithoutDrop = true
		oracle := buildHostInboundFilterPayload(alarmViews, unzonedV4, unzonedV6, programs, wgZones, true)
		spec := toNftHostInboundSpec(alarmViews, unzonedV4, unzonedV6, programs, wg, wgZones, true)
		parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallHostInbound(spec) })
	})
	t.Run("host_inbound_stale_gate_closed", func(t *testing.T) {
		// #9637-D1: the CLOSED gate must be bit-identical on both surfaces
		// too — a stale render is byte-identical to the pre-#9637 ruleset
		// (no accept, no counter) on the oracle AND the netlink build.
		oracle := buildHostInboundFilterPayload(views, unzonedV4, unzonedV6, programs, wgZones, false)
		spec := toNftHostInboundSpec(views, unzonedV4, unzonedV6, programs, wg, wgZones, false)
		parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallHostInbound(spec) })
	})
	t.Run("host_inbound_no_programs", func(t *testing.T) {
		// Both chain shapes (Codex impl r1 §2 limitation): the no-junos-host
		// shape must also agree on both surfaces, fresh ...
		oracle := buildHostInboundFilterPayload(views, unzonedV4, unzonedV6, nil, wgZones, true)
		spec := toNftHostInboundSpec(views, unzonedV4, unzonedV6, nil, wg, wgZones, true)
		parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallHostInbound(spec) })
	})
	t.Run("host_inbound_no_programs_stale_gate_closed", func(t *testing.T) {
		// ... and stale (closed gate, byte-identical to pre-#9637).
		oracle := buildHostInboundFilterPayload(views, unzonedV4, unzonedV6, nil, wgZones, false)
		spec := toNftHostInboundSpec(views, unzonedV4, unzonedV6, nil, wg, wgZones, false)
		parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallHostInbound(spec) })
	})

	t.Run("cold_boot_fence", func(t *testing.T) {
		oracle := buildHostInboundFencePayload(views, unzonedV4, unzonedV6, wg, wgZones, nil, nil, dhcpBackstopLists{})
		spec := xnft.FenceSpec{Views: toNftViews(views), UnzonedV4: unzonedV4, UnzonedV6: unzonedV6, WGListenPorts: wg, WGZonePorts: wgZones}
		parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallColdBootFence(spec) })
	})

	t.Run("lo0_cold_boot_fence", func(t *testing.T) {
		// #6476: the lo0 cold-boot fence is the SAME fence body as the host-inbound
		// fence but in the xpf_lo0 table at priority 0. It shares FenceSpec /
		// buildFenceTablePayload with cold_boot_fence, so this case proves the
		// xpf_lo0 table wrapper (name + priority) composes with the shared fence
		// rules bit-identically to the netlink InstallLo0ColdBootFence.
		oracle := buildLo0FencePayload(views, unzonedV4, unzonedV6, wgZones, nil, nil, dhcpBackstopLists{})
		spec := xnft.FenceSpec{Views: toNftViews(views), UnzonedV4: unzonedV4, UnzonedV6: unzonedV6, WGZonePorts: wgZones}
		parityCheck(t, xnft.Lo0TableName, oracle, func() error { return inst.InstallLo0ColdBootFence(spec) })
	})

	t.Run("lo0_cold_boot_fence_dhcp_backstop", func(t *testing.T) {
		// #14135: the lo0 fence carries the same DHCP backstop sets as the
		// host-inbound fence (unleased netdevs, VRF-slave subsets, DHCPv6
		// reply admits), so a later-leased local address is denied by the
		// lo0 table alone. The oracle and the FenceSpec must render them
		// bit-identically on the netlink surface too.
		backstopV4 := []string{"ge-0-0-8", "ge-0-0-9"}
		backstopV6 := []string{"ge-0-0-9"}
		vrfDevices := []string{"ge-0-0-5"}
		admitV6 := []string{"ge-0-0-9"}
		backstop := dhcpBackstopLists{v4: vrfDevices, v6: vrfDevices, admitV6: admitV6, admitVRFV6: vrfDevices}
		oracle := buildLo0FencePayload(views, unzonedV4, unzonedV6, wgZones, backstopV4, backstopV6, backstop)
		if !strings.Contains(oracle, "fib daddr type { local, anycast } drop") {
			t.Fatal("lo0 fence oracle emitted no DHCP backstop drop; the diff below would be vacuous")
		}
		if !strings.Contains(oracle, "ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept") {
			t.Fatal("lo0 fence oracle emitted no DHCPv6 reply admit; the diff below would be vacuous")
		}
		spec := xnft.FenceSpec{
			Views: toNftViews(views), UnzonedV4: unzonedV4, UnzonedV6: unzonedV6, WGZonePorts: wgZones,
			UnleasedV4: backstopV4, UnleasedV6: backstopV6,
			UnleasedVRFSlavesV4: vrfDevices, UnleasedVRFSlavesV6: vrfDevices,
			DHCPv6Admit: admitV6, DHCPv6AdmitVRFSlaves: vrfDevices,
		}
		parityCheck(t, xnft.Lo0TableName, oracle, func() error { return inst.InstallLo0ColdBootFence(spec) })
	})

	t.Run("gap_fence", func(t *testing.T) {
		uncoveredV4 := []string{"10.0.1.1", "10.0.9.1"}
		uncoveredV6 := []string{"2001:db8:1::1"}
		oracle := buildHostInboundGapFencePayload(views, uncoveredV4, uncoveredV6, wg, wgZones, nil, nil, nil, nil, nil, dhcpBackstopLists{}, nil, nil)
		spec := xnft.GapFenceSpec{Views: toNftViews(views), UncoveredV4: uncoveredV4, UncoveredV6: uncoveredV6, WGListenPorts: wg, WGZonePorts: wgZones}
		parityCheck(t, xnft.HostInboundGapTableName, oracle, func() error { return inst.InstallGapFence(spec) })
	})
	t.Run("preactivation_address_fence", func(t *testing.T) {
		spec := xnft.GapFenceSpec{
			PreActivation:   true,
			UncoveredV4:     []string{"10.0.1.2"},
			UncoveredV6:     []string{"2001:db8:1::2"},
			SharedV4:        []string{"10.0.1.2"},
			LifelineNetdevs: []string{"fxp0"},
		}
		oracle := buildHostInboundPreActivationFencePayload(spec)
		parityCheck(t, xnft.HostInboundPreActivationTableName, oracle, func() error {
			return inst.InstallGapFence(spec)
		})
	})

	t.Run("unleased_backstop", func(t *testing.T) {
		// Persistent backstops need no DHCPv4 ACCEPT: the in-tree client
		// receives through AF_PACKET. DHCPv6 admits are restricted to
		// server-port 547 replies to link-local clients authorized for dhcpv6.
		unleasedV4 := []string{"ge-0-0-8", "ge-0-0-9"}
		unleasedV6 := []string{"ge-0-0-9"}
		admitV6 := []string{"ge-0-0-9"}
		backstop := dhcpBackstopLists{admitV6: admitV6}
		oracle := buildHostInboundFilterPayloadWithOverlay(views, unzonedV4, unzonedV6, programs, wgZones, true, nil, unleasedV4, unleasedV6, backstop)
		if strings.Contains(oracle, "udp dport 68 accept") {
			t.Fatal("persistent backstop must not emit an unnecessary DHCPv4 ACCEPT")
		}
		if !strings.Contains(oracle, "ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept") {
			t.Fatal("real oracle emitted no narrowly-scoped DHCPv6 client admit; the diff would be vacuous")
		}
		spec := toNftHostInboundSpecWithOverlay(views, unzonedV4, unzonedV6, programs, wg, wgZones, true, nil)
		spec.UnleasedV4, spec.UnleasedV6 = unleasedV4, unleasedV6
		spec.DHCPv6Admit = admitV6
		parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallHostInbound(spec) })

		foracle := buildHostInboundFencePayload(views, unzonedV4, unzonedV6, wg, wgZones, unleasedV4, unleasedV6, backstop)
		fspec := xnft.FenceSpec{
			Views: toNftViews(views), UnzonedV4: unzonedV4, UnzonedV6: unzonedV6,
			WGListenPorts: wg, WGZonePorts: wgZones, UnleasedV4: unleasedV4, UnleasedV6: unleasedV6,
			DHCPv6Admit: admitV6,
		}
		parityCheck(t, xnft.HostInboundTableName, foracle, func() error { return inst.InstallColdBootFence(fspec) })

		gapOracle := buildHostInboundGapFencePayload(views, []string{"10.0.1.1"}, nil, wg, wgZones, unleasedV4, unleasedV6, nil, nil, nil, backstop, nil, nil)
		gspec := xnft.GapFenceSpec{
			Views: toNftViews(views), UncoveredV4: []string{"10.0.1.1"},
			WGListenPorts: wg, WGZonePorts: wgZones, UnleasedV4: unleasedV4, UnleasedV6: unleasedV6,
			DHCPv6Admit: admitV6,
		}
		parityCheck(t, xnft.HostInboundGapTableName, gapOracle, func() error { return inst.InstallGapFence(gspec) })
	})
	t.Run("dhcp_vrf_backstop", func(t *testing.T) {
		vrfDevices := []string{"ge-0-0-5"}
		vrfBackstop := dhcpBackstopLists{v4: vrfDevices, v6: vrfDevices,
			admitV6: vrfDevices, admitVRFV6: vrfDevices}
		oracle := buildHostInboundFilterPayloadWithOverlay(nil, nil, nil, nil, nil, true, nil, vrfDevices, vrfDevices, vrfBackstop)
		spec := xnft.HostInboundSpec{
			UnleasedV4: vrfDevices, UnleasedV6: vrfDevices,
			UnleasedVRFSlavesV4: vrfDevices, UnleasedVRFSlavesV6: vrfDevices,
			DHCPv6Admit: vrfDevices, DHCPv6AdmitVRFSlaves: vrfDevices,
		}
		parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallHostInbound(spec) })

		fenceOracle := buildHostInboundFencePayload(nil, nil, nil, nil, nil, vrfDevices, vrfDevices, vrfBackstop)
		fenceSpec := xnft.FenceSpec{
			UnleasedV4: vrfDevices, UnleasedV6: vrfDevices,
			UnleasedVRFSlavesV4: vrfDevices, UnleasedVRFSlavesV6: vrfDevices,
			DHCPv6Admit: vrfDevices, DHCPv6AdmitVRFSlaves: vrfDevices,
		}
		parityCheck(t, xnft.HostInboundTableName, fenceOracle, func() error { return inst.InstallColdBootFence(fenceSpec) })

		uncovered := []string{"198.51.100.5"}
		uncoveredV6 := []string{"2001:db8:1::5"}
		retainedV4 := []string{"198.51.100.2"}
		retainedV6 := []string{"2001:db8:1::2", "fe80::1212:2"}
		gapOracle := buildHostInboundGapFencePayload(nil, uncovered, uncoveredV6, nil, nil, vrfDevices, vrfDevices, nil, nil, nil, vrfBackstop, retainedV4, retainedV6)
		gapSpec := xnft.GapFenceSpec{
			UncoveredV4: uncovered, UncoveredV6: uncoveredV6,
			UnleasedV4: vrfDevices, UnleasedV6: vrfDevices,
			UnleasedVRFSlavesV4: vrfDevices, UnleasedVRFSlavesV6: vrfDevices,
			DHCPv6Admit: vrfDevices, DHCPv6AdmitVRFSlaves: vrfDevices,
			RetainedV4: retainedV4, RetainedV6: retainedV6,
		}
		parityCheck(t, xnft.HostInboundGapTableName, gapOracle, func() error { return inst.InstallGapFence(gapSpec) })
	})

	t.Run("vrf_slave_ingress_gaps_18767", func(t *testing.T) {
		// #18767 F1/F2/O1: pin oracle-vs-netlink parity for:
		// - F1: unzoned VRF-slave iifname NDISC twins (unicast, multicast,
		//   non-unicast, and DHCP backstops),
		// - F2: main-chain multicast & non-unicast VRF-member iifname twins
		//   (retaining + ndp-except views),
		// - O1: ambiguous-ingress drops excluding LifelineVRFScopes co-members
		//   via `meta sdifname != ...` (both single-name and multi-name sets,
		//   in steady state and cold-boot fence).
		for _, tc := range []struct {
			name           string
			lifelineSlaves []string
			unzonedVRF     []string
		}{
			{"single_lifeline_and_unzoned_vrf", []string{"fxp0"}, []string{"ge-unz0"}},
			{"multi_lifeline_and_unzoned_vrf", []string{"em0", "fxp0"}, []string{"ge-unz0", "ge-unz1"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				vrfViews := []dpuserspace.ZoneHostInboundView{
					{
						Zone:               "z1",
						SystemServices:     []string{"ssh"},
						V4Addrs:            []string{"10.187.10.1"},
						V6Addrs:            []string{"2001:db8:187:10::1"},
						IngressDenyV4:      []string{"10.187.99.1"},
						IngressDenyV6:      []string{"2001:db8:187:99::1"},
						IngressDenyNetdevs: []string{"ge-amb0", "vrf-amb"},
						LifelineVRFScopes: []config.HostInboundVRFIngressScope{
							{Master: "vrf-amb", Slaves: tc.lifelineSlaves},
							{Master: "vrf-other", Slaves: []string{"em9"}},
						},
					},
					{
						Zone:             "z2",
						SystemServices:   []string{"https"},
						ProtocolsExcept:  []string{"ndp"},
						V4Addrs:          []string{"10.187.20.1"},
						V6Addrs:          []string{"2001:db8:187:20::1"},
						IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-f2", Slaves: []string{"ge-f2-0", "ge-f2-1"}}},
					},
					{
						Zone:             "z3",
						SystemServices:   []string{"ssh"},
						Protocols:        []string{"ospf"},
						V4Addrs:          []string{"10.187.30.1"},
						V6Addrs:          []string{"2001:db8:187:30::1"},
						IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-f2", Slaves: []string{"ge-f2-2"}}},
					},
				}
				vrfBackstop := dhcpBackstopLists{v4: tc.unzonedVRF, v6: tc.unzonedVRF}
				oracle := buildHostInboundFilterPayloadWithUnzonedIngress(
					vrfViews, []string{"10.187.88.1"}, []string{"2001:db8:187:88::1"},
					[]string{"ge-plain-unz"}, tc.unzonedVRF,
					nil, nil, true, nil, nil, nil, vrfBackstop,
				)
				if !strings.Contains(oracle, "meta sdifname != ") {
					t.Fatalf("O1 oracle omitted lifeline co-member exclusion:\n%s", oracle)
				}
				if !strings.Contains(oracle, `ct state established,related ct direction reply iifname "vrf-amb" meta sdifname != `) {
					t.Fatalf("O1 stale-reply oracle omitted lifeline co-member exclusion:\n%s", oracle)
				}
				if strings.Contains(oracle, `ct state established,related ct direction reply iifname { "ge-amb0", "vrf-amb" }`) {
					t.Fatalf("O1 stale-reply oracle emitted bare ambiguous VRF master drop:\n%s", oracle)
				}
				spec := toNftHostInboundSpecWithUnzonedIngress(
					vrfViews, []string{"10.187.88.1"}, []string{"2001:db8:187:88::1"},
					[]string{"ge-plain-unz"}, tc.unzonedVRF, nil, nil, nil, true, nil,
				)
				spec.UnleasedVRFSlavesV4 = tc.unzonedVRF
				spec.UnleasedVRFSlavesV6 = tc.unzonedVRF
				parityCheck(t, xnft.HostInboundTableName, oracle, func() error { return inst.InstallHostInbound(spec) })

				fenceOracle := buildHostInboundFencePayloadWithIngress(
					vrfViews, []string{"10.187.88.1"}, []string{"2001:db8:187:88::1"},
					nil, nil, nil, nil, []string{"ge-plain-unz"}, tc.unzonedVRF, vrfBackstop,
				)
				fenceSpec := xnft.FenceSpec{
					Views:                   toNftViews(vrfViews),
					UnzonedV4:               []string{"10.187.88.1"},
					UnzonedV6:               []string{"2001:db8:187:88::1"},
					UnzonedIngressNetdevs:   []string{"ge-plain-unz"},
					UnzonedIngressVRFSlaves: tc.unzonedVRF,
					UnleasedVRFSlavesV4:     tc.unzonedVRF,
					UnleasedVRFSlavesV6:     tc.unzonedVRF,
				}
				parityCheck(t, xnft.HostInboundTableName, fenceOracle, func() error { return inst.InstallColdBootFence(fenceSpec) })

				// #18767 review P2: gap-fence multi-element VRF DHCP backstop parity
				// with retained v4/v6 (including link-local fe80::) exclusions.
				retainedV4 := []string{"10.187.10.1"}
				retainedV6 := []string{"2001:db8:187:10::1", "fe80::187:1"}
				gapOracle := buildHostInboundGapFencePayload(
					nil, []string{"10.187.88.1"}, []string{"2001:db8:187:88::1"},
					nil, nil, nil, nil, nil, nil, nil,
					vrfBackstop, retainedV4, retainedV6,
				)
				gapSpec := xnft.GapFenceSpec{
					UncoveredV4:         []string{"10.187.88.1"},
					UncoveredV6:         []string{"2001:db8:187:88::1"},
					UnleasedVRFSlavesV4: tc.unzonedVRF,
					UnleasedVRFSlavesV6: tc.unzonedVRF,
					RetainedV4:          retainedV4,
					RetainedV6:          retainedV6,
				}
				parityCheck(t, xnft.HostInboundGapTableName, gapOracle, func() error { return inst.InstallGapFence(gapSpec) })
			})
		}
	})

	t.Run("gap_shared_exception", func(t *testing.T) {
		// #10751 M1: the lifeline-ingress exception ACCEPT for shared
		// values plus the bare DROP covering them must render
		// identically on both surfaces. Shared is a strict subset of
		// uncovered (X stays bare-only); two lifelines pin the set
		// form and the per-rule iifname check pins the scope.
		uncovered := []string{"10.0.0.5", "10.0.0.9"}
		shared := []string{"10.0.0.5"}
		lifelines := []string{"fxp0", "em0"}
		oracle := buildHostInboundGapFencePayload(nil, uncovered, nil, wg, wgZones, nil, nil, shared, nil, lifelines, dhcpBackstopLists{}, nil, nil)
		if !strings.Contains(oracle, "iifname") || !strings.Contains(oracle, "accept") {
			t.Fatal("gap oracle emitted no exception rule; the diff below would be vacuous")
		}
		spec := xnft.GapFenceSpec{UncoveredV4: uncovered, WGListenPorts: wg, WGZonePorts: wgZones, SharedV4: shared, LifelineNetdevs: lifelines}
		parityCheck(t, xnft.HostInboundGapTableName, oracle, func() error { return inst.InstallGapFence(spec) })
	})

	t.Run("lo0_filter", func(t *testing.T) {
		cfg := parityLo0Config()
		oracle := buildLo0FilterPayload(cfg, "lo0f", "lo0f6")
		spec := toNftLo0Spec(cfg, "lo0f", "lo0f6")
		parityCheck(t, xnft.Lo0TableName, oracle, func() error { _, err := inst.InstallLo0(spec); return err })
	})

	// #19362: anonymous interval set normalization parity against `nft -f -`
	// for nested, adjacent ascending, top-of-range+interior, and unsorted
	// overlapping IPv4/IPv6/port sets across both lo0 and junos-host rules.
	t.Run("interval_set_normalization_19362", func(t *testing.T) {
		lo0Cfg := &config.Config{}
		lo0Cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
			"lo0_iv": {Terms: []*config.FirewallFilterTerm{
				{
					Name:             "nested-v4",
					SourceAddresses:  []string{"10.0.0.0/8", "10.0.1.0/24"},
					Protocols:        []string{"tcp"},
					DestinationPorts: []string{"22", "23", "1024-2000"},
					Action:           config.FilterActionDiscard,
				},
				{
					Name:             "top-v4-adj-ports",
					SourceAddresses:  []string{"128.0.0.0/1", "192.0.2.0/24"},
					Protocols:        []string{"udp"},
					DestinationPorts: []string{"1-1023", "1024-65535"},
					Action:           config.FilterActionDiscard,
				},
				{
					Name:             "unsorted-overlap",
					SourceAddresses:  []string{"198.51.100.0/24", "10.2.0.0/16", "10.1.0.0/16"},
					Protocols:        []string{"tcp"},
					DestinationPorts: []string{"2001-3000", "1000-2000", "500-999"},
					Action:           config.FilterActionAccept,
				},
			}},
		}
		lo0Cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
			"lo0_iv6": {Terms: []*config.FirewallFilterTerm{
				{
					Name:            "nested-v6",
					SourceAddresses: []string{"2001:db8::/32", "2001:db8:1::/48"},
					Action:          config.FilterActionDiscard,
				},
				{
					Name:          "top-v6-mc",
					DestAddresses: []string{"ff00::/8", "ff02::/16"},
					Action:        config.FilterActionDiscard,
				},
			}},
		}
		lo0Oracle := buildLo0FilterPayload(lo0Cfg, "lo0_iv", "lo0_iv6")
		lo0Spec := toNftLo0Spec(lo0Cfg, "lo0_iv", "lo0_iv6")
		parityCheck(t, xnft.Lo0TableName, lo0Oracle, func() error { _, err := inst.InstallLo0(lo0Spec); return err })

		jhViews := []dpuserspace.ZoneHostInboundView{{
			Zone:           "untrust",
			SystemServices: []string{"ping"},
			V4Addrs:        []string{"198.51.100.2"},
			V6Addrs:        []string{"2001:db8:ffff::2"},
			IngressNetdevs: []string{"ge-0-0-1"},
		}}
		jhProgs := []dpuserspace.JunosHostProgram{{
			Zone:           "untrust",
			IngressIfnames: []string{"ge-0-0-1"},
			RulesV4: []config.JunosHostDenyRule{
				{
					Family: "ip",
					Src:    []string{"10.0.0.0/8", "10.0.1.0/24"},
					DstAny: true,
					L4: []config.JunosHostDenyL4{{
						Proto: config.HostInboundProtoTCP,
						Ports: []config.PortRange{{Lo: 22, Hi: 22}, {Lo: 23, Hi: 23}, {Lo: 1024, Hi: 2000}},
					}},
					Verdict: config.JunosHostDrop,
				},
				{
					Family: "ip",
					Src:    []string{"128.0.0.0/1", "192.0.2.0/24"},
					DstAny: true,
					L4: []config.JunosHostDenyL4{{
						Proto: config.HostInboundProtoUDP,
						Ports: []config.PortRange{{Lo: 1, Hi: 1023}, {Lo: 1024, Hi: 65535}},
					}},
					Verdict: config.JunosHostDrop,
				},
				{
					Family:  "ip",
					Src:     []string{"0.0.0.0/0", "10.0.0.0/8"},
					DstAny:  true,
					Verdict: config.JunosHostDrop,
				},
			},
			RulesV6: []config.JunosHostDenyRule{
				{
					Family:  "ip6",
					Src:     []string{"2001:db8::/32", "2001:db8:1::/48"},
					DstAny:  true,
					Verdict: config.JunosHostDrop,
				},
				{
					Family:  "ip6",
					SrcAny:  true,
					Dst:     []string{"ff00::/8", "ff02::/16"},
					Verdict: config.JunosHostDrop,
				},
			},
		}}
		jhOracle := buildHostInboundFilterPayload(jhViews, nil, nil, jhProgs, nil, true)
		jhSpec := toNftHostInboundSpec(jhViews, nil, nil, jhProgs, nil, nil, true)
		parityCheck(t, xnft.HostInboundTableName, jhOracle, func() error { return inst.InstallHostInbound(jhSpec) })
	})

	// #18728: both families' implicit final discard with a MULTI-name
	// exemption (cluster control link + fabric), the anonymous-set `iifname
	// != { .. }` form; lo0_filter above covers the single-name ("lo") form
	// on its catch-all-less v6 filter.
	t.Run("lo0_implicit_discard_cluster_18728", func(t *testing.T) {
		cfg := lo0AllowlistCfg18728()
		cfg.Chassis.Cluster = &config.ClusterConfig{ControlInterface: "em0"}
		cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
			"em0":  {Name: "em0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			"fab0": {Name: "fab0", FabricMembers: []string{"ge-0/0/0"}},
		}
		oracle := buildLo0FilterPayload(cfg, "protect-re", "protect-re6")
		if !strings.Contains(oracle, `iifname != { "lo", "em0", "fab0", "ge-0-0-0" } meta sdifname != { "lo", "em0", "fab0", "ge-0-0-0" }`) {
			t.Fatalf("oracle lacks the multi-name exemption; the diff below would not cover it:\n%s", oracle)
		}
		spec := toNftLo0Spec(cfg, "protect-re", "protect-re6")
		parityCheck(t, xnft.Lo0TableName, oracle, func() error { _, err := inst.InstallLo0(spec); return err })
	})

	// #18786: IPv6 VRF-local self-traffic output-hook mark + input-hook mark
	// match with MULTIPLE VRF masters (vrf-mgmt + a routing-instance VRF,
	// exercising anonymous oifname/iifname sets alongside the bitwise OR/AND
	// mark expressions). Single-master vrf-mgmt is covered by
	// lo0_implicit_discard_cluster_18728 above.
	t.Run("lo0_vrf_local_ipv6_mark_18786", func(t *testing.T) {
		cfg := lo0AllowlistCfg18728()
		cfg.RoutingInstances = []*config.RoutingInstanceConfig{
			{Name: "blue", InstanceType: "vrf"},
		}
		oracle := buildLo0FilterPayload(cfg, "protect-re", "protect-re6")
		if !strings.Contains(oracle, `meta nfproto ipv6 oifname { "vrf-blue", "vrf-mgmt" } meta mark 0x00000000 meta mark set 0x80000000`) {
			t.Fatalf("oracle lacks multi-VRF output mark rule:\n%s", oracle)
		}
		if !strings.Contains(oracle, `meta nfproto ipv6 iifname { "vrf-blue", "vrf-mgmt" } meta mark & 0x80000000 == 0x80000000 accept`) {
			t.Fatalf("oracle lacks multi-VRF input mark-match accept:\n%s", oracle)
		}
		spec := toNftLo0Spec(cfg, "protect-re", "protect-re6")
		parityCheck(t, xnft.Lo0TableName, oracle, func() error { _, err := inst.InstallLo0(spec); return err })
	})

	// #18729: explicit lo0 `term deny-all { then discard; }` internal-traffic
	// exemption parity ahead of operator terms — standalone (`iifname "lo"`),
	// cluster (`iifname { lo, em0, fab0, ge-0-0-0 }` + VRF-slave
	// `iifname "vrf-mgmt" meta sdifname { em0, fab0, ge-0-0-0 }`), and
	// multi-VRF cluster (`iifname { vrf-blue, vrf-mgmt } meta sdifname ...`).
	t.Run("lo0_internal_exempt_explicit_deny_18729", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			cluster  bool
			extraVRF bool
		}{
			{"standalone", false, false},
			{"cluster-vrf-mgmt", true, false},
			{"cluster-multi-vrf", true, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := lo0ExplicitDenyCfg18729(tc.cluster)
				if tc.extraVRF {
					cfg.RoutingInstances = []*config.RoutingInstanceConfig{
						{Name: "blue", InstanceType: "vrf"},
					}
				}
				oracle := buildLo0FilterPayload(cfg, "protect-re", "protect-re6")
				spec := toNftLo0Spec(cfg, "protect-re", "protect-re6")
				parityCheck(t, xnft.Lo0TableName, oracle, func() error { _, err := inst.InstallLo0(spec); return err })
			})
		}
	})

	// #18747: cross-family nfproto guard parity. Covers bare discard,
	// protocol+port accept with no L3 address, flex-match, and explicit
	// ip/ip6 predicates (proving zero duplicate meta nfproto on either side)
	// in both inet-only and dual-family configs.
	t.Run("lo0_cross_family_nfproto_18747", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.System.Lo0FilterInputV4 = "v4"
		cfg.System.Lo0FilterInputV6 = "v6"
		cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
			"v4": {Name: "v4", Terms: []*config.FirewallFilterTerm{
				{Name: "ssh4", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: config.FilterActionAccept},
				{Name: "src4", SourceAddresses: []string{"10.0.0.0/8"}, Action: config.FilterActionAccept},
				{Name: "dscp4", Protocols: []string{"tcp"}, DSCPs: []string{"ef"}, Action: config.FilterActionAccept},
				{Name: "deny4", Action: config.FilterActionDiscard},
			}},
		}
		cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
			"v6": {Name: "v6", Terms: []*config.FirewallFilterTerm{
				{Name: "https6", Protocols: []string{"tcp"}, DestinationPorts: []string{"443"}, Action: config.FilterActionAccept},
				{Name: "src6", SourceAddresses: []string{"2001:db8::/32"}, Action: config.FilterActionAccept},
				{Name: "deny6", Action: config.FilterActionDiscard},
			}},
		}
		oracleDual := buildLo0FilterPayload(cfg, "v4", "v6")
		specDual := toNftLo0Spec(cfg, "v4", "v6")
		parityCheck(t, xnft.Lo0TableName, oracleDual, func() error { _, err := inst.InstallLo0(specDual); return err })

		oracleV4Only := buildLo0FilterPayload(cfg, "v4", "")
		specV4Only := toNftLo0Spec(cfg, "v4", "")
		parityCheck(t, xnft.Lo0TableName, oracleV4Only, func() error { _, err := inst.InstallLo0(specV4Only); return err })
	})

	// #19482: every logged lo0 rule shape emits a dedicated rate-limited
	// non-terminating log rule ahead of the unconditional counter+verdict
	// rule(s) with byte-identical kernel nft vs netlink parity across both
	// IPv4 and IPv6.
	t.Run("lo0_log_rate_limit_19482", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
			"log4": {Name: "log4", Terms: []*config.FirewallFilterTerm{
				{Name: "log-accept", SourcePorts: []string{"1024", "2048"}, Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Log: true, Count: "acc_cnt", Action: config.FilterActionAccept},
				{Name: "log-discard", Protocols: []string{"udp"}, DestinationPorts: []string{"161"}, Log: true, Count: "drop_cnt", Action: config.FilterActionDiscard},
				{Name: "log-reject", Log: true, Count: "rej_cnt", Action: config.FilterActionReject},
				{Name: "log-next-only", Protocols: []string{"tcp"}, Log: true, NextTerm: true},
				{Name: "log-next-count", Protocols: []string{"tcp"}, Log: true, Count: "next_cnt", NextTerm: true},
				{Name: "log-mod-only", Protocols: []string{"udp"}, Log: true, Count: "mod_cnt"},
				{Name: "log-pbr", Log: true, Count: "pbr_cnt", RoutingInstance: "mgmt"},
				{Name: "log-bad-flags", TCPFlags: []string{"syn", "|", "ack"}, Log: true, Count: "flags_cnt", Action: config.FilterActionAccept},
				{Name: "unlogged-ctrl", Protocols: []string{"tcp"}, DestinationPorts: []string{"443"}, Count: "ctrl_cnt", Action: config.FilterActionAccept},
			}},
		}
		cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
			"log6": {Name: "log6", Terms: []*config.FirewallFilterTerm{
				{Name: "log6-discard", Protocols: []string{"udp"}, DestinationPorts: []string{"161"}, Log: true, Count: "drop6_cnt", Action: config.FilterActionDiscard},
				{Name: "log6-reject", Log: true, Count: "rej6_cnt", Action: config.FilterActionReject},
				{Name: "log6-next", Protocols: []string{"tcp"}, Log: true, Count: "next6_cnt", NextTerm: true},
			}},
		}
		oracle := buildLo0FilterPayload(cfg, "log4", "log6")
		if !strings.Contains(oracle, `limit rate 10/second burst 20 packets log prefix "xpf-lo0 log-discard: "`) {
			t.Fatalf("oracle missing rate-limited lo0 log rule:\n%s", oracle)
		}
		spec := toNftLo0Spec(cfg, "log4", "log6")
		parityCheck(t, xnft.Lo0TableName, oracle, func() error { _, err := inst.InstallLo0(spec); return err })
	})

	// #19482 live kernel enforcement + rate-limit proof: send 100 UDP packets
	// rapidly (5x the 20-packet log burst) to a logged discard+count lo0 term
	// on loopback inside this isolated netns. Verifies:
	//   1. Kernel table readback holds distinct non-terminating log rule
	//      (`limit 10/s burst 20` strictly ahead of `log`, no counter/verdict)
	//      strictly before the unconditional counter+drop rule.
	//   2. Instrumenting that exact installed log rule in-place with a trailing
	//      `&expr.Counter{}` after `*expr.Log` proves kernel `nft_limit`
	//      throttles `*expr.Log` executions (`20 <= logHits <= 20+10*elapsed+5`
	//      and `logHits < floodPackets/2`), rather than logging every packet.
	//   3. All 100 flood packets are dropped (timeout on blocked UDP socket)
	//      AND counted unconditionally (`xpflo0_flood_drop == 100`), proving
	//      over-limit packets never fail open, while a positive-control UDP
	//      port delivers all 5 packets.
	t.Run("lo0_log_rate_limit_live_enforcement_19482", func(t *testing.T) {
		loLink, err := netlink.LinkByName("lo")
		if err != nil {
			t.Fatalf("LinkByName(lo): %v", err)
		}
		if err := netlink.LinkSetUp(loLink); err != nil {
			t.Fatalf("LinkSetUp(lo): %v", err)
		}

		blockedConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen blocked UDP: %v", err)
		}
		defer blockedConn.Close()
		allowedConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen allowed UDP: %v", err)
		}
		defer allowedConn.Close()

		blockedPort := blockedConn.LocalAddr().(*net.UDPAddr).Port
		allowedPort := allowedConn.LocalAddr().(*net.UDPAddr).Port

		// Deliberately omit InternalExemptNetdevs so loopback packets traverse
		// the installed logged discard+count term directly in this test netns.
		spec := xnft.Lo0FilterSpec{
			NoIPv6RejectZeroHopLimit: true,
			V4Terms: []xnft.Lo0FilterTerm{
				{
					Name:             "flood-drop",
					Protocols:        []string{"udp"},
					DestinationPorts: []string{strconv.Itoa(blockedPort)},
					Log:              true,
					Count:            "flood_drop",
					Action:           "discard",
				},
			},
		}
		defer func() { _ = inst.DeleteTable(xnft.Lo0TableName) }()
		if _, err := inst.InstallLo0(spec); err != nil {
			t.Fatalf("InstallLo0: %v", err)
		}

		conn, err := gnft.New()
		if err != nil {
			t.Fatalf("gnft.New: %v", err)
		}
		tbl := &gnft.Table{Family: gnft.TableFamilyINet, Name: xnft.Lo0TableName}
		chain := &gnft.Chain{Name: "input", Table: tbl}
		installedRules, err := conn.GetRules(tbl, chain)
		if err != nil {
			t.Fatalf("GetRules(xpf_lo0/input): %v", err)
		}

		wantCounter := xnft.Lo0CounterName("flood_drop")
		var logRule, dropRule *gnft.Rule
		logRuleIdx, dropRuleIdx := -1, -1
		for idx, r := range installedRules {
			hasLog, hasLimit, hasObjref, hasDrop := false, false, false, false
			limitPos, logPos := -1, -1
			for ei, e := range r.Exprs {
				switch x := e.(type) {
				case *expr.Limit:
					hasLimit = true
					limitPos = ei
					if x.Type != expr.LimitTypePkts || x.Over || x.Rate != 10 || x.Unit != expr.LimitTimeSecond || x.Burst != 20 {
						t.Fatalf("rule[%d] unexpected expr.Limit = %+v, want {Type:Pkts Over:false Rate:10 Unit:Second Burst:20}", idx, x)
					}
				case *expr.Log:
					hasLog = true
					logPos = ei
				case *expr.Objref:
					if x.Name == wantCounter {
						hasObjref = true
					}
				case *expr.Verdict:
					if x.Kind == expr.VerdictDrop {
						hasDrop = true
					}
				}
			}
			if hasLog {
				if logRule != nil {
					t.Fatalf("expected single log rule in xpf_lo0/input, found multiple")
				}
				if !hasLimit || limitPos < 0 || limitPos >= logPos {
					t.Fatalf("installed log rule missing expr.Limit strictly ahead of expr.Log (limitPos=%d logPos=%d)", limitPos, logPos)
				}
				for _, e := range r.Exprs {
					switch e.(type) {
					case *expr.Objref, *expr.Verdict, *expr.Reject:
						t.Fatalf("installed log rule must be non-terminating without counter/verdict, found %T", e)
					}
				}
				logRule = r
				logRuleIdx = idx
			}
			if hasObjref && hasDrop {
				if hasLimit || hasLog {
					t.Fatalf("installed drop/counter rule must not carry expr.Limit or expr.Log")
				}
				dropRule = r
				dropRuleIdx = idx
			}
		}
		if logRule == nil || dropRule == nil {
			t.Fatalf("xpf_lo0/input missing expected log/drop rules (logRule=%v dropRule=%v total=%d)", logRule != nil, dropRule != nil, len(installedRules))
		}
		if logRule.Handle == dropRule.Handle || logRuleIdx >= dropRuleIdx {
			t.Fatalf("log rule (idx=%d handle=%d) must be distinct from and precede drop rule (idx=%d handle=%d)",
				logRuleIdx, logRule.Handle, dropRuleIdx, dropRule.Handle)
		}

		// Instrument the installed log rule in-place with a trailing anonymous
		// counter strictly AFTER `*expr.Log`. Because nft stops evaluating a
		// rule when `*expr.Limit` fails, this trailing counter increments iff
		// `*expr.Limit` passed and `*expr.Log` actually executed.
		instrumentedExprs := make([]expr.Any, 0, len(logRule.Exprs)+1)
		instrumentedExprs = append(instrumentedExprs, logRule.Exprs...)
		instrumentedExprs = append(instrumentedExprs, &expr.Counter{})
		conn.ReplaceRule(&gnft.Rule{
			Table:  tbl,
			Chain:  chain,
			Handle: logRule.Handle,
			Exprs:  instrumentedExprs,
		})
		if err := conn.Flush(); err != nil {
			t.Fatalf("ReplaceRule(instrument log rule counter): %v", err)
		}

		sender, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: blockedPort})
		if err != nil {
			t.Fatalf("dial blocked UDP: %v", err)
		}
		defer sender.Close()
		const floodPackets = 100
		payload := []byte("xpf-19482-flood")
		start := time.Now()
		for i := 0; i < floodPackets; i++ {
			if _, err := sender.Write(payload); err != nil {
				t.Fatalf("send flood packet %d: %v", i, err)
			}
		}

		ctrlSender, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: allowedPort})
		if err != nil {
			t.Fatalf("dial allowed UDP: %v", err)
		}
		defer ctrlSender.Close()
		const ctrlPackets = 5
		for i := 0; i < ctrlPackets; i++ {
			if _, err := ctrlSender.Write(payload); err != nil {
				t.Fatalf("send ctrl packet %d: %v", i, err)
			}
		}

		// Positive control: all 5 packets to the unmatched port must arrive.
		buf := make([]byte, 64)
		for i := 0; i < ctrlPackets; i++ {
			_ = allowedConn.SetReadDeadline(time.Now().Add(time.Second))
			if _, _, err := allowedConn.ReadFromUDP(buf); err != nil {
				t.Fatalf("positive-control UDP packet %d/%d not received: %v", i+1, ctrlPackets, err)
			}
		}

		// Negative assertion: ZERO of the 100 flood packets may leak through;
		// ReadFromUDP must fail specifically with a read timeout, not an
		// unrelated socket error.
		_ = blockedConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, _, err := blockedConn.ReadFromUDP(buf)
		if err == nil {
			t.Fatalf("logged discard term FAILED OPEN over log rate limit: received %d-byte packet on blocked port %d", n, blockedPort)
		}
		var netErr net.Error
		if !errors.Is(err, os.ErrDeadlineExceeded) && (!errors.As(err, &netErr) || !netErr.Timeout()) {
			t.Fatalf("blockedConn.ReadFromUDP failed with non-timeout error (expected deadline exceeded): %v", err)
		}

		elapsed := time.Since(start)

		// Named nft counter readback: all 100 flood packets must be counted
		// unconditionally (inline limit would have capped the counter at 20).
		objs, err := conn.GetObjects(tbl)
		if err != nil {
			t.Fatalf("GetObjects(xpf_lo0): %v", err)
		}
		var gotPackets uint64
		found := false
		for _, obj := range objs {
			if co, ok := obj.(*gnft.CounterObj); ok && co.Name == wantCounter {
				gotPackets = co.Packets
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("named counter %q absent from kernel xpf_lo0 table", wantCounter)
		}
		if gotPackets != floodPackets {
			t.Fatalf("named counter %q = %d packets, want %d (over-limit packets skipped unconditional counter)",
				wantCounter, gotPackets, floodPackets)
		}

		// Log rule counter readback: prove kernel `nft_limit` actually
		// throttled `*expr.Log` executions (burst >= 20 fired, while over-limit
		// flood packets were suppressed well below floodPackets/2).
		postRules, err := conn.GetRules(tbl, chain)
		if err != nil {
			t.Fatalf("post-flood GetRules(xpf_lo0/input): %v", err)
		}
		var logHits uint64
		foundLogCounter := false
		for _, r := range postRules {
			hasLog := false
			for _, e := range r.Exprs {
				if _, ok := e.(*expr.Log); ok {
					hasLog = true
					break
				}
			}
			if !hasLog {
				continue
			}
			if len(r.Exprs) > 0 {
				if c, ok := r.Exprs[len(r.Exprs)-1].(*expr.Counter); ok {
					logHits = c.Packets
					foundLogCounter = true
					break
				}
			}
		}
		if !foundLogCounter {
			t.Fatalf("instrumented trailing counter on log rule absent after flood")
		}
		maxAllowedLogHits := uint64(20) + uint64(elapsed.Seconds()*10) + 5
		if logHits < 20 {
			t.Fatalf("log rule executed only %d times on %d-packet flood, want >= 20 (initial burst did not fire)", logHits, floodPackets)
		}
		if logHits > maxAllowedLogHits || logHits >= floodPackets/2 {
			t.Fatalf("kernel nft_limit did NOT throttle log executions: logHits=%d on %d-packet flood in %s (maxAllowed=%d, floodPackets/2=%d)",
				logHits, floodPackets, elapsed, maxAllowedLogHits, floodPackets/2)
		}
		t.Logf("live kernel flood proof: sent=%d dropped_counter=%d log_hits=%d elapsed=%s max_allowed=%d",
			floodPackets, gotPackets, logHits, elapsed, maxAllowedLogHits)
	})

	// #13955: IPv4 is-fragment cannot be represented at lo0's input hook.
	// The text mirror must reject the atomic load; the netlink builder's
	// fail-closed refusal is pinned in pkg/nftables.
	t.Run("lo0_v4_fragment_refusal_13955", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
			"lo0f": {Terms: []*config.FirewallFilterTerm{{
				Name: "drop-frags", IsFragment: true, Action: config.FilterActionDiscard,
			}}},
		}
		cfg.PolicyOptions.PrefixLists = map[string]*config.PrefixList{}
		oracle := buildLo0FilterPayload(cfg, "lo0f", "")
		if !strings.Contains(oracle, nftRefuseIPv4Lo0Fragment) {
			t.Fatalf("IPv4 fragment oracle did not refuse candidate table:\\n%s", oracle)
		}
		spec := toNftLo0Spec(cfg, "lo0f", "")
		if len(spec.V4Terms) != 1 || !spec.V4Terms[0].IsFragment {
			t.Fatalf("netlink spec lost IPv4 fragment marker: %+v", spec.V4Terms)
		}
	})

	// #19334 (IPv6 twin of #13955): xpf's inet-table conntrack rules enable
	// nf_defrag_ipv6 at PREROUTING -400 before xpf_lo0 input priority 0, and
	// presence-only `exthdr frag exists` violates #14631 trailing-only
	// semantics. Both the text oracle (`nft -f -`) and netlink `InstallLo0`
	// must refuse IPv6 lo0 `is-fragment` atomically against the live kernel.
	t.Run("lo0_v6_fragment_refusal_19334", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
			"lo0f6": {Terms: []*config.FirewallFilterTerm{{
				Name: "drop-frags6", IsFragment: true, Action: config.FilterActionDiscard,
			}}},
		}
		cfg.PolicyOptions.PrefixLists = map[string]*config.PrefixList{}
		oracle := buildLo0FilterPayload(cfg, "", "lo0f6")
		if !strings.Contains(oracle, nftRefuseIPv6Lo0Fragment) {
			t.Fatalf("IPv6 fragment oracle did not refuse candidate table:\n%s", oracle)
		}
		if strings.Contains(oracle, "exthdr frag exists") {
			t.Fatalf("IPv6 fragment oracle must not emit `exthdr frag exists`:\n%s", oracle)
		}
		cmd := exec.Command(findNft(), "-f", "-")
		cmd.Stdin = strings.NewReader(oracle)
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("live nft accepted refused IPv6 lo0 fragment oracle payload:\n%s\noutput: %s", oracle, out)
		}
		spec := toNftLo0Spec(cfg, "", "lo0f6")
		if len(spec.V6Terms) != 1 || !spec.V6Terms[0].IsFragment {
			t.Fatalf("netlink spec lost IPv6 fragment marker: %+v", spec.V6Terms)
		}
		if _, err := inst.InstallLo0(spec); err == nil || !strings.Contains(err.Error(), "IPv6 is-fragment") || !strings.Contains(err.Error(), "#19334") {
			t.Fatalf("live netlink InstallLo0(v6 is-fragment) = %v, want #19334 refusal", err)
		}
	})

	// #6804: the flexible-match-range predicate. Before the fix NEITHER renderer
	// carried it — the lo0 netlink spec had no field for it at all — so the term
	// rendered WITHOUT its narrowing on the chain that is the PRIMARY
	// enforcement for host traffic. This case is what makes the two renderers'
	// agreement real rather than asserted: both go through the actual `nft`
	// parser and the actual netlink install, and the installed rulesets are
	// diffed.
	//
	// The widths are chosen to exercise the parts most likely to diverge: a
	// sub-byte bit length (12 -> a 2-byte load narrowed by the mask), a
	// byte-aligned one, and a full 32-bit one.
	t.Run("lo0_flexible_match_range", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			fm   config.FlexMatchConfig
		}{
			{"sub-byte-12-bits", config.FlexMatchConfig{MatchStart: "layer-3", ByteOffset: 6, BitLength: 12, Value: 0x0abc, Mask: 0x0fff, ValueSet: true, MaskSet: true}},
			{"byte-aligned-8-bits", config.FlexMatchConfig{MatchStart: "layer-3", ByteOffset: 9, BitLength: 8, Value: 0x11, Mask: 0xff, ValueSet: true, MaskSet: true}},
			{"full-32-bits", config.FlexMatchConfig{MatchStart: "layer-3", ByteOffset: 12, BitLength: 32, Value: 0x0a000001, Mask: 0xffffffff, ValueSet: true, MaskSet: true}},
			// Zero bit-length: the userspace snapshot builder DEFAULTS it to 4
			// (32-bit). Without this row, an implementation that treated 0 as
			// "no constraint" would render the term with no narrowing at all —
			// the exact widening this issue is about — and every other row would
			// still pass.
			{"zero-bit-length-defaults-to-32", config.FlexMatchConfig{MatchStart: "layer-3", ByteOffset: 12, BitLength: 0, Value: 0x0a000001, Mask: 0xffffffff, ValueSet: true, MaskSet: true}},
			// Value carrying bits OUTSIDE the mask. Every row above has the
			// value already inside its mask, so pre-masking is a NO-OP on both
			// sides and a renderer that skipped it would still agree — the
			// fixture varies the right axis but samples only the point where it
			// cannot fail. nft compares the MASKED load, so an unmasked expected
			// value never matches: a silent never-match, which is a different
			// fail direction from the widening but just as quiet.
			{"value-outside-mask-is-pre-masked", config.FlexMatchConfig{MatchStart: "layer-3", ByteOffset: 9, BitLength: 8, Value: 0xff11, Mask: 0x0f, ValueSet: true, MaskSet: true}},
			// #14394: match-start layer-4 must render at the TRANSPORT
			// header base (@th) in BOTH renderers. Before the fix both
			// dropped MatchStart and rendered @nh, so this row's @th
			// guard below fails on the oracle and the netlink payload
			// base diverges — parity alone could not catch it because
			// both renderers made the identical L3 error.
			{"layer-4-transport-base", config.FlexMatchConfig{MatchStart: "layer-4", ByteOffset: 0, BitLength: 8, Value: 0x11, Mask: 0xff, ValueSet: true, MaskSet: true}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fm := tc.fm
				cfg := &config.Config{}
				cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
					"flexf": {Terms: []*config.FirewallFilterTerm{
						{Name: "flex", Protocols: []string{"tcp"}, FlexMatch: &fm, Action: config.FilterActionAccept},
						{Name: "deny-rest", Action: config.FilterActionDiscard},
					}},
				}
				nftDeleteTableBestEffort(xnft.Lo0TableName)
				oracle := buildLo0FilterPayload(cfg, "flexf", "")
				// Guard the fixture's own premise: an oracle that omitted the
				// predicate would make the diff below pass for the wrong reason.
				// The expected base follows the authored match-start (#14394):
				// layer-4 must render @th, everything else @nh.
				wantBase := "@nh,"
				if tc.fm.MatchStart == "layer-4" {
					wantBase = "@th,"
				}
				if !strings.Contains(oracle, wantBase) {
					t.Fatalf("the oracle emitted no %s raw-payload match, so this "+
						"cell cannot detect a dropped/wrong-base predicate:\n%s", wantBase, oracle)
				}
				spec := toNftLo0Spec(cfg, "flexf", "")
				parityCheck(t, xnft.Lo0TableName, oracle, func() error { _, err := inst.InstallLo0(spec); return err })
			})
		}
	})

	// #6804: an unrepresentable flexible-match-range must make the term match
	// NOTHING on BOTH sides — mirroring the userspace fail-closed, where the
	// term is poisoned to FlexMatchStart::Unsupported and later terms still run.
	// A drop would be wrong: a flex-match has no natural narrowing like
	// tcp-flags' `meta l4proto 6`, so a term whose only predicate was the
	// flex-match would deny ALL host-inbound traffic.
	t.Run("lo0_unrepresentable_flex_match_matches_nothing", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			term *config.FirewallFilterTerm
		}{
			{
				// #5823: more than one named range.
				name: "multi-range",
				term: &config.FirewallFilterTerm{
					Name:                "multi-range",
					Protocols:           []string{"tcp"},
					FlexMatchRangeNames: []string{"r1", "r2"},
					FlexMatch:           &config.FlexMatchConfig{MatchStart: "layer-3", ByteOffset: 6, BitLength: 8, Value: 1, Mask: 0xff, ValueSet: true, MaskSet: true},
					Action:              config.FilterActionAccept,
				},
			},
			{
				// An unparseable numeric token: strict commit rejects it, the
				// tolerant load only warns (#1960), so it reaches the mirror.
				name: "unknown-token",
				term: &config.FirewallFilterTerm{
					Name:             "unknown-token",
					Protocols:        []string{"tcp"},
					UnknownFlexMatch: []string{"byte-offset=not-a-number"},
					FlexMatch:        &config.FlexMatchConfig{MatchStart: "layer-3", ByteOffset: 6, BitLength: 8, Value: 1, Mask: 0xff, ValueSet: true, MaskSet: true},
					Action:           config.FilterActionAccept,
				},
			},
			{
				// Width OUTSIDE 1..4 bytes. The commit gate bounds bit-length to
				// 1..32, so 40 bits arrives only on a corrupt / version-drifted
				// tolerant-load snapshot — and CAPPING it to 4 would compare only
				// the truncated window and BROADEN the match (the #3406
				// fail-open), so it must be unrepresentable, not clamped.
				name: "oversized-width",
				term: &config.FirewallFilterTerm{
					Name:      "oversized-width",
					Protocols: []string{"tcp"},
					FlexMatch: &config.FlexMatchConfig{MatchStart: "layer-3", ByteOffset: 6, BitLength: 40, Value: 1, Mask: 0xff, ValueSet: true, MaskSet: true},
					Action:    config.FilterActionAccept,
				},
			},
			{
				// #14394: a match-start with no faithful base. Strict commit
				// rejects "payload", but a tolerant load can carry it; it
				// must match nothing, never re-base to layer-3.
				name: "unrepresentable-match-start",
				term: &config.FirewallFilterTerm{
					Name:      "unrepresentable-match-start",
					Protocols: []string{"tcp"},
					FlexMatch: &config.FlexMatchConfig{MatchStart: "payload", ByteOffset: 6, BitLength: 8, Value: 1, Mask: 0xff, ValueSet: true, MaskSet: true},
					Action:    config.FilterActionAccept,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &config.Config{}
				cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
					"flexbad": {Terms: []*config.FirewallFilterTerm{
						tc.term,
						{Name: "deny-rest", Action: config.FilterActionDiscard},
					}},
				}
				nftDeleteTableBestEffort(xnft.Lo0TableName)
				oracle := buildLo0FilterPayload(cfg, "flexbad", "")
				if strings.Contains(oracle, "@nh,") || strings.Contains(oracle, "@th,") {
					t.Fatalf("an UNREPRESENTABLE flex-match still rendered a "+
						"payload match:\n%s", oracle)
				}
				// The later term must survive: "matches nothing" means the term
				// contributes no enforcement, NOT that the filter is emptied.
				if !strings.Contains(oracle, "drop") {
					t.Fatalf("the following deny term did not render, so the "+
						"unrepresentable term swallowed the rest of the "+
						"filter:\n%s", oracle)
				}
				spec := toNftLo0Spec(cfg, "flexbad", "")
				parityCheck(t, xnft.Lo0TableName, oracle, func() error { _, err := inst.InstallLo0(spec); return err })
			})
		}
	})

	t.Run("lo0_unrepresentable_port_fails_closed", func(t *testing.T) {
		// #6405 FIX-1: a port token nft cannot resolve (not numeric, not a service
		// name). BOTH sides must FAIL CLOSED: the oracle emits the raw token and
		// `nft -f -` REJECTS the whole ruleset (prior ruleset retained); the netlink
		// build must likewise error (InstallLo0 != nil) and leave NO partial table —
		// never drop the predicate and widen the accept to match-all.
		badCfg := &config.Config{}
		badCfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
			"badf": {Terms: []*config.FirewallFilterTerm{
				{Name: "bad-port", Protocols: []string{"tcp"}, DestinationPorts: []string{"definitely-not-a-service"}, Action: config.FilterActionAccept},
			}},
		}
		nftDeleteTableBestEffort(xnft.Lo0TableName)

		// Oracle side: nft must REJECT the unresolvable token.
		oracle := buildLo0FilterPayload(badCfg, "badf", "")
		cmd := exec.Command(findNft(), "-f", "-")
		cmd.Stdin = strings.NewReader(oracle)
		if out, err := cmd.CombinedOutput(); err == nil {
			nftDeleteTableBestEffort(xnft.Lo0TableName)
			t.Fatalf("oracle FAIL-CLOSED expected: nft ACCEPTED an unresolvable port token (fail-open):\n%s", oracle)
		} else {
			t.Logf("oracle correctly rejected the unresolvable port: %s", strings.TrimSpace(string(out)))
		}

		// Netlink side: InstallLo0 must ERROR and install nothing.
		spec := toNftLo0Spec(badCfg, "badf", "")
		if _, err := inst.InstallLo0(spec); err == nil {
			nftDeleteTableBestEffort(xnft.Lo0TableName)
			t.Fatal("netlink FAIL-CLOSED expected: InstallLo0 returned nil on an unresolvable port token (fail-open: the accept widened to match-all)")
		}
		if out, err := exec.Command(findNft(), "list", "table", "inet", xnft.Lo0TableName).CombinedOutput(); err == nil {
			nftDeleteTableBestEffort(xnft.Lo0TableName)
			t.Fatalf("netlink left a PARTIAL ruleset after a fail-closed build (should have installed nothing):\n%s", out)
		}
	})

	t.Run("lo0_unrepresentable_from_fails_closed", func(t *testing.T) {
		// #9875: a whole `from` leaf the dataplane does not enforce
		// (term.UnknownFrom, #3307) or a value-bearing leaf written with NO
		// operand (term.ValuelessFrom, #8480). BOTH sides must FAIL CLOSED:
		// the oracle emits the nft-invalid
		// __xpf_refuse_unrepresentable_from__ bareword and `nft -f -`
		// REJECTS the whole ruleset (prior ruleset retained); the netlink
		// build must likewise error (InstallLo0 != nil) and leave NO
		// partial table — never drop the constraint and widen the accept
		// to match-all. Each channel gets its own config so the subtest
		// proves both refuse, not just the first invalid rule.
		for _, tc := range []struct {
			name string
			term *config.FirewallFilterTerm
		}{
			{
				name: "unknown_from",
				term: &config.FirewallFilterTerm{
					Name: "ttl-term", Protocols: []string{"tcp"},
					UnknownFrom: []string{"ttl"}, Action: config.FilterActionAccept,
				},
			},
			{
				name: "valueless_from",
				term: &config.FirewallFilterTerm{
					Name: "empty-proto", ValuelessFrom: []string{"protocol"}, Action: config.FilterActionAccept,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				badCfg := &config.Config{}
				badCfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
					"badf": {Terms: []*config.FirewallFilterTerm{tc.term}},
				}
				nftDeleteTableBestEffort(xnft.Lo0TableName)

				// Oracle side: nft must REJECT the refusal bareword.
				oracle := buildLo0FilterPayload(badCfg, "badf", "")
				cmd := exec.Command(findNft(), "-f", "-")
				cmd.Stdin = strings.NewReader(oracle)
				if out, err := cmd.CombinedOutput(); err == nil {
					nftDeleteTableBestEffort(xnft.Lo0TableName)
					t.Fatalf("oracle FAIL-CLOSED expected: nft ACCEPTED a from-unrepresentable "+
						"term (fail-open):\n%s", oracle)
				} else {
					t.Logf("oracle correctly rejected the from-unrepresentable term: %s",
						strings.TrimSpace(string(out)))
				}

				// Netlink side: InstallLo0 must ERROR and install nothing.
				spec := toNftLo0Spec(badCfg, "badf", "")
				if _, err := inst.InstallLo0(spec); err == nil {
					nftDeleteTableBestEffort(xnft.Lo0TableName)
					t.Fatal("netlink FAIL-CLOSED expected: InstallLo0 returned nil on a " +
						"from-unrepresentable term (fail-open: the accept widened to match-all)")
				}
				if out, err := exec.Command(findNft(), "list", "table", "inet", xnft.Lo0TableName).CombinedOutput(); err == nil {
					nftDeleteTableBestEffort(xnft.Lo0TableName)
					t.Fatalf("netlink left a PARTIAL ruleset after a fail-closed build (should have installed nothing):\n%s", out)
				}
			})
		}
	})

	// Mutation-sensitivity against the REAL oracle: each fail-open class must make
	// the netlink dump DIVERGE from the oracle dump — proving the gate catches a
	// fail-open rather than passing vacuously (§12.1).
	oracle := buildHostInboundFilterPayload(views, unzonedV4, unzonedV6, programs, wgZones, true)
	mutations := []struct {
		name   string
		mutate func(s *xnft.HostInboundSpec)
	}{
		{"widened_daddr_/32_to_/24", func(s *xnft.HostInboundSpec) { s.Views[0].V4Addrs = []string{"10.0.1.0/24"} }},
		{"dropped_permit_return", func(s *xnft.HostInboundSpec) { s.Programs[0].RulesV4 = s.Programs[0].RulesV4[1:] }},
		{"weakened_reject_to_drop", func(s *xnft.HostInboundSpec) { s.Programs[0].RulesV4[2].Verdict = config.JunosHostDrop }},
		{"weakened_verdict_zone_opened_all", func(s *xnft.HostInboundSpec) { s.Views[0].SystemServices = []string{"all"} }},
		{"dropped_unzoned_deny", func(s *xnft.HostInboundSpec) { s.UnzonedV4 = nil; s.UnzonedV6 = nil }},
		// #9637-D1: clearing the fresh flag on the netlink side must DIVERGE
		// from the fresh oracle (the accept + counter vanish) — proving the T1
		// gate is sensitive to the fail-closed flag, not blind to it.
		{"reinject_gate_flag_cleared", func(s *xnft.HostInboundSpec) { s.DataplaneFresh = false }},
		// #10524 deletes the IKE ACCEPT from both rendering paths, so an
		// IKEExemptNetdevs widening is intentionally no longer visible in the
		// ruleset. Keep the mutation-sensitive scope check on the retained ident
		// RST shield instead; its terminal reject cannot re-admit denied traffic.
		{"iifname_ident_reset_exemption_widened", func(s *xnft.HostInboundSpec) {
			s.Programs[0].IdentResetNetdevs = []string{"ge-0-0-2", "ge-0-0-2.50", "ge-0-0-2.80"}
		}},
	}
	for _, mc := range mutations {
		t.Run("mutation_"+mc.name+"_diverges", func(t *testing.T) {
			nftDeleteTableBestEffort(xnft.HostInboundTableName)
			nftLoad(t, oracle)
			dumpOracle := nftListNormalized(t, xnft.HostInboundTableName)
			iifOracle := iifnameScopeByRule(t, xnft.HostInboundTableName)
			nftDeleteTableBestEffort(xnft.HostInboundTableName)

			mutated := toNftHostInboundSpec(views, unzonedV4, unzonedV6, programs, wg, wgZones, true)
			mc.mutate(&mutated)
			if err := inst.InstallHostInbound(mutated); err != nil {
				t.Fatalf("mutated install failed: %v", err)
			}
			dumpMut := nftListNormalized(t, xnft.HostInboundTableName)
			iifMut := iifnameScopeByRule(t, xnft.HostInboundTableName)
			nftDeleteTableBestEffort(xnft.HostInboundTableName)
			// A mutation is DETECTED if EITHER the nft-text dump OR the per-rule
			// iifname scope diverges. The iifname-widening class is text-invisible,
			// so it relies entirely on the per-rule comparison.
			if dumpOracle == dumpMut && iifScopesEqual(iifOracle, iifMut) {
				t.Errorf("mutation %q NOT detected: netlink dump AND per-rule iifname scope identical "+
					"to the oracle — the parity gate is vacuous", mc.name)
			}
		})
	}

	// Dropped-counter mutation (README §"dropped counter"): a rule that silently
	// loses its named deny counter is a metric-blindness fail-open (the #3361
	// scraper stops seeing the deny). It MUST survive normalizeNftDump so the
	// parity gate catches it. Strip ONE `counter name "..."` reference from the
	// oracle payload and assert the normalized dumps DIVERGE — proving the gate's
	// dump+normalize step is counter-sensitive. (The netlink builder's structural
	// counter emission is pinned bit-identically by the host_inbound parity check
	// above and the kernel counter-readback test, so netlink==oracle-with-counter
	// != oracle-without-counter; a netlink build that dropped a counter would fail
	// the gate.)
	t.Run("mutation_dropped_counter_diverges", func(t *testing.T) {
		dropped, ok := stripOneCounterRef(oracle)
		if !ok {
			t.Fatal("expected the host-inbound oracle payload to contain a `counter name` reference to drop")
		}
		nftDeleteTableBestEffort(xnft.HostInboundTableName)
		nftLoad(t, oracle)
		dumpFull := nftListNormalized(t, xnft.HostInboundTableName)
		nftDeleteTableBestEffort(xnft.HostInboundTableName)

		nftLoad(t, dropped)
		dumpDropped := nftListNormalized(t, xnft.HostInboundTableName)
		nftDeleteTableBestEffort(xnft.HostInboundTableName)
		if dumpFull == dumpDropped {
			t.Error("dropped-counter NOT detected: normalizeNftDump collapsed a removed `counter name` — " +
				"the parity gate would miss a metric-blindness fail-open")
		}
	})

	// #17324 / R4-Q30-03: Independent config-driven PROPERTY cells on BOTH
	// kernel dumps (oracle and netlink). A bare diff cannot detect a common-mode
	// defect in the shared pkg/nftables derivation helpers or in toNftViews;
	// these subtests derive expected properties directly from *config.Config so
	// deleting stale-reply guards, flood screens, overlay drops, or lo0 port
	// fallback turns T1 itself RED.
	t.Run("property_host_inbound_flood_screens_and_stale_reply_from_config", func(t *testing.T) {
		cfg := configPropertyHostInboundFixture()
		cfgViews := dpuserspace.BuildZoneHostInboundViews(cfg)
		cfgUnzonedV4, cfgUnzonedV6 := dpuserspace.BuildUnzonedHostInboundAddrs(cfg)
		cfgOracle := buildHostInboundFilterPayload(cfgViews, cfgUnzonedV4, cfgUnzonedV6, nil, nil, true)
		cfgSpec := toNftHostInboundSpec(cfgViews, cfgUnzonedV4, cfgUnzonedV6, nil, nil, nil, true)
		dumpOracle, dumpNetlink, _, _ := parityCheckDumps(t, xnft.HostInboundTableName, cfgOracle, func() error {
			return inst.InstallHostInbound(cfgSpec)
		})
		for _, side := range []struct {
			name string
			dump string
		}{{"oracle-kernel-dump", dumpOracle}, {"netlink-kernel-dump", dumpNetlink}} {
			rules := extractInputChainRules(side.dump)
			assertFloodScreenPropertyFromConfig(t, side.name, cfg, rules, false)
			assertStaleReplySteadyStatePropertyFromConfig(t, side.name, rules)
		}
	})

	t.Run("property_fence_stale_reply_from_config", func(t *testing.T) {
		cfg := configPropertyHostInboundFixture()
		cfgViews := dpuserspace.BuildZoneHostInboundViews(cfg)
		cfgUnzonedV4, cfgUnzonedV6 := dpuserspace.BuildUnzonedHostInboundAddrs(cfg)

		fenceOracle := buildHostInboundFencePayload(cfgViews, cfgUnzonedV4, cfgUnzonedV6, nil, nil, nil, nil, dhcpBackstopLists{})
		fenceSpec := xnft.FenceSpec{Views: toNftViews(cfgViews), UnzonedV4: cfgUnzonedV4, UnzonedV6: cfgUnzonedV6}
		dumpOracle, dumpNetlink, _, _ := parityCheckDumps(t, xnft.HostInboundTableName, fenceOracle, func() error {
			return inst.InstallColdBootFence(fenceSpec)
		})
		allV4 := []string{"198.51.100.1", "198.51.101.1", "198.51.102.1"}
		allV6 := []string{"2001:db8:100::1", "2001:db8:101::1", "2001:db8:102::1"}
		for _, side := range []struct {
			name string
			dump string
		}{{"cold-boot-oracle-kernel-dump", dumpOracle}, {"cold-boot-netlink-kernel-dump", dumpNetlink}} {
			assertStaleReplyFenceProperty(t, side.name, extractInputChainRules(side.dump), allV4, allV6)
		}

		gapOracle := buildHostInboundGapFencePayload(cfgViews, cfgUnzonedV4, cfgUnzonedV6, nil, nil, nil, nil, nil, nil, nil, dhcpBackstopLists{}, nil, nil)
		gapSpec := xnft.GapFenceSpec{Views: toNftViews(cfgViews), UncoveredV4: cfgUnzonedV4, UncoveredV6: cfgUnzonedV6}
		gapDumpOracle, gapDumpNetlink, _, _ := parityCheckDumps(t, xnft.HostInboundGapTableName, gapOracle, func() error {
			return inst.InstallGapFence(gapSpec)
		})
		for _, side := range []struct {
			name string
			dump string
		}{{"gap-fence-oracle-kernel-dump", gapDumpOracle}, {"gap-fence-netlink-kernel-dump", gapDumpNetlink}} {
			assertStaleReplyFenceProperty(t, side.name, extractInputChainRules(side.dump), cfgUnzonedV4, cfgUnzonedV6)
		}
	})

	t.Run("property_host_input_fence_overlay_canonical", func(t *testing.T) {
		cfg := configPropertyHostInboundFixture()
		cfgViews := dpuserspace.BuildZoneHostInboundViews(cfg)
		overlay := &xnft.HostInputFenceOverlay{
			MasterSet: []string{"vrf-b", "vrf-a", "vrf-b"},
			MasterSlavePairs: []xnft.HostInputFencePair{
				{Master: "vrf-c", Slave: "ge-2"},
				{Master: "vrf-c", Slave: "ge-1"},
				{Master: "vrf-c", Slave: "ge-2"},
			},
			Generation: 7,
			State:      "closed",
		}
		ovOracle := buildHostInboundFilterPayloadWithOverlay(cfgViews, nil, nil, nil, nil, true, overlay, nil, nil, dhcpBackstopLists{})
		ovSpec := toNftHostInboundSpecWithOverlay(cfgViews, nil, nil, nil, nil, nil, true, overlay)
		dumpOracle, dumpNetlink, iifOracle, iifNetlink := parityCheckDumps(t, xnft.HostInboundTableName, ovOracle, func() error {
			return inst.InstallHostInbound(ovSpec)
		})
		// Align kernel-dumped rule lines with per-rule netlink iifname scopes:
		// verify the 3 canonical overlay scopes appear BEFORE the first accept
		// rule, in exact canonical order (vrf-c;sdif:ge-1, vrf-c;sdif:ge-2,
		// vrf-a,vrf-b), and that every matching rule terminates with `drop`.
		wantOrder := []string{"vrf-c;sdif:ge-1", "vrf-c;sdif:ge-2", "vrf-a,vrf-b"}
		for _, side := range []struct {
			name   string
			dump   string
			scopes []string
		}{
			{"overlay-oracle", dumpOracle, iifOracle},
			{"overlay-netlink", dumpNetlink, iifNetlink},
		} {
			rules := extractInputChainRules(side.dump)
			if len(rules) != len(side.scopes) {
				t.Fatalf("%s: input chain rule count (%d) != netlink scope count (%d)", side.name, len(rules), len(side.scopes))
			}
			firstAccept := len(rules)
			for i, line := range rules {
				if strings.HasSuffix(line, " accept") {
					firstAccept = i
					break
				}
			}
			wantIdx := make(map[string]int, len(wantOrder))
			wantCount := make(map[string]int, len(wantOrder))
			for _, sc := range wantOrder {
				wantIdx[sc] = -1
			}
			for i := 0; i < firstAccept; i++ {
				sc := side.scopes[i]
				if _, tracked := wantIdx[sc]; !tracked {
					continue
				}
				if !strings.HasSuffix(rules[i], " drop") {
					t.Errorf("%s: head overlay scope %q at rule %d is not a DROP rule: %q", side.name, sc, i, rules[i])
				}
				wantCount[sc]++
				if wantIdx[sc] < 0 {
					wantIdx[sc] = i
				}
			}
			// Ensure none of the overlay scopes appear after the first accept either.
			for i := firstAccept; i < len(rules); i++ {
				if _, tracked := wantIdx[side.scopes[i]]; tracked {
					t.Errorf("%s: overlay scope %q appeared after first accept at rule %d: %q", side.name, side.scopes[i], i, rules[i])
				}
			}
			for _, sc := range wantOrder {
				if wantCount[sc] != 1 {
					t.Errorf("%s: expected canonical head DROP overlay scope %q exactly once before first accept, got %d (head scopes: %v)",
						side.name, sc, wantCount[sc], side.scopes[:firstAccept])
				}
			}
			if wantIdx[wantOrder[0]] >= 0 && wantIdx[wantOrder[1]] >= 0 && wantIdx[wantOrder[2]] >= 0 {
				if !(wantIdx[wantOrder[0]] < wantIdx[wantOrder[1]] && wantIdx[wantOrder[1]] < wantIdx[wantOrder[2]]) {
					t.Errorf("%s: overlay head DROP order wrong: want %v ascending, got indices (%d, %d, %d)",
						side.name, wantOrder, wantIdx[wantOrder[0]], wantIdx[wantOrder[1]], wantIdx[wantOrder[2]])
				}
			}
		}
	})

	t.Run("property_wg_zone_ingress_from_config", func(t *testing.T) {
		wgViews, wgListen, wgZoneMap := wgZoneIngressPropertyFixture()
		wgOracle := buildHostInboundFilterPayload(wgViews, nil, nil, nil, wgZoneMap, true)
		wgSpec := toNftHostInboundSpec(wgViews, nil, nil, nil, wgListen, wgZoneMap, true)
		dumpOracle, dumpNetlink, _, _ := parityCheckDumps(t, xnft.HostInboundTableName, wgOracle, func() error {
			return inst.InstallHostInbound(wgSpec)
		})
		for _, side := range []struct {
			name string
			dump string
		}{{"wg-steady-oracle-kernel-dump", dumpOracle}, {"wg-steady-netlink-kernel-dump", dumpNetlink}} {
			assertWGZoneIngressSteadyProperty(t, side.name, extractInputChainRules(side.dump))
		}

		wgFenceOracle := buildHostInboundFencePayload(wgViews, nil, nil, wgListen, wgZoneMap, nil, nil, dhcpBackstopLists{})
		wgFenceSpec := xnft.FenceSpec{Views: toNftViews(wgViews), WGListenPorts: wgListen, WGZonePorts: wgZoneMap}
		fDumpOracle, fDumpNetlink, _, _ := parityCheckDumps(t, xnft.HostInboundTableName, wgFenceOracle, func() error {
			return inst.InstallColdBootFence(wgFenceSpec)
		})
		for _, side := range []struct {
			name string
			dump string
		}{{"wg-fence-oracle-kernel-dump", fDumpOracle}, {"wg-fence-netlink-kernel-dump", fDumpNetlink}} {
			assertWGZoneIngressFenceProperty(t, side.name, extractInputChainRules(side.dump))
		}
	})

	t.Run("property_lo0_port_fallback_from_config", func(t *testing.T) {
		lo0Cfg := configPropertyLo0FallbackFixture()
		lo0Oracle := buildLo0FilterPayload(lo0Cfg, "lo0-v4", "lo0-v6")
		lo0Spec := toNftLo0Spec(lo0Cfg, "lo0-v4", "lo0-v6")
		dumpOracle, dumpNetlink, _, _ := parityCheckDumps(t, xnft.Lo0TableName, lo0Oracle, func() error {
			_, err := inst.InstallLo0(lo0Spec)
			return err
		})
		for _, side := range []struct {
			name string
			dump string
		}{{"lo0-oracle-kernel-dump", dumpOracle}, {"lo0-netlink-kernel-dump", dumpNetlink}} {
			assertLo0PortFallbackProperty(t, side.name, extractInputChainRules(side.dump))
		}
	})
}

// stripOneCounterRef removes the FIRST `counter name "<n>"` reference from an nft
// payload (leaving the `counter <n> {}` object declaration and the rule's
// verdict), modeling a rule that silently loses its named deny counter.
func stripOneCounterRef(payload string) (string, bool) {
	loc := counterRefRe.FindStringIndex(payload)
	if loc == nil {
		return payload, false
	}
	return payload[:loc[0]] + payload[loc[1]:], true
}

var counterRefRe = regexp.MustCompile(`counter name "[^"]*" `)

// --- parity mechanics -------------------------------------------------------

func parityCheck(t *testing.T, table, oracleText string, install func() error) {
	t.Helper()
	parityCheckDumps(t, table, oracleText, install)
}

func parityCheckDumps(t *testing.T, table, oracleText string, install func() error) (dumpOracle, dumpNetlink string, iifOracle, iifNetlink []string) {
	t.Helper()
	nftDeleteTableBestEffort(table)
	nftLoad(t, oracleText)
	dumpOracle = nftListNormalized(t, table)
	iifOracle = iifnameScopeByRule(t, table)
	nftDeleteTableBestEffort(table)

	if err := install(); err != nil {
		t.Fatalf("netlink install failed: %v", err)
	}
	dumpNetlink = nftListNormalized(t, table)
	iifNetlink = iifnameScopeByRule(t, table)
	nftDeleteTableBestEffort(table)

	if dumpOracle != dumpNetlink {
		t.Errorf("RULESET PARITY DIFF for %s (netlink diverged from the exec-nft oracle):\n"+
			"--- oracle (nft -f -) ---\n%s\n--- netlink ---\n%s", table, dumpOracle, dumpNetlink)
	}
	// Per-rule iifname scope parity: the nft TEXT renders anonymous ifname-set
	// elements empty (google/nftables v0.3.0), so the byte-level scope is compared
	// PER RULE via netlink — a scope move/widen between two rules (an IKE/ident
	// per-interface exemption vs the broad zone deny) that preserves the global
	// union is caught here, not by the text diff or a union (#6405 FIX-2).
	if !iifScopesEqual(iifOracle, iifNetlink) {
		t.Errorf("IIFNAME PER-RULE SCOPE DIFF for %s (netlink diverged from the exec-nft oracle):\n"+
			"--- oracle per-rule iifname ---\n%v\n--- netlink ---\n%v", table, iifOracle, iifNetlink)
	}
	return dumpOracle, dumpNetlink, iifOracle, iifNetlink
}

func nftLoad(t *testing.T, payload string) {
	t.Helper()
	cmd := exec.Command(findNft(), "-f", "-")
	cmd.Stdin = strings.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft -f - failed: %v\npayload:\n%s\noutput: %s", err, payload, out)
	}
}

func nftListNormalized(t *testing.T, table string) string {
	t.Helper()
	out, err := exec.Command(findNft(), "list", "table", "inet", table).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list table inet %s failed: %v\n%s", table, err, out)
	}
	return normalizeNftDump(string(out))
}

func nftDeleteTableBestEffort(table string) {
	_ = exec.Command(findNft(), "delete", "table", "inet", table).Run()
}

var handleRe = regexp.MustCompile(`\s*#\s*handle\s+\d+\s*$`)
var wsRe = regexp.MustCompile(`\s+`)
var braceSetRe = regexp.MustCompile(`\{[^{}]*,[^{}]*\}`)

// iifnameSetRe canonicalizes an `iifname { ... }` set away from the text diff
// (both sides): google/nftables v0.3.0 renders such anonymous string sets with
// empty element strings, so the text is unreliable. The actual iifname scope is
// asserted byte-for-byte via assertNetlinkIifnameSet instead.
var iifnameSetRe = regexp.MustCompile(`iifname \{[^{}]*\}`)

// iifnameNeSetRe is the negated counterpart (`iifname != { ... }`, the
// uncovered-ingress fallback scope): same empty-element rendering caveat, so
// canonicalize contents but PRESERVE the `!=` marker — a negation flip is a
// fail-open/closed verdict change and must stay visible to the text diff.
var iifnameNeSetRe = regexp.MustCompile(`iifname != \{[^{}]*\}`)

// sdifnameSetRe canonicalizes a `meta sdifname { ... }` set away from the
// text diff (both sides): same empty-element rendering caveat as iifname
// sets. The actual slave scope is asserted per-rule via the extended
// ruleIifnameScope below. Single-name `meta sdifname "x"` lines byte
// compare directly (inline Cmp data renders intact).
var sdifnameSetRe = regexp.MustCompile(`meta sdifname \{[^{}]*\}`)

// sdifnameNeSetRe is the negated counterpart. Preserve `!=` so the per-rule
// scope assertion and text diff still catch an admission polarity change.
var sdifnameNeSetRe = regexp.MustCompile(`meta sdifname != \{[^{}]*\}`)

// oifnameSetRe canonicalizes an `oifname { ... }` set away from the text diff
// (both sides): same empty-element rendering caveat as iifname/sdifname sets.
// The actual egress scope is asserted per-rule via iifnameScopeByRule below.
var oifnameSetRe = regexp.MustCompile(`oifname \{[^{}]*\}`)

// nft's parser retains symbolic source-field names in nested meter expressions,
// while a direct netlink payload key is dumped as bit length and network-header
// offset. Canonicalize only the IPv4/IPv6 source-address encodings emitted by
// host-inbound flood meters; malformed or different offsets stay visible.
var screenFloodIPv4SourceLimitRe = regexp.MustCompile(`\{ @nh,96,32 (limit rate over [0-9]+/second burst [0-9]+ packets) \}`)
var screenFloodIPv6SourceLimitRe = regexp.MustCompile(`\{ @nh,64,128 (limit rate over [0-9]+/second burst [0-9]+ packets) \}`)

// testMetaKeySDIFNAME is NFT_META_SDIFNAME (slave device name, UAPI value
// 34 — include/uapi/linux/netfilter/nf_tables.h), mirroring the
// renderer's pinned constant for per-rule scope decoding.
const testMetaKeySDIFNAME = expr.MetaKey(34)

// normalizeNftDump canonicalizes an `nft list table` dump for comparison: it
// strips rule handles, collapses whitespace, and SORTS the elements inside each
// inline `{ a, b }` set (the kernel may reorder set elements) — but it NEVER
// reorders rules within a chain, so a precedence-reordering fail-open is still
// caught (§12.1).
func normalizeNftDump(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		ln = handleRe.ReplaceAllString(ln, "")
		ln = strings.TrimSpace(wsRe.ReplaceAllString(ln, " "))
		if ln == "" {
			continue
		}
		ln = iifnameNeSetRe.ReplaceAllString(ln, "iifname != { IFSET }")
		ln = iifnameSetRe.ReplaceAllString(ln, "iifname { IFSET }")
		ln = sdifnameNeSetRe.ReplaceAllString(ln, "meta sdifname != { IFSET }")
		ln = sdifnameSetRe.ReplaceAllString(ln, "meta sdifname { IFSET }")
		ln = oifnameSetRe.ReplaceAllString(ln, "oifname { IFSET }")
		ln = screenFloodIPv4SourceLimitRe.ReplaceAllString(ln, "{ ip saddr $1 }")
		ln = screenFloodIPv6SourceLimitRe.ReplaceAllString(ln, "{ ip6 saddr $1 }")
		ln = normalizeFibAddrTypeSetDump(ln)
		ln = braceSetRe.ReplaceAllStringFunc(ln, sortBraceSet)
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// normalizeFibAddrTypeSetDump maps the exact numeric rendering produced by the
// netlink byteorder/anonymous-set form back to the FIB names emitted by nft's
// text parser. Packet tests independently prove that the route-type match works.
func normalizeFibAddrTypeSetDump(line string) string {
	types := []string{
		strconv.Itoa(int(unix.RTN_LOCAL)),
		strconv.Itoa(int(unix.RTN_ANYCAST)),
	}
	sort.Strings(types)
	numericSet := "fib daddr type { " + strings.Join(types, ", ") + " }"
	return strings.ReplaceAll(line, numericSet, "fib daddr type { anycast, local }")
}

func TestNormalizeNftDumpCanonicalizesFloodSourceKeys11087(t *testing.T) {
	input := "update @v4 { @nh,96,32 limit rate over 20/second burst 20 packets } " +
		"update @v6 { @nh,64,128 limit rate over 30/second burst 30 packets }"
	want := "update @v4 { ip saddr limit rate over 20/second burst 20 packets } " +
		"update @v6 { ip6 saddr limit rate over 30/second burst 30 packets }"
	if got := normalizeNftDump(input); got != want {
		t.Fatalf("normalized flood source keys = %q, want %q", got, want)
	}
}

func TestNormalizeNftDumpPreservesNegatedSDIFNAMEset(t *testing.T) {
	input := `meta sdifname != { "", "" }`
	want := `meta sdifname != { IFSET }`
	if got := normalizeNftDump(input); got != want {
		t.Fatalf("normalized negated sdifname set = %q, want %q", got, want)
	}
}

func sortBraceSet(set string) string {
	inner := strings.TrimSuffix(strings.TrimPrefix(set, "{"), "}")
	parts := strings.Split(inner, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	sort.Strings(parts)
	return "{ " + strings.Join(parts, ", ") + " }"
}

// iifnameScopeByRule reads a table's `input` chain rules IN ORDER and returns,
// for each rule, the sorted set of interface names its `iifname` predicate
// scopes ("" when the rule has no iifname match). Both the single `iifname "x"`
// (Meta+Cmp) and the anonymous `iifname { .. }` (Meta+Lookup) forms are decoded
// byte-for-byte via netlink, because google/nftables v0.3.0 renders anonymous
// string-set ELEMENTS empty in `nft list` — so the nft TEXT cannot carry the
// scope, and a per-rule widen/move between two rules is invisible to both the
// text diff and a global union. Reading the kernel PER RULE turns that widen
// into a per-rule diff (#6405 FIX-2).
func iifnameScopeByRule(t *testing.T, table string) []string {
	t.Helper()
	c, err := gnft.New()
	if err != nil {
		t.Fatalf("nftables conn: %v", err)
	}
	tbl := &gnft.Table{Family: gnft.TableFamilyINet, Name: table}
	setNames := map[string][]string{}
	sets, err := c.GetSets(tbl)
	if err != nil {
		t.Fatalf("GetSets(%s): %v", table, err)
	}
	for _, s := range sets {
		if s.KeyType.Name != "ifname" {
			continue
		}
		els, err := c.GetSetElements(s)
		if err != nil {
			t.Fatalf("GetSetElements: %v", err)
		}
		names := make([]string, 0, len(els))
		for _, e := range els {
			names = append(names, string(bytesTrimRightZero(e.Key)))
		}
		setNames[s.Name] = names
	}
	rules, err := c.GetRules(tbl, &gnft.Chain{Name: "input", Table: tbl})
	if err != nil {
		t.Fatalf("GetRules(%s): %v", table, err)
	}
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, ruleIifnameScope(r, setNames))
	}
	// #18786: also decode any `output` chain rules' oifname scopes byte-for-byte
	// so multi-master `oifname { ... }` sets are verified identically to iifname.
	if outRules, err := c.GetRules(tbl, &gnft.Chain{Name: "output", Table: tbl}); err == nil {
		for _, r := range outRules {
			out = append(out, "output:"+ruleIifnameScope(r, setNames))
		}
	}
	return out
}

// ruleIifnameScope decodes one rule's iifname scope: the name(s) compared right
// after a `meta iifname` load, whether a single Cmp or an anonymous set Lookup.
// Negation is part of the scope: `iifname != ...` (CmpOpNeq or Lookup Invert)
// returns "!"+names so a negation flip between oracle and netlink is a per-rule
// diff, not a silent match. Slave scope (`meta sdifname`, Opus9 gap
// exception) and output-device scope (`meta oifname`, #18786) are decoded
// identically and appended as ";sdif:<names>" / ";oif:<names>" when present;
// iif-only rules keep the historical bare format.
func ruleIifnameScope(r *gnft.Rule, setNames map[string][]string) string {
	var names, sdifNames, oifNames []string
	negated, sdifNegated, oifNegated := false, false, false
	kind := 0 // 1=iif, 2=sdif, 3=oif
	var reg uint32
	for _, e := range r.Exprs {
		switch x := e.(type) {
		case *expr.Meta:
			switch x.Key {
			case expr.MetaKeyIIFNAME:
				kind, reg = 1, x.Register
			case testMetaKeySDIFNAME:
				kind, reg = 2, x.Register
			case expr.MetaKeyOIFNAME:
				kind, reg = 3, x.Register
			default:
				kind = 0
			}
			continue
		case *expr.Cmp:
			if kind != 0 && x.Register == reg {
				name := string(bytesTrimRightZero(x.Data))
				switch kind {
				case 1:
					names = append(names, name)
					if x.Op == expr.CmpOpNeq {
						negated = true
					}
				case 2:
					sdifNames = append(sdifNames, name)
					if x.Op == expr.CmpOpNeq {
						sdifNegated = true
					}
				case 3:
					oifNames = append(oifNames, name)
					if x.Op == expr.CmpOpNeq {
						oifNegated = true
					}
				}
			}
			kind = 0
		case *expr.Lookup:
			if kind != 0 && x.SourceRegister == reg {
				switch kind {
				case 1:
					names = append(names, setNames[x.SetName]...)
					if x.Invert {
						negated = true
					}
				case 2:
					sdifNames = append(sdifNames, setNames[x.SetName]...)
					if x.Invert {
						sdifNegated = true
					}
				case 3:
					oifNames = append(oifNames, setNames[x.SetName]...)
					if x.Invert {
						oifNegated = true
					}
				}
			}
			kind = 0
		default:
			kind = 0
		}
	}
	sort.Strings(names)
	sort.Strings(sdifNames)
	sort.Strings(oifNames)
	scope := strings.Join(names, ",")
	if negated && scope != "" {
		scope = "!" + scope
	}
	if len(sdifNames) > 0 {
		sdifScope := strings.Join(sdifNames, ",")
		if sdifNegated {
			sdifScope = "!" + sdifScope
		}
		scope += ";sdif:" + sdifScope
	}
	if len(oifNames) > 0 {
		oifScope := strings.Join(oifNames, ",")
		if oifNegated {
			oifScope = "!" + oifScope
		}
		scope += ";oif:" + oifScope
	}
	return scope
}

// iifScopesEqual compares two per-rule iifname-scope lists index-by-index (NOT
// as a union) so a scope move/widen between rules that preserves the global
// union is still detected (#6405 FIX-2).
func iifScopesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func bytesTrimRightZero(b []byte) []byte {
	i := len(b)
	for i > 0 && b[i-1] == 0 {
		i--
	}
	return b[:i]
}

// The converters (toNftViews / toNftHostInboundSpec / toNftProgram /
// toNftDenyRules / toNftPortRanges / toNftLo0Spec / toNftLo0Term) that map the
// daemon dpuserspace views / junos-host programs / lo0 terms into the pkg/nftables
// input specs were PROMOTED to production in #6387 PR-3 (daemon_nft_netlink.go);
// this test uses those production converters directly (same package).

// --- construct-complete parity inputs ---------------------------------------

func parityHostInboundInputs() (views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string, programs []dpuserspace.JunosHostProgram, wg []uint16, wgZones map[string][]uint16) {
	views = []dpuserspace.ZoneHostInboundView{
		// #9637/#12229: IngressNetdevs on every rendering branch the ingress-zone
		// rules take, including withheld lifeline-shared destinations. T1 pins
		// a multi-netdev set, named-service union, routing protocols,
		// ident-reset reject, empty-admit drop, any-service, v6-only, and
		// direct/VRF-scoped ingress-deny views.
		{Zone: "trust", SystemServices: []string{"ssh", "https", "ping", "dns"}, V4Addrs: []string{"10.0.1.1", "10.0.1.2"}, V6Addrs: []string{"2001:db8:1::1"}, IngressNetdevs: []string{"ge-0-0-0", "ge-0-0-0.10"}, ICMPFloodThreshold: 30, UDPFloodThreshold: 20, SYNFloodThreshold: 100, SYNFloodSrcThreshold: 5},
		{Zone: "mgmt", SystemServices: []string{"all"}, V4Addrs: []string{"10.0.9.1"}, IngressNetdevs: []string{"ge-0-0-9"}},
		{Zone: "core", Protocols: []string{"all"}, V4Addrs: []string{"10.0.5.1"}, V6Addrs: []string{"2001:db8:5::1"}, IngressNetdevs: []string{"ge-0-0-5"}},
		{Zone: "edge", SystemServices: []string{"ident-reset", "ssh"}, V4Addrs: []string{"10.0.7.1"}, IngressNetdevs: []string{"ge-0-0-7"}},
		{Zone: "quarantine", V4Addrs: []string{"10.0.8.1"}, V6Addrs: []string{"2001:db8:8::1"}, IngressNetdevs: []string{"ge-0-0-8"}},
		{Zone: "open", SystemServices: []string{"any-service"}, V4Addrs: []string{"10.0.6.1"}, IngressNetdevs: []string{"ge-0-0-6"}},
		// A v6-only view with an ingress scope. Its ip (v4) ingress drop is the
		// ONLY reason its v4 deny counter is declared, so a counter pre-pass
		// that ignores ingress drops leaves a rule referencing an undeclared
		// counter. Every other view already declares its v4 counter for its own
		// addresses and cannot show that (mutation M7 of #9637 escaped without
		// this row).
		{Zone: "v6only", SystemServices: []string{"ping"}, V6Addrs: []string{"2001:db8:66::1"}, IngressNetdevs: []string{"ge-0-0-66"}},
		// This ingress-deny-only view pins converter copies and the VRF-scoped
		// IPv4/IPv6 catch-all rules in both renderers.
		{Zone: "lifeline-vrf-deny", IngressNetdevs: []string{"lifeline-vrf"}, IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "lifeline-vrf", Slaves: []string{"ge-lifeline-vrf"}}}, IngressDenyV4: []string{"192.0.2.88"}, IngressDenyV6: []string{"2001:db8:88::1"}},
		{Zone: "shared-trust", SystemServices: []string{"ssh"}, V4Addrs: []string{"10.0.91.1"}, V6Addrs: []string{"fe80::91"}, IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "shared-parent", Slaves: []string{"trust-slave"}}}, IngressDenyNetdevs: []string{"shared-parent"}},
		{Zone: "shared-untrust", SystemServices: []string{"ping"}, V4Addrs: []string{"10.0.92.1"}, V6Addrs: []string{"2001:db8:92::1"}, IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "shared-parent", Slaves: []string{"untrust-slave"}}}},
		{Zone: "shared-trust", SystemServices: []string{"ping"}, V4Addrs: []string{"10.0.91.2"}, V6Addrs: []string{"fe80::92"}, IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "shared-parent", Slaves: []string{"trust-slave-2"}}}},
		// #15931/#17894: any-service retaining beside an ND-except sibling,
		// with a matching fine program and ICMP screen; parity pins early ND
		// after the screen while preserving counterless fence behavior.
		{Zone: "ndany", SystemServices: []string{"any-service"}, V4Addrs: []string{"10.0.17.1"}, V6Addrs: []string{"2001:db8:17::1"}, ICMPFloodThreshold: 5, IngressNetdevs: []string{"ge-0-0-17"}},
		{Zone: "ndexcept", SystemServices: []string{"ssh"}, Protocols: []string{"ospf"}, ProtocolsExcept: []string{"ndp"}, V4Addrs: []string{"10.0.18.1"}, V6Addrs: []string{"2001:db8:18::1"}, IngressNetdevs: []string{"ge-0-0-18"}},
		// #16861: VRF-member ND — member-iifname admit must parity-match
		// master+sdif in both renderers, and the ndp-except VRF view
		// must gain no ND admit on any scope.
		{Zone: "ndvrf", SystemServices: []string{"ssh"}, V6Addrs: []string{"2001:db8:19::1"}, IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-blue", Slaves: []string{"ge-0-0-19"}}}},
		{Zone: "ndvrfexcept", SystemServices: []string{"ssh"}, ProtocolsExcept: []string{"ndp"}, V6Addrs: []string{"2001:db8:20::1"}, IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-red", Slaves: []string{"ge-0-0-20"}}}},
	}
	unzonedV4 = []string{"10.0.99.1"}
	unzonedV6 = []string{"2001:db8:99::1"}
	wg = []uint16{51820, 51821, 51822, 51823}
	// #11076/#12034: trust and shared-trust admit only owner-zone listener scopes.
	wgZones = map[string][]uint16{"trust": {51820}, "mgmt": {51821}, "shared-trust": {51822}, "lifeline-vrf-deny": {51823}}
	programs = []dpuserspace.JunosHostProgram{
		{
			Zone:           "untrust",
			IngressIfnames: []string{"ge-0-0-2", "ge-0-0-2.50", "ge-0-0-2.80"},
			IngressVRFScopes: []config.HostInboundVRFIngressScope{{
				Master: "vrf-shared", Slaves: []string{"ge-0-0-2.50", "ge-0-0-2.80"},
			}},
			HasApplicationAnyDeny: true,
			CoarseAdmitsIKE:       true,
			CoarseIdentResets:     true,
			// #10524: IKEExemptNetdevs remains projection metadata for the
			// warning, but no IKE ACCEPT is rendered. IdentResetNetdevs is the
			// retained per-interface terminal RST scope exercised by the netlink
			// parity mutation above.
			IKEExemptNetdevs: []string{"ge-0-0-2", "ge-0-0-2.50"},
			IKEExemptVRFScopes: []config.HostInboundVRFIngressScope{{
				Master: "vrf-shared", Slaves: []string{"ge-0-0-2.50"},
			}},
			IdentResetVRFScopes: []config.HostInboundVRFIngressScope{{
				Master: "vrf-shared", Slaves: []string{"ge-0-0-2.80"},
			}},
			IdentResetNetdevs: []string{"ge-0-0-2"},
			RulesV4: []config.JunosHostDenyRule{
				{Family: "ip", Src: []string{"192.0.2.10"}, DstAny: true, Verdict: config.JunosHostReturn},
				{Family: "ip", Src: []string{"192.0.2.0/24", "198.51.100.7"}, DstAny: true},
				// #9504: a reject, as `application any` (split, TCP first) and as a UDP
				// fragment (ICMP administratively prohibited).
				{Family: "ip", Src: []string{"198.18.0.0/15"}, DstAny: true, Verdict: config.JunosHostReject},
				{Family: "ip", SrcAny: true, DstAny: true, Verdict: config.JunosHostReject,
					L4: []config.JunosHostDenyL4{{Proto: config.HostInboundProtoUDP, Ports: []config.PortRange{{Lo: 69, Hi: 69}}}}},
				{Family: "ip", SrcExcluded: true, Src: []string{"203.0.113.0/24"}, DstAny: true, L4: []config.JunosHostDenyL4{{Proto: config.HostInboundProtoTCP, Ports: []config.PortRange{{Lo: 22, Hi: 22}}}}},
				{Family: "ip", SrcAny: true, DstAny: true, L4: []config.JunosHostDenyL4{{Proto: config.HostInboundProtoICMP, ICMPType: ptrU8(8), ICMPCode: ptrU8(0)}}},
				// #4146 destination slice: a POSITIVE `match destination-address`
				// (multi-element set) and a NEGATED one. Both must render the same
				// `daddr` / `daddr !=` expressions on the netlink path as the oracle,
				// in the same order (after the source predicate) — a dropped daddr
				// predicate here would widen the deny to every firewall address.
				{Family: "ip", Src: []string{"198.51.100.0/24"}, Dst: []string{"10.0.7.1/32", "10.0.8.1/32"},
					L4: []config.JunosHostDenyL4{{Proto: config.HostInboundProtoTCP, Ports: []config.PortRange{{Lo: 443, Hi: 443}}}}},
				{Family: "ip", SrcAny: true, DstExcluded: true, Dst: []string{"10.0.9.1/32"},
					L4: []config.JunosHostDenyL4{{Proto: config.HostInboundProtoUDP, Ports: []config.PortRange{{Lo: 161, Hi: 161}}}}},
			},
			RulesV6: []config.JunosHostDenyRule{
				{Family: "ip6", Src: []string{"2001:db8:a::/48"}, DstAny: true, L4: []config.JunosHostDenyL4{{Proto: 47}}},
				// #11304: host-bound policy denies stay plain drops even on a
				// `tcp-rst` ingress zone; application-any and TCP fragments alike.
				{Family: "ip6", Src: []string{"2001:db8:b::/48"}, DstAny: true, Verdict: config.JunosHostDrop},
				{Family: "ip6", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop,
					L4: []config.JunosHostDenyL4{{Proto: config.HostInboundProtoTCP, Ports: []config.PortRange{{Lo: 179, Hi: 179}}}}},
				{Family: "ip6", SrcAny: true, Dst: []string{"2001:db8:5::1/128"},
					L4: []config.JunosHostDenyL4{{Proto: config.HostInboundProtoTCP, Ports: []config.PortRange{{Lo: 22, Hi: 22}}}}},
			},
		},
		{
			Zone:           "ndany",
			IngressIfnames: []string{"ge-0-0-17"},
			RulesV6: []config.JunosHostDenyRule{
				{Family: "ip6", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop},
			},
		},
	}
	return views, unzonedV4, unzonedV6, programs, wg, wgZones
}

func parityLo0Config() *config.Config {
	cfg := &config.Config{}
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"lo0f": {Terms: []*config.FirewallFilterTerm{
			{Name: "ssh-in", SourceAddresses: []string{"10.0.0.0/8"}, DestAddresses: []string{"10.0.1.1"}, Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Count: "ssh_hits", Action: config.FilterActionAccept},
			// #6405 FIX-1: a NAMED destination port. The oracle emits the raw
			// `th dport ssh`; nft resolves it via /etc/services -> 22. The netlink
			// build must resolve it to the SAME number (config.ResolveFilterPortRange)
			// and produce bit-identical kernel state — never drop the predicate.
			{Name: "named-svc", Protocols: []string{"tcp"}, DestinationPorts: []string{"ssh"}, Action: config.FilterActionAccept},
			{Name: "range-drop", SourcePorts: []string{"1024", "2048"}, DestinationPorts: []string{"33434-33523"}, DSCPs: []string{"ef"}, Log: true, Action: config.FilterActionDiscard},
			{Name: "reject-term", DestPortsExcept: []string{"80", "443"}, ICMPTypes: []int{3}, ICMPCodes: []int{4}, Action: config.FilterActionReject},
			{Name: "syn-only", TCPFlags: []string{"syn", "&", "!ack"}, Action: config.FilterActionAccept},
			{Name: "count-only", Count: "audit"},
			{Name: "multi", DestAddresses: []string{"10.0.1.1", "10.0.1.2"}, Protocols: []string{"tcp", "udp"}, Action: config.FilterActionAccept},
		}},
	}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"lo0f6": {Terms: []*config.FirewallFilterTerm{
			{Name: "v6-dscp", DestAddresses: []string{"2001:db8::/32"}, DSCPs: []string{"cs1"}, Action: config.FilterActionAccept},
			{Name: "v6-frag", ICMPTypes: []int{1, 2}, Action: config.FilterActionDiscard},
			{Name: "v6-except", SourceAddresses: []string{"2001:db8:bad::/48"}, DestPortsExcept: []string{"22"}, Action: config.FilterActionAccept},
		}},
	}
	return cfg
}

func ptrU8(v uint8) *uint8 { return &v }

// TestIifnameScopePerRuleVsUnion is the no-kernel parent-RED for #6405 FIX-2: it
// proves the PER-RULE iifname comparison catches a scope widen that a global
// UNION misses. Reverting iifScopesEqual to a union comparison turns this RED.
func TestIifnameScopePerRuleVsUnion(t *testing.T) {
	// rule0 = narrow IKE exemption, rule1 = broad zone deny. The widened variant
	// moves ge-0-0-2.50 into rule0's exemption (a real fail-open) while keeping
	// the GLOBAL union {ge-0-0-2, ge-0-0-2.50} identical — a union check is blind.
	oracle := []string{"ge-0-0-2", "ge-0-0-2,ge-0-0-2.50"}
	widened := []string{"ge-0-0-2,ge-0-0-2.50", "ge-0-0-2,ge-0-0-2.50"}
	if iifScopesEqual(oracle, widened) {
		t.Error("per-rule iifname comparison must DETECT a widen that preserves the global union " +
			"(a union check would pass it vacuously)")
	}
	if !iifScopesEqual(oracle, []string{"ge-0-0-2", "ge-0-0-2,ge-0-0-2.50"}) {
		t.Error("identical per-rule iifname scopes must compare equal")
	}
}
