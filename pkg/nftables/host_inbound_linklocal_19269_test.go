package nftables

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables/expr"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// #19269: a static non-RETH zoned interface brought up without carrier defers
// kernel EUI-64 fe80:: creation until carrier arrives, so apply-time address
// snapshots omit fe80:: while the 1 Hz XDP classifier poll later adds it to
// USERSPACE_LOCAL_V6. Structural fe80::/10 ingress-zone enforcement in
// inet xpf_hostinbound (and the cold-boot fence) closes that policy-accept
// bypass with zero race window while preserving per-zone service allowlists,
// unicast ND (honoring ndp except), VRF member scopes, junos-host ordering,
// and lifeline exemptions.
//
// RED-on-revert: without the #19269 fe80::/10 ingress rules, a v4-only zoned
// view produces zero fe80::/10 rules in the netlink plan and a late-appearing
// fe80:: on carrier-up admits TCP/22 via policy accept despite ssh being absent.

func TestHostInboundLateLinkLocalNetlinkPlan19269(t *testing.T) {
	p := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundNetlink(p, HostInboundSpec{
		Views: []HostInboundZoneView{
			{
				Zone:           "untrust",
				SystemServices: []string{"ping"},
				V4Addrs:        []string{"198.51.100.1"},
				IngressNetdevs: []string{"ge-0-0-1"},
			},
			{
				Zone:           "open",
				SystemServices: []string{"any-service"},
				V4Addrs:        []string{"10.0.2.1"},
				IngressNetdevs: []string{"ge-0-0-2"},
			},
			{
				Zone:            "ndp-off",
				SystemServices:  []string{"ping"},
				ProtocolsExcept: []string{"ndp"},
				V4Addrs:         []string{"10.0.3.1"},
				IngressNetdevs:  []string{"ge-0-0-3"},
			},
			{
				Zone:             "vrf-zone",
				SystemServices:   []string{"ssh"},
				V4Addrs:          []string{"10.0.4.1"},
				IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-blue", Slaves: []string{"ge-0-0-4"}}},
			},
			{
				Zone:               "ambig",
				SystemServices:     []string{"ping"},
				V4Addrs:            []string{"10.0.5.1"},
				IngressDenyNetdevs: []string{"vrf-shared"},
				LifelineVRFScopes:  []config.HostInboundVRFIngressScope{{Master: "vrf-shared", Slaves: []string{"fxp0"}}},
			},
		},
		UnzonedIngressNetdevs:   []string{"ge-unzoned"},
		UnzonedIngressVRFSlaves: []string{"ge-vrf-unz"},
	})
	if p.err != nil {
		t.Fatalf("buildHostInboundNetlink: %v", p.err)
	}

	fe80Hex := hex.EncodeToString(net.ParseIP("fe80::").To16())
	rulesFor := func(plan *nlPlan, dev string) []string {
		devHex := hex.EncodeToString([]byte(dev))
		var out []string
		for _, exprs := range plan.rules {
			line := canonRule(plan, exprs)
			if strings.Contains(line, devHex) && strings.Contains(line, fe80Hex) {
				out = append(out, line)
			}
		}
		return out
	}

	// untrust (v4-only, ping only, ND-retaining): must have ND accept, ping
	// echo-request accept, and counted untrust/ip6 drop on fe80::/10.
	untrustRules := rulesFor(p, "ge-0-0-1")
	var hasND, hasPing, hasDrop bool
	untrustDropCounter := HostInboundDenyCounterName("untrust", "ip6")
	for _, r := range untrustRules {
		if strings.Contains(r, "85,86,87,88") && strings.HasSuffix(r, "verdict(1)") {
			hasND = true
		}
		if strings.Contains(r, "cmp(op=0,reg=1,80)") && strings.HasSuffix(r, "verdict(1)") {
			hasPing = true
		}
		if strings.Contains(r, untrustDropCounter) && strings.HasSuffix(r, "verdict(0)") {
			hasDrop = true
		}
		if strings.Contains(r, "0016") && strings.HasSuffix(r, "verdict(1)") {
			t.Fatalf("untrust must not accept SSH (port 22) on fe80::/10: %s", r)
		}
	}
	if !hasND || !hasPing || !hasDrop {
		t.Fatalf("untrust fe80::/10 rules incomplete: hasND=%t hasPing=%t hasDrop=%t rules=%v",
			hasND, hasPing, hasDrop, untrustRules)
	}

	// Required ip6 deny counters must be declared in table objects.
	vrfDropCounter := HostInboundDenyCounterName("vrf-zone", "ip6")
	ndpOffDropCounter := HostInboundDenyCounterName("ndp-off", "ip6")
	unzonedDropCounter := HostInboundDenyCounterName(unzonedHostInboundZoneLabel, "ip6")
	for _, wantCounter := range []string{untrustDropCounter, vrfDropCounter, ndpOffDropCounter, unzonedDropCounter} {
		found := false
		for _, cn := range p.counters {
			if cn == wantCounter {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("ip6 deny counter %q not declared; counters=%v", wantCounter, p.counters)
		}
	}

	// open (any-service): accepts fe80::/10 without a drop.
	openRules := rulesFor(p, "ge-0-0-2")
	var openAccept, openDrop bool
	for _, r := range openRules {
		openAccept = openAccept || strings.HasSuffix(r, "verdict(1)")
		openDrop = openDrop || strings.HasSuffix(r, "verdict(0)")
	}
	if !openAccept || openDrop {
		t.Fatalf("open (any-service) must accept fe80::/10 without drop; accept=%t drop=%t rules=%v",
			openAccept, openDrop, openRules)
	}

	// ndp-off (protocols ndp except): must NOT emit fe80::/10 ND accept, must drop with counter.
	ndpOffRules := rulesFor(p, "ge-0-0-3")
	var ndpOffDrop bool
	for _, r := range ndpOffRules {
		if strings.Contains(r, "85,86,87,88") && strings.HasSuffix(r, "verdict(1)") {
			t.Fatalf("ndp-except view must not admit ND on fe80::/10: %s", r)
		}
		if strings.Contains(r, ndpOffDropCounter) && strings.HasSuffix(r, "verdict(0)") {
			ndpOffDrop = true
		}
	}
	if !ndpOffDrop {
		t.Fatalf("ndp-except view must emit counted fe80::/10 drop (%s): %v", ndpOffDropCounter, ndpOffRules)
	}

	// vrf-zone: BOTH master+sdifname and member-iifname twins must carry ND
	// accept, ssh accept, and counted vrf-zone/ip6 drop on fe80::/10.
	vrfMasterHex := hex.EncodeToString([]byte("vrf-blue"))
	var (
		vrfScopedND, vrfScopedSSH, vrfScopedDrop     bool
		vrfMemberND, vrfMemberSSH, vrfMemberOnlyDrop bool
		sdifKeyToken                                 = fmt.Sprintf("meta(key=%d,reg=1)", metaKeySDIFNAME)
		iifKeyToken                                  = fmt.Sprintf("meta(key=%d,reg=1)", expr.MetaKeyIIFNAME)
	)
	for _, r := range rulesFor(p, "ge-0-0-4") {
		isScoped := strings.Contains(r, vrfMasterHex) && strings.Contains(r, sdifKeyToken)
		isMemberOnly := !strings.Contains(r, vrfMasterHex) && !strings.Contains(r, sdifKeyToken) && strings.Contains(r, iifKeyToken)
		switch {
		case isScoped && strings.Contains(r, "85,86,87,88") && strings.HasSuffix(r, "verdict(1)"):
			vrfScopedND = true
		case isScoped && strings.Contains(r, "0016") && strings.HasSuffix(r, "verdict(1)"):
			vrfScopedSSH = true
		case isScoped && strings.Contains(r, vrfDropCounter) && strings.HasSuffix(r, "verdict(0)"):
			vrfScopedDrop = true
		case isMemberOnly && strings.Contains(r, "85,86,87,88") && strings.HasSuffix(r, "verdict(1)"):
			vrfMemberND = true
		case isMemberOnly && strings.Contains(r, "0016") && strings.HasSuffix(r, "verdict(1)"):
			vrfMemberSSH = true
		case isMemberOnly && strings.Contains(r, vrfDropCounter) && strings.HasSuffix(r, "verdict(0)"):
			vrfMemberOnlyDrop = true
		}
	}
	if !vrfScopedND || !vrfScopedSSH || !vrfScopedDrop || !vrfMemberND || !vrfMemberSSH || !vrfMemberOnlyDrop {
		t.Fatalf("vrf-zone fe80::/10 twins incomplete: scoped(nd=%t ssh=%t drop=%t) member(nd=%t ssh=%t drop=%t) rules=%v",
			vrfScopedND, vrfScopedSSH, vrfScopedDrop, vrfMemberND, vrfMemberSSH, vrfMemberOnlyDrop, rulesFor(p, "ge-0-0-4"))
	}

	// Ambiguous VRF master must drop fe80::/10 with junos-host/ip6 counter
	// while excluding lifeline co-member fxp0 via NEQ (cmp(op=1, ...)).
	fxp0Hex := hex.EncodeToString([]byte("fxp0"))
	fxp0Neq := sdifKeyToken + " cmp(op=1,reg=1," + fxp0Hex
	hasAmbigDropWithLifelineExcl := false
	for _, r := range rulesFor(p, "vrf-shared") {
		if strings.Contains(r, fxp0Neq) && strings.Contains(r, unzonedDropCounter) && strings.HasSuffix(r, "verdict(0)") {
			hasAmbigDropWithLifelineExcl = true
		}
	}
	if !hasAmbigDropWithLifelineExcl {
		t.Fatalf("ambiguous vrf-shared fe80::/10 drop must carry NEQ fxp0 exclusion and %s: %v",
			unzonedDropCounter, rulesFor(p, "vrf-shared"))
	}

	// Unzoned direct must carry counted junos-host/ip6 drop on fe80::/10.
	unzonedDirectDrop := false
	for _, r := range rulesFor(p, "ge-unzoned") {
		if strings.Contains(r, iifKeyToken) && strings.Contains(r, unzonedDropCounter) && strings.HasSuffix(r, "verdict(0)") {
			unzonedDirectDrop = true
		}
	}
	if !unzonedDirectDrop {
		t.Fatalf("unzoned ge-unzoned lacks counted fe80::/10 drop (%s): %v", unzonedDropCounter, rulesFor(p, "ge-unzoned"))
	}

	// Unzoned VRF slave must emit BOTH sdifname and iifname twins with junos-host/ip6 counter.
	var unzVRFSdifDrop, unzVRFIIFDrop bool
	for _, r := range rulesFor(p, "ge-vrf-unz") {
		if !strings.Contains(r, unzonedDropCounter) || !strings.HasSuffix(r, "verdict(0)") {
			continue
		}
		if strings.Contains(r, sdifKeyToken) {
			unzVRFSdifDrop = true
		}
		if strings.Contains(r, iifKeyToken) {
			unzVRFIIFDrop = true
		}
	}
	if !unzVRFSdifDrop || !unzVRFIIFDrop {
		t.Fatalf("unzoned VRF ge-vrf-unz needs both sdifname (%t) and iifname (%t) counted fe80::/10 drops: %v",
			unzVRFSdifDrop, unzVRFIIFDrop, rulesFor(p, "ge-vrf-unz"))
	}

	// Cold-boot fence must emit ALL 5 fe80::/10 drop scopes (direct zoned,
	// VRF master+sdif & member-iifname twins, ambiguous with NEQ lifeline
	// exclusion, unzoned direct, and unzoned VRF sdif & iif twins), strictly
	// after ND admits, established/related accept, and DHCPv6 reply admits.
	fp := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundFenceNetlink(fp, FenceSpec{
		Views: []HostInboundZoneView{
			{Zone: "untrust", V4Addrs: []string{"198.51.100.1"}, IngressNetdevs: []string{"ge-0-0-1"}},
			{Zone: "vrf-zone", V4Addrs: []string{"10.0.4.1"}, IngressVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-blue", Slaves: []string{"ge-0-0-4"}}}},
			{Zone: "ambig", V4Addrs: []string{"10.0.5.1"}, IngressDenyNetdevs: []string{"vrf-shared"}, LifelineVRFScopes: []config.HostInboundVRFIngressScope{{Master: "vrf-shared", Slaves: []string{"fxp0"}}}},
		},
		UnzonedIngressNetdevs:   []string{"ge-unzoned"},
		UnzonedIngressVRFSlaves: []string{"ge-vrf-unz"},
		DHCPv6Admit:             []string{"ge-0-0-1"},
	})
	if fp.err != nil {
		t.Fatalf("buildHostInboundFenceNetlink: %v", fp.err)
	}
	ge1Hex := hex.EncodeToString([]byte("ge-0-0-1"))
	ge4Hex := hex.EncodeToString([]byte("ge-0-0-4"))
	vrfSharedHex := hex.EncodeToString([]byte("vrf-shared"))
	unzDirectHex := hex.EncodeToString([]byte("ge-unzoned"))
	unzVRFHex := hex.EncodeToString([]byte("ge-vrf-unz"))

	ndAdmitIdx := -1
	estIdx := -1
	dhcpv6AdmitIdx := -1
	var (
		fenceDirectIdx     = -1
		fenceVRFScopedIdx  = -1
		fenceVRFMemberIdx  = -1
		fenceAmbigIdx      = -1
		fenceUnzDirectIdx  = -1
		fenceUnzVRFSdifIdx = -1
		fenceUnzVRFIIFIdx  = -1
	)
	for i, exprs := range fp.rules {
		line := canonRule(fp, exprs)
		if line == "ct(key=0,reg=1) bitwise(len=4,mask=06000000,xor=00000000) cmp(op=1,reg=1,00000000) verdict(1)" {
			estIdx = i
		}
		if !strings.Contains(line, fe80Hex) {
			continue
		}
		if strings.Contains(line, ge1Hex) && strings.Contains(line, "85,86,87,88") && strings.HasSuffix(line, "verdict(1)") && ndAdmitIdx < 0 {
			ndAdmitIdx = i
		}
		if strings.Contains(line, ge1Hex) && strings.Contains(line, "0222") && strings.HasSuffix(line, "verdict(1)") && dhcpv6AdmitIdx < 0 {
			dhcpv6AdmitIdx = i
		}
		if !strings.HasSuffix(line, "verdict(0)") {
			continue
		}
		switch {
		case strings.Contains(line, ge1Hex) && fenceDirectIdx < 0:
			fenceDirectIdx = i
		case strings.Contains(line, ge4Hex) && strings.Contains(line, vrfMasterHex) && strings.Contains(line, sdifKeyToken) && fenceVRFScopedIdx < 0:
			fenceVRFScopedIdx = i
		case strings.Contains(line, ge4Hex) && !strings.Contains(line, vrfMasterHex) && strings.Contains(line, iifKeyToken) && fenceVRFMemberIdx < 0:
			fenceVRFMemberIdx = i
		case strings.Contains(line, vrfSharedHex) && strings.Contains(line, fxp0Neq) && fenceAmbigIdx < 0:
			fenceAmbigIdx = i
		case strings.Contains(line, unzDirectHex) && strings.Contains(line, iifKeyToken) && fenceUnzDirectIdx < 0:
			fenceUnzDirectIdx = i
		case strings.Contains(line, unzVRFHex) && strings.Contains(line, sdifKeyToken) && fenceUnzVRFSdifIdx < 0:
			fenceUnzVRFSdifIdx = i
		case strings.Contains(line, unzVRFHex) && strings.Contains(line, iifKeyToken) && fenceUnzVRFIIFIdx < 0:
			fenceUnzVRFIIFIdx = i
		}
	}
	if !(ndAdmitIdx >= 0 && estIdx > ndAdmitIdx && dhcpv6AdmitIdx > estIdx) {
		t.Fatalf("cold-boot fence prerequisite order broken: nd=%d est=%d dhcpv6=%d",
			ndAdmitIdx, estIdx, dhcpv6AdmitIdx)
	}
	for name, idx := range map[string]int{
		"direct-zoned":     fenceDirectIdx,
		"vrf-scoped":       fenceVRFScopedIdx,
		"vrf-member-twin":  fenceVRFMemberIdx,
		"ambiguous-neq":    fenceAmbigIdx,
		"unzoned-direct":   fenceUnzDirectIdx,
		"unzoned-vrf-sdif": fenceUnzVRFSdifIdx,
		"unzoned-vrf-iif":  fenceUnzVRFIIFIdx,
	} {
		if idx <= dhcpv6AdmitIdx {
			t.Fatalf("cold-boot fence %s fe80::/10 drop idx=%d must follow dhcpv6 admit idx=%d",
				name, idx, dhcpv6AdmitIdx)
		}
	}
}

// TestHostInboundLateLinkLocalJunosHostProgramsNetlink19269 verifies the
// len(Programs) > 0 chain layout for both an any-service zone and a restricted
// zone carrying fine to-zone junos-host programs (#16862 + #19269):
//   - Both zones emit their fe80::/10 ND admit strictly BEFORE their fine
//     junos-host jump (so a fine terminal drop cannot break NUD/NA over late
//     fe80::).
//   - The restricted zone's fe80::/10 service allowlist and counted drop (and
//     the any-service zone's fe80::/10 accept) appear strictly AFTER the fine
//     junos-host jump.
func TestHostInboundLateLinkLocalJunosHostProgramsNetlink19269(t *testing.T) {
	p := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundNetlink(p, HostInboundSpec{
		Views: []HostInboundZoneView{
			{
				Zone:           "untrust",
				SystemServices: []string{"ping"},
				V4Addrs:        []string{"198.51.100.1"},
				IngressNetdevs: []string{"ge-0-0-1"},
			},
			{
				Zone:           "open",
				SystemServices: []string{"any-service"},
				V4Addrs:        []string{"10.0.2.1"},
				IngressNetdevs: []string{"ge-0-0-2"},
			},
		},
		Programs: []JunosHostProgram{
			{
				Zone:           "untrust",
				IngressIfnames: []string{"ge-0-0-1"},
				RulesV6: []JunosHostDenyRule{{
					Family: "ip6", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop,
				}},
			},
			{
				Zone:           "open",
				IngressIfnames: []string{"ge-0-0-2"},
				RulesV6: []JunosHostDenyRule{{
					Family: "ip6", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop,
				}},
			},
		},
	})
	if p.err != nil {
		t.Fatalf("buildHostInboundNetlink with programs: %v", p.err)
	}

	fe80Hex := hex.EncodeToString(net.ParseIP("fe80::").To16())
	ge1Hex := hex.EncodeToString([]byte("ge-0-0-1"))
	ge2Hex := hex.EncodeToString([]byte("ge-0-0-2"))
	untrustDropCounter := HostInboundDenyCounterName("untrust", "ip6")
	untrustChain := HostInboundJunosHostChainName(0, "untrust")
	openChain := HostInboundJunosHostChainName(1, "open")

	// Match the fine (non-multicast) junos-host jump `iifname <dev> jump <chain>`,
	// skipping the earlier catalog-multicast jump which carries a Payload daddr match.
	ruleFineJumpsTo := func(exprs []expr.Any, chain string) bool {
		jumped := false
		for _, e := range exprs {
			if _, isPayload := e.(*expr.Payload); isPayload {
				return false
			}
			if v, ok := e.(*expr.Verdict); ok && v.Kind == expr.VerdictJump && v.Chain == chain {
				jumped = true
			}
		}
		return jumped
	}

	var (
		untrustND, untrustJump, untrustPing, untrustDrop = -1, -1, -1, -1
		openND, openJump, openAccept                     = -1, -1, -1
	)
	for i, exprs := range p.rules {
		if p.ruleChains[i] != "input" {
			continue
		}
		line := canonRule(p, exprs)
		if ruleFineJumpsTo(exprs, untrustChain) && untrustJump < 0 {
			untrustJump = i
		}
		if ruleFineJumpsTo(exprs, openChain) && openJump < 0 {
			openJump = i
		}
		if !strings.Contains(line, fe80Hex) {
			continue
		}
		if strings.Contains(line, ge1Hex) {
			switch {
			case strings.Contains(line, "85,86,87,88") && strings.HasSuffix(line, "verdict(1)") && untrustND < 0:
				untrustND = i
			case strings.Contains(line, "cmp(op=0,reg=1,80)") && strings.HasSuffix(line, "verdict(1)") && untrustPing < 0:
				untrustPing = i
			case strings.Contains(line, untrustDropCounter) && strings.HasSuffix(line, "verdict(0)") && untrustDrop < 0:
				untrustDrop = i
			}
		}
		if strings.Contains(line, ge2Hex) {
			switch {
			case strings.Contains(line, "85,86,87,88") && strings.HasSuffix(line, "verdict(1)") && openND < 0:
				openND = i
			case !strings.Contains(line, "85,86,87,88") && strings.HasSuffix(line, "verdict(1)") && openAccept < 0:
				openAccept = i
			}
		}
	}
	if !(untrustND >= 0 && untrustJump > untrustND && untrustPing > untrustJump && untrustDrop > untrustPing) {
		t.Fatalf("restricted zone junos-host ordering broken: nd=%d jump=%d ping=%d drop=%d",
			untrustND, untrustJump, untrustPing, untrustDrop)
	}
	if !(openND >= 0 && openJump > openND && openAccept > openJump) {
		t.Fatalf("any-service zone junos-host ordering broken: nd=%d jump=%d accept=%d",
			openND, openJump, openAccept)
	}
}

// TestHostInboundLateLinkLocalCarrierUpRealKernel19269 proves the #19269
// carrier-up scenario on a real Linux kernel inside private network namespaces:
//  1. Commit a static-v4 untrust zoned interface with carrier DOWN (no fe80::
//     present on the interface when xpf_hostinbound is installed).
//  2. Bring carrier UP without touching xpf_hostinbound; Linux addrconf
//     assigns an EUI-64 fe80:: address automatically.
//  3. A TCP SYN to [fe80::%peer]:22 MUST be dropped by xpf_hostinbound (and
//     increment untrust's ip6 deny counter) rather than reaching wildcard sshd.
//  4. Under SystemServices=["ping"] (inbound TCP still denied):
//     (a) flushing the neighbor cache and initiating an outbound TCP connection
//     from host -> peer forces unicast solicited NA to host's late fe80::
//     (proving xpfhia_icmp6_nd increments via the fe80::/10 ND admit) AND
//     proves firewall-originated return traffic survives the fe80::/10 drop;
//     (b) a live ICMPv6 echo-request (ping) from peer -> host's late fe80::
//     MUST succeed.
//  5. Permitting ssh (still with empty V6Addrs) MUST allow TCP/22 over late fe80::.
func TestHostInboundLateLinkLocalCarrierUpRealKernel19269(t *testing.T) {
	enterPrivateNetns(t)
	const (
		hostDev = "v19269host"
		peerDev = "v19269peer"
		hostV4  = "198.51.100.1/24"
		peerV4  = "198.51.100.2/24"
	)

	// Create veth pair; keep peer DOWN so host has NO CARRIER and NO fe80::!
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: hostDev},
		PeerName:  peerDev,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("add veth pair: %v", err)
	}
	testNS, err := netns.Get()
	if err != nil {
		t.Fatalf("get test netns: %v", err)
	}
	peerNS, err := netns.New()
	if err != nil {
		testNS.Close()
		t.Fatalf("create peer netns: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(testNS)
		_ = peerNS.Close()
		_ = testNS.Close()
	})
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("restore test netns: %v", err)
	}
	peerLink, err := netlink.LinkByName(peerDev)
	if err != nil {
		t.Fatalf("lookup peer link: %v", err)
	}
	if err := netlink.LinkSetNsFd(peerLink, int(peerNS)); err != nil {
		t.Fatalf("move peer link to peer netns: %v", err)
	}
	hostLink, err := netlink.LinkByName(hostDev)
	if err != nil {
		t.Fatalf("lookup host link: %v", err)
	}
	mustAddrAdd10751(t, hostLink, hostV4)
	if err := netlink.LinkSetUp(hostLink); err != nil {
		t.Fatalf("bring up host link: %v", err)
	}
	// Precondition: with peer DOWN (no carrier), kernel has NOT created fe80:: yet.
	v6Before, err := netlink.AddrList(hostLink, netlink.FAMILY_V6)
	if err != nil {
		t.Fatalf("list v6 addrs before carrier: %v", err)
	}
	if len(v6Before) != 0 {
		t.Fatalf("precondition violated: expected no v6 addresses without carrier, got %+v", v6Before)
	}

	// Install xpf_hostinbound from the carrier-down snapshot: static v4 ONLY,
	// V6Addrs EMPTY, system-services { ping; } (NO ssh!).
	inst := NewNetlinkInstaller()
	installZone := func(services []string) {
		t.Helper()
		err := inst.InstallHostInbound(HostInboundSpec{
			Views: []HostInboundZoneView{{
				Zone:           "untrust",
				SystemServices: services,
				V4Addrs:        []string{"198.51.100.1"},
				IngressNetdevs: []string{hostDev},
			}},
		})
		if err != nil {
			t.Fatalf("InstallHostInbound(%v): %v", services, err)
		}
	}
	installZone([]string{"ping"})

	// Start wildcard IPv6 TCP listener on port 22 (simulating wildcard sshd).
	ln, err := net.Listen("tcp6", "[::]:22")
	if err != nil {
		t.Fatalf("listen tcp6 [::]:22: %v", err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}()

	// Raise carrier on peer WITHOUT re-installing xpf_hostinbound!
	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peer netns: %v", err)
	}
	peerLink, err = netlink.LinkByName(peerDev)
	if err != nil {
		t.Fatalf("lookup peer link in peer netns: %v", err)
	}
	mustAddrAdd10751(t, peerLink, peerV4)
	if err := netlink.LinkSetUp(peerLink); err != nil {
		t.Fatalf("bring up peer link (raise carrier): %v", err)
	}
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to test netns: %v", err)
	}

	// Wait for Linux addrconf to create EUI-64 fe80:: on hostDev and complete DAD.
	var hostLL net.IP
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		addrs, err := netlink.AddrList(hostLink, netlink.FAMILY_V6)
		if err == nil {
			for _, a := range addrs {
				if a.IP != nil && a.IP.IsLinkLocalUnicast() && a.Flags&0x40 == 0 { // !IFA_F_TENTATIVE
					hostLL = a.IP
					break
				}
			}
		}
		if hostLL != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if hostLL == nil {
		t.Fatal("kernel never assigned non-tentative fe80:: after carrier-up")
	}

	// Also wait for peer's fe80:: to leave tentative state and capture peerLL.
	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peer netns for DAD wait: %v", err)
	}
	peerLink, _ = netlink.LinkByName(peerDev)
	var peerLL net.IP
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		addrs, err := netlink.AddrList(peerLink, netlink.FAMILY_V6)
		if err == nil {
			for _, a := range addrs {
				if a.IP != nil && a.IP.IsLinkLocalUnicast() && a.Flags&0x40 == 0 {
					peerLL = a.IP
					break
				}
			}
		}
		if peerLL != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if peerLL == nil {
		t.Fatal("peer never got non-tentative fe80::")
	}

	// 1. Denied service (TCP/22 SSH) over late-appearing fe80:: MUST FAIL!
	target := "[" + hostLL.String() + "%" + peerDev + "]:22"
	conn, dialErr := net.DialTimeout("tcp6", target, 500*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
		t.Fatalf("BYPASS (#19269): TCP/22 to late-appearing %s succeeded despite ssh being denied", target)
	}
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to test netns: %v", err)
	}
	select {
	case <-accepted:
		t.Fatal("BYPASS (#19269): wildcard sshd listener accepted TCP/22 over late fe80::")
	default:
	}

	// Verify untrust/ip6 deny counter incremented (proving xpf_hostinbound
	// explicitly dropped the TCP SYN rather than ND failing).
	denyCounts, _, err := ReadHostInboundDenyCounters()
	if err != nil {
		t.Fatalf("ReadHostInboundDenyCounters: %v", err)
	}
	var untrustV6Drops uint64
	for _, c := range denyCounts {
		if c.Zone == "untrust" && c.Family == "ip6" {
			untrustV6Drops += c.Packets
		}
	}
	if untrustV6Drops == 0 {
		t.Fatalf("expected untrust/ip6 deny counter > 0 after blocked TCP/22 to late fe80::, got %+v", denyCounts)
	}

	// 2. Under SystemServices=["ping"] (inbound TCP still denied), force
	// unicast solicited NA to hostLL (fe80::/10) AND verify outbound return
	// traffic (ct direction reply accept) survives the fe80::/10 drop.
	ndCount := func() uint64 {
		t.Helper()
		counts, err := ReadHostInboundAcceptCounters()
		if err != nil {
			t.Fatalf("ReadHostInboundAcceptCounters: %v", err)
		}
		for _, c := range counts {
			if c.Type == HostInboundAcceptICMP6ND {
				return c.Packets
			}
		}
		return 0
	}
	ndBefore := ndCount()
	_ = netlink.NeighDel(&netlink.Neigh{LinkIndex: hostLink.Attrs().Index, IP: peerLL})

	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peer netns for outbound reply listener: %v", err)
	}
	peerLn, err := net.Listen("tcp6", "["+peerLL.String()+"%"+peerDev+"]:0")
	if err != nil {
		t.Fatalf("listen peer tcp6: %v", err)
	}
	defer peerLn.Close()
	peerPort := peerLn.Addr().(*net.TCPAddr).Port
	go func() {
		c, err := peerLn.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("reply-ok-19269"))
		_ = c.Close()
	}()
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to test netns for outbound dial: %v", err)
	}
	outConn, err := net.DialTimeout("tcp6", fmt.Sprintf("[%s%%%s]:%d", peerLL.String(), hostDev, peerPort), 2*time.Second)
	if err != nil {
		t.Fatalf("outbound tcp6 to peerLL over late fe80:: failed (unicast NA or ct direction reply broken): %v", err)
	}
	_ = outConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotPayload, err := io.ReadAll(outConn)
	_ = outConn.Close()
	if err != nil || string(gotPayload) != "reply-ok-19269" {
		t.Fatalf("outbound tcp6 return payload = %q, err=%v; want \"reply-ok-19269\"", string(gotPayload), err)
	}
	if ndAfter := ndCount(); ndAfter <= ndBefore {
		t.Fatalf("expected HostInboundAcceptICMP6ND counter to increment on unicast NA to late fe80:: (before=%d after=%d)", ndBefore, ndAfter)
	}

	// 3. Permitted service (ping / ICMPv6 echo-request) over late fe80:: MUST succeed.
	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peer netns for ICMPv6 echo: %v", err)
	}
	icmpConn, err := net.DialTimeout("ip6:ipv6-icmp", hostLL.String()+"%"+peerDev, 2*time.Second)
	if err != nil {
		t.Fatalf("dial ip6:ipv6-icmp to late %s: %v", hostLL, err)
	}
	const (
		echoID  uint16 = 0x1926
		echoSeq uint16 = 1
	)
	req := make([]byte, 8)
	req[0] = 128 // ICMPv6 Echo Request (kernel fills checksum at bytes 2..3)
	binary.BigEndian.PutUint16(req[4:6], echoID)
	binary.BigEndian.PutUint16(req[6:8], echoSeq)
	_ = icmpConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := icmpConn.Write(req); err != nil {
		_ = icmpConn.Close()
		t.Fatalf("send ICMPv6 echo-request to late %s: %v", hostLL, err)
	}
	replyBuf := make([]byte, 128)
	gotEchoReply := false
	for !gotEchoReply {
		n, err := icmpConn.Read(replyBuf)
		if err != nil {
			_ = icmpConn.Close()
			t.Fatalf("permitted ping (ICMPv6 echo-request) to late %s failed: %v", hostLL, err)
		}
		if n >= 8 && replyBuf[0] == 129 &&
			binary.BigEndian.Uint16(replyBuf[4:6]) == echoID &&
			binary.BigEndian.Uint16(replyBuf[6:8]) == echoSeq {
			gotEchoReply = true
		}
	}
	_ = icmpConn.Close()
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to test netns after ICMPv6 echo: %v", err)
	}

	// 4. Positive control: permitting ssh (still with EMPTY V6Addrs in spec!)
	// MUST allow TCP/22 over the late-appearing fe80::!
	installZone([]string{"ssh", "ping"})
	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peer netns for ssh allow check: %v", err)
	}
	conn, dialErr = net.DialTimeout("tcp6", target, 2*time.Second)
	if dialErr != nil {
		t.Fatalf("permitted ssh to late-appearing %s failed (ND or ssh service rule broken): %v", target, dialErr)
	}
	_ = conn.Close()
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to test netns: %v", err)
	}
}
