package daemon

// daemon_nft_oracle_property_test.go (#17324 / R4-Q30-03):
//
// Independent config-driven PROPERTY cells for the text-oracle side covering
// every reviewed shared derivation in oracleReviewedDerivations (plus
// toNftViews). None of these tests call any shared pkg/nftables derivation
// helper to compute expected rules — they derive properties directly from
// *config.Config / input views so a common-mode defect in any shared helper or
// in toNftViews turns both these unit cells and TestNftNetlinkParity RED.

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// configPropertyHostInboundFixture builds a realistic multi-zone *config.Config
// with screen flood thresholds (drop + alarm-without-drop), per-zone
// host-inbound system-services (different admitted services per zone), and an
// unzoned addressed interface. Used by both the pure-unit oracle property cells
// below and the live-kernel T1 property subtests in daemon_nft_netlink_parity_test.go.
func configPropertyHostInboundFixture() *config.Config {
	cfg := &config.Config{}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/0": {
			Name: "ge-0/0/0",
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"198.51.100.1/24", "2001:db8:100::1/64"}},
			},
		},
		"ge-0/0/1": {
			Name: "ge-0/0/1",
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"198.51.101.1/24", "2001:db8:101::1/64"}},
			},
		},
		"ge-0/0/2": {
			Name: "ge-0/0/2",
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"198.51.102.1/24", "2001:db8:102::1/64"}},
			},
		},
	}
	cfg.Security.Screen = map[string]*config.ScreenProfile{
		"wan-screen": {
			Name: "wan-screen",
			ICMP: config.ICMPScreen{FloodThreshold: 30},
			UDP:  config.UDPScreen{FloodThreshold: 20},
			TCP: config.TCPScreen{
				SynFlood: &config.SynFloodConfig{
					AttackThreshold: 100,
					SourceThreshold: 5,
				},
			},
		},
		"dmz-alarm-screen": {
			Name:             "dmz-alarm-screen",
			AlarmWithoutDrop: true,
			ICMP:             config.ICMPScreen{FloodThreshold: 10},
			UDP:              config.UDPScreen{FloodThreshold: 15},
		},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"wan": {
			Name:          "wan",
			Interfaces:    []string{"ge-0/0/0.0"},
			ScreenProfile: "wan-screen",
			HostInboundTraffic: &config.HostInboundTraffic{
				SystemServices: []string{"https"},
			},
		},
		"dmz": {
			Name:          "dmz",
			Interfaces:    []string{"ge-0/0/1.0"},
			ScreenProfile: "dmz-alarm-screen",
			HostInboundTraffic: &config.HostInboundTraffic{
				SystemServices: []string{"ssh"},
			},
		},
	}
	return cfg
}

// extractInputChainRules extracts the trimmed rule lines inside `chain input { ... }`
// from either an oracle payload or a `nft list table` dump.
func extractInputChainRules(ruleset string) []string {
	var out []string
	inInput := false
	for _, raw := range strings.Split(ruleset, "\n") {
		line := strings.TrimSpace(raw)
		if !inInput {
			if strings.HasPrefix(line, "chain input {") {
				inInput = true
			}
			continue
		}
		if line == "}" {
			break
		}
		if line == "" || strings.HasPrefix(line, "type filter hook input") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func findReplyAcceptIndex(rules []string) int {
	for i, line := range rules {
		if strings.Contains(line, "ct state established,related") &&
			strings.Contains(line, "ct direction reply") &&
			strings.HasSuffix(line, " accept") {
			return i
		}
	}
	return -1
}

func lineHasTerminatingVerdict(line string) bool {
	for _, v := range []string{" drop", " accept", " return", " reject"} {
		if strings.HasSuffix(line, v) || strings.Contains(line, " reject ") {
			return true
		}
	}
	return false
}

// assertFloodScreenPropertyFromConfig checks directly from *config.Config
// (without calling xnft.HostInboundScreenFloodRules) that every zone carrying
// a screen profile with flood thresholds yields BOTH reply-direction (before
// reply accept) AND original-direction (after reply accept) flood-screen rules
// per address family, positively scoped to that zone's ingress netdev(s) (never
// `iifname !=`), with expected per-source + 8x aggregate rates and actions.
// When requireWarnLevel is true (raw oracle text), alarm-without-drop rules
// must also explicitly carry `level warn`.
func assertFloodScreenPropertyFromConfig(t *testing.T, side string, cfg *config.Config, rules []string, requireWarnLevel bool) {
	t.Helper()
	replyAcceptIdx := findReplyAcceptIndex(rules)
	if replyAcceptIdx < 0 {
		t.Fatalf("%s: missing `ct state established,related ct direction reply accept` anchor in input chain:\n%s",
			side, strings.Join(rules, "\n"))
	}
	replyPhase := rules[:replyAcceptIdx]
	origPhase := rules[replyAcceptIdx+1:]

	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)

	for _, zoneName := range zoneNames {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil || zone.ScreenProfile == "" {
			continue
		}
		prof := cfg.Security.Screen[zone.ScreenProfile]
		if prof == nil {
			continue
		}
		var netdevs []string
		for _, ifRef := range zone.Interfaces {
			base := ifRef
			if dot := strings.IndexByte(base, '.'); dot >= 0 {
				base = base[:dot]
			}
			netdevs = append(netdevs, config.LinuxIfName(base))
		}
		if len(netdevs) == 0 {
			continue
		}

		type check struct {
			label       string
			protoTokens []string
			rate        int
			wantDrop    bool
			wantLogWarn bool
		}
		for _, fam := range []struct {
			name     string
			nfTokens []string
			icmpToks []string
		}{
			{"ip", []string{"meta nfproto ipv4", "ip saddr", "meta l4proto icmp", "icmp type"}, []string{"meta l4proto icmp", "meta l4proto 1", "icmp type"}},
			{"ip6", []string{"meta nfproto ipv6", "ip6 saddr", "meta l4proto ipv6-icmp", "icmpv6 type"}, []string{"meta l4proto ipv6-icmp", "meta l4proto 58", "icmpv6 type"}},
		} {
			var checks []check
			if prof.ICMP.FloodThreshold > 0 {
				checks = append(checks,
					check{
						label:       "icmp-flood-source",
						protoTokens: fam.icmpToks,
						rate:        prof.ICMP.FloodThreshold,
						wantDrop:    !prof.AlarmWithoutDrop,
						wantLogWarn: prof.AlarmWithoutDrop,
					},
					check{
						label:       "icmp-flood-aggregate-8x",
						protoTokens: fam.icmpToks,
						rate:        prof.ICMP.FloodThreshold * 8,
						wantDrop:    !prof.AlarmWithoutDrop,
						wantLogWarn: prof.AlarmWithoutDrop,
					},
				)
			}
			if prof.UDP.FloodThreshold > 0 {
				checks = append(checks,
					check{
						label:       "udp-flood-source",
						protoTokens: []string{"meta l4proto udp", "meta l4proto 17"},
						rate:        prof.UDP.FloodThreshold,
						wantDrop:    !prof.AlarmWithoutDrop,
						wantLogWarn: prof.AlarmWithoutDrop,
					},
					check{
						label:       "udp-flood-aggregate-8x",
						protoTokens: []string{"meta l4proto udp", "meta l4proto 17"},
						rate:        prof.UDP.FloodThreshold * 8,
						wantDrop:    !prof.AlarmWithoutDrop,
						wantLogWarn: prof.AlarmWithoutDrop,
					},
				)
			}
			if prof.TCP.SynFlood != nil && prof.TCP.SynFlood.AttackThreshold > 0 {
				checks = append(checks, check{
					label:       "syn-flood-aggregate",
					protoTokens: []string{"tcp flags & (syn | ack) == syn", "tcp flags syn / syn,ack"},
					rate:        prof.TCP.SynFlood.AttackThreshold,
					wantDrop:    !prof.AlarmWithoutDrop,
					wantLogWarn: prof.AlarmWithoutDrop,
				})
			}
			if prof.TCP.SynFlood != nil && prof.TCP.SynFlood.SourceThreshold > 0 {
				checks = append(checks, check{
					label:       "syn-flood-source",
					protoTokens: []string{"tcp flags & (syn | ack) == syn", "tcp flags syn / syn,ack"},
					rate:        prof.TCP.SynFlood.SourceThreshold,
					wantDrop:    !prof.AlarmWithoutDrop,
					wantLogWarn: prof.AlarmWithoutDrop,
				})
			}

			for _, phase := range []struct {
				name      string
				lines     []string
				wantReply bool
			}{
				{"reply-phase", replyPhase, true},
				{"original-phase", origPhase, false},
			} {
				for _, ck := range checks {
					rateExpr := fmt.Sprintf("limit rate over %d/second", ck.rate)
					found := false
					for _, line := range phase.lines {
						if phase.wantReply {
							if !strings.Contains(line, "ct state established,related") || !strings.Contains(line, "ct direction reply") {
								continue
							}
						} else if strings.Contains(line, "ct direction reply") {
							continue
						}
						if !strings.Contains(line, rateExpr) {
							continue
						}
						if !containsAny(line, fam.nfTokens) {
							continue
						}
						if !containsAny(line, ck.protoTokens) {
							continue
						}
						if strings.Contains(line, "iifname !=") || !containsAllQuoted(line, netdevs) {
							continue
						}
						if ck.wantDrop && !strings.HasSuffix(line, " drop") {
							continue
						}
						if ck.wantLogWarn {
							if !strings.Contains(line, `log prefix "xpf screen flood `) || lineHasTerminatingVerdict(line) {
								continue
							}
							if requireWarnLevel && !strings.Contains(line, "level warn") {
								continue
							}
						}
						found = true
						break
					}
					if !found {
						t.Errorf("%s [%s]: zone %q (%s) missing flood-screen rule for %s (rate=%d/s, alarmWithoutDrop=%v, netdevs=%v)\nphase rules:\n%s",
							side, phase.name, zoneName, fam.name, ck.label, ck.rate, prof.AlarmWithoutDrop, netdevs, strings.Join(phase.lines, "\n"))
					}
				}
			}
		}
	}
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func containsAllQuoted(s string, names []string) bool {
	for _, n := range names {
		if !strings.Contains(s, strconv.Quote(n)) {
			return false
		}
	}
	return true
}

// lineHasDport checks whether a rendered nft rule line carries a POSITIVE
// `<proto> dport <spec>` match (rejecting `<proto> dport != ...`) containing
// the target port number or nft-rendered service name.
func lineHasDport(line, proto string, port uint16, serviceNames ...string) bool {
	idx := strings.Index(line, proto+" dport ")
	if idx < 0 {
		return false
	}
	rest := strings.TrimSpace(line[idx+len(proto+" dport "):])
	if strings.HasPrefix(rest, "!=") {
		return false
	}
	if dropIdx := strings.Index(rest, " drop"); dropIdx >= 0 {
		rest = rest[:dropIdx]
	}
	if accIdx := strings.Index(rest, " accept"); accIdx >= 0 {
		rest = rest[:accIdx]
	}
	if cntIdx := strings.Index(rest, " counter "); cntIdx >= 0 {
		rest = rest[:cntIdx]
	}
	tokens := portTokenRe.FindAllString(rest, -1)
	wantNum := strconv.Itoa(int(port))
	for _, tok := range tokens {
		if tok == wantNum {
			return true
		}
		for _, name := range serviceNames {
			if tok == name {
				return true
			}
		}
	}
	return false
}

var portTokenRe = regexp.MustCompile(`[A-Za-z0-9_-]+`)

// assertStaleReplySteadyStatePropertyFromConfig checks directly from
// *config.Config (never calling xnft.HostInboundStaleReplyGuardRules) that
// denied service ports on zoned AND unzoned addresses are guarded by
// reply-direction DROP rules BEFORE the global reply-direction accept, while
// zone-admitted services and client-role exempt UDP ports (dhcp/67/68/546/547,
// ntp/123) are NOT guarded on that zone's ingress.
func assertStaleReplySteadyStatePropertyFromConfig(t *testing.T, side string, rules []string) {
	t.Helper()
	replyAcceptIdx := findReplyAcceptIndex(rules)
	if replyAcceptIdx < 0 {
		t.Fatalf("%s: missing `ct state established,related ct direction reply accept` anchor in input chain:\n%s",
			side, strings.Join(rules, "\n"))
	}
	preReply := rules[:replyAcceptIdx]

	type portCheck struct {
		proto string
		port  uint16
		names []string
	}
	type zoneExpect struct {
		zone         string
		iif          string
		v4Addr       string
		v6Addr       string
		wantDenied   []portCheck
		wantNotGuard []portCheck
	}
	expects := []zoneExpect{
		{
			zone:   "wan",
			iif:    "ge-0-0-0",
			v4Addr: "198.51.100.1",
			v6Addr: "2001:db8:100::1",
			wantDenied: []portCheck{
				{"tcp", 22, []string{"ssh"}},
				{"udp", 161, []string{"snmp"}},
			},
			wantNotGuard: []portCheck{
				{"tcp", 443, []string{"https"}},
				{"udp", 67, []string{"bootps"}},
				{"udp", 68, []string{"bootpc"}},
				{"udp", 123, []string{"ntp"}},
				{"udp", 546, []string{"dhcpv6-client"}},
				{"udp", 547, []string{"dhcpv6-server"}},
			},
		},
		{
			zone:   "dmz",
			iif:    "ge-0-0-1",
			v4Addr: "198.51.101.1",
			v6Addr: "2001:db8:101::1",
			wantDenied: []portCheck{
				{"tcp", 443, []string{"https"}},
				{"udp", 161, []string{"snmp"}},
			},
			wantNotGuard: []portCheck{
				{"tcp", 22, []string{"ssh"}},
				{"udp", 123, []string{"ntp"}},
			},
		},
	}

	for _, exp := range expects {
		for _, fam := range []struct {
			prefix string
			addr   string
		}{{"ip daddr", exp.v4Addr}, {"ip6 daddr", exp.v6Addr}} {
			var zoneLines []string
			for _, line := range preReply {
				if !strings.Contains(line, "ct state established,related") ||
					!strings.Contains(line, "ct direction reply") ||
					!strings.HasSuffix(line, " drop") {
					continue
				}
				if !strings.Contains(line, "iifname "+strconv.Quote(exp.iif)) || strings.Contains(line, "iifname !=") {
					continue
				}
				if !strings.Contains(line, fam.prefix) || !strings.Contains(line, fam.addr) {
					continue
				}
				zoneLines = append(zoneLines, line)
			}
			for _, d := range exp.wantDenied {
				matched := false
				for _, line := range zoneLines {
					if lineHasDport(line, d.proto, d.port, d.names...) {
						matched = true
						break
					}
				}
				if !matched {
					t.Errorf("%s: zone %q (%s) missing pre-reply stale-reply DROP guard for denied %s/%d\npre-reply rules:\n%s",
						side, exp.zone, fam.prefix, d.proto, d.port, strings.Join(preReply, "\n"))
				}
			}
			for _, okPort := range exp.wantNotGuard {
				for _, line := range zoneLines {
					if lineHasDport(line, okPort.proto, okPort.port, okPort.names...) {
						t.Errorf("%s: zone %q (%s) unexpectedly guarded admitted/exempt %s/%d in line:\n%s",
							side, exp.zone, fam.prefix, okPort.proto, okPort.port, line)
					}
				}
			}
		}
	}

	// Unzoned fixture addresses (198.51.102.1 / 2001:db8:102::1) have an empty
	// owner admit set, so BOTH ssh/22, https/443, and snmp/161 must be guarded
	// by pre-reply stale-reply DROP rules (uncovered-ingress owner fallback).
	for _, fam := range []struct {
		prefix string
		addr   string
	}{{"ip daddr", "198.51.102.1"}, {"ip6 daddr", "2001:db8:102::1"}} {
		for _, want := range []portCheck{
			{"tcp", 22, []string{"ssh"}},
			{"tcp", 443, []string{"https"}},
			{"udp", 161, []string{"snmp"}},
		} {
			found := false
			for _, line := range preReply {
				if !strings.Contains(line, "ct state established,related") ||
					!strings.Contains(line, "ct direction reply") ||
					!strings.HasSuffix(line, " drop") {
					continue
				}
				// Unzoned owner fallback carries no positive zone iifname (it uses
				// `iifname != ...` or no iifname).
				if strings.Contains(line, `iifname "ge-0-0-0"`) || strings.Contains(line, `iifname "ge-0-0-1"`) {
					continue
				}
				if !strings.Contains(line, fam.prefix) || !strings.Contains(line, fam.addr) {
					continue
				}
				if lineHasDport(line, want.proto, want.port, want.names...) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: unzoned %s %s missing pre-reply stale-reply DROP guard for %s/%d\npre-reply rules:\n%s",
					side, fam.prefix, fam.addr, want.proto, want.port, strings.Join(preReply, "\n"))
			}
		}
	}
}

// assertStaleReplyFenceProperty verifies that a cold-boot or gap fence emits
// reply-direction DROP rules covering the expected local addresses and denied
// catalog ports (including zone-admitted ports on a cold-boot fence) BEFORE
// `ct state established,related accept`.
func assertStaleReplyFenceProperty(t *testing.T, side string, rules []string, v4Addrs, v6Addrs []string) {
	t.Helper()
	estAcceptIdx := -1
	for i, line := range rules {
		if strings.Contains(line, "ct state established,related") && strings.HasSuffix(line, " accept") {
			estAcceptIdx = i
			break
		}
	}
	if estAcceptIdx < 0 {
		t.Fatalf("%s: missing `ct state established,related accept` anchor in fence chain:\n%s",
			side, strings.Join(rules, "\n"))
	}
	preEst := rules[:estAcceptIdx]

	for _, fam := range []struct {
		prefix string
		addrs  []string
	}{{"ip daddr", v4Addrs}, {"ip6 daddr", v6Addrs}} {
		for _, want := range []struct {
			proto string
			port  uint16
			names []string
		}{
			{"tcp", 22, []string{"ssh"}},
			{"tcp", 443, []string{"https"}},
			{"udp", 161, []string{"snmp"}},
		} {
			for _, addr := range fam.addrs {
				found := false
				for _, line := range preEst {
					if !strings.Contains(line, "ct state established,related") ||
						!strings.Contains(line, "ct direction reply") ||
						!strings.HasSuffix(line, " drop") {
						continue
					}
					if !strings.Contains(line, fam.prefix) || !strings.Contains(line, addr) {
						continue
					}
					if lineHasDport(line, want.proto, want.port, want.names...) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("%s: fence missing pre-established stale-reply DROP for %s %s %s/%d\npre-established rules:\n%s",
						side, fam.prefix, addr, want.proto, want.port, strings.Join(preEst, "\n"))
				}
			}
		}
	}
}

func TestHostInboundFloodScreenPropertyFromConfig(t *testing.T) {
	cfg := configPropertyHostInboundFixture()
	views := dpuserspace.BuildZoneHostInboundViews(cfg)
	payload := buildHostInboundFilterPayload(views, nil, nil, nil, nil, true)
	rules := extractInputChainRules(payload)
	assertFloodScreenPropertyFromConfig(t, "oracle-text", cfg, rules, true)

	// Destination-fallback property: a zone view with flood thresholds and local
	// addresses but no ingress netdev scope must still yield per-family rules
	// scoped by destination address in BOTH reply and original phases.
	fallbackViews := []dpuserspace.ZoneHostInboundView{{
		Zone:               "addr-only",
		V4Addrs:            []string{"198.51.100.99"},
		V6Addrs:            []string{"2001:db8:100::99"},
		UDPFloodThreshold:  25,
		ICMPFloodThreshold: 12,
	}}
	fbPayload := buildHostInboundFilterPayload(fallbackViews, nil, nil, nil, nil, true)
	fbRules := extractInputChainRules(fbPayload)
	replyIdx := findReplyAcceptIndex(fbRules)
	if replyIdx < 0 {
		t.Fatalf("destination-fallback payload missing reply accept anchor:\n%s", strings.Join(fbRules, "\n"))
	}
	for _, phase := range []struct {
		name      string
		lines     []string
		wantReply bool
	}{
		{"reply-phase", fbRules[:replyIdx], true},
		{"original-phase", fbRules[replyIdx+1:], false},
	} {
		for _, want := range []struct {
			fam  string
			addr string
			rate string
		}{
			{"ip daddr", "198.51.100.99", "limit rate over 25/second"},
			{"ip daddr", "198.51.100.99", "limit rate over 200/second"},
			{"ip6 daddr", "2001:db8:100::99", "limit rate over 25/second"},
			{"ip6 daddr", "2001:db8:100::99", "limit rate over 200/second"},
			{"ip daddr", "198.51.100.99", "limit rate over 12/second"},
			{"ip daddr", "198.51.100.99", "limit rate over 96/second"},
			{"ip6 daddr", "2001:db8:100::99", "limit rate over 12/second"},
			{"ip6 daddr", "2001:db8:100::99", "limit rate over 96/second"},
		} {
			found := false
			for _, line := range phase.lines {
				if phase.wantReply != strings.Contains(line, "ct direction reply") {
					continue
				}
				if strings.Contains(line, want.fam) && strings.Contains(line, want.addr) && strings.Contains(line, want.rate) && strings.HasSuffix(line, " drop") {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("oracle-text destination-fallback [%s] missing flood rule (%s %s %s):\n%s",
					phase.name, want.fam, want.addr, want.rate, strings.Join(phase.lines, "\n"))
			}
		}
	}
}

func TestHostInboundStaleReplyGuardPropertyFromConfig(t *testing.T) {
	cfg := configPropertyHostInboundFixture()
	views := dpuserspace.BuildZoneHostInboundViews(cfg)
	unzonedV4, unzonedV6 := dpuserspace.BuildUnzonedHostInboundAddrs(cfg)

	// Steady-state host-inbound table (zoned + unzoned).
	steadyPayload := buildHostInboundFilterPayload(views, unzonedV4, unzonedV6, nil, nil, true)
	assertStaleReplySteadyStatePropertyFromConfig(t, "oracle-steady", extractInputChainRules(steadyPayload))

	// Cold-boot fence: denies ALL catalog services across all zoned + unzoned addrs.
	fencePayload := buildHostInboundFencePayload(views, unzonedV4, unzonedV6, nil, nil, nil, nil, dhcpBackstopLists{})
	assertStaleReplyFenceProperty(t, "oracle-cold-boot-fence", extractInputChainRules(fencePayload),
		[]string{"198.51.100.1", "198.51.101.1", "198.51.102.1"},
		[]string{"2001:db8:100::1", "2001:db8:101::1", "2001:db8:102::1"},
	)

	// Gap fence: denies ALL catalog services for uncovered addresses.
	gapPayload := buildHostInboundGapFencePayload(views, unzonedV4, unzonedV6, nil, nil, nil, nil, nil, nil, nil, dhcpBackstopLists{}, nil, nil)
	assertStaleReplyFenceProperty(t, "oracle-gap-fence", extractInputChainRules(gapPayload),
		[]string{"198.51.102.1"},
		[]string{"2001:db8:102::1"},
	)
}

func assertOverlayCanonicalProperty(t *testing.T, side string, rules []string) {
	t.Helper()
	firstAccept := len(rules)
	for i, line := range rules {
		if strings.HasSuffix(line, " accept") {
			firstAccept = i
			break
		}
	}
	head := rules[:firstAccept]

	pair1Idx, pair2Idx, masterSetIdx := -1, -1, -1
	pair1Count, pair2Count, masterSetCount := 0, 0, 0
	for i, line := range head {
		if !strings.HasSuffix(line, " drop") {
			continue
		}
		if strings.Contains(line, `"vrf-c"`) && strings.Contains(line, `meta sdifname "ge-1"`) {
			pair1Idx = i
			pair1Count++
		}
		if strings.Contains(line, `"vrf-c"`) && strings.Contains(line, `meta sdifname "ge-2"`) {
			pair2Idx = i
			pair2Count++
		}
		if strings.Contains(line, `"vrf-a"`) && strings.Contains(line, `"vrf-b"`) && !strings.Contains(line, "sdifname") {
			masterSetIdx = i
			masterSetCount++
		}
	}
	if pair1Count != 1 || pair2Count != 1 || masterSetCount != 1 {
		t.Errorf("%s: expected exactly 1 head DROP each for (vrf-c,ge-1), (vrf-c,ge-2), and {vrf-a,vrf-b} before first accept; got counts (%d, %d, %d)\nhead rules:\n%s",
			side, pair1Count, pair2Count, masterSetCount, strings.Join(head, "\n"))
		return
	}
	if !(pair1Idx < pair2Idx && pair2Idx < masterSetIdx) {
		t.Errorf("%s: expected canonical head DROP order (vrf-c,ge-1) < (vrf-c,ge-2) < {vrf-a,vrf-b}, got indices (%d, %d, %d)",
			side, pair1Idx, pair2Idx, masterSetIdx)
	}
}

func TestHostInputFenceOverlayCanonicalProperty(t *testing.T) {
	cfg := configPropertyHostInboundFixture()
	views := dpuserspace.BuildZoneHostInboundViews(cfg)

	unsorted := &xnft.HostInputFenceOverlay{
		MasterSet: []string{"vrf-b", "vrf-a", "vrf-b"},
		MasterSlavePairs: []xnft.HostInputFencePair{
			{Master: "vrf-c", Slave: "ge-2"},
			{Master: "vrf-c", Slave: "ge-1"},
			{Master: "vrf-c", Slave: "ge-2"},
		},
		Generation: 7,
		State:      "closed",
	}
	sorted := &xnft.HostInputFenceOverlay{
		MasterSet: []string{"vrf-a", "vrf-b"},
		MasterSlavePairs: []xnft.HostInputFencePair{
			{Master: "vrf-c", Slave: "ge-1"},
			{Master: "vrf-c", Slave: "ge-2"},
		},
		Generation: 7,
		State:      "closed",
	}

	gotUnsorted := buildHostInboundFilterPayloadWithOverlay(views, nil, nil, nil, nil, true, unsorted, nil, nil, dhcpBackstopLists{})
	gotSorted := buildHostInboundFilterPayloadWithOverlay(views, nil, nil, nil, nil, true, sorted, nil, nil, dhcpBackstopLists{})
	if gotUnsorted != gotSorted {
		t.Errorf("oracle overlay payload depends on input ordering or duplicates:\n--- unsorted ---\n%s\n--- sorted ---\n%s", gotUnsorted, gotSorted)
	}
	assertOverlayCanonicalProperty(t, "oracle-overlay", extractInputChainRules(gotUnsorted))
}

func configPropertyLo0FallbackFixture() *config.Config {
	cfg := &config.Config{}
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"lo0-v4": {
			Name: "lo0-v4",
			Terms: []*config.FirewallFilterTerm{
				{Name: "bare-port", DestinationPorts: []string{"22"}, Action: config.FilterActionAccept},
				{Name: "explicit-tcp", Protocols: []string{"tcp"}, DestinationPorts: []string{"443"}, Action: config.FilterActionAccept},
				{Name: "icmp-with-port", ICMPTypes: []int{8}, DestinationPorts: []string{"22"}, Action: config.FilterActionDiscard},
				{Name: "portless", SourceAddresses: []string{"10.0.0.0/8"}, Action: config.FilterActionAccept},
				{Name: "catch-all", Action: config.FilterActionDiscard},
			},
		},
	}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"lo0-v6": {
			Name: "lo0-v6",
			Terms: []*config.FirewallFilterTerm{
				{Name: "bare-port-v6", SourcePorts: []string{"53"}, Action: config.FilterActionAccept},
				{Name: "catch-all-v6", Action: config.FilterActionDiscard},
			},
		},
	}
	return cfg
}

func lineHasTCPUDPL4ProtoFallback(line string) bool {
	return containsAny(line, []string{
		"meta l4proto { 6, 17 }",
		"meta l4proto { 17, 6 }",
		"meta l4proto { tcp, udp }",
		"meta l4proto { udp, tcp }",
	})
}

func assertLo0PortFallbackProperty(t *testing.T, side string, rules []string) {
	t.Helper()
	var foundBareV4, foundBareV6, foundExplicitTCP, foundICMP, foundPortless bool
	for _, line := range rules {
		// Bare IPv4 destination-port 22 (no protocol) MUST carry tcp+udp l4proto guard.
		if strings.Contains(line, "meta nfproto ipv4") &&
			(strings.Contains(line, "th dport 22") || strings.Contains(line, "th dport ssh")) &&
			strings.HasSuffix(line, " accept") {
			if lineHasTCPUDPL4ProtoFallback(line) {
				foundBareV4 = true
			}
		}
		// Bare IPv6 source-port 53 (no protocol) MUST carry tcp+udp l4proto guard.
		if strings.Contains(line, "meta nfproto ipv6") &&
			(strings.Contains(line, "th sport 53") || strings.Contains(line, "th sport domain")) &&
			strings.HasSuffix(line, " accept") {
			if lineHasTCPUDPL4ProtoFallback(line) {
				foundBareV6 = true
			}
		}
		// Explicit `protocol tcp` + port 443 MUST stay TCP-only (never acquire udp/17).
		if strings.HasSuffix(line, " accept") && !strings.Contains(line, "17") && !strings.Contains(line, "udp") {
			rawTCP := containsAny(line, []string{"th dport 443", "th dport https"}) &&
				containsAny(line, []string{"meta l4proto 6", "meta l4proto tcp"})
			kernelTCP := containsAny(line, []string{"tcp dport 443", "tcp dport https"})
			if rawTCP || kernelTCP {
				foundExplicitTCP = true
			}
		}
		// ICMP term with port MUST NOT acquire tcp/udp fallback (would match nothing -> fail-open).
		if strings.Contains(line, "icmp type") && strings.HasSuffix(line, " drop") {
			if lineHasTCPUDPL4ProtoFallback(line) {
				t.Errorf("%s: ICMP term acquired tcp/udp fallback (matches nothing / fail-open): %s", side, line)
			}
			foundICMP = true
		}
		// Portless term MUST NOT acquire any meta l4proto predicate.
		if strings.Contains(line, "ip saddr 10.0.0.0/8") && strings.HasSuffix(line, " accept") {
			if strings.Contains(line, "meta l4proto") {
				t.Errorf("%s: portless term unexpectedly acquired meta l4proto: %s", side, line)
			}
			foundPortless = true
		}
	}
	if !foundBareV4 {
		t.Errorf("%s: bare IPv4 port term missing tcp+udp `meta l4proto` fallback guard\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
	if !foundBareV6 {
		t.Errorf("%s: bare IPv6 port term missing tcp+udp `meta l4proto` fallback guard\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
	if !foundExplicitTCP {
		t.Errorf("%s: explicit TCP port term missing TCP-only l4proto predicate\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
	if !foundICMP {
		t.Errorf("%s: ICMP term missing from rendered lo0 rules\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
	if !foundPortless {
		t.Errorf("%s: portless term missing from rendered lo0 rules\nrules:\n%s", side, strings.Join(rules, "\n"))
	}
}

func TestLo0PortFallbackPropertyFromConfig(t *testing.T) {
	cfg := configPropertyLo0FallbackFixture()
	payload := buildLo0FilterPayload(cfg, "lo0-v4", "lo0-v6")
	assertLo0PortFallbackProperty(t, "oracle-lo0", extractInputChainRules(payload))
}

// wgZoneIngressPropertyFixture constructs a multi-zone WireGuard host-inbound
// scenario covering BOTH a direct-ingress owner zone ("wan", ge-0-0-0 -> port
// 51820), a VRF-enslaved owner zone ("wg-vrf", vrf-wg / ge-wg-1 -> port 51821),
// and a non-owner zone ("dmz", ge-0-0-1 -> no WG port).
func wgZoneIngressPropertyFixture() (views []dpuserspace.ZoneHostInboundView, listenPorts []uint16, zonePorts map[string][]uint16) {
	views = []dpuserspace.ZoneHostInboundView{
		{
			Zone:           "wan",
			SystemServices: []string{"https"},
			V4Addrs:        []string{"198.51.100.1"},
			V6Addrs:        []string{"2001:db8:100::1"},
			IngressNetdevs: []string{"ge-0-0-0"},
		},
		{
			Zone:           "wg-vrf",
			SystemServices: []string{"ssh"},
			V4Addrs:        []string{"198.51.105.1"},
			V6Addrs:        []string{"2001:db8:105::1"},
			IngressNetdevs: []string{"vrf-wg"},
			IngressVRFScopes: []config.HostInboundVRFIngressScope{{
				Master: "vrf-wg",
				Slaves: []string{"ge-wg-1"},
			}},
		},
		{
			Zone:           "dmz",
			SystemServices: []string{"ssh"},
			V4Addrs:        []string{"198.51.101.1"},
			V6Addrs:        []string{"2001:db8:101::1"},
			IngressNetdevs: []string{"ge-0-0-1"},
		},
	}
	listenPorts = []uint16{51820, 51821}
	zonePorts = map[string][]uint16{
		"wan":    {51820},
		"wg-vrf": {51821},
	}
	return views, listenPorts, zonePorts
}

// assertWGZoneIngressSteadyProperty independently verifies (without calling
// xnft.HostInboundWGIngressByZone) that both direct-ingress and VRF-scoped
// WireGuard owner zones emit pre-reply mismatch DROPs and post-reply scoped
// ACCEPTs, while non-owner zones drop all WG listen ports unconditionally.
func assertWGZoneIngressSteadyProperty(t *testing.T, side string, rules []string) {
	t.Helper()
	replyIdx := findReplyAcceptIndex(rules)
	if replyIdx < 0 {
		t.Fatalf("%s: missing reply-direction accept anchor:\n%s", side, strings.Join(rules, "\n"))
	}
	preReply := rules[:replyIdx]
	postReply := rules[replyIdx+1:]

	for _, fam := range []struct {
		prefix  string
		wanAddr string
		vrfAddr string
		dmzAddr string
	}{
		{"ip daddr", "198.51.100.1", "198.51.105.1", "198.51.101.1"},
		{"ip6 daddr", "2001:db8:100::1", "2001:db8:105::1", "2001:db8:101::1"},
	} {
		// Direct owner zone "wan" (port 51820 on ge-0-0-0):
		//  - pre-reply mismatch drop: iifname != "ge-0-0-0" <fam> <wanAddr> udp dport 51820 ... drop
		//  - post-reply accept: iifname "ge-0-0-0" <fam> <wanAddr> udp dport 51820 accept
		foundWanMismatch := false
		for _, line := range preReply {
			if strings.Contains(line, `iifname != "ge-0-0-0"`) &&
				strings.Contains(line, fam.prefix+" "+fam.wanAddr) &&
				lineHasDport(line, "udp", 51820) &&
				strings.HasSuffix(line, " drop") {
				foundWanMismatch = true
				break
			}
		}
		if !foundWanMismatch {
			t.Errorf("%s: direct WG zone wan (%s) missing pre-reply iifname!=ge-0-0-0 mismatch DROP for udp/51820\npre-reply:\n%s",
				side, fam.prefix, strings.Join(preReply, "\n"))
		}
		foundWanAccept := false
		for _, line := range postReply {
			if strings.Contains(line, `iifname "ge-0-0-0"`) &&
				!strings.Contains(line, "iifname !=") &&
				strings.Contains(line, fam.prefix+" "+fam.wanAddr) &&
				lineHasDport(line, "udp", 51820) &&
				strings.HasSuffix(line, " accept") {
				foundWanAccept = true
				break
			}
		}
		if !foundWanAccept {
			t.Errorf("%s: direct WG zone wan (%s) missing post-reply scoped ACCEPT for udp/51820 on ge-0-0-0\npost-reply:\n%s",
				side, fam.prefix, strings.Join(postReply, "\n"))
		}

		// VRF owner zone "wg-vrf" (port 51821 on master vrf-wg, slave ge-wg-1):
		//  - pre-reply master mismatch drop: iifname != "vrf-wg" <fam> <vrfAddr> udp dport 51821 ... drop
		//  - pre-reply slave mismatch drop: iifname "vrf-wg" meta sdifname != "ge-wg-1" <fam> <vrfAddr> udp dport 51821 ... drop
		//  - post-reply VRF accept: iifname "vrf-wg" meta sdifname "ge-wg-1" <fam> <vrfAddr> udp dport 51821 accept
		foundVRFMasterMismatch, foundVRFSlaveMismatch := false, false
		for _, line := range preReply {
			if !strings.Contains(line, fam.prefix+" "+fam.vrfAddr) || !lineHasDport(line, "udp", 51821) || !strings.HasSuffix(line, " drop") {
				continue
			}
			if strings.Contains(line, `iifname != "vrf-wg"`) {
				foundVRFMasterMismatch = true
			}
			if strings.Contains(line, `iifname "vrf-wg"`) && strings.Contains(line, `meta sdifname != "ge-wg-1"`) {
				foundVRFSlaveMismatch = true
			}
		}
		if !foundVRFMasterMismatch || !foundVRFSlaveMismatch {
			t.Errorf("%s: VRF WG zone wg-vrf (%s) missing pre-reply mismatch DROPs (master=%v slave=%v)\npre-reply:\n%s",
				side, fam.prefix, foundVRFMasterMismatch, foundVRFSlaveMismatch, strings.Join(preReply, "\n"))
		}
		foundVRFAccept := false
		for _, line := range postReply {
			if strings.Contains(line, `iifname "vrf-wg"`) &&
				strings.Contains(line, `meta sdifname "ge-wg-1"`) &&
				!strings.Contains(line, "!=") &&
				strings.Contains(line, fam.prefix+" "+fam.vrfAddr) &&
				lineHasDport(line, "udp", 51821) &&
				strings.HasSuffix(line, " accept") {
				foundVRFAccept = true
				break
			}
		}
		if !foundVRFAccept {
			t.Errorf("%s: VRF WG zone wg-vrf (%s) missing post-reply VRF ACCEPT on (vrf-wg, ge-wg-1) for udp/51821\npost-reply:\n%s",
				side, fam.prefix, strings.Join(postReply, "\n"))
		}

		// Non-owner zone "dmz": unconditional pre-reply drop for both WG ports, no WG accept.
		foundDMZDrop := false
		for _, line := range preReply {
			if !strings.Contains(line, "iifname") &&
				strings.Contains(line, fam.prefix+" "+fam.dmzAddr) &&
				lineHasDport(line, "udp", 51820) &&
				lineHasDport(line, "udp", 51821) &&
				strings.HasSuffix(line, " drop") {
				foundDMZDrop = true
				break
			}
		}
		if !foundDMZDrop {
			t.Errorf("%s: non-owner zone dmz (%s) missing unconditional pre-reply WG DROP for {51820, 51821}\npre-reply:\n%s",
				side, fam.prefix, strings.Join(preReply, "\n"))
		}
		for _, line := range postReply {
			if strings.Contains(line, fam.prefix+" "+fam.dmzAddr) &&
				(lineHasDport(line, "udp", 51820) || lineHasDport(line, "udp", 51821)) &&
				strings.HasSuffix(line, " accept") {
				t.Errorf("%s: non-owner zone dmz (%s) unexpectedly accepted WG port: %s", side, fam.prefix, line)
			}
		}
	}
}

func assertWGZoneIngressFenceProperty(t *testing.T, side string, rules []string) {
	t.Helper()
	for _, fam := range []struct {
		prefix  string
		wanAddr string
		vrfAddr string
	}{
		{"ip daddr", "198.51.100.1", "198.51.105.1"},
		{"ip6 daddr", "2001:db8:100::1", "2001:db8:105::1"},
	} {
		foundWan, foundVRF := false, false
		for _, line := range rules {
			if !strings.HasSuffix(line, " accept") {
				continue
			}
			if strings.Contains(line, `iifname "ge-0-0-0"`) &&
				!strings.Contains(line, "!=") &&
				strings.Contains(line, fam.prefix+" "+fam.wanAddr) &&
				lineHasDport(line, "udp", 51820) {
				foundWan = true
			}
			if strings.Contains(line, `iifname "vrf-wg"`) &&
				strings.Contains(line, `meta sdifname "ge-wg-1"`) &&
				!strings.Contains(line, "!=") &&
				strings.Contains(line, fam.prefix+" "+fam.vrfAddr) &&
				lineHasDport(line, "udp", 51821) {
				foundVRF = true
			}
		}
		if !foundWan || !foundVRF {
			t.Errorf("%s: cold-boot fence (%s) missing WG ingress accepts (direct-wan=%v vrf-wg=%v)\nrules:\n%s",
				side, fam.prefix, foundWan, foundVRF, strings.Join(rules, "\n"))
		}
	}
}

func TestHostInboundWGIngressPropertyFromConfig(t *testing.T) {
	views, listenPorts, zonePorts := wgZoneIngressPropertyFixture()
	steadyPayload := buildHostInboundFilterPayload(views, nil, nil, nil, zonePorts, true)
	assertWGZoneIngressSteadyProperty(t, "oracle-wg-steady", extractInputChainRules(steadyPayload))

	fencePayload := buildHostInboundFencePayload(views, nil, nil, listenPorts, zonePorts, nil, nil, dhcpBackstopLists{})
	assertWGZoneIngressFenceProperty(t, "oracle-wg-fence", extractInputChainRules(fencePayload))
}
