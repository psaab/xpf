package nftables

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// HostInboundScreenFloodMeterSize caps entries in each per-source meter.
const HostInboundScreenFloodMeterSize = 65536

// HostInboundScreenFloodMeterTimeout expires idle per-source and aggregate buckets.
const HostInboundScreenFloodMeterTimeout = time.Minute

// Keep the coarse zone ceiling aligned with userspace-dp/src/screen/zone.rs:
// per-destination UDP/ICMP limits are followed by an 8x zone-saturation cap.
const hostInboundScreenFloodSecondaryCeilingMultiplier uint32 = 8

// hostInboundScreenFloodExemptICMPv4Types are mandatory ICMPv4 error/PMTUD
// types (destination-unreachable=3, time-exceeded=11, parameter-problem=12)
// excluded from host-inbound ICMP flood metering so echo-request floods cannot
// starve PMTUD or error delivery (#19216).
var hostInboundScreenFloodExemptICMPv4Types = []uint8{3, 11, 12}

// hostInboundScreenFloodExemptICMPv6Types are mandatory ICMPv6 error/PMTUD
// types (1-4) and Neighbor Discovery types (RS/RA/NS/NA: 133-136) excluded from
// host-inbound ICMPv6 flood metering so echo-request floods cannot starve NUD
// or PMTUD (#19216). Redirect (137) stays subject to flood metering.
var hostInboundScreenFloodExemptICMPv6Types = []uint8{1, 2, 3, 4, 133, 134, 135, 136}

// HostInboundScreenFloodRule is one normalized per-zone, per-family flood
// screen. UDP and ICMP use per-source meters at their configured thresholds.
// SYN uses its configured zone attack threshold and optional source threshold.
type HostInboundScreenFloodRule struct {
	Zone               string
	Family             string // "ip" or "ip6"
	Protocol           string // "udp", "icmp", "icmpv6", or "tcp-syn"
	AggregateThreshold uint32
	SourceThreshold    uint32
	IngressNetdevs     []string
	IngressVRFScopes   []config.HostInboundVRFIngressScope
	Addresses          []string // residual destination fallback for views lacking ingress scope
	AlarmWithoutDrop   bool
}

// HostInboundScreenFloodPhase selects a rule placement without copying screen
// profiles: reply-direction screens precede the reply accept, original ICMP
// screens precede mandatory ICMP accepts, and other original screens remain
// after the fine junos-host policy.
type HostInboundScreenFloodPhase uint8

const (
	HostInboundScreenFloodReplyDirection HostInboundScreenFloodPhase = iota
	HostInboundScreenFloodOriginal
	HostInboundScreenFloodOriginalICMP
	HostInboundScreenFloodOriginalNonICMP
)

// HostInboundScreenFloodRules coalesces per-interface host-inbound views into
// one screen budget per zone and address family. Ingress device scopes cover
// unambiguous views; Addresses retains the destination fallback for views
// without a usable ingress scope, including withheld ingress-deny addresses.
func HostInboundScreenFloodRules(views []HostInboundZoneView) []HostInboundScreenFloodRule {
	type zoneFlood struct {
		v4, v6, ingress, fallbackV4, fallbackV6 map[string]struct{}
		vrfIngress                              map[string]map[string]struct{}
		icmp, udp, syn, synSource               uint32
		profileSet, alarmWithoutDrop            bool
	}
	zones := make(map[string]*zoneFlood)
	for _, view := range views {
		z := zones[view.Zone]
		if z == nil {
			z = &zoneFlood{
				v4: make(map[string]struct{}), v6: make(map[string]struct{}),
				ingress:    make(map[string]struct{}),
				fallbackV4: make(map[string]struct{}), fallbackV6: make(map[string]struct{}),
				vrfIngress: make(map[string]map[string]struct{}),
			}
			zones[view.Zone] = z
		}
		for _, addr := range view.V4Addrs {
			z.v4[addr] = struct{}{}
		}
		for _, addr := range view.V6Addrs {
			z.v6[addr] = struct{}{}
		}
		for _, addr := range view.IngressDenyV4 {
			z.v4[addr] = struct{}{}
		}
		for _, addr := range view.IngressDenyV6 {
			z.v6[addr] = struct{}{}
		}
		direct := hostInboundDirectIngressNetdevs(view)
		for _, name := range direct {
			z.ingress[name] = struct{}{}
		}
		hasVRFScope := false
		for _, scope := range view.IngressVRFScopes {
			if scope.Master == "" || len(scope.Slaves) == 0 {
				continue
			}
			if z.vrfIngress[scope.Master] == nil {
				z.vrfIngress[scope.Master] = make(map[string]struct{}, len(scope.Slaves))
			}
			for _, slave := range scope.Slaves {
				if slave != "" {
					z.vrfIngress[scope.Master][slave] = struct{}{}
					hasVRFScope = true
				}
			}
		}
		if len(direct) == 0 && !hasVRFScope {
			for _, addr := range view.V4Addrs {
				z.fallbackV4[addr] = struct{}{}
			}
			for _, addr := range view.V6Addrs {
				z.fallbackV6[addr] = struct{}{}
			}
			for _, addr := range view.IngressDenyV4 {
				z.fallbackV4[addr] = struct{}{}
			}
			for _, addr := range view.IngressDenyV6 {
				z.fallbackV6[addr] = struct{}{}
			}
		}

		active := view.ICMPFloodThreshold > 0 || view.UDPFloodThreshold > 0 ||
			view.SYNFloodThreshold > 0 || view.SYNFloodSrcThreshold > 0
		if active {
			if !z.profileSet {
				z.alarmWithoutDrop = view.AlarmWithoutDrop
				z.profileSet = true
			} else {
				z.alarmWithoutDrop = z.alarmWithoutDrop && view.AlarmWithoutDrop
			}
			z.icmp = lowerNonZero(z.icmp, view.ICMPFloodThreshold)
			z.udp = lowerNonZero(z.udp, view.UDPFloodThreshold)
			z.syn = lowerNonZero(z.syn, view.SYNFloodThreshold)
			z.synSource = lowerNonZero(z.synSource, view.SYNFloodSrcThreshold)
		}
	}

	zoneNames := make([]string, 0, len(zones))
	for name := range zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)

	var out []HostInboundScreenFloodRule
	for _, zoneName := range zoneNames {
		z := zones[zoneName]
		ingress := sortedKeys(z.ingress)
		for _, family := range []string{"ip", "ip6"} {
			addresses := sortedKeys(z.fallbackV4)
			if family == "ip6" {
				addresses = sortedKeys(z.fallbackV6)
			}
			if len(ingress) == 0 && len(z.vrfIngress) == 0 {
				addresses = sortedKeys(z.v4)
				if family == "ip6" {
					addresses = sortedKeys(z.v6)
				}
			}
			if len(ingress) == 0 && len(z.vrfIngress) == 0 && len(addresses) == 0 {
				continue
			}
			appendRule := func(protocol string, aggregateThreshold, sourceThreshold uint32) {
				if aggregateThreshold == 0 && sourceThreshold == 0 {
					return
				}
				out = append(out, HostInboundScreenFloodRule{
					Zone: zoneName, Family: family, Protocol: protocol,
					AggregateThreshold: aggregateThreshold, SourceThreshold: sourceThreshold,
					IngressNetdevs: ingress, IngressVRFScopes: sortedScreenVRFScopes(z.vrfIngress),
					Addresses: addresses, AlarmWithoutDrop: z.alarmWithoutDrop,
				})
			}
			appendRule("udp", screenFloodSaturatingMultiply(z.udp, hostInboundScreenFloodSecondaryCeilingMultiplier), z.udp)
			if family == "ip" {
				appendRule("icmp", screenFloodSaturatingMultiply(z.icmp, hostInboundScreenFloodSecondaryCeilingMultiplier), z.icmp)
			} else {
				appendRule("icmpv6", screenFloodSaturatingMultiply(z.icmp, hostInboundScreenFloodSecondaryCeilingMultiplier), z.icmp)
			}
			appendRule("tcp-syn", z.syn, z.synSource)
		}
	}
	return out
}

func sortedScreenVRFScopes(scopes map[string]map[string]struct{}) []config.HostInboundVRFIngressScope {
	masters := make([]string, 0, len(scopes))
	for master := range scopes {
		masters = append(masters, master)
	}
	sort.Strings(masters)
	out := make([]config.HostInboundVRFIngressScope, 0, len(masters))
	for _, master := range masters {
		slaves := make([]string, 0, len(scopes[master]))
		for slave := range scopes[master] {
			slaves = append(slaves, slave)
		}
		sort.Strings(slaves)
		if len(slaves) > 0 {
			out = append(out, config.HostInboundVRFIngressScope{Master: master, Slaves: slaves})
		}
	}
	return out
}

// HostInboundScreenFloodSetName identifies the bounded dynamic source-meter set
// for one normalized screen rule and direction phase (reply vs original).
func HostInboundScreenFloodSetName(rule HostInboundScreenFloodRule, reply bool) string {
	scope := "source"
	if reply {
		scope = "reply-source"
	}
	return hostInboundScreenFloodName("xpf_his_s_", rule, scope)
}

// HostInboundScreenFloodAggregateSetName identifies the single-key dynamic
// aggregate meter for one normalized screen rule and direction phase. Separate
// reply and original sets prevent an original-direction flood from draining
// firewall-originated reply buckets (#19216).
func HostInboundScreenFloodAggregateSetName(rule HostInboundScreenFloodRule, reply bool) string {
	scope := "aggregate"
	if reply {
		scope = "reply-aggregate"
	}
	return hostInboundScreenFloodName("xpf_his_a_", rule, scope)
}

// HostInboundScreenFloodCounterName identifies either the aggregate or
// per-source over-threshold counter for one normalized screen rule.
func HostInboundScreenFloodCounterName(rule HostInboundScreenFloodRule, source bool) string {
	scope := "aggregate"
	if source {
		scope = "source"
	}
	return hostInboundScreenFloodName("xpf_his_c_", rule, scope)
}

// HostInboundScreenFloodAlarmPrefix labels a rate-limited kernel log record
// with its protocol, family, and stable counter identity.
func HostInboundScreenFloodAlarmPrefix(rule HostInboundScreenFloodRule, source bool) string {
	return "xpf screen flood " + rule.Protocol + "/" + rule.Family + " " + HostInboundScreenFloodCounterName(rule, source) + ": "
}

func hostInboundScreenFloodName(prefix string, rule HostInboundScreenFloodRule, scope string) string {
	key := rule.Zone + "\x00" + rule.Family + "\x00" + rule.Protocol + "\x00" + scope
	sum := sha256.Sum256([]byte(key))
	return prefix + hex.EncodeToString(sum[:12])
}

func lowerNonZero(current, next uint32) uint32 {
	if next == 0 || (current != 0 && current <= next) {
		return current
	}
	return next
}

func screenFloodSaturatingMultiply(value, multiplier uint32) uint32 {
	if multiplier != 0 && value > ^uint32(0)/multiplier {
		return ^uint32(0)
	}
	return value * multiplier
}

func sortedKeys(set map[string]struct{}) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
