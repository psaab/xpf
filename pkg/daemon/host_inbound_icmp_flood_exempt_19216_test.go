package daemon

import (
	"regexp"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #19216: text oracle parity test for host-inbound ICMP/ICMPv6 flood metering.
// Verifies:
//   - ICMPv4 flood rules exempt {3, 11, 12} (dest-unreach/PMTUD, time-exceeded, param-problem).
//   - ICMPv6 flood rules exempt {1, 2, 3, 4, 133, 134, 135, 136} (errors/PMTUD + ND).
//   - Reply-direction and original-direction flood rules use strictly distinct
//     dynamic meter sets (@xpf_his_s_* / @xpf_his_a_*), and every referenced set
//     is declared in the table.
func TestHostInboundICMPFloodExemptsNDAndPMTUDAndSplitsReplySetsText19216(t *testing.T) {
	views := []dpuserspace.ZoneHostInboundView{
		{
			Zone:                 "wan",
			SystemServices:       []string{"ping"},
			V4Addrs:              []string{"192.0.2.10"},
			V6Addrs:              []string{"2001:db8:9216::10"},
			IngressNetdevs:       []string{"ge-0-0-0"},
			ICMPFloodThreshold:   10,
			UDPFloodThreshold:    20,
			SYNFloodThreshold:    50,
			SYNFloodSrcThreshold: 5,
		},
		{
			Zone:               "vrfzone",
			SystemServices:     []string{"ping"},
			V4Addrs:            []string{"192.0.2.20"},
			V6Addrs:            []string{"2001:db8:9216:2::20"},
			ICMPFloodThreshold: 15,
			IngressVRFScopes: []config.HostInboundVRFIngressScope{{
				Master: "vrf-red",
				Slaves: []string{"ge-0-0-1"},
			}},
		},
	}

	updateSetRe := regexp.MustCompile(`update @(xpf_his_[sa]_[0-9a-f]+)`)
	counterRe := regexp.MustCompile(`counter name "(xpf_his_c_[0-9a-f]+)"`)
	declSetRe := regexp.MustCompile(`^\s*set (xpf_his_[sa]_[0-9a-f]+) \{`)

	for _, tc := range []struct {
		name     string
		programs []dpuserspace.JunosHostProgram
	}{
		{name: "plain"},
		{
			name: "junos-host",
			programs: []dpuserspace.JunosHostProgram{{
				Zone:           "wan",
				IngressIfnames: []string{"ge-0-0-0"},
				RulesV6: []config.JunosHostDenyRule{
					{Family: "ip6", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop},
				},
			}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := buildHostInboundFilterPayload(views, nil, nil, tc.programs, nil, true)
			declared := make(map[string]bool)
			for _, line := range strings.Split(payload, "\n") {
				if m := declSetRe.FindStringSubmatch(line); m != nil {
					declared[m[1]] = true
				}
			}

			type dirSets struct {
				reply map[string]struct{}
				orig  map[string]struct{}
			}
			byCounter := make(map[string]*dirSets)
			var v4ICMPCount, v6ICMPCount int

			for _, line := range strings.Split(payload, "\n") {
				sm := updateSetRe.FindStringSubmatch(line)
				if sm == nil {
					continue
				}
				setName := sm[1]
				if !declared[setName] {
					t.Errorf("rule references undeclared flood set %q: %s", setName, line)
				}
				cm := counterRe.FindStringSubmatch(line)
				if cm == nil {
					t.Errorf("flood rule missing counter name: %s", line)
					continue
				}
				counterName := cm[1]
				isReply := strings.Contains(line, "ct state established,related ct direction reply")
				ds := byCounter[counterName]
				if ds == nil {
					ds = &dirSets{reply: map[string]struct{}{}, orig: map[string]struct{}{}}
					byCounter[counterName] = ds
				}
				if isReply {
					ds.reply[setName] = struct{}{}
				} else {
					ds.orig[setName] = struct{}{}
				}

				if strings.Contains(line, "meta l4proto 1 ") {
					t.Errorf("ICMPv4 flood rule still matches unfiltered meta l4proto 1: %s", line)
				}
				if strings.Contains(line, "meta l4proto 58 ") {
					t.Errorf("ICMPv6 flood rule still matches unfiltered meta l4proto 58: %s", line)
				}
				if strings.Contains(line, "icmp type != { 3, 11, 12 }") {
					v4ICMPCount++
				}
				if strings.Contains(line, "icmpv6 type != { 1, 2, 3, 4, 133, 134, 135, 136 }") {
					v6ICMPCount++
				}
			}

			// 2 zones x 2 directions x 2 meters (source+aggregate) = 8 per family.
			if v4ICMPCount != 8 || v6ICMPCount != 8 {
				t.Fatalf("filtered ICMP flood rule counts v4=%d v6=%d, want 8/8:\n%s", v4ICMPCount, v6ICMPCount, payload)
			}

			for counterName, ds := range byCounter {
				if len(ds.reply) != 1 || len(ds.orig) != 1 {
					t.Errorf("counter %q sets reply=%v orig=%v, want 1 per direction", counterName, ds.reply, ds.orig)
					continue
				}
				for rs := range ds.reply {
					if _, shared := ds.orig[rs]; shared {
						t.Errorf("counter %q shares flood set %q across reply and original directions", counterName, rs)
					}
				}
			}
		})
	}
}
