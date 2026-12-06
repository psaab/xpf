package daemon

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #19292: daemon policy rename rematch (rematchRenamedV4 / rematchRenamedV6 /
// rematchRenamedMatch) and rollback session re-authorization
// (reauthorizePolicyCandidates) both delegate to policymatch.Match. Before
// #19292, expandBookNameWithMemo read only Address.Value, so a deny rule keyed
// on range-address, wildcard-address, or resolved dns-name evaluated as empty
// and fell through to a later broad permit, retaining/re-authorizing sessions
// the dataplane denies.

func compileAddressFormDaemonCfg19292(t *testing.T, permitName string, extra []string) *config.Config {
	t.Helper()
	lines := []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
		"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
		"set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
		"set security zones security-zone lan interfaces ge-0/0/0.0",
		"set security zones security-zone wan interfaces ge-0/0/1.0",
		"set security policies default-policy deny-all",
		"set security policies policy-rematch extensive",
		"set security address-book global address rng-v4 range-address 10.0.1.10 to 10.0.1.20",
		"set security address-book global address rng-v6 range-address 2001:db8:1::10 to 2001:db8:1::20",
		"set security address-book global address wc-v4 wildcard-address 10.0.1.64/255.255.255.240",
		"set security address-book global address dns-v4 dns-name deny-19292.example.test ipv4-only",
		"set security address-book global address-set deny-set address rng-v4",
		"set security address-book global address-set deny-set address wc-v4",
		"set security address-book global address-set deny-set address dns-v4",
		"set security address-book global address-set deny-set address rng-v6",
	}
	lines = append(lines, extra...)
	lines = append(lines,
		"set security policies from-zone lan to-zone wan policy "+permitName+" match source-address any",
		"set security policies from-zone lan to-zone wan policy "+permitName+" match destination-address any",
		"set security policies from-zone lan to-zone wan policy "+permitName+" match application any",
		"set security policies from-zone lan to-zone wan policy "+permitName+" then permit",
	)
	tr := &config.ConfigTree{}
	for _, l := range lines {
		p, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		if err := tr.SetPath(p); err != nil {
			t.Fatalf("setpath %q: %v", l, err)
		}
	}
	cfg, err := config.CompileConfig(tr)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	return cfg
}

func netPort19292(p uint16) uint16 {
	var raw [2]byte
	binary.BigEndian.PutUint16(raw[:], p)
	return binary.NativeEndian.Uint16(raw[:])
}

func TestPolicyRenameRematchHonorsAddressForms19292(t *testing.T) {
	restore := config.SeedDNSAnswerCacheForTest("deny-19292.example.test", "ipv4-only", []string{"10.0.1.99/32"})
	defer restore()

	denyBeforePermit := []string{
		"set security policies from-zone lan to-zone wan policy deny-forms match source-address deny-set",
		"set security policies from-zone lan to-zone wan policy deny-forms match destination-address any",
		"set security policies from-zone lan to-zone wan policy deny-forms match application any",
		"set security policies from-zone lan to-zone wan policy deny-forms then deny",
	}
	oldCfg := compileAddressFormDaemonCfg19292(t, "allow-old", nil)
	newCfg := compileAddressFormDaemonCfg19292(t, "allow-new", denyBeforePermit)
	binding := policyRenameBinding{
		sourceRuleID:        "lan->wan/allow-old",
		destinationRuleID:   "lan->wan/allow-new",
		sourceFromZone:      "lan",
		sourceToZone:        "wan",
		destinationFromZone: "lan",
		destinationToZone:   "wan",
	}

	v4Val := dataplane.SessionValue{
		IngressZone: uint16(config.StableZoneID("lan")),
		EgressZone:  uint16(config.StableZoneID("wan")),
	}
	v4Key := func(src string) dataplane.SessionKey {
		ip4 := net.ParseIP(src).To4()
		return dataplane.SessionKey{
			SrcIP:    [4]byte(ip4),
			DstIP:    [4]byte{10, 0, 2, 10},
			SrcPort:  netPort19292(40000),
			DstPort:  netPort19292(443),
			Protocol: 6,
		}
	}

	// Range-address, wildcard-address, and resolved dns-name sources must be
	// DENIED (not retained/rebound to allow-new) on both BPF V4 and helper JSON paths.
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"range-address v4", "10.0.1.15"},
		{"wildcard-address v4", "10.0.1.70"},
		{"resolved dns-name v4", "10.0.1.99"},
	} {
		if rec, permitted := rematchRenamedV4(oldCfg, newCfg, binding, v4Key(tc.src), v4Val); permitted {
			t.Fatalf("%s (%s): BPF v4 rename rematch bypassed deny-forms and retained under %+v", tc.name, tc.src, rec)
		}
		match := dpuserspace.SessionPolicyMatch{
			AddrFamily: 4,
			Tuple: dpuserspace.SessionPolicyTuple{
				AddrFamily: 4, Protocol: 6, SrcIP: tc.src, DstIP: "10.0.2.10", SrcPort: 40000, DstPort: 443,
			},
			IngressZoneID: config.StableZoneID("lan"),
			EgressZoneID:  config.StableZoneID("wan"),
		}
		if rec, permitted := rematchRenamedMatch(oldCfg, newCfg, binding, match); permitted {
			t.Fatalf("%s (%s): helper rename rematch bypassed deny-forms and retained under %+v", tc.name, tc.src, rec)
		}
	}

	// Control: IPv4 source outside all three forms is still retained under allow-new.
	if rec, permitted := rematchRenamedV4(oldCfg, newCfg, binding, v4Key("10.0.1.250"), v4Val); !permitted || rec.RuleID != "lan->wan/allow-new" {
		t.Fatalf("v4 control outside deny-forms must rebind to allow-new, got permitted=%v rec=%+v", permitted, rec)
	}

	// IPv6 range-address deny on V6 rematch + control outside range.
	v6Val := dataplane.SessionValueV6{
		IngressZone: uint16(config.StableZoneID("lan")),
		EgressZone:  uint16(config.StableZoneID("wan")),
	}
	v6Key := func(src string) dataplane.SessionKeyV6 {
		return dataplane.SessionKeyV6{
			SrcIP:    [16]byte(net.ParseIP(src).To16()),
			DstIP:    [16]byte(net.ParseIP("2001:db8:2::10").To16()),
			SrcPort:  netPort19292(40000),
			DstPort:  netPort19292(443),
			Protocol: 6,
		}
	}
	if rec, permitted := rematchRenamedV6(oldCfg, newCfg, binding, v6Key("2001:db8:1::15"), v6Val); permitted {
		t.Fatalf("v6 range-address rename rematch bypassed deny-forms and retained under %+v", rec)
	}
	if rec, permitted := rematchRenamedV6(oldCfg, newCfg, binding, v6Key("2001:db8:1::99"), v6Val); !permitted || rec.RuleID != "lan->wan/allow-new" {
		t.Fatalf("v6 control outside deny-forms must rebind to allow-new, got permitted=%v rec=%+v", permitted, rec)
	}
}

func TestRollbackReauthorizeHonorsAddressForms19292(t *testing.T) {
	restore := config.SeedDNSAnswerCacheForTest("deny-19292.example.test", "ipv4-only", []string{"10.0.1.99/32"})
	defer restore()

	restored := compileAddressFormDaemonCfg19292(t, "allow-broad", []string{
		"set security policies from-zone lan to-zone wan policy deny-forms match source-address deny-set",
		"set security policies from-zone lan to-zone wan policy deny-forms match destination-address any",
		"set security policies from-zone lan to-zone wan policy deny-forms match application any",
		"set security policies from-zone lan to-zone wan policy deny-forms then deny",
	})

	mkCapture := func(family uint8, src, dst string, sid uint64) *policyInvalidationCapture {
		match := dpuserspace.SessionPolicyMatch{
			AddrFamily: family,
			Tuple: dpuserspace.SessionPolicyTuple{
				AddrFamily: family, Protocol: 6, SrcIP: src, DstIP: dst, SrcPort: 50000, DstPort: 443,
			},
			ExpectedRTFlowSessionID: sid,
			IngressZoneID:           config.StableZoneID("lan"),
			EgressZoneID:            config.StableZoneID("wan"),
		}
		cap := &policyInvalidationCapture{
			candidateRuleIDs: map[policyInvalidationMatchIdentity]string{
				policyInvalidationMatchID(match): "lan->wan/allow-broad",
			},
		}
		cap.deleted.policy = append(cap.deleted.policy, match)
		return cap
	}

	d := &Daemon{}
	for _, tc := range []struct {
		name          string
		family        uint8
		src, dst      string
		wantPermitted bool
	}{
		{"range-address v4 deny keeps candidate", 4, "10.0.1.10", "10.0.2.10", false},
		{"wildcard-address v4 deny keeps candidate", 4, "10.0.1.79", "10.0.2.10", false},
		{"resolved dns-name v4 deny keeps candidate", 4, "10.0.1.99", "10.0.2.10", false},
		{"range-address v6 deny keeps candidate", 6, "2001:db8:1::20", "2001:db8:2::10", false},
		{"v4 control outside deny discharges", 4, "10.0.1.250", "10.0.2.10", true},
		{"v6 control outside deny discharges", 6, "2001:db8:1::99", "2001:db8:2::10", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kept, permitted := d.reauthorizePolicyCandidates(mkCapture(tc.family, tc.src, tc.dst, 19292), restored, false)
			if tc.wantPermitted {
				if permitted == nil || permitted.candidateCount() != 1 || kept.candidateCount() != 0 {
					t.Fatalf("control candidate must be discharged, got kept=%d permitted=%v", kept.candidateCount(), permitted)
				}
				return
			}
			if permitted != nil || kept.candidateCount() != 1 {
				t.Fatalf("#19292 fail-open: candidate blocked by %s was wrongly re-authorized/discharged: kept=%d permitted=%v",
					tc.name, kept.candidateCount(), permitted)
			}
		})
	}
}

// #19293: daemon policy rename rematch and rollback session re-authorization
// must fail closed when a preceding deny or excluded-permit rule is quarantined
// under #17722 (unavailable DNS), while preserving sibling flows outside the
// quarantined rule's remaining constraints.
func TestPolicyRenameAndRollbackHonorsDNSQuarantine19293(t *testing.T) {
	mkCfg := func(permitName string, withQuarantined bool) *config.Config {
		ab := &config.AddressBook{
			Addresses: map[string]*config.Address{
				"cold-dns": {Name: "cold-dns", DNSName: "cold-daemon-19293.example.invalid", DNSUnresolved: true},
				"dst-deny": {Name: "dst-deny", Value: "10.0.2.20/32"},
				"dst-exc":  {Name: "dst-exc", Value: "10.0.2.50/32"},
			},
		}
		var pols []*config.Policy
		if withQuarantined {
			pols = append(pols,
				&config.Policy{
					Name:   "deny-cold",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"cold-dns"},
						DestinationAddresses: []string{"dst-deny"},
						Applications:         []string{"any"},
					},
				},
				&config.Policy{
					Name:   "permit-cold-exc",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:       []string{"cold-dns"},
						SourceAddressExcluded: true,
						DestinationAddresses:  []string{"dst-exc"},
						Applications:          []string{"any"},
					},
				},
			)
		}
		pols = append(pols, &config.Policy{
			Name:   permitName,
			Action: config.PolicyPermit,
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
			},
		})
		return &config.Config{
			Security: config.SecurityConfig{
				DefaultPolicy:          config.PolicyDeny,
				PolicyRematchExtensive: true,
				AddressBook:            ab,
				Zones: map[string]*config.ZoneConfig{
					"lan": {Name: "lan"},
					"wan": {Name: "wan"},
				},
				Policies: []*config.ZonePairPolicies{
					{FromZone: "lan", ToZone: "wan", Policies: pols},
				},
			},
		}
	}

	oldCfg := mkCfg("allow-old", false)
	newCfg := mkCfg("allow-new", true)
	binding := policyRenameBinding{
		sourceRuleID:        "lan->wan/allow-old",
		destinationRuleID:   "lan->wan/allow-new",
		sourceFromZone:      "lan",
		sourceToZone:        "wan",
		destinationFromZone: "lan",
		destinationToZone:   "wan",
	}
	v4Val := dataplane.SessionValue{
		IngressZone: uint16(config.StableZoneID("lan")),
		EgressZone:  uint16(config.StableZoneID("wan")),
	}
	mkV4Key := func(dst string) dataplane.SessionKey {
		return dataplane.SessionKey{
			SrcIP:    [4]byte{10, 0, 1, 5},
			DstIP:    [4]byte(net.ParseIP(dst).To4()),
			SrcPort:  netPort19292(40000),
			DstPort:  netPort19292(443),
			Protocol: 6,
		}
	}
	mkMatch := func(dst string) dpuserspace.SessionPolicyMatch {
		return dpuserspace.SessionPolicyMatch{
			AddrFamily: 4,
			Tuple: dpuserspace.SessionPolicyTuple{
				AddrFamily: 4, Protocol: 6, SrcIP: "10.0.1.5", DstIP: dst, SrcPort: 40000, DstPort: 443,
			},
			ExpectedRTFlowSessionID: 19293,
			IngressZoneID:           config.StableZoneID("lan"),
			EgressZoneID:            config.StableZoneID("wan"),
		}
	}

	// Rename rematch: quarantined deny-cold and permit-cold-exc must block retention.
	for _, dst := range []string{"10.0.2.20", "10.0.2.50"} {
		if rec, permitted := rematchRenamedV4(oldCfg, newCfg, binding, mkV4Key(dst), v4Val); permitted {
			t.Fatalf("#19293 fail-open: BPF rename rematch bypassed DNS quarantine for dst %s -> %+v", dst, rec)
		}
		if rec, permitted := rematchRenamedMatch(oldCfg, newCfg, binding, mkMatch(dst)); permitted {
			t.Fatalf("#19293 fail-open: helper rename rematch bypassed DNS quarantine for dst %s -> %+v", dst, rec)
		}
	}
	// Control outside preserved destination constraints still rebinds.
	if rec, permitted := rematchRenamedMatch(oldCfg, newCfg, binding, mkMatch("10.0.2.99")); !permitted || rec.RuleID != "lan->wan/allow-new" {
		t.Fatalf("sibling flow outside quarantined dst must rebind to allow-new, got permitted=%v rec=%+v", permitted, rec)
	}

	// Rollback re-authorization: quarantined rules must keep candidates as deletion debt.
	d := &Daemon{}
	for _, tc := range []struct {
		dst           string
		wantPermitted bool
	}{
		{"10.0.2.20", false},
		{"10.0.2.50", false},
		{"10.0.2.99", true},
	} {
		match := mkMatch(tc.dst)
		cap := &policyInvalidationCapture{
			candidateRuleIDs: map[policyInvalidationMatchIdentity]string{
				policyInvalidationMatchID(match): "lan->wan/allow-new",
			},
		}
		cap.deleted.policy = append(cap.deleted.policy, match)
		kept, permitted := d.reauthorizePolicyCandidates(cap, newCfg, false)
		if tc.wantPermitted {
			if permitted == nil || permitted.candidateCount() != 1 || kept.candidateCount() != 0 {
				t.Fatalf("control dst %s must discharge, got kept=%d permitted=%v", tc.dst, kept.candidateCount(), permitted)
			}
		} else if permitted != nil || kept.candidateCount() != 1 {
			t.Fatalf("#19293 fail-open: rollback discharged DNS-quarantined dst %s: kept=%d permitted=%v", tc.dst, kept.candidateCount(), permitted)
		}
	}
}
