package nftables

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// #18728: the netlink lo0 builder ends each flagged family with the Junos
// implicit final discard: nfproto guard, iifname exemption, named counter,
// drop. The daemon parity test (TestNftNetlinkParity) proves it equals the
// text oracle against a real kernel; these cells pin its structure without
// one.

func implicitRule18728(t *testing.T, p *nlPlan) []expr.Any {
	t.Helper()
	for _, r := range p.rules {
		for _, e := range r {
			if o, ok := e.(*expr.Objref); ok && strings.HasPrefix(o.Name, lo0ImplicitDiscardCounterPrefix) {
				return r
			}
		}
	}
	t.Fatalf("no implicit-discard rule in the plan:\n%s", canonRules(p))
	return nil
}

func TestLo0NetlinkImplicitDiscardRule18728(t *testing.T) {
	p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{
		NoIPv6RejectZeroHopLimit: true,
		V4Terms: []Lo0FilterTerm{{
			Name: "ssh", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: "accept",
		}},
		ImplicitDiscardV4:            true,
		ImplicitDiscardExemptNetdevs: []string{"lo", "em0"},
	})
	if p.err != nil {
		t.Fatalf("build: %v", p.err)
	}
	if len(p.rules) != 2 {
		t.Fatalf("want the ssh accept then the implicit drop (2 rules), got %d:\n%s", len(p.rules), canonRules(p))
	}
	if !reflect.DeepEqual(p.counters, []string{"xpflo0implicit_inet"}) {
		t.Fatalf("declared counters = %v, want only the implicit one", p.counters)
	}
	r := implicitRule18728(t, p)
	if !reflect.DeepEqual(r, p.rules[1]) {
		t.Fatalf("the implicit drop must be the LAST v4 rule:\n%s", canonRules(p))
	}
	canon := canonRule(p, r)
	var nfproto, drop bool
	exemptKeys := map[expr.MetaKey]bool{}
	for i, e := range r {
		switch x := e.(type) {
		case *expr.Meta:
			if x.Key == expr.MetaKeyNFPROTO && i+1 < len(r) {
				if c, ok := r[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && len(c.Data) == 1 && c.Data[0] == unix.NFPROTO_IPV4 {
					nfproto = true
				}
			}
			if i+1 < len(r) {
				if l, ok := r[i+1].(*expr.Lookup); ok && l.Invert {
					exemptKeys[x.Key] = true
				}
			}
		case *expr.Verdict:
			drop = x.Kind == expr.VerdictDrop
		}
	}
	// #18728 incident: the exemption must be matched on iifname AND on
	// sdifname (a VRF slave shows the VRF master as iifname).
	if !nfproto || !exemptKeys[expr.MetaKeyIIFNAME] || !exemptKeys[expr.MetaKey(metaKeySDIFNAME)] || !drop {
		t.Fatalf("implicit rule must be `meta nfproto ipv4 iifname != {lo, em0} meta sdifname != {lo, em0} counter drop`; nfproto=%v exempt-keys=%v drop=%v\n%s",
			nfproto, exemptKeys, drop, canon)
	}
	// canonRule renders set elements as hex of the 16-byte ifname.
	for _, name := range []string{"lo", "em0"} {
		if !strings.Contains(canon, hex.EncodeToString(ifname16(name))) {
			t.Errorf("exemption set lacks %q: %s", name, canon)
		}
	}
}

// Single-name exemption ("lo" on a standalone node) uses the != compare.
func TestLo0NetlinkImplicitDiscardSingleExemption18728(t *testing.T) {
	p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{
		NoIPv6RejectZeroHopLimit:     true,
		ImplicitDiscardV6:            true,
		ImplicitDiscardExemptNetdevs: []string{"lo"},
	})
	if p.err != nil {
		t.Fatalf("build: %v", p.err)
	}
	if len(p.rules) != 1 {
		t.Fatalf("an empty v6 filter renders exactly its implicit drop; got %d:\n%s", len(p.rules), canonRules(p))
	}
	r := implicitRule18728(t, p)
	neq := false
	for _, e := range r {
		if c, ok := e.(*expr.Cmp); ok && c.Op == expr.CmpOpNeq && strings.HasPrefix(string(c.Data), "lo\x00") {
			neq = true
		}
	}
	if !neq {
		t.Fatalf("single exemption must render `iifname != \"lo\"`: %s", canonRule(p, r))
	}
	if !reflect.DeepEqual(p.counters, []string{"xpflo0implicit_inet6"}) {
		t.Fatalf("declared counters = %v", p.counters)
	}
}

// An empty exemption list would render an UNSCOPED drop, which takes loopback
// with it; the builder refuses the plan instead.
func TestLo0NetlinkImplicitDiscardRefusesUnscopedDrop18728(t *testing.T) {
	p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{NoIPv6RejectZeroHopLimit: true, ImplicitDiscardV4: true})
	if p.err == nil {
		t.Fatalf("an implicit discard with no exemption must fail the plan; rules:\n%s", canonRules(p))
	}
}

// No flag, no rule: a catch-all filter's spec renders only its own terms.
func TestLo0NetlinkNoImplicitDiscardWithoutFlag18728(t *testing.T) {
	p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{
		NoIPv6RejectZeroHopLimit:     true,
		V4Terms:                      []Lo0FilterTerm{{Name: "default", Action: "accept"}},
		ImplicitDiscardExemptNetdevs: []string{"lo"},
	})
	if p.err != nil || len(p.rules) != 1 || len(p.counters) != 0 {
		t.Fatalf("catch-all spec: err=%v rules=%d counters=%v\n%s", p.err, len(p.rules), p.counters, canonRules(p))
	}
}

func TestLo0ImplicitDiscardCounterNames18728(t *testing.T) {
	for _, fam := range []string{"inet", "inet6"} {
		name := Lo0ImplicitDiscardCounterName(fam)
		got, ok := ParseLo0ImplicitDiscardCounterName(name)
		if !ok || got != fam {
			t.Fatalf("round trip %q -> %q ok=%v", name, got, ok)
		}
		// Never readable as an operator `then count` counter.
		if c, ok := ParseLo0CounterName(name); ok {
			t.Fatalf("implicit counter %q parsed as operator counter %q", name, c)
		}
	}
	// No operator count name can produce an implicit counter object.
	if _, ok := ParseLo0ImplicitDiscardCounterName(Lo0CounterName("implicit_inet")); ok {
		t.Fatal("an operator counter named implicit_inet must not parse as the implicit counter")
	}
	for _, bad := range []string{"xpflo0implicit_", "xpflo0implicit_inet4", "xpflo0_implicit_inet"} {
		if _, ok := ParseLo0ImplicitDiscardCounterName(bad); ok {
			t.Errorf("%q must not parse as an implicit counter", bad)
		}
	}
}

// Fail closed (#18728 incident): an exemption with an empty name, or one
// missing a required control/fabric netdev, refuses the whole plan.
func TestLo0NetlinkImplicitDiscardRefusesInvalidExemption18728(t *testing.T) {
	for _, tc := range []struct {
		name     string
		exempt   []string
		required []string
	}{
		{"empty name", []string{"lo", ""}, []string{"lo"}},
		{"missing control link", []string{"lo", "fab1"}, []string{"lo", "em0", "fab1"}},
		{"missing fabric member", []string{"lo", "em0", "fab1"}, []string{"lo", "em0", "fab1", "ge-7-0-0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
			buildLo0FilterNetlink(p, Lo0FilterSpec{
				NoIPv6RejectZeroHopLimit:       true,
				ImplicitDiscardV4:              true,
				ImplicitDiscardExemptNetdevs:   tc.exempt,
				ImplicitDiscardRequiredNetdevs: tc.required,
			})
			if p.err == nil {
				t.Fatalf("an invalid exemption must fail the plan; rules:\n%s", canonRules(p))
			}
		})
	}
	// Positive control: a complete exemption builds.
	p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{
		NoIPv6RejectZeroHopLimit:       true,
		ImplicitDiscardV4:              true,
		ImplicitDiscardExemptNetdevs:   []string{"lo", "em0", "fab1", "ge-7-0-0"},
		ImplicitDiscardRequiredNetdevs: []string{"lo", "em0", "fab1", "ge-7-0-0"},
	})
	if p.err != nil || len(p.rules) != 1 {
		t.Fatalf("complete exemption must build one rule: err=%v rules=%d", p.err, len(p.rules))
	}
}

// #18786: IPv6 VRF-local self-traffic exemption renders an output-hook chain
// setting Lo0VRFLocalMarkBit (preserving other bits via `(mark & ~bit) ^ bit`)
// and an input-hook mark-match accept strictly ahead of the IPv6 implicit drop.
func TestLo0NetlinkVRFLocalIPv6Mark18786(t *testing.T) {
	// Pin non-overlap with the repo's other skb-mark users:
	// RPM probe pins (0x1000..0x1031) and AdjudicatedTransitMark (0x58465001).
	if Lo0VRFLocalMarkBit&AdjudicatedTransitMark != 0 {
		t.Fatalf("Lo0VRFLocalMarkBit %#x overlaps AdjudicatedTransitMark %#x", Lo0VRFLocalMarkBit, AdjudicatedTransitMark)
	}
	for m := uint32(0x1000); m <= 0x1031; m++ {
		if Lo0VRFLocalMarkBit&m != 0 {
			t.Fatalf("Lo0VRFLocalMarkBit %#x overlaps RPM probe mark %#x", Lo0VRFLocalMarkBit, m)
		}
	}

	for _, tc := range []struct {
		name    string
		masters []string
	}{
		{"single-vrf", []string{"vrf-mgmt"}},
		{"multi-vrf", []string{"vrf-blue", "vrf-mgmt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
			buildLo0FilterNetlink(p, Lo0FilterSpec{
				NoIPv6RejectZeroHopLimit:     true,
				ImplicitDiscardV6:            true,
				ImplicitDiscardExemptNetdevs: []string{"lo"},
				ImplicitDiscardVRFMasters:    tc.masters,
			})
			if p.err != nil {
				t.Fatalf("build: %v", p.err)
			}
			// 2 chains: base input + base output.
			if len(p.chains) != 2 || p.chains[1].Name != "output" ||
				p.chains[1].Hooknum == nil || *p.chains[1].Hooknum != *nftables.ChainHookOutput ||
				p.chains[1].Type != nftables.ChainTypeFilter ||
				p.chains[1].Policy == nil || *p.chains[1].Policy != nftables.ChainPolicyAccept {
				t.Fatalf("expected input + filter/output/accept chains, got %#v", p.chains)
			}
			// 3 rules: input mark-accept, input implicit drop, output mark-OR.
			if len(p.rules) != 3 || !reflect.DeepEqual(p.ruleChains, []string{"input", "input", "output"}) {
				t.Fatalf("rules=%d chains=%v, want 3 rules [input, input, output]:\n%s",
					len(p.rules), p.ruleChains, canonRules(p))
			}

			// Rule 0 (input): meta nfproto ipv6 iifname {masters} meta mark & bit == bit accept
			inAccept := p.rules[0]
			wantMask := binaryutil.NativeEndian.PutUint32(Lo0VRFLocalMarkBit)
			var sawV6, sawMarkLoad, sawMarkAnd, sawMarkEq, sawAccept bool
			for i, e := range inAccept {
				switch x := e.(type) {
				case *expr.Meta:
					if x.Key == expr.MetaKeyNFPROTO && i+1 < len(inAccept) {
						if c, ok := inAccept[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && len(c.Data) == 1 && c.Data[0] == unix.NFPROTO_IPV6 {
							sawV6 = true
						}
					}
					if x.Key == expr.MetaKeyMARK && !x.SourceRegister {
						sawMarkLoad = true
					}
				case *expr.Bitwise:
					if string(x.Mask) == string(wantMask) && string(x.Xor) == "\x00\x00\x00\x00" {
						sawMarkAnd = true
					}
				case *expr.Cmp:
					if x.Op == expr.CmpOpEq && string(x.Data) == string(wantMask) {
						sawMarkEq = true
					}
				case *expr.Verdict:
					sawAccept = x.Kind == expr.VerdictAccept
				}
			}
			if !sawV6 || !sawMarkLoad || !sawMarkAnd || !sawMarkEq || !sawAccept {
				t.Fatalf("input mark-accept missing expected exprs (v6=%v load=%v and=%v eq=%v accept=%v): %s",
					sawV6, sawMarkLoad, sawMarkAnd, sawMarkEq, sawAccept, canonRule(p, inAccept))
			}

			// Rule 2 (output): meta nfproto ipv6 oifname {masters} meta mark 0x00000000 meta mark set 0x80000000
			outMark := p.rules[2]
			var outV6, outOif, outLoad, outZeroCmp, outImm, outStore bool
			for i, e := range outMark {
				switch x := e.(type) {
				case *expr.Meta:
					if x.Key == expr.MetaKeyNFPROTO && i+1 < len(outMark) {
						if c, ok := outMark[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && len(c.Data) == 1 && c.Data[0] == unix.NFPROTO_IPV6 {
							outV6 = true
						}
					}
					if x.Key == expr.MetaKeyOIFNAME {
						outOif = true
					}
					if x.Key == expr.MetaKeyMARK && !x.SourceRegister {
						outLoad = true
					}
					if x.Key == expr.MetaKeyMARK && x.SourceRegister {
						outStore = true
					}
				case *expr.Cmp:
					if x.Op == expr.CmpOpEq && string(x.Data) == "\x00\x00\x00\x00" {
						outZeroCmp = true
					}
				case *expr.Immediate:
					if string(x.Data) == string(wantMask) {
						outImm = true
					}
				}
			}
			if !outV6 || !outOif || !outLoad || !outZeroCmp || !outImm || !outStore {
				t.Fatalf("output mark-if-zero missing expected exprs (v6=%v oif=%v load=%v zero_cmp=%v imm=%v store=%v): %s",
					outV6, outOif, outLoad, outZeroCmp, outImm, outStore, canonRule(p, outMark))
			}
			if got := p.operatorRules(); got != 1 {
				t.Fatalf("operatorRules = %d, want 1 (only the implicit drop; built-in VRF-local input/output rules excluded)", got)
			}
			canonOut := canonRule(p, outMark)
			for _, m := range tc.masters {
				if !strings.Contains(canonOut, hex.EncodeToString(ifname16(m))) {
					t.Errorf("output mark rule missing master %q: %s", m, canonOut)
				}
			}
		})
	}
}
