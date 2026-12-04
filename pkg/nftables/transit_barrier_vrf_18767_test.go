package nftables

import (
	"bytes"
	"testing"

	gnft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
)

// #18767 C1: the inet armed forward fence must emit a `meta sdifname` VRF-slave
// pinhole alongside `iifname`, keep bridge strictly sdifname-free, and round-trip
// through desiredTransitFenceRuleShapes / decodeTransitFenceRule /
// forwardFenceLiveShapeEqual.
func TestInetTransitFenceSDIFNameIdempotency18767(t *testing.T) {
	for _, names := range [][]string{{"ge-in"}, {"ge-in", "ge-out"}} {
		spec := ForwardFenceSpec{
			AllowedIfnames: names,
			AllowedMarks: []ForwardFenceMark{{
				Ifname: HostInboundDelegatedIfname,
				Mark:   AdjudicatedTransitMark,
				Mask:   AdjudicatedTransitMarkMask,
			}},
		}
		p := newBuildPlan(t, "xpf_transit_18767", *gnft.ChainPriorityFilter)
		p.chain = transitBarrierChain(p.table)
		emitTransitFencePinhole(p, spec)
		if p.err != nil {
			t.Fatalf("names %q: emit failed: %v", names, p.err)
		}
		if len(p.rules) != 3 {
			t.Fatalf("names %q: emitted %d rules, want 3 (iifname, sdifname, marked)", names, len(p.rules))
		}
		sets := map[string][]string{}
		rules := make([]*gnft.Rule, 0, len(p.rules))
		for _, exprs := range p.rules {
			if lookup, ok := exprs[1].(*expr.Lookup); ok {
				var vals []string
				for _, el := range p.sets[lookup.SetID] {
					vals = append(vals, string(bytes.TrimRight(el.Key, "\x00")))
				}
				sets[lookup.SetName] = canonicalFenceNames(vals)
			}
			rules = append(rules, &gnft.Rule{Exprs: exprs})
		}
		live := transitFenceLiveShape{
			chain:   p.chain,
			rules:   rules,
			objects: []gnft.Obj{&gnft.CounterObj{Name: TransitFenceDeliveredCounterName}},
			sets:    sets,
		}
		if !forwardFenceLiveShapeEqual(spec, gnft.TableFamilyINet, live) {
			t.Fatalf("names %q: emitted inet rules did not decode equal to desired shape", names)
		}

		// Pre-fix live shape (missing sdifname pinhole) must read UNEQUAL so the
		// armed gate takes the replace path rather than skipping install.
		preFix := live
		preFix.rules = []*gnft.Rule{rules[0], rules[2]}
		if forwardFenceLiveShapeEqual(spec, gnft.TableFamilyINet, preFix) {
			t.Fatalf("names %q: pre-fix inet shape without sdifname compared equal", names)
		}
	}

	// Bridge must never accept an sdifname rule, and decodeTransitFenceRule must
	// reject an sdifname rule carrying ether payload or mark expressions.
	bridgeSpec := ForwardFenceSpec{AllowedIfnames: []string{"ge-in"}}
	sdifRule := &gnft.Rule{Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKey(metaKeySDIFNAME), Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname16("ge-in")},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}}
	bridgeChain := transitBarrierChain(&gnft.Table{Family: gnft.TableFamilyBridge, Name: TransitBarrierTableName})
	if forwardFenceLiveShapeEqual(bridgeSpec, gnft.TableFamilyBridge, transitFenceLiveShape{
		chain: bridgeChain,
		rules: []*gnft.Rule{sdifRule},
		sets:  map[string][]string{},
	}) {
		t.Fatal("bridge live shape with sdifname rule compared equal")
	}

	sdifWithEther := &gnft.Rule{Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKey(metaKeySDIFNAME), Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname16("ge-in")},
		&expr.Payload{Base: expr.PayloadBaseLLHeader, Offset: 12, Len: 2, DestRegister: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(0x0800)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}}
	if _, _, ok := decodeTransitFenceRule(sdifWithEther, nil); ok {
		t.Fatal("sdifname rule carrying ether payload must be rejected by decoder")
	}

	// #18767 review P2: tampered Lookup flags (Invert or IsDestRegSet) must be
	// rejected by decodeTransitFenceRule for both iifname and sdifname rules.
	sets := map[string][]string{"__set0": {"ge-in", "ge-out"}}
	for _, key := range []expr.MetaKey{expr.MetaKeyIIFNAME, expr.MetaKey(metaKeySDIFNAME)} {
		for _, badLookup := range []*expr.Lookup{
			{SourceRegister: 1, SetName: "__set0", Invert: true},
			{SourceRegister: 1, SetName: "__set0", IsDestRegSet: true, DestRegister: 2},
		} {
			tampered := &gnft.Rule{Exprs: []expr.Any{
				&expr.Meta{Key: key, Register: 1},
				badLookup,
				&expr.Verdict{Kind: expr.VerdictAccept},
			}}
			if _, _, ok := decodeTransitFenceRule(tampered, sets); ok {
				t.Fatalf("tampered Lookup %+v on meta key %d must be rejected by decoder", badLookup, key)
			}
		}
	}
}
