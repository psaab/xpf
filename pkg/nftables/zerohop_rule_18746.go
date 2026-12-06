package nftables

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// #18746: the #16841 zero-hop-limit local DROP (EmitZeroHopLimitLocalDrop)
// heads every input chain xpf replaces. It filters only IPv6 hop-limit-0
// packets to local or anycast destinations, so it says nothing about whether a
// table enforces host-inbound policy. TableEnforcing and TableDropsInput
// count rules and DROP verdicts, so they must not count it.
//
// The match is EXACT: the full expression sequence, every field, and the
// anonymous set's exact contents. Only that rule is excluded. Misreading in
// the other direction, a real enforcing DROP taken for the zero-hop rule,
// would read as drift and trigger a reinstall. That is the fail-safe
// direction, so the matcher prefers exactness over breadth: any near-miss
// counts as a real rule.

// zeroHopLimitLocalDropKernelNames is the kernel's expression list for the
// zero-hop rule, as readRuleExprNames reports it. The verdict is an immediate.
var zeroHopLimitLocalDropKernelNames = []string{
	"meta", "cmp", "payload", "cmp", "fib", "byteorder", "lookup", "immediate",
}

// icmpv4RedirectDropKernelNames is the kernel's expression list for the #19494
// built-in `icmp type redirect drop` rule emitted ahead of every
// `ct state established,related` accept. Like the #16841 zero-hop DROP, it is
// unconditional L3 hygiene rather than host-inbound policy enforcement, so
// TableDropsInput / TableEnforcing must not treat an admits-only shell carrying
// it as having host-inbound DROP rules.
var icmpv4RedirectDropKernelNames = []string{
	"meta", "cmp", "meta", "cmp", "payload", "cmp", "immediate",
}

// isICMPv4RedirectDropRule reports whether rule is EXACTLY the #19494 built-in
// `icmp type redirect drop` rule (with no UserData). Any near-miss (different
// type, extra counter, non-DROP verdict, hidden expression, or attached
// UserData) returns false so real rules stay counted.
func isICMPv4RedirectDropRule(rule *nftables.Rule, kernelNames []string) bool {
	if rule == nil || len(rule.UserData) != 0 || !slices.Equal(kernelNames, icmpv4RedirectDropKernelNames) {
		return false
	}
	want := append(
		append(nfprotoGuard(famV4), l4protoGuard(unix.IPPROTO_ICMP)...),
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{icmpv4TypeRedirect}},
	)
	if len(rule.Exprs) != len(want)+1 {
		return false
	}
	fam := byte(nftables.TableFamilyINet)
	for i, w := range want {
		wantBytes, err := expr.Marshal(fam, w)
		if err != nil {
			return false
		}
		gotBytes, err := expr.Marshal(fam, rule.Exprs[i])
		if err != nil {
			return false
		}
		if !bytes.Equal(wantBytes, gotBytes) {
			return false
		}
	}
	verdict, ok := rule.Exprs[len(want)].(*expr.Verdict)
	return ok && verdict.Kind == expr.VerdictDrop && verdict.Chain == ""
}

// isZeroHopLimitLocalDropRule reports whether rule is EXACTLY the #16841
// zero-hop rule. rule.Exprs is GetRules' typed decode, which lacks the
// byteorder: v0.3.0 drops it. kernelNames is the kernel's expression list for
// the same rule. setElements reads a set of the rule's table by name.
func isZeroHopLimitLocalDropRule(rule *nftables.Rule, kernelNames []string, setElements func(name string) ([]nftables.SetElement, error)) (bool, error) {
	if !slices.Equal(kernelNames, zeroHopLimitLocalDropKernelNames) {
		return false, nil
	}
	// The typed decode: the guard, the hop-limit match, the fib, (byteorder
	// dropped), the lookup, the DROP verdict.
	want := append(append(nfprotoGuard(famV6), hopLimitZeroExprs()...), fibDaddrAddrType())
	if len(rule.Exprs) != len(want)+2 {
		return false, nil
	}
	fam := byte(nftables.TableFamilyINet)
	for i, w := range want {
		wantBytes, err := expr.Marshal(fam, w)
		if err != nil {
			return false, fmt.Errorf("marshal zero-hop expression %d: %w", i, err)
		}
		gotBytes, err := expr.Marshal(fam, rule.Exprs[i])
		if err != nil {
			return false, fmt.Errorf("marshal installed expression %d: %w", i, err)
		}
		if !bytes.Equal(wantBytes, gotBytes) {
			return false, nil
		}
	}
	lookup, ok := rule.Exprs[len(want)].(*expr.Lookup)
	if !ok || lookup.SourceRegister != 1 || lookup.IsDestRegSet || lookup.DestRegister != 0 || lookup.Invert ||
		!strings.HasPrefix(lookup.SetName, "__set") {
		return false, nil
	}
	verdict, ok := rule.Exprs[len(want)+1].(*expr.Verdict)
	if !ok || verdict.Kind != expr.VerdictDrop || verdict.Chain != "" {
		return false, nil
	}
	elements, err := setElements(lookup.SetName)
	if err != nil {
		return false, fmt.Errorf("read zero-hop set %s: %w", lookup.SetName, err)
	}
	return setElementKeysEqual(elements, fibLocalOrAnycastElements()), nil
}

// setElementKeysEqual reports whether two set-element lists hold exactly the
// same keys, in any order, with no interval or verdict data.
func setElementKeysEqual(got, want []nftables.SetElement) bool {
	if len(got) != len(want) {
		return false
	}
	seen := make(map[string]int, len(want))
	for _, e := range want {
		seen[string(e.Key)]++
	}
	for _, e := range got {
		if e.IntervalEnd || len(e.KeyEnd) != 0 || e.VerdictData != nil || len(e.Val) != 0 {
			return false
		}
		k := string(e.Key)
		if seen[k] == 0 {
			return false
		}
		seen[k]--
	}
	return true
}

// predicateReadbackBetweenReadsFn18746 is nil in production. A kernel cell
// sets it to commit a change between inputRulesBeyondZeroHop's GetRules and its
// expression-name dump, the window the generation bracket guards.
var predicateReadbackBetweenReadsFn18746 func()

// isLo0BuiltInInternalAcceptRule reports whether rule in `inet xpf_lo0` is
// EXACTLY one of the #18729/#18786 built-in internal/VRF-local accept rules
// emitted ahead of operator terms by buildLo0InternalExemptNetlink:
//
//  1. `iifname <X> accept`
//  2. `[iifname <M>] meta sdifname <S> accept`
//  3. `meta nfproto ipv4 iifname <M> meta sdifname <M> accept`
//  4. `meta nfproto ipv6 iifname <M> meta mark & 0x80000000 == 0x80000000 accept`
//
// Operator-authored lo0 filter terms can never reference iifname, sdifname, or
// meta mark, so no real operator term can ever match this predicate. Stripping
// these rules in TableEnforcing(Lo0TableName) keeps TableEnforcing symmetric
// with nlPlan.operatorRules() (#18746/#18729): an accept-only shell with zero
// operator terms reads not enforcing (false). Any hidden (decoder-dropped)
// expression causes len(kernelNames) != len(rule.Exprs) and returns false.
func isLo0BuiltInInternalAcceptRule(rule *nftables.Rule, kernelNames []string) bool {
	if rule == nil || len(rule.Exprs) == 0 || len(kernelNames) != len(rule.Exprs) {
		return false
	}
	exprs := rule.Exprs
	// Terminal expression must be bare `accept`.
	verdict, ok := exprs[len(exprs)-1].(*expr.Verdict)
	if !ok || verdict.Kind != expr.VerdictAccept || verdict.Chain != "" || kernelNames[len(kernelNames)-1] != "immediate" {
		return false
	}
	pos := 0
	matchMetaIfname := func(key expr.MetaKey) bool {
		if pos+2 > len(exprs)-1 {
			return false
		}
		m, ok := exprs[pos].(*expr.Meta)
		if !ok || m.Key != key || m.SourceRegister || m.Register != 1 || kernelNames[pos] != "meta" {
			return false
		}
		switch next := exprs[pos+1].(type) {
		case *expr.Cmp:
			if next.Op != expr.CmpOpEq || next.Register != 1 || kernelNames[pos+1] != "cmp" {
				return false
			}
		case *expr.Lookup:
			if next.SourceRegister != 1 || next.IsDestRegSet || next.DestRegister != 0 || next.Invert || kernelNames[pos+1] != "lookup" {
				return false
			}
		default:
			return false
		}
		pos += 2
		return true
	}
	matchNfproto := func() (byte, bool) {
		if pos+2 > len(exprs)-1 {
			return 0, false
		}
		m, ok := exprs[pos].(*expr.Meta)
		if !ok || m.Key != expr.MetaKeyNFPROTO || m.SourceRegister || m.Register != 1 || kernelNames[pos] != "meta" {
			return 0, false
		}
		c, ok := exprs[pos+1].(*expr.Cmp)
		if !ok || c.Op != expr.CmpOpEq || c.Register != 1 || len(c.Data) != 1 || kernelNames[pos+1] != "cmp" {
			return 0, false
		}
		pos += 2
		return c.Data[0], true
	}

	if nf, hasNF := matchNfproto(); hasNF {
		switch nf {
		case unix.NFPROTO_IPV4:
			// Shape 3: meta nfproto ipv4 iifname <M> meta sdifname <M> accept
			if !matchMetaIfname(expr.MetaKeyIIFNAME) || !matchMetaIfname(expr.MetaKey(metaKeySDIFNAME)) {
				return false
			}
			return pos == len(exprs)-1
		case unix.NFPROTO_IPV6:
			// Shape 4: meta nfproto ipv6 iifname <M> meta mark & bit == bit accept
			if !matchMetaIfname(expr.MetaKeyIIFNAME) || pos+3 != len(exprs)-1 {
				return false
			}
			m, ok := exprs[pos].(*expr.Meta)
			if !ok || m.Key != expr.MetaKeyMARK || m.SourceRegister || m.Register != 1 || kernelNames[pos] != "meta" {
				return false
			}
			bw, ok := exprs[pos+1].(*expr.Bitwise)
			wantMask := binaryutil.NativeEndian.PutUint32(Lo0VRFLocalMarkBit)
			if !ok || bw.SourceRegister != 1 || bw.DestRegister != 1 || bw.Len != 4 ||
				!bytes.Equal(bw.Mask, wantMask) || !bytes.Equal(bw.Xor, make([]byte, 4)) || kernelNames[pos+1] != "bitwise" {
				return false
			}
			c, ok := exprs[pos+2].(*expr.Cmp)
			if !ok || c.Op != expr.CmpOpEq || c.Register != 1 || !bytes.Equal(c.Data, wantMask) || kernelNames[pos+2] != "cmp" {
				return false
			}
			return true
		default:
			return false
		}
	}

	// Shapes 1 & 2 (no nfproto guard):
	//   `iifname <X> accept`
	//   `iifname <M> meta sdifname <S> accept`
	//   `meta sdifname <S> accept`
	if matchMetaIfname(expr.MetaKeyIIFNAME) {
		if pos == len(exprs)-1 {
			return true
		}
		return matchMetaIfname(expr.MetaKey(metaKeySDIFNAME)) && pos == len(exprs)-1
	}
	return matchMetaIfname(expr.MetaKey(metaKeySDIFNAME)) && pos == len(exprs)-1
}

// inputRulesBeyondZeroHop reads tbl's input chain and returns its rules other
// than the exact #16841 zero-hop rule, the #19494 built-in `icmp type redirect
// drop` rule (outside Lo0TableName, so an operator-authored lo0 filter dropping
// ICMPv4 redirects keeps InstallLo0/TableEnforcing symmetry), and — for
// Lo0TableName — the #18729/#18786 built-in internal/VRF-local accept rules so
// TableEnforcing stays symmetric with nlPlan.operatorRules(). An absent chain
// reads as no rules.
//
// The typed GetRules decode and the kernel expression-name dump are two
// separate reads, so the pair is bracketed by the nf_tables generation
// (readAtStableNftGeneration, AD on #18759). A commit landing between them is
// a *GenerationChangedError (errors.Is ErrGenerationChanged), not a judgement
// over two different rulesets. A rule handle missing from the dump is an
// error too. Unreadable proves nothing; callers decide what that means and
// may re-read (RereadOnGenerationChange).
func inputRulesBeyondZeroHop(c *nftables.Conn, tbl *nftables.Table, chain *nftables.Chain) ([]*nftables.Rule, error) {
	var out []*nftables.Rule
	err := readAtStableNftGeneration(
		func() (uint32, error) { return readNftGeneration(c) },
		func() error {
			out = nil
			rules, err := c.GetRules(tbl, chain)
			if err != nil {
				if errors.Is(err, unix.ENOENT) {
					return nil
				}
				return err
			}
			if predicateReadbackBetweenReadsFn18746 != nil {
				predicateReadbackBetweenReadsFn18746()
			}
			namesByHandle, err := readRuleExprNames(c, tbl, chain.Name)
			if err != nil {
				return fmt.Errorf("read %s %s rule expressions: %w", tbl.Name, chain.Name, err)
			}
			setElements := func(name string) ([]nftables.SetElement, error) {
				set, err := c.GetSetByName(tbl, name)
				if err != nil {
					return nil, err
				}
				return c.GetSetElements(set)
			}
			for _, rule := range rules {
				names, ok := namesByHandle[rule.Handle]
				if !ok {
					return fmt.Errorf("%s %s rule handle %d absent from the expression dump", tbl.Name, chain.Name, rule.Handle)
				}
				zeroHop, err := isZeroHopLimitLocalDropRule(rule, names, setElements)
				if err != nil {
					return err
				}
				if !zeroHop && !(tbl.Name != Lo0TableName && isICMPv4RedirectDropRule(rule, names)) {
					if tbl.Name == Lo0TableName && isLo0BuiltInInternalAcceptRule(rule, names) {
						continue
					}
					out = append(out, rule)
				}
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	return out, nil
}
