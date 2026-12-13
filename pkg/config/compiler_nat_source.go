package config

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// defaultPoolAlarmHysteresis is the gap, in utilization percentage points,
// placed below the raise-threshold when an operator configures a raise-only
// pool-utilization-alarm (no explicit clear-threshold). A 10-point gap gives
// the alarm state machine hysteresis so it does not flap around the raise
// boundary, and keeps the defaulted clear inside the valid 1..raise-1 band for
// every realistic raise (>= 2). Junos allows a raise-only alarm; xpf mirrors
// that by synthesizing this clear rather than requiring the operator to name
// one (#4077).
const defaultPoolAlarmHysteresis = 10

// defaultPoolAlarmClearThreshold returns the clear-threshold to use when the
// operator supplied only a raise-threshold. It is raise minus a fixed
// hysteresis margin, floored at 1 so it stays a valid percentage. For raise >=
// 2 the result is strictly less than raise (0 < clear < raise), so it passes
// the commit gate and enables the runtime alarm; e.g. raise 90 -> clear 80,
// raise 50 -> clear 40, raise 5 -> clear 1.
func defaultPoolAlarmClearThreshold(raise int) int {
	clear := raise - defaultPoolAlarmHysteresis
	if clear < 1 {
		clear = 1
	}
	return clear
}

func compileNAT(node *Node, sec *SecurityConfig) error {
	// Initialize SourcePools map
	if sec.NAT.SourcePools == nil {
		sec.NAT.SourcePools = make(map[string]*NATPool)
	}

	// #3915: iterate EVERY source/destination/static/nat64/natv6v4/proxy-arp
	// sub-block under this nat{} node, not just the FIRST. The Junos parser
	// APPENDS a repeated hierarchical block as a sibling (parseStatements,
	// parser.go) instead of merging it, so `load override`/`load merge` can
	// produce a second `source {}` (or destination/static/nat64/proxy-arp)
	// block carrying additional rule-sets. The prior FindChild-first read
	// compiled only the first block and SILENTLY DROPPED the second block's
	// rule-sets -> the SNAT/DNAT/static rule-set vanished and traffic that
	// should have been translated egressed untranslated (a NAT bypass /
	// connectivity break). Each sub-block compiler APPENDS its rule-sets
	// (sec.NAT.Source / Destination.RuleSets / Static / NAT64 / ProxyARP) and
	// map-assigns its pools, so invoking it once per duplicate block MERGES the
	// blocks exactly as Junos merges duplicate hierarchical stanzas. With a
	// single block the callback fires exactly once, bit-identical to the prior
	// FindChild read. Mirrors the #3842 policy dup-block accumulate fix and the
	// #3444/#3562 forEachChild dup-block-bypass class.
	if err := forEachChild(node.Children, "source", func(srcNode *Node) error {
		if err := compileNATSource(srcNode, sec); err != nil {
			return fmt.Errorf("source: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	// #4077/#18771: synthesize the raise-only clear-threshold default only when
	// no sibling `source` or `nat` block has explicitly authored
	// `clear-threshold`, so a later `nat {}` block never clobbers an explicit
	// (or invalid #2079) clear threshold.
	if alarm := sec.NAT.PoolUtilizationAlarm; alarm != nil && alarm.RaiseThreshold > 0 && !sec.NAT.poolAlarmClearExplicit {
		alarm.ClearThreshold = defaultPoolAlarmClearThreshold(alarm.RaiseThreshold)
	}
	finalizeSourceNATPools(sec)

	if err := forEachChild(node.Children, "destination", func(dstNode *Node) error {
		if err := compileNATDestination(dstNode, sec); err != nil {
			return fmt.Errorf("destination: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	if err := forEachChild(node.Children, "static", func(staticNode *Node) error {
		if err := compileNATStatic(staticNode, sec); err != nil {
			return fmt.Errorf("static: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	if err := forEachChild(node.Children, "nat64", func(nat64Node *Node) error {
		if err := compileNAT64(nat64Node, sec); err != nil {
			return fmt.Errorf("nat64: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	// natv6v4 { no-v6-frag-header; } — accumulate across duplicate blocks:
	// initialize the struct once and OR the flag so a second natv6v4 block
	// cannot silently reset an already-observed no-v6-frag-header.
	if err := forEachChild(node.Children, "natv6v4", func(v6v4Node *Node) error {
		if sec.NAT.NATv6v4 == nil {
			sec.NAT.NATv6v4 = &NATv6v4Config{}
		}
		if v6v4Node.FindChild("no-v6-frag-header") != nil {
			sec.NAT.NATv6v4.NoV6FragHeader = true
		}
		return nil
	}); err != nil {
		return err
	}

	// proxy-arp / proxy-ndp { interface <name> { address <addr>; } }
	// #15677: proxy-ndp is the Junos IPv6 spelling; both compile into
	// ProxyARP (installer keys ARP vs NDP per address family).
	//
	// proxyARPAddressValues is defined below compileNAT (see #6659).
	for _, stanza := range []string{"proxy-arp", "proxy-ndp"} {
		if err := compileProxyARPStanza(node, sec, stanza); err != nil {
			return err
		}
	}

	if err := forEachChild(node.Children, "pcp", func(pcpNode *Node) error {
		if err := compileNATPCP(pcpNode, sec); err != nil {
			return fmt.Errorf("pcp: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	return nil
}

func compileProxyARPStanza(node *Node, sec *SecurityConfig, stanza string) error {
	if err := forEachChild(node.Children, stanza, func(proxyNode *Node) error {
		for _, inst := range bracketedGroupInstances8794(proxyNode.FindChildren("interface")) {
			entry := &ProxyARPEntry{Interface: inst.name}
			for _, prop := range inst.node.Children {
				if prop.Name() != "address" {
					continue
				}
				// Hierarchical range: Keys=["address","addr1","to","addr2"]
				if len(prop.Keys) >= 4 && prop.Keys[2] == "to" {
					expanded, err := expandAddressRange(prop.Keys[1], prop.Keys[3])
					switch {
					case errors.Is(err, errNATAddressRangeTooLarge):
						entry.OversizedRangeSpecs = append(entry.OversizedRangeSpecs,
							fmt.Sprintf("%s to %s: %v", prop.Keys[1], prop.Keys[3], err))
					case err != nil:
						// #15674: record, do not fail — same lenient-brick
						// reasoning as the oversized case.
						entry.InvalidRangeSpecs = append(entry.InvalidRangeSpecs,
							fmt.Sprintf("%s to %s: %v", prop.Keys[1], prop.Keys[3], err))
					default:
						entry.Addresses = append(entry.Addresses, expanded...)
					}
					continue
				}

				// Set syntax range: Keys=["address","addr1"], child Keys=["to","addr2"]
				toChild := prop.FindChild("to")
				if toChild != nil {
					low := nodeVal(prop)
					high := nodeVal(toChild)
					if low != "" && high != "" {
						expanded, err := expandAddressRange(low, high)
						switch {
						case errors.Is(err, errNATAddressRangeTooLarge):
							entry.OversizedRangeSpecs = append(entry.OversizedRangeSpecs,
								fmt.Sprintf("%s to %s: %v", low, high, err))
						case err != nil:
							entry.InvalidRangeSpecs = append(entry.InvalidRangeSpecs,
								fmt.Sprintf("%s to %s: %v", low, high, err))
						default:
							entry.Addresses = append(entry.Addresses, expanded...)
						}
						continue
					}
				}

				// Single address, or a bracket / block LIST of addresses
				// (#6659). `address [ 192.0.2.1 192.0.2.2 ]` collapses onto
				// Keys[1:] and `address { 192.0.2.1; 192.0.2.2; }` onto
				// Children; nodeVal read only the first, so every address
				// after the first silently got NO proxy-ARP entry — the
				// firewall answered ARP for one address of the authored set and
				// stayed silent for the rest, so inbound traffic to them was
				// never drawn to this box.
				//
				// The DROP itself is a pure value-drop, not a validation
				// fail-open. But restoring the tail changes what a malformed
				// address does: it used to be discarded at compile, and it now
				// MATERIALISES into Addresses, where the installer
				// (pkg/dataplane/proxyarp.go) fails netip.ParsePrefix, logs a
				// bounded warning and skips it — a silently-inert entry. Before
				// #6659 proxy-ARP addresses carried NO commit-time validator at
				// all, so a malformed address in the FIRST slot committed clean
				// too. Widening a read requires widening its validator in the
				// same change, so validateProxyARPAddressesStrict now checks
				// EVERY value with the installer's own parse (strict rejects,
				// tolerant warns — see compiler_uniformgates_firewall_nat2.go).
				//
				// Read via proxyARPAddressValues rather than firewallMatchValues
				// so a MALFORMED range that fell through the two branches above
				// does not widen at all: it keeps master's single-value read,
				// which is what the dataplane installed before #6659 (#6673).
				//
				// #6714: that fallback is still a DROP — the operator authored
				// a list and the compiler installed one address of it with no
				// diagnostic anywhere. Record the offending statement so the
				// commit gate can say so; the installed set is untouched, so
				// this cannot move a single ARP response either way.
				if proxyARPMalformedRange(prop) {
					entry.MalformedRangeSpecs = append(entry.MalformedRangeSpecs,
						strings.Join(proxyARPStatementTokens(prop), " "))
				}
				for _, v := range proxyARPAddressValues(prop) {
					addr := v
					if !strings.Contains(addr, "/") {
						// #6559: /128 for a bare IPv6 literal. The old
						// unconditional "/32" compiled `2001:db8::1` to a
						// 32-bit prefix on a 128-bit address — the install was
						// correct by accident (Addr() recovers the full
						// address) but the compiled form was indistinguishable
						// from an authored /32 v6 BLOCK, which the expansion
						// below has to tell apart.
						addr += proxyARPHostSuffix(addr)
					}
					// #6559: a multi-host prefix expands to its ARP-addressable
					// hosts here, in the compiler, because `Addresses` is the
					// "/32 CIDRs" contract the installer and the commit gate
					// both read. An over-cap block is returned unchanged so
					// validateProxyARPAddressesStrict can reject it.
					entry.Addresses = append(entry.Addresses, expandProxyARPPrefix(addr)...)
				}
			}
			sec.NAT.ProxyARP = append(sec.NAT.ProxyARP, entry)
		}
		return nil
	}); err != nil {
		return err
	}

	return nil
}

// proxyARPAddressValues extracts every address a proxy-arp `address` node
// carries, across BOTH parser AST shapes (#6659 — the proxy-ARP instance of the
// #2419 dual-shape class):
//
//   - single      `address 192.0.2.1;`            → Keys=["address","192.0.2.1"]
//   - bracket     `address [ 192.0.2.1 .2 ];`     → Keys=["address",".1",".2"]
//     (the lexer strips `[`/`]`, so the list collapses onto ONE node's Keys)
//   - block       `address { 192.0.2.1; .2; }`    → one child leaf per address
//
// It differs from firewallMatchValues in exactly one way: A MALFORMED RANGE
// DOES NOT WIDEN. The caller handles `address <low> to <high>` in two earlier
// branches, but those `continue` only on a WELL-FORMED range; a malformed one —
// a `to` child with an empty endpoint, a bracket that leads with the keyword
// (`address [ to 192.0.2.1 ]`), a `to` anywhere past the range slot
// (`address [ .1 .2 to .9 ]`), or a range riding on a BLOCK child's own Keys
// (`address { .1; .2 to .9; }`) — falls through to here. For those, this helper
// returns master's single-value read (nodeVal) and nothing else.
// proxyARPMalformedRange decides that, and it decides it over the statement's
// whole token stream rather than a list of positions — see its comment for why
// the position list is what kept failing.
//
// #6673: the reason is INSTALLATION parity, not compile-verdict parity, and the
// earlier "skip the `to` token" spelling got the second without the first.
// Measured against origin/master with the installer's own gate
// (netip.ParsePrefix, pkg/dataplane/proxyarp.go), for `address [ to 192.0.2.1 ]`
// master compiled ["to/32"] and installed NOTHING, while the token-skip
// spelling compiled ["192.0.2.1/32"] and installed an NTF_PROXY neighbour plus
// the interface proxy responder. The appliance answered ARP for the orphan high
// endpoint of a malformed range — an address master never claimed. Same for
// `address { to; 192.0.2.5; }` (master {}, skip-spelling {192.0.2.5/32}) and,
// worse, for `address [ .1 .2 to .9 ]`, where the skip spelling installed .2 and
// .9 on top of master's .1.
//
// Falling back to nodeVal makes that exact: for a malformed range this helper
// yields master's compiled value, minus the bare keyword — and "to/32" is the
// one value master compiled that could never install. Dropping the keyword
// instead of emitting it also keeps the accept/reject verdict identical: #6659
// added validateProxyARPAddressesStrict, which parses every value with
// netip.ParsePrefix, so materialising "to/32" would HARD-REJECT at strict
// commit a config master accepted — an invented rejection, the other failure
// mode this must avoid.
//
// SCOPE OF THE PARITY CLAIM, stated narrowly because an earlier revision of
// this comment asserted a universal the code did not have. What is measured, by
// compiling a corpus of proxy-arp `address` spellings on this tree and on
// origin/master and filtering both through the installer's own
// netip.ParsePrefix gate: for every spelling in that corpus whose token stream
// contains a `to`, installed(head) == installed(master), in both directions —
// nothing promoted, and nothing that master answered ARP for gone inert. That
// is a claim about a corpus plus a detector that provably sees every `to`, NOT
// a proof over all inputs.
//
// The RESIDUAL, which is deliberate: the veto is per STATEMENT, so a malformed
// range suppresses the #6659 widening for the whole statement it appears in —
// `address { .1; .2 to .9; 198.51.100.1; }` yields .1 alone, dropping the
// well-formed 198.51.100.1 authored beside the broken range. That is exactly
// what master installs, and exactly what the already-shipped bracket form does
// (`address [ .1 .2 to .9 ]` → .1), so it keeps the two spellings consistent
// and preserves parity; per-CHILD vetoing would instead install an address
// master never claimed, which is the regression this whole arm exists to
// prevent. Separate `address` statements are separate nodes, so a malformed one
// never suppresses a well-formed SIBLING STATEMENT — only its own operands.
//
// Not fixed here, and pre-existing on both trees: a block-form range does not
// EXPAND (`address { .1 to .9; }` compiles .1 alone on master and on this
// tree). Making it expand is a behaviour change to the compiler's range
// handling, not a parity fix, so it is out of this arm's scope.
//
// The #6659 widening is untouched where it belongs: a WELL-FORMED list
// (`address [ .1 .2 ]`, `address { .1; .2; }`) still contributes every value,
// which is the fail-open this arm was widened to fix. Pinned by
// TestProxyARPAddresses6673MalformedRangeInstallsExactlyWhatMasterInstalled.
func proxyARPAddressValues(prop *Node) []string {
	// A malformed range keeps master's single-value read. nodeVal is master's
	// exact reader (Keys[1], else the first child's name), so the only value
	// dropped here is the grammar keyword itself.
	if proxyARPMalformedRange(prop) {
		if v := nodeVal(prop); v != "" && v != proxyARPRangeKeyword {
			return []string{v}
		}
		return nil
	}
	var vals []string
	for _, k := range prop.Keys[1:] {
		if k != "" {
			vals = append(vals, k)
		}
	}
	for _, vn := range prop.Children {
		if len(vn.Keys) >= 1 && vn.Keys[0] != "" {
			vals = append(vals, vn.Keys[0])
		}
	}
	return vals
}

// proxyARPRangeKeyword is the `address <low> to <high>` range separator.
const proxyARPRangeKeyword = "to"

// proxyARPMalformedRange reports whether a proxy-arp `address` STATEMENT that
// REACHED the caller's single/list branch still carries a range keyword
// anywhere in its token stream. Both well-formed range shapes are consumed and
// `continue`d before that point, so a surviving `to` means the statement is a
// broken range rather than a list of addresses (#6673).
//
// This deliberately does NOT enumerate the positions a `to` can occupy. Two
// earlier spellings did, and each shipped a live regression at the first
// position the enumeration had not anticipated:
//
//   - the first checked only prop.Keys[1:], and missed `address { to; .5; }`;
//   - the second added Children[i].Keys[0], and missed the BLOCK form
//     `address { .1; .2 to .9; }`, where the range rides on a child's OWN Keys
//     (Children[1].Keys = [".2","to",".9"]) so Keys[0] is the address and the
//     `to` at Keys[1] is invisible.
//
// Measured, the parser puts a `to` in at least four distinct places for this
// one statement — prop.Keys[n], Children[i].Keys[0], Children[i].Keys[n>0]
// (`address { .1 .2 to .9; ... }`), and Children[i].Children[j].Keys[0]
// (`address { .1 { to .9; } ... }`, which nests arbitrarily deep). Enumerating
// them is a losing game, so this walks the whole subtree the parser built for
// this ONE statement and asks whether the range keyword is among its tokens.
// That is position-independent by construction: every token the parser keeps
// lands in some node's Keys within this subtree, so no shape — present or
// future, hierarchical, bracketed or flat-set — can hide a `to` from it.
//
// It cannot false-positive on a well-formed list either: "to" is not a
// parseable address, so an `address` statement whose tokens include it is
// malformed no matter which slot it sits in.
func proxyARPMalformedRange(prop *Node) bool {
	// prop.Keys[0] is the statement keyword itself — the caller reaches here
	// only for a node whose Name() is "address" — so the root scan starts at 1.
	// Every DEEPER node's Keys[0] is a value slot (that is where
	// `address { to; ... }` puts the keyword), so those scan from 0.
	for _, k := range prop.Keys[1:] {
		if k == proxyARPRangeKeyword {
			return true
		}
	}
	for _, vn := range prop.Children {
		if nodeSubtreeHasKey(vn, proxyARPRangeKeyword) {
			return true
		}
	}
	return false
}

// proxyARPStatementTokens flattens the whole token stream of ONE proxy-arp
// `address` statement, in authored order, so a diagnostic can quote what the
// operator actually wrote rather than what survived the read.
//
// It walks the same subtree proxyARPMalformedRange scans, for the same reason:
// the parser spreads one statement's tokens across the node's own Keys, its
// children's Keys and (for `address { .1 { to .9; } }`) their grandchildren's,
// and which slot a token lands in is a property of the authoring shape, not of
// the statement. The leading `address` keyword is dropped — Keys[0] of the
// statement node is the leaf name, and every DEEPER node's Keys[0] is a value.
func proxyARPStatementTokens(prop *Node) []string {
	if prop == nil {
		return nil
	}
	out := append([]string{}, prop.Keys[1:]...)
	var walk func(*Node)
	walk = func(n *Node) {
		for _, c := range n.Children {
			out = append(out, c.Keys...)
			walk(c)
		}
	}
	walk(prop)
	return out
}

// nodeSubtreeHasKey reports whether want appears as any key of n or of any
// node beneath it. Used to detect a grammar keyword anywhere in the token
// stream of a single statement, independent of which AST shape the parser
// chose for it (#6673).
func nodeSubtreeHasKey(n *Node, want string) bool {
	if n == nil {
		return false
	}
	for _, k := range n.Keys {
		if k == want {
			return true
		}
	}
	for _, c := range n.Children {
		if nodeSubtreeHasKey(c, want) {
			return true
		}
	}
	return false
}

func compileNAT64(node *Node, sec *SecurityConfig) error {
	for _, inst := range namedInstances(node.FindChildren("rule-set")) {
		rs := &NAT64RuleSet{Name: inst.name}

		// #15678/#15932/#16049: from-scope (zone | routing-instance). Reuse the
		// shared NAT scope reader so the packed-header shape (`rule-set rs
		// from zone trust { ... }`) and bracket lists behave exactly as the
		// other NAT rule-sets. Exactly one authored rule-set is kept: a
		// same-kind list unions into FromZones (zone) or
		// FromRoutingInstances (routing-instance), first value also in the
		// singular mirror. compileNAT64 never
		// Cartesian-expands into snapshot siblings — the dataplane owns
		// one PortAllocator per (prefix, pool) snapshot, so expanding
		// would double-mint one pool across zones. A mixed-kind clause is
		// rejected at strict commit by the #4881 AST gate; on the lenient
		// path compile keeps the fail-closed AND of both authored axes on
		// this single rule-set (the pre-#15932 posture), never an OR.
		fromScopes, _ := collectNATScopes(inst.node, false, "nat64")
		seenZone := make(map[string]bool)
		seenRI := make(map[string]bool)
		for _, s := range fromScopes {
			switch s.kind {
			case "routing-instance":
				// Keep the authored value until all routing-instances have compiled;
				// the post-section #16604 pass can then distinguish a declaration
				// named `default` from the master-instance alias.
				if !seenRI[s.value] {
					seenRI[s.value] = true
					rs.FromRoutingInstances = append(rs.FromRoutingInstances, s.value)
				}
			default: // "zone"
				if s.value != "" && !seenZone[s.value] {
					seenZone[s.value] = true
					rs.FromZones = append(rs.FromZones, s.value)
				}
			}
		}
		if len(rs.FromZones) > 0 {
			rs.FromZone = rs.FromZones[0]
		}
		if len(rs.FromRoutingInstances) > 0 {
			rs.FromRoutingInstance = rs.FromRoutingInstances[0]
		}

		// #9792: a packed one-line run reaches this reader on the lenient path
		// (Store.Load / Store.SyncApply); expand it as #9235 does. Lenient path only.
		for _, child := range expandResolvingRuns9792(inst.node.Children, nat64RuleSetSchema9792()) {
			switch child.Name() {
			case "prefix":
				rs.Prefix = nodeVal(child)
			case "source-pool":
				rs.SourcePool = nodeVal(child)
			case "match":
				for _, m := range child.Children {
					switch m.Name() {
					case "source-address":
						rs.SourceAddresses = append(rs.SourceAddresses, natMatchAddressValues(m)...)
						if len(rs.SourceAddresses) > 0 {
							rs.SourceAddress = rs.SourceAddresses[0]
						}
					case "source-address-name":
						rs.SourceAddressNames = append(rs.SourceAddressNames, firewallMatchValues(m)...)
						if len(rs.SourceAddressNames) > 0 {
							rs.SourceAddressName = rs.SourceAddressNames[0]
						}
					}
				}
				// Flat-set / packed match leaves ride on Keys.
				for i := 0; i+1 < len(child.Keys); i++ {
					switch child.Keys[i] {
					case "source-address":
						rs.SourceAddresses = append(rs.SourceAddresses, child.Keys[i+1])
						rs.SourceAddress = rs.SourceAddresses[0]
					case "source-address-name":
						rs.SourceAddressNames = append(rs.SourceAddressNames, child.Keys[i+1])
						rs.SourceAddressName = rs.SourceAddressNames[0]
					}
				}
			}
		}

		sec.NAT.NAT64 = append(sec.NAT.NAT64, rs)
	}
	return nil
}

// parseSourcePoolPortRange interprets the tokens that follow a source-pool
// `port range` keyword into an inclusive [low, high] range (#3906). It accepts
// two shapes so both the Junos wire grammar and the legacy explicit-keyword
// grammar compile:
//
//   - Junos: `<low> to <high>` (e.g. Keys after "range" = ["5000","to","6000"])
//     and a bare `<low>` (single port, low == high).
//   - Legacy: `low <lo> high <hi>` (Keys after "range" = ["low","5000","high",
//     "6000"]) — the shape the pre-#3906 compiler required. Before #3906 only
//     this shape was accepted, so the Junos `port range <low> to <high>` was
//     silently dropped and the pool defaulted to 1024-65535 PAT.
//
// Every endpoint is validated as a CANONICAL port in 1..65535 via
// ParseCanonicalUint (which rejects a leading sign, surrounding whitespace, a
// non-numeric token, and int overflow — the same primitive the DNAT and appid
// port parsers use) and the range must be non-decreasing (low <= high). ok is
// FALSE on ANY violation — a non-numeric / non-canonical token, an endpoint
// outside 1..65535 (0 included), or a reversed range — so the malformed value
// is NEVER stamped into PortLow/PortHigh (#5457). The caller records the raw
// offending spec in PortRangeInvalidSpec so the strict commit gate
// (validateSourceNATPoolStrict) hard-rejects it (operator-visible) AND the
// snapshot builder marks the pool unusable on the tolerant load / peer-sync
// path, rather than silently defaulting a bad range to 1024-65535 PAT.
//
// Before #5457 the endpoints were read with strconv.Atoi and returned ok=true
// even for a negative low ("port range low -1 high 99999" -> (-1, 99999, true))
// or a reversed range ("low 5000 high 100" -> (5000, 100, true)). Only the
// downstream strict gate caught the non-zero cases (the stamped bad value), and
// a 0-valued endpoint slipped through the parser as the "unconfigured" sentinel
// and silently widened to the default PAT range.
//
// #6688: BOTH shapes have a FIXED arity, and a token the grammar does not
// consume now rejects instead of being ignored. `port range` is not a value
// list — it is a compound value TAIL — but the lexer strips brackets before the
// compiler sees anything, so `port range [ 1000 2000 ]` and a mistyped
// `port range 1000 2000` (the `to` dropped) arrive as the SAME token slice
// ["1000","2000"]. The pre-#6688 reader took toks[0] as both endpoints and
// discarded the rest, so an operator who sized a pool at 1001 ports got ONE,
// with no diagnostic anywhere: the pool exhausts under the first real
// translation load and the symptom points nowhere near the config that caused
// it. The same silent discard let an out-of-range or non-numeric second slot
// ("1000 99999", "1000 notaport") commit clean, because the strict pool gate
// only ever saw the stamped first endpoint.
//
// Accepting ["1000","2000"] as [1000,2000] was rejected as the fix: it would
// INVENT a two-token `range <low> <high>` grammar that Junos does not have, and
// — because the brackets are already gone — it would silently redefine the
// mistyped bare form too. Failing closed keeps the authored spec in
// PortRangeInvalidSpec, where validateSourceNATPoolStrict hard-rejects it at
// commit and SourceNATPoolPortRange marks the pool unusable on the tolerant
// load / peer-sync path.
func parseSourcePoolPortRange(toks []string) (low, high int, ok bool) {
	// parsePort validates a single token as a canonical port in 1..65535.
	parsePort := func(s string) (int, bool) {
		n, err := ParseCanonicalUint(s)
		if err != nil || n < 1 || n > 65535 {
			return 0, false
		}
		return n, true
	}
	// Legacy explicit-keyword shape: low <lo> high <hi>. EXACTLY four tokens —
	// a fifth token is not part of this grammar (#6688).
	if len(toks) == 4 && toks[0] == "low" && toks[2] == "high" {
		lo, ok1 := parsePort(toks[1])
		hi, ok2 := parsePort(toks[3])
		if !ok1 || !ok2 || lo > hi {
			return 0, 0, false
		}
		return lo, hi, true
	}
	// Junos shape: `<low>` (single port) or `<low> to <high>`. Both are FIXED
	// arities; see the #6688 note above for why a leftover token rejects.
	switch {
	case len(toks) == 1:
		lo, ok1 := parsePort(toks[0])
		if !ok1 {
			return 0, 0, false
		}
		return lo, lo, true
	case len(toks) == 3 && toks[1] == "to":
		lo, ok1 := parsePort(toks[0])
		hi, ok2 := parsePort(toks[2])
		if !ok1 || !ok2 || lo > hi {
			return 0, 0, false
		}
		return lo, hi, true
	}
	return 0, 0, false
}

// scrubSourcePoolPortInvalidSpec18771 redacts any credential value or embedded
// URL userinfo from an invalid source-pool port spec before storing it in
// NATPool.PortRangeInvalidSpec or surfacing it in commit/schema errors
// (#14412, #18771). Ordinary numeric/range specs (`"5000 to 100"`, `"1000 2000"`)
// pass through unchanged.
func scrubSourcePoolPortInvalidSpec18771(toks []string) string {
	if len(toks) == 0 {
		return ""
	}
	scrubbed := append([]string(nil), toks...)
	for _, idx := range secretIndices(scrubbed) {
		if idx >= 0 && idx < len(scrubbed) {
			scrubbed[idx] = "<redacted>"
		}
	}
	for i, tok := range scrubbed {
		if tok != "<redacted>" {
			scrubbed[i] = RedactURL(tok)
		}
	}
	return strings.TrimSpace(strings.Join(scrubbed, " "))
}

// finalizeSourceNATPools applies source-pool defaults after every `security nat
// source` block has been merged. Deterministic validation belongs to the
// uniform gates so strict commits reject while tolerant loads warn and boot.
func finalizeSourceNATPools(sec *SecurityConfig) {
	names := make([]string, 0, len(sec.NAT.SourcePools))
	for name := range sec.NAT.SourcePools {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		pool := sec.NAT.SourcePools[name]
		if pool == nil || pool.PortNoTranslation {
			continue
		}
		// #15675: an explicitly-invalid range keeps PortRangeInvalidSpec
		// set (SourceNATPoolPortRange reports it unusable), but the raw
		// fields still carry the unstamped 1024/65535 default the
		// lenient contract pins (#5457/#6688) — usability is decided
		// by the resolver, not the raw fields.
		if pool.PortLow == 0 {
			pool.PortLow = 1024
		}
		if pool.PortHigh == 0 {
			pool.PortHigh = 65535
		}
		finalizeSourcePoolPBA(pool)
	}
}

func compileNATSource(node *Node, sec *SecurityConfig) error {
	// Global flags
	if node.FindChild("address-persistent") != nil {
		sec.NAT.AddressPersistent = true
	}

	// #4291: `nat source interface port-overloading off` disables source-port
	// reuse across destinations (a src-port-uniqueness hardening posture).
	// Accepted + recorded for the advisory (ValidateConfig); NOT enforced —
	// source-port overloading is always on in the SNAT allocator, so `off`
	// hardens nothing. Handle both the flat-set collapse
	// (["interface","port-overloading","off"]) and the hierarchical
	// `interface { port-overloading off; }` shape.
	if ifNode := node.FindChild("interface"); ifNode != nil {
		poOff := false
		for i := 0; i+1 < len(ifNode.Keys); i++ {
			if ifNode.Keys[i] == "port-overloading" && ifNode.Keys[i+1] == "off" {
				poOff = true
			}
		}
		if po := ifNode.FindChild("port-overloading"); po != nil && nodeVal(po) == "off" {
			poOff = true
		}
		if poOff {
			sec.NAT.SourceInterfacePortOverloadingOff = true
		}
	}

	// Parse source NAT pools
	poolSchema := natSourcePoolSchema8939()
	peeledPoolSchema := *poolSchema
	peeledPoolSchema.args = 0
	type poolInst18771 struct {
		name     string
		node     *Node
		isPeeled bool
	}
	var poolInsts []poolInst18771
	for _, poolChild := range node.FindChildren("pool") {
		if poolChild == nil {
			continue
		}
		isPeeled := len(poolChild.Keys) < 2
		for _, inst := range namedInstances([]*Node{poolChild}) {
			poolInsts = append(poolInsts, poolInst18771{name: inst.name, node: inst.node, isPeeled: isPeeled})
		}
	}
	for _, inst := range poolInsts {
		// #8436: FIND-OR-CREATE, not construct-and-overwrite.
		//
		// Two hierarchical `pool P { ... }` blocks are one pool in Junos, and
		// the flat-set spelling already merges them. Constructing a fresh
		// NATPool per block made the LAST block win and silently discarded
		// everything the first one carried — its addresses, its port range, its
		// persistent-NAT settings. Silently: there is no commit gate on this
		// container, so an operator who authored two blocks (hierarchical file,
		// `load merge`, `load override` — `set` merges correctly) got a pool
		// that translated through a different address set than the one they
		// wrote.
		//
		// Same shape and same repair as `security ike policy` and
		// `security ipsec vpn` (#8548), which the #8436 census listed alongside
		// this one.
		//
		// The per-field merge is already correct once the object is shared:
		// every scalar is assigned inside a `switch prop.Name()` arm, so a
		// block that does not mention a leaf cannot reset it to a zero value,
		// and `appendPoolAddresses` appends rather than replaces — so the two
		// blocks' address sets accumulate, which is the conservation property
		// this is about.
		pool, found := sec.NAT.SourcePools[inst.name]
		if !found || pool == nil {
			pool = &NATPool{Name: inst.name}
		}

		// #18771 Slice C: expand packed tails (`pool P persistent-nat ...;`
		// and `pool P port ...;`) via packedBodyChildren (matching
		// security/nat/source/pool's `packedTail: true` without colliding
		// with rule-level #14626 or destination/pool gate-collateral), then
		// #8939: split a packed run. `pool PL port-overloading-factor 4
		// routing-instance RI` is ONE child node carrying both on its Keys, so
		// this switch read the first and dropped the rest — including the
		// pool's routing-instance, which is what binds the translated address
		// to a VRF. A pool bound to the wrong table translates into the wrong
		// tenant's routing domain.
		instSchema := poolSchema
		if inst.isPeeled {
			instSchema = &peeledPoolSchema
		}
		// Expand every non-`address` packed tail (and every peeled `pool { p ... }`
		// tail) via packedBodyChildren so SchemaValidate (`packedTail: true`) and
		// compileNATSource agree on `persistent-nat`, `port`, `routing-instance`,
		// `port-overloading-factor`, etc., while preserving #8800's `(pool, address)`
		// scope-mask baseline and multi-statement rejection.
		rawChildren := inst.node.Children
		if identity := 1 + instSchema.args; len(inst.node.Keys) > identity {
			if inst.isPeeled || inst.node.Keys[identity] != "address" {
				rawChildren = packedBodyChildren(inst.node, instSchema)
			}
		}
		for _, prop := range hoistAndSplitRun8939(rawChildren, poolSchema) {
			switch prop.Name() {
			case "address":
				// A source pool `address` value carries EVERY IP the
				// SNAT allocator may draw from. It arrives in four
				// shapes (#2419 dual-AST-shape class — mirror
				// firewallMatchValues):
				//
				//   discrete set lines : one `address <ip>;` prop per IP
				//   bracket list       : `address [ a b c ]` — UNMODELED
				//                        in schema (schema_security.go
				//                        pool children), so SetPath's
				//                        unmodeled-leaf path collapses
				//                        every trailing token onto ONE
				//                        node: Keys=["address","a","b","c"]
				//   range              : `address <low> to <high>`
				//                        Keys=["address",low,"to",high]
				//   hierarchical block : `address { a; b to c; }` — one
				//                        child node per entry
				//                        (Keys=["a"] / ["b","to","c"])
				//
				// Before #4521 the inline branch read only prop.Keys[1]
				// and the range branch required Keys[2]=="to", so a
				// bracket list silently kept ONLY the first IP → the
				// pool shrank to one address → premature source-port
				// exhaustion. Read the whole Keys[1:] token stream
				// (plus the block children), expanding any `<low> to
				// <high>` sub-range in place. Keys[1:] and Children are
				// mutually exclusive per the #2419 pattern: the inline
				// form has no children and the block form has no inline
				// Keys value, so reading both cannot double-append.
				if err := appendPoolAddressesWithInlineExclude(pool, prop.Keys[1:]); err != nil {
					return err
				}
				for _, addrChild := range prop.Children {
					// A block child's own Keys are the address token
					// stream (Keys[0] is the IP, not the property name).
					if err := appendPoolAddressesWithInlineExclude(pool, addrChild.Keys); err != nil {
						return err
					}
				}
			case "exclude":
				// #19581: source-pool `exclude <prefix>` (flat, bracket, or block).
				appendPoolExcludes(pool, prop.Keys[1:])
				for _, exChild := range prop.Children {
					appendPoolExcludes(pool, exChild.Keys)
				}
			case "port":
				// Port block configuration for a source pool. Supported
				// AST shapes (#3864, #2419 dual-AST-shape):
				//
				//   flat leaf  : Keys=["port","range","low",N,"high",M]
				//                Keys=["port",N]
				//                Keys=["port","deterministic","block-size",N]
				//                Keys=["port","deterministic","host","address",X]
				//   hierarchical / schema-grouped: one `port` container
				//                (schema_security.go groups the flat-set
				//                tokens) with `range`/`deterministic`
				//                children — `port { range low N high M;
				//                deterministic { block-size N; host address
				//                X } }`.
				//
				// Deterministic block-size and host address arrive on
				// SEPARATE flat-set `set` lines; before #3864 each sibling
				// `port deterministic ...` leaf reset pool.Deterministic to
				// a fresh struct (last-wins) and the host address was never
				// read off Keys, so the documented CGNAT quick-start was
				// spuriously rejected ("block-size must be > 0" / "host
				// address required"). Deterministic fields are now
				// ACCUMULATED into a single config across every shape and
				// sibling, writing only fields that are present.
				ensureDet := func() *DeterministicNATConfig {
					if pool.Deterministic == nil {
						pool.Deterministic = &DeterministicNATConfig{}
					}
					return pool.Deterministic
				}

				// setPortRange stamps a validated [lo,hi] source-port range onto
				// the pool. A malformed range (parseSourcePoolPortRange ok=false:
				// a non-canonical token, an endpoint outside 1..65535 including 0,
				// or a reversed low>high) is NEVER stamped — it records the raw
				// spec in PortRangeInvalidSpec so the strict commit gate
				// hard-rejects (operator-visible) and the snapshot builder marks
				// the pool unusable on the tolerant load / peer-sync path, rather
				// than silently defaulting the bad range to 1024-65535 PAT (#5457).
				setPortRange := func(toks []string) {
					if lo, hi, ok := parseSourcePoolPortRange(toks); ok {
						pool.PortLow = lo
						pool.PortHigh = hi
						pool.PortNoTranslation = false
						pool.PortRangeInvalidSpec = ""
					} else {
						pool.PortLow = 0
						pool.PortHigh = 0
						pool.PortNoTranslation = false
						// #15675: an EMPTY explicit range (`port range;`,
						// `port { range; }`) must not collapse to "" — that
						// is indistinguishable from "no range configured"
						// and finalize would silently widen it to
						// 1024-65535 PAT. Record a non-empty sentinel so
						// the strict gate rejects and the snapshot marks
						// the pool unusable.
						if spec := scrubSourcePoolPortInvalidSpec18771(toks); spec != "" {
							pool.PortRangeInvalidSpec = spec
						} else {
							pool.PortRangeInvalidSpec = "<empty>"
						}
					}
				}

				// Track any unrecognized/malformed bare token encountered
				// within THIS `port` node so a later valid port or
				// `no-translation` on the same node cannot clear the error
				// (`pool p1 port bogus-unknown 8080;`, `port bogus-unknown
				// no-translation;`, `port 5000 to 6000;`), while preserving
				// #13212 later-wins across explicit `range` statements.
				stickyInvalidToken := ""
				setBarePortToken := func(tok string) {
					setPortRange([]string{tok})
					if pool.PortRangeInvalidSpec != "" && stickyInvalidToken == "" {
						stickyInvalidToken = pool.PortRangeInvalidSpec
					}
				}

				// Port range / single value — flat leaf shapes
				// (Keys=["port","range",...]/["port",N]/["port",
				// "no-translation"]). #3906: `range` accepts both the Junos
				// wire shape `<low> to <high>` and the legacy `low <lo> high
				// <hi>` shape; `no-translation` preserves the source port.
				if len(prop.Keys) >= 2 && prop.Keys[1] == "range" {
					setPortRange(prop.Keys[2:])
				} else if len(prop.Keys) == 2 && prop.Keys[1] != "range" &&
					prop.Keys[1] != "deterministic" &&
					prop.Keys[1] != "block-allocation" &&
					prop.Keys[1] != "no-translation" &&
					prop.Keys[1] != "random-allocation" &&
					prop.Keys[1] != "no-random-allocation" {
					// "port N" single value — validated as a 1..65535 port via the
					// shared parser (a single token is the [N,N] range shape).
					setBarePortToken(prop.Keys[1])
				}
				// no-translation may ride along on the flat-leaf keys
				// (Keys=["port","no-translation"]). Any unrecognized trailing
				// token outside `range`/`deterministic`/`block-allocation` routes through
				// setBarePortToken so unknown tokens fail closed just like
				// braced `port { <tok>; }` (#18771).
				for _, k := range prop.Keys[1:] {
					switch k {
					case "no-translation":
						pool.PortNoTranslation = true
						pool.PortLow = 0
						pool.PortHigh = 0
						pool.PortRangeInvalidSpec = ""
					case "random-allocation":
						pool.PortRandomAllocation = true
						pool.PortNoRandomAllocationAuthored = false
					case "no-random-allocation":
						pool.PortRandomAllocation = false
						pool.PortNoRandomAllocationAuthored = true
					default:
						if len(prop.Keys) >= 2 && prop.Keys[1] != "range" && prop.Keys[1] != "deterministic" && prop.Keys[1] != "block-allocation" {
							setBarePortToken(k)
						}
					}
				}

				// Deterministic — flat leaf: Keys=["port","deterministic",...].
				if len(prop.Keys) >= 2 && prop.Keys[1] == "deterministic" {
					applyDeterministicKeys(ensureDet(), prop.Keys[2:])
				}
				// #19581: Dynamic PBA — flat leaf: Keys=["port","block-allocation",...].
				if len(prop.Keys) >= 2 && prop.Keys[1] == "block-allocation" {
					applyBlockAllocationKeys(ensureSourcePoolPBA(pool), prop.Keys[2:])
				}

				// Children — hierarchical / schema-grouped `port { ... }`.
				var applyPortFlag func(*Node)
				applyPortFlag = func(flag *Node) {
					if flag == nil {
						return
					}
					matched := false
					for _, k := range flag.Keys {
						switch k {
						case "random-allocation":
							pool.PortRandomAllocation = true
							pool.PortNoRandomAllocationAuthored = false
							matched = true
						case "no-random-allocation":
							pool.PortRandomAllocation = false
							pool.PortNoRandomAllocationAuthored = true
							matched = true
						case "no-translation":
							pool.PortNoTranslation = true
							pool.PortLow = 0
							pool.PortHigh = 0
							pool.PortRangeInvalidSpec = ""
							matched = true
						}
					}
					if !matched {
						return
					}
					for _, nested := range flag.Children {
						applyPortFlag(nested)
					}
				}
				for _, pc := range prop.Children {
					switch pc.Name() {
					case "range":
						// range <low> to <high> | range low <lo> high <hi>
						// (#3906). pc.Keys[1:] is the token slice after the
						// `range` keyword. #15675: two child-bearing
						// shapes must also be read:
						//   - hierarchical `range { <low> to <high>; }`:
						//     endpoints are CHILDREN of `range`.
						//   - legacy schema-grouped `port range 5000 to 6000`:
						//     before #16670, SetPath built port{ range;
						//     5000{to 6000} }. Tolerant loads can still read
						//     these persisted sibling endpoint trees.
						// An empty range with endpoints nowhere (siblings
						// handled by the parent loop below) records the
						// "<empty>" sentinel via setPortRange(nil) ONLY
						// when no sibling supplies them; the parent loop
						// therefore defers empty ranges — see below.
						if len(pc.Keys) > 1 {
							setPortRange(pc.Keys[1:])
						} else if len(pc.Children) > 0 {
							var toks []string
							for _, rc := range pc.Children {
								toks = append(toks, rc.Keys...)
							}
							setPortRange(toks)
						}
						// else: bare `range` — endpoints, if any, are
						// sibling port children handled by the deferred
						// pass after this loop; if none, that pass
						// records "<empty>".
					case "random-allocation", "no-random-allocation", "no-translation":
						applyPortFlag(pc)
					case "deterministic":
						applyDeterministicChildren(ensureDet(), pc)
					case "block-allocation":
						applyBlockAllocationChildren(ensureSourcePoolPBA(pool), pc)
					default:
						// Bare numeric child: `port N` grouped under a
						// modeled container becomes port { N }. Validated as a
						// 1..65535 port via the shared parser.
						// (Grouped `range` endpoints also arrive here as
						// a bare-number child with a `to <high>` grandchild;
						// they are collected by the deferred pass below,
						// so a lone token here must not stamp [N,N] first.)
						if len(pc.Keys) == 1 && len(pc.Children) == 0 {
							setBarePortToken(pc.Keys[0])
						}
					}
				}
				if stickyInvalidToken != "" {
					pool.PortLow = 0
					pool.PortHigh = 0
					pool.PortNoTranslation = false
					pool.PortRangeInvalidSpec = stickyInvalidToken
				}
				// #15675 deferred grouped-range pass for legacy split trees.
				// Before #16670, SetPath grouped flat `port range ...` as
				// port{range; <endpoint siblings>} (possibly SEVERAL range
				// leaves in ONE port node, #13212). Each bare `range` owns
				// the endpoint tokens that FOLLOW it up to the next
				// `range` child; other modifiers are not endpoints.
				// Applying them in authored order preserves later-wins
				// (a later valid range clears an earlier invalid spec
				// and vice versa). A bare range with no following
				// endpoints is truly empty -> "<empty>".
				{
					children := prop.Children
					for i, pc := range children {
						if pc.Name() != "range" || len(pc.Keys) > 1 || len(pc.Children) > 0 {
							continue
						}
						var toks []string
						complete := false
						for _, sib := range children[i+1:] {
							if sib.Name() == "range" {
								break
							}
							// A sibling endpoint group carrying its own
							// `to <high>` grandchild STARTS a new range
							// when toks already form a complete range —
							// several flat range leaves group into ONE
							// port node with a single `range` child
							// (#13212), so boundaries are endpoint
							// groups, not `range` keywords.
							// Complete means a well-formed SHAPE
							// (legacy 4-token, single, or `<lo> to
							// <hi>`), regardless of whether the
							// endpoints validate — an invalid range
							// is still a complete authored range
							// that the next endpoint group replaces.
							if len(toks) == 4 && toks[0] == "low" && toks[2] == "high" ||
								len(toks) == 1 ||
								len(toks) == 3 && toks[1] == "to" {
								setPortRange(toks)
								toks = nil
								complete = true
							}
							if sib.Name() == "no-translation" || sib.Name() == "deterministic" || sib.Name() == "block-allocation" || sib.Name() == "random-allocation" || sib.Name() == "no-random-allocation" {
								// #15935 (positional model): apply the
								// modifier AT ITS AUTHORED POSITION,
								// immediately after the range flush
								// above. Collect-and-replay-at-end
								// was wrong: a modifier before a LATER
								// range must be superseded by that
								// range (#13212 later-wins), and only
								// modifiers after the final range
								// override it. Modifiers coexist —
								// applying one never undoes another
								// (random does not supersede
								// no-translation, and vice versa a
								// later range clears no-translation
								// via setPortRange).
								switch sib.Name() {
								case "no-translation", "random-allocation", "no-random-allocation":
									applyPortFlag(sib)
								case "deterministic":
									applyDeterministicChildren(ensureDet(), sib)
								case "block-allocation":
									applyBlockAllocationChildren(ensureSourcePoolPBA(pool), sib)
								}
								continue
							}
							toks = append(toks, sib.Keys...)
							for _, gc := range sib.Children {
								toks = append(toks, gc.Keys...)
							}
						}
						// Tail: pending endpoint tokens flush as the
						// final range (superseding any modifier applied
						// before them). If a complete range already
						// flushed and only positionally-applied
						// modifiers followed, there is nothing to
						// stamp — setPortRange(nil) here would
						// fabricate "<empty>", zero the valid range,
						// clear PortNoTranslation, and erase an
						// invalid later range's strict-reject marker.
						// Only a segment with no endpoints at all is
						// the genuinely empty range.
						if toks != nil {
							setPortRange(toks)
						} else if !complete {
							setPortRange(nil)
						}
					}
				}
			case "persistent-nat":
				// #2823: default is target-host-port (the pre-#2823
				// false-flag (dst_ip, dst_port) keying) so a config that
				// configures persistent-nat with no explicit permit keeps
				// the #2819 behavior byte-identical.
				// #18771 Slice C: find-or-create so multiple sibling/packed
				// persistent-nat blocks on the same pool merge field-by-field
				// rather than resetting earlier permit/timeout fields.
				pnat := pool.PersistentNAT
				if pnat == nil {
					pnat = &PersistentNATConfig{
						InactivityTimeout: 300,
						Permit:            PersistentNATPermitTargetHostPort,
					}
				}
				parsePermit := func(v string) {
					switch v {
					case "any-remote-host":
						pnat.Permit = PersistentNATPermitAnyRemoteHost
					case "target-host":
						pnat.Permit = PersistentNATPermitTargetHost
					case "target-host-port":
						pnat.Permit = PersistentNATPermitTargetHostPort
					}
				}
				// Flat-set shape: persistent-nat collapses trailing tokens
				// onto Keys (e.g. ["persistent-nat","permit","target-host"]
				// or ["persistent-nat","inactivity-timeout","600"]).
				for i := 1; i+1 < len(prop.Keys); i++ {
					switch prop.Keys[i] {
					case "permit":
						parsePermit(prop.Keys[i+1])
					case "inactivity-timeout":
						if n, err := strconv.Atoi(prop.Keys[i+1]); err == nil {
							pnat.InactivityTimeout = n
						}
					}
				}
				// Hierarchical / schema-grouped shape: permit and
				// inactivity-timeout arrive as child leaves.
				//
				// #9235: when the tokens do NOT all collapse onto this node's
				// Keys they arrive as a nested chain, so this loop read `permit`
				// and missed `inactivity-timeout` (or vice versa) and the binding
				// kept the 300s default. Lenient path only.
				for _, pnProp := range expandRunChildren9235(prop.Children, persistentNATSchema9235()) {
					switch pnProp.Name() {
					case "permit":
						if v := nodeVal(pnProp); v != "" {
							parsePermit(v)
						}
					case "inactivity-timeout":
						if v := nodeVal(pnProp); v != "" {
							if n, err := strconv.Atoi(v); err == nil {
								pnat.InactivityTimeout = n
							}
						}
					}
				}
				pool.PersistentNAT = pnat
			case "port-overloading-factor":
				// #4291: source-pool port-overloading-factor <n>. Accepted +
				// recorded for the advisory (ValidateConfig); not enforced —
				// the SNAT allocator has no factor-scaled port budget. Flat-set
				// collapses ["port-overloading-factor","<n>"] onto Keys; the
				// hierarchical shape carries the value as nodeVal.
				if v := nodeVal(prop); v != "" {
					if n, err := strconv.Atoi(v); err == nil {
						pool.PortOverloadingFactor = n
					}
				}
			case "routing-instance":
				// #4292: source-pool translation-target routing-instance.
				// Accepted + recorded for the advisory; not enforced (the
				// dataplane does not route the post-translation packet against
				// a non-ingress table).
				if v := nodeVal(prop); v != "" {
					pool.RoutingInstance = v
				}
			default:
				// #10291: source-NAT pool leaves outside the modeled switch
				// used to be silently dropped. Preserve the authored keyword
				// so the strict uniform gate can reject it by name.
				pool.UnknownLeaves = append(pool.UnknownLeaves, prop.Name())
			}
		}
		sec.NAT.SourcePools[pool.Name] = pool
	}

	// Parse pool-utilization-alarm (iterate every sibling so folded
	// `source pool-utilization-alarm raise-threshold ...; source
	// pool-utilization-alarm clear-threshold ...;` lines merge cleanly, #18771).
	// Default-clear synthesis runs once in compileNAT after all `source` blocks.
	if alarmNodes := node.FindChildren("pool-utilization-alarm"); len(alarmNodes) > 0 {
		alarm := sec.NAT.PoolUtilizationAlarm
		if alarm == nil {
			alarm = &PoolUtilizationAlarmConfig{}
		}
		alarmSchema := refNATSourcePoolUtilAlarm.resolve()
		for _, alarmNode := range alarmNodes {
			// #10327: the alarm body is now modeled so the security closed-world
			// walker can admit its leaves. Mirror the schema walk's packed-run
			// expansion before reading children; otherwise SetPath's
			// `raise-threshold 80 clear-threshold 55` chain leaves clear nested under
			// raise and the compiler silently falls back to its raise-only default.
			alarmChildren := alarmNode.Children
			if alarmSchema != nil {
				alarmChildren = expandFlatRun(alarmChildren, alarmSchema)
			}
			for _, ap := range alarmChildren {
				switch ap.Name() {
				case "raise-threshold":
					if v := nodeVal(ap); v != "" {
						if n, err := strconv.Atoi(v); err == nil {
							alarm.RaiseThreshold = n
						} else {
							alarm.RaiseThreshold = 0
						}
					} else {
						alarm.RaiseThreshold = 0
					}
				case "clear-threshold":
					sec.NAT.poolAlarmClearExplicit = true
					if v := nodeVal(ap); v != "" {
						if n, err := strconv.Atoi(v); err == nil {
							alarm.ClearThreshold = n
						} else {
							alarm.ClearThreshold = 0
						}
					} else {
						alarm.ClearThreshold = 0
					}
				}
			}
			// Also handle flat keys: pool-utilization-alarm raise-threshold 80 clear-threshold 70
			for i := 1; i < len(alarmNode.Keys); i++ {
				if alarmNode.Keys[i] == "raise-threshold" {
					if i+1 < len(alarmNode.Keys) {
						if n, err := strconv.Atoi(alarmNode.Keys[i+1]); err == nil {
							alarm.RaiseThreshold = n
						} else {
							alarm.RaiseThreshold = 0
						}
						i++
					} else {
						alarm.RaiseThreshold = 0
					}
				} else if alarmNode.Keys[i] == "clear-threshold" {
					sec.NAT.poolAlarmClearExplicit = true
					if i+1 < len(alarmNode.Keys) {
						if n, err := strconv.Atoi(alarmNode.Keys[i+1]); err == nil {
							alarm.ClearThreshold = n
						} else {
							alarm.ClearThreshold = 0
						}
						i++
					} else {
						alarm.ClearThreshold = 0
					}
				}
			}
		}
		sec.NAT.PoolUtilizationAlarm = alarm
	}

	// #2079: pool-utilization-alarm threshold validation is NOT performed
	// here — it is a strict-vs-lenient gate (validatePoolUtilizationAlarm,
	// compiler.go typed-config phase) so the strict commit path hard-rejects
	// while the tolerant load/peer-sync path WARNS. Doing it here would hard-
	// fail CompileConfigLenient and brick a daemon restart on a legacy config
	// that was committed before #2079 added validation (#1979 doctrine).

	// Parse source NAT rule-sets
	for _, rsInst := range namedInstances(node.FindChildren("rule-set")) {
		// #3096: capture from/to scope across zone | interface |
		// routing-instance (bracket lists produce multiple scopes).
		fromScopes, toScopes := collectNATScopes(rsInst.node, true, "source")

		// Parse rules (shared across all scope-pair expansions)
		var rules []*NATRule
		for _, ruleInst := range namedInstances(rsInst.node.FindChildren("rule")) {
			rule := &NATRule{Name: ruleInst.name}
			// #14415 (DR14-H2): a match PACKED onto the rule line —
			// `rule r1 match source-address 10.0.0.0/24 { then { ... } }`
			// — sits in the rule node's Keys, not Children, so the
			// FindChildren("match") loop below never saw it: the rule
			// compiled unconstrained and matchAuthored stayed false,
			// disarming the #8430/#9874 gates. packedBodyChildren with
			// the rule schema expands that tail into the braced shape
			// (the braced body re-attaches under the deepest packed
			// node, #6818). It returns Children unchanged when there is
			// no packed tail, so braced/flat-set shapes are bit-identical.
			// The synthetic match node is FILTERED to `match` below:
			// packedBodyChildren also returns the real `then` child, and
			// feeding it to the match loop would record `then` as an
			// unknown match leaf (#9877).
			ruleNode := packedBody(ruleInst.node, refNATSourceRule.resolve())

			// #3850: iterate EVERY `match {}` block, not just the first — a
			// duplicate block (a `load merge`/`load override` that splits its
			// conditions, or a hierarchical config authored twice) must
			// AND-combine every condition, never be dropped by a FindChild-first
			// read (a fail-open widening of the NAT match). Flat-set is
			// unaffected: SetPath merges duplicate containers into one node
			// (ast_edit.go), so this only changes the hierarchical/parser shape.
			for _, matchNode := range ruleNode.FindChildren("match") {
				// #8430: the rule authored a match container. Recorded before
				// the leaves are read, so an EMPTY `match { }` is still marked.
				rule.matchAuthored = true
				// #9877 compact: a brace-elided unknown leaf never unfolds — the
				// normalizer only folds heads the schema models — so it sits in
				// the node's Keys, not its Children, and the switch below never
				// sees it. Record an unmodeled head (a modeled head with a
				// packed tail is a declined fold, #8880, not a typo).
				if len(matchNode.Keys) > 1 && !natMatchLeafKnown("source", matchNode.Keys[1]) {
					rule.UnknownMatchLeaves = appendNATUnknownMatchLeaf(rule.UnknownMatchLeaves, matchNode.Keys[1])
				}
				for _, m := range matchNode.Children {
					switch m.Name() {
					case "source-address":
						// Support bracket lists: source-address [ addr1 addr2 ... ]
						// #6693: read BOTH slots through the natMatchAddressValues
						// SSOT. The either/or form below read Keys[1:] OR the
						// children, never both, so the MIXED shape
						// `source-address <v1> { <v2>; }` — a value in the
						// identifier slot beside a block — silently dropped the
						// child tail. It is the #4121 defect (fixed for
						// `security policies ... match`) at five NAT sites; the
						// four sibling arms in this same switch already use this
						// reader.
						rule.Match.SourceAddresses = append(rule.Match.SourceAddresses, natMatchAddressValues(m)...)
						if len(rule.Match.SourceAddresses) > 0 {
							rule.Match.SourceAddress = rule.Match.SourceAddresses[0]
						}
					case "source-address-name":
						// #2416: address-book reference; resolved to prefixes at
						// snapshot-build time (appendNATSourceAddressName).
						// #3431: accumulate EVERY value of a bracket list /
						// repeated leaf (mirror firewallMatchValues) — a
						// `match source-address-name [ a b ]` used to keep only
						// the first and silently drop the rest.
						rule.Match.SourceAddressNames = append(rule.Match.SourceAddressNames, firewallMatchValues(m)...)
						if len(rule.Match.SourceAddressNames) > 0 {
							rule.Match.SourceAddressName = rule.Match.SourceAddressNames[0]
						}
					case "destination-address":
						// Support bracket lists: destination-address [ addr1 addr2 ... ]
						// #6693: read BOTH slots through the natMatchAddressValues
						// SSOT. The either/or form below read Keys[1:] OR the
						// children, never both, so the MIXED shape
						// `destination-address <v1> { <v2>; }` — a value in the
						// identifier slot beside a block — silently dropped the
						// child tail. It is the #4121 defect (fixed for
						// `security policies ... match`) at five NAT sites; the
						// four sibling arms in this same switch already use this
						// reader.
						rule.Match.DestinationAddresses = append(rule.Match.DestinationAddresses, natMatchAddressValues(m)...)
						if len(rule.Match.DestinationAddresses) > 0 {
							rule.Match.DestinationAddress = rule.Match.DestinationAddresses[0]
						} else {
							rule.Match.DestinationAddress = nodeVal(m)
						}
					case "destination-address-name":
						// #3229: address-book reference; resolved to prefixes at
						// snapshot-build time (appendNATDestinationAddressName).
						// #3431: accumulate every value (bracket list / repeated).
						rule.Match.DestinationAddressNames = append(rule.Match.DestinationAddressNames, firewallMatchValues(m)...)
						if len(rule.Match.DestinationAddressNames) > 0 {
							rule.Match.DestinationAddressName = rule.Match.DestinationAddressNames[0]
						}
					case "destination-port":
						// #3429 (H03): route source-NAT destination-port through
						// the shared DNAT port-list parser. The old scalar path
						// read only nodeVal/single child, so a flat-set
						// `destination-port 20000 to 20003` (collapsed onto
						// Keys=[destination-port 20000 to 20003], no children)
						// silently kept only the first port. parseDNATPortList
						// handles bracket lists and `low to high` ranges in both
						// the hierarchical and flat-set AST shapes.
						dports, dinvalid, drev := parseDNATPortList(m)
						rule.Match.DestinationPorts = append(rule.Match.DestinationPorts, dports...)
						rule.Match.InvalidDestinationPorts = append(rule.Match.InvalidDestinationPorts, dinvalid...)
						rule.Match.ReversedDestinationPortRanges = append(rule.Match.ReversedDestinationPortRanges, drev...)
						if rule.Match.DestinationPort == 0 && len(rule.Match.DestinationPorts) > 0 {
							rule.Match.DestinationPort = rule.Match.DestinationPorts[0]
						}
					case "application":
						// #3431: accumulate every application (bracket list /
						// repeated) — `match application [ a b ]` used to keep
						// only the first and silently drop the rest.
						rule.Match.Applications = append(rule.Match.Applications, firewallMatchValues(m)...)
						if len(rule.Match.Applications) > 0 {
							rule.Match.Application = rule.Match.Applications[0]
						}
					default:
						// #9877: record the unknown leaf instead of silently
						// dropping it. The strict commit path rejects it at
						// SchemaValidate (closedWorld match subtree); the
						// tolerant path downgrades that to a log line, so the
						// record is what lets the lenient gate warn and the
						// snapshot builder fail closed.
						rule.UnknownMatchLeaves = appendNATUnknownMatchLeaf(rule.UnknownMatchLeaves, m.Name())
					}
				}
			}

			// #3850: iterate EVERY `then {}` block, not just the first. A NAT
			// rule carries a single translation action, so a duplicate then
			// block resolves last-wins (Junos merges duplicate stanzas) — the
			// second block's action is applied, never silently dropped. RESET
			// the translation spec at the top of each block so only the LAST
			// block's fields survive: a source-nat then-block is a COMPLETE,
			// mutually-exclusive spec (interface | pool | off), so without the
			// reset a first `interface` block would leave Interface=true stale
			// under a second `pool` block (both fields set → the dataplane's
			// field precedence, not true last-wins). NATThen carries only these
			// translation-mode fields, so a whole-struct reset is safe (#3850
			// review).
			for _, thenNode := range ruleNode.FindChildren("then") {
				rule.Then = NATThen{}
				rule.unknownThenLeaves = nil
				rule.rulePersistentNAT = rulePersistentNATState14626{Timeout: -1}
				rule.thenAuthored = natThenAuthoredOccurrences(thenNode, "source-nat")
				rule.rulePersistentNAT = scanRulePersistentTail14626(thenNode)
				recordSourceNATUnknownThen(rule, thenNode)
				// #7014: the FULLY-COMPACT authoring `then source-nat off;`
				// packs every token onto the `then` node itself, so there is no
				// `source-nat` CHILD for the loop below to find and the action
				// set came back EMPTY. The zero-action arm then rejected a
				// stanza that visibly carries an action, with a message saying
				// it "carries no translation action" — a legal Junos spelling
				// refused with a diagnostic that contradicts the config in front
				// of the operator.
				//
				// It failed CLOSED, so no traffic was ever mishandled; the cost
				// was a correct config that would not commit.
				//
				// Read DELIBERATELY the same way as the packed CHILD spelling
				// (`then { source-nat pool P off; }`) one level down: the first
				// action token wins and the result counts as ONE action. That is
				// not the ideal semantics -- a packed contradiction should be
				// rejected -- but it is #7033's whole subject, and #7033's gate
				// message names the packed class as the open case. Narrowing it
				// in this ONE spelling would make that message half-false and
				// leave two packed spellings behaving differently. Uniformity
				// here means #7033 closes the class in one move.
				applyPackedNATThenTokens7014(&rule.Then, thenNode.Keys, "source-nat", NATSource)
				for _, t := range thenNode.Children {
					if t.Name() == "source-nat" {
						if len(t.Keys) >= 2 {
							switch t.Keys[1] {
							case "interface":
								rule.Then.Type = NATSource
								rule.Then.Interface = true
							case "off":
								rule.Then.Type = NATSource
								rule.Then.Off = true
							case "pool":
								rule.Then.Type = NATSource
								if len(t.Keys) >= 3 {
									rule.Then.PoolName = t.Keys[2]
								}
							}
						} else {
							// #5628: read EVERY hierarchical terminal child, not
							// the first one only (the former `else if` chain
							// silently picked interface > off > pool by child
							// order). A well-formed `source-nat { pool P; }` still
							// sets exactly one field, so this is bit-identical for
							// a valid single-child block. A CONTRADICTORY
							// single-node block such as `source-nat { interface;
							// pool P; }` now sets BOTH fields, so the resolved
							// NATThen faithfully carries two terminal actions and
							// validateNATTerminalActionCardinalityStrict rejects it
							// (strict commit) / warns (tolerant load) instead of
							// silently reinterpreting it.
							if t.FindChild("interface") != nil {
								rule.Then.Type = NATSource
								rule.Then.Interface = true
							}
							if t.FindChild("off") != nil {
								rule.Then.Type = NATSource
								rule.Then.Off = true
							}
							if poolNode := t.FindChild("pool"); poolNode != nil {
								rule.Then.Type = NATSource
								rule.Then.PoolName = nodeVal(poolNode)
							}
						}
					}
				}
			}

			// thenAuthored, unknownThenLeaves, and Then are all scoped to the
			// winning `then` container (#3850 last-wins).
			// #9874: poison a rule whose authored `match` constrains nothing, so
			// the tolerant load / peer-sync path ships it fail-closed instead of
			// as an unconstrained catch-all. The SAME predicate the #8430 strict
			// gate uses (single source of truth), evaluated AFTER every `match`
			// block is read (#3850) so an empty duplicate block cannot poison a
			// sibling block's valid criteria. Set on both paths: a strict config
			// carrying it is rejected by the gate before any snapshot exists.
			// Scope expansion below shares these rule pointers, so one write
			// covers every expanded rule-set.
			rule.LenientMatchDropped = rule.matchAuthored && !natMatchIsConstrained(rule.Match)
			rules = append(rules, rule)
		}

		// Expand Cartesian product of from-scopes × to-scopes (#3096).
		for _, fs := range fromScopes {

			for _, ts := range toScopes {
				rs := &NATRuleSet{
					Name:  rsInst.name,
					Rules: rules,
				}
				applyNATFromScope(rs, fs)
				applyNATToScope(rs, ts)
				sec.NAT.Source = append(sec.NAT.Source, rs)
			}
		}
	}
	return nil
}

// recordSourceNATUnknownThen records source-NAT action keywords that the
// compiler does not consume. The `pool <name>` mode itself is consumed, and
// the persistent-nat tail after it (plus after interface/off) is now modeled
// by scanRulePersistentTail14626 (#14626) — so scanning stops at `pool` or
// `persistent-nat` and never records the modeled tail as unknown. Unknown
// siblings of the source-nat action itself are still recorded (#10294).
func recordSourceNATUnknownThen(rule *NATRule, thenNode *Node) {
	if rule == nil || thenNode == nil {
		return
	}
	add := func(keyword string) {
		if keyword == "" {
			return
		}
		for _, existing := range rule.unknownThenLeaves {
			if existing == keyword {
				return
			}
		}
		rule.unknownThenLeaves = append(rule.unknownThenLeaves, keyword)
	}
	scan := func(tokens []string) {
		for i := 0; i < len(tokens); i++ {
			switch tokens[i] {
			case "interface", "off":
				// Known terminal modes; a following persistent-nat tail is
				// modeled (#14626) and rejected by that gate, not here.
				if i+1 < len(tokens) && tokens[i+1] == "persistent-nat" {
					return
				}
			case "pool":
				// Consume the pool name; the persistent-nat tail after it is
				// modeled (#14626), so stop rather than scanning it as
				// unknown action keywords.
				if i+1 < len(tokens) {
					i++
				}
				return
			case "persistent-nat":
				return
			default:
				add(tokens[i])
			}
		}
	}
	var scanNode func(*Node)
	scanNode = func(node *Node) {
		if node == nil {
			return
		}
		switch node.Name() {
		case "interface", "off":
			for _, child := range node.Children {
				if child != nil && child.Name() == "persistent-nat" {
					continue
				}
				scanNode(child)
			}
		case "pool", "persistent-nat":
			// The pool node owns the modeled persistent-nat tail (#14626).
		default:
			// Do not descend into an unrecognised container: #7033's
			// zero-action ordering must remain owned by NAT cardinality.
			add(node.Name())
		}
	}

	// Fully compact: `then source-nat <action> ...;`.
	if len(thenNode.Keys) >= 2 && thenNode.Keys[1] == "source-nat" {
		scan(thenNode.Keys[2:])
	}

	// Hierarchical and packed-child forms: `then { source-nat ... }`.
	for _, child := range thenNode.Children {
		if child.Name() != "source-nat" {
			add(child.Name())
			continue
		}
		if len(child.Keys) >= 2 {
			scan(child.Keys[1:])
		}
		for _, leaf := range child.Children {
			scanNode(leaf)
		}
	}
}

// applyPackedNATThenTokens7014 reads a terminal action packed onto the `then`
// node's OWN Keys, as the fully-compact `then source-nat off;` spelling
// produces (#7014).
//
// keys is thenNode.Keys, i.e. ["then", "<kind>", <action tokens...>]. It is a
// no-op for every other shape: the hierarchical `then { ... }` and the flat-set
// form both put <kind> in a CHILD, so keys is just ["then"] and this returns
// before touching anything.
//
// First action token wins, matching the packed-child read one level down. See
// the call site for why that uniformity is deliberate rather than an oversight.
func applyPackedNATThenTokens7014(then *NATThen, keys []string, kind string, typ NATType) {
	if len(keys) < 3 || keys[1] != kind {
		return
	}
	switch keys[2] {
	case "interface":
		if typ != NATSource {
			return
		}
		then.Type = typ
		then.Interface = true
	case "off":
		then.Type = typ
		then.Off = true
	case "pool":
		if len(keys) < 4 {
			return
		}
		then.Type = typ
		then.PoolName = keys[3]
	}
}
