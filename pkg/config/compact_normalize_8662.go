package config

// Brace-elided ("compact") statement normalization — #8662, first increment of
// the #2419 normalizer.
//
// Junos accepts a stanza's body without braces:
//
//	match { source-address a1; }     the braced form
//	match source-address a1;         the same statement, braces elided
//
// The parser represents them differently. Braced gives a container node with a
// child; elided packs the whole tail onto the container's own Keys:
//
//	BLOCK    Keys=[match]                   children=[ Keys=[source-address a1] ]
//	COMPACT  Keys=[match source-address a1] children=[]
//
// A compiler stanza that reads only `prop.Children` — which most do — therefore
// sees nothing in the elided form, and the statement is silently dropped on a
// commit that reports success. `pkg/config/testdata/compact_block_divergences_2419.txt`
// is the measured inventory of that: 433 sites, of which 414 compile the elided
// spelling to a config identical to an EMPTY stanza.
//
// This pass rewrites the packed form into the braced form so both spellings
// compile identically. It is deliberately SCOPED for this increment (see
// compactNormalizeInScope) rather than applied to all 433: the full sweep is
// the #2419 normalizer proper, whose stated goal in
// compact_block_inventory_regen_2419_test.go is to "drive this file to zero
// data lines".
//
// WHY TRUNCATING THE TAIL IS SAFE HERE, and why that is not a general licence.
// Some containers DO read their packed tail — `redundancy-group 0 node 0
// priority 200` is the shipped HA config's spelling, and compileChassis reads
// the value straight out of the node's key tail (see the `packedTail` opt-in in
// schema.go). Moving such a tail into a child would BREAK those readers.
//
// Every site in scope here is one the inventory records as DIVERGENT with the
// elided form compiling to the empty stanza — which is a positive measurement
// that the tail is currently ignored at that container. So there is nothing to
// break: the value reaches no reader today. The inventory is the safety
// evidence, and a site may only be added to this pass's scope once it appears
// there.
func normalizeCompactStanzas(tree *ConfigTree) int {
	if tree == nil {
		return 0
	}
	changed := normalizeCompactStanzasWithScope(tree, compactNormalizeInScope)
	changed += normalizeElidedSecurityIdentity16296(tree.Children)
	return changed + normalizePackedStaticRouteQualifiedNextHop(tree)
}

// normalizeCompactStanzasWithScope is normalizeCompactStanzas with the scope
// decision supplied by the caller. Production has exactly one caller and passes
// compactNormalizeInScope; tests pass a recorder to observe which keys the pass
// consults, or a widened predicate to explore past a refusal.
//
// An injection point rather than a reassignable package var, deliberately: a
// mutable global is reassignable by anything in the package, a test that
// forgets to restore it poisons every later test, and it makes t.Parallel() a
// data race. None of those failure modes announce themselves. This shape has no
// rule to remember. (Design: team-lead, reviewing the var form.)
func normalizeCompactStanzasWithScope(tree *ConfigTree, inScope func(containerKeyword, head string) bool) int {
	if tree == nil {
		return 0
	}
	return normalizeCompactNodes(tree.Children, setSchema, inScope)
}

func normalizeCompactNodes(nodes []*Node, schema *schemaNode, inScope func(containerKeyword, head string) bool) int {
	return normalizeCompactNodesWithPackedTailGate18771(nodes, schema, inScope, nil, false, 0, false)
}

func normalizeCompactNodesWithPackedTailGate18771(nodes []*Node, schema *schemaNode, inScope func(containerKeyword, head string) bool, run *packedTailGateRun18771, readOnly bool, targetID uint64, removeTarget bool) int {
	if schema == nil {
		return 0
	}
	n := 0
	for i, node := range nodes {
		if node == nil || len(node.Keys) == 0 {
			continue
		}
		if readOnly && run != nil && node.packedTailSite18771 != 0 {
			run.recordPackedTail18771(node, "", "", 0, true)
		}
		kw := node.Keys[0]
		child := schemaChildFor(schema, kw) // #9685
		if child == nil {
			continue
		}
		// #9620: a brace-elided routing instance packs its statements onto the
		// instance NAME's node, which no (container, head) scope pair can name.
		if !readOnly && schema == schemaRoutingInstances && child == schema.wildcard {
			n += normalizeElidedRoutingInstance9620(node, child)
		}
		// #15062 (A01-01): a top-level brace-elided interface packs the
		// interface NAME onto the `interfaces` node's own Keys, which no
		// (container, head) scope pair can name either (#8879). Fold it
		// into the braced shape before dispatch/compiler ever see it;
		// otherwise compileInterfaces turns the body's first child
		// (`unit`, ...) into a phantom interface and loses the named one.
		// The node may sit at the root (schema == setSchema) or inside a
		// groups body, where the walk carries the groups-wildcard schema
		// whose children mirror setSchema (schema.go init). Requiring an
		// `interfaces` child that is schemaInterfaces covers both without
		// matching an unrelated `interfaces` container deeper in the tree
		// (e.g. class-of-service, whose interfaces child is a different
		// schema node).
		if !readOnly && kw == "interfaces" && child == schemaInterfaces {
			n += normalizeElidedInterface15062(node)
		}
		// #18771 Slice C / #19422: peel top-level/container wildcard elisions
		// (`routing-instances <ri> ...`, `bridge-domains <bd> ...`, and
		// `security address-book <book> ...`) into their braced container
		// shape before recursion, mirroring normalizeElidedInterface15062.
		// For `routing-instances`, normalizeElidedRoutingInstancesContainer19422
		// folds both packed tails (`len(node.Keys) > 2`) and braced elided
		// instances (`routing-instances ri1 { ... }`), while preserving the
		// #9657 named container root shape (`routing-instances extra {
		// apply-groups-except G; ri7 { instance-type ...; } }`).
		if !readOnly && kw == "routing-instances" && child == schemaRoutingInstances {
			n += normalizeElidedRoutingInstancesContainer19422(node)
		}
		if !readOnly && kw == "bridge-domains" && child == schemaBridgeDomains {
			n += normalizeElidedWildcardContainer18771(node, "")
		}
		if !readOnly && kw == "address-book" && child == schemaSecurity.children["address-book"] &&
			!declineStrandingFold8880(nodes, i, child) {
			n += normalizeElidedWildcardContainer18771(node, "global")
		}
		// #19201: fold elided `bgp multihop { ttl N; }` / `bgp multihop ttl N;`
		// before packed-tail recording, validation, duplicate-block merge, and
		// compilation so the elided body's `ttl` is never dropped to default 64.
		if !readOnly && kw == "bgp" && len(node.Keys) >= 2 && node.Keys[1] == "multihop" &&
			child.children["multihop"] != nil && !declineStrandingFold8880(nodes, i, child) {
			n += normalizeElidedBGPMultihop19201(node)
		}
		// The node's own identity is its keyword plus its declared args.
		identity := 1 + child.args
		// #8763: a compoundKey container carries its second key as an
		// enumerated CHILD rather than an `args` token, so `identity` does not
		// count it. `family inet` is one node whose schema is
		// family.children["inet"]; without this the recursion below would hand
		// that node's children the schema for `family`, advancing the schema
		// one level where the node advanced two, and NOTHING beneath a braced
		// `family inet { … }` would ever be visited -- not "declined to fold",
		// never asked.
		//
		// It bites exactly where the second token is a child keyword. `unit 0`
		// is unaffected because there the second token is an instance arg and
		// `args` is precisely what `identity` counts. Every compoundKey
		// declaration in the schema is named `family`
		// (TestCompoundKeyNodesAreExactlyTheFamilyNodes8763), so this is a
		// bounded surface rather than an open-ended one.
		childSub := child
		if child.compoundKey && len(node.Keys) > identity {
			if sub, ok := child.children[node.Keys[identity]]; ok && sub != nil {
				identity++
				childSub = sub
			}
		}
		// #8850: a node may carry a packed tail AND a braced body at once --
		// `security { zones security-zone z1 { host-inbound-traffic { ... } } }`
		// is Keys=["zones","security-zone","z1"] with Children=[the zone body].
		// The old `len(node.Children) == 0` guard declined those silently, so an
		// elided container brace dropped the ENTIRE stanza: zones=0, screens=0,
		// filters=0, with no error on either path.
		//
		// The body must be re-attached UNDER the deepest packed node, never left
		// as a SIBLING of it. Leaving it as a sibling is wrong in the silent
		// direction and is the trap this fix nearly shipped: the zone then
		// EXISTS with an empty body, which reads as configured and is worse than
		// the zone being absent. Measured on the way: braced gave
		// hostInboundTraffic=[ping], sibling-attachment gave <nil>.
		//
		// Same rule packedBodyChildren already applies for READERS (#6821): they
		// spell one path, so the nested block belongs under the deepest packed
		// node.
		if len(node.Keys) > identity {
			head := node.Keys[identity]
			// The tail only reads as an elided BODY if its first token names a
			// child of this container. Otherwise it is this node's own
			// multi-value payload (a bracketed list, a multi: true leaf) and
			// must be left alone.
			// The container the scope predicate is asked about is the one that
			// actually HOLDS the head. After a compoundKey descent that is the
			// sub-key (`inet`), not the compound keyword (`family`) -- which is
			// the same pair production already asks for the separately-braced
			// spelling `family { inet filter …; }`, so the two spellings resolve
			// to one scope entry instead of two.
			ckw := kw
			if childSub != child && identity >= 2 {
				ckw = node.Keys[identity-1]
			}
			// #19203: `security/address-book/*` (named address books, #15672)
			// declares `packedStatements: true`, but its wildcard node carries
			// the operator's book name in `kw` rather than the `address-book`
			// keyword, so `inScope(kw, head)` never matched and packed runs
			// like `b1 address a1 10.0.0.1/32 address-set s1 address a1;` were
			// never split. Resolve named books against the `"address-book"`
			// container keyword (matching `TestPackedOptInHoldsForEveryLeafPair8768`).
			if schema == schemaSecurity.children["address-book"] && child == schema.wildcard && !isApplyStatementNode(node) {
				ckw = "address-book"
			}
			fold18771, removed18771 := false, false
			if _, isBody := childSub.children[head]; isBody {
				fold18771 = inScope(ckw, head)
				if targetID != 0 && node.packedTailSite18771 == targetID {
					if removeTarget {
						quoted := keyMask(node.KeysQuoted, len(node.Keys))
						bracketed := keyMask(node.KeysBracketed, len(node.Keys))
						closed := node.BracketedClosed
						node.replaceKeys(node.Keys[:identity],
							maskSlice(quoted, 0, identity),
							maskSlice(bracketed, 0, identity), closed)
						node.IsLeaf = false
						removed18771 = true
						n++
					} else {
						fold18771 = true
					}
				}
				if !fold18771 && !removed18771 && run != nil {
					run.recordPackedTail18771(node, ckw, head, identity, readOnly)
				}
			}
			if removed18771 {
				// R_i keeps the bare-identity stub and its pre-existing children.
			} else if fold18771 && !readOnly {
				// #8880: DECLINE rather than STRAND. The parser splits a run of
				// statements packed onto an elided container's line into
				// SIBLINGS, and only the first carries the container keyword:
				//
				//	security { policies from-zone a to-zone b {…} from-zone c to-zone d {…} }
				//	  -> [policies from-zone a to-zone b]{…}   and   [from-zone c to-zone d]{…}
				//
				// Folding only the first builds `policies { from-zone a … }` and
				// leaves the second as a sibling of `policies` — a `from-zone`
				// node directly under `security`, a position the schema does not
				// model and the compiler silently ignores. Measured: a whole
				// zone-pair policy set discarded on a clean commit.
				//
				// So if the NEXT sibling is a continuation of the container this
				// fold would create, take neither half: leave the tree exactly as
				// authored. Declining is the established response (#8866) and it
				// is the only one available here — absorbing the sibling would
				// mean rewriting the PARENT's child slice, which this walk does
				// not hold.
				//
				// The check is deliberately "is a declared child of the
				// container", not "is unambiguous". 348 of 384 (parent,
				// container) pairs share no child name, but 36 do — e.g.
				// `class-of-service > interfaces` shares `classifiers` with its
				// own parent — and for those a continuation cannot be told from
				// a sibling at all. Declining covers both.
				if declineStrandingFold8880(nodes, i, childSub) {
					continue
				}
				tail := append([]string(nil), node.Keys[identity:]...)
				body := node.Children
				// #8921: KeysQuoted and KeysBracketed are PER-KEY masks (ast.go:
				// nil, or exactly len(Keys)), so they have to move with the keys
				// or they describe the wrong tokens. This fold used to move only
				// Keys: the container kept a mask longer than its own Keys and
				// every statement it created carried none. The authored quote was
				// therefore gone by the time the #9027 self-repeat gate read it,
				// and `group g1 export A "export";` was REFUSED at commit while
				// `group g1 { export A "export"; }` committed -- two spellings of
				// one statement, split by the pass whose job is to make them one.
				quoted := keyMask(node.KeysQuoted, len(node.Keys))
				bracketed := keyMask(node.KeysBracketed, len(node.Keys))
				bracketedClosed := node.BracketedClosed
				// #9635: built before the key-span rebuild below and sliced over
				// the same span as tail, so the splitter sees the exact authored
				// run instead of a container identity measured after truncation.
				// Truncating node.Keys first would hand it an empty mask.
				tailValues := maskSlice(authoredValueMask9635(quoted, bracketed, len(node.Keys)), identity, len(node.Keys))
				node.Children = nil
				node.IsLeaf = false
				stmts := splitPackedStatements8768(tail, childSub, tailValues)
				// #14343: decline when the braced body would land on a leaf.
				// Resolve the last packed statement's schema exactly as the
				// splitter does; if it is a leaf (children and wildcard both
				// nil, e.g. security-zone screen/description), it cannot own
				// the body. Attaching interfaces/host-inbound/address-book
				// there silently dropped them because zone readers ignore
				// leaf children. Declining leaves the tree as authored; the
				// zone statement-tail / unknown-child gates then reject or
				// warn instead of publishing an empty zone. Container and
				// wildcard heads keep the existing attachment.
				//
				// #15139: decline only when the packed statement already
				// consumed its own value. A value leaf authored as the bare
				// keyword (`system-services { ping; }`,
				// `loss-priority { high; }`) carries no value token yet:
				// the braced body IS its value in the braced spelling, and
				// leaf readers (nodeVal, host-inbound value children) read
				// it from Children. Declining those rejected the #8850
				// partially-elided host-inbound spelling at strict commit
				// and silently dropped it on tolerant load. A flag leaf
				// (args == 0, e.g. `discard { ... }`) is already complete
				// as the bare keyword, so its body still declines.
				declineLeafBody14343 := false
				if len(body) > 0 && len(stmts) == 1 {
					if cs := resolveSchemaChild(childSub, stmts[0][0]); cs != nil {
						_, refined := consumeNodeKeys(stmts[0], cs)
						if refined != nil && refined.children == nil && refined.wildcard == nil &&
							len(stmts[0]) >= 1+refined.args {
							declineLeafBody14343 = true
						}
					}
				}
				if (len(body) > 0 && len(stmts) > 1) || declineLeafBody14343 {
					node.Children = body
				} else {
					node.replaceKeys(node.Keys[:identity],
						maskSlice(quoted, 0, identity),
						maskSlice(bracketed, 0, identity), bracketedClosed)
					// splitPackedStatements8768 returns consecutive slices of
					// tail, so each statement's mask starts where the previous
					// statement's keys ended.
					off := identity
					for i, stmt := range stmts {
						child := &Node{Keys: stmt, IsLeaf: true}
						child.setKeysQuoted(maskSlice(quoted, off, off+len(stmt)))
						child.setKeysBracketed(maskSlice(bracketed, off, off+len(stmt)), bracketedClosed)
						off += len(stmt)
						// The braced body belongs to the LAST packed statement --
						// the deepest node the run names. Attaching it to the
						// container, or to every statement, invents structure the
						// operator did not write.
						if i == len(stmts)-1 && len(body) > 0 {
							child.Children = body
							child.IsLeaf = false
						}
						node.Children = append(node.Children, child)
					}
					n++
				}
			}
		}
		if !readOnly {
			n += splitBracedPackedChildren8886(node, childSub)
		}
		n += normalizeCompactNodesWithPackedTailGate18771(node.Children, childSub, inScope, run, readOnly, targetID, removeTarget)
	}
	return n
}

// splitPackedStatements8768 divides a packed tail into one node per STATEMENT,
// instead of moving the whole run into a single child.
//
// The fold emitted `tail` as one node, which is right only when the run holds
// one statement. A run may hold several, and then every statement after the
// first was swallowed into the first one's Keys and lost:
//
//	policy p1 pre-shared-key ascii-text SEKRIT mode main;
//	  before -> policy p1 { [pre-shared-key ascii-text SEKRIT mode main] }
//	  after  -> policy p1 { [pre-shared-key ascii-text SEKRIT] [mode main] }
//
// THE BOUNDARY IS ANSWERED BY consumeNodeKeys, NOT GUESSED. Asking "is this
// token a sibling keyword" is not sufficient and is actively wrong: a VALUE may
// coincide with a sibling keyword. The measured case is
// `then { source-nat pool P persistent-nat permit off; }`, where `off` is a
// source-nat child AND a value inside the persistent-nat sub-grammar.
// Splitting on the name invents a second translation action — there is a cell
// for it, TestOpenWorldTailContainingOffStillCommits_7033 (since #14626 the
// tail is modeled, so `permit off` rejects as an invalid permit value, never
// as a fabricated exemption), and it is why the name-matching version of this
// function was abandoned.
//
// So this borrows packedBodyChildren's contract: consume each statement by the
// schema's own count, and THE MOMENT a token leaves the modelled grammar, stop
// and hand back the whole tail unsplit. Not guessing is the entire safety
// argument; a partial split is worse than none because it publishes a shape the
// operator did not write.
func splitPackedStatements8768(tail []string, container *schemaNode, valueMask []bool) [][]string {
	if len(tail) == 0 || container == nil || !container.packedStatements {
		return [][]string{tail}
	}
	var out [][]string
	rest := tail
	for len(rest) > 0 {
		childSchema := resolveSchemaChild(container, rest[0])
		if childSchema == nil {
			// Outside the modelled grammar: do not guess where the next
			// statement starts. Everything measured so far is discarded and the
			// tail is returned whole, which is the pre-#8768 behaviour.
			return [][]string{tail}
		}
		n, refined := consumeNodeKeys(rest, childSchema)
		if n <= 0 || n > len(rest) {
			return [][]string{tail}
		}
		// #9635: a multi / valueList leaf keeps the tokens the operator AUTHORED
		// as values -- quoted, or inside the same `[ ... ]` list -- even when one
		// of them spells a sibling keyword. `proposals [ P "proposal-set" ]`
		// referenced a proposal merely NAMED like the `proposal-set` statement,
		// and ending the run there produced a valueless `proposal-set;` that
		// SchemaValidate refused.
		//
		// Bounded to leaves that can own another value, so the fixed-arity case
		// is untouched: `pre-shared-key ascii-text "s" "mode" aggressive` is
		// saturated after its two args and the quoted `"mode"` still begins the
		// next statement, exactly as master splits it.
		if off := len(tail) - len(rest); valueMask != nil {
			n += authoredValueRun9635(childSchema, valueMask, off+n)
			if n > len(rest) {
				return [][]string{tail}
			}
		}
		// A CONTAINER head followed by more tokens is a NESTED ELISION, and the
		// run cannot be split through it: nothing says whether what follows is
		// the container's own elided BODY or a sibling statement. Splitting
		// guesses "sibling", and that guess silently reparents data:
		//
		//	global address-set s1 address a1;
		//	  split   -> address-set s1 (EMPTY) + a top-level address a1
		//	             with no prefix
		//	  whole   -> address-set s1 with member a1        (master, correct)
		//
		// The set still EXISTS after the bad split, just empty, with a phantom
		// address beside it -- an object that reads as configured, which is the
		// inversion this whole line of work exists to avoid. Both paths are
		// silent: strict and lenient accept it either way.
		//
		// Returning the tail whole is exactly the pre-#8768 behaviour for this
		// shape, so a container head costs the run its split rather than its
		// meaning.
		if len(childSchema.children) > 0 && n < len(rest) {
			// #9620 H11: the head's own ELIDED BODY, when the schema says the
			// following tokens are beneath it. Walk forward while each token
			// resolves at the head or deeper, and stop at the first token the
			// CONTAINER declares instead: that one begins a sibling statement.
			//
			// This keeps the case the blanket refusal above protected.
			// `global address-set s1 address a1`: `address` IS declared by
			// `address-set`, so it is consumed into the set's statement and the
			// run still returns whole, exactly as before. The measured loss is
			// the other shape: with container `inet`,
			// `filter input f1 address 10.0.0.1/24` consumed `input f1` under
			// `filter`, then found `address` declared by `inet` and not by
			// `filter` -- so the address belongs beside the filter, not inside
			// it. Returning the tail whole dropped it, and in the unit-elided
			// spelling the filter with it.
			//
			// The boundary is all this computes; the statements stay FLAT and
			// the nesting inside one is left to the ordinary fold, which
			// already admits `(filter, input)`.
			// The REFINED schema, not the declared child: a compoundKey head
			// such as `family inet` descends one level, and the tokens after it
			// are declared by `inet`, not by `family`. Passing the unrefined
			// node made the walk decline every run under a compound head.
			end, ok := packedStatementEnd9620(rest, n, container, refined)
			if !ok {
				return [][]string{tail}
			}
			n = end
		}
		out = append(out, append([]string(nil), rest[:n]...))
		rest = rest[n:]
	}
	if len(out) <= 1 {
		return [][]string{tail}
	}
	return out
}

// packedStatementEnd9620 returns where a statement that begins with a CONTAINER
// head ends, given the tokens after that head.
//
// The walk keeps the open schema levels: the container itself, the head, and
// whatever the head's own tokens descend into. A token is consumed into this
// statement when any level BELOW the container declares it, and the statement
// ends at the first token only the container declares. A token no open level
// declares answers false, so the caller returns the tail whole, which is the
// pre-#9620 answer for an unmodelled run.
func packedStatementEnd9620(rest []string, headLen int, container, headSchema *schemaNode) (int, bool) {
	if headLen <= 0 || headLen > len(rest) {
		return 0, false
	}
	open := []*schemaNode{headSchema}
	pos := headLen
	for pos < len(rest) {
		level := -1
		var cs *schemaNode
		for i := len(open) - 1; i >= 0; i-- {
			if c := resolveSchemaChild(open[i], rest[pos]); c != nil {
				level, cs = i, c
				break
			}
		}
		if cs == nil {
			// Not declared below the container. If the CONTAINER declares it,
			// the statement ends here and a sibling begins; otherwise the run
			// is outside the modelled grammar and the caller declines.
			if resolveSchemaChild(container, rest[pos]) != nil {
				return pos, true
			}
			return 0, false
		}
		n, refined := consumeNodeKeys(rest[pos:], cs)
		if n <= 0 || pos+n > len(rest) {
			return 0, false
		}
		open = append(open[:level+1], refined)
		pos += n
	}
	return pos, true
}

// normalizeCompactForValidation returns a tree with implicit-inet firewall
// filters canonicalized and admitted compact stanzas folded for validation.
//
// It never mutates the argument: SchemaValidate runs on the operator's
// candidate tree, which the caller persists, so folding in place would rewrite
// the stored configuration as a side effect of checking it. When nothing folds
// the original is returned and the clone is discarded.
func normalizeCompactForValidation(tree *ConfigTree) *ConfigTree {
	if tree == nil {
		return nil
	}
	clone := tree.Clone()
	changed := normalizeCompactStanzas(clone)
	changed += normalizeImplicitInetFilters9899(clone)
	if changed == 0 {
		return tree
	}
	return clone
}

// declineStrandingFold8880 reports whether the node at index i must NOT be
// folded because the sibling that follows it is a continuation of the container
// the fold would create.
//
// A continuation is a following sibling whose head names a declared child of
// that container. Such a sibling can only have come from the same packed run —
// the schema does not model it in the parent's position — so folding the first
// half while leaving it behind produces a tree the compiler cannot represent.
func declineStrandingFold8880(nodes []*Node, i int, container *schemaNode) bool {
	if container == nil || i+1 >= len(nodes) {
		return false
	}
	next := nodes[i+1]
	if next == nil || len(next.Keys) == 0 {
		return false
	}
	_, isChild := container.children[next.Keys[0]]
	return isChild
}

// splitBracedPackedChildren8886 splits a child statement whose Keys carry MORE
// THAN ONE statement, inside an INTACT braced body.
//
//	security { flow { aging { early-ageout 10 high-watermark 90; } } }
//	  parses to ONE leaf  [early-ageout 10 high-watermark 90]
//	  compiles to         early-ageout=10, high-watermark=0
//
// The value of every statement after the first is silently discarded, on a
// clean commit. This is NOT the brace-elision shape: the container's brace is
// present and nothing is elided — the operator merely omitted a semicolon,
// which is the commonest typo there is, and `show configuration` renders it back
// exactly as written.
//
// It reuses splitPackedStatements8768 and is gated on the SAME opt-in, so one
// flag governs both spellings of a packed run rather than a container being
// fixed for the elided form and left broken for the braced one. A container that
// has not opted in is untouched.
//
// Unlike the #8880 stranding case this split is reachable: here the CONTAINER is
// the node being visited, so its Children slice is in hand and can be rewritten.
// There it was the parent's slice, which the walk does not hold.
func splitBracedPackedChildren8886(node *Node, container *schemaNode) int {
	if node == nil || container == nil || !container.packedStatements {
		return 0
	}
	var out []*Node
	changed := 0
	for _, ch := range node.Children {
		// Only a childless leaf can be a packed RUN. A node with children is a
		// braced body, and splitting it would have to decide which statement
		// the body belongs to — the ambiguity #8850 declines rather than guess.
		if ch == nil || len(ch.Children) > 0 || len(ch.Keys) < 2 {
			out = append(out, ch)
			continue
		}
		// #8921: the per-key masks travel with the keys onto every statement
		// built from a slice of ch.Keys, which otherwise loses the authored
		// quote/bracket bit of each token. (The split DECISION does not read
		// them yet; that, together with the #8437 fusion gate, is issue 9635.)
		quoted := keyMask(ch.KeysQuoted, len(ch.Keys))
		bracketed := keyMask(ch.KeysBracketed, len(ch.Keys))
		stmts := splitPackedStatements8768(ch.Keys, container,
			authoredValueMask9635(quoted, bracketed, len(ch.Keys)))
		if len(stmts) < 2 {
			out = append(out, ch)
			continue
		}
		off := 0
		for _, st := range stmts {
			stmt := ch.keySpan(off, off+len(st))
			off += len(st)
			out = append(out, stmt)
		}
		changed++
	}
	if changed > 0 {
		node.Children = out
	}
	return changed
}

// NormalizeCompactForScan folds admitted compact stanzas and canonicalizes
// implicit-inet filters for callers that scan the AST rather than Config.
// Compiler normalization alone is insufficient for raw-tree readers such as
// configstore.effectiveMasterPasswordPRF (#8898), just as it was insufficient
// for SchemaValidate (#8867). System/retired-dataplane scans retain their
// existing behavior; #9899's alias rewrite is confined to firewall roots.
//
// It never mutates the argument and returns the original if neither transform
// changes anything. Display callers use normalizeCompactStanzas directly so
// their output retains the author's family spelling.
func NormalizeCompactForScan(tree *ConfigTree) *ConfigTree {
	return normalizeCompactForValidation(tree)
}
