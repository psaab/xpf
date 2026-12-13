package config

// schema.go owns the config-mode `set`/`delete`/`show`/`edit` grammar
// definition — the single source of truth (SSOT) for the Junos
// configuration hierarchy. It defines the `schemaNode` container type and
// the `setSchema` literal that drives four things off one tree: structural
// completion, flat-set token grouping (SetPath, ast_edit.go), value-slot
// `?` completion (schema_complete.go), and commit-check typed-leaf
// validation (SchemaValidate, schema_walk.go). See docs/config-schema.md.
//
// This file was split out of ast.go in #1699: the AST node types and tree
// navigation (the parser's data model) stay in ast.go; the grammar SSOT
// lives here alongside the rest of the schema_* family (schema_walk.go,
// schema_validators.go, value_type.go); the procedural completion / path
// resolution helpers live in schema_complete.go.
//
// #1891 domain split: schema.go keeps the schemaNode type, the setSchema
// root composition, and the groups-wildcard init() wiring; the per-domain
// subtrees live in sibling aspect files in this package — NOT a
// subpackage, because setSchema is unexported and consumed in-package by
// schema_complete.go / schema_walk.go (two-SSOT doctrine, #1319):
//
//	schema_security.go    security, applications
//	schema_interfaces.go  interfaces (+ tunnel/wireguard constructors)
//	schema_routing.go     routing-options, policy-options, protocols,
//	                      forwarding-options, bridge-domains,
//	                      routing-instances
//	schema_system.go      system, services, snmp, event-options
//	schema_chassis.go     chassis
//	schema_cos.go         class-of-service, firewall

// schemaNode defines a container keyword in the Junos config hierarchy.
// It tells SetPath how to group flat path tokens into the correct tree structure.
type schemaNode struct {
	args     int                    // extra tokens consumed as part of this node's key
	children map[string]*schemaNode // known container children
	wildcard *schemaNode            // matches any keyword not in children (for dynamic names)
	multi    bool                   // true = multiple leaf values allowed (e.g. source-address); false = replace on set
	// absorbBeforeWildcard lets a multi leaf retain its trailing values even
	// when its parent has a wildcard instance slot. Explicit sibling keywords
	// still terminate the value run. Opted in only for source-pool port range:
	// its endpoints belong to range, not the parent's single-port wildcard.
	absorbBeforeWildcard bool
	// allChildKeysAreValues opts a typed multi leaf into validating every key
	// of each hierarchical block-list child. Default behavior stays first-key
	// only for leaves whose compiler reads just the child name; as-path-prepend
	// sets this because firewallMatchValues consumes each child key.
	allChildKeysAreValues bool
	// snmpClientRestrictionList admits a packed block child containing one
	// prefix and an optional trailing `restrict` for the SNMP source-restriction
	// leaves. The established one-token `restrict` child remains a postfix
	// qualifier for the immediately preceding prefix; a packed child beginning
	// `restrict <prefix>` is malformed and is never paired backwards. This is
	// deliberately narrower than allChildKeysAreValues: the #18844 census found
	// 178 unique untyped multi leaves, including proxy-arp address whose reader
	// keeps only Keys[0] of each child. See docs/log/18844.md.
	snmpClientRestrictionList bool
	// blockChildTrailingModifier admits a two-token block child
	// `<value> <modifier>` (e.g. `source-prefix-list { PL except; }`) under a
	// multi-value leaf whose compiler reader pairs that trailing modifier with
	// the preceding value (#19197). Any other second token (`{ PL bogus; }`),
	// quoted modifier (`{ PL "except"; }`), reversed pair (`{ except PL; }`),
	// or third token (`{ PL except extra; }`) remains refused at commit.
	blockChildTrailingModifier string
	// refuseNonLeafBlockChildren opts a multi-value leaf into refusing any
	// hierarchical block-list child that is not a plain leaf value. The leaf's
	// reader consumes direct child keys but does not descend into child blocks,
	// so nested content would be silently dropped. Set it only on value-list
	// leaves without their own nested grammar; proxy-ARP address ranges use a
	// separate reader and remain unmarked. Existing #17241 users include VRRP
	// virtual-address/virtual-inet6-address and WireGuard allowed-ips; the
	// tolerant compiler treats this refusal as a hard error.
	refuseNonLeafBlockChildren bool
	// blockChildValidator, when set on a `multi && children == nil` typed
	// leaf, validates each hierarchical block-list child token
	// (`leaf { v; }`) instead of validator. Packed Keys
	// (`leaf v`, bracket lists) keep validator. Only the VRRP
	// virtual-address leaves set it (#18049): #16558 made the packed
	// Junos bare spelling (`virtual-address 192.168.1.15;`) commit by
	// accepting bare-or-CIDR there and letting the compiler normalize
	// it, but the block-list spelling has required CIDR since #1319
	// (`virtual-address { 10.0.1.1/24; }`) — a bare block child must
	// reject with the CIDR validator's missing-/prefix-length
	// diagnostic rather than silently gaining a prefix the packed
	// spelling would. Garbage and wrong-family block children reject
	// under both validators with the same text.
	blockChildValidator LeafValidator
	// valueList opts a multi leaf that ALSO declares modifier children into
	// bracket-list value absorption (#3872 static `next-hop [ a b ]`). By
	// default the SetPath absorber only collapses a trailing value list onto a
	// multi leaf when children == nil (ast_edit.go); a multi leaf WITH children
	// (e.g. the CoS named containers) stays a container. valueList lets such a
	// node absorb trailing tokens that are neither a sibling NOR a known child
	// (the bracket list) while STILL descending into the container when the
	// next token names a known child (the `interface` modifier). Only next-hop
	// sets it; every other multi+children node is unchanged.
	valueList bool

	// packedTail opts a CONTAINER into having its packed tail VALIDATED
	// (#6821).
	//
	// The gate's default for a container is to IGNORE tokens packed past the
	// identity, and that default is not laziness — it is a compiler-faithful
	// contract (see the long note in schema_walk.go). The gate must not
	// validate what no compiler reads, or a stray token becomes a commit
	// error for a configuration that behaves identically with or without it.
	//
	// The contract is BIDIRECTIONAL, and that is the half #6821 turns on: the
	// moment a compiler DOES read a container's packed tail, ignoring it here
	// turns "not compiled" into "compiled, UNVALIDATED". Measured on
	// `security log stream <s> transport` before this flag existed:
	//
	//	transport { protocol tpc; }   gate REJECTS (enum)
	//	transport protocol tpc;       gate ACCEPTS  <- the hole
	//
	// So this flag is the explicit pairing. Setting it says "a compiler reads
	// this container's packed tail", and the walker then validates the same
	// expansion `packedBodyChildren` hands that compiler — one schema fact
	// instead of two files agreeing by comment.
	// TestPackedTailContainersValidateBothSpellings6821 holds the pairing.
	packedTail bool

	// absorbBareValues opts a `multi && children == nil` leaf into owning
	// bare (unquoted, unbracketed) trailing tokens in a packed run when
	// they name no sibling statement. Only leaves whose values are an
	// open token set validated downstream (host-inbound services and
	// protocols) set it: for every other multi leaf, bare trailing tokens
	// stay outside the modelled grammar and the conservative bailout
	// stands (#18414 command lists, #9855 inline-wins merge).
	absorbBareValues bool

	// packedStatements opts a CONTAINER into having its packed tail split into
	// one child per STATEMENT by the brace-elision fold (#8768), instead of the
	// whole run becoming a single child.
	//
	// It is OPT-IN and defaults off, for two measured reasons.
	//
	// Splitting changes what a packed run lowers to, and at least one container
	// has a gate that depends on the current lowering: the NAT `then` family
	// rejects a packed cross-mode contradiction with a check that exists
	// PRECISELY BECAUSE `pool <p> off` lowers to one action and cannot be
	// counted (#7033). Two earlier attempts to fix that class in the lowering
	// were reverted; splitting `source-nat` would be a third.
	//
	// And splitting is only possible where the schema models the tail. The fold
	// consumes each statement with consumeNodeKeys and stops the moment a token
	// leaves the modelled grammar, so a container whose leaves take values the
	// schema does not describe cannot be split even if it opts in — `ike policy
	// <p> pre-shared-key ascii-text <v> mode main` is one: `ascii-text` is not
	// modelled, so the tail is returned whole and `mode main` stays swallowed.
	//
	// So a container opts in after someone measures that its packed and braced
	// spellings compile identically once split, one container at a time. That
	// is the same discipline the #8690 scope list arrived at.
	packedStatements bool
	// packedValueSibling names a sibling keyword that belongs to the preceding
	// token-packed multi leaf rather than a separate statement. It is used only
	// where Junos renders both the packed and standalone spellings.
	packedValueSibling string

	// blockValue opts a single-value leaf — typed (#6774) or scalar
	// (#12093, via validateScalarValueLeaf) — into the HIERARCHICAL BLOCK
	// spelling `keyword { value; }`, in addition to the ordinary
	// `keyword value`.
	//
	// This is an OPT-IN, not a general relaxation, because the two spellings
	// are not interchangeable in Junos. `default-policy` is a CHOICE
	// CONTAINER in the Junos schema — `permit-all` / `deny-all` /
	// `reject-all` are alternative sub-statements, which is why Junos itself
	// DISPLAYS it as `default-policy { deny-all; }` — while this schema
	// models it as a valued leaf so the flat-set spelling works. The compiler
	// accommodates both deliberately (compiler_security_policy.go). Without
	// the opt-in the strict commit path rejects a configuration that is
	// canonical Junos, that the compiler compiles correctly, and that the
	// tolerated Load/SyncApply path already applies.
	//
	// The same opt-in also covers SCALAR leaves whose block spelling the
	// compiler deliberately HONOURS: the four interface filter bindings
	// (`filter input` / `output` under inet/inet6, #12093). nodeVal reads
	// the sole child of `input { f1; }` as the filter name, and #10293
	// pins that spelling as compiling to the named filter, so strict
	// commit must accept it. This follows the schema/compile agreement
	// established by #6774. The exception is deliberately narrower
	// than the default-policy case: the block spelling is NOT verified as
	// Junos-emitted there (unlike `default-policy { deny-all; }`), so the
	// opt-in stays scoped to bindings whose compiler support is tested.
	//
	// Most leaves must NOT set this. `mtu { 1500; }` is not Junos, and
	// the rejection there is correct; the compiler tolerates it only
	// incidentally, through the generic nodeVal helper. A census of setSchema
	// found 42 distinct leaves where the compiler accepts a block form the
	// schema rejects, and `default-policy` is the only one where the block
	// form is the shape Junos actually emits.
	blockValue bool

	// groupReplace opts a multi leaf OUT of apply-groups leaf-list UNION
	// (#4070). By default a `multi:true && children==nil && args<=1` leaf is a
	// pure single-token value-list whose group + inline members UNION under
	// apply-groups (name-server, match application/source-address, from
	// protocol, export chains). A multi leaf that instead packs a SEPARATOR or
	// OPERATION keyword onto its value list — a port RANGE (`3000 to 4000`
	// packs `to`), `then community add|delete|set|none <value>`, or
	// `then as-path-prepend` (order + repetition are the mechanism) — is NOT a
	// set: token-level union/dedup would corrupt it (a discard/reject port term
	// would fail OPEN). Setting groupReplace makes such a leaf REVERT to the
	// safe pre-#4070 OVERRIDE (inline wins, group value dropped). Multi leaves
	// with args>=2 (route-filter, address-book `address <name> <prefix>`,
	// as-path `<name> <regex>`, CoS `queue`) are multi-token by nature and are
	// excluded by the args<=1 gate in isLeafListSchema without a flag.
	groupReplace bool
	//
	// THE DECIDING QUESTION, stated because it is now load-bearing in two
	// places and the next person will not re-derive it: is this leaf a PURE
	// SINGLE-TOKEN VALUE LIST, or does it PACK A SEPARATOR onto its values?
	//
	//   pure list  -- `application-set <s> application [ a b c ]` (#8825).
	//                 Every token is a member and order carries no meaning, so
	//                 group+inline UNION is exactly right and this flag must
	//                 NOT be set. Setting it would silently drop an inherited
	//                 member.
	//   packs one  -- `nat source pool <p> address <lo> to <hi>` and the
	//                 destination pool address, which carries `port <n>` on the
	//                 same statement (#8816, #8817). Token-level union splices
	//                 two statements and corrupts the value: inheriting
	//                 `address 10.0.0.2/32 port 8080;` over an inline
	//                 `address 10.0.0.1/32 port 80;` compiled the ADDRESS as
	//                 "8080". This flag is required there.
	//
	// Both were measured rather than reasoned about, and getting it backwards
	// is silent in both directions -- a dropped inherited member, or a spliced
	// value that still looks like a value.

	// rangeSeparator opts a `multi && children == nil` typed leaf in to
	// treating the fixed mid-token `to` as a RANGE separator in
	// validateMultiValueLeaf (`<a> to <b>`), rather than validating it as
	// an ordinary value token (#4556 L-01). The `to` separator is only
	// meaningful for a leaf whose value domain is a numeric range —
	// port-range and NAT-pool-address. Those production leaves are
	// COMPILER-validated (no schema validator), so they never reach
	// validateMultiValueLeaf; every typed multi leaf that DOES reach it
	// today is an IP/CIDR (name-server, virtual-address,
	// dns-server-address) or session-log-flag leaf where `to` is never a
	// valid member. Leaving this false on those leaves makes a literal
	// `to` fail validation with a clear "invalid value" message instead
	// of being silently skipped as a separator. Only the white-box walker
	// test's synthetic port-range leaf sets it today.
	rangeSeparator bool

	scalar bool // true = fixed-arity scalar value leaf; rejects trailing tokens at commit (#3332). By default, no body.
	// allowEmptyValue permits a presence-only spelling for an otherwise
	// value-taking leaf. It is deliberately separate from args: args remains
	// the maximum flat-token consumption, while this flag models Junos leaves
	// that accept both a value and an enable form (#9553).
	allowEmptyValue bool
	// identityBareDN (#15752) marks the gateway local/remote-identity
	// leaves: their value-dependent arity is 1 when token[1] is
	// distinguished-name with no DN following (bare, cert-derived) and
	// up to 3 otherwise (type + qualifier + value). Flat-run and packed
	// splitters consult effectiveArgs so a bare DN never steals the next
	// statement's keyword as its value.
	identityBareDN bool
	valueHint      ValueHint // hint for dynamic value completion (when args > 0)
	desc           string    // description shown in completion help
	placeholder    string    // Junos-style placeholder (e.g., "<interface-name>")
	midKeyword     string    // fixed keyword in the middle of args (e.g., "to-zone")
	midKeywordAt   int       // 1-based arg position where midKeyword appears (e.g., 2 for "from-zone X to-zone Y")
	compoundKey    bool      // children form compound key (e.g., "family inet6" → Keys=["family","inet6"])

	// closedWorld opts this subtree in to closed-world validation: when
	// true, an unmodeled child keyword under this subtree is REJECTED at
	// strict commit instead of silently dropped (opt-in per subtree,
	// #4313). The default (false) preserves the legacy opt-in behaviour —
	// SchemaValidate leaves unmodeled keywords to the compiler and never
	// rejects them, so a leaf the schema does not model commits clean and is
	// silently discarded. Flipping this on a subtree is only safe once
	// that subtree is LEAF-COMPLETE (every valid Junos keyword under it is
	// modeled), otherwise it false-rejects a valid-but-not-yet-modeled
	// config. The flag is threaded down the walker (walkSchemaNode's
	// `closed` param): once a subtree sets it, every descendant level
	// inherits closed-world enforcement.
	//
	// Production subtrees DO set this — it is not an inert mechanism, and this
	// comment used to say otherwise. Do not deduce the armed set from prose
	// that rots; find it with
	//
	//	git grep -n 'closedWorld: true' -- 'pkg/config/schema_*.go'
	//
	// The `schema_*.go` glob is deliberate: it excludes THIS file, so the
	// command does not match the line you are reading. Dropping it returns one
	// extra hit — this comment — and a reader counting results would be off by
	// one against any number stated elsewhere.
	//
	// The armed set is deliberately NOT enumerated here for the same reason
	// walkSchemaNode declines to state a count: a list in a comment drifts
	// away from the flags it describes, and the next reader trusts the list.
	// Remaining flips stay gated on a per-subtree leaf-completeness audit
	// (see docs/config-schema.md); each is driven per-domain, not as a
	// blanket change — a blanket flip would break the deliberate
	// accept-with-advisory knobs (#2078/#4231).
	closedWorld bool

	// closedWorldOpaque deliberately ends inherited closed-world enforcement
	// at this node's children while preserving the node itself as a declared
	// keyword. This is only for a measured compiler-owned value grammar whose
	// valid child tokens cannot be represented by schemaNode children. The
	// security flow tcp-mss subtree uses it for #1979: its kind/value tail
	// accepts both `all-tcp 1396` and `all-tcp { mss 1396; }`, and the
	// compiler's selectMSSToken is the single source of truth. It MUST remain
	// paired with a focused acceptance/rejection pin; this is not a general
	// escape from a security-level closed-world arm.
	closedWorldOpaque bool
	// packedFlatRun opts a named container into validation-time expansion of
	// SetPath's nested packed run (for example `stream s1 port 5514 category
	// policy`). It is deliberately separate from packedTail: packedTail covers
	// tokens authored on the container's own line, while this flag mirrors the
	// compiler's expandFlatRun over child chains. Keep it per-container so a
	// compiler reader and the schema gate cannot silently diverge.
	packedFlatRun bool

	// Typed-leaf metadata (#1319). The zero value (valueType==ValueAny,
	// validator==nil) is the legacy behaviour: any string accepted, no
	// schema-time validation, no value-slot examples in `?` completion.
	// Setting valueType to a non-ValueAny value opts this leaf in to both
	// the completion path (CompleteSetPathWithValues surfaces valueDesc +
	// valueExamples + the placeholder) and the validation path
	// (SchemaValidate invokes validator at commit-check time). Because the
	// completion path and the validation path read the SAME node, the two
	// cannot drift — that is the central design property of Option A.
	//
	// IMPORTANT: adding these fields is additive and does not affect
	// SetPath grouping, which keys only on args/children/compoundKey/multi
	// (ast_edit.go). A schemaNode MUST NOT gain a children map purely to
	// carry typed-leaf metadata: SetPath's replace-vs-container decision
	// keys on children==nil (ast_edit.go:196), so flipping a leaf to a
	// container is a grouping regression. Type the value via these fields,
	// not via new children.
	valueType     ValueType     // non-ValueAny marks a typed value slot
	valueDesc     string        // one-line value-slot description for `?` help
	valueExamples []string      // illustrative values surfaced in `?` help
	validator     LeafValidator // commit-check validator for the value slot

	// treeValidator is the TREE-based cross-reference alternative to
	// validator (#1319 PR 3): it validates the value against
	// definitions collected from the candidate tree itself
	// (collectSchemaRefs → schemaRefs), because validation runs BEFORE
	// compile so no *Config exists (#16162). A typed leaf sets EITHER
	// validator OR treeValidator, never both.
	treeValidator treeLeafValidator
	// nodeValidator validates a leaf's complete AST node when a grammar needs
	// provenance (for example, a bracketed list or a hierarchical block) that
	// leafTailValidator's flattened token slice cannot retain. It runs only on
	// an exact schema-key match and is also reused by routing-instance's
	// closed-world prewalk (#9736).
	nodeValidator leafNodeValidator

	// tailValidator, when non-nil, validates the ENTIRE value/modifier tail
	// of a leaf as a unit instead of token-by-token (#4228 Gap 2). It exists
	// for irregular Junos grammars whose tail is heterogeneous and cannot be
	// checked by the standard typed-leaf path — CoS `transmit-rate (rate |
	// percent <n> | remainder) [exact]` and `shaping-rate (rate | percent
	// <n>)`, where the first token is EITHER a value (10m) or a keyword
	// (percent/remainder). walkSchemaNode dispatches such a leaf to
	// validateTailLeaf, which gathers every tail token (Keys[1:] plus any
	// hierarchical child-leaf tokens, since flat-set groups `percent 90` as a
	// container + child) and hands the flattened slice — with the same-keyword
	// sibling tails, so a split-set modifier-only line (`transmit-rate exact`
	// beside `transmit-rate 1g`) is still accepted — to this function.
	// valueType/valueExamples may still be set for `?` completion; validator
	// MUST be nil so the tail path owns acceptance.
	tailValidator leafTailValidator

	// Typed KEY slot (#1319 PR 3). A named-instance CONTAINER (args > 0
	// with a children map, e.g. `family inet address <cidr> { primary; }`)
	// carries its value in the IDENTITY token, not in a leaf value slot —
	// the walker consumes identity tokens without validation by default
	// (the compiler-faithful contract from PR 2). Setting keyValidator
	// opts the identity arg token(s) in to commit-check validation, and
	// keyValueType/keyValueDesc/keyValueExamples surface in `?` completion
	// for the empty key slot. The regular valueType/validator fields MUST
	// stay unset on such a node: setting valueType would flip the walker
	// into the typed-LEAF branch, which treats children as modifiers and
	// would mis-validate the container's real block children. Not
	// supported on midKeyword nodes (no current need).
	keyValueType     ValueType     // non-ValueAny marks a typed identity-arg slot
	keyValueDesc     string        // one-line key-slot description for `?` help
	keyValueExamples []string      // illustrative key values surfaced in `?` help
	keyValidator     LeafValidator // commit-check validator for identity arg tokens

	// keyValidatorPos is the POSITION-AWARE alternative to keyValidator
	// (#5576). When set, the walker validates each identity arg token with
	// its 0-based arg index instead of the position-AGNOSTIC keyValidator,
	// so a multi-arg key slot (args >= 2) can enforce a DISTINCT grammar
	// per position. A node sets EITHER keyValidator OR keyValidatorPos,
	// never both. route-filter (`from route-filter <prefix> <match-type>`,
	// args:2) uses it: arg 0 (the prefix slot) must be a CIDR and arg 1
	// (the match-type slot) must be a supported match-type keyword. The
	// prior position-agnostic keyValidator accepted the union of CIDRs and
	// match-type keywords in EITHER slot, so `route-filter longer exact`
	// committed with the match keyword `longer` in the CIDR slot; the FRR
	// renderer's malformed-prefix belt then emitted no prefix-list entry
	// but kept the route-map match reference, turning an authored accept
	// into an operational match-none (a silent false-deny).
	keyValidatorPos PositionalKeyValidator

	// allowEdgeWhitespace opts a typed/key slot OUT of the central
	// edge-whitespace refusal in checkToken/validateKeySlot (#17177).
	// It exists only for a leaf whose consumer genuinely wants the
	// edge whitespace as data (e.g. an OpenSSH authorized-key value,
	// whose grammar is '<type> <base64> [comment]' — internal spaces
	// are the value). Credentials deliberately do NOT opt out
	// (#17888): their bytes are stored and compared exactly, so a
	// padded credential must refuse, not ride along. The reason MUST
	// be recorded in
	// allowEdgeWhitespaceReason; the padding census
	// (TestTypedValidatorsRefusePadding17177) fails any opt-out
	// without a reason. Default false: every typed value and
	// identity arg must be a bare (unpadded) token, because the
	// compiler stores the raw token and runtime consumers parse it
	// exactly — a validator that trimmed would green-light a value
	// the consumer then silently drops.
	allowEdgeWhitespace bool
	// allowEdgeWhitespaceReason records why the leaf above genuinely
	// consumes edge whitespace; required when allowEdgeWhitespace is set.
	allowEdgeWhitespaceReason string
}

// isTypedLeaf reports whether the node carries typed-value metadata
// (a non-default valueType), i.e. it expects exactly one typed value at
// its first non-modifier slot.
func (n *schemaNode) isTypedLeaf() bool {
	return n != nil && n.valueType != ValueAny
}

// isScalarValueLeaf reports whether the node is a fixed-arity scalar value
// leaf: a keyword that consumes EXACTLY `args` value token(s), models no
// sub-structure, and whose schema node is explicitly tagged `scalar: true`
// (#3332). For such a leaf the compiler reads only Keys[1:1+args]; any token
// or AST child beyond that span is operator garbage the schema walk must
// reject rather than silently drop (the flat-set trailing-token leakage the
// screen subset, #3411, fixed only for the screen subtree).
//
// Why an EXPLICIT `scalar` opt-in rather than structural inference? An
// `args > 0, children: nil` node is NOT reliably a value leaf: several are
// deliberately-OPAQUE CONTAINERS whose body is left to the compiler and
// parsed off the node's AST children (`applications application-set <name> {
// application <member>; }`, `applications application <name> { ... }`,
// `system syslog file <name> { ... }`). Their legitimate body lands on
// Keys/Children exactly like a typo would, so a structural gate would
// false-reject real config. The `scalar` tag is asserted only on leaves
// audited to take a fixed value and NO body — the marker is the design pass
// the #3332 body called for, and the gate is additive per-leaf.
//
// The structural guards below are belt-and-braces: a `scalar` tag is only
// honored on a leaf that is genuinely fixed-arity and bodyless, so a future
// mis-tag on a multi/typed/container node degrades to a no-op rather than a
// surprise rejection.
//
//   - multi (bracketed lists / value tails, #2419): a multi leaf absorbs
//     every trailing value onto its Keys by design — exempt.
//   - children != nil / wildcard != nil (named-instance / modifier
//     containers, e.g. `address <cidr> { primary; }`): the trailing tokens
//     are real sub-structure the container path validates — exempt.
//   - compoundKey / midKeyword: the trailing token is part of the node key
//     (`family inet6`, `from-zone X to-zone Y`) — exempt.
//   - isTypedLeaf: validateTypedLeaf already rejects unknown trailing
//     tokens AND unexpected children, so the typed path owns the arity check.
//   - args == 0: ambiguous between a presence-only flag (`dhcp`) and an
//     opaque leaf whose subtree the compiler reads (`tcp-mss <mode>
//     <value>`, #1979); the screen flag subset is handled by #3411.
func (n *schemaNode) isScalarValueLeaf() bool {
	return n != nil &&
		n.scalar &&
		n.args > 0 &&
		n.children == nil &&
		n.wildcard == nil &&
		!n.multi &&
		!n.compoundKey &&
		n.midKeyword == "" &&
		!n.isTypedLeaf()
}

// setSchema defines the Junos configuration tree structure.
// Keywords present in the schema at a given depth are treated as containers.
// Keywords NOT in the schema become leaf nodes (all remaining tokens form the leaf's Keys).
var setSchema = &schemaNode{children: map[string]*schemaNode{
	"groups":             {desc: "Configuration groups", wildcard: &schemaNode{desc: "Group name", placeholder: "<group-name>"}}, // wildcard children set in init()
	"apply-groups":       {desc: "Groups from which to inherit configuration data", args: 1, multi: true, placeholder: "<group-name>", children: nil},
	"security":           schemaSecurity,
	"schedulers":         schemaSchedulers,
	"interfaces":         schemaInterfaces,
	"applications":       schemaApplications,
	"routing-options":    schemaRoutingOptions,
	"snmp":               schemaSNMP,
	"policy-options":     schemaPolicyOptions,
	"protocols":          schemaProtocols,
	"mpls":               schemaMPLS,
	"event-options":      schemaEventOptions,
	"chassis":            schemaChassis,
	"class-of-service":   schemaClassOfService,
	"firewall":           schemaFirewall,
	"system":             schemaSystem,
	"services":           schemaServices,
	"forwarding-options": schemaForwardingOptions,
	"bridge-domains":     schemaBridgeDomains,
	"routing-instances":  schemaRoutingInstances,
}}

// IsTopLevelStanza reports whether name is a configuration top-level
// stanza (`system`, `security`, `interfaces`, …). Used to distinguish a
// scoped config path from a stray token on surfaces that accept an
// optional path (#15942).
func IsTopLevelStanza(name string) bool {
	_, ok := setSchema.children[name]
	return ok
}

// schemaGrammarKeywords accumulates every keyword registered in the
// schema grammar (#16090 fold 6): isPublicVocabulary derives its
// vocabulary from this registry instead of a hand list. Populated
// explicitly in init() below — NEVER via a sync.Once callback that
// references setSchema from schema_walk.go: belt -> scrub ->
// schemaErrorf is named by schema initializers, so that reference
// is a proven initialization cycle.
var schemaGrammarKeywords = map[string]bool{}

func registerSchemaKeywords(n *schemaNode) {
	if n == nil {
		return
	}
	for kw, child := range n.children {
		schemaGrammarKeywords[kw] = true
		registerSchemaKeywords(child)
		if child != nil {
			registerSchemaKeywords(child.wildcard)
		}
	}
}

func init() {
	// Wire groups wildcard to mirror top-level schema children.
	// This allows "set groups <name> security ..." etc. to parse correctly.
	groupWild := setSchema.children["groups"].wildcard
	groupWild.children = make(map[string]*schemaNode)
	for k, v := range setSchema.children {
		if k == "groups" || k == "apply-groups" {
			continue
		}
		groupWild.children[k] = v
	}
	registerSchemaKeywords(setSchema)
	registerSchemaKeywords(groupWild)
	// The credential-shape path classifier shares the live schema grammar,
	// but secretIndices is also called from schema error scrubbing. Assign
	// the pointer only after setSchema is fully initialized to avoid a
	// package-variable initialization cycle.
	credentialShapeSchemaRoot17806 = setSchema
	// #16147 (R3, step 3 LAST): fail loud at startup on any static
	// SchemaRef whose path no longer resolves, naming every dead ref
	// at once. This runs after the groups-wildcard wiring above and
	// after package var-init; no SchemaRef addresses a groups subtree,
	// so none can capture the wildcard before it is wired here. The
	// non-panicking audit (TestSchemaRefsResolve) is the first
	// deliverable and enumerates the same list without aborting; this
	// panic can only fire on a genuinely new bad ref introduced in
	// code, never on operator configuration (#1960 no-brick unchanged:
	// config-driven schemaForPath keeps its tolerant nil return).
	validateSchemaRefs()
}
