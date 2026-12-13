package config

// The brace-elision pass's SCOPE TABLE, split from compact_normalize_8662.go
// (#8954). The table and the fold mechanics have different growth rates: this
// file gains a line every time a pair is adjudicated -- which during the #8879
// / #8943 campaign was most hours -- while the mechanics change rarely and for
// unrelated reasons. Keeping them together pushed the combined file to the
// 2000-LOC [REFACTOR] floor and made every admission diff touch the algorithm.
//
// Nothing here changed in the split: the function is moved verbatim, and an
// admission is still governed by the criteria in its doc comment below.

// compactNormalizeInScope reports whether a packed tail at `container` whose
// first token is `head` is in this increment's scope.
//
// #8662 scope: the 24 `match` criteria under security NAT and security policies,
// and the 6 `authentication-key` leaves under the routing protocols. Chosen
// because that is where a silent drop is a SECURITY outcome rather than a
// cosmetic one — a dropped match criterion silently changes what a rule
// matches, and a dropped authentication key silently changes what authenticates.
// compactNormalizeInScope reports whether a packed tail at `container` whose
// first token is `head` is in the pass's scope. It is a plain function with no
// mutable state; tests that need to observe or vary the decision inject their
// own via normalizeCompactStanzasWithScope rather than reassigning anything.
//
// WHY AN INJECTION POINT EXISTS AT ALL. Scope is decided per (container, head)
// PAIR while the permanent-exclusion register classifies per SITE, so a guard
// has to know which pair governs which site. Every attempt to DERIVE that from
// a site's path has been wrong: the container path carries the schema arg
// placeholder where production passes node.Keys[0], and a site's key chain
// turns out to be a property of the SPELLING rather than of the site. THREE
// SEPARATE DERIVATIONS PRODUCED THREE DIFFERENT WRONG ANSWERS. The only method
// that has been right is to ask the pass which keys it consults.
//
// Do not delete the seam as unnecessary without reading that history — it looks
// like indirection for its own sake precisely until you try to re-derive the
// attribution, which is the thing that keeps failing.
func compactNormalizeInScope(containerKeyword, head string) bool {
	// #8690, second increment: the CREDENTIAL family. Chosen on consequence
	// rather than on count — each of these is a token whose silent drop leaves
	// something authenticating (or authorizing) with NOTHING, on a commit that
	// reports success. That is the failure #8689 demonstrated on its own
	// `authentication-key` above: the brace-elided spelling compiled to an
	// empty AuthKey, rendered as `area-password md5`, and the IS-IS adjacency
	// came up unauthenticated.
	//
	// EVERY ENTRY BELOW WAS MEASURED, not reasoned about. The rule is that a
	// site may enter this pass only once the census shows its elided spelling
	// compiling identically to the EMPTY stanza — a positive measurement that
	// no reader consumes the packed tail today, so moving it cannot break one.
	// `TestCompactNormalizeScopePreservesCompiledResult8690` re-derives that for
	// every admitted site on each run, against the same census machinery the
	// inventory uses, so this list cannot drift from its own justification.
	//
	// The measurement also EXCLUDED members of the family, and NEITHER exclusion
	// came from empty-equivalence — see the two notes below. Membership is by
	// measurement rather than by name, and the measurement that matters is not
	// always the one the rule names.
	//
	// EXCLUDED BY DESIGN, and this is not the empty-equivalence rule — it is a
	// second gate that behaviour measurement cannot see. `system login user
	// <u> authentication <leaf>` measures empty-equivalent (nothing reads the
	// tail), and normalizing it would still be wrong: the compact spelling is
	// REJECTED at commit by the #6662 packed-login-body gate, and on the
	// tolerant load / peer-sync path it is warned and left inert on purpose, so
	// a peer-synced config behaves exactly as the binary that accepted it did
	// (#1960). Compiling the value there would change RBAC across an HA sync,
	// silently, between nodes on different binaries.
	//
	// `filedByDesign` in compact_block_equivalence_2419_test.go is the registry,
	// and its tripwire is what caught this: the empty-equivalence probe said
	// "safe" for all four leaves, because the probe measures whether a reader
	// consumes the tail and cannot see a decision that it SHOULD NOT be read.
	//
	// `user` is excluded too, and the registry does NOT list it — that was
	// found by measuring the gate rather than by reading the registry. The
	// normalizer runs at compiler.go:210 and the #6662 gate at :349, so a
	// rewritten tree reaches the gate already un-packed. Measured before and
	// after admitting `user`/`class`:
	//
	//	before: `system login user u1 class super-user;` -> REJECTED at commit
	//	        ("the account resolves to the fail-closed `unauthorized` class
	//	         ... on a binary before #6701 it instead reached the legacy
	//	         no-RBAC allow-everything mode")
	//	after:  compiles clean
	//
	// Normalizing it does not merely change a spelling: it converts a loud
	// commit-time rejection into a silent acceptance, and makes an RBAC class
	// compile on this binary that a peer on an older one still drops. The
	// registry lists the four `authentication` leaves; the GATE governs the
	// whole packed login body. Only the before/after comparison shows the
	// difference, so the exclusion is by container, not by the registry.
	// NOTE: this exclusion PRE-EMPTS every pair below. It is kept as the
	// explicit record of the #6662 decision, and because it also guards
	// anything added above it later. Two pairs below DO name
	// `authentication` as their container — `authentication md5` and
	// `authentication simple-password` in the routing switch — so they
	// are shadowed by this guard and never fire through this predicate;
	// the OSPF spellings they name are handled by packedBodyChildren /
	// the OSPF compiler readers, not by this fold (see #16150 audit,
	// TestCompactNormalizeShadowedPairs16150). They are retained as
	// the adjudicated record of that family; removing either needs its
	// own measurement, not this audit.
	//
	// Its cost, stated so it is not rediscovered: any OTHER pair naming
	// `authentication` or `user` as its container would silently never
	// fire. A rule that cannot match reads like coverage and passes
	// review, which is the same trap as the wildcard-container site in
	// #8719. If a future family needs one, delete this and re-derive
	// the exclusion as pairs rather than adding an unreachable case
	// below. TestCompactNormalizeShadowedPairs16150 pins the exact
	// shadowed set so a new shadowed pair reds there instead.
	if containerKeyword == "authentication" || containerKeyword == "user" {
		return false
	}
	// #8690, the SCHEDULERS and CHASSIS surfaces. 23 sites, all shape `empty`,
	// all measured safe: no gate disarms, nothing fixture-limited, nothing
	// unsynthesizable, no collision with a `partial` site.
	//
	// The weekday containers are the reason this is 23 pairs and not two. The
	// head `start-time` appears under nine different containers here -- `daily`
	// and each weekday -- so `head == "start-time"` would be a shorter rule
	// covering the same sites today. That is exactly the contingent-on-the-
	// population shape #8727 removed from three older rules, and a schedule is
	// a security control: `security policies ... scheduler <s>` decides WHEN a
	// policy is in force, so a dropped `stop-time` leaves a permit active past
	// the window the operator wrote, on a commit that reported success.
	//
	// `start-date` and `stop-date` were NOT in this family when it was first
	// measured -- they entered the census between the measurement and the
	// change, from another lane's fixture work. Re-deriving rather than reusing
	// the earlier list is what caught them; the count moved 21 -> 23.
	switch containerKeyword + " " + head {
	case
		"schedulers scheduler",
		"scheduler start-date",
		"scheduler start-time",
		"scheduler stop-date",
		"scheduler stop-time",
		"daily start-time",
		"daily stop-time",
		"monday start-time",
		"monday stop-time",
		"tuesday start-time",
		"tuesday stop-time",
		"wednesday start-time",
		"wednesday stop-time",
		"thursday start-time",
		"thursday stop-time",
		"friday start-time",
		"friday stop-time",
		"saturday start-time",
		"saturday stop-time",
		"sunday start-time",
		"sunday stop-time",
		"device-map interface",
		"device-map unmapped-interface-policy":
		return true
	}
	// #8690, the three `system` sites that entered the census AFTER the system
	// family landed in #8719. All shape `empty`, all measured safe: no gate
	// disarms, nothing unmeasurable, nothing introduced-rejection.
	//
	// They are here rather than in #8719 because the census GREW under the
	// family -- improved value synthesis made three previously-unruled leaves
	// visible. That is worth stating because a family is not finished when its
	// count reaches zero; it is finished when nothing new arrives, and nothing
	// announces an arrival except the inventory changing size.
	//
	// The `system` residue after these is 17 lines and is DELIBERATE: 15
	// gate-disarming, 1 unmeasurable, 1 unreachable by a pair rule. See #8719.
	// `system` cannot reach 0 under pair scoping, so a count driving toward
	// zero will point at an exclusion set rather than at work.
	// #15710: `system no-redirects` is a valueless flag leaf (no body),
	// so admitting it cannot strand a body; without it the compact
	// spelling `system no-redirects;` packed the flag onto the system
	// node's Keys and compileSystem's child walk never saw it, leaving
	// NoRedirects=false while the braced spelling set it. This makes
	// the pair admitted, so TestUnadmittedTopLevelPairsAreAdjudicated8925
	// must drop its `system no-redirects` no-body registration.
	switch containerKeyword + " " + head {
	case
		"dataplane control-socket",
		"system domain-name",
		"system no-redirects",
		"ssh protocol-version":
		return true
	}
	// EVERY RULE HERE IS SCOPED BY (container, head) PAIR. None matches a head
	// alone or a container alone, and that is a deliberate change from how the
	// first two increments were written.
	//
	// WHY: a head-only rule is safe only for as long as no container acquires
	// that head with a tail somebody reads, and a container-only rule is safe
	// only for as long as no head appears under it that somebody reads. Both
	// make the predicate's correctness contingent on the CURRENT INVENTORY
	// rather than on the rule. The inventory moves — this sweep moves it — so
	// such a rule fails at the moment a family lands, inside someone else's
	// merge conflict, which is the worst possible place to be redesigning a
	// predicate.
	//
	// The measured case for the container-only direction: `containerKeyword ==
	// "match"` was written for security policies and NAT rule-sets, and it also
	// admitted `services ip-monitoring policy <p> match rpm-probe` — a
	// different feature in a different subtree, reached only because it happens
	// to spell its criteria block `match`. It is in scope below because it
	// measured safe, not because the rule intended it.
	//
	// The head-only direction is the same defect mirrored. The illustration
	// that used to stand here -- `from community` admissible, `then community`
	// "partial" and never admissible -- WAS RETIRED BY #8933, which measured
	// that the consumer of `then community`'s tail was the defect itself and
	// admitted all eight `then` actions. The live illustration is now head
	// `description`: admitted under `unit` and `policy`, excluded under an
	// instance-name container, where the exclusion is a permanent bound of a
	// pair-keyed predicate (#8921) rather than a classification a fix can
	// dissolve. See TestHeadAloneCannotDecideScope8690.
	//
	// SOME PAIRS BELOW TRIP A COMMIT GATE and are in scope anyway, because the
	// gate objects to the DROP rather than to the spelling and the pass repairs
	// the drop. `snmp trap-group <t> targets` is one. Those are classified,
	// with their measurement, in `benign` in
	// compact_normalize_scope_8690_test.go -- not here, because the
	// classification gates a guard VERDICT and never makes a site in scope. A
	// reader of this list would otherwise see an ordinary-looking pair with no
	// sign that it was a deliberate call.
	//
	// These 32 pairs are exactly what the three former rules admitted, measured
	// at the production call site rather than derived from the schema — so this
	// is a restatement of the existing scope, not a widening. The admitted-site
	// count and the inventory are unchanged by it.
	switch containerKeyword + " " + head {
	case
		// #8689: the authentication-key family, formerly `head ==
		// "authentication-key"` unqualified.
		"cluster authentication-key",
		"group authentication-key",
		"interface authentication-key",
		"isis authentication-key",
		"neighbor authentication-key",
		"rip authentication-key",
		// REMOVED BY #8763: `vrrp-group authentication-key` and
		// `vrrp-group authentication-type`. Both sit ONLY below a `family`, so
		// before the traversal fix above they folded nothing; and once it
		// reaches them the fold moves the whole remaining key run into one
		// child, so `vrrp-group 1 authentication-key <s> track-interface X
		// track-interface Y` puts both track-interfaces inside the
		// authentication-key node and validateVRRPTrackInterfaceAST stops
		// seeing the duplicate (the two #5195 secret-leak cells red).
		//
		// Removing them costs nothing, and that is MEASURED rather than
		// inferred from "folds nothing today". In every spelling the pass can
		// reach, the value is refused at commit either way:
		//
		//	family { inet { address a { vrrp-group 1 authentication-key s; } } }
		//	    folds=1, pass OFF and ON compile IDENTICALLY -- both REJECTED:
		//	    "VRRP authentication-key is configured but NOT enforced -- the
		//	     dataplane is RFC 5798 VRRPv3, which removed authentication"
		//
		// So the fold was never delivering anything here and the #5195 reds
		// would be pure loss. Re-admitting them needs `vrrp-group` to opt into
		// packedStatements, which in turn needs #8768's registry keyed by
		// schema PATH -- `vrrpGroupSchemaNode(false)` and `(true)` are two
		// nodes and the name-keyed registry refuses the opt-in.
		//
		// #8689: the security match family, formerly `containerKeyword ==
		// "match"` unqualified. `match rpm-probe` is the ip-monitoring site
		// noted above.
		"match application",
		"match destination-address",
		"match destination-address-excluded",
		"match destination-address-name",
		"match destination-port",
		"match from-zone",
		"match protocol",
		"match rpm-probe",
		"match source-address",
		"match source-address-excluded",
		"match source-address-name",
		"match to-zone",
		// #8708: the credential family, formerly a head-only map lookup.
		"interface authentication-type",
		"isis authentication-type",
		"manual authentication-algorithm",
		"master-password pseudorandom-function",
		"peer preshared-key",
		"proposal authentication-algorithm",
		"proposal authentication-method",
		"rip authentication-type",
		"root-authentication encrypted-password",
		"root-authentication ssh-dsa",
		"root-authentication ssh-ed25519",
		"root-authentication ssh-rsa",
		"policy pre-shared-key",
		"vpn pre-shared-key",
		"wireguard private-key",
		// #8708: `key`, already container-scoped, restated in the same form.
		"tunnel key",
		"md5 key":
		return true
	}
	// #8690 family 2: the POLICY-ENFORCEMENT surface — security zones and
	// security policies. 20 sites left the inventory and none entered it, and
	// every one of the 20 was recorded with drop shape "empty": the
	// measurement that no reader consumes the tail today, and therefore that
	// truncating it takes nothing away.
	//
	// 20 rather than the 17 zones+policies sites the pairs were chosen for.
	// Three came along because they share a pair: `security address-book global
	// address-set <s> {address,address-set}` and `security pre-id-default-policy
	// then log`. They are the same shape and the same consequence class, so they
	// are in scope deliberately rather than tolerated — but they are named here
	// because "the diff is bigger than the families I listed" is exactly the
	// sentence a reviewer should be able to check.
	//
	// `security policies from-zone <a> <b> <c> policy` is NOT covered: its pair
	// is `from-zone policy`, which is not listed, so the bare policy instance
	// remains in the inventory. Left out rather than added quietly, so the
	// inventory diff continues to equal the declared scope.
	//
	// The consequential members are not the descriptions:
	//
	//	security-zone <z> screen <profile>      the zone's IDS screen binding
	//	security-zone <z> host-inbound-traffic  what the box itself accepts there
	//	security-zone <z> interfaces <if> ...   per-interface admission
	//	policy <p> then log                     session logging for the policy
	//
	// A brace-elided `screen` leaves the zone with no screen profile applied,
	// on a commit that reports success — the same shape as #8689's IS-IS
	// authentication key, one layer up.
	//
	// SCOPED BY (container, head) PAIR RATHER THAN BY CONTAINER KEYWORD, and
	// the difference is load-bearing. `then` is not specific enough: the
	// `then log` sites here are shape "empty", but
	// `policy-options policy-statement <p> term <t> then <action>` is shape
	// "partial" for eight actions — something DOES consume part of that tail,
	// so truncating it could remove a value that is currently read. A
	// containerKeyword == "then" rule would have crossed into them silently.
	//
	// That is why the widening rule is per SITE rather than per family: a
	// family label is not a safety property, and this is the case that proves
	// it. TestNormalizerScopeNeverCoversAPartialSite8690 binds it mechanically
	// so the next widening cannot make the same mistake by inspection.
	// #8690: `policy proposal-set`, the two sites lane-8015's security family
	// could not take.
	//
	// It landed the rest of security in 950df1331 while I was measuring the
	// same family — so 45 of the 47 sites I had scoped were already done, and
	// my pair list for them is dropped rather than landed redundantly. These
	// two are what remained:
	//
	//	security ike   policy <p> proposal-set
	//	security ipsec policy <p> proposal-set
	//
	// They share one pair, and they were blocked by a commit gate rather than
	// by anything about the fold. The disarm arm flags
	// `security ipsec policy xpfarg proposal-set` as REJECTED without the pass
	// and ACCEPTED with it, which is a red until a person classifies it.
	//
	// Classified benign, with the measurement in the guard's `benign` map: the
	// gate refuses the CONSEQUENCE of the drop and says so itself — the elided
	// spelling loses the proposal-set, and the gate rejects with "has no
	// resolvable ipsec proposal ... the configured perfect-forward-secrecy
	// group would be SILENTLY DROPPED". With the pass the proposal-set survives
	// and the same gate accepts. The braced spelling is accepted either way, so
	// the config was always legitimate and only the elided form lost it.
	//
	// That gate exists to catch this exact drop, so the pass repairing the drop
	// and the gate then passing is the intended interaction. Without the
	// classification these two sites are unreachable by any widening — which is
	// why they were still here.
	if containerKeyword == "policy" && head == "proposal-set" {
		return true
	}

	// #8690: the three sites the two independent classifications agreed were
	// the only available work left.
	//
	//	system dataplane control-socket
	//	system domain-name
	//	system services ssh protocol-version
	//
	// lane-8015 classified these `unclassified` — "in lane-8388's family and
	// NOT measured by this lane", which was the correct record of its evidence:
	// "nobody has checked" is a third state and calling them available would
	// have asserted a measurement nobody took. I measured them, which is a
	// different instrument reading rather than a correction, and they resolve
	// to open:
	//
	//	admitted alone, arm 2 reports NO disarm, and the whole tree passes but
	//	for TestNewlyVisibleSitesAreAccountedFor_8690 — a bookkeeping cell that
	//	tracks sites made visible by synthesis and states in its own message
	//	that normalization legitimately shrinks its list.
	//
	// Measured at 5c54f2f0f. The stamp matters here more than usual: whether a
	// site disarms a gate depends on whether it was ADMITTED when the
	// measurement was taken, so a gate verdict without a commit is not
	// checkable. That is the provenance requirement applied to my own entry
	// rather than to someone else's register.
	// #16296 fold-2: the accepted-only security identity stanzas. Their
	// wrapped/elided spellings pack authored detail tokens onto the stanza
	// line; admitting exactly these pairs makes normalization split them
	// into preserved children rather than leaving them flattened/lost
	// under an opaque node. No typed state is consumed -- the pass only
	// preserves the raw AST all warning/redaction/show paths already read.
	switch containerKeyword + " " + head {
	case "security authentication-source",
		"security device-information",
		"security user-identification",
		"user-identification authentication-source",
		"user-identification device-information",
		"user-identification active-directory-access",
		"user-identification identity-management",
		"user-identification local-authentication-table":
		return true
	}
	switch containerKeyword + " " + head {
	case "dataplane control-socket",
		"system domain-name",
		"ssh protocol-version":
		return true
	}

	// #8690 family 6: the five sites the register carried as `open` — the
	// BENIGN residue of the gate arm, now admitted.
	//
	// Each was classified through step 3 by hand, with the BRACED CONTROL that
	// distinguishes benign from genuine: braced accepted with the pass both off
	// and on (so the config is legitimate), elided REJECTED with the pass off,
	// elided ACCEPTED with the pass on. The gate exists to catch the dropped
	// value and the pass restores it, so the gate then passing is the intended
	// interaction and not a disarm. Same argument and same shape as `security
	// ipsec policy <p> proposal-set` in 0c4818aa0.
	//
	// The braced leg is the one that matters and it is easy to omit: without it
	// "elided rejected, then accepted" is equally consistent with the pass
	// papering over a config the gate should refuse on its own merits.
	//
	// PAIR SCOPING CHECKED AGAINST THE SCHEMA, NOT THE INVENTORY. The inventory
	// is a census of DIVERGENT sites; a pair rule applies to the whole schema,
	// so "no other inventory line carries this head" is the wrong question.
	// Three of these four heads appear under other containers, and the pair is
	// what keeps them out:
	//
	//	peer-as        also under `group`     (schema_routing.go) — NOT admitted
	//	hostname       also under `dynamic`   (IKE dynamic peer, x2) and ddns
	//	url            also under `autoupdate` and under rpm `target`
	//	fixed-address  one definition, dhcpStaticBindingSchema()
	//
	// A head-only rule would have taken the IKE dynamic-peer FQDN and the
	// autoupdate URL along with the feed-server pair.
	//
	// `static-binding fixed-address` is ONE rule covering TWO sites, the
	// dhcp-local-server and dhcpv6-local-server twins. That is sound here and
	// was checked rather than assumed: both reach the same subtree through the
	// shared dhcpLocalServerGroupSchema(), so there is a single definition to
	// reason about. The v4/v6 asymmetry that does exist in this subtree —
	// `dhcp-socket-type`, IPv4-only because Kea's Dhcp6 has no raw mode — is
	// two levels up and does not touch the pair. The twins were also measured
	// SEPARATELY: arm 2 caught the v4 side, and the v6 side was hand-measured
	// out of the fixture-limited bucket the arm could not examine. One measured
	// member of a shape says nothing about the other, which is the lesson that
	// bucket produced.
	switch containerKeyword + " " + head {
	case "neighbor peer-as",
		"feed-server hostname",
		"feed-server url",
		"static-binding fixed-address":
		return true
	}

	// #8690 family 7: the ONE measurable member of the rpm-test bucket.
	//
	// lane-8526 classified all ten `services rpm probe <p> test <t> <leaf>`
	// sites and only `target` behaves as a benign disarm; re-derived here
	// rather than relayed, with the pair ADMITTED, because a measurement of an
	// excluded pair is a restatement of the exclusion:
	//
	//	leaf                    pass OFF   pass ON
	//	target                  rejects    ACCEPTED, test registers
	//	probe-count             rejects    still rejects
	//	probe-type              rejects    still rejects
	//	source-address          rejects    still rejects
	//	(and the other five)    rejects    still rejects
	//
	// `target` is the benign pattern: the gate refuses the CONSEQUENCE of the
	// drop ("target is required") and the pass repairs it. THE OTHER NINE ARE
	// NOT — the pass splits their tail correctly and the test still has no
	// target, so the same gate still fires and nothing changes at the commit
	// boundary. They need a required sibling the compact spelling cannot carry,
	// which makes them unreachable by construction rather than merely
	// unmeasured, and is the same wall #8725 turns on.
	//
	// NINE OF TEN WOULD HAVE INHERITED `target`'s VERDICT under any family-level
	// judgement. That is the v4/v6 static-binding lesson reached from the
	// opposite direction: there the twins differed in whether the INSTRUMENT
	// could see them, here they differ in whether the PASS changes anything. A
	// shape is not a verdict in either direction.
	//
	// Pair scoping: `source-address` has 16 definitions in setSchema and
	// `routing-instance` 14, which looks alarming on the head alone — but
	// exactly ONE container named `test` exists (schema_system.go:627), so
	// ("test", <head>) cannot reach any of them. Checking the head raises a
	// false alarm; checking the inventory answers a different question.
	switch containerKeyword + " " + head {
	case "test target":
		return true
	}

	// #8755 family 8: the part of the interface-unit family that is NOT blocked
	// by the compoundKey traversal defect (#8763).
	//
	// 20 of that issue's 23 open sites sit under `family inet` / `family inet6`,
	// which the pass cannot enter at the spelling operators write — so a scope
	// entry for them closes one spelling and leaves the idiomatic one open, and
	// they wait on #8763 and #8768. These two do not: `unit <n>` is an ARGS
	// container, where the second token is an instance argument consumed by
	// `identity`, so the recursion accounts for it correctly and the pass
	// reaches the leaf.
	//
	// Measured at 97ba4fe2b:
	//
	//	unit 0 description "uplink";   before  folds=0 desc=""        after  folds=1 desc="uplink"
	//	unit 0 vlan-id 10;             before  folds=0 vlan=0         after  folds=1 vlan=10
	//	braced reference               desc="uplink" vlan=10 either way
	//
	// `unit <n> inner-vlan-id` was DELIBERATELY EXCLUDED here twice, and #9656
	// M6 admits it. The exclusion's premise was never wrong; the decision it
	// drew from that premise was.
	//
	// The premise, re-measured at 766da5332 and unchanged from #8755 and
	// #9620: this site INVERTS. Every other member of the family loses a value
	// on a green commit and folding RESTORES the value. This one loses a value
	// on a green commit and folding restores a REJECTION, because the QinQ /
	// stacked-VLAN gate (#2354, #5879) refuses an inner tag the AF_XDP
	// dataplane cannot enforce. So admitting the pair turns a config that
	// commits today into one that does not.
	//
	// Why that is now the right outcome. The braced twin of this spelling is
	// ALREADY refused, measured both ways at 766da5332:
	//
	//	unit 0 { vlan-id 10; inner-vlan-id 20; }   REJECTS (#2354 text)
	//	unit 0 { inner-vlan-id 20; }               REJECTS (#2354 text)
	//	unit 0 inner-vlan-id 20;                   ACCEPTS, InnerVlanID=0
	//
	// So the elided spelling is not a config the appliance supports and the
	// braced one does not — it is the SAME unsupported config, accepted only
	// because nothing unpacked it. What it buys is not compatibility: it is a
	// commit that succeeds while the inner tag the operator wrote is silently
	// discarded, on a dataplane where a double-tagged frame falls to the kernel
	// path and is never firewalled. A refusal that names the spelling is
	// strictly better than a green commit that drops it, and #9656's acceptance
	// says so explicitly: each spelling must either compile to its control's
	// result or be rejected at strict commit with a message naming it.
	//
	// The break is deliberate and it is visible: the operator gets the #2354
	// text, which already names the supported alternative.
	//
	// (The `vlan-id`-first run — `unit 0 vlan-id 10 inner-vlan-id 20;` — was
	// already refused before this change: `unit vlan-id` folds it and the
	// `unit` container's packedStatements opt-in splits the run.)
	switch containerKeyword + " " + head {
	case "unit description",
		"unit vlan-id",
		"unit inner-vlan-id":
		return true
	}

	// #8755: the interface-unit family, completed.
	//
	// The two symptoms #8755 names -- a lost ADDRESS and a lost FILTER binding
	// -- look like one defect and are two, and that was measured rather than
	// assumed. They need DIFFERENT NUMBERS OF CHAIN LINKS:
	//
	//	family inet address 10.0.0.1/24;   ONE link.  (inet, address) was not
	//	                                   admitted, so the pass folded NOTHING
	//	                                   -- the whole statement stayed one node
	//	                                   and the address never reached a reader.
	//
	//	family inet filter input f1;       TWO links. (inet, filter) WAS already
	//	                                   admitted, so the pass folded once, to
	//	                                   `family inet` + `filter input f1` --
	//	                                   and then stopped, because
	//	                                   (filter, input) was not admitted. The
	//	                                   binding was still lost.
	//
	// The filter half is the more instructive one: a scope entry existed, it
	// fired, and it accomplished nothing on its own, because ADMISSION IS A
	// CHAIN and only the first link was in. An admitted pair that delivers
	// nothing reads as coverage, which is why #8763 recorded it as
	// `chain-incomplete` rather than leaving it to be rediscovered.
	//
	// PAIR REACH CHECKED AGAINST THE SCHEMA, not the inventory. Both heads
	// exist under other containers, and the pair is what keeps them out:
	//
	//	filter   is also `firewall family inet filter <name>` -- args:1, children
	//	         {term, interface-specific}. It has NO `input`/`output` child, so
	//	         (filter, input) cannot reach it. Exactly two paths each, both the
	//	         interface unit.
	//	inet     is also under firewall, forwarding-options, protocols bgp and
	//	         rib-group. None of them has an `address` child. (inet, address)
	//	         reaches exactly ONE path.
	//
	// A head-only rule would have been wrong for both.
	//
	// Measured with the statement REMOVED as well as braced and packed, so
	// "the two spellings agree" cannot pass a value neither of them delivers:
	//
	//	                         baseline   braced      packed OFF   packed ON
	//	family inet address      addrs=[]   [10.0.0.1/24]  []         [10.0.0.1/24]
	//	family inet filter input ""         "f1"           ""         "f1"
	// #9932 adds the two DHCP-client heads, on the same evidence the four above
	// carry, measured rather than reasoned:
	//
	//	                              braced        elided (before)  empty stanza
	//	family inet dhcp              DHCP=true     DHCP=false       DHCP=false
	//	family inet6 dhcpv6-client    DHCPv6=true   DHCPv6=false     DHCPv6=false
	//
	// The elided spelling compiled IDENTICALLY to the empty stanza, which is this
	// pass's admission precondition: a positive measurement that no reader
	// consumes the packed tail today, so moving it cannot break one.
	//
	// PAIR REACH, checked against the schema like the note above: `(inet, dhcp)`
	// and `(inet6, dhcpv6-client)` each reach EXACTLY ONE path, the interface
	// unit's family. `dhcp` exists nowhere else under a container named `inet`,
	// and `dhcpv6-client` nowhere else under `inet6`.
	//
	// The consequence of the gap was the worst shape this class has: an interface
	// whose ONLY address source is DHCP committed clean with the client off, so it
	// came up with no address at all and `show configuration` still displayed the
	// statement. It is the canonical way to write a DHCP interface.
	//
	// The FLAT-SET path was already correct (`set interfaces ge-0/0/0 unit 0
	// family inet dhcp` gives DHCP=true), because SetPath builds `dhcp` as a CHILD
	// while the hierarchical parser leaves it on the container head's Keys. That
	// bounded the exposure to configuration TEXT -- a saved config, `load merge`,
	// a restored backup -- and is why the interactive CLI never showed it.
	// #12596 adds interface sampling heads: compact spellings were measured
	// to compile with both flags false, where their braced twins set them.
	switch containerKeyword + " " + head {
	case "inet address",
		"inet6 address",
		"inet dhcp",
		"inet6 dhcpv6-client",
		"inet sampling",
		"inet6 sampling",
		"sampling input",
		"sampling output",
		"filter input",
		"filter output":
		return true
	}

	// #8690 family 5: applications, services, snmp, event-options. 30 sites,
	// every one drop shape "empty" in the inventory.
	//
	// PROVISIONAL until the disarm arm has run over them: the drop shape
	// answers a question about READERS and does not see commit gates. lane-8388
	// established that `system login` sites measure "empty" while the #6662
	// packed-login-body gate makes normalizing them unsafe, and flagged
	// `snmp trap-group <t> targets` as one of the same class. I am not taking
	// that on trust either way — the pairs go in, the disarm guard runs, and
	// anything it flags gets classified by hand rather than assumed.
	switch containerKeyword + " " + head {
	case "applications application",
		"applications application-set",
		"application-set application",
		"application-set application-set",
		"application alg",
		"application description",
		"application destination-port",
		"application icmp-code",
		"application icmp-type",
		"application inactivity-timeout",
		"application protocol",
		"application source-port",
		"application term",
		"application timeout",
		"event-options policy",
		"policy within",
		"version-ipfix template",
		"version9 template",
		"template flow-active-timeout",
		"template flow-inactive-timeout",
		"template-refresh-rate seconds",
		"rpm probe",
		"snmp community",
		"snmp trap-group",
		// #9620 (M5): with `clients` first, the multi-value leaf absorbed
		// `authorization read-only` as client prefixes. The snmp `community`
		// container opts into packedStatements, which splits that run.
		// `community authorization` is deliberately NOT admitted: the community
		// scanner already reads authorization-first runs correctly, including
		// `clients 10.0.0.0/8 restrict` and client lists. The args-bounded
		// splitter cannot split those, and folding them left the tail on the
		// authorization leaf, which strict refused.
		"community clients",
		"trap-group categories",
		"trap-group targets",
		"trap-group version",
		"local-engine user":
		return true
	}

	// #8690 family 4: interfaces. 15 sites, every one drop shape "empty".
	//
	// Measured, not taken from the brief: the family was described to me as
	// 18 empty / 8 partial for interfaces plus 0/2 for bridge-domains. The
	// inventory says 15 empty / 10 partial across the two. The file is the
	// instrument.
	//
	// The same head-on-both-sides shape as family 3 appears here too:
	//
	//	interfaces <if> tunnel destination <addr>                     empty
	//	interfaces <if> tunnel routing-instance destination <ri>      partial
	//
	// so `destination` is admitted under `tunnel` and not under
	// `routing-instance`. A head-only rule would take both.
	//
	// The other ten partials — `interfaces <if> {description,duplex,mtu,speed,
	// unit,...}` and the two bridge-domains sites — fold at the INSTANCE level,
	// where production passes the instance name (`ge-0-0-0`) as the container
	// keyword. No static pair can match them, so they are safe from a pair rule
	// by construction rather than by being listed. That is worth knowing before
	// someone "simplifies" this to a head-only match: it is exactly the rule
	// shape those ten are NOT protected from.
	//
	// bridge-domains has ZERO admissible sites — both of its inventory entries
	// are partial — so there is nothing to normalize there and its verdict is
	// recorded rather than left looking unstarted.
	switch containerKeyword + " " + head {
	//
	// `lacp periodic` was withheld in #8721 because it was one of the census's
	// two hand-verified known-true anchors, and normalizing it blinded the
	// instrument. It is admitted now: the anchor moved to a PARTIAL site
	// (`interfaces <if> mtu`), which no scope may ever cover, so the control no
	// longer depends on leaving a defect unfixed. The withheld site cost one
	// increment; the structural fix ends the recurrence.
	case "aggregated-ether-options link-speed",
		"aggregated-ether-options minimum-links",
		"lacp periodic",
		"gigether-options 802.3ad",
		"gigether-options redundant-parent",
		"tunnel destination",
		"tunnel source",
		"tunnel mode",
		"tunnel ttl",
		"tunnel keepalive-retry",
		"tunnel clear-dont-fragment-bit",
		"wireguard listen-port",
		"wireguard peer",
		"peer allowed-ips",
		"peer endpoint",
		"peer persistent-keepalive":
		return true
	}

	// #8690 family 3: policy-options. Taken PER SITE rather than as a family
	// sweep: of its 17 inventory sites, 9 were drop shape "empty" and 8 were
	// "partial", and all 8 partials sat under `then`.
	//
	// #8933 ADMITTED THOSE EIGHT, and the reason is worth keeping because it
	// corrects the rule, not just the list. A site is "partial" when the elided
	// form compiles to something non-empty -- something consumed part of the
	// tail. The safety rule read that as "a reader depends on this tail, so
	// folding truncates it". For `then <action>` the consumer was the DEFECT:
	// the compiler packed the action name into PolicyTerm.Action, losing the
	// value AND the terminal action. Removing the consumer is the fix, and the
	// fold then preserves everything -- measured across all eight heads,
	// including the multi-token tails (`community add <v>`,
	// `community delete [ a b ]`, `as-path-prepend "<asn> <asn>"`).
	//
	// SO "PARTIAL" IS NOT A PERMANENT EXCLUSION. It says something reads the
	// tail; it does not say that something is entitled to. The pair-keyed
	// scoping argument stands unchanged -- a container-only rule on `then`
	// would still have admitted these eight without measuring any of them, and
	// a head-only rule still confuses `unit description` with
	// `<instance> description`. What does NOT stand is treating a partial
	// classification as immune to revision (see the retired #2419 anchor).
	//
	// Every one of the 9 below was checked individually against the inventory's
	// drop shape, and TestNormalizerScopeNeverCoversAPartialSite8690 re-checks
	// the whole set against the LIVE normalizer rather than against my reading
	// of it.
	switch containerKeyword + " " + head {
	case "policy-options community",
		"policy-options policy-statement",
		"policy-options prefix-list",
		"community members",
		"policy-statement term",
		"from as-path",
		"from community",
		"from prefix-list":
		return true
	}

	// #8690, the SYSTEM surface — 44 sites out of the 61 the census
	// lists under `system`. Scoped by (container, head) PAIR per family 2's
	// rule, and the 17 exclusions are the whole point of this increment.
	//
	// WHAT WAS EXCLUDED, AND WHY THE INVENTORY MARKER COULD NOT SAY SO:
	//
	// 15 sites are GATE-DISARMING — compiled through the strict path with this
	// pass disabled they are REJECTED, and with it enabled they are ACCEPTED.
	// That is the whole `system login` subtree (`class` and its six children,
	// `user`, the four `authentication` leaves, `class`, `uid`) plus
	// `dhcp-local-server ... static-binding <b> fixed-address`. Every one of
	// them measures `empty`, so the inventory marker calls them safe: it
	// records whether a READER consumes the packed tail, and these are held by
	// a GATE that refuses the packed spelling. The pass runs before the commit
	// gates, so a rewritten tree reaches them with nothing left to refuse.
	//
	// 1 site is UNMEASURABLE rather than safe:
	// `dhcpv6-local-server ... static-binding <b> fixed-address`. Its census
	// fixture supplies an IPv4 literal, so with the pass enabled it fails a
	// DIFFERENT validator ("is not an IPv6 address") instead of compiling. A
	// two-state safe/unsafe test reads that as "no gate was disarmed", which is
	// the fixture answering rather than the site. It shares its pair with the
	// v4 site above, so excluding that pair covers both.
	//
	// 1 site is UNREACHABLE by a pair rule at all:
	// `services web-management api-auth user <name> password`. Its container is
	// WILDCARD-NAMED, so production passes the actual username as the container
	// keyword -- `("alice", "password")`, never a fixed token. A pair rule for
	// it would be dead code that reads like coverage. Admitting it needs a
	// head-only rule, which is a different safety argument than this increment
	// makes, so it stays out.
	//
	// The pairs below were MEASURED by instrumenting the production call site,
	// not reconstructed from the inventory path. Those disagree: the path
	// carries a schema placeholder where production passes the stanza keyword,
	// so `system login class <c> allow-commands` is ("class", "allow-commands")
	// to production and ("xpfarg", "allow-commands") to a path reader.
	switch containerKeyword + " " + head {
	case
		"api-auth api-key",
		// #16538: valueless metrics gate. Without this pair the compact
		// spelling `api-auth metrics-require-auth;` (tail packed onto the
		// api-auth node) compiled MetricsRequireAuth=false while the braced
		// spelling set it, so loopback /metrics stayed open and the #16072
		// credential precondition never fired. Empty-equivalent measured by
		// the #2419 census (shape "empty": the compact spelling compiles as
		// the empty stanza). #8921 check: `api-auth` names exactly one
		// container (system services web-management, reached directly and
		// through the groups mirror of the same node) and
		// `metrics-require-auth` is declared by no other container, so the
		// admission cannot leak to a same-named neighbour. Admitting it
		// converts the flag-only elided spelling from a silent drop into
		// the same #16072 strict rejection its braced twin gets (no usable
		// credential), classified benign in
		// compact_normalize_scope_8690_test.go.
		"api-auth metrics-require-auth",
		"autoupdate url",
		"coalescence adaptive",
		"coalescence rx-usecs",
		"coalescence tx-usecs",
		"configuration archive-sites",
		// #15710: valueless flag leaf. Without this pair the compact
		// spelling `archival { configuration transfer-on-commit; }`
		// (tail packed onto the configuration node) compiled
		// TransferOnCommit=false while the braced spelling set it.
		// The compiler also reads it via packedBodyChildren, so both
		// paths agree; admitting the fold keeps validation's view
		// identical too.
		"configuration transfer-on-commit",
		"configuration transfer-interval",
		"dataplane binary",
		"dataplane claim-host-tunables",
		"dataplane cpu-governor",
		"dataplane netdev-budget",
		"dataplane poll-mode",
		"dataplane ring-entries",
		"dataplane state-file",
		"dataplane workers",
		"dhcp-local-server group",
		"dhcpv6-local-server group",
		"group interface",
		"group pool",
		"http interface",
		"https interface",
		"ntp server",
		"ntp threshold",
		"pool dns-server",
		"pool static-binding",
		"shared-umem artifact-file",
		"shared-umem interface",
		"shared-umem mode",
		"shared-umem phase0-artifact-file",
		"ssh client-alive-count-max",
		"ssh client-alive-interval",
		// issue 8922: `ciphers` and `macs` join `key-exchange`, which was
		// admitted without them. The three are SCHEMA-IDENTICAL -- args:1,
		// multi:true, validator ValidateSSHAlgorithm, children nil -- they are
		// read by the same loop over firewallMatchValues into three parallel
		// fields, and each renders one line of the same sshd drop-in
		// (daemon_hostauth_apply.go:831-842). Admitting one of three left a
		// config that hardens all three applying KexAlgorithms and silently
		// ignoring Ciphers/MACs: an empty list writes NO line, so sshd keeps
		// its permissive built-in default. PARTIAL APPLICATION READS AS
		// SUCCESS, which is worse than all three failing.
		//
		// Empty-equivalence measured, as this pass's admission rule requires:
		// the elided spelling yields Ciphers=[] / MACs=[], identical to the
		// stanza being absent, so nothing consumes the packed tail today and
		// folding it can only ADD the operator's value, never change an
		// existing behaviour.
		//
		// #8921 check done before landing, because this predicate is keyed
		// (containerKeyword, head) with NO parent context: `ssh` names exactly
		// one container (reached directly and through the `groups` mirror of
		// the same node), and `ciphers`/`macs` are declared by no other
		// container. The admission cannot leak to a same-named neighbour.
		"ssh ciphers",
		"ssh connection-limit",
		"ssh key-exchange",
		"ssh macs",
		// #16538: valueless SSH hardening flags. Without these pairs the
		// compact spelling `ssh no-password-authentication;` /
		// `ssh no-passwords;` (tail packed onto the ssh node) compiled
		// NoPasswordAuthentication/NoPasswords=false while the braced
		// spelling set them, so the sshd drop-in omitted
		// `PasswordAuthentication no` (and, for no-passwords,
		// KbdInteractiveAuthentication no) and the host default applied.
		// Both are SCHEMA-IDENTICAL flag leaves (args:0, children:nil) read
		// by FindChild presence in compiler_system.go, and each renders
		// into the same sshd drop-in as the #8922 algorithm family above.
		// Admitting one without the other would repeat the #8922 partial-
		// application shape. Empty-equivalence measured by the #2419
		// census (shape "empty": the compact spelling compiles as the
		// empty stanza). #8921 check: `ssh` names exactly one container
		// (reached directly and through the groups mirror of the same
		// node), and neither flag is declared by any other container.
		"ssh no-password-authentication",
		"ssh no-passwords",
		"ssh root-login",
		"static-binding host-name",
		// issue 8858: the OUTER half of the root-authentication fold, and the
		// only half that was missing. The four inner pairs
		// (`root-authentication encrypted-password` / `ssh-dsa` / `ssh-ed25519`
		// / `ssh-rsa`) have been admitted in the CREDENTIAL family above since
		// #8690's first increment -- and were INERT the whole time, because the
		// tail needs TWO splits:
		//
		//	system -> root-authentication          (this entry, absent)
		//	root-authentication -> <credential>    (admitted, unreachable)
		//
		// The pass never reaches a container it has not yet created, so the
		// inner admission could not fire and `system root-authentication
		// encrypted-password "<hash>";` compiled to a NIL stanza. Measured
		// empty-equivalent, and the gate check matters here specifically: the
		// sibling `system login` case is excluded above because normalizing it
		// would convert the loud #6662 commit rejection into a silent
		// acceptance. Root-authentication has no such gate -- strict accepts
		// the packed spelling and nothing warns -- so admitting it converts a
		// silent DROP into a correct compile, not a rejection into a drop.
		//
		// Consequence if left out: applyRootAuth reads a nil stanza as "not
		// configured" and REVOKES the credentials xpf provisioned, D2-locking
		// root (#5276). It fails closed -- an availability hazard, not a
		// breach.
		// issue 8898: the OUTER half of the master-password fold, and the same
		// shape as root-authentication above. The inner pair
		// `master-password pseudorandom-function` has been admitted all along
		// and INERT the whole time, because the fold reaches a child only after
		// `system -> master-password` has created the container:
		//
		//	system -> master-password                     (this entry, absent)
		//	master-password -> pseudorandom-function      (admitted, unreachable)
		//
		// Measured empty-equivalent, and gate-checked: strict ACCEPTS the
		// packed spelling and nothing warns today, so admitting it turns a
		// silent DROP into a correct compile rather than a loud rejection into
		// a quiet one -- the distinction that correctly excluded `system login`.
		//
		// Consequence if left out: effectiveMasterPasswordPRF (configstore/
		// crypto.go) scans the RAW tree, finds no selector, and falls back to
		// defaultMasterPasswordPRF -- so the config DB is encrypted with a KDF
		// the operator did not choose while `show configuration` renders the
		// one they did.
		"system master-password",
		// #8933: the policy-statement term's `then` clause. The elided
		// spelling loses EVERY value-carrying routing action AND corrupts the
		// terminal action: the compiler consumes the first packed token into
		// PolicyTerm.Action, so `then metric 50;` yields Action="metric" --
		// neither "accept" nor "reject" -- and policy_render.go branches on
		// exactly that, rendering `permit` + `on-match next` with no `set`
		// clauses. The term loses its attributes AND STOPS TERMINATING,
		// falling through to later terms and the default action (#2451).
		//
		// All eight admitted together, because a partially-admitted family is
		// the #8922 shape: partial application reads as success.
		//
		// SAFE ACROSS THE KEYWORD, MEASURED not assumed (#8921): the
		// predicate is keyed on (containerKeyword, head) with no parent
		// context, so an admission is live at every `then` declaring it.
		// Exactly one `then` declares any of these eight in the schema: the
		// policy-statement term's own. No sibling container is reached.
		"then as-path-prepend",
		"then community",
		"then load-balance",
		"then local-preference",
		"then metric",
		"then metric-type",
		"then next-hop",
		"then origin",
		"system root-authentication",
		"system backup-router",
		"system domain-search",
		"system name-server",
		"system time-zone":
		return true
	}
	switch containerKeyword + " " + head {
	case "zones security-zone",
		// #19194: `security zones functional-zone management { ... }` doubly-elided
		// measured DROP (compiles identical to EMPTY while braced compiles the
		// management functional zone; `zones` exists only at `security/zones`,
		// and `functional-zone` exists only at `security/zones/functional-zone`).
		// Admitting both `(zones, functional-zone)` and `(functional-zone, management)`
		// folds both `security zones functional-zone management { ... }` and
		// `security { zones { functional-zone management { ... } } }` into the
		// canonical `functional-zone { management { ... } }` shape so SchemaValidate
		// and CompileConfig agree across every braced/elided spelling.
		"zones functional-zone",
		"functional-zone management",
		"security-zone screen",
		"security-zone description",
		"security-zone interfaces",
		"security-zone address-book",
		"security-zone host-inbound-traffic",
		"host-inbound-traffic protocols",
		"host-inbound-traffic system-services",
		"address-set address",
		"address-set address-set",
		"address-book address",
		// #19203: named address-book `b1 attach zone trust address a1 10.0.0.1/32;`
		// (`attach` is declared only on `security/address-book/*`, not on `global`
		// or zone-local books). Admitting `address-book attach` lets the packed
		// run split through `splitPackedStatements8768` so trailing statements
		// after `attach zone <z>` are preserved instead of silently dropped.
		"address-book attach",
		"global address",
		"address-book address-set",
		"policies default-policy-log",
		"policies from-zone",
		"policies global",
		"policy description",
		"policy then",
		"then log",
		"global policy":
		return true
	}

	// #8690 family 3: the FORWARDING-BEHAVIOUR surface — class-of-service,
	// forwarding-options and firewall. 52 inventory sites, every one recorded
	// with drop shape "empty": the positive measurement that no reader consumes
	// the tail today, so truncating it takes nothing away.
	//
	// SCOPED ON PAIRS, NEVER ON A CONTAINER KEYWORD ALONE — and here that is
	// the difference between correct and destructive, not a style preference.
	// `then` is shared. These families need (then, {count, dscp,
	// forwarding-class, loss-priority, policer, routing-instance,
	// traffic-class}); `policy-options policy-statement <p> term <t> then`
	// carries EIGHT sites with drop shape "partial" — as-path-prepend,
	// community, load-balance, local-preference, metric, metric-type, next-hop,
	// origin. "partial" means something ALREADY CONSUMES part of that tail, so
	// normalizing it removes a value that is read today while the config still
	// commits clean. A scope written as `containerKeyword == "then"` would have
	// swallowed all eight. The two head sets are disjoint, which is what makes
	// the pairs below safe and the keyword unsafe.
	//
	// `group` is shared the same way: (group, interface) is wanted here for
	// dhcp-relay, while `protocols bgp group <g>` uses the same container and
	// holds `neighbor <n> peer-as` — one of the sites where widening DISARMS a
	// commit gate despite measuring empty-equivalent. Admitting the pair rather
	// than the keyword leaves bgp untouched.
	//
	// THE PAIRS WERE MEASURED, NOT READ OFF THE INVENTORY PATH. Production
	// passes kw = node.Keys[0] and head = node.Keys[1+args], so the `xpfarg` in
	// an inventory line is the node's ARG, not its container keyword. Deriving
	// pairs by reading the path yields a predicate that silently UNDER-reports
	// — the #8708 method note, where `system login user` was asked about as
	// ("xpfarg", "class") and matched nothing. These came from running the pass
	// with an instrumented gate and recording what it encountered.
	//
	// THREE SITES OUTSIDE THE THREE FAMILIES COME ALONG because they share a
	// pair. Named here, because "the diff is bigger than the families I listed"
	// is exactly the sentence a reviewer should be able to check:
	//
	//	policy-options policy-statement <p> term <t> from protocol  (from protocol)
	//	system services dhcp-local-server group <g> interface       (group interface)
	//	system services dhcpv6-local-server group <g> interface     (group interface)
	//
	// All three are recorded "empty", so the same safety measurement covers
	// them. The policy-options member is a `from` site, NOT one of the eight
	// forbidden `then` partials — the distinction the pair scoping exists to
	// preserve.
	switch containerKeyword + " " + head {
	// class-of-service: 51 pairs.
	case "buffer-size temporal",
		"class-of-service interfaces",
		"class-of-service scheduler-maps",
		"class-of-service schedulers",
		"class-of-service traffic-control-profiles",
		"classifiers dscp",
		"classifiers ieee-802.1",
		"classifiers inet-precedence",
		"dscp forwarding-class",
		"exp forwarding-class",
		"forwarding-class loss-priority",
		"forwarding-class scheduler",
		"ieee-802.1 forwarding-class",
		"inet-precedence forwarding-class",
		"interface queue",
		"interfaces output-traffic-control-profile",
		"interfaces priority-low-min-share",
		"interfaces scheduler-map",
		"interfaces shaping-rate",
		"interfaces unit",
		// #9620 H11: the OUTER half of the unit's family fold. With `inet` and
		// `inet6` opted into packedStatements, `unit 0 { family inet filter
		// input f1 address 10.0.0.1/24; }` already compiles like its braced
		// spelling; the unit-elided spelling
		// `unit 0 family inet filter input f1 address …;` keeps the whole run
		// on the unit node, because the pass never reaches a container it has
		// not created. Asked the pass which keys it consults: the depth-2
		// spelling consults exactly `(unit, family)` and nothing else.
		"unit family",
		"loss-priority code-point",
		"loss-priority code-points",
		"oversubscription-policy guarantee-rate",
		// #11796: the two valueless RSS expectation flags are valid children of
		// `queue`; admitting these exact pairs preserves `queue N any/balanced`
		// as the same rows as their braced forms.
		"queue active-workers",
		"queue any",
		"queue at-least-active-workers",
		"queue balanced",
		"queue cstruct",
		"queue cstruct-max",
		"queue max-worker-flow-share",
		"rewrite-rules dscp",
		"rewrite-rules exp",
		"rewrite-rules ieee-802.1",
		"rewrite-rules inet-precedence",
		"rss-expectation interface",
		"scheduler-maps forwarding-class",
		"schedulers buffer-size",
		"schedulers codel-target",
		"schedulers equal-flow-target-policy",
		"schedulers priority",
		"schedulers transmit-rate",
		"shaping-rate burst-size",
		"traffic-control-profiles delay-buffer-rate",
		"traffic-control-profiles guaranteed-rate",
		"traffic-control-profiles scheduler-map",
		"traffic-control-profiles shaping-rate",
		"transmit-rate percent",
		"unit output-traffic-control-profile",
		"unit priority-low-min-share",
		"unit scheduler-map",
		"unit shaping-rate":
		return true
	// forwarding-options: 26 pairs (#16580 adds dhcp-relay
	// active-server-group; #19204 adds the 4 port-mirroring elision pairs;
	// the dhcp-relay pair reaches exactly the v4 dhcp-relay level and the
	// dhcpv6 family level, both of which compile the relay-level default).
	case "dhcp-relay active-server-group",
		"dhcp-relay group",
		"dhcp-relay server-group",
		"flow-server port",
		"flow-server source-address",
		"flow-server version-ipfix-template",
		"flow-server version9-template",
		"group active-server-group",
		"group interface",
		"inet6 mode",
		"inet output",
		"inet6 output",
		// #19204: complete the elided chain under `forwarding-options
		// port-mirroring instance <I>` (`input ingress interface <if>` and
		// `output interface <if>`). All four pairs are unique to
		// port-mirroring in setSchema.
		"ingress interface",
		"input ingress",
		"input rate",
		"instance input",
		"instance family",
		"instance output",
		"output flow-server",
		"output inline-jflow",
		"output interface",
		"output source-address",
		"overrides maximum-hop-count",
		"overrides maximum-packet-rate",
		"port-mirroring instance",
		"sampling instance":
		return true
	// Firewall scope includes implicit inet's root pair (#9899). Declaring
	// that schema without admitting the fold would silently drop packed roots.
	case "filter term",
		"firewall family",
		"firewall filter",
		"firewall policer",
		"firewall three-color-policer",
		"flexible-match-range range",
		"from destination-address",
		"from destination-port",
		"from destination-port-except",
		"from dscp",
		"from icmp-code",
		"from icmp-type",
		// #9620 (H10): `from next-header tcp source-address …` on one line never
		// folded, so the term compiled with no match condition, a match-all
		// accepted on strict. Folded, the run reaches the #8883 multi-leaf gate,
		// which refuses it on strict as it already refuses the reversed order.
		// The `from` containers deliberately do NOT opt into packedStatements:
		// that would also split `from { protocol tcp protocol udp; }`, which the
		// #9027 self-repeat gate refuses on purpose.
		"from next-header",
		"from protocol",
		"from source-address",
		"from source-port",
		"from source-port-except",
		"from tcp-flags",
		"from traffic-class",
		"if-exceeding bandwidth-limit",
		"if-exceeding burst-size-limit",
		// #9017: `any` joins its two siblings. The scope pair after a
		// compoundKey descent is the SUB-KEY, not the compound keyword, so
		// these read ("inet", "filter") and not ("family", "filter").
		// Declaring `any` in the schema was necessary and NOT sufficient:
		// without this entry the compact spelling
		// `family any filter F { … }` stayed packed, compileFirewall's
		// `afNode.FindChildren("filter")` found nothing, and the filter
		// silently vanished -- the SAME zero-filter outcome #9017 reports,
		// surviving the fix for it in a spelling the original probe did not
		// use. Caught by TestCompactBlockEquivalenceInventory2419 flagging a
		// NEW compact-blind site, not by review.
		"any filter",
		"inet filter",
		"inet6 filter",
		"single-rate committed-burst-size",
		"single-rate committed-information-rate",
		"single-rate excess-burst-size",
		// #9620: `term then` and `term from` are deliberately NOT admitted. Both are
		// keyword-keyed, so they are also live at policy-options policy-statement
		// terms, and there each breaks a spelling that compiles correctly at
		// 9f520a5b2:
		//   - `term t1 from protocol ospf then accept;`: the fold puts `then accept`
		//     under `from`, strict refuses the config, and the lenient load fails
		//     to compile it.
		//   - `term t1 then accept load-balance per-packet local-preference 200;`:
		//     the fold leaves the actions after `accept` on the `then` node's keys,
		//     and the policy compiler keeps only `accept`, on strict and lenient
		//     alike.
		// The firewall member (`term t1 then count C1 discard;`, #9620 H9) needs a
		// remedy scoped to the firewall term, not this pair.
		"then count",
		"then dscp",
		"then forwarding-class",
		"then loss-priority",
		"then policer",
		"then routing-instance",
		"then traffic-class",
		"two-rate committed-burst-size",
		"two-rate committed-information-rate",
		"two-rate peak-burst-size",
		"two-rate peak-information-rate":
		return true
	}

	// #8690 family 4: the ROUTING surface — protocols, routing-instances and
	// routing-options. 81 inventory sites, every one recorded "empty".
	// #11314 adds a global scalar `routing-options router-id` reader. Its
	// brace-elided leaf must be split into a child before compileRoutingOptions
	// uses FindChild, or the configured default is silently dropped.
	//
	// THESE THREE CANNOT BE SPLIT, and that is a measured fact rather than a
	// convenience. `routing-instances <n> protocols ospf ...` and
	// `routing-instances <n> routing-options static ...` are the SAME GRAMMAR
	// re-hosted under an instance, so they resolve to the same (container, head)
	// pairs as their top-level spellings. Admitting `routing-instances` alone
	// necessarily admits the matching `protocols` and `routing-options` sites;
	// the pair set is only closed over all three. Splitting them into separate
	// increments would have produced an inventory diff much larger than each
	// increment declared, which is precisely the thing a reviewer is asked to
	// check.
	//
	// `protocols` was deliberately EXCLUDED from family 3 because it holds
	// `protocols bgp group <g> neighbor <n> peer-as`, one of the sites where a
	// widening DISARMS a commit gate while measuring empty-equivalent — so the
	// inventory marker is necessary but not sufficient evidence there. It is
	// admitted here on a different basis: arm 2 of the widening rule
	// (TestCompactNormalizeScopePreservesCompiledResult8690) compiles every
	// admitted SITE through the strict path with the pass disabled and compares
	// acceptance, which is the check the marker cannot perform. That guard runs
	// over whatever scope is current, so for the sites it generates it
	// adjudicates them rather than a list adjudicating them.
	//
	// READ "SITE" LITERALLY — it is not "pair" (#8852). Arm 2 adjudicates the
	// sites collectCompactSites emits, and that census emits a site only for a
	// single-arg valued leaf or a named-instance container. Admitting a pair
	// whose HEAD is a plain container, a zero-arg leaf, or a multi-arg node
	// therefore yields NO site, and the guard is green and silent about it —
	// indistinguishable from having adjudicated it. Measured: the entire #8847
	// widening (`security alg`, `security flow`, `routing-options static`) was
	// adjudicated by nothing here, established by REMOVING those entries and
	// observing the adjudicated total not move.
	//
	// So this paragraph is not a guarantee that widening the list is
	// self-adjudicating. The set of admitted pairs arm 2 says nothing about is
	// held, with a re-derived reason per entry, by
	// TestScopeWideningYieldsAdjudicatedSites8852; a widening that adds to that
	// set reds there and needs its own evidence.
	//
	// ONE PAIR REACHES OUTSIDE the three families: (route, next-hop) is also
	// used by `services ip-monitoring policy <p> then preferred-route route
	// <r>`. That site is NOT in the inventory, which is NOT evidence that it
	// conserves — a site the census cannot see is absent for the same reason a
	// safe site is. It is admitted on arm 2's verdict, not on its absence.
	//
	// Pairs measured by running the pass with an instrumented gate, not derived
	// from inventory paths (the path carries the schema arg placeholder where
	// production passes node.Keys[0]).
	//
	// ("neighbor", "peer-as") IS DELIBERATELY ABSENT, and arm 2 is what removed
	// it rather than a list. Admitting it made
	// TestCompactNormalizeScopePreservesCompiledResult8690 report:
	//
	//	1 site(s) in the normalizer's scope are REJECTED at strict commit with
	//	the pass disabled and ACCEPTED with it enabled:
	//	[protocols bgp group xpfarg neighbor xpfarg peer-as]
	//
	// That is the gate-disarm failure the "empty" marker cannot see: the site
	// measures empty-equivalent (no reader consumes the tail) AND a commit gate
	// rejects the packed spelling, so normalizing it would make a configuration
	// that is refused today start committing clean. `protocols bgp group <g>
	// neighbor <n> peer-as` therefore stays in the inventory. Retiring its gate
	// is a separate, deliberate decision — not a side effect of a family sweep.
	switch containerKeyword + " " + head {
	case "area interface",
		"area virtual-link",
		"authentication md5",
		"authentication simple-password",
		"bfd-liveness-detection minimum-interval",
		"bfd-liveness-detection multiplier",
		"bgp cluster-id",
		"bgp export",
		"bgp group",
		"bgp import",
		"bgp local-as",
		"bgp router-id",
		"damping half-life",
		"damping max-suppress",
		"damping reuse",
		"damping suppress",
		"forwarding-table export",
		"generate route",
		"group authentication-key",
		"group description",
		"group export",
		"group hold-time",
		"group import",
		"group local-address",
		"group local-as",
		"group loops",
		"group multihop",
		"group neighbor",
		"group peer-as",
		"interface authentication-key",
		"interface authentication-type",
		"interface cost",
		"interface dead-interval",
		"interface default-lifetime",
		"interface dns-server-address",
		"interface hello-interval",
		"interface interface-type",
		"interface level",
		"interface link-mtu",
		"interface max-advertisement-interval",
		"interface metric",
		"interface min-advertisement-interval",
		"interface nat-prefix",
		"interface nat64prefix",
		"interface preference",
		"interface prefix",
		"interface priority",
		"interface reachable-time",
		"interface retransmit-interval",
		"interface retransmit-timer",
		"isis authentication-key",
		"isis authentication-type",
		"isis export",
		"isis interface",
		"isis is-type",
		"isis level",
		"isis net",
		// #15776: "lldp disable" was the missing entry — brace-elided
		// `protocols { lldp disable; }` packed disable onto the lldp
		// node and dropped it. (Zero-arg flag head, like other flags
		// the #9056 census adjudicates directly.)
		"lldp disable",
		"lldp hold-multiplier",
		"lldp interface",
		"lldp transmit-interval",
		"md5 key",
		"nat-prefix lifetime",
		"nat64prefix lifetime",
		"neighbor authentication-key",
		"neighbor description",
		"neighbor export",
		"neighbor hold-time",
		"neighbor import",
		"neighbor local-address",
		"neighbor local-as",
		"neighbor loops",
		"neighbor multihop",
		"next-hop interface",
		"ospf area",
		"ospf export",
		"ospf reference-bandwidth",
		"ospf router-id",
		"ospf3 area",
		"ospf3 export",
		"ospf3 router-id",
		"prefix preferred-lifetime",
		"prefix valid-lifetime",
		"prefix-limit maximum",
		"qualified-next-hop interface",
		"qualified-next-hop metric",
		"qualified-next-hop preference",
		"rib-group inet",
		"rib-group inet6",
		"rip authentication-key",
		"rip authentication-type",
		"rip group",
		"rip neighbor",
		"rip passive-interface",
		"rip redistribute",
		"route next-hop",
		"route next-table",
		"route policy",
		"route preference",
		"route qualified-next-hop",
		"router-advertisement interface",
		"routing-options autonomous-system",
		// #11314: this is a global scalar leaf; normalize its brace-elided
		// spelling so the compiler's child reader sees the value.
		"routing-options router-id",
		"routing-options rib",
		"routing-options rib-groups",
		"static route",
		"virtual-link transit-area":
		return true
	}

	// #8690 family 7: the SECURITY remainder and schedulers. 114 inventory
	// sites, every one drop shape "empty"; schedulers goes to zero and security
	// 99 -> 4.
	//
	// SEVEN PAIRS ARE EXCLUDED and each exclusion has a different provenance,
	// which is the reason to list them here rather than to say "measured":
	//
	//   arm 2 named three — ("feed-server","hostname"), ("policy",
	//   "proposal-set") and, in another lane's family, ("trap-group","targets").
	//   Excluding ("policy","proposal-set") also holds `security ike policy <p>
	//   proposal-set`, which shares the pair.
	//
	//   ("feed-server","url") was found BY HAND. Arm 2 reports a third state —
	//   sites whose gate status it could not measure because the census
	//   fixture's value fails a different validator — and says they are NOT
	//   known-safe. Measured with a type-valid URL, that site is a real
	//   gate disarm: rejected at strict commit without the pass, accepted with
	//   it. No guard in the tree would have caught it.
	//
	//   ("dynamic","hostname") disarms a TRAILING-TOKEN gate (`security ike
	//   gateway <g> dynamic hostname <fqdn> <extra>`). Arm 2's fixture emits one
	//   clean value, so it cannot build the input that trips that gate.
	//
	//   ("deterministic","block-size"), ("host","address") and ("policy",
	//   "scheduler-name") are excluded because the scope guard cannot EXAMINE
	//   them: their reference spelling does not compile in isolation. Its
	//   instruction is to give them a compilable fixture instead, which does not
	//   work here — `contextFor` injects siblings INSIDE the parent path, while
	//   these need context ABOVE it (the policy needs its zones declared under
	//   `security zones`; the pool needs an address at pool level). None is an
	//   inventory site, so excluding them costs no coverage.
	//
	// Pairs measured by running the pass with an instrumented gate, not derived
	// from inventory paths, and checked for over-reach against every site
	// outside the two families: NONE, which is why this scope carries no
	// "neighbours come along" note where the earlier families did.
	switch containerKeyword + " " + head {
	case "address-book address-set",
		"address-set address",
		"address-set address-set",
		"address-set description",
		"aging early-ageout",
		"aging high-watermark",
		"aging low-watermark",
		"daily start-time",
		"daily stop-time",
		"dead-peer-detection interval",
		"dead-peer-detection threshold",
		"deny log",
		"destination pool",
		"destination rule-set",
		"destination-nat pool",
		"dynamic-address address-name",
		"dynamic-address feed-server",
		"feed-name path",
		"feed-server feed-name",
		"feed-server hold-interval",
		"feed-server update-interval",
		"flood threshold",
		"flow default-source-session-limit",
		"flow multicast-session-lifetime",
		"flow tcp-mss",
		"routing-options static",
		// #8879 batch 1. Each admitted only after measuring that the elided
		// spelling is SILENT — strict accepts and lenient does not warn — so
		// admission converts a silent drop into a correct compile rather than
		// quieting a signal the operator already gets. A pair whose elided
		// spelling is REJECTED or WARNED is deliberately NOT admitted (#8868:
		// admitting `system login` would turn a loud #6662 rejection into a
		// silent acceptance, which is a regression wearing the shape of a fix).
		"protocols bgp",
		// #8929. A DEPTH-2 pair, and the first evidence that the #8925 census's
		// stated bound was wrong. `security nat { ... }` folds because
		// (security, nat) is admitted, but whether `nat source { ... }` folds is
		// a SEPARATE decision answered by (nat, source) -- an admitted parent
		// gets you to the child's brace, it does not fold the child's brace.
		// Doubly elided, `security nat source { pool p1 { address ...; } }`
		// compiled to exactly what an EMPTY config produces: the source NAT
		// pool silently vanished, both spellings accepted at strict commit.
		// #8943 final: the remaining depth-2 drops. All measured DROPS with both
		// spellings strict-accepted; per-row evidence, collision counts and the
		// dataplane-vs-compiler severity axis in docs/log/8943-final.md.
		"address-book global",
		"archival configuration",
		"bgp damping",
		"bgp multipath",
		"dataplane coalescence",
		"dataplane shared-umem",
		"flow-monitoring version9",
		"flow-monitoring version-ipfix",
		"interface-routes rib-group",
		"license autoupdate",
		"policies policy-rematch",
		"pre-id-default-policy then",
		"rib static",
		// #8943: syslog destinations. One site each; no cross-reference
		// validator names them so #8928 does not apply; the loss reaches the
		// RUNTIME (applySyslogConfig builds the clients). docs/log/8943-syslog.md.
		"syslog host",
		"syslog file",
		"syslog user",
		// #8943: the `flow` family. All five drop their whole body when the
		// child's brace is elided, both spellings accepted at strict commit.
		// #8921 collision check: one schema site each.
		//
		// SEVERITY IS NOT UNIFORM, and the obvious reading of `flow aging` is
		// wrong. Its leaves compile to 0 and the schema says `0 = disabled`,
		// which looks like the elision silently disabling session aging. It does
		// not: configured values remain unwired, but userspace AF_XDP has a
		// separate fixed 90% policy that pressure-sheds opening sessions. The
		// braced arm still raises an advisory, so elision costs the ADVISORY,
		// not behaviour. The #8879 read/not-read guard caught that overstatement before it shipped.
		//
		// The other four DO lose live values: `udp-session` 77 -> 0 and
		// `icmp-session` 47 -> 0 mean an operator's tuning silently reverts to
		// the 60s default, `tcp-session` loses the whole struct, and
		// `traceoptions` loses the trace file.
		"flow aging",
		"flow tcp-session",
		"flow udp-session",
		"flow icmp-session",
		"flow traceoptions",
		// #8943: the rest of the `nat` family. `source` was admitted alone in
		// #8929 and its five siblings behave identically -- all five drop their
		// whole body when `nat <child> { ... }` elides the child's brace, with
		// both spellings accepted at strict commit. #8921 collision check: each
		// pair has exactly ONE schema site, so these admissions are effective
		// only where they were adjudicated.
		//
		// `nat destination` is the consequential one -- a THIRD instance of the
		// #8928 validation-suppression class. See
		// TestElisionSuppressedAValidation8879.
		"nat destination",
		"nat nat64",
		"nat natv6v4",
		"nat proxy-arp",
		"nat proxy-ndp",
		"nat static",
		"nat source",
		// #8925. These four are NOT from #8879's population -- the sweep that
		// built it enumerates sites by RUNNING the elision pass, so a pair the
		// pass never asks about produces no site and appears in no census. They
		// were found by walking setSchema directly instead. Their absence from
		// the population was indistinguishable from having been adjudicated.
		//
		// `services application-identification` is the consequential one: the
		// elided spelling silently turned DPI-based application detection OFF.
		"class-of-service forwarding-classes",
		"policy-options as-path",
		"services application-identification",
		"system internet-options",
		// #15707: the modelled leaf under internet-options. Without this
		// pair the compact spelling `system internet-options
		// no-ipv6-reject-zero-hop-limit;` was dropped by the compiler's
		// FindChild-only reader; admitting it lets the brace-elision fold
		// deliver the leaf as a child. (The compiler also reads Keys[1:]
		// directly, so both paths agree.)
		"internet-options no-ipv6-reject-zero-hop-limit",
		// #8879 batch 9, the last of the population. `services ip-monitoring`
		// is the SECOND validation-suppressing elision found (after
		// `routing-options forwarding-table` in batch 6): its elided spelling
		// dropped the policy before the dangling-rpm-probe check could run, so
		// a typo'd probe name committed clean and probe-driven WAN failover
		// silently never armed. The fail-open is a CLASS, not a one-off.
		"forwarding-options port-mirroring",
		"routing-options interface-routes",
		"security ssh-known-hosts",
		"services flow-monitoring",
		"services ip-monitoring",
		"ip-monitoring policy",
		// #8879 batch 8. `forwarding-options family` uses mode `packet-based`
		// deliberately: `flow-based` is the compiled DEFAULT, and a fixture
		// carrying the default reads CLEAN WHILE BROKEN.
		"forwarding-options family",
		"protocols ospf3",
		"security dynamic-address",
		"system dataplane",
		// #8879 batch 7. Two of these four are pairs I MYSELF cleared as
		// "genuinely SAME" in batch 5, using a `dscp` fixture. They are not:
		// via `inet-precedence` and `exp` they drop. I made the same
		// one-leaf-generalised-to-the-pair error I had diagnosed in the sweep
		// one batch earlier. Both are admitted here on the DROPPING leaf.
		"class-of-service classifiers",
		"class-of-service rewrite-rules",
		"protocols lldp",
		"security pre-id-default-policy",
		// #8879 batch 6. THREE admitted, `system services` DECLINED -- it
		// measured like a clean candidate on every column and re-opened #6966
		// when folded (see TestSystemServicesStaysUnadmitted8879).
		// `routing-options forwarding-table` is the one to read
		// twice: dropping the export policy also drops the DANGLING-REFERENCE
		// CHECK on it, so before this admission the braced spelling was
		// REJECTED at strict commit for naming an undefined policy while the
		// elided spelling committed clean. The elision was not only losing a
		// value, it was suppressing the validation that would have complained
		// -- a fail-open in the direction an operator would never suspect.
		"forwarding-options dhcp-relay",
		"protocols rip",
		"routing-options forwarding-table",
		// #8879 batch 5. TWO OF THESE FOUR CAME OUT OF THE SWEEP'S "SAME"
		// COLUMN, not its SILENT column -- they were published as benign.
		// `class-of-service fairness` drops its whole expectation list and
		// `security policy-stats` silently flips PolicyStatsEnabled from true
		// to false. A row is SAME only for the leaf the instrument sampled;
		// with a hand-written fixture both diverge. See the cell for the
		// provenance, which is the part worth keeping.
		"class-of-service fairness",
		"security policy-stats",
		"security ipsec",
		"services rpm",
		// #8879 batch 4. Mode-spanning again: a struct behind a pointer
		// (`sampling`), a slice (`router-advertisement`), a map (`snmp v3`)
		// and a struct whose OTHER fields are all defaults (`archival`).
		"forwarding-options sampling",
		"protocols router-advertisement",
		"snmp v3",
		"system archival",
		// #8879 batch 3. Selected to SPAN MODES rather than to top the list:
		// four subsystems and four different compiled shapes (pointer struct,
		// slice, scalar string, struct-of-scalars). A consequence-weighted
		// sample would have been biased toward the areas carrying the most
		// downstream validators, which is bias toward being CAUGHT rather than
		// bias toward being representative.
		"protocols isis",
		"routing-options generate",
		"system license",
		"security log",
		// #8879 batch 2. Same rule as batch 1: admitted only after measuring the
		// elided spelling SILENT on both paths, with the braced arm asserted LIVE
		// against an EMPTY config rather than merely non-nil.
		"chassis device-map",
		"protocols ospf",
		"security address-book",
		"system ntp",
		"security ike",
		"security nat",
		"system syslog",
		"security alg",
		"security flow",
		// #18787: `web-management api-auth metrics-require-auth;` beside a
		// braced web-management block committed clean and dropped api-auth
		// and HTTPS. Measured empty+silent per #8690. With the pair admitted
		// the packed spelling is folded into a second web-management block;
		// compileSystem merges every web-management sibling, while the
		// #14448 AST gate refuses conflicting api-auth class/expires values
		// across the merged scope at strict commit.
		"web-management api-auth",

		// issue 8875: the TOP-LEVEL security containers. `security` itself had
		// no admitted children at all, while the children's own pairs
		// (`policies from-zone`, `policies global`, `zones security-zone`) were
		// admitted -- which is exactly why the braced and once-elided spellings
		// deliver and the fully-elided one loses everything:
		//
		//	security { policies { from-zone a to-zone b { policy p } } }  1
		//	security { policies from-zone a to-zone b { policy p } }      1
		//	security policies from-zone a to-zone b { policy p }          0
		//
		// Silent on both paths -- strict and lenient accept, no warning. The
		// zone-pair policy set is the product's primary enforcement surface, so
		// losing it denies all inter-zone traffic: with no `default-policy` the
		// compiled default is DENY (PolicyPermit is iota, but the compiler sets
		// deny explicitly), making this a total outage and NOT a fail-open.
		//
		// One container, three symptoms: policies, zones and screen all fail on
		// this single missing admission.
		"security policies",
		"security screen",
		"security zones",
		"flow route-change-timeout",
		"friday start-time",
		"friday stop-time",
		"from interface",
		"from routing-instance",
		"from zone",
		"from-zone policy",
		"gateway address",
		"gateway external-interface",
		"gateway ike-policy",
		"gateway local-address",
		"gateway local-identity",
		"gateway local-certificate",
		"gateway nat-traversal",
		"gateway remote-identity",
		"gateway version",
		"global address-set",
		"global policy",
		"host-inbound-traffic protocols",
		"host-inbound-traffic system-services",
		"icmp-session timeout",
		"ike gateway",
		"ike ipsec-policy",
		"ike policy",
		"ike proposal",
		"interface address",
		"ip-sweep threshold",
		"ipsec gateway",
		"ipsec policy",
		"ipsec proposal",
		"ipsec vpn",
		"limit-session destination-ip-based",
		"limit-session source-ip-based",
		"log format",
		"log mode",
		"log profile",
		"log source-interface",
		"log stream",
		"manual authentication-algorithm",
		"manual encryption-algorithm",
		"manual protocol",
		"manual spi",
		"match application",
		"match destination-address",
		"match destination-address-name",
		"match destination-port",
		"match from-zone",
		"match protocol",
		"match source-address",
		"match source-address-name",
		"match to-zone",
		"monday start-time",
		"monday stop-time",
		"nat64 rule-set",
		"packet-filter destination-prefix",
		"packet-filter protocol",
		"packet-filter source-prefix",
		"persistent-nat inactivity-timeout",
		"persistent-nat permit",
		"policies default-policy",
		"policies default-policy-log",
		"policy description",
		"policy mode",
		"policy proposals",
		"perfect-forward-secrecy keys",
		"policy-stats system-wide",
		"pool address",
		"pool port-overloading-factor",
		"pool routing-instance",
		"port-scan threshold",
		"profile feed-name",
		// #9689: the binding's second leaf, measured with the same #2419
		// compact/block differential that admitted feed-name.
		"profile fail-mode",
		"profile stream-name",
		"proposal authentication-algorithm",
		"proposal authentication-method",
		"proposal description",
		"proposal dh-group",
		"proposal encryption-algorithm",
		"proposal lifetime-kilobytes",
		"proposal lifetime-seconds",
		"proposal protocol",
		"proxy-arp interface",
		"proxy-ndp interface",
		"rule-set prefix",
		"rule-set rule",
		"rule-set source-pool",
		"saturday start-time",
		"saturday stop-time",
		"scheduler start-time",
		"scheduler stop-time",
		"schedulers scheduler",
		"screen ids-option",
		"security-zone description",
		"security-zone interfaces",
		"security-zone screen",
		"session field-extra-name",
		"source pool",
		"source rule-set",
		"source-nat pool",
		"ssh-known-hosts host",
		"static rule-set",
		"stream category",
		"stream facility",
		"stream format",
		"stream host",
		"stream port",
		"stream severity",
		"stream source-address",
		"stream source-interface",
		"sunday start-time",
		"sunday stop-time",
		"syn-flood alarm-threshold",
		"syn-flood attack-threshold",
		"syn-flood destination-threshold",
		"syn-flood source-threshold",
		"syn-flood timeout",
		"tcp-session closing-timeout",
		"tcp-session established-timeout",
		"tcp-session initial-timeout",
		"tcp-session tcp-initial-timeout",
		"tcp-session time-wait-timeout",
		// #18762 fold: maximum-window (#15753, sequence-check window bound)
		// was never admitted, so `tcp-session maximum-window 65536;`
		// compiled to 0 -- the window the sequence check enforces silently
		// fell back to its default. Measured empty+silent like its siblings
		// (testdata/compact_block_divergences_2419.txt listed it `empty`).
		"tcp-session maximum-window",
		"then log",
		"thursday start-time",
		"thursday stop-time",
		"to interface",
		"to routing-instance",
		"to zone",
		"traceoptions file",
		"traceoptions flag",
		"traceoptions packet-filter",
		"traffic-selector local-ip",
		"traffic-selector remote-ip",
		"transport protocol",
		"transport tls-profile",
		"tuesday start-time",
		"tuesday stop-time",
		"udp-session timeout",
		// #18787: two-level packed IPsec spellings (`vpn <v> ike ipsec-policy
		// <p>;`, `vpn <v> vpn-monitor optimized;`, `policy <p>
		// perfect-forward-secrecy keys <g>;`) committed clean and compiled to
		// NOTHING for the packed level: the VPN lost its named ipsec-policy,
		// VPN monitoring was disabled, and PFS compiled to group 0 -- a
		// silent crypto downgrade. Measured empty+silent per #8690 (strict
		// accepts; the dropped value equals the empty stanza); collision
		// check: `vpn`, and `policy` under `perfect-forward-secrecy`, have
		// these children only under security ipsec.
		"vpn ike",
		"vpn vpn-monitor",
		"policy perfect-forward-secrecy",
		"vpn bind-interface",
		"vpn df-bit",
		"vpn establish-tunnels",
		"vpn local-address",
		"vpn local-identity",
		"vpn pre-shared-key",
		"vpn remote-identity",
		"vpn traffic-selector",
		"vpn-monitor destination-ip",
		"vpn-monitor source-interface",
		"wednesday start-time",
		"wednesday stop-time",
		"zones security-zone",
		// #9056: the SECURITY-SUBTREE VALUELESS-FLAG family.
		//
		// Every pair below names a leaf that carries NO VALUE at all -- args:0,
		// no wildcard, no children. That shape satisfied none of the #2419
		// census's three site arms (each requires an `args` token or a
		// wildcard), so these sites were never enumerated, appeared in no skip
		// bucket, and their absence was indistinguishable from a clean verdict.
		// The census now enumerates them with a PRESENCE discriminator
		// (compactSite.flag); measured at that widening, 93 valueless-flag sites
		// diverge, of which the 19 below are the `security` subtree's.
		//
		// EVERY ENTRY WAS MEASURED, to the same rule every family above obeys:
		// the elided spelling compiles identically to the EMPTY stanza (a
		// positive measurement that no reader consumes the packed tail today,
		// so moving it cannot break one) AND is SILENT -- strict accepts, and
		// lenient emits no warning the admission would quiet. Per-pair evidence
		// in docs/log/9056.md.
		//
		// WHAT THE DROP COSTS, since it is not uniform and "flag" reads as
		// cosmetic. `tcp-session no-syn-check` / `strict-syn-check` decide
		// whether a TCP session may be seeded by a non-SYN packet;
		// `security-zone <z> tcp-rst` decides whether a non-SYN TCP transit
		// packet that misses a session is answered with a RST or dropped;
		// `nat source address-persistent` decides whether
		// one internal host keeps one external address; `{ike,ipsec} gateway
		// <g> no-nat-traversal` decides whether NAT-T is negotiated. Each was
		// silently absent in the elided spelling on a commit reporting success,
		// with `show configuration` rendering exactly what the operator typed.
		//
		// #8921 COLLISION CHECK, per pair: one schema site each, except
		// (gateway, no-nat-traversal) which has TWO -- `security ike gateway`
		// and `security ipsec gateway`. Both are the same leaf with the same
		// meaning and both measure empty+silent, so the pair is adjudicated
		// where it fires.
		//
		// DELIBERATELY EXCLUDED, and this is the family's negative control:
		// (then, permit) and (then, reject) under `security policies`. They are
		// valueless flags of exactly this shape and they diverge -- but the
		// elided spelling is REJECTED at strict commit by the #3043
		// terminal-action gate ("no terminal action; every policy must specify
		// exactly one of `then permit` ..."), while the braced spelling is
		// accepted. Admitting them would convert a LOUD rejection into a silent
		// acceptance, which is the #8868 regression-shaped-like-a-fix. They stay
		// in the inventory, classed `gate`, and
		// TestSecurityFlagElisionFamily9056 pins the rejection so the exclusion
		// cannot be quietly reversed.
		"flow allow-dns-reply",
		"flow allow-embedded-icmp",
		"flow allow-unstamped-fabric-ingress",
		"flow require-authenticated-fabric-stamps",
		"flow drop-foreign-session-hits",
		"flow force-ip-reassembly",
		"flow gre-performance-acceleration",
		"flow power-mode-disable",
		"flow preserve-incoming-fragment-size",
		"flow sync-icmp-session",
		"gateway no-nat-traversal",
		"natv6v4 no-v6-frag-header",
		"profile default-profile",
		"security-zone tcp-rst",
		"source address-persistent",
		"tcp-session no-sequence-check",
		"tcp-session no-syn-check",
		"tcp-session no-syn-check-in-tunnel",
		// strict-syn-check was admitted with its siblings, then DROPPED by
		// #16581 (aa14ad7335), whose diff replaced this line with
		// fin-invalidate-session instead of adding beside it. From then on
		// `tcp-session strict-syn-check;` committed clean at the strict gate
		// and left TCPSession.StrictSynCheck UNSET -- the stricter handshake
		// check the operator asked for, silently absent.
		// TestSecurityFlagElisionFamily9056 (and ...RunsThroughTheRealPass,
		// ...StrictGateAgrees) went red at that commit;
		// TestStrictSynCheckEverySpellingSetsTheFlag pins every spelling.
		"tcp-session strict-syn-check",
		// #18762 fold: rst-sequence-check (#15753, validate a TCP RST's
		// sequence against the receive window) was never admitted, so the
		// elided spelling committed clean and compiled RstSequenceCheck=false
		// -- reaching the dataplane flow snapshot as false. Same class and
		// measurement as strict-syn-check above.
		"tcp-session rst-sequence-check",
		// #18762 fold: `tcp-session time-wait-state session-ageout;` (the
		// container itself elided one level above its packed tail) compiled
		// to nothing -- time-wait-state's own packedTail (#16662) only covers
		// `time-wait-state session-ageout;` INSIDE tcp-session's braces. The
		// #2419 census never generated this two-level spelling, so it was in
		// no inventory; its two-level arm now does.
		"tcp-session time-wait-state",
		"tcp-session rst-invalidate-session",
		"tcp-session fin-invalidate-session",
		// #18771 Slice A (per-pair rationale and #8690/#8880 measurements in docs/log/18771.md).
		"filter interface-specific", "gateway dead-peer-detection", "policy local-certificate",
		"source pool-utilization-alarm", "ca-profile enrollment", "ca-profile revocation-check",
		"revocation-check crl", "global description", "address-book description", "log report",
		"vpn-monitor optimized", "services geoip", "geoip auto-update":
		return true
	}
	if compactNormalizeInScopeTwoLevel(containerKeyword, head) {
		return true
	}
	return false
}
