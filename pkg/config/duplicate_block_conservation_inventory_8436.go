package config

// dupConservationInventory8436 is the ENUMERATION #8436 asked for: every named
// container where two hierarchical blocks do NOT compile to what the flat-set
// spelling produces.
//
// Why this instead of another registry row, in #8436's own words: every instance
// so far (#3884, #4287, #5180, #5631/#5878, #5649, #8426, #8427, #8433) was
// closed by adding a row or a bespoke gate, which is an OPT-IN pattern whose
// opt-ins were being discovered one review at a time. A registry-row test proves
// the row exists; it cannot see the next uncovered container, and the uncovered
// set was written down nowhere. It is written down here.
//
// A LINE HERE IS NOT AN ACCEPTED DEFECT. Each is one of two things, and the
// census's second (strict) compile is what tells them apart:
//
//   - REJECTED AT COMMIT — conservation achieved by refusal (namedDupRules or a
//     bespoke gate). The census compiles LENIENTLY, so it still sees the
//     reduction and the site stays listed; an operator never reaches it.
//   - SILENT — no commit gate at all. Configuration the operator authored is lost
//     with no diagnostic. THESE ARE THE CANDIDATES for the next fix.
//
// Reachability, which narrows the class usefully: flat-set `set` merges correctly
// in every measured case, so none of this is reachable through `set` commands —
// only a hierarchical config file, `load merge` or `load override`.
//
// Regenerate with TestDuplicateBlockConservationCensus8436 -v and read the
// NOT CONSERVED lines, which carry the verdict. Do not paste them in without
// reading the verdict column: a pinned list nobody reads is a list of defects
// with a checkmark next to it.
var dupConservationInventory8436 = []string{
	// #9024: THESE BECAME VISIBLE WHEN THE CENSUS LEARNED TO BUILD A NESTED
	// FIXTURE. Every one was in the SKIP list before — "no two synthesizable
	// single-value leaf children" — so the census formed no verdict about any
	// of them and reported a clean board. They are not new defects; they are
	// defects that were never inspected.
	//
	// FOUR ARE SILENT (no commit gate at all) and two were verified by hand
	// away from the census, because a widened instrument reporting new findings
	// is a claim about the instrument first:
	//
	//	firewall policer   two blocks -> bw=0 burst=15000
	//	                   merged     -> bw=125000 burst=15000
	//	                   The bandwidth limit is LOST: a rate limiter with no
	//	                   rate, which admits everything it was written to cap.
	//
	//	protocols ospf area  two blocks -> TWO area entries, same ID, 1 iface each
	//	                     merged     -> ONE area, 2 interfaces
	//	                     Not a loss but a DUPLICATE: two `area 0.0.0.0`
	//	                     stanzas reach FRR.
	//
	// The other two SILENT sites are `security ipsec policy` and `system
	// services dhcp-local-server group`. The remaining rows are
	// `rejected-at-commit` — conservation BY REFUSAL, a different and
	// acceptable disposition that the census reports separately.
	// #15255 (D07-02): these four rows ARE refused at strict commit —
	// by the bespoke #15192 duplicate-term gate (D07-01), not by any
	// generic duplicate rule. At the report base the census scored
	// them "rejected-at-commit" on an unrelated fixture error
	// (bit-length xpfaaa is invalid as a single block), which hid the
	// then-silent term site behind "SILENT: 0". The verdict now
	// requires the merged twin to strict-compile AND a duplicate gate
	// to fire; see TestDupVerdictRequiresDuplicateGate15255.
	"firewall family any filter xpfname term",
	"firewall family inet filter xpfname term",
	"firewall family inet6 filter xpfname term",
	// #9899: implicit inet term diverges like its three family siblings --
	// same two-block vs merged reduction, same verdict as the inet row.
	"firewall filter xpfname term",
	"security screen ids-option",
	// #15691: `system services dhcpv6-local-server group` was here as a
	// divergent site; it now CONSERVES via the dupBlockMergeSites9023
	// registration (both families merge repeated group blocks), so the
	// row is deleted — a stale entry hides the next regression there.
	// #15255: genuinely SILENT (no dup gate fires, merged twin compiles).
	// Recorded as divergent, NOT as refused — the pre-#15255 census
	// scored this row rejected-at-commit because strict compile errored
	// on unrelated grounds at other sites. A fix for this site itself
	// is D07-01-class runtime work, out of scope here.
	"protocols ospf area xpfname virtual-link",
	// ---- SILENT: no commit gate at all. ----
	//
	// EMPTY — and this time the sentence is load-bearing rather than an
	// artefact of what the census could reach.
	//
	// It said EMPTY for a long time because the census could not REACH the
	// containers that were losing configuration. #9024 taught the fixture
	// builder to descend through container-only children, the population went
	// 30 -> 44, and four SILENT sites appeared at once:
	//
	//	firewall policer                        bandwidth-limit LOST
	//	protocols ospf area                     area DUPLICATED, not merged
	//	security ipsec policy                   rejected with a MISDIRECTING
	//	                                        message about missing proposals
	//	system services dhcp-local-server group
	//
	// Issue 9209 fixed all four by extending mergeDuplicateBlocks9023's site
	// list, so the set is empty again for the reason the sentence claims. What
	// the episode is worth remembering for:
	//
	//	AN INSTRUMENT THAT FILTERS ITS POPULATION BEFORE MEASURING REPORTS THE
	//	HEALTH OF WHAT SURVIVED THE FILTER, AND REPORTS IT AS THE HEALTH OF THE
	//	WHOLE.
	//
	// The reader who needs this is the one about to conclude that this class
	// is handled. Ask what the census cannot reach before believing a zero.
	//
	// The hedge was true when written and did all the work of the sentence,
	// which is how a reader arrives at "this class is handled". An empty
	// section plus an unmeasured majority is not evidence of absence; it is
	// evidence of reach. What remains below is conservation achieved by
	// REFUSAL, where an operator is told rather than quietly given a different
	// config.
	//
	// An empty section is not the end of the census's job — it is the state in
	// which the census earns its keep, because the next NEW non-conserving
	// container now fails TestDuplicateBlockConservationIsPinned8436 as a
	// regression instead of joining a list. Do not delete the section header:
	// a future site belongs here with a reason, not silently.
	//
	// It happened once more. #12184 made the qualified-next-hop metric
	// synthesizable, and the census found `routing-options static route
	// xpfname qualified-next-hop` here: two blocks for one gateway compiled to
	// two next-hops, the interface on one and the metric on the other. #12308
	// fixed it the #9192 way (compileStaticRoutes folds every statement for one
	// gateway into a single entry), so the site CONSERVES and its line is
	// deleted rather than re-homed.

	// ---- Already REJECTED at strict commit (conservation by refusal) (8). ----
	//
	// #9192 removed `protocols bgp group xpfname neighbor` from this section:
	// the site now CONSERVES for a stronger reason than refusal. compileBGP
	// does find-or-create on (GroupName, Address) instead of appending one
	// *BGPNeighbor per AST node, so two `neighbor <ip>` blocks under one group
	// merge into one peer that carries both blocks' statements. The line is
	// deleted rather than re-homed because a stale entry hides the next
	// regression at that site, which is what this file exists to prevent.
	"applications application",
	"chassis device-map interface",
	"security flow traceoptions packet-filter",
	// #17802 (e02d19e36d/6700989e17/30b67fbfa7): `security ipsec vpn xpfname
	// traffic-selector` now CONSERVES (compileIPsec merges distinct same-named
	// traffic-selector fragments), so its former row is deleted (#18847).
	"security ike proposal",
	"security nat nat64 rule-set",
	"system services dhcp-local-server group xpfname pool xpfname static-binding",
	"system services dhcpv6-local-server group xpfname pool xpfname static-binding",
}

// dupConservationSkipped8436 is every named container the census could not
// CHECK — the second half of the enumeration, and the half that was missing.
//
// A SKIP IS NOT A PASS. Until this list existed the census reported skips as
// two integers, and `services rpm probe xpfname test` sat inside one of them
// for seven batches while silently losing configuration: two `test T` blocks
// overwrote each other, and the synthesized fixture omits the required
// `target`, so the compile failed and the site was COUNTED rather than checked.
// A number cannot be read as a defect. (That site is fixed now — see
// compiler_services.go — but it stays listed, because the census still cannot
// probe it.)
//
// TestDuplicateBlockConservationIsPinned8436 fails on a NEW skip and on a stale
// one, so a container the census cannot probe is a recorded decision rather
// than the one place a defect can hide from the guard #8436 asked for.
var dupConservationSkipped8436 = []string{
	// Issue 9024: the 85 containers below were INVISIBLE to this census until
	// the collector stopped dropping them. They are ELIGIBLE -- named
	// containers with children -- but no two-block fixture could be built, so
	// the collector discarded them BEFORE the census ran. They reached neither
	// the population nor this list, and the skip ratchet could not guard them
	// because the ratchet guards the population and the population was
	// filtered first.
	//
	// Measured: 139 eligible containers, 85 dropped (61%). The census was
	// examining 9 of them and reporting "SILENT: 0".
	//
	// Two of these are CONFIRMED silent drops proven end-to-end elsewhere
	// (#9023): `forwarding-options sampling instance` and `snmp trap-group`.
	// They are listed here as UNPROBED, which is the honest state -- this
	// census still cannot check them, and now says so by name instead of by
	// omission. Fixing the fixture so they become CHECKED is the follow-on.
	"applications application-set",
	"chassis cluster control-ports fpc",
	"chassis cluster redundancy-group xpfname node",
	"class-of-service classifiers dscp",
	"class-of-service classifiers dscp xpfname forwarding-class",
	"class-of-service classifiers dscp xpfname forwarding-class xpfname loss-priority",
	"class-of-service classifiers ieee-802.1",
	"class-of-service classifiers ieee-802.1 xpfname forwarding-class",
	"class-of-service classifiers ieee-802.1 xpfname forwarding-class xpfname loss-priority",
	"class-of-service classifiers inet-precedence",
	"class-of-service classifiers inet-precedence xpfname forwarding-class",
	"class-of-service classifiers inet-precedence xpfname forwarding-class xpfname loss-priority",
	"class-of-service fairness rss-expectation interface",
	"class-of-service interfaces xpfname shaping-rate",
	"class-of-service interfaces xpfname unit xpfname shaping-rate",
	"class-of-service rewrite-rules dscp",
	"class-of-service rewrite-rules dscp xpfname forwarding-class",
	"class-of-service rewrite-rules dscp xpfname forwarding-class xpfname loss-priority",
	"class-of-service rewrite-rules exp",
	"class-of-service rewrite-rules exp xpfname forwarding-class",
	"class-of-service rewrite-rules exp xpfname forwarding-class xpfname loss-priority",
	"class-of-service rewrite-rules ieee-802.1",
	"class-of-service rewrite-rules ieee-802.1 xpfname forwarding-class",
	"class-of-service rewrite-rules ieee-802.1 xpfname forwarding-class xpfname loss-priority",
	"class-of-service rewrite-rules inet-precedence",
	"class-of-service rewrite-rules inet-precedence xpfname forwarding-class",
	"class-of-service rewrite-rules inet-precedence xpfname forwarding-class xpfname loss-priority",
	"class-of-service scheduler-maps",
	"class-of-service scheduler-maps xpfname forwarding-class",
	"class-of-service schedulers xpfname buffer-size",
	"class-of-service schedulers xpfname transmit-rate",
	"event-options policy",
	"event-options policy xpfname within",
	// #9017: `family any` joins its two siblings, for the same structural
	// reason they are here -- the census cannot synthesize a two-block
	// duplicate fixture for a filter container. Nothing about `any` is
	// different; it is a third family declared so that
	// `set firewall family any filter ... then discard` stops committing
	// clean and minting zero filters.
	"firewall family any filter",
	"firewall family bridge filter",
	"firewall family bridge filter xpfname term",
	"firewall family ethernet-switching filter",
	"firewall family ethernet-switching filter xpfname term",
	"firewall family inet6 filter",
	"firewall family inet filter",
	// #9899: implicit inet filter joins its three family siblings, for the
	// same structural reason -- the census cannot synthesize a two-block
	// duplicate fixture for a filter container. Duplicate filter names are
	// still refused at strict commit (#8426, exercised for the implicit
	// spelling in TestImplicitInetFilterGates9899), so the skip is not a
	// silent loss.
	"firewall filter",
	"firewall three-color-policer",
	"forwarding-options port-mirroring instance",
	"policy-options community",
	"policy-options policy-statement",
	"policy-options policy-statement xpfname term",
	// #16679 (4714f168af) / #17833 (1a63f4ea54) / #19195 (989751e269):
	// `bgpMultihopSchema16679` declares `args: 1` with only one scalar child
	// (`ttl`; `no-nexthop-change` is an args:0 flag), so no two-leaf duplicate
	// fixture exists (#18847).
	"protocols bgp group xpfname multihop",
	"protocols bgp group xpfname neighbor xpfname multihop",
	"protocols bgp multihop",
	"protocols lldp interface",
	"protocols ospf3 area",
	"protocols ospf area xpfname interface xpfname authentication md5",
	// #15255: the four authentication/virtual-link descendants below
	// (plus their ospf3 siblings) synthesize no valid fixture even on
	// latest master — recorded as unprobed-by-name at the report base
	// too. The parent virtual-link site IS now checked (see the
	// divergent list) and is SILENT there.
	"protocols ospf area xpfname virtual-link xpfname authentication md5",
	"protocols ospf area xpfname virtual-link xpfname authentication simple-password",
	"protocols ospf3 area xpfname interface xpfname authentication md5",
	"protocols ospf3 area xpfname interface xpfname authentication simple-password",
	"protocols router-advertisement interface xpfname nat64prefix",
	"protocols router-advertisement interface xpfname nat-prefix",
	"routing-options generate route",
	"routing-options rib",
	"routing-options rib xpfname static route xpfname next-hop",
	"routing-options static route xpfname next-hop",
	"security address-book global address-set",
	"security dynamic-address address-name",
	"security dynamic-address feed-server xpfname feed-name",
	// #15270: `security log stream <name> host` became a value-or-container
	// node (`args: 1`) with only one child (`port`), so no two-leaf duplicate
	// fixture exists (#18847).
	"security log stream xpfname host",
	"security nat destination rule-set",
	"security nat destination rule-set xpfname rule",
	"security nat proxy-arp interface",
	"security nat proxy-ndp interface",
	"security nat source rule-set",
	"security nat source rule-set xpfname rule",
	"security nat static rule-set",
	"security nat static rule-set xpfname rule",
	"security policies from-zone",
	"security zones security-zone xpfname address-book address-set",
	"services ip-monitoring policy",
	"services ip-monitoring policy xpfname then preferred-route routing-instance",
	"services rpm probe",
	// #9416: `snmp community` left this list. It became PROBEABLE when
	// `client-list-name` was declared — the census needs two distinct
	// synthesizable body statements to build a duplicate fixture, and
	// `authorization` (an enum) plus `clients` (multi) did not give it one.
	// A stale skip entry claims the census cannot see a site it now checks, so
	// the line is deleted rather than kept "just in case".
	//
	// Its replacement is one level down: the community's own
	// `routing-instance` body, which the census still cannot build a fixture
	// for. Listed by name rather than left in a skip COUNT, which is the whole
	// point of this file.
	"snmp community xpfname routing-instance",
	"snmp trap-group",
	"system backup-router",
	// #15709/#15910 (05db1c7b19): `system syslog time-format` declares only
	// args:0 flag children (`year`, `millisecond`), so no two-leaf duplicate
	// fixture exists (#18847).
	"system syslog time-format",
	"system ntp threshold",
	// #15691: `... group xpfname pool` (both families) was skipped here;
	// the census can now build a pool fixture from the declared pool
	// leaves and the site CONSERVES via the {"group","pool"} merge
	// registration plus find-or-create in compileDHCPLocalServer, so
	// both rows are deleted rather than kept as stale skips.

	// ---- "a spelling did not parse or compile" (3). ----
	//
	// The synthesized duplicate did not survive commit, which is EITHER
	// conservation by refusal OR a fixture the census cannot build. The two are
	// indistinguishable from the census alone, so each was checked BY HAND with
	// a complete config and the verdict recorded here.
	//
	// #11544: after #8752 folded duplicate policy blocks on tolerant load, the
	// from-zone and global policy containers became probeable. The pinned census
	// now checks them; their former skip rows are removed rather than retained.
	//
	// REFUSED at commit — the duplicate queue 0 fixture contains unrecognized
	// `expectation` children, so strict compilation reports a missing recognized
	// expectation. On lenient load, #11796 warns and omits both malformed rows.
	// This census entry remains skipped because its synthesized `xpfname` queue
	// ID is outside 0..255; the duplicate and merged fixtures both omit the row,
	// so this population cannot measure queue conservation. The valid-queue
	// behavior is pinned by TestSkippedOnRefusalStillNeedsTheLenientAnswer8752.
	"class-of-service fairness rss-expectation interface xpfname queue",
	// CONSERVES. The census fixture omits the required `match rpm-probe`; with a
	// complete config the duplicate compiles identically to the merged form.
	"services ip-monitoring policy xpfname then preferred-route route",
	// DID NOT CONSERVE, now FIXED. The census fixture omits the required
	// `target`. With a complete config two `test T` blocks overwrote each other
	// — the probe level had been fixed, the test level one layer down had not.
	// This is the site that motivated pinning the skip set.
	"services rpm probe xpfname test",

	// ---- "second leaf not observable in the typed config" (16). ----
	//
	// #8662: was 15. `system login user` left this list when the compact/block
	// census's value synthesis learned to read the schema's valueHint — its
	// second leaf became observable, so the skip entry was claiming a blindness
	// the census no longer has. The two censuses share synthPair, so an
	// improvement to the instrument moves both.
	//
	// #9125: was 14. `routing-options static route` left it for a different
	// reason, and one worth distinguishing: nothing about the CENSUS changed.
	// The compiler gained a HasPreference bit, so an explicit `preference 5`
	// stopped compiling identically to a block that omits it — the leaf became
	// observable because the PRODUCT learned to represent it, not because the
	// instrument got sharper.
	//
	// That is #9181's mechanism running in reverse, and it is the useful half
	// of that finding: a `vacuous` verdict is a statement about what the typed
	// config can EXPRESS, so fixing an expressiveness gap silently un-vacuums a
	// census row. The site is CHECKED now and conserves.
	//
	// The census's own VACUITY guard. The merged form compiles identically to a
	// block carrying only the first leaf, so the census sees nothing.
	//
	// #9181: THE REASON THIS SET USED TO GIVE WAS FALSE, and it is corrected
	// here rather than deleted. It said the second leaf "is invisible to the
	// typed config and the site cannot show a loss either way". The first
	// clause is a true observation about THE FIXTURE; the second is a claim
	// about the SITE, and it was wrong for all three entries below. Each SHOWED
	// a real loss once the fixture could express what the site needs, and each
	// needed a DIFFERENT thing — which is why one shared sentence covered them
	// and was wrong about every one:
	//
	//	protocols bgp group      needed a SIBLING (`neighbor`) plus that
	//	                         sibling's own prerequisite (`peer-as`, required
	//	                         by the compiler and not declared in the schema).
	//	                         Group settings fold into BGPNeighbor, so with no
	//	                         neighbor there was nothing for them to land in.
	//	                         THE LOSS ITSELF IS NOW FIXED (#9199): the packed
	//	                         and split spellings both yield one neighbor,
	//	                         measured. The entry stays skipped because the
	//	                         FIXTURE still cannot express the prerequisite —
	//	                         which is the distinction this comment exists to
	//	                         draw, now demonstrated by a site that is
	//	                         unmeasurable AND correct rather than
	//	                         unmeasurable and broken.
	//	cos interfaces .. unit   needs the referenced object DEFINED: a
	//	                         `scheduler-map` reference to an undefined map is
	//	                         rejected outright, so the fixture never compiles.
	//	RA .. prefix             needs a THIRD leaf: its first two are booleans
	//	                         that collapse identically, so two leaves cannot
	//	                         separate the spellings at all.
	//
	// So these stay skipped because THE FIXTURE CANNOT EXPRESS THE
	// PREREQUISITE, not because the site is unobservable. That distinction is
	// the whole of #9181: "not measured" and "nothing to measure" had the same
	// spelling here, and the second reading hardened into a justification a
	// reader would not re-check.
	//
	// Listed so the set is BOUNDED — a container that newly becomes
	// unobservable is a change worth noticing, not a silent drop in coverage.
	"class-of-service interfaces xpfname unit",
	"protocols bgp group",
	"protocols router-advertisement interface xpfname prefix",

	// Issue 9151: `protocols rip group` gained its two real children
	// (`neighbor`, `export`) when the schema was corrected to declare what
	// compiler_protocols.go actually reads. BOTH are `multi: true`, so
	// `twoLeaves8436` finds no two SINGLE-VALUE leaves and cannot synthesize a
	// duplicate fixture. The skip is structural, not a coverage regression.
	//
	// A SKIP IS NOT A PASS, so this one was checked BY HAND before being
	// recorded, in both spellings:
	//
	//	set ... group g1 neighbor ge-0/0/0        ifaces=[ge-0/0/0 ge-0/0/1]
	//	set ... group g1 neighbor ge-0/0/1        redist=[static direct]
	//	group g1 { neighbor ge-0/0/0; }           ifaces=[ge-0/0/0 ge-0/0/1]
	//	group g1 { neighbor ge-0/0/1; }
	//
	// The site CONSERVES. Note also that "conservation" means something
	// different for a multi leaf than for a single-value one -- multi
	// ACCUMULATES where single-value REPLACES -- so this census's model does
	// not apply here even if a fixture could be built.
	"protocols rip group",
	"routing-options rib xpfname static route",
	"routing-options rib xpfname static route xpfname qualified-next-hop",
	"security ipsec proposal",
	"security log stream",
	// #15709/#15910 (05db1c7b19): `system ntp authentication-key` is an
	// accepted-but-inert advisory knob (`systemInertKnobWarnings`); its `type`
	// and `value` children are not compiled into `SystemConfig`, so the second
	// leaf is unobservable in the typed config (#18847).
	"system ntp authentication-key",
	"system services dhcp-local-server group xpfname interface",
	"system services dhcpv6-local-server group xpfname interface",
	// #11544: the synthesized pair for these named credential containers is
	// `class` + `expires`, but the compiler materializes a user/key only when
	// its `password`/`secret` is present. Without that credential, the merged
	// fixture is indistinguishable from its first leaf, so the census records
	// an unobservable result rather than treating it as conservation.
	"system services web-management api-auth key",
	"system services web-management api-auth user",
	"system syslog file",
	"system syslog host",
	"system syslog user",
	// #9553: DHCPv6 `group` is a named container whose required
	// `active-server-group` and `interface` children cannot be synthesized by
	// this generic duplicate fixture without also constructing a valid
	// server-group. The typed compiler and dedicated relay tests cover it.
	"forwarding-options dhcp-relay dhcpv6 group",
}
