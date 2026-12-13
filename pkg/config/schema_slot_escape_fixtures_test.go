package config

// schema_slot_escape_fixtures_test.go — the hand-authored half of the slot-1
// validation-escape gate (see schema_slot_escape_gate_test.go for the property
// and the calibration).
//
// A row exists for exactly one reason: its site does NOT commit clean under the
// synthetic parent path the automatic sweep builds, so the sweep can produce no
// control and therefore no verdict. Each row supplies a real prerequisite
// config instead. `site` must be the setSchema site key the row covers —
// TestSlotEscapeCoverage matches on it, and a row whose site no longer exists
// is a hard failure rather than a silently inert fixture.

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var slotEscAPIKeyFile = sync.OnceValue(func() string {
	base := os.TempDir()
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		base = resolved
	}
	f, err := os.CreateTemp(base, "xpf-slot-esc-api-key-*")
	if err != nil {
		panic(err)
	}
	path := f.Name()
	if _, err := f.WriteString("machine-generated-key-alpha\n"); err != nil {
		_ = f.Close()
		panic(err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		panic(err)
	}
	_ = f.Close()
	return path
})

// ---------------------------------------------------------------------------
// Shared prerequisite configs.
// ---------------------------------------------------------------------------

const (
	slotEscWGKeyA = "00bedd4ed26623ab2f765d16af2dcba4f6dbe17c284a66c6494b48b823f4c654"
	slotEscWGKeyB = "04d9dab116416940a490d8bab5d0dd921094f0a278dee3db867df8fbd2db6e16"
	slotEscWGKeyC = "15d9fd16500e6a671c69ef3dfa24e72ae7a463c3cf2a659b2969de785bb98504"
)

var slotEscIfaces = []string{
	"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
	"set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
}

var slotEscZones = append(append([]string{}, slotEscIfaces...),
	"set security zones security-zone trust interfaces ge-0/0/0.0",
	"set security zones security-zone untrust interfaces ge-0/0/1.0",
)

var slotEscAddrBook = append(append([]string{}, slotEscZones...),
	"set security address-book global address a1 10.5.0.0/24",
)

var slotEscApp = []string{
	"set applications application app1 protocol tcp",
	"set applications application app1 destination-port 80",
}

// A zone-pair policy is only valid with all three match criteria present, so
// each policy row supplies the OTHER two and varies only the leaf under test.
func slotEscPolicyBase(omit string) []string {
	out := append([]string{}, slotEscAddrBook...)
	out = append(out, slotEscApp...)
	const p = "set security policies from-zone trust to-zone untrust policy p1 "
	for _, c := range []string{"match source-address any", "match destination-address any", "match application any"} {
		if omit != "" && strings.HasPrefix(c, omit) {
			continue
		}
		out = append(out, p+c)
	}
	return append(out, p+"then permit")
}

func slotEscGlobalPolicyBase(omit string) []string {
	out := append([]string{}, slotEscAddrBook...)
	out = append(out, slotEscApp...)
	const p = "set security policies global policy g1 "
	for _, c := range []string{"match source-address any", "match destination-address any", "match application any"} {
		if omit != "" && strings.HasPrefix(c, omit) {
			continue
		}
		out = append(out, p+c)
	}
	return append(out, p+"then permit")
}

var slotEscNatSrc = append(append([]string{}, slotEscZones...),
	"set security nat source rule-set RS from zone trust",
	"set security nat source rule-set RS to zone untrust",
	"set security nat source rule-set RS rule R1 then source-nat interface",
)

var slotEscNatDst = append(append([]string{}, slotEscZones...),
	"set security nat destination rule-set RD from zone untrust",
	"set security nat destination rule-set RD rule R1 then destination-nat off",
)

var slotEscNatStatic = append(append([]string{}, slotEscZones...),
	"set security nat static rule-set RT from zone untrust",
	"set security nat static rule-set RT rule R1 then static-nat prefix 10.0.9.5/32",
)

// slotEscNatStaticSrc is slotEscNatStatic plus a valid `match
// destination-address`, for the rows whose leaf under test is NOT that one.
//
// #7216: a static-NAT rule with no `match destination-address` selects an EMPTY
// external prefix, lowers ExternalIP as "" and is dropped whole by the
// dataplane, so it is refused at strict commit. The slot-escape harness needs
// its CONTROL (scaffold + the leaf's GOOD value) to commit clean or the row
// cannot distinguish a slot-1 escape from a broken fixture — and it says so
// with "fixture broken", which is how this was caught.
//
// The `nat static match destination-address` row must NOT use this: that row
// supplies the destination value itself, and a second distinct prefix beside it
// would trip the #6659 cardinality gate instead.
var slotEscNatStaticSrc = append(append([]string{}, slotEscNatStatic...),
	"set security nat static rule-set RT rule R1 match destination-address 10.6.0.1/32",
)

var slotEscPolicyOptions = []string{
	"set policy-options policy-statement PS term t1 then accept",
	"set policy-options community C1 members 65000:1",
}

// slotEscPolicyOptionsASPath adds the as-path definition the #7471 reference
// gate requires, so the `good` value commits clean and the row measures the
// SLOT ESCAPE rather than the reference gate.
var slotEscPolicyOptionsASPath = append(append([]string{}, slotEscPolicyOptions...),
	`set policy-options as-path AP1 "^65000$"`,
)

var slotEscBGP = append(append([]string{}, slotEscPolicyOptions...),
	"set routing-options autonomous-system 65000",
	"set protocols bgp group G type external",
	"set protocols bgp group G peer-as 65001",
	"set protocols bgp group G neighbor 10.0.2.2",
)

// slotEscBGPRI is the routing-instance twin of slotEscBGP (#9351). Making
// `routing-instances <n> protocols` the GLOBAL protocols node gave three
// already-gated BGP policy slots per-instance spellings, and this gate demands
// a verdict per SITE, not per keyword — the same leaf reached through a
// different container is a different site because a different compiler path
// walks it.
//
// The verdict is not inherited from the global rows above. MEASURED here:
//
//	set routing-instances RI protocols bgp group G neighbor 10.0.2.2 export zznotdefined
//	  -> REJECTED "routing-instance RI protocols bgp group G neighbor 10.0.2.2
//	     export references undefined policy-statement \"zznotdefined\""
//
// so the definedness gate (validatePolicyReferencesStrict) already covered the
// routing-instance path; it was the SCHEMA that made the value unreachable —
// the tokens packed onto the neighbour's key and the gate had nothing to check.
// The gate did not change; it became reachable.
var slotEscBGPRI = append(append([]string{}, slotEscPolicyOptions...),
	"set routing-options autonomous-system 65000",
	"set routing-instances RI instance-type vrf",
	"set routing-instances RI protocols bgp group G type external",
	"set routing-instances RI protocols bgp group G peer-as 65001",
	"set routing-instances RI protocols bgp group G neighbor 10.0.2.2",
)

var slotEscIPsec = []string{
	"set security ipsec proposal esp-a protocol esp",
	"set security ipsec proposal esp-a encryption-algorithm aes-256-cbc",
	"set security ipsec proposal esp-a authentication-algorithm hmac-sha-256-128",
	"set security ipsec policy pol1 perfect-forward-secrecy keys group14",
}

var slotEscWG = []string{
	"set system dataplane-type userspace",
	"set interfaces wg0 tunnel mode wireguard",
	"set interfaces wg0 tunnel wireguard listen-port 51820",
	"set interfaces wg0 tunnel wireguard private-key " + slotEscWGKeyA,
}

var slotEscCoS = []string{
	"set class-of-service forwarding-classes queue 0 best-effort",
	"set class-of-service forwarding-classes queue 1 expedited-forwarding",
}

var slotEscFilter4 = []string{"set firewall family inet filter F term t1 then accept"}
var slotEscFilter6 = []string{"set firewall family inet6 filter F6 term t1 then accept"}

// #9899: the implicit-inet twin of slotEscFilter4 — the direct-root spelling
// of the same filter the icmp-code rows below hang their prerequisites on.
var slotEscFilterImplicit = []string{"set firewall filter F term t1 then accept"}
var slotEscFilterPrefixListAny = []string{
	"set policy-options prefix-list PL 10.0.0.0/8",
	"set policy-options prefix-list PL 2001:db8::/32",
	"set firewall family any filter F term t1 then accept",
}

var slotEscFilterPrefixListInet = []string{
	"set policy-options prefix-list PL 10.0.0.0/8",
	"set firewall family inet filter F term t1 then accept",
}

var slotEscFilterPrefixListInet6 = []string{
	"set policy-options prefix-list PL 2001:db8::/32",
	"set firewall family inet6 filter F6 term t1 then accept",
}

var slotEscFilterPrefixListImplicit = []string{
	"set policy-options prefix-list PL 10.0.0.0/8",
	"set firewall filter F term t1 then accept",
}

var slotEscRibGroup = []string{
	"set routing-instances blue instance-type virtual-router",
	"set routing-instances blue interface ge-0/0/1.0",
	"set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
}

// ---------------------------------------------------------------------------
// Sites whose leaf has NO check to escape.
//
// A row here is NOT a statement that the leaf is correct — only that this gate
// has nothing to compare, because the probe value it offers is accepted in slot
// 0 as readily as in slot 1. TestSlotEscapeTable fails if such a site LATER
// starts rejecting the probe value, which is the direction that matters: the
// day someone adds the missing check, the row must gain a real verdict rather
// than stay skipped.
//
// Every entry below was measured, not assumed.
// ---------------------------------------------------------------------------
// #7145 CLOSED the four NAT match-address rows this map used to carry:
//
//	security nat source      rule-set <*> rule <*> match source-address
//	security nat source      rule-set <*> rule <*> match destination-address
//	security nat destination rule-set <*> rule <*> match source-address
//	security nat static      rule-set <*> rule <*> match source-address
//
// They were recorded here because a malformed CIDR (999.1.1.1/24) committed
// clean in slot 0, while the destination-NAT and static-NAT `match
// destination-address` siblings rejected the identical value — the asymmetry
// this scout's inventory surfaced. validateNATMatchAddressLiteralsStrict now
// gates all four, so their rows carry a REAL verdict and run the full slot-1
// escape comparison instead of skipping. Removed rather than annotated: an
// entry here means "this gate has nothing to compare", which is no longer true.
var slotEscapeUngated = map[string]string{
	"forwarding-options dhcp-relay group <*> interface": "" +
		"v4 relay interfaces are accepted as tokens; semantic v4 validation checks servers and active-group links, not interface spelling",
	"interfaces <*> unit <*> family inet6 dhcpv6-client client-ia-type": "" +
		"client-ia-type is untyped with no strict commit validator (unrecognised tokens are ignored by the compiler)",
	"mpls label-route <*> interface": "" +
		"egress interface is an unvalidated token; validated against runtime interface table at dataplane build",
	"protocols mpls label-route <*> interface": "" +
		"egress interface is an unvalidated token; validated against runtime interface table at dataplane build",
	// #15256 A85-02 removed: `snmp trap-group <*> categories` now carries a
	// Junos-vocabulary enum validator, so the row carries a real verdict.
}

// slotEscapeHistorical pins the instances that motivated this gate. They are
// listed separately from the coverage rows because their value is different: a
// coverage row exists so a SITE carries a verdict, whereas these exist so a
// specific historical defect can never come back unnoticed. Each was measured
// ESCAPED at 22e17c2de and rejected at the commit that introduced this file.
func slotEscapeHistoricalRows() []slotEscapeRow {
	return []slotEscapeRow{
		{"#6687 bridge-domain vlan-id-list", "bridge-domains <*> vlan-id-list",
			[]string{"set bridge-domains bd1 domain-type bridge"},
			"set bridge-domains bd1 vlan-id-list", "10", "99999"},
		// site is empty: `port range <lo> to <hi>` is an args>1 leaf, which the
		// shared enumerator excludes by construction (a two-element list is not
		// meaningful for a compound leaf), so there is no site key to bind to.
		// The row is a regression pin, not a coverage row.
		{"#6688 source-NAT pool port range", "",
			append(append([]string{}, slotEscZones...),
				"set security nat source pool P1 address 10.9.0.1/32",
				"set security nat source rule-set RS from zone trust",
				"set security nat source rule-set RS to zone untrust",
				"set security nat source rule-set RS rule R1 then source-nat pool P1"),
			"set security nat source pool P1 port range", "1024", "99999"},
		{"#6692 archival archive-sites", "system archival configuration archive-sites",
			[]string{"set system archival configuration transfer-interval 60"},
			"set system archival configuration archive-sites", `"scp://a/cfg"`, `"-oProxyCommand=id"`},
		// setSchema models the rewrite-rule leaf as the SINGULAR `code-point`;
		// `code-points` is an alias the compiler also reads, and it is the
		// spelling the #6697 escape was authored in. The row probes the alias
		// and binds to the modeled leaf.
		{"#6697 cos rewrite-rules dscp code-points", "class-of-service rewrite-rules dscp <*> forwarding-class <*> loss-priority <*> code-point",
			slotEscCoS,
			"set class-of-service rewrite-rules dscp r1 forwarding-class best-effort loss-priority low code-points", "ef", "zzbogus"},
		{"#6697 cos rewrite-rules ieee-802.1 code-points", "class-of-service rewrite-rules ieee-802.1 <*> forwarding-class <*> loss-priority <*> code-point",
			slotEscCoS,
			"set class-of-service rewrite-rules ieee-802.1 r2 forwarding-class best-effort loss-priority low code-points", "3", "zzbogus"},
		{"#7126 rib-group import-rib", "routing-options rib-groups <*> import-rib", slotEscRibGroup,
			"set routing-options rib-groups RG import-rib", "inet.0", "zz.does-not-exist.inet.0"},
	}
}

// ---------------------------------------------------------------------------
// The rows.
// ---------------------------------------------------------------------------

func slotEscapeRows() []slotEscapeRow {
	return []slotEscapeRow{
		// #12553: sites the synthetic sweep cannot commit (prerequisite
		// containers the sweep does not build).
		{"api-auth api-key", "system services web-management api-auth api-key",
			[]string{
				"set system services web-management https system-generated-certificate",
				"set system services web-management https interface fxp0.0",
				"set system services web-management api-auth expires 2099-01-01",
			},
			"set system services web-management api-auth api-key", "machine-generated-key-alpha", "tiny"},
		{"api-auth api-key-file", "system services web-management api-auth api-key-file",
			[]string{
				"set system services web-management https system-generated-certificate",
				"set system services web-management https interface fxp0.0",
				"set system services web-management api-auth expires 2099-01-01",
			},
			"set system services web-management api-auth api-key-file", slotEscAPIKeyFile(), "/nonexistent/xpf-slot-escape-missing-key-file"},
		{"rewrite-rules exp code-points", "class-of-service rewrite-rules exp <*> forwarding-class <*> loss-priority <*> code-points",
			nil,
			"set class-of-service rewrite-rules exp r1 forwarding-class be loss-priority low code-points", "000", "999"},
		{"rewrite-rules inet-precedence code-points", "class-of-service rewrite-rules inet-precedence <*> forwarding-class <*> loss-priority <*> code-points",
			nil,
			"set class-of-service rewrite-rules inet-precedence r1 forwarding-class be loss-priority low code-points", "0", "9"},

		// #12243: unreferenced address-set members reject policy wildcards
		// (direct `address` members in the definedness pass, nested
		// `address-set` members in #12214's expansion pass). Use concrete
		// address-book controls because the synthetic parent sweep has no
		// defined book entry and cannot distinguish a clean token.
		{"global address-set address member", "security address-book global address-set <*> address",
			[]string{"set security address-book global address a1 10.5.0.0/24"},
			"set security address-book global address-set S address", "a1", "any"},
		{"global address-set nested member", "security address-book global address-set <*> address-set",
			[]string{
				"set security address-book global address a1 10.5.0.0/24",
				"set security address-book global address-set inner address a1",
			},
			"set security address-book global address-set S address-set", "inner", "any"},
		{"zone-local address-set address member", "security zones security-zone <*> address-book address-set <*> address",
			[]string{
				"set security zones security-zone trust",
				"set security zones security-zone trust address-book address a1 10.5.0.0/24",
			},
			"set security zones security-zone trust address-book address-set S address", "a1", "any"},
		{"zone-local address-set nested member", "security zones security-zone <*> address-book address-set <*> address-set",
			[]string{
				"set security zones security-zone trust",
				"set security zones security-zone trust address-book address a1 10.5.0.0/24",
				"set security zones security-zone trust address-book address-set inner address a1",
			},
			"set security zones security-zone trust address-book address-set S address-set", "inner", "any"},
		// #19575: L2 firewall MAC match & interface VLAN membership multi-leaves.
		{"bridge filter source-mac", "firewall family bridge filter <*> term <*> from source-mac-address",
			[]string{"set firewall family bridge filter F term t1 then accept"},
			"set firewall family bridge filter F term t1 from source-mac-address", "02:aa:bb:cc:dd:01", "not-a-mac"},
		{"bridge filter destination-mac", "firewall family bridge filter <*> term <*> from destination-mac-address",
			[]string{"set firewall family bridge filter F term t1 then accept"},
			"set firewall family bridge filter F term t1 from destination-mac-address", "02:aa:bb:cc:dd:02", "not-a-mac"},
		{"es filter source-mac", "firewall family ethernet-switching filter <*> term <*> from source-mac-address",
			[]string{"set firewall family ethernet-switching filter F term t1 then accept"},
			"set firewall family ethernet-switching filter F term t1 from source-mac-address", "02:aa:bb:cc:dd:01", "not-a-mac"},
		{"es filter destination-mac", "firewall family ethernet-switching filter <*> term <*> from destination-mac-address",
			[]string{"set firewall family ethernet-switching filter F term t1 then accept"},
			"set firewall family ethernet-switching filter F term t1 from destination-mac-address", "02:aa:bb:cc:dd:02", "not-a-mac"},
		{"interface bridge vlan members", "interfaces <*> unit <*> family bridge vlan members",
			[]string{"set interfaces ge-0/0/1 unit 0 family bridge interface-mode trunk"},
			"set interfaces ge-0/0/1 unit 0 family bridge vlan members", "100", "9999"},
		{"interface bridge vlan-id-list", "interfaces <*> unit <*> family bridge vlan-id-list",
			[]string{"set interfaces ge-0/0/1 unit 0 family bridge interface-mode trunk"},
			"set interfaces ge-0/0/1 unit 0 family bridge vlan-id-list", "100", "9999"},
		{"interface es vlan members", "interfaces <*> unit <*> family ethernet-switching vlan members",
			[]string{"set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk"},
			"set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members", "100", "9999"},
		{"interface es vlan-id-list", "interfaces <*> unit <*> family ethernet-switching vlan-id-list",
			[]string{"set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk"},
			"set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan-id-list", "100", "9999"},
		{"bridge-domain interface member", "bridge-domains <*> interface",
			[]string{
				"set interfaces ge-0/0/0 vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-id 100",
				"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
				"set security zones security-zone trust interfaces ge-0/0/0.0",
				"set bridge-domains bd0 vlan-id-list 100",
			},
			"set bridge-domains bd0 interface", "ge-0/0/0.0", "ge-0/0/0.100"},
		{"bridge-domain vxlan static-remote-vtep", "bridge-domains <*> vxlan static-remote-vtep",
			[]string{
				"set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
				"set bridge-domains bd0 vlan-id 100",
				"set bridge-domains bd0 vxlan vni 10100",
				"set bridge-domains bd0 vxlan source-interface lo0.0",
			},
			"set bridge-domains bd0 vxlan static-remote-vtep", "10.255.0.2", "not-an-ip"},
		// -- security policies ------------------------------------------------
		{"policies from-zone then log", "security policies from-zone <*> <*> <*> policy <*> then log",
			slotEscPolicyBase(""),
			"set security policies from-zone trust to-zone untrust policy p1 then log", "session-init", "zzbogus"},
		{"policies from-zone then deny log", "security policies from-zone <*> <*> <*> policy <*> then deny log",
			append(append([]string{}, slotEscAddrBook...),
				"set security policies from-zone trust to-zone untrust policy p1 match source-address any",
				"set security policies from-zone trust to-zone untrust policy p1 match destination-address any",
				"set security policies from-zone trust to-zone untrust policy p1 match application any",
				"set security policies from-zone trust to-zone untrust policy p1 then deny"),
			"set security policies from-zone trust to-zone untrust policy p1 then deny log", "session-init", "zzbogus"},
		{"policies from-zone match source-address", "security policies from-zone <*> <*> <*> policy <*> match source-address",
			slotEscPolicyBase("match source-address"),
			"set security policies from-zone trust to-zone untrust policy p1 match source-address", "a1", "zznotdefined"},
		{"policies from-zone match destination-address", "security policies from-zone <*> <*> <*> policy <*> match destination-address",
			slotEscPolicyBase("match destination-address"),
			"set security policies from-zone trust to-zone untrust policy p1 match destination-address", "a1", "zznotdefined"},
		{"policies from-zone match application", "security policies from-zone <*> <*> <*> policy <*> match application",
			slotEscPolicyBase("match application"),
			"set security policies from-zone trust to-zone untrust policy p1 match application", "app1", "zznotdefined"},
		{"policies from-zone match source-country", "security policies from-zone <*> <*> <*> policy <*> match source-country",
			slotEscPolicyBase(""),
			"set security policies from-zone trust to-zone untrust policy p1 match source-country", "US", "zzbogus"},
		{"policies from-zone match destination-country", "security policies from-zone <*> <*> <*> policy <*> match destination-country",
			slotEscPolicyBase(""),
			"set security policies from-zone trust to-zone untrust policy p1 match destination-country", "US", "zzbogus"},
		{"policies from-zone match source-asn", "security policies from-zone <*> <*> <*> policy <*> match source-asn",
			slotEscPolicyBase(""),
			"set security policies from-zone trust to-zone untrust policy p1 match source-asn", "13335", "zzbogus"},
		{"policies from-zone match destination-asn", "security policies from-zone <*> <*> <*> policy <*> match destination-asn",
			slotEscPolicyBase(""),
			"set security policies from-zone trust to-zone untrust policy p1 match destination-asn", "13335", "zzbogus"},
		{"policies global then log", "security policies global policy <*> then log",
			slotEscGlobalPolicyBase(""),
			"set security policies global policy g1 then log", "session-init", "zzbogus"},
		{"policies global match source-country", "security policies global policy <*> match source-country",
			slotEscGlobalPolicyBase(""),
			"set security policies global policy g1 match source-country", "US", "zzbogus"},
		{"policies global match destination-country", "security policies global policy <*> match destination-country",
			slotEscGlobalPolicyBase(""),
			"set security policies global policy g1 match destination-country", "US", "zzbogus"},
		{"policies global match source-asn", "security policies global policy <*> match source-asn",
			slotEscGlobalPolicyBase(""),
			"set security policies global policy g1 match source-asn", "13335", "zzbogus"},
		{"policies global match destination-asn", "security policies global policy <*> match destination-asn",
			slotEscGlobalPolicyBase(""),
			"set security policies global policy g1 match destination-asn", "13335", "zzbogus"},
		{"policies global then deny log", "security policies global policy <*> then deny log",
			append(append([]string{}, slotEscAddrBook...),
				"set security policies global policy g1 match source-address any",
				"set security policies global policy g1 match destination-address any",
				"set security policies global policy g1 match application any",
				"set security policies global policy g1 then deny"),
			"set security policies global policy g1 then deny log", "session-init", "zzbogus"},
		{"policies global match source-address", "security policies global policy <*> match source-address",
			slotEscGlobalPolicyBase("match source-address"),
			"set security policies global policy g1 match source-address", "a1", "zznotdefined"},
		{"policies global match destination-address", "security policies global policy <*> match destination-address",
			slotEscGlobalPolicyBase("match destination-address"),
			"set security policies global policy g1 match destination-address", "a1", "zznotdefined"},
		{"policies global match application", "security policies global policy <*> match application",
			slotEscGlobalPolicyBase("match application"),
			"set security policies global policy g1 match application", "app1", "zznotdefined"},
		{"policies global match from-zone", "security policies global policy <*> match from-zone",
			slotEscGlobalPolicyBase(""),
			"set security policies global policy g1 match from-zone", "trust", "zznotazone"},
		{"policies global match to-zone", "security policies global policy <*> match to-zone",
			slotEscGlobalPolicyBase(""),
			"set security policies global policy g1 match to-zone", "untrust", "zznotazone"},

		// -- security zones ----------------------------------------------------
		{"zone iface host-inbound system-services", "security zones security-zone <*> interfaces <*> host-inbound-traffic system-services",
			slotEscZones,
			"set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services", "ssh", "zzbogus"},
		{"zone iface host-inbound protocols", "security zones security-zone <*> interfaces <*> host-inbound-traffic protocols",
			slotEscZones,
			"set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic protocols", "ospf", "zzbogus"},

		// -- NAT source --------------------------------------------------------
		{"nat src match source-address", "security nat source rule-set <*> rule <*> match source-address",
			slotEscNatSrc,
			"set security nat source rule-set RS rule R1 match source-address", "10.5.0.0/24", "999.1.1.1/24"},
		{"nat src match destination-address", "security nat source rule-set <*> rule <*> match destination-address",
			slotEscNatSrc,
			"set security nat source rule-set RS rule R1 match destination-address", "10.6.0.0/24", "999.1.1.1/24"},
		{"nat src match source-address-name", "security nat source rule-set <*> rule <*> match source-address-name",
			append(append([]string{}, slotEscNatSrc...), "set security address-book global address a1 10.5.0.0/24"),
			"set security nat source rule-set RS rule R1 match source-address-name", "a1", "zznotdefined"},
		{"nat src match destination-address-name", "security nat source rule-set <*> rule <*> match destination-address-name",
			append(append([]string{}, slotEscNatSrc...), "set security address-book global address a1 10.5.0.0/24"),
			"set security nat source rule-set RS rule R1 match destination-address-name", "a1", "zznotdefined"},
		{"nat src match destination-port", "security nat source rule-set <*> rule <*> match destination-port",
			slotEscNatSrc,
			"set security nat source rule-set RS rule R1 match destination-port", "80", "99999"},
		{"nat src match application", "security nat source rule-set <*> rule <*> match application",
			append(append([]string{}, slotEscNatSrc...), slotEscApp...),
			"set security nat source rule-set RS rule R1 match application", "app1", "zznotdefined"},

		// -- NAT destination ----------------------------------------------------
		{"nat dst match destination-address", "security nat destination rule-set <*> rule <*> match destination-address",
			slotEscNatDst,
			"set security nat destination rule-set RD rule R1 match destination-address", "10.6.0.1/32", "999.1.1.1/24"},
		{"nat dst match source-address", "security nat destination rule-set <*> rule <*> match source-address",
			slotEscNatDst,
			"set security nat destination rule-set RD rule R1 match source-address", "10.5.0.0/24", "999.1.1.1/24"},
		{"nat dst match protocol", "security nat destination rule-set <*> rule <*> match protocol",
			slotEscNatDst,
			"set security nat destination rule-set RD rule R1 match protocol", "tcp", "zzbogus"},
		{"nat dst match destination-port", "security nat destination rule-set <*> rule <*> match destination-port",
			slotEscNatDst,
			"set security nat destination rule-set RD rule R1 match destination-port", "80", "99999"},
		{"nat dst match application", "security nat destination rule-set <*> rule <*> match application",
			append(append([]string{}, slotEscNatDst...), slotEscApp...),
			"set security nat destination rule-set RD rule R1 match application", "app1", "zznotdefined"},
		{"nat dst match source-address-name", "security nat destination rule-set <*> rule <*> match source-address-name",
			append(append([]string{}, slotEscNatDst...), "set security address-book global address a1 10.5.0.0/24"),
			"set security nat destination rule-set RD rule R1 match source-address-name", "a1", "zznotdefined"},
		{"nat dst match destination-address-name", "security nat destination rule-set <*> rule <*> match destination-address-name",
			append(append([]string{}, slotEscNatDst...), "set security address-book global address a1 10.5.0.0/24"),
			"set security nat destination rule-set RD rule R1 match destination-address-name", "a1", "zznotdefined"},

		// -- NAT static ----------------------------------------------------------
		{"nat static match destination-address", "security nat static rule-set <*> rule <*> match destination-address",
			slotEscNatStatic,
			"set security nat static rule-set RT rule R1 match destination-address", "10.6.0.1/32", "999.1.1.1/24"},
		{"nat static match source-address", "security nat static rule-set <*> rule <*> match source-address",
			slotEscNatStaticSrc,
			"set security nat static rule-set RT rule R1 match source-address", "10.5.0.0/24", "999.1.1.1/24"},

		// -- routing policy -------------------------------------------------------
		{"policy-statement from community", "policy-options policy-statement <*> term <*> from community",
			slotEscPolicyOptions,
			"set policy-options policy-statement PS term t1 from community", "C1", "zznotdefined"},
		// #7471: `from as-path` became definedness-gated
		// (validatePolicyASPathReferencesStrict), so it now has a
		// reject-a-dangling-name verdict to record, exactly like `from
		// community` above. Before that gate it committed anything and this
		// census had nothing to classify.
		{"policy-statement from as-path", "policy-options policy-statement <*> term <*> from as-path",
			slotEscPolicyOptionsASPath,
			"set policy-options policy-statement PS term t1 from as-path", "AP1", "zznotdefined"},
		{"bgp import", "protocols bgp import", slotEscBGP,
			"set protocols bgp import", "PS", "zznotdefined"},
		{"bgp group neighbor import", "protocols bgp group <*> neighbor <*> import", slotEscBGP,
			"set protocols bgp group G neighbor 10.0.2.2 import", "PS", "zznotdefined"},
		{"bgp group neighbor export", "protocols bgp group <*> neighbor <*> export", slotEscBGP,
			"set protocols bgp group G neighbor 10.0.2.2 export", "PS", "zznotdefined"},
		// #9351: the per-instance twins of the three rows above.
		{"bgp import (routing instance)", "routing-instances <*> protocols bgp import", slotEscBGPRI,
			"set routing-instances RI protocols bgp import", "PS", "zznotdefined"},
		{"bgp group neighbor import (routing instance)", "routing-instances <*> protocols bgp group <*> neighbor <*> import", slotEscBGPRI,
			"set routing-instances RI protocols bgp group G neighbor 10.0.2.2 import", "PS", "zznotdefined"},
		{"bgp group neighbor export (routing instance)", "routing-instances <*> protocols bgp group <*> neighbor <*> export", slotEscBGPRI,
			"set routing-instances RI protocols bgp group G neighbor 10.0.2.2 export", "PS", "zznotdefined"},
		{"forwarding-table export", "routing-options forwarding-table export", slotEscPolicyOptions,
			"set routing-options forwarding-table export", "PS", "zznotdefined"},

		// -- ipsec ------------------------------------------------------------------
		{"ipsec policy proposals", "security ipsec policy <*> proposals", slotEscIPsec,
			"set security ipsec policy pol1 proposals", "esp-a", "zznotdefined"},

		// -- wireguard ---------------------------------------------------------------
		{"wireguard allowed-ips", "interfaces <*> tunnel wireguard peer <*> allowed-ips",
			append(append([]string{}, slotEscWG...),
				"set interfaces wg0 tunnel wireguard peer "+slotEscWGKeyB+" endpoint 10.0.2.2:51820"),
			"set interfaces wg0 tunnel wireguard peer " + slotEscWGKeyB + " allowed-ips", "10.1.0.0/24", "10.1.0.0/999"},
		{"wireguard allowed-ips (unit form)", "interfaces <*> unit <*> tunnel wireguard peer <*> allowed-ips",
			append(append([]string{}, slotEscWG...),
				"set interfaces wg0 tunnel wireguard peer "+slotEscWGKeyB+" endpoint 10.0.2.2:51820",
				"set interfaces wg0 tunnel wireguard peer "+slotEscWGKeyB+" allowed-ips 10.1.0.0/24",
				"set interfaces wg0 unit 0 tunnel wireguard peer "+slotEscWGKeyC+" endpoint 10.0.3.3:51820"),
			"set interfaces wg0 unit 0 tunnel wireguard peer " + slotEscWGKeyC + " allowed-ips", "10.2.0.0/24", "10.2.0.0/999"},

		// -- CoS -----------------------------------------------------------------------
		{"cos classifiers dscp code-points", "class-of-service classifiers dscp <*> forwarding-class <*> loss-priority <*> code-points",
			slotEscCoS,
			"set class-of-service classifiers dscp c1 forwarding-class best-effort loss-priority low code-points", "ef", "zzbogus"},
		{"cos classifiers ieee-802.1 code-points", "class-of-service classifiers ieee-802.1 <*> forwarding-class <*> loss-priority <*> code-points",
			slotEscCoS,
			"set class-of-service classifiers ieee-802.1 c2 forwarding-class best-effort loss-priority low code-points", "3", "zzbogus"},
		{"cos classifiers inet-precedence code-points", "class-of-service classifiers inet-precedence <*> forwarding-class <*> loss-priority <*> code-points",
			slotEscCoS,
			"set class-of-service classifiers inet-precedence c3 forwarding-class best-effort loss-priority low code-points", "3", "zzbogus"},

		// -- firewall filters -------------------------------------------------------------
		// #10073: one-line prefix-list refs became schema args=1 leaves;
		// each family spelling needs a slot-escape verdict of its own.
		{"filter any from source-prefix-list", "firewall family any filter <*> term <*> from source-prefix-list",
			slotEscFilterPrefixListAny,
			"set firewall family any filter F term t1 from source-prefix-list", "PL", "UNDEFINED"},
		{"filter any from destination-prefix-list", "firewall family any filter <*> term <*> from destination-prefix-list",
			slotEscFilterPrefixListAny,
			"set firewall family any filter F term t1 from destination-prefix-list", "PL", "UNDEFINED"},
		{"filter inet from source-prefix-list", "firewall family inet filter <*> term <*> from source-prefix-list",
			slotEscFilterPrefixListInet,
			"set firewall family inet filter F term t1 from source-prefix-list", "PL", "UNDEFINED"},
		{"filter inet from destination-prefix-list", "firewall family inet filter <*> term <*> from destination-prefix-list",
			slotEscFilterPrefixListInet,
			"set firewall family inet filter F term t1 from destination-prefix-list", "PL", "UNDEFINED"},
		{"filter inet6 from source-prefix-list", "firewall family inet6 filter <*> term <*> from source-prefix-list",
			slotEscFilterPrefixListInet6,
			"set firewall family inet6 filter F6 term t1 from source-prefix-list", "PL", "UNDEFINED"},
		{"filter inet6 from destination-prefix-list", "firewall family inet6 filter <*> term <*> from destination-prefix-list",
			slotEscFilterPrefixListInet6,
			"set firewall family inet6 filter F6 term t1 from destination-prefix-list", "PL", "UNDEFINED"},
		{"filter implicit-inet from source-prefix-list", "firewall filter <*> term <*> from source-prefix-list",
			slotEscFilterPrefixListImplicit,
			"set firewall filter F term t1 from source-prefix-list", "PL", "UNDEFINED"},
		{"filter implicit-inet from destination-prefix-list", "firewall filter <*> term <*> from destination-prefix-list",
			slotEscFilterPrefixListImplicit,
			"set firewall filter F term t1 from destination-prefix-list", "PL", "UNDEFINED"},

		{"filter inet from icmp-code", "firewall family inet filter <*> term <*> from icmp-code",
			append(append([]string{}, slotEscFilter4...),
				"set firewall family inet filter F term t1 from protocol icmp",
				"set firewall family inet filter F term t1 from icmp-type 3"),
			"set firewall family inet filter F term t1 from icmp-code", "1", "999"},
		// #9899: the implicit-inet twin of the row above. Same leaf, same
		// prerequisite shape (protocol + icmp-type must be present for the
		// control to commit clean), spelled at the direct root.
		{"filter implicit-inet from icmp-code", "firewall filter <*> term <*> from icmp-code",
			append(append([]string{}, slotEscFilterImplicit...),
				"set firewall filter F term t1 from protocol icmp",
				"set firewall filter F term t1 from icmp-type 3"),
			"set firewall filter F term t1 from icmp-code", "1", "999"},
		{"filter inet6 from icmp-code", "firewall family inet6 filter <*> term <*> from icmp-code",
			append(append([]string{}, slotEscFilter6...),
				"set firewall family inet6 filter F6 term t1 from next-header icmp6",
				"set firewall family inet6 filter F6 term t1 from icmp-type 1"),
			"set firewall family inet6 filter F6 term t1 from icmp-code", "1", "999"},

		// -- VRRP --------------------------------------------------------------------------
		{"vrrp virtual-address inet", "interfaces <*> unit <*> family inet address <*> vrrp-group <*> virtual-address",
			[]string{"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24 vrrp-group 1 priority 100"},
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24 vrrp-group 1 virtual-address", "10.0.1.254/24", "999.1.1.1/24"},
		{"vrrp virtual-address inet6", "interfaces <*> unit <*> family inet6 address <*> vrrp-group <*> virtual-address",
			[]string{"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64 vrrp-group 1 priority 100"},
			"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64 vrrp-group 1 virtual-address", "2001:db8::254/64", "2001:db8::zzz/64"},

		// -- DHCPv4 relay ---------------------------------------------------------
		// #11693's semantic gate requires the group to resolve a configured
		// server-group; provide one so this row tests only interface slot checks.
		{"dhcpv4 relay interface name validator", "forwarding-options dhcp-relay group <*> interface",
			[]string{
				"set forwarding-options dhcp-relay server-group sg 192.0.2.1",
				"set forwarding-options dhcp-relay group g1 active-server-group sg",
			},
			"set forwarding-options dhcp-relay group g1 interface", "ge-0/0/0.0", "bad*glob"},
		// -- DHCPv6 relay ---------------------------------------------------------
		// #9553 gives this multi-value leaf the same interface-name
		// validator as the v4 path. Keep a complete relay prerequisite so
		// the slot-1 result exercises that validator rather than the
		// server-group/active-server-group semantic checks.
		{"dhcpv6 relay interface name validator", "forwarding-options dhcp-relay dhcpv6 group <*> interface",
			[]string{
				"set forwarding-options dhcp-relay dhcpv6 server-group sg6 2001:db8::5",
				"set forwarding-options dhcp-relay dhcpv6 group g6 active-server-group sg6",
			},
			"set forwarding-options dhcp-relay dhcpv6 group g6 interface", "ge-0/0/0.0", "bad*glob"},

		// -- misc ----------------------------------------------------------------------------
		{"apply-groups", "apply-groups", []string{"set groups g1 system host-name h1"},
			"set apply-groups", "g1", "zznotdefined"},
		{"snmp trap-group categories", "snmp trap-group <*> categories",
			[]string{"set snmp trap-group tg1 targets 10.0.0.1"},
			"set snmp trap-group tg1 categories", "link", "zzbogus"},
		// #15256 A85-04: `input egress interface` is declared so the
		// compiler gate can name it, but every value is rejected as
		// unmodelled — there is no accepted value, so no slot row can
		// be expressed; coverage excuses it via the measured refusal
		// in portMirroringEgressRefusal15256 (gate test file).

		// -- #18847: newly required hand fixtures for multi leaves whose
		// synthetic parent paths no longer commit clean under stricter gates --
		{"port-mirroring input ingress interface", "forwarding-options port-mirroring instance <*> input ingress interface",
			append(append([]string{}, slotEscIfaces...),
				"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0"),
			"set forwarding-options port-mirroring instance pm1 input ingress interface", "ge-0/0/0.0", "ge-0/0/99.0"},
		{"vrrp-inet6-group virtual-address", "interfaces <*> unit <*> family inet6 address <*> vrrp-inet6-group <*> virtual-address",
			[]string{"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64 vrrp-inet6-group 1 priority 100"},
			"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64 vrrp-inet6-group 1 virtual-address", "2001:db8::254/64", "2001:db8::zzz/64"},
		{"vrrp-inet6-group virtual-inet6-address", "interfaces <*> unit <*> family inet6 address <*> vrrp-inet6-group <*> virtual-inet6-address",
			[]string{"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64 vrrp-inet6-group 1 priority 100"},
			"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64 vrrp-inet6-group 1 virtual-inet6-address", "2001:db8::254/64", "2001:db8::zzz/64"},
		{"dhcpv6-client client-ia-type", "interfaces <*> unit <*> family inet6 dhcpv6-client client-ia-type",
			[]string{"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful"},
			"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-ia-type", "ia-na", "zzbogus"},
		{"dhcpv6-client pinned-prefix", "interfaces <*> unit <*> family inet6 dhcpv6-client prefix-delegating pinned-prefix",
			[]string{"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful"},
			"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating pinned-prefix", "fd00:1234::/48", "10.0.0.0/8"},
		{"dhcpv6-client req-option", "interfaces <*> unit <*> family inet6 dhcpv6-client req-option",
			[]string{"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful"},
			"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client req-option", "dns-server", "zzbogus"},
		{"address-book attach zone", "security address-book <*> attach zone",
			append(append([]string{}, slotEscZones...),
				"set security address-book bk1 address a1 10.5.0.0/24"),
			"set security address-book bk1 attach zone", "trust", "zznotdefined"},
		{"dynamic-address feed-server allow-destination", "security dynamic-address feed-server <*> allow-destination",
			[]string{"set security dynamic-address feed-server fs1 url https://feeds.example.com/list.txt"},
			"set security dynamic-address feed-server fs1 allow-destination", "10.0.0.0/8", "999.0.0.0/8"},
		{"nat dst rule-set from interface", "security nat destination rule-set <*> from interface",
			append(append([]string{}, slotEscZones...),
				"set security nat destination rule-set RD rule R1 then destination-nat off"),
			"set security nat destination rule-set RD from interface", "ge-0/0/0.0", "ge-0/0/99.0"},
		{"nat dst rule-set from routing-instance", "security nat destination rule-set <*> from routing-instance",
			append(append([]string{}, slotEscZones...),
				"set routing-instances RI instance-type virtual-router",
				"set security nat destination rule-set RD rule R1 then destination-nat off"),
			"set security nat destination rule-set RD from routing-instance", "RI", "zznotdefined"},
		{"nat dst rule-set from zone", "security nat destination rule-set <*> from zone",
			append(append([]string{}, slotEscZones...),
				"set security nat destination rule-set RD rule R1 then destination-nat off"),
			"set security nat destination rule-set RD from zone", "untrust", "zznotdefined"},
		{"nat64 rule-set from routing-instance", "security nat nat64 rule-set <*> from routing-instance",
			append(append([]string{}, slotEscZones...),
				"set routing-instances RI instance-type virtual-router",
				"set security nat source pool P64 address 10.9.0.1/32",
				"set security nat nat64 rule-set N64 prefix 64:ff9b::/96",
				"set security nat nat64 rule-set N64 source-pool P64"),
			"set security nat nat64 rule-set N64 from routing-instance", "RI", "zznotdefined"},
		{"nat64 rule-set from zone", "security nat nat64 rule-set <*> from zone",
			append(append([]string{}, slotEscZones...),
				"set security nat source pool P64 address 10.9.0.1/32",
				"set security nat nat64 rule-set N64 prefix 64:ff9b::/96",
				"set security nat nat64 rule-set N64 source-pool P64"),
			"set security nat nat64 rule-set N64 from zone", "trust", "zznotdefined"},
		{"nat64 rule-set match source-address", "security nat nat64 rule-set <*> match source-address",
			append(append([]string{}, slotEscZones...),
				"set security nat source pool P64 address 10.9.0.1/32",
				"set security nat nat64 rule-set N64 prefix 64:ff9b::/96",
				"set security nat nat64 rule-set N64 source-pool P64"),
			"set security nat nat64 rule-set N64 match source-address", "2001:db8::/32", "999.0.0.0/8"},
		{"nat64 rule-set match source-address-name", "security nat nat64 rule-set <*> match source-address-name",
			append(append([]string{}, slotEscZones...),
				"set security address-book global address a6 2001:db8::/32",
				"set security nat source pool P64 address 10.9.0.1/32",
				"set security nat nat64 rule-set N64 prefix 64:ff9b::/96",
				"set security nat nat64 rule-set N64 source-pool P64"),
			"set security nat nat64 rule-set N64 match source-address-name", "a6", "zznotdefined"},
		{"nat src rule-set from interface", "security nat source rule-set <*> from interface",
			append(append([]string{}, slotEscZones...),
				"set security nat source rule-set RS to zone untrust",
				"set security nat source rule-set RS rule R1 then source-nat interface"),
			"set security nat source rule-set RS from interface", "ge-0/0/0.0", "ge-0/0/99.0"},
		{"nat src rule-set from routing-instance", "security nat source rule-set <*> from routing-instance",
			append(append([]string{}, slotEscZones...),
				"set routing-instances RI instance-type virtual-router",
				"set security nat source rule-set RS to zone untrust",
				"set security nat source rule-set RS rule R1 then source-nat interface"),
			"set security nat source rule-set RS from routing-instance", "RI", "zznotdefined"},
		{"nat src rule-set from zone", "security nat source rule-set <*> from zone",
			append(append([]string{}, slotEscZones...),
				"set security nat source rule-set RS to zone untrust",
				"set security nat source rule-set RS rule R1 then source-nat interface"),
			"set security nat source rule-set RS from zone", "trust", "zznotdefined"},
		{"nat src rule-set to interface", "security nat source rule-set <*> to interface",
			append(append([]string{}, slotEscZones...),
				"set security nat source rule-set RS from zone trust",
				"set security nat source rule-set RS rule R1 then source-nat interface"),
			"set security nat source rule-set RS to interface", "ge-0/0/1.0", "ge-0/0/99.0"},
		{"nat src rule-set to routing-instance", "security nat source rule-set <*> to routing-instance",
			append(append([]string{}, slotEscZones...),
				"set routing-instances RI instance-type virtual-router",
				"set security nat source rule-set RS from zone trust",
				"set security nat source rule-set RS rule R1 then source-nat interface"),
			"set security nat source rule-set RS to routing-instance", "RI", "zznotdefined"},
		{"nat src rule-set to zone", "security nat source rule-set <*> to zone",
			append(append([]string{}, slotEscZones...),
				"set security nat source rule-set RS from zone trust",
				"set security nat source rule-set RS rule R1 then source-nat interface"),
			"set security nat source rule-set RS to zone", "untrust", "zznotdefined"},
		{"nat static rule-set from interface", "security nat static rule-set <*> from interface",
			append(append([]string{}, slotEscZones...),
				"set security nat static rule-set RT rule R1 match destination-address 10.6.0.1/32",
				"set security nat static rule-set RT rule R1 then static-nat prefix 10.0.9.5/32"),
			"set security nat static rule-set RT from interface", "ge-0/0/1.0", "ge-0/0/99.0"},
		{"nat static rule-set from routing-instance", "security nat static rule-set <*> from routing-instance",
			append(append([]string{}, slotEscZones...),
				"set routing-instances RI instance-type virtual-router",
				"set security nat static rule-set RT rule R1 match destination-address 10.6.0.1/32",
				"set security nat static rule-set RT rule R1 then static-nat prefix 10.0.9.5/32"),
			"set security nat static rule-set RT from routing-instance", "RI", "zznotdefined"},
		{"nat static rule-set from zone", "security nat static rule-set <*> from zone",
			append(append([]string{}, slotEscZones...),
				"set security nat static rule-set RT rule R1 match destination-address 10.6.0.1/32",
				"set security nat static rule-set RT rule R1 then static-nat prefix 10.0.9.5/32"),
			"set security nat static rule-set RT from zone", "untrust", "zznotdefined"},
		{"functional-zone mgmt iface host-inbound protocols", "security zones functional-zone management interfaces <*> host-inbound-traffic protocols",
			[]string{"set interfaces fxp0 unit 0 family inet address 10.0.99.1/24"},
			"set security zones functional-zone management interfaces fxp0.0 host-inbound-traffic protocols", "bfd", "zzbogus"},
		{"functional-zone mgmt iface host-inbound system-services", "security zones functional-zone management interfaces <*> host-inbound-traffic system-services",
			[]string{"set interfaces fxp0 unit 0 family inet address 10.0.99.1/24"},
			"set security zones functional-zone management interfaces fxp0.0 host-inbound-traffic system-services", "ssh", "zzbogus"},
		{"security-zone white-list", "security zones security-zone <*> white-list",
			append(append([]string{}, slotEscAddrBook...),
				"set security zones security-zone trust address-book address w1 10.5.0.1/32"),
			"set security zones security-zone trust white-list", "w1", "zznotdefined"},
		{"system backup-router destination", "system backup-router <*> destination",
			nil,
			"set system backup-router 192.0.2.1 destination", "10.0.0.0/8", "999.0.0.0/8"},
		{"system login user ssh-dsa", "system login user <*> authentication ssh-dsa",
			[]string{"set system login user alice class read-only"},
			"set system login user alice authentication ssh-dsa", `"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKfirst a@b"`, `"not-a-key"`},
		{"system login user ssh-ed25519", "system login user <*> authentication ssh-ed25519",
			[]string{"set system login user alice class read-only"},
			"set system login user alice authentication ssh-ed25519", `"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKfirst a@b"`, `"not-a-key"`},
		{"system login user ssh-rsa", "system login user <*> authentication ssh-rsa",
			[]string{"set system login user alice class read-only"},
			"set system login user alice authentication ssh-rsa", `"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKfirst a@b"`, `"not-a-key"`},
		{"system root-authentication ssh-dsa", "system root-authentication ssh-dsa",
			nil,
			"set system root-authentication ssh-dsa", `"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKfirst a@b"`, `"not-a-key"`},
		{"system root-authentication ssh-ed25519", "system root-authentication ssh-ed25519",
			nil,
			"set system root-authentication ssh-ed25519", `"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKfirst a@b"`, `"not-a-key"`},
		{"system root-authentication ssh-rsa", "system root-authentication ssh-rsa",
			nil,
			"set system root-authentication ssh-rsa", `"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKfirst a@b"`, `"not-a-key"`},
		{"dhcp-local-server pool dns-server", "system services dhcp-local-server group <*> pool <*> dns-server",
			[]string{
				"set system services dhcp-local-server group g1 interface ge-0/0/0.0",
				"set system services dhcp-local-server group g1 pool p1 subnet 10.0.1.0/24",
			},
			"set system services dhcp-local-server group g1 pool p1 dns-server", "10.0.1.1", "999.0.0.1"},
		{"dhcpv6-local-server pool dns-server", "system services dhcpv6-local-server group <*> pool <*> dns-server",
			[]string{
				"set system services dhcpv6-local-server group g1 interface ge-0/0/0.0",
				"set system services dhcpv6-local-server group g1 pool p1 subnet 2001:db8:1::/64",
			},
			"set system services dhcpv6-local-server group g1 pool p1 dns-server", "2001:db8:1::1", "999.0.0.1"},
		// #19577 MPLS multi-value leaves (label-route requires a valid 20-bit numeric label key + action + nexthop).
		{"mpls label-route swap", "mpls label-route <*> swap",
			[]string{"set mpls label-route 100 next-hop 10.0.0.2"},
			"set mpls label-route 100 swap", "200", "9999999"},
		{"mpls label-route weight", "mpls label-route <*> weight",
			[]string{"set mpls label-route 100 swap 200", "set mpls label-route 100 next-hop 10.0.0.2"},
			"set mpls label-route 100 weight", "10", "0"},
		{"mpls label-route interface", "mpls label-route <*> interface",
			[]string{"set mpls label-route 100 swap 200"},
			"set mpls label-route 100 interface", "ge-0/0/0.0", "zznotaniface"},
		{"mpls label-route next-hop", "mpls label-route <*> next-hop",
			[]string{"set mpls label-route 100 swap 200"},
			"set mpls label-route 100 next-hop", "10.0.0.2", "zznotanh"},
		{"protocols mpls label-route swap", "protocols mpls label-route <*> swap",
			[]string{"set protocols mpls label-route 100 next-hop 10.0.0.2"},
			"set protocols mpls label-route 100 swap", "200", "9999999"},
		{"protocols mpls label-route weight", "protocols mpls label-route <*> weight",
			[]string{"set protocols mpls label-route 100 swap 200", "set protocols mpls label-route 100 next-hop 10.0.0.2"},
			"set protocols mpls label-route 100 weight", "10", "0"},
		{"protocols mpls label-route interface", "protocols mpls label-route <*> interface",
			[]string{"set protocols mpls label-route 100 swap 200"},
			"set protocols mpls label-route 100 interface", "ge-0/0/0.0", "zznotaniface"},
		{"protocols mpls label-route next-hop", "protocols mpls label-route <*> next-hop",
			[]string{"set protocols mpls label-route 100 swap 200"},
			"set protocols mpls label-route 100 next-hop", "10.0.0.2", "zznotanh"},
		{"static route label", "routing-options static route <*> label",
			[]string{"set routing-options static route 192.0.2.0/24 next-hop 10.0.0.2"},
			"set routing-options static route 192.0.2.0/24 label", "1000", "9999999"},
		{"rib static route label", "routing-options rib <*> static route <*> label",
			[]string{"set routing-options rib inet.0 static route 192.0.2.0/24 next-hop 10.0.0.2"},
			"set routing-options rib inet.0 static route 192.0.2.0/24 label", "1000", "9999999"},
		{"ri static route label", "routing-instances <*> routing-options static route <*> label",
			[]string{
				"set routing-instances vr1 instance-type virtual-router",
				"set routing-instances vr1 routing-options static route 192.0.2.0/24 next-hop 10.0.0.2",
			},
			"set routing-instances vr1 routing-options static route 192.0.2.0/24 label", "1000", "9999999"},
		{"ri rib static route label", "routing-instances <*> routing-options rib <*> static route <*> label",
			[]string{
				"set routing-instances vr1 instance-type virtual-router",
				"set routing-instances vr1 routing-options rib vr1.inet.0 static route 192.0.2.0/24 next-hop 10.0.0.2",
			},
			"set routing-instances vr1 routing-options rib vr1.inet.0 static route 192.0.2.0/24 label", "1000", "9999999"},
	}
}
