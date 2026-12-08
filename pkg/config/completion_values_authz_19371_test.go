package config

import (
	"strings"
	"testing"
)

func compileConfRules19371(t *testing.T, allow string, allowSet bool, deny string, denySet bool) CompiledLoginRegexes {
	t.Helper()
	r, err := CompileLoginRegexes(LoginRegexPlainFamily, allow, allowSet, deny, denySet)
	if err != nil {
		t.Fatalf("CompileLoginRegexes(allow=%q/%v deny=%q/%v): %v", allow, allowSet, deny, denySet, err)
	}
	return r
}

func TestConfigPathAllowedPrecedence19371(t *testing.T) {
	cases := []struct {
		name     string
		allow    string
		allowSet bool
		deny     string
		denySet  bool
		fullPath string
		root     string
		want     bool
	}{
		{
			name:     "deny single zone blocks mgmt",
			deny:     "^security zones security-zone mgmt",
			denySet:  true,
			fullPath: "security zones security-zone mgmt",
			root:     "security zones",
			want:     false,
		},
		{
			name:     "deny single zone allows trust",
			deny:     "^security zones security-zone mgmt",
			denySet:  true,
			fullPath: "security zones security-zone trust",
			root:     "security zones",
			want:     true,
		},
		{
			name:     "dollar-anchored ancestor deny blocks descendant",
			deny:     "^security address-book global$",
			denySet:  true,
			fullPath: "security address-book global address web-net",
			root:     "security address-book",
			want:     false,
		},
		{
			name:     "dollar-anchored ancestor deny with explicit allow exception permits exact target",
			allow:    "^security zones security-zone trust$",
			allowSet: true,
			deny:     "^security zones$",
			denySet:  true,
			fullPath: "security zones security-zone trust",
			root:     "security zones",
			want:     true,
		},
		{
			name:     "dollar-anchored ancestor deny with explicit allow exception still blocks sibling",
			allow:    "^security zones security-zone trust$",
			allowSet: true,
			deny:     "^security zones$",
			denySet:  true,
			fullPath: "security zones security-zone mgmt",
			root:     "security zones",
			want:     false,
		},
		{
			name:     "dollar-anchored parent allow does not leak deeper instance",
			allow:    "^security zones$",
			allowSet: true,
			fullPath: "security zones security-zone trust",
			root:     "security zones",
			want:     false,
		},
		{
			name:     "narrow instance allowlist allows matching zone despite bare root miss",
			allow:    "(^security policies)|(^security zones security-zone trust)",
			allowSet: true,
			fullPath: "security zones security-zone trust",
			root:     "security zones",
			want:     true,
		},
		{
			name:     "narrow instance allowlist blocks non-matching zone",
			allow:    "(^security policies)|(^security zones security-zone trust)",
			allowSet: true,
			fullPath: "security zones security-zone mgmt",
			root:     "security zones",
			want:     false,
		},
		{
			name:     "longer deny beats shorter allow",
			allow:    "^security",
			allowSet: true,
			deny:     "^security zones security-zone mgmt",
			denySet:  true,
			fullPath: "security zones security-zone mgmt",
			root:     "security zones",
			want:     false,
		},
		{
			name:     "wildcard allow does not override prefix deny",
			allow:    "^interfaces.*",
			allowSet: true,
			deny:     "^interfaces",
			denySet:  true,
			fullPath: "interfaces fxp0",
			root:     "interfaces",
			want:     false,
		},
		{
			name:     "empty path fails closed",
			deny:     "^nonexistent",
			denySet:  true,
			fullPath: "",
			root:     "interfaces",
			want:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := compileConfRules19371(t, tc.allow, tc.allowSet, tc.deny, tc.denySet)
			got := ConfigPathAllowed(rules, tc.fullPath, tc.root)
			if got != tc.want {
				t.Errorf("ConfigPathAllowed(%q, root=%q) = %v, want %v", tc.fullPath, tc.root, got, tc.want)
			}
		})
	}
}

func TestProvideValuesAuthorizedAllHints19371(t *testing.T) {
	cfg := &Config{
		Security: SecurityConfig{
			Zones: map[string]*ZoneConfig{
				"trust": {
					Name:        "trust",
					Description: "TRUST-DESC",
					AddressBook: &AddressBook{
						Addresses: map[string]*Address{
							"z-host": {Name: "z-host", Value: "10.9.0.1/32"},
						},
					},
				},
				"mgmt": {
					Name:        "mgmt",
					Description: "SECRET-MGMT-DESC",
					AddressBook: &AddressBook{
						Addresses: map[string]*Address{
							"m-host": {Name: "m-host", Value: "10.8.0.1/32"},
						},
					},
				},
				"management": {Name: "management", Description: "FUNC-MGMT-DESC", Functional: true},
				"nilzone":    nil,
			},
			AddressBook: &AddressBook{
				Addresses: map[string]*Address{
					"web-net":                 {Name: "web-net", Value: "203.0.113.0/24"},
					"db-net":                  {Name: "db-net", Value: "198.51.100.0/24"},
					"zone-local/trust/z-host": {Name: "zone-local/trust/z-host", Value: "10.9.0.1/32"},
					"zone-local/mgmt/m-host":  {Name: "zone-local/mgmt/m-host", Value: "10.8.0.1/32"},
				},
				AddressSets: map[string]*AddressSet{
					"pub-set":    {Name: "pub-set"},
					"secret-set": {Name: "secret-set"},
				},
			},
			NAT: NATConfig{
				SourcePools: map[string]*NATPool{
					"cgn-pool":    {Name: "cgn-pool"},
					"public-pool": {Name: "public-pool"},
				},
				Destination: &DestinationNATConfig{
					Pools: map[string]*NATPool{
						"dst-secret": {Name: "dst-secret"},
						"dst-pub":    {Name: "dst-pub"},
					},
				},
			},
			Screen: map[string]*ScreenProfile{
				"scr-pub":    {Name: "scr-pub"},
				"scr-secret": {Name: "scr-secret"},
			},
			Log: LogConfig{
				Streams: map[string]*SyslogStream{
					"stream-pub":    {Name: "stream-pub"},
					"stream-secret": {Name: "stream-secret"},
				},
			},
			Policies: []*ZonePairPolicies{
				{
					FromZone: "trust",
					ToZone:   "mgmt",
					Policies: []*Policy{
						{Name: "allow-pub", Description: "PUB-POL"},
						{Name: "allow-secret", Description: "SECRET-POL"},
					},
				},
			},
			GlobalPolicies: []*Policy{
				{Name: "g-pub", Description: "G-PUB"},
				{Name: "g-secret", Description: "G-SECRET"},
			},
		},
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/0": {
					Name:        "ge-0/0/0",
					Description: "PUB-IFACE",
					Units: map[int]*InterfaceUnit{
						0: {Number: 0, Description: "UNIT-0-PUB"},
						1: {Number: 1, Description: "UNIT-1-SECRET"},
					},
				},
				"fxp0": {
					Name:        "fxp0",
					Description: "SECRET-FXP0",
					Units: map[int]*InterfaceUnit{
						0: {Number: 0, Description: "FXP0-UNIT-0"},
					},
				},
			},
		},
		Applications: ApplicationsConfig{
			Applications: map[string]*Application{
				"app-pub":    {Name: "app-pub", Description: "PUB-APP"},
				"app-secret": {Name: "app-secret", Description: "SECRET-APP"},
				"junos-ssh":  {Name: "junos-ssh", Description: "CUSTOM-SHADOW-SSH"},
			},
			ApplicationSets: map[string]*ApplicationSet{
				"set-pub":    {Name: "set-pub"},
				"set-secret": {Name: "set-secret"},
			},
		},
	}

	hasName := func(cands []SchemaCompletion, name string) bool {
		for _, c := range cands {
			if c.Name == name {
				return true
			}
		}
		return false
	}
	joined := func(cands []SchemaCompletion) string {
		parts := make([]string, 0, len(cands)*2)
		for _, c := range cands {
			parts = append(parts, c.Name, c.Desc)
		}
		return strings.Join(parts, " ")
	}

	// 1. ZoneName: deny mgmt + functional management, allow trust.
	zoneRules := compileConfRules19371(t, "", false, "(^security zones security-zone mgmt)|(^security zones functional-zone management)", true)
	zones := ProvideValuesAuthorized(cfg, ValueHintZoneName, []string{"security", "zones", "security-zone"}, false, zoneRules, true)
	if !hasName(zones, "trust") || hasName(zones, "mgmt") || hasName(zones, "management") {
		t.Errorf("ValueHintZoneName filtered = %v, want trust only", zones)
	}
	if strings.Contains(joined(zones), "SECRET-MGMT-DESC") || strings.Contains(joined(zones), "FUNC-MGMT-DESC") {
		t.Errorf("ValueHintZoneName leaked denied zone description: %v", zones)
	}

	// 2. AddressName & PolicyAddress: deny global address db-net + secret-set + zone mgmt.
	addrRules := compileConfRules19371(t, "", false, "(^security address-book global address db-net)|(^security address-book global address-set secret-set)|(^security zones security-zone mgmt)", true)
	directAddrs := ProvideValuesAuthorized(cfg, ValueHintAddressName, []string{"security", "address-book", "global", "address-set"}, false, addrRules, true)
	if !hasName(directAddrs, "web-net") || !hasName(directAddrs, "pub-set") || hasName(directAddrs, "db-net") || hasName(directAddrs, "secret-set") {
		t.Errorf("ValueHintAddressName filtered = %v", directAddrs)
	}
	addrs := ProvideValuesAuthorized(cfg, ValueHintPolicyAddress, []string{"security", "policies", "from-zone", "trust", "to-zone", "mgmt", "policy", "allow-pub", "match", "source-address"}, false, addrRules, true)
	if !hasName(addrs, "web-net") || !hasName(addrs, "pub-set") || !hasName(addrs, "any") || !hasName(addrs, "zone-local/trust/z-host") {
		t.Errorf("ValueHintPolicyAddress missing allowed candidates: %v", addrs)
	}
	if hasName(addrs, "db-net") || hasName(addrs, "secret-set") || hasName(addrs, "zone-local/mgmt/m-host") {
		t.Errorf("ValueHintPolicyAddress leaked denied candidates: %v", addrs)
	}
	if strings.Contains(joined(addrs), "198.51.100.0/24") || strings.Contains(joined(addrs), "10.8.0.1/32") {
		t.Errorf("ValueHintPolicyAddress leaked denied CIDRs: %v", addrs)
	}

	// 3. PolicyAddress with deny "^security address-book global": hides all global entries & CIDRs, preserves zone-local + any.
	globalDeny := compileConfRules19371(t, "", false, "^security address-book global", true)
	addrs2 := ProvideValuesAuthorized(cfg, ValueHintPolicyAddress, []string{"security", "policies", "from-zone", "trust", "to-zone", "mgmt", "policy", "allow-pub", "match", "source-address"}, false, globalDeny, true)
	if hasName(addrs2, "web-net") || hasName(addrs2, "db-net") || hasName(addrs2, "pub-set") || strings.Contains(joined(addrs2), "203.0.113.0/24") {
		t.Errorf("deny ^security address-book global leaked global entries: %v", addrs2)
	}
	if !hasName(addrs2, "any") || !hasName(addrs2, "zone-local/trust/z-host") {
		t.Errorf("deny ^security address-book global over-denied any/zone-local: %v", addrs2)
	}

	// 4. AppName & PolicyApp & AppSetName: deny app-secret, set-secret, and shadowed junos-ssh.
	appRules := compileConfRules19371(t, "", false, "(^applications application app-secret)|(^applications application junos-ssh)|(^applications application-set set-secret)", true)
	apps := ProvideValuesAuthorized(cfg, ValueHintPolicyApp, []string{"security", "policies", "from-zone", "trust", "to-zone", "mgmt", "policy", "allow-pub", "match", "application"}, false, appRules, true)
	if !hasName(apps, "app-pub") || !hasName(apps, "set-pub") || !hasName(apps, "junos-http") || !hasName(apps, "any") {
		t.Errorf("ValueHintPolicyApp missing allowed candidates: %v", apps)
	}
	if hasName(apps, "app-secret") || hasName(apps, "set-secret") || hasName(apps, "junos-ssh") {
		t.Errorf("ValueHintPolicyApp leaked denied or shadowed app: %v", apps)
	}
	if strings.Contains(joined(apps), "SECRET-APP") || strings.Contains(joined(apps), "CUSTOM-SHADOW-SSH") {
		t.Errorf("ValueHintPolicyApp leaked denied app description: %v", apps)
	}
	appSets := ProvideValuesAuthorized(cfg, ValueHintAppSetName, []string{"applications", "application-set"}, false, appRules, true)
	if !hasName(appSets, "set-pub") || hasName(appSets, "set-secret") {
		t.Errorf("ValueHintAppSetName filtered = %v", appSets)
	}

	// 5. PoolName: deny cgn- source pool and dst-secret dest pool.
	poolRules := compileConfRules19371(t, "", false, "(^security nat source pool cgn-)|(^security nat destination pool dst-secret)", true)
	pools := ProvideValuesAuthorized(cfg, ValueHintPoolName, []string{"security", "nat", "source", "pool"}, false, poolRules, true)
	if !hasName(pools, "public-pool") || !hasName(pools, "dst-pub") || hasName(pools, "cgn-pool") || hasName(pools, "dst-secret") {
		t.Errorf("ValueHintPoolName filtered = %v", pools)
	}

	// 6. ScreenProfile & StreamName.
	scrRules := compileConfRules19371(t, "", false, "^security screen ids-option scr-secret", true)
	scrs := ProvideValuesAuthorized(cfg, ValueHintScreenProfile, []string{"security", "screen", "ids-option"}, false, scrRules, true)
	if !hasName(scrs, "scr-pub") || hasName(scrs, "scr-secret") {
		t.Errorf("ValueHintScreenProfile filtered = %v", scrs)
	}
	streamRules := compileConfRules19371(t, "", false, "^security log stream stream-secret", true)
	streams := ProvideValuesAuthorized(cfg, ValueHintStreamName, []string{"security", "log", "stream"}, false, streamRules, true)
	if !hasName(streams, "stream-pub") || hasName(streams, "stream-secret") {
		t.Errorf("ValueHintStreamName filtered = %v", streams)
	}

	// 7. InterfaceName & UnitNumber.
	ifRules := compileConfRules19371(t, "", false, "(^interfaces fxp0)|(^interfaces ge-0/0/0 unit 1)", true)
	ifaces := ProvideValuesAuthorized(cfg, ValueHintInterfaceName, []string{"interfaces"}, false, ifRules, true)
	if !hasName(ifaces, "ge-0/0/0") || hasName(ifaces, "fxp0") || strings.Contains(joined(ifaces), "SECRET-FXP0") {
		t.Errorf("ValueHintInterfaceName filtered = %v", ifaces)
	}
	units := ProvideValuesAuthorized(cfg, ValueHintUnitNumber, []string{"interfaces", "ge-0/0/0", "unit"}, false, ifRules, true)
	if !hasName(units, "0") || hasName(units, "1") || strings.Contains(joined(units), "UNIT-1-SECRET") {
		t.Errorf("ValueHintUnitNumber filtered = %v", units)
	}
	fxpUnits := ProvideValuesAuthorized(cfg, ValueHintUnitNumber, []string{"interfaces", "fxp0", "unit"}, false, ifRules, true)
	if len(fxpUnits) != 0 {
		t.Errorf("ValueHintUnitNumber for denied fxp0 leaked units: %v", fxpUnits)
	}

	// 8. PolicyName (zone-pair and global) + groups unwrapping.
	polRules := compileConfRules19371(t, "", false, "(^security policies from-zone trust to-zone mgmt policy allow-secret)|(^security policies global policy g-secret)", true)
	pols := ProvideValuesAuthorized(cfg, ValueHintPolicyName, []string{"groups", "g1", "security", "policies", "from-zone", "trust", "to-zone", "mgmt", "policy"}, false, polRules, true)
	if !hasName(pols, "allow-pub") || hasName(pols, "allow-secret") || strings.Contains(joined(pols), "SECRET-POL") {
		t.Errorf("ValueHintPolicyName (groups) filtered = %v", pols)
	}
	gpols := ProvideValuesAuthorized(cfg, ValueHintPolicyName, []string{"security", "policies", "global", "policy"}, false, polRules, true)
	if !hasName(gpols, "g-pub") || hasName(gpols, "g-secret") {
		t.Errorf("ValueHintPolicyName (global) filtered = %v", gpols)
	}

	// 9. Unknown hint fails closed when restricted.
	if got := ProvideValuesAuthorized(cfg, ValueHint(999), nil, false, zoneRules, true); got != nil {
		t.Errorf("unknown hint returned %v, want nil (fail closed)", got)
	}
}

// TestProvideValuesAuthorizedR2Findings19371 pins R2 fixes for:
//   - Finding #1: term-bearing custom applications (implicit ApplicationSet +
//     synthesized <parent>-<term> entries + predefined override).
//   - Finding #2: predefined catalogue cross-shadowing between Applications and
//     ApplicationSets.
//   - Finding #3: AddressBookEntryConfigPaths for AttachedBookName, conflict-
//     merged NamedAddressBooks, literal zone-local/ global entries, and
//     CollidingNames.
//   - Finding #4: ShowConfigCommandAllowed under groups <g> with $-anchored
//     ancestor deny-commands.
//   - Finding #5: zone-local address book not spuriously vetoed by unrelated
//     deny-configuration "^security address-book$".
//   - Polish: leading groups <g> stripping for groups named "global" /
//     "interfaces", and CanonicalLogicalUnit normalization in
//     InterfaceConfigPaths.
func TestProvideValuesAuthorizedR2Findings19371(t *testing.T) {
	hasName := func(cands []SchemaCompletion, name string) bool {
		for _, c := range cands {
			if c.Name == name {
				return true
			}
		}
		return false
	}
	joined := func(cands []SchemaCompletion) string {
		parts := make([]string, 0, len(cands)*2)
		for _, c := range cands {
			parts = append(parts, c.Name, c.Desc)
		}
		return strings.Join(parts, " ")
	}

	// Finding #1: compiled term-bearing application (strict) + term-bearing
	// junos-ssh override (tolerant load, #12220).
	compiled, err := CompileConfig(flatTreeFromSets(t,
		"set applications application secret-term description SECRET-TERM-DESC",
		"set applications application secret-term term t1 protocol tcp destination-port 8443",
		"set applications application pub-term description PUB-TERM-DESC",
		"set applications application pub-term term t1 protocol tcp destination-port 8080",
	))
	if err != nil {
		t.Fatalf("CompileConfig(term apps): %v", err)
	}
	lenientShadow, err := CompileConfigLenient(flatTreeFromSets(t,
		"set applications application junos-ssh description SECRET-SSH-TERM-DESC",
		"set applications application junos-ssh term t1 protocol tcp destination-port 2222",
	))
	if err != nil {
		t.Fatalf("CompileConfigLenient(term junos-ssh): %v", err)
	}
	// Control: unrestricted ProvideValues sees both secret-term and secret-term-t1.
	ctrlApps := ProvideValues(compiled, ValueHintAppName, nil, false)
	if !hasName(ctrlApps, "secret-term") || !hasName(ctrlApps, "secret-term-t1") {
		t.Fatalf("control missing term-bearing app entries: %v", ctrlApps)
	}
	termDeny := compileConfRules19371(t, "", false, "(^applications application secret-term$)|(^applications application junos-ssh$)", true)
	for _, hint := range []ValueHint{ValueHintAppName, ValueHintPolicyApp, ValueHintAppSetName} {
		got := ProvideValuesAuthorized(compiled, hint, nil, false, termDeny, true)
		if hasName(got, "secret-term") || hasName(got, "secret-term-t1") {
			t.Errorf("hint=%v leaked denied term-bearing app: %v", hint, got)
		}
		if strings.Contains(joined(got), "SECRET-TERM-DESC") {
			t.Errorf("hint=%v leaked denied term-bearing app description: %v", hint, got)
		}
		if !hasName(got, "pub-term") {
			t.Errorf("hint=%v over-denied allowed pub-term: %v", hint, got)
		}
		gotShadow := ProvideValuesAuthorized(lenientShadow, hint, nil, false, termDeny, true)
		if hasName(gotShadow, "junos-ssh") || hasName(gotShadow, "junos-ssh-t1") || strings.Contains(joined(gotShadow), "SECRET-SSH-TERM-DESC") {
			t.Errorf("hint=%v leaked denied tolerant term-bearing junos-ssh override: %v", hint, gotShadow)
		}
	}

	// Finding #2: predefined catalogue cross-shadowing.
	crossCfg := &Config{
		Applications: ApplicationsConfig{
			Applications: map[string]*Application{
				"junos-defaults": {Name: "junos-defaults", Description: "CUSTOM-SHADOW-SET"},
			},
			ApplicationSets: map[string]*ApplicationSet{
				"junos-http": {Name: "junos-http"},
			},
		},
	}
	crossRules := compileConfRules19371(t, "", false, "(^applications application junos-defaults)|(^applications application-set junos-http)", true)
	gotCross := ProvideValuesAuthorized(crossCfg, ValueHintAppName, nil, false, crossRules, true)
	if hasName(gotCross, "junos-defaults") || hasName(gotCross, "junos-http") {
		t.Errorf("cross-shadowed predefined app/set leaked back: %v", gotCross)
	}
	gotCrossSet := ProvideValuesAuthorized(crossCfg, ValueHintAppSetName, nil, false, crossRules, true)
	if hasName(gotCrossSet, "junos-defaults") {
		t.Errorf("cross-shadowed predefined application-set junos-defaults leaked back: %v", gotCrossSet)
	}

	// Finding #3 & #5: NamedAddressBooks (single + conflict-merged), literal
	// zone-local/ global entries, CollidingNames, and ^security address-book$
	// not vetoing zone-local entries.
	abCfg := &Config{
		Security: SecurityConfig{
			Zones: map[string]*ZoneConfig{
				"trust": {
					Name: "trust",
					AddressBook: &AddressBook{
						AttachedBookName:     "book-a",
						AttachedBookConflict: true,
						Addresses: map[string]*Address{
							"from-a": {Name: "from-a", Value: "10.1.0.1/32"},
							"from-b": {Name: "from-b", Value: "10.2.0.1/32"},
							"col":    {Name: "col", Value: "10.3.0.1/32"},
						},
					},
				},
				"dmz": {
					Name: "dmz",
					AddressBook: &AddressBook{
						Addresses: map[string]*Address{
							"inline-dmz": {Name: "inline-dmz", Value: "10.4.0.1/32"},
						},
					},
				},
			},
			NamedAddressBooks: map[string]*NamedAddressBook{
				"book-a": {
					Name:          "book-a",
					AttachedZones: []string{"trust"},
					AddressBook: AddressBook{
						Addresses: map[string]*Address{
							"from-a": {Name: "from-a", Value: "10.1.0.1/32"},
						},
					},
				},
				"book-b": {
					Name:          "book-b",
					AttachedZones: []string{"trust"},
					AddressBook: AddressBook{
						Addresses: map[string]*Address{
							"from-b": {Name: "from-b", Value: "10.2.0.1/32"},
						},
					},
				},
			},
			AddressBook: &AddressBook{
				Addresses: map[string]*Address{
					"global-pub":                   {Name: "global-pub", Value: "203.0.113.1/32"},
					"zone-local/trust/from-a":      {Name: "zone-local/trust/from-a", Value: "10.1.0.1/32"},
					"zone-local/trust/from-b":      {Name: "zone-local/trust/from-b", Value: "10.2.0.1/32"},
					"zone-local/trust/col":         {Name: "zone-local/trust/col", Value: "10.3.0.1/32"},
					"zone-local/dmz/inline-dmz":    {Name: "zone-local/dmz/inline-dmz", Value: "10.4.0.1/32"},
					"zone-local/ghost/literal-glb": {Name: "zone-local/ghost/literal-glb", Value: "10.5.0.1/32"},
				},
				CollidingNames: map[string]struct{}{
					"zone-local/trust/col": {},
				},
			},
		},
	}

	// Denying book-b must hide from-b (even though AttachedBookName == "book-a").
	denyBookB := compileConfRules19371(t, "", false, "^security address-book book-b", true)
	gotBookB := ProvideValuesAuthorized(abCfg, ValueHintAddressName, nil, false, denyBookB, true)
	if hasName(gotBookB, "zone-local/trust/from-b") {
		t.Errorf("conflict-merged book-b entry leaked when book-b denied: %v", gotBookB)
	}
	if !hasName(gotBookB, "zone-local/trust/from-a") {
		t.Errorf("allowed book-a entry over-denied when book-b denied: %v", gotBookB)
	}

	// Denying ^security address-book global hides global-pub, literal
	// zone-local/ghost/literal-glb, and colliding zone-local/trust/col, while
	// keeping inline-dmz and book-a/book-b.
	denyGlobal := compileConfRules19371(t, "", false, "^security address-book global", true)
	gotGlobal := ProvideValuesAuthorized(abCfg, ValueHintAddressName, nil, false, denyGlobal, true)
	for _, hidden := range []string{"global-pub", "zone-local/ghost/literal-glb", "zone-local/trust/col"} {
		if hasName(gotGlobal, hidden) {
			t.Errorf("deny ^security address-book global leaked %q: %v", hidden, gotGlobal)
		}
	}
	if !hasName(gotGlobal, "zone-local/dmz/inline-dmz") || !hasName(gotGlobal, "zone-local/trust/from-a") {
		t.Errorf("deny ^security address-book global over-denied zone-local/named entries: %v", gotGlobal)
	}

	// Finding #5: $-anchored deny "^security address-book$" denies global/named
	// books but does NOT spuriously veto zone-local inline-dmz under security zones.
	denyRootExact := compileConfRules19371(t, "", false, "^security address-book$", true)
	gotRootExact := ProvideValuesAuthorized(abCfg, ValueHintAddressName, nil, false, denyRootExact, true)
	if hasName(gotRootExact, "global-pub") || hasName(gotRootExact, "zone-local/trust/from-a") {
		t.Errorf("deny ^security address-book$ leaked global/named book entries: %v", gotRootExact)
	}
	if !hasName(gotRootExact, "zone-local/dmz/inline-dmz") {
		t.Errorf("deny ^security address-book$ spuriously vetoed zone-local inline-dmz: %v", gotRootExact)
	}

	// Finding #4 & R3: ShowConfigCommandAllowed under groups <g>, $-anchored
	// intermediate allow-commands, bare allow-commands "^show configuration$",
	// and deny-with-exception.
	opAnchorSec := compileConfRules19371(t, "", false, "^show configuration security$", true)
	if ShowConfigCommandAllowed(opAnchorSec, []string{"groups", "g1", "security", "zones", "security-zone", "mgmt"}) {
		t.Errorf("ShowConfigCommandAllowed leaked group-unwrapped path under ^show configuration security$")
	}
	if ShowConfigCommandAllowed(opAnchorSec, []string{"groups", "g1", "groups", "g2", "security", "zones"}) {
		t.Errorf("ShowConfigCommandAllowed leaked nested group-unwrapped path under ^show configuration security$")
	}
	if !ShowConfigCommandAllowed(opAnchorSec, []string{"groups", "g1", "interfaces", "ge-0/0/0"}) {
		t.Errorf("ShowConfigCommandAllowed over-denied non-security group path")
	}
	opAnchorAllowMid := compileConfRules19371(t, "^show configuration security zones security-zone$", true, "", false)
	if !ShowConfigCommandAllowed(opAnchorAllowMid, []string{"security", "zones", "security-zone"}) {
		t.Errorf("ShowConfigCommandAllowed over-denied exact allowed cursor path")
	}
	if ShowConfigCommandAllowed(opAnchorAllowMid, []string{"security", "zones", "security-zone", "trust"}) {
		t.Errorf("ShowConfigCommandAllowed leaked deeper candidate under $-anchored intermediate allow-commands")
	}
	if ShowConfigCommandAllowed(opAnchorAllowMid, []string{"security", "zones", "security-zone", "mgmt"}) {
		t.Errorf("ShowConfigCommandAllowed leaked deeper candidate mgmt under $-anchored intermediate allow-commands")
	}
	opAllowBare := compileConfRules19371(t, "^show configuration$", true, "", false)
	if !ShowConfigCommandAllowed(opAllowBare, []string{"security", "zones", "security-zone", "trust"}) {
		t.Errorf("ShowConfigCommandAllowed over-denied under bare allow-commands ^show configuration$")
	}
	opDenyExceptTrust := compileConfRules19371(t, "^show configuration security zones security-zone trust$", true, "^show configuration security$", true)
	if !ShowConfigCommandAllowed(opDenyExceptTrust, []string{"security", "zones", "security-zone", "trust"}) {
		t.Errorf("ShowConfigCommandAllowed over-denied explicit allow exception trust")
	}
	if ShowConfigCommandAllowed(opDenyExceptTrust, []string{"security", "zones", "security-zone", "mgmt"}) {
		t.Errorf("ShowConfigCommandAllowed leaked mgmt under deny-with-exception for trust")
	}
	// Nil AddressBook guard in AddressBookEntryConfigPaths must not panic.
	nilABCfg := &Config{Security: SecurityConfig{Zones: map[string]*ZoneConfig{"trust": {Name: "trust"}}}}
	if got := AddressBookEntryConfigPaths(nilABCfg, "zone-local/trust/x", "address"); len(got) == 0 || got[0] != "security address-book global address zone-local/trust/x" {
		t.Errorf("AddressBookEntryConfigPaths(nil AddressBook) = %v", got)
	}

	// Polish: groups literally named "global" or "interfaces", and
	// CanonicalLogicalUnit in InterfaceConfigPaths.
	grpCfg := &Config{
		Security: SecurityConfig{
			Policies: []*ZonePairPolicies{
				{
					FromZone: "trust",
					ToZone:   "untrust",
					Policies: []*Policy{{Name: "p-secret"}, {Name: "p-pub"}},
				},
			},
			GlobalPolicies: []*Policy{{Name: "g-only"}},
		},
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*InterfaceUnit{
						0: {Number: 0},
						1: {Number: 1},
					},
				},
			},
		},
	}
	grpPolRules := compileConfRules19371(t, "", false, "^security policies from-zone trust to-zone untrust policy p-secret", true)
	gotGrpPol := ProvideValuesAuthorized(grpCfg, ValueHintPolicyName, []string{"groups", "global", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"}, false, grpPolRules, true)
	if !hasName(gotGrpPol, "p-pub") || hasName(gotGrpPol, "p-secret") || hasName(gotGrpPol, "g-only") {
		t.Errorf("groups named 'global' misparsed policy path: %v", gotGrpPol)
	}
	grpUnitRules := compileConfRules19371(t, "", false, "^interfaces ge-0/0/0 unit 1", true)
	gotGrpUnit := ProvideValuesAuthorized(grpCfg, ValueHintUnitNumber, []string{"groups", "interfaces", "interfaces", "ge-0/0/0", "unit"}, false, grpUnitRules, true)
	if !hasName(gotGrpUnit, "0") || hasName(gotGrpUnit, "1") {
		t.Errorf("groups named 'interfaces' misparsed unit path: %v", gotGrpUnit)
	}
	if got := InterfaceConfigPaths(grpCfg, "ge-0/0/0.01"); len(got) != 1 || got[0] != "interfaces ge-0/0/0 unit 1" {
		t.Errorf("InterfaceConfigPaths(ge-0/0/0.01) = %v, want [interfaces ge-0/0/0 unit 1]", got)
	}
}
