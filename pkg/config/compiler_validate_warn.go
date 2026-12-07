package config

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// deterministicIPv4Enforced reports whether a deterministic-NAT pool uses the
// IPv4-subscriber path (mode 1), which the userspace dataplane now enforces
// (#4559). It returns true only for a valid IPv4 host CIDR with a positive
// block size AND a prefix the builder can actually map (hostBits < 32, i.e.
// /1../32 — #15275); an IPv6 host (mode 2 / NAT64), an unparseable address,
// or an IPv4 /0 (2^32 subscribers, unrepresentable as a uint32 host count)
// is still deferred (round-robin fallback) and keeps the
// accepted-but-inert advisory.
// This mirrors the enforced/deferred split in
// userspace.deterministicSourceNATFields (bits == 32 && hostBits < 32) so
// the advisory and the dataplane agree on which pools are actually enforced.
func deterministicIPv4Enforced(det *DeterministicNATConfig) bool {
	if det == nil || det.BlockSize <= 0 || det.HostAddress == "" {
		return false
	}
	_, hostNet, err := net.ParseCIDR(det.HostAddress)
	if err != nil {
		return false
	}
	ones, bits := hostNet.Mask.Size()
	return bits == 32 && ones > 0
}

// deterministicNAPT64Enforced reports whether a deterministic-NAT pool uses the
// IPv6-subscriber path (mode 2 / NAPT64), which the userspace dataplane now
// enforces (#4559). Mode 2 is enforced ONLY through the NAT64 forward path, so
// two conditions must both hold: (1) the host CIDR is a valid IPv6 prefix of a
// SUPPORTED length (/32 or /64 — the only lengths that map to a 32-bit
// subscriber word, matching userspace.deterministicNAT64V6Fields and the
// retired-eBPF split), and (2) the pool is referenced as the source-pool of at
// least one `security nat nat64` rule-set (a v6→v4 translation only happens
// there — a plain source-NAT rule cannot translate an IPv6 subscriber to a v4
// pool). An IPv6-host deterministic pool that meets neither still round-robins
// and keeps the accepted-but-inert advisory.
func deterministicNAPT64Enforced(cfg *Config, poolName string, det *DeterministicNATConfig) bool {
	if det == nil || det.BlockSize <= 0 || det.HostAddress == "" || poolName == "" {
		return false
	}
	ip, hostNet, err := net.ParseCIDR(det.HostAddress)
	if err != nil {
		return false
	}
	if ip.To4() != nil || ip.To16() == nil {
		return false // not a genuine IPv6 host (mode 1 / unparseable)
	}
	ones, bits := hostNet.Mask.Size()
	if bits != 128 || (ones != 32 && ones != 64) {
		return false // unsupported subscriber-prefix length
	}
	for _, rs := range cfg.Security.NAT.NAT64 {
		if rs != nil && rs.SourcePool == poolName {
			return true
		}
	}
	return false
}

// sortedPoolNames returns the keys of a NAT pool map in deterministic sorted
// order, so advisory / warning messages that enumerate pools are stable across
// compiles (Go map iteration order is randomized). Used by the #4291/#4292
// accepted-only NAT advisories.
func sortedPoolNames(pools map[string]*NATPool) []string {
	if len(pools) == 0 {
		return nil
	}
	names := make([]string, 0, len(pools))
	for name := range pools {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ToleratedTypedLeafWarningPrefix identifies schema violations admitted only
// by the tolerant Load/SyncApply compiler path. The prefix is intentionally
// stable so existing alarm renderers can expose this violation class without
// turning every compiler warning into an alarm.
const ToleratedTypedLeafWarningPrefix = "[typed-leaf-tolerated]"

// ToleratedTypedLeafWarnings returns the schema warnings persisted on a
// compiled config by the tolerant ingress. It deliberately filters the
// dedicated marker rather than returning cfg.Warnings wholesale: most
// compiler warnings are commit-response/apply-log advisories, not active
// alarms.
func ToleratedTypedLeafWarnings(cfg *Config) []string {
	if cfg == nil || len(cfg.Warnings) == 0 {
		return nil
	}
	prefix := ToleratedTypedLeafWarningPrefix + " "
	// #19483: when ValidateConfig(cfg) already surfaces the richer system
	// time-zone diagnostic (including scheduler fail-closed impact), suppress
	// the duplicate `[typed-leaf-tolerated] system time-zone:` alarm row so
	// `show system alarms` / `show security alarms` emit one alarm, not two.
	tzCoveredByValidateConfig := systemTimeZoneDiagnostic(cfg) != ""
	var warnings []string
	for _, warning := range cfg.Warnings {
		if !strings.HasPrefix(warning, prefix) {
			continue
		}
		if tzCoveredByValidateConfig && strings.HasPrefix(warning, prefix+"system time-zone:") {
			continue
		}
		warnings = append(warnings, warning)
	}
	return warnings
}

// ValidateConfig performs non-fatal validation on a compiled config.
// Returns warnings for unresolved references and operator-visible
// compatibility/deprecation conditions.
func ValidateConfig(cfg *Config) []string {
	warnings := validateConfig(cfg, true)
	if diag := systemTimeZoneDiagnostic(cfg); diag != "" {
		warnings = append(warnings, diag)
	}
	return warnings
}

// validateConfig optionally defers junos-host direct-delivery coverage
// warnings until tolerant compiler quarantines finalize effective ingress.
func validateConfig(cfg *Config, includeJunosHostWarnings bool) []string {
	var warnings []string
	warnings = append(warnings, lo0AddressWarnings(cfg)...)

	// #7361: a `pool-utilization-alarm` on an address-only pool can never fire.
	// Accept-with-advisory (#4316): the combination is valid and the alarm
	// applies correctly to every other pool, so this must warn rather than
	// reject.
	warnings = append(warnings, natPoolAlarmInapplicableWarnings(cfg)...)

	// Note (#1476): the previous "ebpf is deprecated" warning was
	// removed because `validateDataplaneTypeStrict` now hard-rejects
	// `dataplane-type ebpf` at commit time with
	// `ErrEBPFDataplaneRetired`. ValidateConfig is never reached for
	// EBPF-typed configs after that gate; keeping the warning here
	// would be dead code.

	// #653: when `services application-identification` is enabled,
	// emit a one-line warning at commit time so operators see what
	// the knob actually does on xpf vs Junos vSRX. The runtime is
	// port + protocol matching only — there is NO L7 DPI / signature
	// engine. See `show services application-identification status`
	// and docs/services-application-identification.md for the full
	// contract.
	if cfg.Services.ApplicationIdentification {
		warnings = append(warnings,
			"services application-identification is enabled, but xpf "+
				"AppID is port+protocol catalog matching only — no L7 "+
				"DPI / signature engine. Run `show services "+
				"application-identification status` for the contract; "+
				"see docs/services-application-identification.md.")
	}

	// #9173: the userspace SYN-cookie key derives from the chassis cluster
	// authentication-key. Without one each node keys its cookies with its own
	// per-start random secret -- what a standalone node does by design -- so a
	// cookie minted by one node does not validate on its peer after a failover.
	// The strict commit gate already refuses an unkeyed cluster; this is the
	// lenient load path.
	if UserspaceSynCookieProtectionActive(cfg) && cfg.Chassis.Cluster != nil &&
		cfg.Chassis.Cluster.ControlLinkAuthKey.Reveal() == "" {
		warnings = append(warnings,
			"active userspace-dp SYN-cookie screen profiles on a chassis cluster "+
				"with no authentication-key use a per-node random cookie key, so a "+
				"cookie minted by one node does not validate on its peer after a "+
				"failover; set `chassis cluster authentication-key`")
	}

	// #1944 §5.8: warn when a configured login user has no usable auth
	// method — no ssh-* keys AND no usable encrypted-password (absent, or
	// a bare lock sentinel which only locks the account). Mirrors the
	// root-auth warning style above; directly addresses the "non-root
	// operator cannot log in" bug class this issue closes.
	if cfg.System.Login != nil {
		for _, u := range cfg.System.Login.Users {
			if u == nil || u.Name == "" || u.Name == "root" {
				continue
			}
			// A usable password is a non-empty value that is neither a bare
			// lock sentinel ("*"/"!"/"!!") NOR a locked-but-restorable form
			// (any value beginning with "!", e.g. "!$6$salt$hash"). A
			// leading "!" means the account cannot password-login until it
			// is unlocked, so it does not count (Codex #1944 r1 Low).
			pw := u.EncryptedPassword.Reveal()
			usablePassword := pw != "" && pw != "*" && !strings.HasPrefix(pw, "!")
			if len(u.SSHKeys) == 0 && !usablePassword {
				warnings = append(warnings, fmt.Sprintf(
					"login user %s has no usable authentication method: no "+
						"ssh keys and no encrypted-password (a bare lock "+
						"sentinel does not count) — this account cannot log "+
						"in. Set `authentication encrypted-password` (hash "+
						"from `openssl passwd -6`) or an ssh key.", u.Name))
			}
		}
	}

	// Collect valid zone names
	zones := make(map[string]bool)
	for name := range cfg.Security.Zones {
		zones[name] = true
	}

	// Collect valid address-book entries (Addresses + AddressSets). Used by the
	// address-set member validation below, which deliberately does NOT accept a
	// dynamic-address feed binding as a set member (feed-in-set is enforced on
	// the dataplane set-row merge, not strict-accepted — #3294).
	addrs := make(map[string]bool)
	if ab := cfg.Security.AddressBook; ab != nil {
		for name := range ab.Addresses {
			addrs[name] = true
		}
		for name := range ab.AddressSets {
			addrs[name] = true
		}
	}

	// #3958: a policy source/destination-address reference is valid in several
	// forms that are NOT plain address-book names — the `any`/`any-ipv4`/
	// `any-ipv6` wildcards, a literal IPv4/IPv6 address or CIDR, and a
	// dynamic-address feed binding name. The previous warn check only excluded
	// `any` and address-book entries, so it emitted a false "not in
	// address-book" warning for every literal / any-ipv4 / any-ipv6 / feed
	// reference in a perfectly valid policy — alarm fatigue that trains
	// operators to ignore validation warnings. Mirror the strict gate
	// (validatePolicyMatchAddressesStrict, #2008/#3294) EXACTLY via the shared
	// policyMatchAddressTokenRecognized predicate so the warn pass and the
	// strict path cannot diverge; only a token recognized by NONE of the valid
	// forms — a genuinely undefined reference — still warns.
	policyAddrRefs := policyMatchNamedAddressRefs(cfg)

	// Validate application port specs and protocols
	for name, app := range cfg.Applications.Applications {
		if app == nil { // #3494: tolerant/HA-sync path may carry a nil application
			continue
		}
		if err := validatePortSpec(app.DestinationPort); err != nil {
			warnings = append(warnings, fmt.Sprintf("application %s: destination-port: %v", name, err))
		}
		if err := validatePortSpec(app.SourcePort); err != nil {
			warnings = append(warnings, fmt.Sprintf("application %s: source-port: %v", name, err))
		}
		if app.Protocol != "" {
			if err := validateProtocol(app.Protocol); err != nil {
				warnings = append(warnings, fmt.Sprintf("application %s: %v", name, err))
			}
		}
		// #4337: unsupported names remain accepted with an advisory so real vSRX
		// application definitions are not blocked by ALGs xpf does not implement.
		// #11673: known names also warn when the application's protocol/port
		// cannot produce a userspace ALG tag. The per-application pin is absent
		// from the snapshot; tags are inferred from well-known service tuples
		// (FTP TCP/21, DNS UDP/53, SIP TCP/UDP/5060), and TFTP has no tag.
		// #12837: alias protocol spellings (junos-tcp-any / junos-udp-any)
		// resolve to tcp/udp like the appid SSOT, and `security alg <proto>
		// disable` makes every tuple of that ALG untagged (the global bitfield
		// is the only ALG signal on the wire), so a disabled well-known pin
		// warns naming the knob. Neither case changes the dataplane or rejects
		// the config. Keep unknown names distinct so their original typo/name
		// advisory remains explicit.
		if app.ALG != "" {
			if !validApplicationALG(app.ALG) {
				warnings = append(warnings, fmt.Sprintf(
					"application %s: alg %q accepted but not enforced — xpf implements "+
						"per-application ALG control only for dns/ftp/sip/tftp; an "+
						"unrecognized alg name commits but has no effect (enforcement "+
						"deferred to the per-application ALG slice of #2008)",
					name, app.ALG))
			} else if !applicationALGHasDataplaneTag(app, &cfg.Security.ALG) {
				warnings = append(warnings, applicationALGInertWarning(name, app, &cfg.Security.ALG))
			}
		}
	}

	// Validate policies. Exempt the reserved special-zone tokens (`any`,
	// `junos-host`, the empty token) via the SAME policyZoneSpecialTokens set
	// the strict gate (validatePolicyZoneReferencesStrict, #2401) uses — a
	// single source of truth so a config that legitimately references
	// `junos-host` (or carries an empty token) does not draw a spurious
	// "zone not defined" warning while the strict path correctly accepts it.
	policyZoneDefined := func(zone string) bool {
		if _, special := policyZoneSpecialTokens[zone]; special {
			return true
		}
		return zones[zone]
	}
	for _, zpp := range cfg.Security.Policies {
		// #3494: the tolerant / HA-sync config path (#3474) can leave a nil
		// zone-pair set (Policies is []*ZonePairPolicies); skip it like the
		// runtime walker (pkg/dataplane/userspace/policies.go) does rather
		// than panicking on zpp.FromZone while generating warnings.
		if zpp == nil {
			continue
		}
		if !policyZoneDefined(zpp.FromZone) {
			warnings = append(warnings, fmt.Sprintf(
				"policy from-zone %q: zone not defined", zpp.FromZone))
		}
		if !policyZoneDefined(zpp.ToZone) {
			warnings = append(warnings, fmt.Sprintf(
				"policy to-zone %q: zone not defined", zpp.ToZone))
		}
		for _, p := range zpp.Policies {
			// #3494: skip a nil rule (Policies is []*Policy) like the
			// runtime walker does, mirroring the guards already present at
			// lines ~813/1084, rather than dereferencing p.Match.
			if p == nil {
				continue
			}
			for _, addr := range p.Match.SourceAddresses {
				if !policyMatchAddressTokenRecognized(addr, policyAddrRefs) {
					warnings = append(warnings, fmt.Sprintf(
						"policy %q: source-address %q not in address-book", p.Name, addr))
				}
			}
			for _, addr := range p.Match.DestinationAddresses {
				if !policyMatchAddressTokenRecognized(addr, policyAddrRefs) {
					warnings = append(warnings, fmt.Sprintf(
						"policy %q: destination-address %q not in address-book", p.Name, addr))
				}
			}
			// An undefined `match application` reference is no longer
			// warned here: validatePolicyMatchApplicationsStrict (#3144)
			// hard-rejects it at commit and emits the warning on the
			// tolerant load / peer-sync path. Resolving it here too (with a
			// narrower 24-entry builtin list) produced a duplicate warning
			// and a false positive for predefined apps outside that list
			// (e.g. junos-pingv6, junos-tcp-any).
		}
	}

	// Source/destination/static NAT undefined-zone references are no
	// longer warned here: validateNATUndefinedZoneStrict
	// (#15001/#16008) hard-rejects them at commit and emits the warning
	// on the tolerant load / peer-sync path. Keeping a warn-only loop
	// would duplicate the tolerant warning.
	// Destination NAT undefined from-zone: validateNATUndefinedZoneStrict
	// (#15001) — see the source-NAT note above.

	// Validate screen references in zones
	for name, zone := range cfg.Security.Zones {
		if zone == nil { // #3494: tolerant/HA-sync path may carry a nil zone value
			continue
		}
		if zone.ScreenProfile != "" {
			if _, ok := cfg.Security.Screen[zone.ScreenProfile]; !ok {
				warnings = append(warnings, fmt.Sprintf(
					"zone %q: screen profile %q not defined", name, zone.ScreenProfile))
			}
		}
	}

	// #3226 / #3362 / #6515 / #6640: host-inbound stanza advisories are
	// centralized in compiler_validate_warn_host_inbound.go. Managed multicast
	// admission is a strict/tolerant compile gate in compiler_tailgates.go.
	// Keep these warnings at the original ValidateConfig position to preserve
	// their ordering among the other structural diagnostics.
	warnings = append(warnings, validateHostInboundStanzaWarnings(cfg)...)

	// Validate address-book entries have valid CIDR or IP formats
	if ab := cfg.Security.AddressBook; ab != nil {
		for name, entry := range ab.Addresses {
			if entry == nil { // #3494: tolerant/HA-sync path may carry a nil address
				continue
			}
			if len(entry.UnimplementedForms) > 0 {
				// #9524/#11508/#15673: an unsupported/unknown value form,
				// with OR without a prefix. Name the form on both sole and
				// mixed entries so the tolerant path never reduces to the
				// generic "no usable prefix" warning.
				warnings = append(warnings, fmt.Sprintf(
					"address-book %q: %s is not implemented, so this entry resolves to no usable address (its prefix %q alone would under-cover what it names)",
					name, strings.Join(entry.UnimplementedForms, ", "), entry.Value))
				continue
			}
			if entry.OversizedRange != "" {
				warnings = append(warnings, fmt.Sprintf(
					"address-book %q: range-address %s, so this entry resolves to no usable address", name, entry.OversizedRange))
				continue
			}
			if entry.isUntaintedDNSOnly() {
				usable := entry.UsableValues()
				if len(usable) == 0 {
					switch {
					case entry.DNSLookupFailed:
						warnings = append(warnings, fmt.Sprintf(
							"address-book %q: dns-name %q lookup failed and no last-good address is available (never resolved or max-stale age expired); it will match nothing until DNS resolves",
							name, entry.DNSName))
					case entry.HasSuccessfulFamilyEmptyDNS():
						warnings = append(warnings, fmt.Sprintf(
							"address-book %q: dns-name %q resolved successfully but returned no usable addresses for %q; it will match nothing until DNS returns a usable address",
							name, entry.DNSName, entry.DNSFamily))
					case entry.HasSuccessfulEmptyDNS():
						warnings = append(warnings, fmt.Sprintf(
							"address-book %q: dns-name %q resolved authoritatively to no addresses (NXDOMAIN/NODATA); it will match nothing until DNS returns an address",
							name, entry.DNSName))
					default:
						warnings = append(warnings, fmt.Sprintf(
							"address-book %q: dns-name %q currently resolves to no addresses; it will match nothing until DNS resolves", name, entry.DNSName))
					}
					continue
				}
				if entry.DNSLookupFailed {
					warnings = append(warnings, fmt.Sprintf(
						"address-book %q: dns-name %q lookup failed; retaining stale last-good addresses (%s) until DNS resolves or max-stale age (%s) expires",
						name, entry.DNSName, strings.Join(usable, ", "), DNSMaxStaleAge))
					continue
				}
			}
			if entry.Value == "" && len(entry.ExpandedPrefixes) == 0 && entry.DNSName == "" {
				warnings = append(warnings, fmt.Sprintf(
					"address-book %q: no usable prefix configured; it will match nothing", name))
				continue
			}
			if len(entry.UsableValues()) == 0 {
				warnings = append(warnings, fmt.Sprintf(
					"address-book %q: no usable prefix configured; it will match nothing", name))
				continue
			}
			if entry.DNSName != "" || len(entry.ExpandedPrefixes) > 0 {
				continue
			}
			if _, _, err := net.ParseCIDR(entry.Value); err != nil {
				if net.ParseIP(entry.Value) == nil {
					warnings = append(warnings, fmt.Sprintf(
						"address-book %q: invalid address %q", name, entry.Value))
				}
			}
		}
		// Validate address-set members reference valid entries
		for setName, as := range ab.AddressSets {
			if as == nil { // #3494: tolerant/HA-sync path may carry a nil address-set
				continue
			}
			for _, m := range as.Addresses {
				if !addrs[m] {
					warnings = append(warnings, fmt.Sprintf(
						"address-set %q: member %q not in address-book", setName, m))
				}
			}
			for _, m := range as.AddressSets {
				if !addrs[m] {
					warnings = append(warnings, fmt.Sprintf(
						"address-set %q: nested set %q not in address-book", setName, m))
				}
			}
		}
	}

	// Validate static route destinations are valid CIDR
	for _, sr := range cfg.RoutingOptions.StaticRoutes {
		if sr == nil { // #3494: tolerant/HA-sync path may carry a nil static route
			continue
		}
		if sr.Destination != "" {
			if _, _, err := net.ParseCIDR(sr.Destination); err != nil {
				warnings = append(warnings, fmt.Sprintf(
					"static route: invalid destination %q", sr.Destination))
			}
		}
	}

	// #11327: a configured static route with no forwarding/leak/terminal
	// disposition is accepted by Junos syntax but installs nothing. Warn on
	// both commit and tolerant-load paths; the shared exclusion predicate
	// keeps it out of the helper FIB so it cannot shadow a less-specific route.
	warnZeroDisposition := func(scope string, routes []*StaticRoute) {
		for _, sr := range routes {
			if sr == nil {
				continue
			}
			hasDisposition := staticRouteHasDisposition(sr)
			if !hasDisposition {
				alreadyRecorded := false
				for _, destination := range sr.noDispositionAliases {
					if destination == sr.Destination {
						alreadyRecorded = true
						break
					}
				}
				if !alreadyRecorded {
					warnings = append(warnings, fmt.Sprintf(
						"%s %q has no forwarding disposition (no next-hop, next-table, discard, or reject) and will not be installed (#11327)",
						scope, sr.Destination))
				}
			}
			for _, destination := range sr.noDispositionAliases {
				warnings = append(warnings, fmt.Sprintf(
					"%s %q has no forwarding disposition (no next-hop, next-table, discard, or reject) and will not be installed (#11327)",
					scope, destination))
			}
		}
	}
	warnZeroDisposition("static route", cfg.RoutingOptions.StaticRoutes)
	warnZeroDisposition("inet6 static route", cfg.RoutingOptions.Inet6StaticRoutes)
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instances %s static route", ri.Name)
		warnZeroDisposition(scope, ri.StaticRoutes)
		warnZeroDisposition(fmt.Sprintf("routing-instances %s inet6 static route", ri.Name), ri.Inet6StaticRoutes)
	}

	// Source/destination-NAT pool REFERENCES (`then ... pool <name>` naming a
	// pool not defined under `security nat source/destination pool`) are
	// validated by the strict commit gate validateNATPoolReferencesStrict
	// (#5626): hard-reject on commit / commit-check, downgraded to a warning on
	// the tolerant load / peer-sync path (opts.lenientDestNATAddresses). The
	// strict gate subsumes the warn-only loop that previously lived here (it
	// would otherwise emit a duplicate warning alongside the downgraded gate
	// warning on the lenient path). The snapshot builders independently fail
	// closed for a dangling pool (SNAT marks the rule unusable, DNAT drops it),
	// so a leniently-loaded config referencing an undefined pool installs
	// nothing rather than mis-translating.

	// Zone interface references (`security zones security-zone <z> interfaces
	// <if>` naming an interface not defined under `interfaces`) are validated by
	// the strict commit gate validateZoneInterfaceDefinedStrict (ps-review-002
	// F6, #4515): hard-reject on commit / commit-check, downgraded to a warning
	// on the tolerant load / peer-sync path. The strict gate subsumes the
	// warn-only loop that previously lived here (it would otherwise emit a
	// duplicate warning alongside the downgraded gate warning on the lenient
	// path). Its reference set is the GENEROUS zoneReferenceableInterfaceBases
	// union (lo0 + IPsec secure-tunnel bases + every configured interface), so it
	// does NOT false-reject a daemon-materialized dynamic-interface reference.
	//
	// configuredIfaces (the naive cfg.Interfaces.Interfaces set) is retained for
	// the routing-instance interface warn below, which stays warn-only.
	configuredIfaces := make(map[string]bool)
	for name := range cfg.Interfaces.Interfaces {
		configuredIfaces[name] = true
	}

	// Validate scheduler references in policies
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil { // #3494: tolerant/HA-sync path may carry a nil zone-pair set
			continue
		}
		for _, p := range zpp.Policies {
			if p == nil { // #3494: tolerant/HA-sync path may carry a nil rule
				continue
			}
			if p.SchedulerName != "" {
				if _, ok := cfg.Schedulers[p.SchedulerName]; !ok {
					warnings = append(warnings, fmt.Sprintf(
						"policy %q: scheduler %q not defined", p.Name, p.SchedulerName))
				}
			}
		}
	}
	for _, p := range cfg.Security.GlobalPolicies {
		if p == nil { // #3494: tolerant/HA-sync path may carry a nil global rule
			continue
		}
		if p.SchedulerName != "" {
			if _, ok := cfg.Schedulers[p.SchedulerName]; !ok {
				warnings = append(warnings, fmt.Sprintf(
					"global policy %q: scheduler %q not defined", p.Name, p.SchedulerName))
			}
		}
	}

	// #3860: warn when a scheduler defines no effective window. Post-#3849/
	// #3858 the runtime evaluator (pkg/scheduler.isWithinWindow) fail-closes
	// such a scheduler to INACTIVE — an absent window is never treated as
	// always-on. That direction is safe (the config is degenerate), but an
	// operator migrating a config that relied on the old always-on bug loses
	// enforcement silently. Surface the flip at commit. A scheduler carrying
	// any time-of-day window (daily/weekday arm or all-day) or a start/stop
	// calendar range is well-formed and does NOT warn. Iterate by sorted name
	// so warnings are deterministic across commits (map iteration is
	// randomized).
	schedNames := make([]string, 0, len(cfg.Schedulers))
	for name := range cfg.Schedulers {
		schedNames = append(schedNames, name)
	}
	sort.Strings(schedNames)
	for _, name := range schedNames {
		sched := cfg.Schedulers[name]
		if sched == nil {
			continue
		}
		// #10006/#11089: start==stop is a degenerate zero window and the
		// runtime treats it as never-active (Junos parity — an empty
		// [start, stop) range matches nothing). Surface that surprising
		// dead arm at commit and point operators to the matching explicit
		// form. (Pre-#11089 the runtime fell into the wraparound branch and
		// permitted 24/7; any config relying on that shorthand must adopt
		// the explicit always-active arm.)
		if alwaysForm, ok := schedulerEqualTimeWindowForm(sched); ok {
			warnings = append(warnings, fmt.Sprintf(
				"scheduler %q has start-time == stop-time; equal bounds match "+
					"nothing (use `%s` for the explicit always-active form)", name, alwaysForm))
		}
		if schedulerHasEffectiveWindow(sched) {
			continue
		}
		warnings = append(warnings, fmt.Sprintf(
			"scheduler %q defines no time window; policies bound to it will "+
				"be INACTIVE (use `daily all-day` for always-on)", name))
	}

	// Validate routing-instance interface references
	for _, ri := range cfg.RoutingInstances {
		if ri == nil { // #3494: tolerant/HA-sync path may carry a nil routing-instance
			continue
		}
		for _, ifName := range ri.Interfaces {
			// #9821: a member naming a declared interface IS that interface
			// even when dotted (#8994 precedence) — resolve the base through
			// the split instead of cutting at the first dot.
			base := cfg.SplitInterfaceUnitRef(ifName).Base
			if !configuredIfaces[base] {
				warnings = append(warnings, fmt.Sprintf(
					"routing-instance %q: interface %q not in interfaces config",
					ri.Name, ifName))
			}
		}
	}

	// Firewall filter references on interfaces (and lo0) are validated by the
	// strict commit gate validateFirewallFilterReferencesStrict (#3296):
	// hard-reject on commit / commit-check, downgraded to a warning on the
	// tolerant load / peer-sync path. The strict gate fully subsumes the
	// warn-only loop that previously lived here (it would otherwise emit a
	// duplicate warning alongside the downgraded gate warning on the lenient
	// path).

	// Validate chassis cluster fabric config
	if cc := cfg.Chassis.Cluster; cc != nil {
		// fabric1-interface without fabric1-peer-address (or vice versa) is incomplete
		if (cc.Fabric1Interface != "") != (cc.Fabric1PeerAddress != "") {
			warnings = append(warnings, "chassis cluster: fabric1-interface and fabric1-peer-address must both be set for dual-fabric")
		}
		// Check fabric interfaces are defined in interface config
		for _, pair := range [][2]string{
			{cc.FabricInterface, "fabric-interface"},
			{cc.Fabric1Interface, "fabric1-interface"},
		} {
			ifName, label := pair[0], pair[1]
			if ifName != "" {
				if _, ok := cfg.Interfaces.Interfaces[ifName]; !ok {
					warnings = append(warnings, fmt.Sprintf(
						"chassis cluster %s %q: interface not defined", label, ifName))
				}
			}
		}
		// Check control interface is defined
		if cc.ControlInterface != "" {
			if _, ok := cfg.Interfaces.Interfaces[cc.ControlInterface]; !ok {
				warnings = append(warnings, fmt.Sprintf(
					"chassis cluster control-interface %q: interface not defined", cc.ControlInterface))
			}
		}
		// Check fabric member interfaces don't overlap between fab0 and fab1
		if cc.FabricInterface != "" && cc.Fabric1Interface != "" {
			fab0Members := make(map[string]bool)
			if f0 := cfg.Interfaces.Interfaces[cc.FabricInterface]; f0 != nil {
				for _, m := range f0.FabricMembers {
					fab0Members[m] = true
				}
			}
			if f1 := cfg.Interfaces.Interfaces[cc.Fabric1Interface]; f1 != nil {
				for _, m := range f1.FabricMembers {
					if fab0Members[m] {
						warnings = append(warnings, fmt.Sprintf(
							"chassis cluster: fabric member %q shared between %s and %s",
							m, cc.FabricInterface, cc.Fabric1Interface))
					}
				}
			}
		}
	}

	// Validate strict-vip-ownership requires VRRP (incompatible with no-reth-vrrp / private-rg-election)
	if cc := cfg.Chassis.Cluster; cc != nil && !cc.UsesRethVRRP() {
		for _, rg := range cc.RedundancyGroups {
			if rg == nil { // #3494: tolerant/HA-sync path may carry a nil redundancy-group
				continue
			}
			if rg.StrictVIPOwnership {
				warnings = append(warnings, fmt.Sprintf(
					"redundancy-group %d: strict-vip-ownership incompatible with no-reth-vrrp (no VRRP instances to gate on)", rg.ID))
			}
		}
	}

	// Warn if no-reth-vrrp set explicitly — redundant since private-rg-election is now default
	if cc := cfg.Chassis.Cluster; cc != nil && cc.RethOwnershipMode() == RethPrivateRG && cc.NoRethVRRP {
		warnings = append(warnings, "chassis cluster: no-reth-vrrp is redundant (private-rg-election is the default)")
	}

	if cfg.System.PersistGroupsInheritance {
		warnings = append(warnings, "system commit persist-groups-inheritance configured but group inheritance persistence is not implemented")
	}

	// #2008 H13 Stage 1: the leaf is now typed (schema + field) instead of
	// being silently dropped, but the idle-yield dataplane runtime is not
	// implemented — the userspace AF_XDP workers busy-poll. Warn so the
	// operator knows the knob is accepted but currently has no effect.
	if cfg.ForwardingOptions.AllowDataplaneSleep {
		warnings = append(warnings, "forwarding-options allow-dataplane-sleep configured but is accepted-only — the userspace dataplane workers busy-poll and idle-yield is not yet implemented")
	}

	// #8797: `forwarding-options family inet6 mode`. The value is recorded and
	// rendered by `show forwarding-options`, and it drives NOTHING — grep for
	// FamilyInet6Mode finds the compiler that sets it and two show renderers
	// that print it, and the dataplane has no packet-mode path at all.
	//
	// `flow-based` is therefore an accurate description of what xpf does and is
	// not worth a warning. `packet-based` is a request the dataplane cannot
	// honour: it is a flow-based firewall, sessions and conntrack all the way
	// down. Warn rather than reject, matching allow-dataplane-sleep above and
	// `interface-specific` — refusing it would fail a commit that is valid
	// Junos and that xpf will simply keep serving flow-based.
	//
	// Before #8797 this could not fire at all: the compiler looked for the
	// nested `family { inet6 { ... } }` shape while `family` is a compoundKey
	// container, so every spelling an operator produces — flat `set` included —
	// left the field empty, and an accepted-but-unenforced knob was also an
	// unrecorded one.
	if m := cfg.ForwardingOptions.FamilyInet6Mode; m != "" && m != "flow-based" {
		warnings = append(warnings, "forwarding-options family inet6 mode "+m+
			" configured but is accepted-only — the userspace dataplane is flow-based "+
			"and has no packet-mode forwarding path, so IPv6 continues to be "+
			"session-forwarded regardless of this setting")
	}

	// #15753: no-syn-check-in-tunnel, rst-invalidate-session and
	// no-sequence-check are now enforced (snapshot -> Rust), so the
	// #2078 accepted-only advisory for tcp-session is removed.

	// #11061 R3: the rolling-upgrade compatibility knob is a BOUNDED window,
	// not a steady state. While set, absent-stamp fabric arrivals on an RI
	// node fall back to legacy MAIN handling — no tenant identity, no
	// quarantine. Warn at every commit so the knob cannot silently persist
	// past the upgrade window (all peers emitting zone-encoded stamps).
	if cfg.Security.Flow.AllowUnstampedFabricIngress {
		warnings = append(warnings,
			"security flow allow-unstamped-fabric-ingress configured — rolling-upgrade window only: unstamped fabric arrivals bypass routing-instance tenant isolation via legacy MAIN handling; remove once all peers emit zone-encoded stamps (#11061)")
	}

	// #16023: require-authenticated without any authenticated fabric link
	// drops every stamp (fail-closed by design) — surface it so an operator
	// who set the requirement but forgot the attestation sees why punts die.
	if cfg.Security.Flow.RequireAuthenticatedFabricStamps {
		cc := cfg.Chassis.Cluster
		authenticated := cc != nil && ((cc.FabricInterface != "" && cc.FabricLinkAuthenticated) || (cc.Fabric1Interface != "" && cc.Fabric1LinkAuthenticated))
		if !authenticated {
			warnings = append(warnings,
				"security flow require-authenticated-fabric-stamps configured but no fabric link is attested link-authenticated (chassis cluster fabric-interface-authenticated / fabric1-interface-authenticated) — every V1/V2 fabric stamp will drop as invalid until a fabric link is attested (#16023)")
		}
	}

	// #4233/#4234: `security policies policy-rematch [extensive]` is typed and
	// recorded (compiler_security_policy.go). The Junos-DEFAULT deletion-clear
	// ships (#4234): a session admitted by a policy that a commit DELETES is
	// invalidated immediately at commit (daemon_apply.go →
	// clearSessionsForDeletedPolicies), independent of this knob. The
	// modified-policy re-evaluation ALSO now ships when policy-rematch is set
	// (clearSessionsForModifiedPolicies): a session admitted by a policy whose
	// MATCH or ACTION later changed is dropped at commit so the tightened policy
	// re-evaluates live traffic. What remains unenforced is `extensive`: Junos
	// re-evaluates even sessions of an UNCHANGED policy when a referenced
	// address-book / application object changes.
	//
	// #8993: `extensive` NOW SHIPS TOO, so its advisory is gone the same way
	// the plain knob's went when its core landed. changedPolicyRuntimeIDs
	// gained a third arm comparing the RESOLVED form of each policy
	// (dpuserspace.PolicyResolvedFingerprints) rather than its match/action
	// text, so tightening an address-set or redefining an address or
	// application re-evaluates the sessions of every policy that references it,
	// even though no policy's own text moved.
	//
	// NO ADVISORY IS EMITTED FOR EITHER KNOB NOW. Leaving the old one would
	// tell an operator a capability is missing when it exists -- the failure
	// this campaign catalogued on #8942 -- and would do it in operator-facing
	// text rather than in a comment.

	// #4231 (fable-167 P-3): five `security flow` knobs are now typed +
	// committed (schema leaves + compileFlow) but the userspace AF_XDP
	// dataplane enforces none of them today. Mirror the #2078 tcp-session
	// accepted-only doctrine: warn so an operator who sets one is not silently
	// misled into believing it has runtime effect. sync-icmp-session gets its
	// own, distinct line because it is a no-op for a DIFFERENT reason than the
	// other four: xpf ALREADY syncs ICMP sessions to the HA peer
	// UNCONDITIONALLY — the session-sync path is protocol-agnostic at every
	// layer (publish_shared_session / snapshot_all_sessions_export in
	// userspace-dp; the Go pkg/cluster wire has no protocol filter), so the
	// Junos opt-in knob has nothing to turn on. The two duration knobs
	// (route-change-timeout, multicast-session-lifetime) are "present" when > 0
	// (0 = unset / disabled, no behavior to warn about); the toggles warn on
	// presence.
	{
		flow := cfg.Security.Flow
		var flowUnenforced []string
		if flow.RouteChangeTimeout > 0 {
			flowUnenforced = append(flowUnenforced, "route-change-timeout")
		}
		if flow.ForceIPReassembly {
			flowUnenforced = append(flowUnenforced, "force-ip-reassembly")
		}
		if flow.MulticastSessionLifetime > 0 {
			flowUnenforced = append(flowUnenforced, "multicast-session-lifetime")
		}
		if flow.PreserveIncomingFragmentSize {
			flowUnenforced = append(flowUnenforced, "preserve-incoming-fragment-size")
		}
		if len(flowUnenforced) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"security flow %s configured but accepted-only — the userspace dataplane does not enforce these knobs (config-only parity, #4231)",
				strings.Join(flowUnenforced, ", ")))
		}
		if flow.SyncICMPSession {
			warnings = append(warnings,
				"security flow sync-icmp-session configured but has no effect — xpf syncs ICMP sessions to the HA peer UNCONDITIONALLY (the session-sync path is protocol-agnostic), so this Junos opt-in knob is a no-op: ICMP session sync is already always on and cannot be turned off (config-only parity, #4231)")
		}
		// #7188 cut 1 made this knob DO something, and this advisory had to
		// change with it. Until then the text said the flag "reaches
		// ForwardingState.gre_acceleration and stops there" — accurate when
		// written for #5804, and FALSE from the moment transit GRE started
		// resolving a discriminator-keyed session flow
		// (poll_stages.rs, gre_keyed_session_flow).
		//
		// It is still not the whole feature, and the remaining gap is the
		// reason this stays a warning rather than disappearing:
		// build_synced_session_key (userspace-dp session_sync.rs) constructs a
		// peer-synced SessionKey with `discriminator: Default::default()`, so a
		// keyed GRE session that is independent on the active node ALIASES on
		// the standby. #7188's acceptance requires such sessions be WITHHELD
		// from sync on a peer without the capability, explicitly "not
		// downgraded" — and a zeroed discriminator is exactly the downgrade.
		//
		// So the honest operator statement is neither "no effect" nor "in
		// force": locally keyed, not yet keyed across a failover.
		if flow.GREPerformanceAcceleration {
			warnings = append(warnings,
				"security flow gre-performance-acceleration configured and PARTIALLY in force — "+
					"transit GRE sessions are keyed on the RFC 2890 tunnel discriminator on this "+
					"node (#7188), so distinct keys between the same outer endpoints no longer "+
					"share one session locally. HA session sync does NOT carry the discriminator: "+
					"a synced session arrives at the peer with a zero discriminator, so per-tunnel "+
					"identity does NOT survive a failover and the tunnels alias on the standby. "+
					"Do not rely on per-tunnel policy/NAT/counter/timeout separation across an HA "+
					"event (#7188). The same now applies to PPTP: a GRE version-1 data packet is "+
					"keyed on the call association this node learned from the TCP/1723 control "+
					"channel (#7699), so two simultaneous calls between the same endpoints no "+
					"longer alias locally — but a call already up before this node started, or "+
					"one whose Outgoing-Call-Reply it did not see, has no association and stays "+
					"unkeyed, and the association is not carried across a failover either")
		}
	}

	// #4299 (fable-167 V-3): `security ipsec vpn <v> vpn-monitor` is typed +
	// captured (schema leaf + compileIPsec) but xpf does not implement its
	// ICMP-probe tunnel-liveness monitoring or st0 interface-state coupling.
	// Mirror the #2078/#4231 accepted-only doctrine: warn so an operator who
	// configures it is not silently misled into believing the tunnel is being
	// probed. IKE-layer DPD (dead-peer-detection, #3994) IS enforced and is a
	// partial substitute for peer liveness, but not for vpn-monitor's
	// interface-state coupling. Full enforcement is a monitoring follow-up.
	{
		var monVPNs []string
		for name := range cfg.Security.IPsec.VPNs {
			if vpn := cfg.Security.IPsec.VPNs[name]; vpn != nil && vpn.VPNMonitor {
				monVPNs = append(monVPNs, name)
			}
		}
		if len(monVPNs) > 0 {
			sort.Strings(monVPNs)
			warnings = append(warnings, fmt.Sprintf(
				"security ipsec vpn %s vpn-monitor configured but accepted-only "+
					"— xpf does not implement vpn-monitor ICMP-probe liveness or "+
					"st0 interface-state coupling; configure ike gateway "+
					"dead-peer-detection for IKE-layer peer liveness "+
					"(config-only parity, #4299)",
				strings.Join(monVPNs, ", ")))
		}
	}

	// #15752 (G18-01): `security pki` is captured (compiler_security_pki.go)
	// but xpf implements no CA enrollment (SCEP/CMPv2), local-certificate
	// generation/load, or CRL/OCSP lifecycle, and no request/show/clear
	// security pki operational surface. Warn accepted-only so the stanza
	// is not silently believed to provision the certificates that gateway
	// local-certificate renders into swanctl certs = (files are
	// operator-provisioned under the swanctl x509 directories).
	if cfg.Security.PKI != nil && len(cfg.Security.PKI.CAProfiles) > 0 {
		var pkiNames []string
		for name := range cfg.Security.PKI.CAProfiles {
			pkiNames = append(pkiNames, name)
		}
		sort.Strings(pkiNames)
		warnings = append(warnings, fmt.Sprintf(
			"security pki ca-profile %s configured but accepted-only "+
				"— xpf does not implement PKI enrollment (SCEP/CMPv2), "+
				"local-certificate lifecycle, or CRL/OCSP checking; "+
				"provision certificate/key files under the swanctl x509 "+
				"directories directly (config-only parity, #15752)",
			strings.Join(pkiNames, ", ")))
	}
	// #15752: a gateway/policy local-certificate names a file strongSwan
	// loads from its x509 directory; with no PKI lifecycle in xpf the name
	// is accepted-only as an object reference — warn when any cert is
	// configured so the dangling-reference risk is operator-visible.
	{
		var certRefs []string
		for name, gw := range cfg.Security.IPsec.Gateways {
			if gw != nil && gw.LocalCertificate != "" {
				certRefs = append(certRefs, name+"="+gw.LocalCertificate)
			}
		}
		for name, pol := range cfg.Security.IPsec.IKEPolicies {
			if pol != nil && pol.LocalCertificate != "" {
				certRefs = append(certRefs, "policy:"+name+"="+pol.LocalCertificate)
			}
		}
		if len(certRefs) > 0 {
			sort.Strings(certRefs)
			warnings = append(warnings, fmt.Sprintf(
				"local-certificate %s configured but accepted-only as a PKI "+
					"object reference — xpf has no security pki lifecycle; "+
					"the named certificate file must exist under the swanctl "+
					"x509 directory or IKE pubkey authentication fails (#15752)",
				strings.Join(certRefs, ", ")))
		}
	}

	// #4313: `security ipsec proposal <p> lifetime-kilobytes <kb>` is now typed
	// + captured (schema leaf + compileIPsec) so the closed-world flip on the
	// Phase-2 proposal is leaf-complete, but the ESP child SA is not yet
	// programmed with a volume-based rekey threshold (the renderer emits only
	// rekey_time, not rekey_bytes). Mirror the #2078/#4231 accepted-only
	// doctrine: warn so an operator who sets a volume rekey is not silently
	// misled into believing the SA rekeys on bytes. Full enforcement is a
	// renderer + dataplane follow-up.
	{
		var lkbProps []string
		for name := range cfg.Security.IPsec.Proposals {
			if p := cfg.Security.IPsec.Proposals[name]; p != nil && p.LifetimeKilobytes > 0 {
				lkbProps = append(lkbProps, name)
			}
		}
		if len(lkbProps) > 0 {
			sort.Strings(lkbProps)
			warnings = append(warnings, fmt.Sprintf(
				"security ipsec proposal %s lifetime-kilobytes configured but "+
					"accepted-only — xpf does not program a volume-based (byte) "+
					"rekey threshold; the SA rekeys on lifetime-seconds only "+
					"(config-only parity, #4313)",
				strings.Join(lkbProps, ", ")))
		}
	}

	// #4291 (fable-167 N-2): the NAT `port-overloading` knobs are now typed +
	// committed (schema leaves + compileNAT) but the userspace AF_XDP SNAT
	// allocator enforces neither. `security nat source interface port-overloading
	// off` disables source-port reuse across destinations (a src-port-uniqueness
	// hardening posture) — xpf's allocator always overloads source ports, so
	// `off` hardens NOTHING. `port-overloading-factor <n>` scales the concurrent
	// translations per pool address — xpf has no factor-scaled port budget.
	// Mirror the #2078/#4231 accepted-only doctrine: warn so an operator is not
	// silently misled into believing `off` is a real control. Full enforcement is
	// a userspace-dp SNAT-allocator follow-up.
	{
		var poParts []string
		if cfg.Security.NAT.SourceInterfacePortOverloadingOff {
			poParts = append(poParts, "interface port-overloading off")
		}
		var poFactorPools []string
		for _, name := range sortedPoolNames(cfg.Security.NAT.SourcePools) {
			if p := cfg.Security.NAT.SourcePools[name]; p != nil && p.PortOverloadingFactor > 0 {
				poFactorPools = append(poFactorPools, name)
			}
		}
		if len(poFactorPools) > 0 {
			poParts = append(poParts, fmt.Sprintf("pool %s port-overloading-factor", strings.Join(poFactorPools, ", ")))
		}
		if len(poParts) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"security nat source %s configured but accepted-only — the "+
					"userspace dataplane always overloads source ports, so "+
					"port-overloading off hardens nothing and "+
					"port-overloading-factor has no effect (config-only parity, "+
					"#4291)",
				strings.Join(poParts, " / ")))
		}
	}

	// #15675: `port no-random-allocation` is accepted + recorded but the
	// SNAT allocator always seeds a random offset, so sequential
	// allocation is not enforced. Mirror the accepted-only doctrine:
	// warn so the operator is not misled into believing ports allocate
	// sequentially.
	{
		var nrPools []string
		for _, name := range sortedPoolNames(cfg.Security.NAT.SourcePools) {
			if p := cfg.Security.NAT.SourcePools[name]; p != nil && p.PortNoRandomAllocationAuthored {
				nrPools = append(nrPools, name)
			}
		}
		if len(nrPools) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"security nat source pool %s: `port no-random-allocation` configured but accepted-only \u2014 the userspace dataplane seeds a random port offset, so sequential allocation is not enforced (#15675)",
				strings.Join(nrPools, ", ")))
		}
	}

	// #4292 (fable-167 N-3): NAT translation-TARGET routing-instance is now typed
	// + recorded (compileNAT) but not enforced. `then static-nat {inet|prefix
	// <ip>} routing-instance <ri>` and a source / destination NAT pool
	// `routing-instance <ri>` would place the TRANSLATED packet in a different
	// routing table (cross-VRF NAT) — distinct from the #3096 from/to SCOPE
	// routing-instance, which IS enforced. The dataplane does not route the
	// post-translation packet against a non-ingress table, so the target RI is
	// dropped. Mirror the #2078/#4231 accepted-only doctrine: warn so the dropped
	// target is operator-visible. Full enforcement is a cross-VRF-NAT userspace-dp
	// follow-up.
	{
		targetRISeen := make(map[string]bool)
		var targetRIParts []string
		addRI := func(part string) {
			if !targetRISeen[part] {
				targetRISeen[part] = true
				targetRIParts = append(targetRIParts, part)
			}
		}
		for _, rs := range cfg.Security.NAT.Static {
			if rs == nil {
				continue
			}
			for _, rule := range rs.Rules {
				if rule != nil && rule.ThenRoutingInstance != "" {
					addRI(fmt.Sprintf("static rule-set %q rule %q then static-nat routing-instance %q", rs.Name, rule.Name, rule.ThenRoutingInstance))
				}
			}
		}
		for _, name := range sortedPoolNames(cfg.Security.NAT.SourcePools) {
			if p := cfg.Security.NAT.SourcePools[name]; p != nil && p.RoutingInstance != "" {
				addRI(fmt.Sprintf("source pool %q routing-instance %q", name, p.RoutingInstance))
			}
		}
		if cfg.Security.NAT.Destination != nil {
			for _, name := range sortedPoolNames(cfg.Security.NAT.Destination.Pools) {
				if p := cfg.Security.NAT.Destination.Pools[name]; p != nil && p.RoutingInstance != "" {
					addRI(fmt.Sprintf("destination pool %q routing-instance %q", name, p.RoutingInstance))
				}
			}
		}
		if len(targetRIParts) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"security nat translation-target routing-instance configured but "+
					"accepted-only — the userspace dataplane routes the "+
					"post-translation packet against the ingress / default "+
					"routing instance, so the target routing-instance is not "+
					"applied (%s) (config-only parity, #4292)",
				strings.Join(targetRIParts, "; ")))
		}
	}

	// #4559 (ps-034 M-01): deterministic CGNAT `port deterministic block-size
	// <n> host address <cidr>`. Both the IPv4-subscriber path (mode 1) and the
	// IPv6-subscriber / NAPT64 path (mode 2) are now ENFORCED on the userspace
	// dataplane: mode 1 via the source-NAT snapshot + allocate_deterministic_v4,
	// mode 2 via the NAT64 forward path (buildNAT64Snapshots carries the block /
	// host params; nat64.rs allocate_source → allocate_deterministic_v6 maps each
	// IPv6 subscriber to a fixed external IPv4 + port block). What REMAINS
	// deferred (and keeps the advisory) is a deterministic pool that the
	// dataplane cannot map: an IPv4 /0 host (2^32 subscribers exceed the
	// 32-bit deterministic host count — #15275; the strict gate rejects it,
	// this is the tolerant-load fallback), an IPv6 host of an UNSUPPORTED
	// subscriber-prefix length (only /32 and /64 map to a 32-bit subscriber
	// word), an IPv6-host
	// pool NOT referenced by any `security nat nat64` rule-set (a plain
	// source-NAT rule cannot translate a v6 subscriber to a v4 pool), or a host
	// address that no longer parses. Warn ONLY for those so the operator is not
	// silently misled, mirroring the #4291/#4292 accepted-only doctrine.
	{
		var detPools []string
		for _, name := range sortedPoolNames(cfg.Security.NAT.SourcePools) {
			p := cfg.Security.NAT.SourcePools[name]
			if p == nil || p.Deterministic == nil {
				continue
			}
			// Enforced: an IPv4 host CIDR (mode 1) OR an IPv6 host referenced by a
			// NAT64 rule-set with a supported /32 or /64 prefix (mode 2). Anything
			// else still falls back to round-robin, so it keeps the advisory.
			if deterministicIPv4Enforced(p.Deterministic) {
				continue
			}
			if deterministicNAPT64Enforced(cfg, name, p.Deterministic) {
				continue
			}
			detPools = append(detPools, name)
		}
		if len(detPools) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"security nat source pool %s: `port deterministic block-size` is "+
					"accepted but NOT enforced by the userspace dataplane "+
					"(round-robin/sticky SNAT is used instead). IPv4-subscriber "+
					"deterministic CGNAT (mode 1) and IPv6/NAPT64 (mode 2, a /32 or "+
					"/64 host referenced by a `security nat nat64` rule-set) ARE "+
					"enforced; this pool is neither (an IPv4 /0 host, an unsupported IPv6 prefix length, "+
					"not referenced by a nat64 rule-set, or an unparseable host "+
					"address) (#4559)",
				strings.Join(detPools, ", ")))
		}
	}

	// #4232 (fable-167 P-4a): a `security alg <proto>` stanza whose proto is
	// not one of the four the dataplane wires (dns/ftp/sip/tftp) was silently
	// dropped. Warn so the operator knows the stanza is accepted-but-inert
	// (e.g. h323, msrpc) rather than silently enforced. Dedup across repeated
	// `security {}` blocks (compileALG runs per security root) for a clean,
	// deterministic message.
	if protos := cfg.Security.ALG.UnsupportedProtos; len(protos) > 0 {
		seen := make(map[string]bool, len(protos))
		var uniq []string
		for _, p := range protos {
			if !seen[p] {
				seen[p] = true
				uniq = append(uniq, p)
			}
		}
		warnings = append(warnings, fmt.Sprintf(
			"security alg %s accepted but inert — the userspace dataplane implements ALG control only for dns/ftp/sip/tftp/pptp, so this stanza has no effect (#4232)",
			strings.Join(uniq, ", ")))
	}

	// #16814: Junos-valid sub-statements of the five modeled ALG classes
	// (dns doctoring, sip inactive-media-timeout, ...) are accepted but
	// not implemented. Warn so the operator knows the tuning has no
	// effect, mirroring the #4232 advisory for unmodeled classes. The
	// modeled `disable` flags are enforced and never recorded here.
	if stmts := cfg.Security.ALG.InertSubstatements; len(stmts) > 0 {
		seen := make(map[string]bool, len(stmts))
		var uniq []string
		for _, s := range stmts {
			if !seen[s] {
				seen[s] = true
				uniq = append(uniq, s)
			}
		}
		warnings = append(warnings, fmt.Sprintf(
			"security alg %s accepted but inert — xpf does not implement these ALG sub-statements, so they have no effect (#16814)",
			strings.Join(uniq, ", ")))
	}

	// #4232 (fable-167 P-4b): a DIRECT child of `policy <name>` whose keyword
	// the compiler does not read (anything but match/then/description/
	// scheduler-name) was silently dropped — a typo'd `descripton` /
	// `scheduler-nam` vanished. Report the fully-qualified policy path. Unknown
	// direct children poison tolerant loads except scalar one-edit `description`
	// typos with at most one value token and no children, and Junos apply
	// statements skipped by the policy poison gate (#12234).
	var policyUnknown []string
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil {
			continue
		}
		for _, pol := range zpp.Policies {
			if pol == nil {
				continue
			}
			for _, kw := range pol.UnknownChildren {
				policyUnknown = append(policyUnknown,
					fmt.Sprintf("%s->%s/%s `%s`", zpp.FromZone, zpp.ToZone, pol.Name, kw))
			}
		}
	}
	for _, pol := range cfg.Security.GlobalPolicies {
		if pol == nil {
			continue
		}
		for _, kw := range pol.UnknownChildren {
			policyUnknown = append(policyUnknown, fmt.Sprintf("global/%s `%s`", pol.Name, kw))
		}
	}
	if len(policyUnknown) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"security policy: unrecognized child keyword(s) accepted but dropped (probable typo — xpf reads only match/then/description/scheduler-name at the policy level; on tolerant loads every unknown child quarantines the policy except a scalar one-edit `description` typo with at most one value token and no children, or a Junos apply statement; Junos rejects unknown keywords at commit): %s (#4232)",
			strings.Join(policyUnknown, ", ")))
	}

	// #3440 H1 / #10890: `security flow aging` values still do not reach the
	// userspace session table. The Go-side conntrack GC that consumed them is
	// retired (`pkg/conntrack`, deleted in #17155), and the configured early-ageout and
	// high/low-watermark values are not wired into its admission policy.
	// #10890 adds a separate fixed 90%-of-cap policy: when a validated new
	// TCP initial SYN reaches a worker at that pressure, it sheds local
	// handshake-incomplete TCP sessions first, never established sessions.
	// Keep the advisory so operators do not mistake that fixed rule for
	// enforcement of their configured values.
	if f := cfg.Security.Flow; f.AgingEarlyAgeout > 0 || f.AgingHighWatermark > 0 || f.AgingLowWatermark > 0 {
		warnings = append(warnings,
			"security flow aging configured but accepted-only — userspace AF_XDP sheds opening/half-open TCP sessions first at a fixed 90% of each worker's max_sessions; configured early-ageout / high-watermark / low-watermark values do not control that policy (#3440/#10890)")
	}

	// #654: warn on `system processes X disable` for a process that
	// bpfrx does not actually manage. Silently accepting the knob (as
	// used to happen with e.g. `utmd disable` on vSRX) means the
	// operator gets no signal that the setting is a no-op.
	for _, proc := range cfg.System.DisabledProcesses {
		if !isKnownProcessName(proc) {
			warnings = append(warnings, fmt.Sprintf(
				"system processes %q disable: bpfrx does not manage %q; setting has no runtime effect", proc, proc))
		}
	}

	// #651: warn when archive-sites include inline `password`
	// credentials. Runtime archival shells out to `scp` with
	// `-o BatchMode=yes`, so the password is silently ignored and
	// archival can fail unless matching SSH keys are already set up.
	if cfg.System.Archival != nil {
		for _, url := range cfg.System.Archival.ArchiveSitesWithPassword {
			warnings = append(warnings, fmt.Sprintf(
				"system archival archive-sites %q: inline password is accepted but ignored — archival uses scp BatchMode and relies on SSH keys, not passwords", RedactURL(url)))
		}
	}

	// #7146: the `system syslog file <f> archive` block — files, size,
	// start-time, transfer-interval, archive-sites, world/no-world-readable —
	// is fully modeled in setSchema and implemented by NOTHING. #4303 put
	// `archive` in compileSystem's recognized-modifier skip list, so every
	// knob was read and discarded: the stanza committed clean, rendered back
	// in `show configuration`, and produced no rotation, no retention, and no
	// off-box transfer. An operator configuring log archival believed they had
	// it. Make the acceptance LOUD instead of implementing archival (which is
	// a feature: rotation, size accounting, a transfer schedule, and an scp
	// path that would then need the #4589 leading-dash treatment).
	//
	// WARN, never reject: this stanza commits today, and a hard reject would
	// fail the tolerant load / peer-sync path on a config an operator already
	// has, which is the #1960 brick-on-upgrade shape.
	//
	// Note this is NOT the `system archival configuration` advisory above:
	// that feature archives the CONFIG and does run. Keywords only — an
	// archive-sites URL can embed credentials.
	if cfg.System.Syslog != nil {
		for _, f := range cfg.System.Syslog.Files {
			if f == nil || !f.ArchiveConfigured {
				continue
			}
			knobs := ""
			if len(f.ArchiveKnobs) > 0 {
				knobs = fmt.Sprintf(" [%s]", strings.Join(f.ArchiveKnobs, " "))
			}
			warnings = append(warnings, fmt.Sprintf(
				"system syslog file %q archive%s: accepted for Junos compatibility but NOT implemented — xpf writes /var/log/%s through an rsyslog drop-in and applies no rotation, no size cap, no retention count, no start-time schedule, and no off-box transfer, so this log file is never rotated and its contents are NOT archived anywhere. The configuration is valid and this is expected, not a fault in it; rotate and collect /var/log/%s with the host's own log policy (#7146)",
				f.Name, knobs, f.Name, f.Name))
		}
	}
	// #16075: the `interactive-commands` syslog facility is accepted and
	// rendered (it maps to local7 in pkg/logging), but no code emits a
	// per-command record to it: there is no slog or syslog producer in CLI
	// dispatch. Junos uses this facility for the interactive-command audit
	// trail, so an operator who configures `interactive-commands` on any
	// syslog destination (host, file, or user) gets an empty file/collector
	// bucket and false assurance that CLI activity is audited. The commit
	// journal already records destructive verbs with principal (see
	// pkg/configstore), but non-destructive verbs (clear/test/show) are not
	// journalled there either.
	//
	// WARN, never reject: this stanza commits today, and a hard reject
	// would fail the tolerant load / peer-sync path on a config an operator
	// already has (the #1960 brick-on-upgrade shape), matching the #7146
	// archive advisory above.
	//
	// Report each distinct destination once, in deterministic order, so a
	// config naming the facility on several destinations warns once per
	// destination rather than once per selector.
	if cfg.System.Syslog != nil {
		// Facility selectors may name a comma-separated list
		// (`auth,interactive-commands` is one selector naming two
		// facilities), so membership is tested per list member, not by
		// whole-token equality.
		hasInteractive := func(facility string) bool {
			for _, name := range strings.Split(facility, ",") {
				if strings.TrimSpace(name) == "interactive-commands" {
					return true
				}
			}
			return false
		}
		var dests []string
		for _, h := range cfg.System.Syslog.Hosts {
			if h == nil {
				continue
			}
			for _, sel := range h.Facilities {
				if hasInteractive(sel.Facility) {
					dests = append(dests, fmt.Sprintf("host %s", h.Address))
					break
				}
			}
		}
		for _, f := range cfg.System.Syslog.Files {
			if f == nil {
				continue
			}
			for _, sel := range f.Selectors {
				if hasInteractive(sel.Facility) {
					dests = append(dests, fmt.Sprintf("file %s", f.Name))
					break
				}
			}
		}
		for _, u := range cfg.System.Syslog.Users {
			if u == nil {
				continue
			}
			for _, sel := range u.Selectors {
				if hasInteractive(sel.Facility) {
					dests = append(dests, fmt.Sprintf("user %s", u.User))
					break
				}
			}
		}
		sort.Strings(dests)
		for _, d := range dests {
			warnings = append(warnings, fmt.Sprintf(
				"system syslog %s interactive-commands: accepted but NOT implemented — xpf emits no per-command record to the interactive-commands facility (local7), so this destination will receive no CLI audit records. Interactive CLI activity is not audited to syslog; the commit journal records commits and destructive actions with principal, but non-destructive verbs are not journalled. Do not rely on this facility for command auditing (#16075)", d))
		}
	}

	if cfg.System.Services != nil && cfg.System.Services.DNSProxyConfigured {
		warnings = append(warnings, "system services dns dns-proxy configured but DNS proxy/forwarder runtime is not implemented")
	}

	// #1715: `system services dns` no longer selects a systemd-resolved
	// owner runtime branch. xpf owns /etc/resolv.conf directly as a
	// managed plain file and keeps resolved disabled+masked regardless of
	// this stanza. Warn so an operator who set it expecting resolved is
	// not surprised that resolved stays off.
	if cfg.System.Services != nil && cfg.System.Services.DNSEnabled {
		warnings = append(warnings, "system services dns: resolved-owner mode is not supported; xpf manages /etc/resolv.conf directly and keeps systemd-resolved disabled+masked")
	}

	if fm := cfg.Services.FlowMonitoring; fm != nil {
		// #3270: flow-dir is derived from the per-zone sampling-direction
		// (`sampling input`/`output`). With no sampling-direction configured
		// anywhere the derived flowDirection is always 0 (ingress), so the
		// exported IE 61 would be a constant — warn the operator in that case.
		hasSampling := anySamplingDirectionConfigured(cfg)
		checkExtWarning := func(kind, name string, exts []string) {
			for _, ext := range exts {
				switch ext {
				case "app-id":
					warnings = append(warnings, fmt.Sprintf(
						"flow-monitoring %s template %s: export-extension app-id configured but application data is not available in flow records", kind, name))
				case "flow-dir":
					// #3270: flowDirection (IE 61) is exported again, derived in
					// Go from the per-zone sampling-direction. It is only
					// meaningful when at least one zone has `sampling input` or
					// `sampling output`; otherwise every record reports 0.
					if !hasSampling {
						warnings = append(warnings, fmt.Sprintf(
							"flow-monitoring %s template %s: export-extension flow-dir configured but no interface has sampling input/output; flowDirection will always be 0 (ingress)", kind, name))
					}
				}
			}
		}
		if fm.Version9 != nil {
			for _, tmpl := range fm.Version9.Templates {
				if tmpl == nil { // #3494: tolerant/HA-sync path may carry a nil template
					continue
				}
				checkExtWarning("version9", tmpl.Name, tmpl.ExportExtensions)
			}
		}
		if fm.VersionIPFIX != nil {
			for _, tmpl := range fm.VersionIPFIX.Templates {
				if tmpl == nil { // #3494: tolerant/HA-sync path may carry a nil template
					continue
				}
				checkExtWarning("version-ipfix", tmpl.Name, tmpl.ExportExtensions)
			}
		}
	}

	if cos := cfg.ClassOfService; cos != nil {
		warnedClassifierLossPriority := false
		warnedPriorityLowMinShare := false
		// #4315 (fable-167 F-2): a traffic-control-profile's guaranteed-rate
		// and delay-buffer-rate are typed + stored so garbage is rejected at
		// commit, but the userspace shaper has no per-unit consumer for them
		// (there is no absolute per-unit guaranteed-rate reservation — the
		// #1614 A1 guarantee-rate is a proportional fraction, a distinct
		// mechanism). shaping-rate + scheduler-map ARE enforced (folded into
		// the bound unit). Warn once so an operator who sets guaranteed-rate /
		// delay-buffer-rate is not misled into believing they bound the
		// minimum rate or buffer. Mirrors the #4218/#4220 accepted-but-inert
		// doctrine.
		warnedTCPInert := false
		for _, tcp := range cos.TrafficControlProfiles {
			if tcp == nil {
				continue
			}
			if (tcp.GuaranteedRateBytes > 0 || tcp.DelayBufferRateBytes > 0) && !warnedTCPInert {
				warnings = append(warnings,
					"class-of-service traffic-control-profiles guaranteed-rate / delay-buffer-rate are accepted for compatibility but inert: the userspace dataplane enforces only the profile's shaping-rate and scheduler-map on the bound unit (#4315), so those values have no runtime effect")
				warnedTCPInert = true
			}
		}
		// #4228 Gap 2: a `shaping-rate percent <n>` traffic-control-profile now
		// RESOLVES against the bound interface's configured line rate
		// (resolveCoSTrafficControlProfiles folds the resolved absolute rate
		// into unit.ShapingRateBytes). Warn only per-BINDING for the residual
		// inert case: a percent-only profile bound to an interface with no
		// configured `speed`/`bandwidth`, where the percent could not resolve
		// (unit.ShapingRateBytes stayed 0) and the unit is left unshaped.
		warnShapingPercentInert := func(unit *CoSInterfaceUnit, ifaceName string) {
			if unit == nil || unit.OutputTrafficControlProfile == "" || unit.ShapingRateBytes > 0 {
				return
			}
			tcp := cos.TrafficControlProfiles[unit.OutputTrafficControlProfile]
			if tcp == nil || tcp.ShapingRatePercent <= 0 || tcp.ShapingRateBytes > 0 {
				return
			}
			warnings = append(warnings, fmt.Sprintf(
				"class-of-service traffic-control-profiles %q shaping-rate percent %.4g%% bound on interface %q has no effect: the interface has no configured speed/bandwidth, so xpf cannot resolve the percent against a line rate and the unit is left unshaped (set `interfaces %s speed <rate>` to enable it) (#4228 Gap 2)",
				tcp.Name, tcp.ShapingRatePercent, ifaceName, ifaceName))
		}
		for _, iface := range cos.Interfaces {
			if iface == nil {
				continue
			}
			warnShapingPercentInert(iface.Level, iface.Name)
			for _, unit := range iface.Units {
				warnShapingPercentInert(unit, iface.Name)
			}
		}
		// #4316 (fable-167 F-3b): inet-precedence rewrite and exp rewrite are
		// accepted for Junos compatibility but INERT — the userspace dataplane
		// rewrites on dscp only. Warn once per category so the operator is not
		// misled.
		//
		// #6847 RETRACTED the CLASSIFIER half of this advisory: an
		// inet-precedence classifier bound to a unit is now compiled, published
		// on the wire (cos_inet_precedence_classifier +
		// inet_precedence_classifiers) and enforced by the dataplane
		// (resolve_cos_inet_precedence_classifier_queue_id). Keeping the
		// "inert" warning would be actively wrong. The REWRITE direction below
		// is still inert and its advisory stays.
		if len(cos.INetPrecedenceRewriteRules) > 0 {
			warnings = append(warnings,
				"class-of-service rewrite-rules inet-precedence is accepted for compatibility but inert: the userspace dataplane rewrites dscp on egress only, so IP-precedence rewrite has no runtime effect")
		}
		if len(cos.EXPRewriteRules) > 0 {
			warnings = append(warnings,
				"class-of-service rewrite-rules exp is accepted for compatibility but inert: the userspace dataplane rewrites dscp on egress only, so MPLS EXP rewrite has no runtime effect")
		}
		// #4228 Gap 4: ieee-802.1 (PCP) rewrite-rules are fully modeled and
		// validated but accepted-but-inert — the dataplane rewrites dscp on
		// egress only and does not yet own the 802.1Q tag write. Warn once so an
		// operator who binds one is not misled. The classifier side
		// (classifiers ieee-802.1) IS enforced; only the egress rewrite waits on
		// TX 802.1Q tag ownership.
		if len(cos.IEEE8021RewriteRules) > 0 {
			warnings = append(warnings,
				"class-of-service rewrite-rules ieee-802.1 is accepted for compatibility but inert: the userspace dataplane rewrites dscp on egress only and does not yet own the 802.1Q tag write, so 802.1p PCP rewrite has no runtime effect")
		}
		for _, class := range cos.ForwardingClasses {
			if class == nil {
				continue
			}
			if class.Queue < 0 || class.Queue > 255 {
				warnings = append(warnings, fmt.Sprintf(
					"class-of-service forwarding-class %q uses out-of-range queue %d (expected 0..255)",
					class.Name, class.Queue))
			}
		}
		// #4228 Gap 2: schedulers whose transmit-rate percent resolves (bound
		// via a scheduler-map to an interface with a root shaping-rate). Used
		// below to warn only for a percent that has no base to resolve against.
		schedulersResolvingPercent := cosSchedulersWithShapedBinding(cos)
		// #915: surplus-sharing is meaningful only on transmit-rate
		// exact schedulers; warn when set without exact (see #1183
		// lesson). #4966: ValidateConfig is a READ-ONLY pass — it must
		// NOT mutate the config. The "runtime never sees the no-op
		// flag" guarantee is enforced at the compile-to-runtime edge
		// instead: buildClassOfServiceSnapshot gates SurplusSharing on
		// TransmitRateExact, so configured intent is preserved on the
		// active config while the effective (runtime) value is false.
		// Mutating here made validation non-idempotent — a second
		// ValidateConfig saw SurplusSharing already cleared and emitted
		// no warning, so recomputing surfaces (show system alarms)
		// dropped the warning entirely.
		for _, sched := range cos.Schedulers {
			if sched == nil {
				continue
			}
			if sched.SurplusSharing && !sched.TransmitRateExact {
				warnings = append(warnings, fmt.Sprintf(
					"class-of-service scheduler %q surplus-sharing is meaningful only with transmit-rate exact; ignored",
					sched.Name))
			}
			// #1746: warn-not-strip. A policy without enforcement is a
			// harmless no-op (the dataplane gates it on
			// equal-flow-enforcement), but the operator should know it
			// is inert.
			if sched.EqualFlowTargetPolicy != "" && !sched.EqualFlowEnforcement {
				warnings = append(warnings, fmt.Sprintf(
					"class-of-service scheduler %q equal-flow-target-policy %q has no effect without equal-flow-enforcement",
					sched.Name, sched.EqualFlowTargetPolicy))
			}
			// #1746: non-work-conserving cost warning. Clipping fast
			// flows frees capacity that CANNOT reach slow flows on
			// other workers, so these policies trade aggregate
			// throughput for per-flow evenness (see
			// docs/cos-traffic-shaping.md).
			if sched.EqualFlowEnforcement {
				switch sched.EqualFlowTargetPolicy {
				case "slowest", "mean":
					warnings = append(warnings, fmt.Sprintf(
						"class-of-service scheduler %q equal-flow-target-policy %s is non-work-conserving: it clips fast flows and reduces aggregate class throughput; it cannot lift slow flows",
						sched.Name, sched.EqualFlowTargetPolicy))
				}
			}
			// #4218: codel-target (#1614 A3 CoDel AQM) is typed and stored
			// (CodelTargetNS) so a garbage value is rejected at commit, but
			// the AQM itself is NOT enforced — #1829 Phase 2 was PLAN-KILLED.
			// Warn so an operator who sets it is not misled into believing it
			// bounds queue latency. Mirrors the accepted-but-inert doctrine
			// used for loss-priority and the #2078/#3440 knobs.
			if sched.CodelTargetNS > 0 {
				warnings = append(warnings, fmt.Sprintf(
					"class-of-service scheduler %q codel-target is accepted for compatibility but inert: the userspace dataplane has no CoDel AQM (#1829 Phase 2 not shipped), so the configured target has no runtime effect",
					sched.Name))
			}
			// #6846: buffer-size temporal <us> now RESOLVES — forwarding_build/
			// cos.rs converts the microsecond target against the queue's drain
			// rate (cos_temporal_buffer_bytes). The advisory narrows to the one
			// case that still cannot resolve: a queue whose effective rate is
			// ZERO has no drain speed, so a microsecond target has no byte
			// value and the buffer falls back to default sizing.
			//
			// The predicate is cosSchedulerTemporalResolves and NOT
			// cosSchedulerRateResolves, which is a strictly stronger question.
			// A queue with no guarantee of its own still drains at the
			// interface shaping rate — the `unwrap_or` fallback at the call
			// site — so an unresolved `percent` or `remainder` does not make
			// temporal inert. Using the stronger predicate warned that the knob
			// "has no effect" on configurations where it has one.
			//
			// The narrowing is the point. An advisory that keeps firing for
			// configurations that now work is as much a defect as one that
			// stops firing for configurations that do not — it teaches the
			// operator to ignore it. Pinned by
			// TestTemporalAdvisoryNarrowsToUnresolvable6846.
			if sched.BufferSizeTemporalUS > 0 && !cosSchedulerTemporalResolves(sched, schedulersResolvingPercent) {
				warnings = append(warnings, fmt.Sprintf(
					"class-of-service scheduler %q buffer-size temporal is accepted but has no effect: the queue has no resolvable transmit-rate (no absolute rate, and no scheduler-map binding to an interface with a root shaping-rate), so there is no drain speed to convert the microsecond target against (#6846)",
					sched.Name))
			}
			// #4228 Gap 2: transmit-rate percent now RESOLVES per-interface —
			// forwarding_build/cos.rs computes the absolute byte/sec rate
			// against the bound interface's shaping-rate (the multi-pass
			// concern is handled by carrying the percent to the dataplane and
			// materializing it per interface). Warn only for the residual inert
			// cases: a `percent` scheduler with no shaping base to resolve
			// against — i.e. not bound via a scheduler-map to an interface that
			// has a root shaping-rate — and, in the branch above, the remainder
			// forms that still cannot resolve. `remainder` itself stopped being
			// a follow-up in #6846; this comment said otherwise for one
			// revision after that stopped being true.
			if sched.TransmitRateRemainder && !cosSchedulerRateResolves(cos, sched, schedulersResolvingPercent) {
				// #6846: `remainder` now RESOLVES where there is a shaping rate
				// to take a remainder OF — forwarding_build/cos.rs computes
				// `(shaping - resolved siblings) / remainder queues` per
				// interface. The advisory narrows to the case that genuinely
				// cannot resolve: no scheduler-map binding to an interface with
				// a root shaping-rate means no base, and no port speed is
				// available to substitute (InterfaceSnapshot carries no
				// link-speed field).
				//
				// The wording distinguishes the TWO reasons a remainder can
				// fail to resolve, because an operator needs to know which one
				// they have and the fix differs: bind the scheduler to a shaped
				// interface, versus stop claiming the whole rate with siblings.
				//
				// An earlier revision claimed the second case "has its own
				// warning below". It did not — the warning did not exist, and
				// the predicate classified a zero leftover as resolving, so an
				// exactly-subscribed shape was silent at commit AND inert at
				// runtime. Both halves are fixed here.
				reason := "the scheduler is not bound via a scheduler-map to an interface with a root shaping-rate, so there is no interface bandwidth to take a remainder of"
				if schedulersResolvingPercent[sched.Name] {
					reason = "its sibling queues already claim the interface shaping-rate, leaving no usable leftover — the dataplane declines a zero share rather than treating it as an unshaped queue"
				}
				warnings = append(warnings, fmt.Sprintf(
					"class-of-service scheduler %q transmit-rate remainder is accepted but has no effect: %s (#6846)",
					sched.Name, reason))
			} else if sched.TransmitRatePercent > 0 && !schedulersResolvingPercent[sched.Name] {
				warnings = append(warnings, fmt.Sprintf(
					"class-of-service scheduler %q transmit-rate percent %.4g%% is accepted but has no effect: the scheduler is not bound via a scheduler-map to an interface with a root shaping-rate, so there is no base to resolve the percent against (#4228 Gap 2)",
					sched.Name, sched.TransmitRatePercent))
			}
		}
		for _, schedMap := range cos.SchedulerMaps {
			if schedMap == nil {
				continue
			}
			for className := range schedMap.Entries {
				if _, ok := cos.ForwardingClasses[className]; !ok {
					warnings = append(warnings, fmt.Sprintf(
						"class-of-service scheduler-map %q references undefined forwarding-class %q",
						schedMap.Name, className))
				}
				// A scheduler-map entry naming an undefined scheduler is no
				// longer warn-only: validateClassOfServiceSchedulerMapRefsStrict
				// hard-rejects it at strict commit / commit-check and downgrades
				// it to a cfg.Warnings entry on the tolerant load / peer-sync
				// paths (#1960). Leaving a parallel warning here would
				// double-report it on the lenient path and duplicates a rule
				// that now lives in one place, consistent with every other
				// cross-reference gate (IPsec proposal, policy zone/scheduler,
				// log-stream, feed-name), none of which warn from ValidateConfig.
			}
		}
		for _, classifier := range cos.DSCPClassifiers {
			if classifier == nil {
				continue
			}
			for _, entry := range classifier.Entries {
				if entry == nil || entry.ForwardingClass == "" {
					continue
				}
				if _, ok := cos.ForwardingClasses[entry.ForwardingClass]; !ok {
					warnings = append(warnings, fmt.Sprintf(
						"class-of-service dscp classifier %q references undefined forwarding-class %q",
						classifier.Name, entry.ForwardingClass))
				}
				if entry.LossPriority != "" && !warnedClassifierLossPriority {
					warnings = append(warnings, "class-of-service dscp/802.1p classifier loss-priority now drives egress dscp rewrite-rule selection (#3995) but is not yet enforced for drop-precedence / WRED buffer management")
					warnedClassifierLossPriority = true
				}
			}
		}
		for _, classifier := range cos.IEEE8021Classifiers {
			if classifier == nil {
				continue
			}
			for _, entry := range classifier.Entries {
				if entry == nil || entry.ForwardingClass == "" {
					continue
				}
				if _, ok := cos.ForwardingClasses[entry.ForwardingClass]; !ok {
					warnings = append(warnings, fmt.Sprintf(
						"class-of-service ieee-802.1 classifier %q references undefined forwarding-class %q",
						classifier.Name, entry.ForwardingClass))
				}
				if entry.LossPriority != "" && !warnedClassifierLossPriority {
					warnings = append(warnings, "class-of-service dscp/802.1p classifier loss-priority now drives egress dscp rewrite-rule selection (#3995) but is not yet enforced for drop-precedence / WRED buffer management")
					warnedClassifierLossPriority = true
				}
			}
		}
		for _, rewriteRule := range cos.DSCPRewriteRules {
			if rewriteRule == nil {
				continue
			}
			for _, entry := range rewriteRule.Entries {
				if entry == nil || entry.ForwardingClass == "" {
					continue
				}
				if _, ok := cos.ForwardingClasses[entry.ForwardingClass]; !ok {
					warnings = append(warnings, fmt.Sprintf(
						"class-of-service dscp rewrite-rule %q references undefined forwarding-class %q",
						rewriteRule.Name, entry.ForwardingClass))
				}
				// #3995: the userspace dataplane now keys the egress DSCP
				// rewrite on (forwarding-class, loss-priority), so a
				// rewrite-rule loss-priority is ENFORCED — no warning.
			}
		}
		// #4228 Gap 4: mirror the undefined-forwarding-class warn for the
		// accepted-but-inert ieee-802.1 (PCP) rewrite-rules.
		for _, rewriteRule := range cos.IEEE8021RewriteRules {
			if rewriteRule == nil {
				continue
			}
			for _, entry := range rewriteRule.Entries {
				if entry == nil || entry.ForwardingClass == "" {
					continue
				}
				if _, ok := cos.ForwardingClasses[entry.ForwardingClass]; !ok {
					warnings = append(warnings, fmt.Sprintf(
						"class-of-service ieee-802.1 rewrite-rule %q references undefined forwarding-class %q",
						rewriteRule.Name, entry.ForwardingClass))
				}
			}
		}
		// #4220 / #4219: priority-low-min-share (#1614 A2) is typed and
		// stored (PriorityLowMinShareBytes) so garbage is rejected at
		// commit, but the knob is INERT — it is wire-surface-only and no
		// scheduler code consults it (the cap_eff per-pass reservation that
		// would enforce it is deferred research). Warn ONCE (map iteration
		// is randomized; a generic message stays deterministic) so an
		// operator is not misled into believing the priority-low queue has
		// a protected minimum. The enforcement itself is a separate
		// deferred item.
		warnPriorityLowMinShareInert := func(bytes uint64) {
			if bytes > 0 && !warnedPriorityLowMinShare {
				warnings = append(warnings,
					"class-of-service priority-low-min-share is accepted for compatibility but inert: the userspace dataplane does not yet enforce a priority-low minimum share (#1614 A2; the cap_eff reservation is deferred), so the configured value has no runtime effect")
				warnedPriorityLowMinShare = true
			}
		}
		var zoneTunnelRefs map[string]struct{}
		zoneTunnelRefsChecked := false
		for _, iface := range cos.Interfaces {
			if iface == nil {
				continue
			}
			// #hb166 G-6: a CoS binding with no [interfaces] stanza is usually
			// inert. A zone-authored, bound secure-tunnel unit is the exception:
			// its synthesized snapshot row now carries unit CoS (#11788). Keep
			// the warning for every other missing interface or unit binding.
			ifCfg := cfg.Interfaces.Interfaces[iface.Name]
			if ifCfg == nil {
				if !zoneTunnelRefsChecked {
					zoneTunnelRefs = ZoneAuthoredBoundSecureTunnelUnitRefs(cfg)
					zoneTunnelRefsChecked = true
				}
				if !coSInterfaceCoveredByZoneSecureTunnelUnits(cfg, iface, zoneTunnelRefs) {
					warnings = append(warnings, fmt.Sprintf(
						"class-of-service interface %s is bound but not configured under [interfaces]; its shaping/classifiers are inert until the interface is configured",
						iface.Name))
				}
			}
			// #11785: the interface-level binding is folded only onto declared
			// logical units. Keep Level for configuration fidelity, but warn
			// when a configured interface has no unit for it to reach.
			if iface.Level != nil && ifCfg != nil && len(ifCfg.Units) == 0 {
				warning := fmt.Sprintf(
					"class-of-service interface %s has an interface-level binding but no configured logical units under [interfaces]; its Level binding is inert (#11785)",
					iface.Name)
				if iface.Level.DSCPClassifier != "" && iface.Level.INetPrecedenceClassifier != "" {
					warning += fmt.Sprintf(
						": it binds both a dscp classifier (%q) and an inet-precedence classifier (%q), which classify the same IPv4 TOS byte; bind at most one",
						iface.Level.DSCPClassifier, iface.Level.INetPrecedenceClassifier)
				}
				warnings = append(warnings, warning)
			}
			if iface.Level != nil {
				warnPriorityLowMinShareInert(iface.Level.PriorityLowMinShareBytes)
			}
			for _, unit := range iface.Units {
				if unit == nil {
					continue
				}
				if ifCfg != nil {
					if _, ok := ifCfg.Units[unit.Unit]; !ok {
						warnings = append(warnings, fmt.Sprintf(
							"class-of-service interface %s unit %d is bound but unit %d is not configured under [interfaces %s]; its shaping/classifiers are inert",
							iface.Name, unit.Unit, unit.Unit, iface.Name))
					}
				}
				warnPriorityLowMinShareInert(unit.PriorityLowMinShareBytes)
				if unit.SchedulerMap != "" {
					if _, ok := cos.SchedulerMaps[unit.SchedulerMap]; !ok {
						warnings = append(warnings, fmt.Sprintf(
							"class-of-service interface %s unit %d references undefined scheduler-map %q",
							iface.Name, unit.Unit, unit.SchedulerMap))
					}
				}
				// #4315 (fable-167 F-2): a dangling output-traffic-control-profile
				// reference resolves to no shaper — the binding shapes nothing.
				// Warn so the operator sees the inert binding rather than a silent
				// zero-shaping commit.
				if unit.OutputTrafficControlProfile != "" {
					if _, ok := cos.TrafficControlProfiles[unit.OutputTrafficControlProfile]; !ok {
						warnings = append(warnings, fmt.Sprintf(
							"class-of-service interface %s unit %d references undefined output-traffic-control-profile %q; the unit is not shaped",
							iface.Name, unit.Unit, unit.OutputTrafficControlProfile))
					}
				}
				// #17183 (folding #7081/#4228): all five bindable code-point
				// kinds warn through the one isDefined predicate the strict
				// gate uses. Definedness is name resolution, independent of
				// entries: a classifier defined with an empty or
				// wholly-rejected body still has zero entries, and keying
				// definedness on entry-bearing Defs would report
				// "references undefined ... classifier" for a classifier the
				// operator can see in their own config -- a confident wrong
				// name, which is worse than silence. A defined-but-empty
				// classifier is a separate condition and not this warning's
				// subject.
				for _, kind := range cosBoundKinds() {
					name, bound := kind.bound(unit)
					if bound && !kind.isDefined(cos, name) {
						warnings = append(warnings, fmt.Sprintf(
							"class-of-service interface %s unit %d references undefined %s %q",
							iface.Name, unit.Unit, kind.label, name))
					}
				}
				// #hb166 T-4: a behavior-aggregate classifier code-point that
				// maps to a forwarding-class whose queue is NOT materialized on
				// this interface (no scheduler-map entry) is a silent blackhole
				// in the pre-fix dataplane. It is now fail-SAFE (the userspace
				// helper forwards such traffic on the best-effort queue,
				// forwarding_build/cos.rs), but the operator should still see
				// that the intended queue does not exist on this interface.
				// WARN, not reject: unlike the dangling-SCHEDULER case
				// (validateClassOfServiceSchedulerMapRefsStrict), a classifier
				// steering to a forwarding-class that simply lacks a
				// scheduler-map entry is a valid Junos config (queues exist by
				// default there), so a strict reject would refuse configs Junos
				// accepts.
				warnings = append(warnings,
					classOfServiceClassifierQueueWarnings(cos, iface.Name, unit)...)
				warnings = append(warnings,
					classOfServiceFilterForwardingClassWarnings(cfg, cos, iface.Name, unit)...)
			}
		}
		hasCoSRuntimeConfig := len(cos.Interfaces) > 0 ||
			len(cos.DSCPClassifiers) > 0 ||
			len(cos.IEEE8021Classifiers) > 0 ||
			len(cos.DSCPRewriteRules) > 0
		if hasCoSRuntimeConfig && effectiveDataplaneType(cfg.System.DataplaneType) != dataplaneTypeUserspace {
			warnings = append(warnings, "class-of-service shaping, classifier attachment, and dscp rewrite-rule attachment are only implemented in the userspace dataplane; configuration is accepted but will not take effect on this dataplane")
		}

		// #1614 A4 / #11810: warn when the sum of configured transmit-rate
		// claims (absolute, percent resolved against the unit shaping-rate,
		// and resolved remainder shares) exceeds the unit's shaping-rate.
		// This remains non-fatal; the runtime accepts oversubscription and
		// the unit's configured policy governs exact-class distribution.
		warnings = append(warnings, validateCoSOversubscriptionWarnings(cos)...)
	}

	// #1706 / #5854: the next-table and rib-group ip-rule reconcilers have
	// independent admission caps (100 next-table route/ingress pairs, each
	// expanded to three rules; 1000 rib-group connected-prefix rules), so excess
	// routes used to be silently truncated at apply time (claimed but unprogrammed).
	// This is now a STRICT COMMIT REJECTION
	// (validateRoutingRuleWindowsStrict, runUniformGates) rather than a warning:
	// the strict commit / commit-check path hard-rejects it, and tolerant
	// load / peer-sync paths downgrade it to a single cfg.Warnings entry
	// (opts.lenientRoutingRuleWindows), so it is no longer surfaced here (a
	// second warning here would double-report it on the tolerant path).

	// #3876: warn when an interface-routes rib-group import cannot be fully
	// realized by the Phase-1 per-prefix leak (no enumerable static connected
	// prefix, or a VRF→VRF import target that Phase 1 does not install) so the
	// operator sees a fail-loud diagnostic rather than a silent no-op.
	// #6972: a `system login` stanza that names nobody DENIES every non-root
	// CLI command, and did so with no diagnostic at all.
	warnings = append(warnings, validateContentFreeSystemLoginWarnings(cfg)...)

	warnings = append(warnings, validateRibGroupLeakWarnings(cfg)...)

	// #11320: next-table / PBR targets can lack a return route to main-only
	// peers, so warn and point operators to the supported per-instance static route.
	warnings = append(warnings, validateTargetReturnPathWarnings(cfg)...)

	// #9405: a routing-protocol interface reference that names no configured
	// interface renders an FRR stanza that binds nothing, silently.
	warnings = append(warnings, validateProtocolInterfaceRefWarnings(cfg)...)
	// #14617: `interface all disable` would mean "disable everywhere";
	// name it at commit instead of silently silencing LLDP.
	warnings = append(warnings, validateLLDPAllDisableWarning(cfg)...)
	// #7512: a `routing-options rib <name>` the compiler does not implement
	// discarded its static routes. Warn rather than reject — see
	// validateUnhandledRibWarnings for the #1960 reasoning.
	warnings = append(warnings, validateUnhandledRibWarnings(cfg)...)
	warnings = append(warnings, validateGenerateRoutePolicyWarnings(cfg)...)
	warnings = append(warnings, validateGenerateRouteDiscardWarnings(cfg)...)
	// #19083: a static anchored only on a configured blackhole stops being
	// installed in a chassis cluster; name the pattern and its migration.
	warnings = append(warnings, validateStaticDiscardAnchorWarnings19083(cfg)...)

	// #1387: DHCP dynamic-DNS live-backend validation. Increment 2 wired the
	// live RFC 2136 backend, so the increment-1 "no records are published"
	// deferred-backend warning is retired. The warnings here flag a config
	// that the now-live path cannot act on (enabled rfc2136 with no
	// update-server), a still-deferred backend (kea-d2), and the now-consumed
	// free-form leaves (update-server parseability, TSIG algorithm support).
	// All are WARN-only (never an error) so a malformed inert value committed
	// against increment 1 cannot brick a boot (plan §4.5 / §7 Q-C).
	warnings = append(warnings, validateDDNSBackendWarnings(cfg)...)

	// #2691 P2: warn on a per-interface Surface A `dynamic-dns` binding that
	// references a missing/incomplete provider or omits a hostname, and on a
	// `system services dynamic-dns provider` whose rfc2136 backend is unusable.
	// WARN-only (never a hard reject) — a previously-inert misconfig must not
	// brick a boot; the runtime degrades to a logged no-op for that scope.
	warnings = append(warnings, validateSurfaceADDNSWarnings(cfg)...)

	// #2507: firewall-filter `then loss-priority <low|...|high>` is parsed and
	// stored on the term (FirewallFilterTerm.LossPriority) but is never wired
	// onto the wire (no FirewallTermSnapshot field) and the userspace dataplane
	// has no per-packet loss-priority consumer — the three-color policer always
	// meters at PacketColor::Green and color-aware mode stays fail-closed until
	// inherited packet color is carried through trusted metadata (see
	// userspace-dp/src/filter/README.md). So the action commits and silently
	// does nothing. Mirror the CoS classifier/rewrite loss-priority warning
	// above: WARN-only (loss-priority is valid Junos — never fail the commit),
	// once per filter/term, naming the filter and term so the operator knows
	// the QoS action is inert. Same principle as #2486 (ipsec-vpn): never
	// silently accept config the dataplane cannot enforce.
	warnings = append(warnings, validateFilterLossPriorityWarnings(cfg)...)
	// #9503: a three-color policer marking action applies meter-only; say so.
	warnings = append(warnings, validateThreeColorPolicerMarkingWarnings(cfg)...)
	// #11812: retain single-rate marking actions, but the userspace runtime
	// meters without applying downstream remarking.
	warnings = append(warnings, validateSingleRatePolicerMarkingWarnings(cfg)...)
	// #11812: the logical-interface-policer flag is preserved but not consumed
	// by the per-(family, filter, term) runtime policer instances.
	warnings = append(warnings, validateLogicalInterfacePolicerWarnings(cfg)...)
	// #10502: color-aware three-color policers are a genuine userspace
	// semantic gap. The capability gate keeps the dataplane fail-closed by
	// disarming forwarding; name the definition at commit so that a clean
	// commit cannot hide a total transit stop.
	warnings = append(warnings, validateThreeColorPolicerDisarmWarnings(cfg)...)

	// #4316 (fable-167 F-3a): `firewall filter <n> interface-specific` is
	// accepted but xpf keeps a single shared counter (not per-interface
	// instances). WARN so the operator knows `show firewall` aggregates.
	warnings = append(warnings, validateFirewallInterfaceSpecificWarnings(cfg)...)

	// #8773: a `from` match written with the other address family's spelling of
	// the DSCP / Traffic-Class field (`traffic-class` under family inet, `dscp`
	// under family inet6). Accepted and applied — they are the same six bits —
	// but named at commit, because the packed and braced spellings used to
	// disagree here and making them agree on `accept` must not mean agreeing
	// silently.
	warnings = append(warnings, validateFilterCrossFamilyDSCPWarnings(cfg)...)

	// #3445: an lo0 INPUT filter is mirrored onto a kernel nftables chain
	// (the PRIMARY enforcement for host-bound traffic the XDP shim shunts to the
	// kernel). That chain honors match predicates + `then log` + `then count`
	// but cannot faithfully honor the CoS / rate-control `then` modifiers
	// (policer, dscp-rewrite, forwarding-class). Warn — naming each term+modifier
	// — rather than silently dropping them from the kernel mirror. loss-priority
	// is already covered by validateFilterLossPriorityWarnings above.
	warnings = append(warnings, validateLo0FilterKernelMirrorWarnings(cfg)...)

	// #12091: only lo0 unit 0 input filters on ordinary lo0 are consumed by the
	// host planes. Surface every other hook on an ordinary lo0 as accepted but
	// unenforced; lo0 hooks with usable-endpoint tunnels have real per-ifindex
	// enforcement (incomplete tunnel stanzas warn, since no device exists).
	warnings = append(warnings, validateLo0UnsupportedFilterBindingsWarnings(cfg)...)

	// #3295/#18728: a firewall filter attached to an interface/lo0
	// input/output hook with no terminal catch-all term DISCARDS traffic that
	// matches no term (the Junos implicit final discard, #18728; before it xpf
	// accepted). WARN-only: `commit check` names each such filter so an
	// operator who meant permit-by-default adds a final `then accept`. The
	// same predicate (FirewallFilterHasCatchAll) marks the runtime filter. See
	// userspace-dp/src/filter/README.md and docs/feature-coverage.md.
	warnings = append(warnings, validateFilterNoCatchAllWarnings(cfg)...)
	// #18728: `implicit-discard` is the synthetic final term's reserved name.
	warnings = append(warnings, validateImplicitDiscardTermNameWarnings(cfg)...)

	// #2509: `security pre-id-default-policy then log session-init/session-close`
	// is parsed and stored on PreIDDefaultPolicy.LogSessionInit/LogSessionClose
	// but has NO consumer in the userspace dataplane after the eBPF retirement
	// (#1373/#1476). The only reader was the retired eBPF compiler
	// (pkg/dataplane/compiler.go, which mapped the bits to FlowConfigValue.
	// AppFlags). The userspace runtime has no pre-identification session-admit
	// path: app-id is best-effort labeling of already-admitted sessions, not a
	// "default policy admits the session before app-id resolves, then
	// re-evaluate" pipeline, so there is no session to stamp the pre-id log
	// mode onto (unlike the per-policy #2508 path, which stamps the admitting
	// policy's log flags at install). The stanza therefore commits and is
	// silently inert. Mirror the #2507 filter loss-priority / CoS
	// loss-priority warnings: WARN-only (pre-id-default-policy is valid Junos —
	// never fail the commit; a hard reject would brick a boot on a
	// previously-inert committed value), naming the inert action so the
	// operator knows the logging signal is not produced.
	warnings = append(warnings, validatePreIDDefaultPolicyLogWarnings(cfg)...)

	// #3534: `security policies default-policy-log session-init/session-close`
	// emits RT_FLOW session logs for the implicit default-policy verdict, but
	// only a default-PERMIT verdict installs a session for those records to fire
	// on. A default-DENY/REJECT verdict installs no session and is already logged
	// unconditionally via the policy-deny RT_FLOW record, so the session-init/
	// session-close flags are inert there. WARN-only (the stanza is valid and
	// must not brick a previously-committed config).
	warnings = append(warnings, validateDefaultPolicyLogWarnings(cfg)...)

	// #4373 (avo-review-007 E1): the per-policy analog of the default-policy log
	// advisory above. A NAMED or GLOBAL policy with `then deny`/`then reject` plus
	// `then log session-init`/`session-close` installs no session, so the RT_FLOW
	// SESSION_CREATE/CLOSE record never fires — an operator who adds `then reject;
	// then log session-close` expecting a close record is confused when none
	// appears. The deny is logged unconditionally via the policy-deny RT_FLOW
	// record instead. WARN-only (valid Junos; must not brick a committed config).
	warnings = append(warnings, validatePolicyLogInertOnDenyWarnings(cfg)...)

	// #4146 (H-1 slice c): warn when a `to-zone junos-host` policy expresses a
	// constraint STRICTER than the coarse kernel host-inbound gate can enforce
	// on the DIRECT host-bound path. Ordinary traffic to a firewall interface
	// IP is delivered by the Linux kernel — the XDP shim shunts local-destined
	// packets to the kernel on a session miss (userspace-xdp/src/lib.rs
	// is_local_destination) — and the nft xpf_hostinbound chain admits
	// configured system-services from ANY source with no per-source /
	// per-application deny. The fine junos-host restriction is enforced only on
	// the userspace AF_XDP LocalDelivery path (e.g. DNAT/static-NAT to a
	// firewall-local address), which the direct host-bound packet never
	// reaches, so a configured deny (or source-scoped permit) is silently
	// unenforced there — a false sense of security. WARN-only: the config is
	// legal Junos and the enforcement decision (a/b) is PLAN-DEFERRED
	// (availability-vs-security tradeoff). See docs/host-inbound-service-
	// matrix.md "to-zone junos-host and the direct host-bound path".
	if includeJunosHostWarnings {
		warnings = append(warnings, validateJunosHostDirectDeliveryWarnings(cfg)...)
	}

	// #4308: the remaining typed interface parity knobs are still accepted-only.
	warnings = append(warnings, validateInterfaceParityWarnings(cfg)...)

	// #6544: 802.3ad link aggregation is schema-advertised and commits
	// clean while being entirely inert. Accepted-only advisory so the
	// operator is not told the aggregate exists by three layers at once
	// and handed nothing.
	warnings = append(warnings, validateLinkAggregationWarnings(cfg)...)

	// #4788 + #4785 half 1: `tunnel mode ipip` is now HARD-REJECTED at commit
	// (validateIpipTunnelUnimplementedStrict, compiler_tailgates.go), but the
	// advisory MUST stay registered here. The alarm surfaces — `show system
	// alarms` in the CLI and gRPC, plus the two security-alarm views —
	// RECOMPUTE ValidateConfig from the ACTIVE config rather than reading
	// cfg.Warnings, so removing it left a box already carrying a dead tunnel
	// (committed by an older build, loaded leniently per #1960) reporting "No
	// alarms currently active". The strict gate covers the next commit; this
	// covers the config already on disk.
	warnings = append(warnings, validateIpipTunnelDeadWarning(cfg)...)

	// #4309 (fable-review-167 I-4): DHCP relay overrides accepted-only advisory.
	warnings = append(warnings, validateDHCPRelayParityWarnings(cfg)...)

	// #9406: a relay group member that names no configured interface or unit
	// binds nothing, and the runtime cannot say so — it retries forever and
	// reports as a started service with all-zero counters.
	warnings = append(warnings, validateDHCPRelayInterfaceRefWarnings(cfg)...)

	// #9407/#15206: the same class one service over. A DHCP-SERVER group
	// member whose unit is undeclared is the one case the kernel-name
	// resolver cannot resolve; #15206 hard-rejects it at strict commit
	// and this advisory (whole-family wording) covers a config already
	// carrying it on the recompute-from-active alarm surfaces.
	warnings = append(warnings, validateDHCPServerInterfaceRefWarnings(cfg)...)

	// #16694: a resolved device in both a DHCP-server group and a
	// same-family relay group makes the two services bind the same
	// port; the strict gate covers the next commit, this advisory
	// covers a config already carrying the overlap.
	warnings = append(warnings, dhcpServerRelayOverlapWarnings(cfg)...)

	warnings = append(warnings, validateHostInboundZoneLevelDHCPWarnings(cfg)...)
	warnings = append(warnings, validateHostInboundOverrideReplaceWarnings(cfg)...)
	warnings = append(warnings, validateHostInboundCrossScopeExceptWarnings(cfg)...)
	warnings = append(warnings, validateDeviceMapHostInboundLifelineWarnings11365(cfg)...)
	warnings = append(warnings, validateControlPlaneNameDataPortWarnings18793(cfg)...)

	// #6460: warn when a DHCP server's interface zone omits the matching
	// host-inbound service. DHCPv4's default raw AF_PACKET receive path still
	// bypasses the input hook, so the token cannot constrain direct clients.
	// DHCPv6 uses UDP and ff02::1:2 now reaches the #13925 per-zone link-scope
	// gate: omitting dhcpv6 default-denies the request. #11571's cross-check
	// applies only to FRR routing protocols, so the DHCP services keep their
	// DHCP-specific diagnostic.
	warnings = append(warnings, validateDHCPServerHostInboundBypassWarnings(cfg)...)
	warnings = append(warnings, validateDHCPSocketTypeWarnings(cfg)...)

	// #5837 (Track-1 mitigation): a destination-NAT / static-NAT rule whose
	// public (matched / external) destination address equals a configured
	// interface address is INERT on the first packet — the userspace AF_XDP shim
	// classifies a firewall-local destination as kernel-local and shunts it to the
	// host BEFORE consulting DNAT/static-NAT (is_local_destination runs before
	// pre_routing_dnat). Today that bypass is SILENT; this advisory makes it LOUD,
	// naming the rule + the colliding interface address. WARN-only on both compile
	// paths (valid Junos; works for reply/established traffic; the full dataplane
	// fix is NOT planned — Track-2 was #6051, plan-killed). See
	// docs/nat-destination.md and the preserved plan
	// docs/research/5837-xdp-dnat-before-local/plan.md §0a on branch
	// research/5837-xdp-dnat-before-local.
	warnings = append(warnings, validateNATInterfaceAddressCollisionWarnings(cfg)...)
	// #11445: a parseable but non-local sampling source can fail the collector
	// bind at runtime. Warn-only because an address may be supplied dynamically
	// (for example by DHCP or an HA VIP) after compile time.
	warnings = append(warnings, samplingSourceAddressLocalityWarnings(cfg)...)
	// #9917 F-136: single-DES privacy is deprecated; steer to AES-128.
	warnings = append(warnings, snmpPrivacyDESWarnings9917(cfg)...)
	// #15670 (V3-02): standard Junos zone children accepted-only advisory.
	warnings = append(warnings, validateZoneChildren15670(cfg)...)

	return warnings
}

// validateZoneChildren15670 emits the #15670 accepted-only advisory: the
// standard Junos zone children are parsed onto ZoneConfig (so they commit
// and never quarantine the zone), but xpf has no runtime for any of them
// today — AppTrack/source-identity telemetry, reverse-reroute,
// unidirectional session refresh, APBR, and the ACT table are not
// implemented, and white-list's screen-bypass is not honoured (listed
// sources still face every screen check). Naming each configured knob
// keeps the operator from believing it is enforced. One line per zone,
// knobs in authored-schema order, zones sorted (sortedZoneNames).
func validateZoneChildren15670(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	var warnings []string
	for _, name := range sortedZoneNames(cfg) {
		z := cfg.Security.Zones[name]
		if z == nil {
			continue
		}
		var knobs []string
		if z.ApplicationTracking {
			knobs = append(knobs, "application-tracking")
		}
		if z.SourceIdentityLog {
			knobs = append(knobs, "source-identity-log")
		}
		if z.EnableReverseReroute {
			knobs = append(knobs, "enable-reverse-reroute")
		}
		if z.UnidirectionalRefresh {
			knobs = append(knobs, "unidirectional-session-refreshing")
		}
		if z.AdvancePBRProfile != "" {
			knobs = append(knobs, "advance-policy-based-routing-profile "+z.AdvancePBRProfile)
		}
		if z.AdvancedConnectionTracking != nil {
			knobs = append(knobs, "advanced-connection-tracking")
		}
		if len(z.WhiteList) > 0 {
			knobs = append(knobs, "white-list "+strings.Join(z.WhiteList, " "))
		}
		if len(knobs) == 0 {
			continue
		}
		warnings = append(warnings, fmt.Sprintf(
			"security zone %q: %s configured but accepted-only — xpf does not implement AppTrack/source-identity telemetry, reverse-reroute, unidirectional session refreshing, APBR, advanced-connection-tracking, or the white-list screen bypass, so these settings have no runtime effect (#15670)",
			name, strings.Join(knobs, ", ")))
	}
	return warnings
}

// schedulerHasEffectiveWindow reports whether a compiled scheduler carries any
// window the runtime evaluator (pkg/scheduler.isWithinWindow) can act on: a
// daily/weekday time-of-day arm, an all-day flag, or a start/stop calendar
// range. A scheduler with none of these resolves to fail-closed INACTIVE at
// runtime (#3849/#3858) — ValidateConfig warns on it (#3860). The predicate
// mirrors pkg/scheduler.schedulerHasTimeWindow || schedulerHasDateRange; a
// bare `daily;` or an empty `scheduler x {}` leaves every field zero and
// therefore has no effective window.
func schedulerHasEffectiveWindow(s *SchedulerConfig) bool {
	if s == nil {
		return false
	}
	if s.DailyExclude || s.AllDay || s.StartTime != "" || s.StopTime != "" || len(s.Days) > 0 {
		return true
	}
	if s.StartDate != "" || s.StopDate != "" {
		return true
	}
	return false
}

// schedulerEqualTimeWindowForm reports the matching explicit always-active
// form for a scheduler containing a complete effective daily or per-day time
// window whose bounds are equal. Explicit all-day and exclude forms take
// precedence in the runtime evaluator, so they are not reported as the
// equality shorthand (#10006). The returned form is stable even when several
// per-day arms are equal.
func schedulerEqualTimeWindowForm(s *SchedulerConfig) (string, bool) {
	if s == nil {
		return "", false
	}
	if !s.AllDay && !s.DailyExclude && schedulerTimeOfDayEqual(s.StartTime, s.StopTime) {
		return "daily all-day", true
	}
	dayNames := make([]string, 0, len(s.Days))
	for dayName := range s.Days {
		dayNames = append(dayNames, dayName)
	}
	sort.Strings(dayNames)
	for _, dayName := range dayNames {
		day := s.Days[dayName]
		if day == nil || day.Exclude || day.AllDay {
			continue
		}
		if schedulerTimeOfDayEqual(day.StartTime, day.StopTime) {
			return dayName + " all-day", true
		}
	}
	return "", false
}

// schedulerTimeOfDayEqual reports whether two scheduler time-of-day bounds
// denote the same clock time. It uses the same parser as schema validation
// and the runtime evaluator (ParseSchedulerTimeOfDay, #17187), so HH:MM
// and HH:MM:SS values compare as equal when they represent the same
// instant. Bounds parse RAW, with no whitespace trim: a padded or
// otherwise unparseable bound makes this comparison false (no
// equal-window warning is derived from it), and at runtime the same
// unparseable bound makes the scheduler INACTIVE. That is fail-closed
// only for a scheduled permit; for a scheduled DENY it means the deny
// never engages, so the padded form must be rejected at commit by the
// untrimmed validator rather than relied on to "fail closed" (#17187).
func schedulerTimeOfDayEqual(start, stop string) bool {
	s, err := parseSchedulerTimeOfDay(start)
	if err != nil {
		return false
	}
	e, err := parseSchedulerTimeOfDay(stop)
	if err != nil {
		return false
	}
	return s.Equal(e)
}

// anySamplingDirectionConfigured reports whether any interface unit has
// sampling input or output enabled (#3270). It mirrors what
// flowexport.BuildSamplingZones consumes per zone: flow-dir derivation reads
// the per-zone sampling-direction, which is empty when no unit sets either
// flag, in which case the exported flowDirection is a constant 0.
func anySamplingDirectionConfigured(cfg *Config) bool {
	for _, iface := range cfg.Interfaces.Interfaces {
		if iface == nil {
			continue
		}
		for _, unit := range iface.Units {
			if unit == nil {
				continue
			}
			if unit.SamplingV4Input || unit.SamplingV4Output ||
				unit.SamplingV6Input || unit.SamplingV6Output {
				return true
			}
		}
	}
	return false
}
